// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_util/rz_file.h>
#include <rz_util/rz_sys.h>

/** LLVM's C disassembler ABI. Neither symbol callbacks nor target execution are enabled. */
typedef int (*OperandInfo)(void *, ut64, ut64, ut64, ut64, int, void *);
typedef const char *(*SymbolLookup)(void *, ut64, ut64 *, ut64, const char **);

typedef struct {
	void *handle;
	const char *failure;
	char version[40];
	char sha256[65];
	bool x86, arm64;
	unsigned major;
	void *(*create)(const char *, const char *, const char *, void *, int, OperandInfo, SymbolLookup);
	void (*dispose)(void *);
	size_t (*decode)(void *, ut8 *, ut64, ut64, char *, size_t);
	int (*options)(void *, ut64);
} Llvm;

static bool initialize_target(void *handle, const char *arch) {
	const char *parts[] = { "TargetInfo", "TargetMC", "Disassembler" };
	void (*init[RZ_ARRAY_SIZE(parts)])(void);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(parts); i++) {
		char symbol[80];
		snprintf(symbol, sizeof(symbol), "LLVMInitialize%s%s", arch, parts[i]);
		init[i] = rz_sys_dlsym(handle, symbol);
		if (!init[i]) {
			return false;
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(parts); i++) {
		init[i]();
	}
	return true;
}

/** A serial worker pins one explicitly configured library for its lifetime. Never load from MCP arguments. */
static const Llvm *library(void) {
	static Llvm lib;
	if (lib.handle || lib.failure) {
		return &lib;
	}
	const char *path = getenv("RZ_MCP_LLVM_LIBRARY");
	if (!path || !*path) {
		lib.failure = "not_configured";
	} else if (!rz_file_is_abspath(path)) {
		lib.failure = "invalid_library_path";
	} else if (!rz_file_is_regular(path) || !rz_mcp_file_sha256(path, lib.sha256)) {
		lib.failure = "library_unavailable";
	} else if (!(lib.handle = rz_sys_dlopen(path))) {
		lib.failure = "load_failed";
	}
	if (lib.failure) {
		return &lib;
	}
	void (*version)(unsigned *, unsigned *, unsigned *) = rz_sys_dlsym(lib.handle, "LLVMGetVersion");
	lib.create = rz_sys_dlsym(lib.handle, "LLVMCreateDisasmCPUFeatures");
	lib.dispose = rz_sys_dlsym(lib.handle, "LLVMDisasmDispose");
	lib.decode = rz_sys_dlsym(lib.handle, "LLVMDisasmInstruction");
	lib.options = rz_sys_dlsym(lib.handle, "LLVMSetDisasmOptions");
	if (!version || !lib.create || !lib.dispose || !lib.decode || !lib.options) {
		lib.failure = "missing_disassembler_api";
		return &lib;
	}
	unsigned major = 0, minor = 0, patch = 0;
	version(&major, &minor, &patch);
	lib.major = major;
	snprintf(lib.version, sizeof(lib.version), "%u.%u.%u", major, minor, patch);
	lib.x86 = initialize_target(lib.handle, "X86");
	lib.arm64 = initialize_target(lib.handle, "AArch64");
	if (!lib.x86 && !lib.arm64) {
		lib.failure = "missing_target_api";
	}
	return &lib;
}

/** A target triple is chosen only from the committed analysis configuration. */
static const char *triple(RzCore *core) {
	RzConfig *cfg = rz_core_get_config(core);
	const char *arch = rz_config_get_string(cfg, "asm.arch");
	ut64 bits = rz_config_get_integer(cfg, "asm.bits");
	if (!arch || rz_config_get_bool(cfg, "cfg.bigendian")) {
		return NULL;
	}
	if (!strcmp(arch, "x86")) {
		return bits == 64 ? "x86_64" : bits == 32 ? "i386"
							  : NULL;
	}
	return !strcmp(arch, "arm") && bits == 64 ? "aarch64" : NULL;
}

/** Enable extended instruction printing for arm64e images, not a claim about the host CPU. */
static const char *features(RzCore *core, const char *target) {
	const RzBinObject *obj = rz_bin_cur_object(core->bin);
	const char *cpu = obj && obj->info ? obj->info->cpu : NULL;
	if (!strcmp(target, "aarch64") && cpu && (!strcmp(cpu, "arm64e") || !strcmp(cpu, "arm64e.x1"))) {
		return library()->major >= 21 ? "+pauth,+pauth-lr" : "+pauth";
	}
	return "";
}

/** Contexts are private to a single query, never shared across targets. */
RZ_IPI const char *rz_mcp_llvm_open(RzCore *core, void **context) {
	const Llvm *lib = library();
	*context = NULL;
	if (lib->failure) {
		return lib->failure;
	}
	const char *target = triple(core);
	if (!target || (!strcmp(target, "aarch64") ? !lib->arm64 : !lib->x86)) {
		return "unsupported_architecture";
	}
	*context = lib->create(target, "", features(core, target), NULL, 0, NULL, NULL);
	if (!*context) {
		return "context_unavailable";
	}
	if (strcmp(target, "aarch64")) {
		// LLVMDisassembler_Option_AsmPrinterVariant: Intel syntax on x86.
		lib->options(*context, 4);
	}
	return NULL;
}

RZ_IPI void rz_mcp_llvm_close(void *context) {
	if (context) {
		library()->dispose(context);
	}
}

/** Preserve the printed spelling except for horizontal whitespace. */
RZ_IPI size_t rz_mcp_llvm_decode(void *context, ut8 *bytes, size_t len, ut64 pc, char *text, size_t capacity) {
	memset(text, 0, capacity);
	size_t size = library()->decode(context, bytes, len, pc, text, capacity);
	if (!size || size > len || text[capacity - 1] || strlen(text) >= capacity - 1 || !rz_str_is_utf8(text)) {
		return 0;
	}
	size_t used = 0;
	bool space = false;
	for (const char *c = text; *c; c++) {
		if (*c == ' ' || *c == '\t') {
			space = used != 0;
		} else if ((ut8)*c < 32) {
			return 0;
		} else {
			if (space) {
				text[used++] = ' ';
				space = false;
			}
			text[used++] = *c;
		}
	}
	text[used] = 0;
	return used ? size : 0;
}

/** A successful probe means a decoder context is available, not that any instruction was decoded. */
RZ_IPI void rz_mcp_llvm_status(PJ *j, RzCore *core) {
	const Llvm *lib = library();
	void *context = NULL;
	const char *reason = core ? rz_mcp_llvm_open(core, &context) : lib->failure;
	pj_ko(j, "llvm");
	pj_kb(j, "loaded", lib->handle != NULL);
	pj_ks(j, "status", reason ? reason : core ? "ready"
						  : "registered");
	if (*lib->version) {
		pj_ks(j, "version", lib->version);
	}
	if (*lib->sha256) {
		pj_ks(j, "library_sha256", lib->sha256);
	}
	const char *target = core ? triple(core) : NULL;
	if (target) {
		pj_ks(j, "triple", target);
		if (context) {
			pj_ks(j, "features", features(core, target));
		}
	}
	pj_ka(j, "architectures");
	if (lib->x86) {
		pj_s(j, "x86_64");
		pj_s(j, "i386");
	}
	if (lib->arm64) {
		pj_s(j, "aarch64");
	}
	pj_end(j);
	pj_ka(j, "operations");
	if (!lib->failure) {
		pj_s(j, "inspect_address");
		pj_s(j, "inspect_addresses");
		pj_s(j, "disassemble_range");
	}
	pj_end(j);
	pj_end(j);
	rz_mcp_llvm_close(context);
}
