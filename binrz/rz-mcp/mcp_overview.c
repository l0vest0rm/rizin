// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"

#define OVERVIEW_TEXT     1024
#define OVERVIEW_BYTES    (160 * 1024)
#define OVERVIEW_SECTIONS 65536

static const char *const text_keys[] = {
	"arch", "cpu", "features", "bintype", "class", "type", "compiled", "compiler",
	"dbg_file", "guid", "intrp", "lang", "machine", "os", "cc", "rpath", "subsys",
	"claimed_checksum", "computed_checksum", "relro"
};

static const char *const flag_keys[] = {
	"stripped", "havecode", "va", "static", "linenum", "lsyms", "canary", "pie", "relrocs", "nx"
};

static const char *const optional_flags[] = {
	"encrypted", "signed", "objc_arc", "ptr_auth", "fortify_source", "retguard", "nobtcfi"
};

static const char *const sizes[] = { "minopsz", "maxopsz", "pcalign" };

static const struct {
	ut32 flag;
	const char *name;
} sanitizers[] = {
	{ RZ_BIN_SANITIZER_GENERIC, "generic" },
	{ RZ_BIN_SANITIZER_UBSAN, "ubsan" },
	{ RZ_BIN_SANITIZER_ASAN, "asan" },
	{ RZ_BIN_SANITIZER_TSAN, "tsan" },
	{ RZ_BIN_SANITIZER_MSAN, "msan" },
};

static const char *const limitations =
	"Loader declarations and static estimates only. Missing flags are not negative findings. "
	"Analysis settings are not evidence of a binary header.";

static bool bounded(const char *s) {
	return s && *s && rz_str_nlen(s, OVERVIEW_TEXT + 1) <= OVERVIEW_TEXT && rz_str_is_utf8(s);
}

/** Preserve the loader's code hint, without treating it as an entry-point guarantee. */
static bool code_hint(const RzBinObject *obj, bool *truncated) {
	if (obj->info->arch || (obj->entries && rz_pvector_len(obj->entries))) {
		return true;
	}
	size_t count = obj->sections ? rz_pvector_len(obj->sections) : 0;
	for (size_t i = 0; i < RZ_MIN(count, OVERVIEW_SECTIONS); i++) {
		const RzBinSection *section = rz_pvector_at(obj->sections, i);
		if (section && (section->perm & RZ_PERM_X)) {
			return true;
		}
	}
	*truncated = count > OVERVIEW_SECTIONS;
	return false;
}

static bool loader_fields(PJ *j, RzCore *core, RzBinObject *obj) {
	const RzBinInfo *info = obj->info;
	RzBinFile *bf = rz_bin_cur(core->bin);
	const char *values[] = {
		info->arch, info->cpu, info->features, info->rclass, info->bclass, info->type,
		bf && bf->sdb ? rz_core_bin_get_compile_time(bf) : NULL, info->compiler,
		info->debug_file_name, info->guid, info->intrp, info->lang, info->machine, info->os,
		info->default_cc, info->rpath, info->subsystem, info->claimed_checksum,
		info->actual_checksum, obj->kv ? sdb_const_get(obj->kv, "elf.relro") : NULL
	};
	bool truncated = false;
	bool flags[] = {
		info->dbg_info & RZ_BIN_DBG_STRIPPED, code_hint(obj, &truncated), info->has_va,
		rz_bin_object_is_static(obj), info->dbg_info & RZ_BIN_DBG_LINENUMS,
		info->dbg_info & RZ_BIN_DBG_SYMS, info->has_canary, info->has_pie,
		info->dbg_info & RZ_BIN_DBG_RELOCS, info->has_nx
	};
	bool hints[] = { info->is_encrypted, info->is_signed, info->has_objc_arc, info->has_ptr_auth,
		info->has_fortify_source, info->has_retguard, info->has_nobtcfi };
	int metrics[] = {
		rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE),
		rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE),
		rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN)
	};
	RZ_STATIC_ASSERT(RZ_ARRAY_SIZE(values) == RZ_ARRAY_SIZE(text_keys));
	RZ_STATIC_ASSERT(RZ_ARRAY_SIZE(flags) == RZ_ARRAY_SIZE(flag_keys));
	RZ_STATIC_ASSERT(RZ_ARRAY_SIZE(hints) == RZ_ARRAY_SIZE(optional_flags));
	RZ_STATIC_ASSERT(RZ_ARRAY_SIZE(metrics) == RZ_ARRAY_SIZE(sizes));
	const char *missing[RZ_ARRAY_SIZE(values) + 1];
	size_t count = 0;
	pj_ko(j, "bin");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		const char *value = values[i];
		if (!value || !*value) {
			continue;
		}
		if (bounded(value)) {
			pj_ks(j, text_keys[i], value);
		} else {
			missing[count++] = text_keys[i];
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(flags); i++) {
		if (truncated && !strcmp(flag_keys[i], "havecode")) {
			missing[count++] = flag_keys[i];
		} else {
			pj_kb(j, flag_keys[i], flags[i]);
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(hints); i++) {
		if (hints[i]) {
			pj_kb(j, optional_flags[i], true);
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(metrics); i++) {
		if (metrics[i] > 0) {
			pj_ki(j, sizes[i], metrics[i]);
		}
	}
	if (info->bits > 0) {
		pj_ki(j, "bits", info->bits);
	}
	pj_kn(j, "baddr", obj->opts.baseaddr);
	pj_kn(j, "laddr", rz_bin_get_laddr(core->bin));
	pj_kn(j, "binsz", obj->size);
	pj_ks(j, "endian", info->big_endian ? "BE" : "LE");
	if (info->sanitizers) {
		pj_kn(j, "sanitizer_flags", info->sanitizers);
		pj_ka(j, "sanitizers");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(sanitizers); i++) {
			if (info->sanitizers & sanitizers[i].flag) {
				pj_s(j, sanitizers[i].name);
			}
		}
		pj_end(j);
	}
	if (info->rclass && !strcmp(info->rclass, "pe")) {
		pj_kb(j, "overlay", info->pe_overlay);
		if (info->pe_overlay && obj->kv) {
			pj_kn(j, "overlay_offset", sdb_num_get(obj->kv, "pe_overlay.offset"));
			pj_kn(j, "overlay_size", sdb_num_get(obj->kv, "pe_overlay.size"));
		}
	}
	pj_end(j);
	pj_ka(j, "omitted");
	for (size_t i = 0; i < count; i++) {
		pj_s(j, missing[i]);
	}
	pj_end(j);
	return count != 0;
}

/** Read a bounded snapshot of the active object, never the CLI's arbitrary JSON dictionary. */
RZ_IPI RZ_OWN char *rz_mcp_overview(RzMcp *mcp) {
	RzCore *core = mcp->core;
	RzBinObject *obj = core ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj || !obj->plugin || !bounded(obj->plugin->name)) {
		return NULL;
	}
	RzConfig *cfg = rz_core_get_config(core);
	const char *arch = rz_config_get_string(cfg, "asm.arch");
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	pj_ks(j, "provider", "rizin");
	pj_ks(j, "operation", "binary_overview");
	pj_kn(j, "generation", mcp->generation);
	pj_ks(j, "target_sha256", mcp->sha256);
	pj_kb(j, "static_analysis", true);
	pj_kb(j, "source_bytes_modified", false);
	pj_ka(j, "limitations");
	pj_s(j, limitations);
	pj_end(j);
	pj_ko(j, "result");
	pj_ko(j, "core");
	pj_kn(j, "size", rz_io_fd_size(core->io, mcp->source_fd));
	pj_ks(j, "format", obj->plugin->name);
	pj_kb(j, "iorw", false);
	pj_ks(j, "architecture", arch ? arch : "unknown");
	pj_kn(j, "bits", rz_config_get_integer(cfg, "asm.bits"));
	pj_kb(j, "big_endian", rz_config_get_bool(cfg, "cfg.bigendian"));
	rz_mcp_bases(j, core);
	pj_end(j);
	bool raw = !strcmp(obj->plugin->name, "any");
	bool partial = true;
	if (raw || !obj->info) {
		pj_ks(j, "status", "unsupported");
		pj_ks(j, "reason", raw ? "raw_without_header" : "loader_metadata_unavailable");
	} else {
		partial = loader_fields(j, core, obj);
		pj_ks(j, "status", partial ? "partial" : "ok");
		if (partial) {
			pj_ks(j, "reason", "metadata_fields_omitted");
		}
	}
	pj_end(j);
	pj_kb(j, "partial", partial);
	pj_end(j);
	if (rz_strbuf_length(&j->sb) > OVERVIEW_BYTES) {
		pj_free(j);
		return NULL;
	}
	return pj_drain(j);
}

static bool equal(const RzJson *obj, const char *key, const char *expected) {
	const char *s = json_string(obj, key);
	return s && expected && !strcmp(s, expected);
}

static bool number(const RzJson *v) {
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0;
}

static bool same_field(const RzJson *a, const RzJson *b, const char *key, RzJsonType type) {
	const RzJson *x = json_get(a, key), *y = json_get(b, key);
	return x && y && x->type == type && rz_json_eq(x, y);
}

static bool valid_core(const RzJson *core, const RzJson *state, const RzMcpSlot *slot) {
	const RzJson *config = json_get(state, "analysis_config");
	const RzJson *size = json_get(core, "size"), *rw = json_get(core, "iorw");
	return number(size) && size->num.u_value == slot->target_size && core->children.count == 9 &&
		rw && rw->type == RZ_JSON_BOOLEAN && !rw->num.u_value &&
		equal(core, "format", json_string(config, "loader")) &&
		equal(core, "architecture", json_string(config, "architecture")) &&
		same_field(core, config, "bits", RZ_JSON_INTEGER) &&
		same_field(core, config, "big_endian", RZ_JSON_BOOLEAN) &&
		same_field(core, state, "image_base", RZ_JSON_STRING) &&
		same_field(core, state, "analysis_base", RZ_JSON_STRING) &&
		equal(core, "default_space", "analysis");
}

/** Omitted fields form a strictly ordered subset and must be absent from the binary claims. */
static bool valid_omissions(const RzJson *omitted, const RzJson *bin, bool *no_code_hint) {
	size_t index = 0;
	for (const RzJson *v = omitted->children.first; v; v = v->next) {
		if (v->type != RZ_JSON_STRING || json_get(bin, v->str_value) || *no_code_hint) {
			return false;
		}
		if (!strcmp(v->str_value, "havecode")) {
			*no_code_hint = true;
			continue;
		}
		while (index < RZ_ARRAY_SIZE(text_keys) && strcmp(text_keys[index], v->str_value)) {
			index++;
		}
		if (index == RZ_ARRAY_SIZE(text_keys)) {
			return false;
		}
		index++;
	}
	return true;
}

static bool valid_bin(const RzJson *bin, const RzJson *omitted, const RzMcpSlot *slot) {
	const RzJson *base = json_get(bin, "baddr");
	bool no_code_hint = false;
	if (!number(base) || base->num.u_value != slot->analysis_base ||
		!number(json_get(bin, "laddr")) || !number(json_get(bin, "binsz")) ||
		(!equal(bin, "endian", "LE") && !equal(bin, "endian", "BE")) ||
		!valid_omissions(omitted, bin, &no_code_hint)) {
		return false;
	}
	size_t fields = 4;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(text_keys); i++) {
		if (json_get(bin, text_keys[i])) {
			if (!bounded(json_string(bin, text_keys[i]))) {
				return false;
			}
			fields++;
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(flag_keys); i++) {
		if (no_code_hint && !strcmp(flag_keys[i], "havecode")) {
			continue;
		}
		const RzJson *v = json_get(bin, flag_keys[i]);
		if (!v || v->type != RZ_JSON_BOOLEAN) {
			return false;
		}
		fields++;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(optional_flags); i++) {
		const RzJson *v = json_get(bin, optional_flags[i]);
		if (v) {
			if (v->type != RZ_JSON_BOOLEAN || !v->num.u_value) {
				return false;
			}
			fields++;
		}
	}
	for (size_t i = 0; i <= RZ_ARRAY_SIZE(sizes); i++) {
		const RzJson *v = json_get(bin, i < RZ_ARRAY_SIZE(sizes) ? sizes[i] : "bits");
		if (v) {
			if (!number(v) || !v->num.u_value || v->num.u_value > ST32_MAX) {
				return false;
			}
			fields++;
		}
	}
	const RzJson *san = json_get(bin, "sanitizer_flags");
	if (san) {
		if (!number(san) || !san->num.u_value || san->num.u_value > UT32_MAX) {
			return false;
		}
		const RzJson *list = json_get(bin, "sanitizers");
		if (!list || list->type != RZ_JSON_ARRAY) {
			return false;
		}
		const RzJson *v = list->children.first;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(sanitizers); i++) {
			if (!(san->num.u_value & sanitizers[i].flag)) {
				continue;
			}
			if (!v || v->type != RZ_JSON_STRING || strcmp(v->str_value, sanitizers[i].name)) {
				return false;
			}
			v = v->next;
		}
		if (v) {
			return false;
		}
		fields += 2;
	}
	if (equal(bin, "bintype", "pe")) {
		const RzJson *overlay = json_get(bin, "overlay");
		if (!overlay || overlay->type != RZ_JSON_BOOLEAN) {
			return false;
		}
		fields++;
		if (overlay->num.u_value) {
			const RzJson *off = json_get(bin, "overlay_offset"), *size = json_get(bin, "overlay_size");
			if (!number(off) || !number(size) || off->num.u_value > slot->target_size ||
				!size->num.u_value || size->num.u_value > slot->target_size - off->num.u_value) {
				return false;
			}
			fields += 2;
		}
	}
	return fields == bin->children.count;
}

/** Bind the overview to the current committed configuration. Do not open the target in the supervisor. */
RZ_IPI bool rz_mcp_valid_overview(const RzJson *payload, const RzMcpSlot *slot, size_t bytes) {
	const RzJson *body = json_get(payload, "result"), *core = json_get(body, "core");
	const RzJson *notes = json_get(payload, "limitations");
	const RzJson *note = notes->children.first;
	if (bytes > OVERVIEW_BYTES || payload->children.count != 9 || !equal(payload, "provider", "rizin") ||
		!equal(payload, "operation", "binary_overview") || !equal(payload, "target_sha256", slot->target_id) ||
		json_get(payload, "generation")->num.u_value != slot->generation ||
		!json_get(payload, "static_analysis")->num.u_value || json_get(payload, "source_bytes_modified")->num.u_value ||
		notes->children.count != 1 || !note || note->type != RZ_JSON_STRING || strcmp(note->str_value, limitations)) {
		return false;
	}
	char *copy = rz_str_dup(slot->session);
	RzJson *state = copy ? rz_json_parse(copy) : NULL;
	bool valid = state && valid_core(core, state, slot);
	rz_json_free(state);
	free(copy);
	if (!valid) {
		return false;
	}
	bool partial = json_get(payload, "partial")->num.u_value;
	bool raw = equal(core, "format", "any");
	if (equal(body, "status", "unsupported")) {
		return partial && body->children.count == 3 &&
			equal(body, "reason", raw ? "raw_without_header" : "loader_metadata_unavailable");
	}
	const RzJson *omitted = json_get(body, "omitted");
	return !raw && omitted && omitted->type == RZ_JSON_ARRAY && !!omitted->children.count == partial &&
		body->children.count == (partial ? 5 : 4) && equal(body, "status", partial ? "partial" : "ok") &&
		(!partial || equal(body, "reason", "metadata_fields_omitted")) &&
		valid_bin(json_get(body, "bin"), omitted, slot);
}
