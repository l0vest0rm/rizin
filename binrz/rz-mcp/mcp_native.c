// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_endian.h>
#include <limits.h>

typedef struct {
	RzMcp *mcp;
	RzBinObject *obj;
	FILE *file;
	ut64 image, analysis, size;
	const char *space;
	bool compact;
	bool compare, incomplete, arm64;
	void *llvm;
	const char *llvm_failure;
} Target;

typedef struct {
	ut64 va, rva, analysis, offset, available;
	const char *segment;
	int permissions;
	bool overlapping;
} Location;

static void hex_key(PJ *j, const char *key, ut64 n) {
	char text[19];
	snprintf(text, sizeof(text), "0x%" PFMT64x, n);
	pj_ks(j, key, text);
}

/** Patched virtual files are slice-relative; public file offsets refer to the container. */
RZ_IPI ut64 rz_mcp_map_offset(const RzBinObject *obj, const RzBinMap *map) {
	if (map->vfile_name && !strcmp(map->vfile_name, "patched")) {
		return map->paddr > UT64_MAX - obj->boffset ? UT64_MAX : map->paddr + obj->boffset;
	}
	return map->paddr;
}

RZ_IPI void rz_mcp_bases(PJ *j, RzCore *core) {
	RzBinObject *o = rz_bin_cur_object(core->bin);
	if (o) {
		hex_key(j, "image_base", o->opts.baseaddr - o->baddr_shift);
		hex_key(j, "analysis_base", o->opts.baseaddr);
		pj_ks(j, "default_space", "analysis");
	}
}

RZ_IPI bool rz_mcp_parse_hex(const char *s, ut64 *n) {
	if (!s) {
		return false;
	}
	if (!strncmp(s, "0x", 2) || !strncmp(s, "0X", 2)) {
		s += 2;
	}
	if (!*s || strlen(s) > 16 || s[strspn(s, "0123456789abcdefABCDEF")]) {
		return false;
	}
	*n = strtoull(s, NULL, 16);
	return true;
}

static void address_key(char key[160], const RzMcp *mcp, size_t index) {
	snprintf(key, 160, "%s:address:%zu", mcp->analysis_id, index);
}

/** Resolve only issued keys in the current revision; numeric inputs remain explicit coordinates. */
RZ_IPI const char *rz_mcp_address(const RzMcp *mcp, const char *text, const char *space, ut64 *value) {
	if (rz_mcp_parse_hex(text, value)) {
		return NULL;
	}
	if (!text || !strchr(text, ':')) {
		return "invalid_address";
	}
	const char *suffix = strrchr(text, ':') + 1;
	if (*suffix && strlen(suffix) <= 4) {
		size_t index = strtoul(suffix, NULL, 10);
		char key[160];
		address_key(key, mcp, index);
		if (index < mcp->address_count && !strcmp(text, key)) {
			if (space && strcmp(space, "analysis")) {
				return "address_space_conflict";
			}
			*value = mcp->addresses[index];
			return NULL;
		}
	}
	return "stale_address_id";
}

static void publish_address(PJ *j, RzMcp *mcp, ut64 address) {
	size_t index = 0;
	while (index < mcp->address_count && mcp->addresses[index] != address) {
		index++;
	}
	if (index >= RZ_ARRAY_SIZE(mcp->addresses)) {
		pj_knull(j, "address_id");
		pj_ks(j, "address_id_reason", "address_capacity");
		return;
	}
	if (index == mcp->address_count) {
		mcp->addresses[mcp->address_count++] = address;
	}
	char key[160];
	address_key(key, mcp, index);
	pj_ks(j, "address_id", key);
}

static ut64 number(const RzJson *args, const char *key, ut64 fallback) {
	const RzJson *v = json_get(args, key);
	return v ? v->num.u_value : fallback;
}

// Compare in the caller's space. Never silently reinterpret a failed VA as an offset.
// Unbacked zero-fill and virtual files must not become synthetic instruction bytes.
static const char *locate(Target *t, ut64 input, Location *loc) {
	bool physical = !strcmp(t->space, "file_offset");
	ut64 base = !strcmp(t->space, "va") ? t->image : !strcmp(t->space, "analysis") ? t->analysis
										       : 0;
	if (!physical && input < base) {
		return "unmapped_address";
	}
	ut64 rva = physical ? 0 : input - base;
	if (!physical && rva > UT64_MAX - t->image) {
		return "address_overflow";
	}
	ut64 value = physical ? input : t->image + rva;
	RzBinMap *match = NULL;
	bool overlapping = false;
	ut64 delta = 0;
	void **it;
	// The dummy loader has no segment table. Only this loader has a flat mapping.
	if (t->obj->plugin && !strcmp(t->obj->plugin->name, "any")) {
		if (physical) {
			rva = input;
		}
		if (rva >= t->size) {
			return "unmapped_address";
		}
		if (rva > UT64_MAX - t->image || rva > UT64_MAX - t->analysis) {
			return "address_overflow";
		}
		*loc = (Location){ t->image + rva, rva, t->analysis + rva, rva, t->size - rva, "raw", 0, false };
		return NULL;
	}
	if (!t->obj->maps) {
		return "missing_maps";
	}
	rz_pvector_foreach (t->obj->maps, it) {
		RzBinMap *m = *it;
		// A patched overlay has source offsets, a synthetic relocation map does not.
		if (m->vfile_name && strcmp(m->vfile_name, "patched")) {
			continue;
		}
		ut64 paddr = rz_mcp_map_offset(t->obj, m);
		ut64 start = physical ? paddr : m->vaddr;
		if (value < start || value - start >= (physical ? m->psize : m->vsize)) {
			continue;
		}
		ut64 d = value - start;
		if (d >= m->psize || d >= m->vsize) {
			return "not_file_backed";
		}
		if (d > UT64_MAX - paddr || d > UT64_MAX - m->vaddr) {
			return "address_overflow";
		}
		if (match && (rz_mcp_map_offset(t->obj, match) + delta != paddr + d || match->vaddr + delta != m->vaddr + d)) {
			return "ambiguous_mapping";
		}
		overlapping |= match != NULL;
		match = m;
		delta = d;
	}
	if (!match) {
		return "unmapped_address";
	}
	if (match->vaddr + delta < t->image) {
		return "unmapped_address";
	}
	rva = match->vaddr + delta - t->image;
	if (rva > UT64_MAX - t->analysis) {
		return "address_overflow";
	}
	ut64 off = rz_mcp_map_offset(t->obj, match) + delta;
	if (off >= t->size) {
		return "not_file_backed";
	}
	*loc = (Location){ match->vaddr + delta, rva, t->analysis + rva, off,
		RZ_MIN(t->size - off, RZ_MIN(match->psize, match->vsize) - delta), match->name, match->perm, overlapping };
	return NULL;
}

/** Bound a metadata read by the verified file, loader map and containing section. */
RZ_IPI bool rz_mcp_image_span(RzMcp *mcp, ut64 size, ut64 va, ut64 *off, ut64 *span) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	if (!obj || !obj->sections || mcp->raw) {
		return false;
	}
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.size = size,
		.analysis = obj->opts.baseaddr,
		.image = obj->opts.baseaddr - obj->baddr_shift,
		.space = "va",
	};
	Location loc;
	if (locate(&t, va, &loc) || loc.overlapping || !(loc.permissions & RZ_PERM_R)) {
		return false;
	}
	RzBinSection *s = rz_bin_get_section_at(obj, loc.analysis, true);
	if (!s || va < s->vaddr || va - s->vaddr >= s->size) {
		return false;
	}
	*off = loc.offset;
	*span = RZ_MIN(loc.available, s->size - (va - s->vaddr));
	return true;
}

/** Validate a constant code address in its original coordinate system. */
RZ_IPI const char *rz_mcp_code_address(RzMcp *mcp, ut64 value, bool image_va, ut64 *target) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	if (!obj || mcp->raw) {
		return "missing_maps";
	}
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.size = rz_io_fd_size(mcp->core->io, mcp->source_fd),
		.analysis = obj->opts.baseaddr,
		.image = obj->opts.baseaddr - obj->baddr_shift,
		.space = image_va ? "va" : "analysis",
	};
	Location dest;
	const char *error = locate(&t, value, &dest);
	if (error) {
		return error;
	}
	if (dest.overlapping || dest.analysis == UT64_MAX) {
		return "ambiguous_mapping";
	}
	if (!(dest.permissions & RZ_PERM_X)) {
		return "non_executable_target";
	}
	*target = dest.analysis;
	return NULL;
}

/** Resolve only unprefixed x86 near transfers with a fixed memory operand.
 * The pointer in the file is an image VA even when analysis uses a different base.
 */
RZ_IPI const char *rz_mcp_static_pointer(RzMcp *mcp, const RzAnalysisOp *op, RzMcpStaticPointer *out) {
	RzCore *core = mcp->core;
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const char *arch = rz_config_get_string(core->config, "asm.arch");
	ut64 bits = rz_config_get_integer(core->config, "asm.bits");
	if (!obj || !arch || strcmp(arch, "x86") || (bits != 32 && bits != 64) ||
		op->size != 6 || op->ptr == UT64_MAX || op->ireg || mcp->raw) {
		return "indirect_operand";
	}
	ut8 bytes[8];
	if (rz_io_nread_at(core->io, op->addr, bytes, 6) != 6 || bytes[0] != 0xff ||
		(bytes[1] != 0x15 && bytes[1] != 0x25)) {
		return "indirect_operand";
	}
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.size = rz_io_fd_size(core->io, mcp->source_fd),
		.analysis = obj->opts.baseaddr,
		.image = obj->opts.baseaddr - obj->baddr_shift,
		.space = bits == 64 ? "analysis" : "va",
	};
	Location slot;
	ut64 operand = bits == 64 ? op->ptr : rz_read_le32(bytes + 2);
	const char *error = locate(&t, operand, &slot);
	if (error) {
		return error;
	}
	out->slot = slot.analysis;
	unsigned width = bits / 8;
	if (slot.overlapping) {
		return "ambiguous_mapping";
	}
	if (slot.available < width || slot.analysis > UT64_MAX - width || slot.va > UT64_MAX - width) {
		return "truncated_slot";
	}
	if ((slot.permissions & RZ_PERM_W) || !(slot.permissions & RZ_PERM_R)) {
		return "slot_not_readonly";
	}
	for (unsigned i = 1; i < width; i++) {
		Location byte;
		t.space = "analysis";
		if (locate(&t, slot.analysis + i, &byte) || byte.overlapping ||
			byte.offset != slot.offset + i || byte.permissions != slot.permissions) {
			return "ambiguous_mapping";
		}
	}
	if (obj->relocs && (rz_bin_reloc_storage_get_reloc_in(obj->relocs, slot.analysis, width) ||
		rz_bin_reloc_storage_get_reloc_in(obj->relocs, slot.va, width))) {
		return "relocated_slot";
	}
	ut8 mapped[8];
	if (rz_io_fd_read_at(core->io, mcp->source_fd, slot.offset, bytes, width) != (int)width ||
		rz_io_nread_at(core->io, slot.analysis, mapped, width) != (int)width ||
		memcmp(mapped, bytes, width)) {
		return "slot_bytes_unverified";
	}
	out->width = width;
	out->file_offset = slot.offset;
	out->pointer = rz_read_ble(bytes, false, bits);
	if (!out->pointer) {
		return "null_pointer";
	}
	return rz_mcp_code_address(mcp, out->pointer, true, &out->target);
}

static void location(PJ *j, Target *t, const Location *loc, bool detail) {
	hex_key(j, "va", loc->va);
	hex_key(j, "rva", loc->rva);
	hex_key(j, "analysis_address", loc->analysis);
	publish_address(j, t->mcp, loc->analysis);
	hex_key(j, "file_offset", loc->offset);
	pj_kb(j, "mapped", true);
	if (loc->segment) {
		pj_ks(j, "segment", loc->segment);
	}
	RzBinSection *s = t->obj->sections ? rz_bin_get_section_at(t->obj, loc->analysis, true) : NULL;
	if (s && s->name) {
		pj_ks(j, "section", s->name);
	}
	if (!detail) {
		return;
	}
	RzBinSymbol *symbol = t->obj->symbols ? rz_bin_object_get_symbol_at(t->obj, loc->va, true) : NULL;
	if (symbol && symbol->name) {
		pj_ks(j, "symbol", symbol->name);
	} else {
		pj_knull(j, "symbol");
	}
	RzAnalysisFunction *f = rz_analysis_first_function_in(t->mcp->core->analysis, loc->analysis);
	if (f && f->name) {
		pj_ks(j, "function", f->name);
		hex_key(j, "function_address", f->addr);
	} else {
		pj_knull(j, "function");
	}
}

/** Project loader symbols only where the native address resolver confirms file backing. */
RZ_IPI void rz_mcp_symbol_location(PJ *j, RzMcp *mcp, const RzBinSymbol *symbol) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.size = rz_io_fd_size(mcp->core->io, mcp->source_fd),
		.analysis = obj->opts.baseaddr,
		.image = obj->opts.baseaddr - obj->baddr_shift,
		.space = "va",
	};
	Location loc;
	const char *error = symbol->is_imported ? "imported_symbol" : symbol->vaddr == UT64_MAX ? "missing_va" : locate(&t, symbol->vaddr, &loc);
	if (!error && symbol->paddr != UT64_MAX && symbol->paddr != loc.offset) {
		error = "symbol_offset_mismatch";
	}
	if (error) {
		pj_kb(j, "mapped", false);
		pj_ks(j, "mapping_reason", error);
	} else {
		location(j, &t, &loc, false);
	}
}

/** Navigation actions contain only typed arguments valid for the issuing revision. */
static void navigate(PJ *j, const RzMcp *mcp, ut64 addr, bool function) {
	pj_ko(j, "next");
	pj_ks(j, "tool", function ? "analyze_function" : "resolve_address");
	pj_ko(j, "arguments");
	pj_ks(j, "analysis_id", mcp->analysis_id);
	hex_key(j, function ? "function" : "address", addr);
	pj_end(j);
	pj_end(j);
}

static bool nav_text(PJ *j, const char *key, const char *value, bool indexed) {
	pj_ko(j, key);
	if (value && *value && strlen(value) <= 1024) {
		pj_ks(j, "status", "ok");
		pj_ks(j, "value", value);
	} else if (value && *value) {
		pj_ks(j, "status", "partial");
		pj_ks(j, "reason", "text_budget");
		pj_kn(j, "bytes", strlen(value));
	} else {
		pj_ks(j, "status", indexed ? "no_match" : "unavailable");
		pj_ks(j, "reason", indexed ? "no_exact_entry" : "index_unavailable");
	}
	pj_end(j);
	return value && *value ? strlen(value) <= 1024 : indexed;
}

static void nav_function(PJ *j, RzMcp *mcp, const char *key, RzAnalysisFunction *f, bool analyzed) {
	pj_ko(j, key);
	if (f) {
		pj_ks(j, "status", "ok");
		pj_kn(j, "address", f->addr);
		if (f->name && strlen(f->name) <= 256) {
			pj_ks(j, "name", f->name);
		}
		navigate(j, mcp, f->addr, true);
	} else {
		pj_ks(j, "status", analyzed ? "no_match" : "unavailable");
		pj_ks(j, "reason", analyzed ? "no_indexed_function" : "analysis_required");
	}
	pj_end(j);
}

static bool nav_refs(PJ *j, const Target *target, ut64 addr, bool incoming, bool analyzed) {
	Target t = *target;
	t.space = "analysis";
	RzMcp *mcp = t.mcp;
	pj_ko(j, incoming ? "incoming" : "outgoing");
	if (!analyzed) {
		pj_ks(j, "status", "unavailable");
		pj_ks(j, "reason", "analysis_required");
		pj_end(j);
		return false;
	}
	const RzAnalysisXRef *rows[16];
	size_t count;
	if (!rz_mcp_reference_page(mcp->core->analysis, addr, incoming, 0, RZ_ARRAY_SIZE(rows), rows, &count)) {
		pj_ks(j, "status", "unavailable");
		pj_ks(j, "reason", "reference_index_unavailable");
		pj_end(j);
		return false;
	}
	bool more = count > RZ_ARRAY_SIZE(rows);
	pj_ks(j, "status", more ? "partial" : count ? "ok"
						    : "no_match");
	pj_kn(j, "total", count);
	if (more) {
		pj_ks(j, "reason", "reference_limit");
		if (incoming) {
			pj_ko(j, "next");
			pj_ks(j, "tool", "procedure_references");
			pj_ko(j, "arguments");
			pj_ks(j, "analysis_id", mcp->analysis_id);
			hex_key(j, "procedure", addr);
			pj_kn(j, "offset", RZ_ARRAY_SIZE(rows));
			pj_end(j);
			pj_end(j);
		}
	} else if (!count) {
		pj_ks(j, "reason", "no_indexed_reference");
	}
	pj_ka(j, "items");
	for (size_t i = 0; i < count && i < RZ_ARRAY_SIZE(rows); i++) {
		const RzAnalysisXRef *ref = rows[i];
		ut64 other = incoming ? ref->from : ref->to;
		const char *type = rz_analysis_xrefs_type_tostring(ref->type);
		pj_o(j);
		pj_kn(j, "address", other);
		pj_ks(j, "kind", type ? type : "unknown");
		Location resolved;
		const char *error = locate(&t, other, &resolved);
		if (error) {
			pj_ks(j, "reason", error);
		} else {
			navigate(j, mcp, other, false);
		}
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	return !more;
}

static bool navigation(PJ *j, Target *t, const Location *loc) {
	RzMcp *mcp = t->mcp;
	RzAnalysis *analysis = mcp->core->analysis;
	bool analyzed = strcmp(mcp->profile, "none") != 0;
	RzAnalysisFunction *current = analyzed ? rz_analysis_first_function_in(analysis, loc->analysis) : NULL;
	RzAnalysisFunction *prev = NULL, *next = NULL;
	if (analyzed) {
		ut64 pivot = current ? current->addr : loc->analysis;
		RzListIter *it;
		RzAnalysisFunction *f;
		rz_list_foreach (rz_analysis_function_list(analysis), it, f) {
			if (f->addr < pivot && (!prev || prev->addr < f->addr)) {
				prev = f;
			} else if (f->addr > pivot && (!next || next->addr > f->addr)) {
				next = f;
			}
		}
	}
	RzBinSymbol *symbol = t->obj->symbols ? rz_bin_object_get_symbol_at(t->obj, loc->va, true) : NULL;
	RzBinString *str = rz_bin_object_get_string_at(t->obj, loc->va, true);
	const char *import = rz_mcp_import_at(mcp->core, loc->analysis);
	pj_ko(j, "navigation");
	pj_ks(j, "basis", "derived");
	pj_ko(j, "value");
	pj_ko(j, "location");
	location(j, t, loc, false);
	pj_end(j);
	bool complete = nav_text(j, "symbol", symbol ? symbol->name : NULL, t->obj->symbols != NULL);
	complete &= nav_text(j, "string", str ? str->string : NULL, t->obj->strings != NULL);
	complete &= nav_text(j, "import", import, t->obj->imports || t->obj->relocs);
	nav_function(j, mcp, "containing", current, analyzed);
	nav_function(j, mcp, "previous", prev, analyzed);
	nav_function(j, mcp, "next_function", next, analyzed);
	complete &= nav_refs(j, t, loc->analysis, true, analyzed);
	complete &= nav_refs(j, t, loc->analysis, false, analyzed);
	pj_end(j);
	pj_ks(j, "status", complete ? "ok" : "partial");
	pj_ks(j, "limitations", "Exact indexed addresses; adjacent functions by entry address, not call order. Actions require the original live revision.");
	pj_end(j);
	return complete;
}

RZ_IPI bool rz_mcp_navigation(PJ *j, RzMcp *mcp, ut64 addr) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.size = rz_io_fd_size(mcp->core->io, mcp->source_fd),
		.analysis = obj->opts.baseaddr,
		.image = obj->opts.baseaddr - obj->baddr_shift,
		.space = "analysis",
	};
	Location loc;
	const char *error = locate(&t, addr, &loc);
	if (error) {
		pj_ko(j, "navigation");
		pj_ks(j, "status", "unavailable");
		pj_ks(j, "basis", "unknown");
		pj_ks(j, "reason", error);
		pj_end(j);
		return false;
	}
	return navigation(j, &t, &loc);
}

static const char *read_exact(Target *t, const Location *loc, ut8 *data, size_t n) {
	if (n > loc->available) {
		return "range_not_file_backed";
	}
	if (loc->offset > LONG_MAX || fseek(t->file, (long)loc->offset, SEEK_SET) ||
		fread(data, 1, n, t->file) != n) {
		return "read_failed";
	}
	return NULL;
}

static void error_code(PJ *j, const char *code) {
	pj_ko(j, "error");
	pj_ks(j, "code", code);
	const char *message = "Check the address space and mapped byte range.";
	if (!strcmp(code, "stale_address_id")) {
		message = "Resolve a new address_id with resolve_address in the current analysis.";
	} else if (!strcmp(code, "address_space_conflict")) {
		message = "Use analysis space with an address_id.";
	} else if (!strcmp(code, "decoder_unavailable")) {
		message = "Check capability_status.llvm or choose decoder=rizin.";
	} else if (!strcmp(code, "decode_failed")) {
		message = "No valid instruction here. Verify architecture, alignment and instruction boundary.";
	} else if (!strcmp(code, "decoder_bytes_mismatch")) {
		message = "Decoder bytes differ from source bytes. Check relocation overlays.";
	} else if (!strcmp(code, "partial_instruction")) {
		message = "The exclusive end address splits an instruction.";
	} else if (!strcmp(code, "instruction_limit")) {
		message = "Split the range into at most 256 instructions per call.";
	} else if (!strcmp(code, "invalid_table")) {
		message = "Relative signed or scaled entries need an explicit base.";
	} else if (!strcmp(code, "read_failed")) {
		message = "Could not read the requested file bytes.";
	}
	pj_ks(j, "message", message);
	pj_end(j);
}

// A flat raw file has no loader-created virtual IO map at its custom base.
// Decode from the checked source window rather than seeking to a padded address.
static const char *raw_instruction(PJ *j, Target *t, const Location *loc, ut64 *step) {
	ut8 data[256] = { 0 };
	size_t n = RZ_MIN(sizeof(data), loc->available);
	const char *err = read_exact(t, loc, data, n);
	if (err) {
		return err;
	}
	RzAsm *assembler = t->mcp->core->rasm;
	ut64 previous = rz_asm_get_pc(assembler);
	rz_asm_set_pc(assembler, loc->analysis);
	RzAsmOp op = { 0 };
	int ret = rz_asm_disassemble(assembler, &op, data, n);
	rz_asm_set_pc(assembler, previous);
	const char *opcode = rz_asm_op_get_asm(&op);
	if (ret <= 0 || op.size <= 0 || (size_t)op.size > n || !opcode || !*opcode ||
		!strcmp(opcode, "invalid") || !strcmp(opcode, "unaligned")) {
		err = "decode_failed";
	} else {
		char *hex = rz_hex_bin2strdup(data, op.size);
		if (hex) {
			pj_ks(j, "bytes", hex);
			pj_ks(j, "opcode", opcode);
			pj_ks(j, "disasm", opcode);
			pj_kn(j, "addr", loc->analysis);
			pj_kn(j, "size", op.size);
			*step = op.size;
			free(hex);
		} else {
			err = "read_failed";
		}
	}
	rz_asm_op_fini(&op);
	return err;
}

// Preserve aoj fields, but never trust its fill bytes or accept a partial instruction.
static const char *rizin_instruction(PJ *j, Target *t, const Location *loc, ut64 *step) {
	if (t->obj->plugin && !strcmp(t->obj->plugin->name, "any")) {
		return raw_instruction(j, t, loc, step);
	}
	char cmd[64];
	snprintf(cmd, sizeof(cmd), "aoj @ 0x%" PFMT64x, loc->analysis);
	char *text = core_cmd_silent(t->mcp->core, cmd);
	RzJson *array = text ? rz_json_parse(text) : NULL;
	const RzJson *op = array && array->type == RZ_JSON_ARRAY ? array->children.first : NULL;
	const char *opcode = json_string(op, "opcode");
	const char *hex = json_string(op, "bytes");
	ut64 n = number(op, "size", 0);
	const char *err = "decode_failed";
	ut8 data[256];
	if (!opcode || !*opcode || !strcmp(opcode, "invalid") || !strcmp(opcode, "illegal") ||
		!strcmp(opcode, "unaligned") || number(op, "addr", UT64_MAX) != loc->analysis ||
		!hex || !n || n > sizeof(data) || strlen(hex) != 2 * n) {
		goto done;
	}
	err = read_exact(t, loc, data, n);
	if (err) {
		goto done;
	}
	char *actual = rz_hex_bin2strdup(data, n);
	if (!actual || strcasecmp(actual, hex)) {
		err = "decoder_bytes_mismatch";
	}
	free(actual);
	if (err) {
		goto done;
	}
	*step = n;
	for (const RzJson *v = op->children.first; v; v = v->next) {
		if (t->compact && strcmp(v->key, "addr") && strcmp(v->key, "opcode") && strcmp(v->key, "bytes") &&
			strcmp(v->key, "size") && strcmp(v->key, "jump") && strcmp(v->key, "fail")) {
			continue;
		}
		pj_k(j, v->key);
		rz_json_to_pj(v, j, false);
	}
done:
	rz_json_free(array);
	free(text);
	return err;
}

/** Common instruction contract, independent of provider-specific IR and formatting. */
typedef struct {
	const char *error;
	const char *opcode;
	const char *hex;
	ut64 size;
} Decoded;

static void decoded(PJ *j, const Decoded *op, const char *provider) {
	pj_ko(j, provider);
	if (op->error) {
		pj_ks(j, "status", !strcmp(op->error, "decode_failed") ? "failed" : "unavailable");
		pj_ks(j, "reason", op->error);
	} else {
		pj_ks(j, "status", "ok");
		pj_ks(j, "opcode", op->opcode);
		pj_ks(j, "bytes", op->hex);
		pj_kn(j, "size", op->size);
	}
	pj_end(j);
}

/** Decode the same verified address independently. Never use a disassembler's width as the other's input length. */
static const char *instruction(PJ *j, Target *t, const Location *loc, ut64 *step) {
	if (!t->compare && !t->llvm) {
		pj_ks(j, "decoder", "rizin");
		return rizin_instruction(j, t, loc, step);
	}
	ut8 data[16];
	size_t len = RZ_MIN(t->arm64 ? 4 : 15, loc->available);
	const char *err = read_exact(t, loc, data, len);
	if (err) {
		return err;
	}
	char text[512];
	Decoded llvm = { .error = t->llvm_failure };
	char *hex = NULL;
	if (t->llvm && t->arm64 && (loc->analysis % 4 || len < 4)) {
		llvm.error = "decode_failed";
	} else if (t->llvm) {
		llvm.size = rz_mcp_llvm_decode(t->llvm, data, len, loc->analysis, text, sizeof(text));
		if (!llvm.size) {
			llvm.error = "decode_failed";
		} else {
			llvm.opcode = text;
			llvm.hex = hex = rz_hex_bin2strdup(data, llvm.size);
			if (!hex) {
				return "resource_limit";
			}
		}
	}
	Decoded rz = { .error = "not_requested" };
	char *raw = NULL;
	RzJson *value = NULL;
	if (t->compare) {
		PJ *tmp = pj_new();
		if (!tmp) {
			free(hex);
			return "resource_limit";
		}
		pj_o(tmp);
		rz.error = rizin_instruction(tmp, t, loc, &rz.size);
		pj_end(tmp);
		raw = pj_drain(tmp);
		value = raw ? rz_json_parse(raw) : NULL;
		rz.opcode = json_string(value, "opcode");
		rz.hex = json_string(value, "bytes");
		if (!rz.error && (!rz.opcode || !rz.hex || strlen(rz.hex) != 2 * rz.size)) {
			rz.error = "invalid_provider_result";
		}
		if (!rz.error && !llvm.error && strncasecmp(rz.hex, llvm.hex, 2 * RZ_MIN(rz.size, llvm.size))) {
			err = "decoder_bytes_mismatch";
			goto done;
		}
		pj_ko(j, "decodings");
		decoded(j, &rz, "rizin");
		decoded(j, &llvm, "llvm");
		pj_end(j);
		if (rz.error || llvm.error) {
			pj_ks(j, "comparison", rz.error && llvm.error ? "unavailable" : "single_provider");
			t->incomplete = true;
		} else if (rz.size != llvm.size) {
			pj_ks(j, "comparison", "size_conflict");
			t->incomplete = true;
		} else {
			pj_ks(j, "comparison", strcmp(rz.opcode, llvm.opcode) ? "spelling_differs" : "same_text");
		}
	}
	const Decoded *selected = !rz.error ? &rz : &llvm;
	err = t->compare && rz.error && llvm.error ? rz.error : selected->error;
	if (!err) {
		*step = selected->size;
		pj_ks(j, "decoder", selected == &rz ? "rizin" : "llvm");
		pj_kn(j, "addr", loc->analysis);
		pj_ks(j, "bytes", selected->hex);
		pj_ks(j, "opcode", selected->opcode);
		pj_ks(j, "disasm", selected->opcode);
		pj_kn(j, "size", *step);
	}
done:
	rz_json_free(value);
	free(raw);
	free(hex);
	return err;
}

static const char *batch(PJ *j, Target *t, const RzJson *args, bool *failed) {
	const RzJson *list = json_get(args, "addresses");
	size_t errors = 0;
	pj_o(j);
	pj_ka(j, "items");
	for (const RzJson *a = list->children.first; a; a = a->next) {
		ut64 input, step;
		Location loc;
		const char *err = rz_mcp_address(t->mcp, a->str_value, t->space, &input);
		if (!err) {
			err = locate(t, input, &loc);
		}
		pj_o(j);
		pj_ks(j, "input", a->str_value);
		if (!err) {
			location(j, t, &loc, false);
			err = instruction(j, t, &loc, &step);
		}
		if (err) {
			error_code(j, err);
			errors++;
		}
		pj_end(j);
	}
	pj_end(j);
	pj_kn(j, "errors", errors);
	pj_end(j);
	pj_kb(j, "partial", errors != 0 || t->incomplete);
	*failed = errors == list->children.count;
	return NULL;
}

static const char *disassemble(PJ *j, Target *t, const RzJson *args, ut64 start) {
	ut64 end = 0, count = number(args, "count", json_get(args, "end") ? 256 : 1);
	const char *stop = json_string(args, "end");
	if (stop && (!rz_mcp_parse_hex(stop, &end) || end <= start)) {
		return "invalid_range";
	}
	pj_a(j);
	for (ut64 i = 0; i < count; i++) {
		Location loc;
		const char *err = locate(t, start, &loc);
		if (err) {
			return err;
		}
		pj_o(j);
		location(j, t, &loc, false);
		ut64 step = 0;
		err = instruction(j, t, &loc, &step);
		if (err) {
			return err;
		}
		pj_end(j);
		if (step > UT64_MAX - start) {
			return "address_overflow";
		}
		start += step;
		if (stop && start >= end) {
			if (start != end) {
				return "partial_instruction";
			}
			break;
		}
	}
	pj_end(j);
	return stop && start != end ? "instruction_limit" : NULL;
}

static const char *jump_table(PJ *j, Target *t, const Location *loc, const RzJson *args, bool *failed) {
	ut64 count = number(args, "count", 0), width = number(args, "width", 0);
	ut64 base = 0, scale = number(args, "scale", 1);
	const char *relative = json_string(args, "base");
	const char *endian = json_string(args, "endian");
	bool big = endian ? !strcmp(endian, "big") : rz_config_get_bool(t->mcp->core->config, "cfg.bigendian");
	bool sign = number(args, "signed", 0);
	if ((width != 1 && width != 2 && width != 4 && width != 8) ||
		(relative && !rz_mcp_parse_hex(relative, &base)) || (!relative && (sign || scale != 1))) {
		return "invalid_table";
	}
	ut8 bytes[256 * 8];
	if (!count || count > 256) {
		return "invalid_table";
	}
	const char *err = read_exact(t, loc, bytes, count * width);
	if (err) {
		return err;
	}
	ut64 errors = 0;
	pj_a(j);
	for (ut64 i = 0; i < count; i++) {
		ut64 v = rz_read_ble(bytes + i * width, big, width * 8);
		bool neg = sign && (v & (1ULL << (width * 8 - 1)));
		ut64 magnitude = neg ? ((~v & (UT64_MAX >> (64 - width * 8))) + 1) : v;
		pj_o(j);
		pj_kn(j, "index", i);
		hex_key(j, "entry", v);
		hex_key(j, "entry_file_offset", loc->offset + i * width);
		pj_ks(j, "source", relative ? "relative_table" : "absolute_table");
		if (magnitude > (neg ? base : UT64_MAX - base) / scale) {
			if (count == 1) {
				return "address_overflow";
			}
			err = "address_overflow";
			pj_knull(j, "target");
		} else {
			ut64 dest = neg ? base - magnitude * scale : base + magnitude * scale;
			Location target;
			hex_key(j, "target", dest);
			err = locate(t, dest, &target);
			if (!err) {
				location(j, t, &target, false);
			}
		}
		pj_ks(j, "confidence", err ? "unknown" : "derived");
		if (err) {
			error_code(j, err);
			errors++;
		}
		pj_end(j);
	}
	pj_end(j);
	pj_kn(j, "errors", errors);
	pj_ko(j, "location");
	location(j, t, loc, false);
	pj_end(j);
	pj_kb(j, "partial", errors != 0);
	*failed = errors == count;
	return NULL;
}

RZ_IPI char *rz_mcp_native(RzMcp *mcp, const char *name, const RzJson *args, FILE *file, bool *failed) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	const char *space = json_string(args, "space");
	Target t = {
		.mcp = mcp,
		.obj = obj,
		.file = file,
		.space = space ? space : "analysis",
		.compact = !strcmp(name, "inspect_addresses") || !strcmp(name, "disassemble_range"),
	};
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	const char *err = NULL;
	if (!obj || fseek(file, 0, SEEK_END) || ftell(file) < 0) {
		err = "read_failed";
		goto done;
	}
	const char *decoder = rz_mcp_decoder_request(name, args);
	if (decoder && strcmp(decoder, "rizin")) {
		t.compare = !strcmp(decoder, "compare");
		t.llvm_failure = rz_mcp_llvm_open(mcp->core, &t.llvm);
		const char *arch = rz_config_get_string(rz_core_get_config(mcp->core), "asm.arch");
		t.arm64 = arch && !strcmp(arch, "arm");
		if (!t.compare && t.llvm_failure) {
			err = "decoder_unavailable";
			goto done;
		}
	}
	t.size = ftell(file);
	t.analysis = obj->opts.baseaddr;
	t.image = t.analysis - obj->baddr_shift;
	pj_o(j);
	pj_ks(j, "provider", !t.llvm ? "rizin" : t.compare ? "rizin+llvm" : "llvm");
	if (decoder) {
		pj_ks(j, "mapping_provider", "rizin");
		pj_ks(j, "decoder_request", decoder);
	}
	pj_ks(j, "operation", name);
	pj_ks(j, "provenance", "Loader maps and verified source bytes");
	pj_ka(j, "limitations");
	pj_s(j, "Static mapping only; no runtime slide or zero-fill. Disassembly addresses use the analysis base.");
	pj_end(j);
	pj_ks(j, "space", t.space);
	pj_kn(j, "generation", mcp->generation);
	pj_ks(j, "target_sha256", mcp->sha256);
	pj_kb(j, "static_analysis", true);
	pj_kb(j, "source_bytes_modified", false);
	rz_mcp_bases(j, mcp->core);
	pj_k(j, !strcmp(name, "read_bytes") ? "bytes_hex" : "result");
	if (!strcmp(name, "query_cpp_classes")) {
		err = rz_mcp_cpp(j, mcp, args, file, t.size);
	} else if (!strcmp(name, "inspect_addresses")) {
		err = batch(j, &t, args, failed);
	} else {
		ut64 input;
		Location loc;
		err = rz_mcp_address(mcp, json_string(args, "address"), t.space, &input);
		if (!err) {
			err = locate(&t, input, &loc);
		}
		if (err) {
			goto done;
		}
		if (!strcmp(name, "read_bytes")) {
			size_t len = number(args, "length", 0);
			ut8 *data = malloc(len);
			err = data ? read_exact(&t, &loc, data, len) : "read_failed";
			char *hex = err ? NULL : rz_hex_bin2strdup(data, (int)len);
			free(data);
			if (!err && !hex) {
				err = "resource_limit";
			}
			if (!err) {
				pj_s(j, hex);
				free(hex);
				pj_kb(j, "partial", false);
				pj_ko(j, "location");
				location(j, &t, &loc, false);
				pj_end(j);
			}
		} else if (!strcmp(name, "resolve_jump_table")) {
			err = jump_table(j, &t, &loc, args, failed);
		} else if (!strcmp(name, "resolve_address")) {
			pj_o(j);
			location(j, &t, &loc, true);
			bool complete = navigation(j, &t, &loc);
			pj_end(j);
			pj_kb(j, "partial", !complete);
		} else {
			err = disassemble(j, &t, args, input);
			if (!err) {
				pj_kb(j, "partial", t.incomplete);
			}
		}
	}
done:
	rz_mcp_llvm_close(t.llvm);
	if (err) {
		pj_free(j);
		j = pj_new();
		if (!j) {
			return NULL;
		}
		pj_o(j);
		error_code(j, err);
		if (t.llvm_failure) {
			pj_ks(j, "decoder_reason", t.llvm_failure);
		}
		pj_ks(j, "space", t.space);
		pj_ks(j, "operation", name);
		pj_ks(j, "target_sha256", mcp->sha256);
		const char *input = json_string(args, "address");
		if (input && strlen(input) <= 18) {
			pj_ks(j, "address", input);
		}
		*failed = true;
	}
	pj_end(j);
	return pj_drain(j);
}
