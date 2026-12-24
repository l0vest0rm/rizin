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
} Target;

typedef struct {
	ut64 va, rva, analysis, offset, available;
	const char *segment;
} Location;

static void hex_key(PJ *j, const char *key, ut64 n) {
	char text[19];
	snprintf(text, sizeof(text), "0x%" PFMT64x, n);
	pj_ks(j, key, text);
}

RZ_IPI void rz_mcp_bases(PJ *j, RzCore *core) {
	RzBinObject *o = rz_bin_cur_object(core->bin);
	if (o) {
		hex_key(j, "image_base", o->opts.baseaddr - o->baddr_shift);
		hex_key(j, "analysis_base", o->opts.baseaddr);
		pj_ks(j, "default_space", "analysis");
	}
}

static bool parse_hex(const char *s, ut64 *n) {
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
		*loc = (Location){ t->image + rva, rva, t->analysis + rva, rva, t->size - rva, "raw" };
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
		ut64 start = physical ? m->paddr : m->vaddr;
		if (value < start || value - start >= (physical ? m->psize : m->vsize)) {
			continue;
		}
		ut64 d = value - start;
		if (d >= m->psize || d >= m->vsize) {
			return "not_file_backed";
		}
		if (d > UT64_MAX - m->paddr || d > UT64_MAX - m->vaddr) {
			return "address_overflow";
		}
		if (match && (match->paddr + delta != m->paddr + d || match->vaddr + delta != m->vaddr + d)) {
			return "ambiguous_mapping";
		}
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
	ut64 off = match->paddr + delta;
	if (off >= t->size) {
		return "not_file_backed";
	}
	*loc = (Location){ match->vaddr + delta, rva, t->analysis + rva, off,
		RZ_MIN(t->size - off, RZ_MIN(match->psize, match->vsize) - delta), match->name };
	return NULL;
}

static void location(PJ *j, Target *t, const Location *loc, bool detail) {
	hex_key(j, "va", loc->va);
	hex_key(j, "rva", loc->rva);
	hex_key(j, "analysis_address", loc->analysis);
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
	if (!strcmp(code, "decode_failed")) {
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
static const char *instruction(PJ *j, Target *t, const Location *loc, ut64 *step) {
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
		if (t->compact && strcmp(v->key, "opcode") && strcmp(v->key, "bytes") &&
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

static const char *batch(PJ *j, Target *t, const RzJson *args, bool *failed) {
	const RzJson *list = json_get(args, "addresses");
	size_t errors = 0;
	pj_o(j);
	pj_ka(j, "items");
	for (const RzJson *a = list->children.first; a; a = a->next) {
		ut64 input, step;
		Location loc;
		const char *err = parse_hex(a->str_value, &input) ? locate(t, input, &loc) : "invalid_address";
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
	*failed = errors == list->children.count;
	return NULL;
}

static const char *disassemble(PJ *j, Target *t, const RzJson *args, ut64 start) {
	ut64 end = 0, count = number(args, "count", json_get(args, "end") ? 256 : 1);
	const char *stop = json_string(args, "end");
	if (stop && (!parse_hex(stop, &end) || end <= start)) {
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
		(relative && !parse_hex(relative, &base)) || (!relative && (sign || scale != 1))) {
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
		if (magnitude > (neg ? base : UT64_MAX - base) / scale) {
			return "address_overflow";
		}
		ut64 dest = neg ? base - magnitude * scale : base + magnitude * scale;
		Location target;
		pj_o(j);
		pj_kn(j, "index", i);
		hex_key(j, "entry", v);
		hex_key(j, "target", dest);
		err = locate(t, dest, &target);
		if (err) {
			error_code(j, err);
			errors++;
		} else {
			location(j, t, &target, false);
		}
		pj_end(j);
	}
	pj_end(j);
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
	t.size = ftell(file);
	t.analysis = obj->opts.baseaddr;
	t.image = t.analysis - obj->baddr_shift;
	pj_o(j);
	pj_ks(j, "provider", "rizin");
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
	pj_k(j, "result");
	if (!strcmp(name, "inspect_addresses")) {
		err = batch(j, &t, args, failed);
	} else {
		ut64 input;
		Location loc;
		err = parse_hex(json_string(args, "address"), &input) ? locate(&t, input, &loc) : "invalid_address";
		if (err) {
			goto done;
		}
		if (!strcmp(name, "read_bytes")) {
			size_t len = number(args, "length", 0);
			ut8 *data = malloc(len);
			err = data ? read_exact(&t, &loc, data, len) : "read_failed";
			if (!err) {
				pj_a(j);
				for (size_t i = 0; i < len; i++) {
					pj_n(j, data[i]);
				}
				pj_end(j);
				pj_ko(j, "location");
				location(j, &t, &loc, false);
				pj_end(j);
			}
			free(data);
		} else if (!strcmp(name, "resolve_jump_table")) {
			err = jump_table(j, &t, &loc, args, failed);
		} else if (!strcmp(name, "resolve_address") || !strcmp(name, "address_to_file_offset")) {
			pj_o(j);
			location(j, &t, &loc, true);
			pj_end(j);
		} else {
			err = disassemble(j, &t, args, input);
		}
	}
done:
	if (err) {
		pj_free(j);
		j = pj_new();
		if (!j) {
			return NULL;
		}
		pj_o(j);
		error_code(j, err);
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
