// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"

#define MAX_BLOCKS    4096
#define MAX_BODY      (256 * 1024)
#define MAX_FUNCTIONS 8192

static int block_order(const void *a, const void *b) {
	const RzAnalysisBlock *l = *(RzAnalysisBlock *const *)a;
	const RzAnalysisBlock *r = *(RzAnalysisBlock *const *)b;
	return RZ_NUM_CMP(l->addr, r->addr);
}

// Encode intra-function successors by ordinal; distinguish exits and absent edges.
static int successor(RzAnalysisBlock **blocks, size_t count, ut64 address) {
	if (address == UT64_MAX) {
		return -1;
	}
	size_t lo = 0, hi = count;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		if (blocks[mid]->addr < address) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo < count && blocks[lo]->addr == address ? (int)lo : -2;
}

static char *digest(RzCore *core, const ut8 *data, size_t length) {
	return rz_hash_cfg_calculate_small_block_string(core->hash, "sha256", data, length, NULL, false);
}

/** Fingerprint only complete, readable bodies. Never substitute zeros for missing blocks. */
RZ_IPI bool rz_mcp_fingerprint(PJ *j, RzCore *core, RzAnalysisFunction *f, size_t *budget) {
	size_t n = rz_pvector_len(f->bbs);
	if (!n || n > MAX_BLOCKS || !*budget) {
		return false;
	}
	RzAnalysisBlock **blocks = RZ_NEWS(RzAnalysisBlock *, n);
	if (!blocks) {
		return false;
	}
	size_t total = 0;
	for (size_t i = 0; i < n; i++) {
		RzAnalysisBlock *b = blocks[i] = rz_pvector_at(f->bbs, i);
		if (!b->size || b->size > MAX_BODY - total || b->addr > UT64_MAX - b->size ||
			b->switch_op || total + b->size > *budget) {
			free(blocks);
			return false;
		}
		total += b->size;
	}
	*budget -= total;
	qsort(blocks, n, sizeof(*blocks), block_order);
	ut8 *raw = malloc(total), *normalized = malloc(total);
	RzStrBuf *cfg = rz_strbuf_new(NULL), *ops = rz_strbuf_new(NULL);
	bool ok = raw && normalized && cfg && ops;
	size_t pos = 0, masked = 0, relocations = 0, edges = 0;
	RzBinObject *object = rz_bin_cur_object(core->bin);
	for (size_t i = 0; ok && i < n; i++) {
		RzAnalysisBlock *b = blocks[i];
		if ((i && blocks[i - 1]->addr + blocks[i - 1]->size > b->addr) ||
			rz_io_nread_at(core->io, b->addr, raw + pos, b->size) != (int)b->size) {
			ok = false;
			break;
		}
		int jump = successor(blocks, n, b->jump), fail = successor(blocks, n, b->fail);
		edges += (jump != -1) + (fail != -1);
		ok = rz_strbuf_appendf(cfg, "%d:%d:%d;", b->addr == f->addr, jump, fail) &&
			rz_strbuf_append(ops, "|");
		ut8 *mask = rz_analysis_mask(core->analysis, b->size, raw + pos, b->addr);
		if (!mask) {
			ok = false;
			break;
		}
		for (size_t off = 0; ok && off < b->size;) {
			RzAnalysisOp op;
			rz_analysis_op_init(&op);
			int width = rz_analysis_op(core->analysis, &op, b->addr + off,
				raw + pos + off, b->size - off, RZ_ANALYSIS_OP_MASK_BASIC);
			ok = width > 0 && (size_t)width <= b->size - off &&
				op.type != RZ_ANALYSIS_OP_TYPE_ILL && op.type != RZ_ANALYSIS_OP_TYPE_UNK &&
				rz_strbuf_appendf(ops, "%u,", (unsigned)op.type);
			// Large constants can look like pointers to a decoder. Keep their bits
			// unless the target is mapped or a loader relocation covers them.
			if (ok && op.jump == UT64_MAX &&
				(op.ptr == UT64_MAX || !rz_io_map_get(core->io, op.ptr))) {
				memset(mask + off, 0xff, width);
			}
			rz_analysis_op_fini(&op);
			if (ok) {
				off += width;
			}
		}
		// Loader relocations use the original VA, not the rebased analysis address.
		ut64 va = object ? b->addr - object->baddr_shift : b->addr;
		for (size_t off = 0; ok && object && object->relocs && off < b->size;) {
			RzBinReloc *r = rz_bin_reloc_storage_get_reloc_in(object->relocs, va + off, b->size - off);
			if (!r) {
				break;
			}
			size_t width = rz_bin_reloc_size(r) / 8;
			if (!width || width > b->size || r->vaddr < va + off || r->vaddr - va > b->size - width) {
				ok = false;
				break;
			}
			off = r->vaddr - va;
			memset(mask + off, 0, width);
			off += width;
			relocations++;
		}
		for (size_t k = 0; k < b->size; k++) {
			masked += mask[k] != 0xff;
			normalized[pos + k] = raw[pos + k] & mask[k];
		}
		free(mask);
		pos += b->size;
	}
	if (ok) {
		char *bytes = digest(core, raw, total);
		char *body = digest(core, normalized, total);
		char *graph = digest(core, (ut8 *)rz_strbuf_get(cfg), rz_strbuf_length(cfg));
		char *shape = digest(core, (ut8 *)rz_strbuf_get(ops), rz_strbuf_length(ops));
		ok = bytes && body && graph && shape;
		if (ok) {
			pj_ko(j, "fingerprint");
			pj_ks(j, "bytes", bytes);
			pj_ks(j, "normalized", body);
			pj_ks(j, "cfg", graph);
			pj_ks(j, "operations", shape);
			pj_kn(j, "blocks", n);
			pj_kn(j, "edges", edges);
			pj_kn(j, "masked_bytes", masked);
			pj_kn(j, "relocations", relocations);
			pj_end(j);
		}
		free(bytes);
		free(body);
		free(graph);
		free(shape);
	}
	free(raw);
	free(normalized);
	free(blocks);
	rz_strbuf_free(cfg);
	rz_strbuf_free(ops);
	return ok;
}

typedef struct function_t {
	const RzJson *fp, *row;
	const char *name;
	ut64 address;
	struct function_t *peer;
	const char *basis;
	bool ambiguous;
} Function;

typedef struct {
	char *text;
	RzJson *doc;
	const RzJson *subject;
	Function *items;
	size_t count;
	ut64 id;
	bool incomplete;
} Version;

typedef struct {
	Function *f;
	const char *primary, *secondary, *tertiary;
	bool right;
} Key;

static ut64 integer(const RzJson *obj, const char *key, ut64 fallback) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_INTEGER ? v->num.u_value : fallback;
}

static bool equal(const RzJson *a, const RzJson *b, const char *field) {
	const char *x = json_string(a, field), *y = json_string(b, field);
	return x && y && !strcmp(x, y);
}

static bool valid_fingerprint(const RzJson *fp) {
	const char *fields[] = { "bytes", "normalized", "cfg", "operations" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(fields); k++) {
		const char *s = json_string(fp, fields[k]);
		if (!s || strlen(s) != 64 || strspn(s, "0123456789abcdef") != 64) {
			return false;
		}
	}
	ut64 blocks = integer(fp, "blocks", 0);
	return blocks && blocks <= MAX_BLOCKS && integer(fp, "edges", UT64_MAX) <= 2 * blocks;
}

static const char *load_version(Version *v, ut64 id) {
	v->id = id;
	const char *error = rz_mcp_project_read(id, &v->text);
	if (error) {
		return error;
	}
	v->doc = rz_json_parse(v->text);
	v->subject = json_get(v->doc, "subject");
	const RzJson *snapshot = json_get(v->doc, "snapshot");
	const RzJson *functions = json_get(snapshot, "functions");
	const char *kind = json_string(v->doc, "kind");
	if (!kind || strcmp(kind, "analysis")) {
		return "not_an_analysis_checkpoint";
	}
	if (integer(snapshot, "fingerprint_version", 0) != 1) {
		return "fingerprints_unavailable";
	}
	if (!functions || functions->type != RZ_JSON_ARRAY || functions->children.count > MAX_FUNCTIONS ||
		!json_string(v->subject, "target_id") || !json_string(v->subject, "analysis_id")) {
		return "invalid_checkpoint";
	}
	if (!functions->children.count) {
		return "no_analyzed_functions";
	}
	v->incomplete = integer(snapshot, "function_count", 0) != functions->children.count;
	v->items = RZ_NEWS0(Function, functions->children.count);
	if (!v->items) {
		return "comparison_capacity";
	}
	for (const RzJson *row = functions->children.first; row; row = row->next) {
		Function *f = &v->items[v->count++];
		f->row = row;
		f->name = json_string(row, "name");
		f->address = integer(row, "address", UT64_MAX);
		f->fp = json_get(row, "fingerprint");
		if (!f->name || strlen(f->name) > 1024 || f->address == UT64_MAX) {
			return "invalid_checkpoint";
		}
		if (!f->fp) {
			v->incomplete = true;
			continue;
		}
		if (!valid_fingerprint(f->fp)) {
			return "invalid_checkpoint";
		}
	}
	return NULL;
}

static bool compatible(const RzJson *a, const RzJson *b) {
	const RzJson *x = json_get(a, "analysis_config"), *y = json_get(b, "analysis_config");
	const RzJson *l = json_get(x, "big_endian"), *r = json_get(y, "big_endian");
	return equal(a, b, "engine_version") && equal(x, y, "architecture") &&
		integer(x, "bits", 0) == integer(y, "bits", UT64_MAX) &&
		l && r && l->type == RZ_JSON_BOOLEAN && r->type == RZ_JSON_BOOLEAN &&
		l->num.u_value == r->num.u_value;
}

static int key_order(const void *a, const void *b) {
	const Key *x = a, *y = b;
	int cmp = strcmp(x->primary, y->primary);
	if (!cmp) {
		cmp = strcmp(x->secondary, y->secondary);
	}
	return cmp ? cmp : strcmp(x->tertiary, y->tertiary);
}

typedef enum { BODY,
	SYMBOL,
	SHAPE } MatchPass;

// Only pair singleton groups on both sides. An address is never an identity.
static void pair_versions(Version versions[2], Key *keys, MatchPass pass) {
	size_t n = 0;
	for (size_t side = 0; side < 2; side++) {
		Version *v = &versions[side];
		for (size_t i = 0; i < v->count; i++) {
			Function *f = &v->items[i];
			if (f->peer || !f->fp) {
				continue;
			}
			Key k = { f, f->name, "", "", side == 1 };
			if (pass != SYMBOL) {
				k.primary = json_string(f->fp, "operations");
				k.secondary = json_string(f->fp, "cfg");
				if (pass == BODY) {
					k.tertiary = json_string(f->fp, "normalized");
				}
			} else if (!*f->name || rz_str_startswith(f->name, "fcn.") ||
				rz_str_startswith(f->name, "sub.") || rz_str_startswith(f->name, "loc.")) {
				continue;
			}
			keys[n++] = k;
		}
	}
	qsort(keys, n, sizeof(*keys), key_order);
	for (size_t i = 0; i < n;) {
		size_t end = i + 1;
		bool both = false;
		while (end < n && !key_order(&keys[i], &keys[end])) {
			both |= keys[i].right != keys[end].right;
			end++;
		}
		if (both && end == i + 2) {
			Function *a = keys[i].f, *b = keys[i + 1].f;
			a->peer = b;
			b->peer = a;
			a->basis = b->basis = pass == BODY ? "normalized_body_and_cfg"
				: pass == SYMBOL           ? "unique_name"
							   : "operations_and_cfg";
		} else if (both) {
			for (size_t k = i; k < end; k++) {
				keys[k].f->ambiguous = true;
			}
		}
		i = end;
	}
}

static void emit_side(PJ *j, const char *key, const Function *f) {
	if (!f) {
		pj_knull(j, key);
		return;
	}
	pj_ko(j, key);
	pj_kn(j, "address", f->address);
	pj_ks(j, "name", f->name);
	if (f->fp) {
		pj_kn(j, "masked_bytes", integer(f->fp, "masked_bytes", 0));
		pj_kn(j, "relocations", integer(f->fp, "relocations", 0));
		pj_kn(j, "blocks", integer(f->fp, "blocks", 0));
		pj_kn(j, "edges", integer(f->fp, "edges", 0));
	}
	pj_end(j);
}

static void emit_pair(PJ *j, Function *a, Function *b, bool partial) {
	Function *f = a ? a : b;
	pj_o(j);
	emit_side(j, "left", a);
	emit_side(j, "right", b);
	if (a && b) {
		bool cfg = equal(a->fp, b->fp, "cfg");
		bool bytes = equal(a->fp, b->fp, "bytes");
		bool normalized = cfg && equal(a->fp, b->fp, "normalized") &&
			equal(a->fp, b->fp, "operations");
		ut64 la = integer(a->fp, "blocks", 0), lb = integer(b->fp, "blocks", 0);
		ut64 ea = integer(a->fp, "edges", 0), eb = integer(b->fp, "edges", 0);
		pj_kd(j, "cfg_count_similarity", 2.0 * (RZ_MIN(la, lb) + RZ_MIN(ea, eb)) / (la + lb + ea + eb));
		pj_kb(j, "same_cfg", cfg);
		pj_kb(j, "same_bytes", bytes);
		pj_kb(j, "same_normalized_body", normalized);
		pj_kb(j, a->row ? "moved" : "different_entries", a->address != b->address);
		pj_ks(j, "status", !normalized ? "modified" : bytes ? "unchanged"
								    : "normalized_match");
		pj_ks(j, "basis", f->basis);
		pj_ks(j, "confidence", normalized ? "structural" : "heuristic");
	} else {
		const char *reason = !f->fp ? "missing_fingerprint" : f->ambiguous ? "multiple_candidates"
			: partial                                                  ? "incomplete_index"
										   : NULL;
		pj_ks(j, "status", reason ? "uncertain" : a ? "removed"
							    : "added");
		pj_ks(j, "basis", reason ? reason : "no_correspondence_in_index");
	}
	pj_end(j);
}

/** Compare explicitly selected entries under the same fingerprint rules as checkpoint pairs.
 * Keep the underlying digests in evidence even when only one body could be indexed. */
RZ_IPI bool rz_mcp_live_pair(PJ *j, RzCore *core, RzAnalysisFunction *left, RzAnalysisFunction *right) {
	RzAnalysisFunction *functions[] = { left, right };
	const char *sides[] = { "left", "right" };
	Function pair[2] = { 0 };
	char *text[2] = { 0 };
	RzJson *docs[2] = { 0 };
	pj_ko(j, "fingerprints");
	pj_kn(j, "version", 1);
	for (size_t i = 0; i < 2; i++) {
		RzAnalysisFunction *f = functions[i];
		pair[i].address = f->addr;
		pair[i].name = f->name;
		pair[i].basis = "explicit_selection";
		PJ *side = pj_new();
		if (side) {
			size_t budget = MAX_BODY;
			pj_o(side);
			bool ok = rz_mcp_fingerprint(side, core, f, &budget);
			pj_end(side);
			text[i] = pj_drain(side);
			docs[i] = ok && text[i] ? rz_json_parse(text[i]) : NULL;
			pair[i].fp = json_get(docs[i], "fingerprint");
		}
		if (pair[i].fp) {
			pj_k(j, sides[i]);
			rz_json_to_pj(pair[i].fp, j, false);
		} else {
			pj_knull(j, sides[i]);
		}
	}
	pj_end(j);
	bool complete = pair[0].fp && pair[1].fp;
	if (complete) {
		pj_k(j, "comparison");
		emit_pair(j, pair, pair + 1, false);
	} else {
		pj_ko(j, "comparison");
		pj_ks(j, "status", "uncertain");
		pj_ks(j, "reason", "missing_fingerprint");
		pj_end(j);
	}
	for (size_t i = 0; i < 2; i++) {
		rz_json_free(docs[i]);
		free(text[i]);
	}
	return complete;
}

/** Recompute the comparison from the submitted fingerprints, independently of disassembly availability. */
RZ_IPI bool rz_mcp_valid_live_pair(const RzJson *report) {
	const RzJson *fps = json_get(report, "fingerprints");
	const RzJson *comparison = json_get(report, "comparison");
	const char *sides[] = { "left", "right" };
	Function pair[2] = { 0 };
	size_t views = 0;
	if (integer(fps, "version", 0) != 1) {
		return false;
	}
	for (size_t i = 0; i < 2; i++) {
		const RzJson *side = json_get(report, sides[i]);
		const RzJson *fp = json_get(fps, sides[i]);
		pair[i].name = json_string(side, "name");
		pair[i].address = integer(side, "address", UT64_MAX);
		pair[i].basis = "explicit_selection";
		if (!fp || !pair[i].name || !*pair[i].name || side->children.count != 3 || pair[i].address == UT64_MAX ||
			(fp->type != RZ_JSON_NULL && !valid_fingerprint(fp))) {
			return false;
		}
		pair[i].fp = fp->type == RZ_JSON_NULL ? NULL : fp;
		if (!rz_mcp_valid_instruction_facet(side)) {
			return false;
		}
		views += !!json_get(json_get(side, "instructions"), "value");
	}
	bool complete = pair[0].fp && pair[1].fp;
	if (json_get(report, "partial")->num.u_value != (!complete || views < 2)) {
		return false;
	}
	if (!complete) {
		return views && comparison->children.count == 2 &&
			RZ_STR_EQ(json_string(comparison, "status"), "uncertain") &&
			RZ_STR_EQ(json_string(comparison, "reason"), "missing_fingerprint");
	}
	PJ *j = pj_new();
	if (!j) {
		return false;
	}
	emit_pair(j, pair, pair + 1, false);
	char *text = pj_drain(j);
	RzJson *expected = text ? rz_json_parse(text) : NULL;
	bool ok = expected && rz_json_eq(expected, comparison);
	rz_json_free(expected);
	free(text);
	return ok;
}

static Function *at_address(Version *v, ut64 address) {
	Function *found = NULL;
	for (size_t i = 0; i < v->count; i++) {
		if (v->items[i].address == address) {
			if (found) {
				return NULL;
			}
			found = &v->items[i];
		}
	}
	return found;
}

static const RzJson *last_edit(Version *v, Function *f, const char *field) {
	const RzJson *actions = json_get(json_get(v->doc, "snapshot"), "actions");
	const RzJson *last = NULL;
	if (actions && actions->type == RZ_JSON_ARRAY) {
		for (const RzJson *a = actions->children.first; a; a = a->next) {
			const char *key = json_string(a, "field");
			if (key && !strcmp(key, field) && integer(a, "address", UT64_MAX) == f->address) {
				last = a;
			}
		}
	}
	return last;
}

// Only journaled edits are portable. Never promote a generated symbol to a user name.
static const char *migration_plan(PJ *j, Version versions[2], const RzJson *args) {
	Function *a = at_address(&versions[0], integer(args, "left_address", UT64_MAX));
	Function *b = at_address(&versions[1], integer(args, "right_address", UT64_MAX));
	if (!a || !b || a->peer != b || versions[0].incomplete || versions[1].incomplete) {
		return "unconfirmed_correspondence";
	}
	const RzJson *snapshot = json_get(versions[1].doc, "snapshot");
	pj_o(j);
	rz_json_to_pj(versions[1].subject, j, true);
	pj_ko(j, "snapshot");
	const char *keys[] = { "open", "function_count", "actions" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		const RzJson *value = json_get(snapshot, keys[i]);
		if (!value) {
			return "invalid_checkpoint";
		}
		rz_json_to_pj(value, j, true);
	}
	pj_end(j);
	pj_ko(j, "migration");
	pj_kn(j, "left_checkpoint", versions[0].id);
	pj_kn(j, "right_checkpoint", versions[1].id);
	pj_ks(j, "left_target", json_string(versions[0].subject, "target_id"));
	pj_ks(j, "right_target", json_string(versions[1].subject, "target_id"));
	pj_ks(j, "path", json_string(args, "path"));
	pj_kn(j, "slot", integer(args, "slot", 0));
	pj_k(j, "match");
	emit_pair(j, a, b, false);
	rz_json_to_pj(b->fp, j, true);
	pj_ka(j, "changes");
	size_t changes = 0, conflicts = 0;
	const char *fields[] = { "name", "comment" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		const char *field = fields[i];
		const RzJson *action = last_edit(versions, a, field);
		if (!action) {
			continue;
		}
		const char *value = json_string(action, "value");
		const char *source = json_string(a->row, field);
		const char *before = json_string(b->row, field);
		if (!value || !source || strcmp(value, source) || strlen(value) > 1024) {
			return "checkpoint_conflict";
		}
		if (before && !strcmp(before, value)) {
			continue;
		}
		const char *conflict = NULL;
		if (last_edit(versions + 1, b, field)) {
			conflict = "destination_edited";
		} else if (i == 1 && before && *before) {
			conflict = "existing_comment";
		} else if (!i) {
			const char *old = json_string(action, "before");
			if ((!old || strcmp(old, b->name)) && !rz_str_startswith(b->name, "fcn.") &&
				!rz_str_startswith(b->name, "sub.") && !rz_str_startswith(b->name, "loc.")) {
				conflict = "existing_symbol";
			}
			for (size_t k = 0; k < versions[1].count; k++) {
				if (!strcmp(value, versions[1].items[k].name)) {
					conflict = "name_in_use";
				}
			}
		}
		pj_o(j);
		pj_kn(j, "address", b->address);
		pj_ks(j, "field", field);
		pj_ks(j, "value", value);
		const char *origin = json_string(action, "origin");
		if (origin) {
			pj_ks(j, "origin", origin);
		}
		if (before) {
			pj_ks(j, "before", before);
		} else {
			pj_knull(j, "before");
		}
		if (conflict) {
			pj_ks(j, "conflict", conflict);
			conflicts++;
		}
		changes++;
		pj_end(j);
	}
	pj_end(j);
	pj_kn(j, "conflicts", conflicts);
	pj_kb(j, "applicable", changes && !conflicts);
	pj_end(j);
	pj_end(j);
	return NULL;
}

/** Compare immutable project indexes without opening either target or activating saved handles. */
RZ_IPI const char *rz_mcp_compare_checkpoints(PJ *j, const RzJson *args) {
	Version versions[2] = { 0 };
	const char *error = load_version(&versions[0], integer(args, "left_checkpoint", 0));
	if (!error) {
		error = load_version(&versions[1], integer(args, "right_checkpoint", 0));
	}
	if (!error && !compatible(versions[0].subject, versions[1].subject)) {
		error = "incompatible_checkpoints";
	}
	Key *keys = NULL;
	if (!error && !(keys = RZ_NEWS(Key, versions[0].count + versions[1].count))) {
		error = "comparison_capacity";
	}
	if (!error) {
		pair_versions(versions, keys, BODY);
		pair_versions(versions, keys, SYMBOL);
		pair_versions(versions, keys, SHAPE);
		if (json_get(args, "left_address")) {
			error = migration_plan(j, versions, args);
			goto cleanup;
		}
		bool partial = versions[0].incomplete || versions[1].incomplete;
		pj_o(j);
		for (size_t side = 0; side < 2; side++) {
			Version *v = &versions[side];
			pj_ko(j, side ? "right" : "left");
			pj_kn(j, "checkpoint_id", v->id);
			pj_ks(j, "target_id", json_string(v->subject, "target_id"));
			pj_ks(j, "analysis_id", json_string(v->subject, "analysis_id"));
			pj_kn(j, "indexed", v->count);
			pj_kb(j, "incomplete", v->incomplete);
			pj_end(j);
		}
		pj_kb(j, "partial", partial);
		pj_ks(j, "scope", "Static function indexes; masked operands and matching CFG do not prove equivalent behavior");
		size_t offset = integer(args, "offset", 0), limit = integer(args, "limit", 20);
		size_t total = 0, shown = 0;
		pj_ka(j, "items");
		for (size_t side = 0; side < 2; side++) {
			Version *v = &versions[side];
			for (size_t i = 0; i < v->count; i++) {
				Function *f = &v->items[i];
				if (side && f->peer) {
					continue;
				}
				if (total++ >= offset && shown < limit) {
					emit_pair(j, side ? NULL : f, side ? f : f->peer, partial);
					shown++;
				}
			}
		}
		pj_end(j);
		pj_kn(j, "total", total);
		if (offset + shown < total) {
			pj_kn(j, "next_offset", offset + shown);
		} else {
			pj_knull(j, "next_offset");
		}
		pj_end(j);
	}
cleanup:
	free(keys);
	for (size_t side = 0; side < 2; side++) {
		free(versions[side].items);
		rz_json_free(versions[side].doc);
		free(versions[side].text);
	}
	return error;
}
