// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_type.h>

#define DEBUG_CHILD_LIMIT 16384

typedef struct {
	ut64 offset;
	const void *value;
} Declaration;

static bool collect_declaration(void *user, ut64 offset, const void *value) {
	RzVector *types = user;
	Declaration item = { offset, value };
	return rz_vector_len(types) < 65536 && rz_vector_push(types, &item);
}

static int by_offset(const void *left, const void *right, void *user) {
	const Declaration *a = left, *b = right;
	return (a->offset > b->offset) - (a->offset < b->offset);
}

static void type_text(PJ *j, RzTypeDB *db, const char *key, const RzType *type) {
	char *value = type ? rz_type_as_string(db, type) : NULL;
	if (value) {
		pj_ks(j, key, value);
		free(value);
	} else {
		pj_knull(j, key);
	}
}

static void member(PJ *j, RzTypeDB *db, const char *name, RzType *type, size_t offset, size_t bits) {
	pj_o(j);
	pj_ks(j, "name", name ? name : "");
	pj_kn(j, "offset_bytes", offset);
	if (bits) {
		pj_kn(j, "bitfield_width", bits);
	}
	type_text(j, db, "type", type);
	pj_end(j);
}

// A type DB entry alone cannot establish DWARF provenance. Keep DIE identity separate.
static bool declaration(PJ *j, RzTypeDB *db, const RzBaseType *t, ut64 offset, size_t budget, size_t *remaining) {
	pj_o(j);
	pj_ks(j, "name", t->name ? t->name : "");
	pj_ks(j, "kind", rz_type_base_type_kind_as_string(t->kind));
	pj_ks(j, "basis", offset == UT64_MAX ? "type_database" : "declared");
	if (offset != UT64_MAX) {
		pj_ks(j, "source", "DWARF");
		pj_kn(j, "die_offset", offset);
	}
	if (t->size) {
		pj_kn(j, "size_bits", t->size);
	}
	if (t->kind == RZ_BASE_TYPE_KIND_STRUCT || t->kind == RZ_BASE_TYPE_KIND_UNION) {
		pj_ka(j, "members");
		if (t->kind == RZ_BASE_TYPE_KIND_STRUCT) {
			RzTypeStructMember *m;
			rz_vector_foreach (&t->struct_data.members, m) {
				if (!*remaining || !pj_string(j) || rz_strbuf_length(&j->sb) >= budget) {
					return false;
				}
				(*remaining)--;
				member(j, db, m->name, m->type, m->offset, m->size);
			}
		} else {
			RzTypeUnionMember *m;
			rz_vector_foreach (&t->union_data.members, m) {
				if (!*remaining || !pj_string(j) || rz_strbuf_length(&j->sb) >= budget) {
					return false;
				}
				(*remaining)--;
				member(j, db, m->name, m->type, m->offset, m->size);
			}
		}
		pj_end(j);
	} else if (t->kind == RZ_BASE_TYPE_KIND_ENUM) {
		pj_ka(j, "cases");
		RzTypeEnumCase *c;
		rz_vector_foreach (&t->enum_data.cases, c) {
			if (!*remaining || !pj_string(j) || rz_strbuf_length(&j->sb) >= budget) {
				return false;
			}
			(*remaining)--;
			pj_o(j);
			pj_ks(j, "name", c->name ? c->name : "");
			pj_kN(j, "value", c->val);
			pj_end(j);
		}
		pj_end(j);
	} else if (t->type) {
		type_text(j, db, "type", t->type);
	}
	pj_end(j);
	return pj_string(j) && rz_strbuf_length(&j->sb) <= budget;
}

static bool line_shift(RzCore *core, ut64 *shift, bool *relocated) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	return obj && rz_bin_dwarf_address_shift(obj, shift, relocated);
}

/** A relocated PC must land inside exactly one executable section. */
static bool code_section(PJ *j, RzCore *core, ut64 pc) {
	const RzBinSection *match = NULL;
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	void **it;
	rz_pvector_foreach (obj->sections, it) {
		const RzBinSection *s = *it;
		if (s->is_segment || !(s->perm & RZ_PERM_X) || pc < s->vaddr || pc - s->vaddr >= s->size) {
			continue;
		}
		if (match) {
			return false;
		}
		match = s;
	}
	if (match && j) {
		if (match->name) {
			pj_ks(j, "section", match->name);
		}
		pj_kn(j, "section_offset", pc - match->vaddr);
	}
	return match != NULL;
}

static void line(PJ *j, const RzBinSourceLineSample *sample, ut64 shift, bool mapped) {
	pj_ks(j, "source", "binary_line_table");
	if (sample->address == UT64_MAX) {
		pj_knull(j, "debug_address");
	} else {
		pj_kn(j, "debug_address", sample->address);
	}
	if (mapped) {
		pj_kn(j, "address", sample->address + shift);
	} else {
		pj_knull(j, "address");
	}
	if (sample->file) {
		pj_ks(j, "file", sample->file);
	}
	pj_kn(j, "line", sample->line);
	pj_kn(j, "column", sample->column);
}

static RzBinSourceLineInfo *lines(RzCore *core) {
	RzBinObject *object = rz_bin_cur_object(core->bin);
	return object ? object->lines : NULL;
}

static bool function_body(PJ *j, RzTypeDB *db, const RzAnalysisDwarfFunction *decl, size_t budget) {
	pj_ks(j, "basis", "declared");
	pj_ks(j, "source", "DWARF");
	pj_kn(j, "die_offset", decl->offset);
	type_text(j, db, "return_type", decl->ret_type);
	pj_ka(j, "variables");
	RzAnalysisDwarfVariable *v;
	rz_vector_foreach (&decl->variables, v) {
		if (!pj_string(j) || rz_strbuf_length(&j->sb) >= budget) {
			return false;
		}
		pj_o(j);
		pj_kn(j, "die_offset", v->offset);
		pj_ks(j, "name", v->name ? v->name : "");
		pj_kb(j, "parameter", v->kind == RZ_ANALYSIS_VAR_KIND_FORMAL_PARAMETER);
		type_text(j, db, "type", v->type);
		pj_end(j);
	}
	pj_end(j);
	return pj_string(j) && rz_strbuf_length(&j->sb) <= budget;
}

/** Write into a scratch object: the caller discards the entire object on budget failure. */
RZ_IPI bool rz_mcp_function_types(PJ *j, RzCore *core, RzAnalysisFunction *f) {
	if (rz_pvector_len(&f->vars) > MCP_FUNCTION_VAR_LIMIT) {
		return false;
	}
	RzAnalysisDebugInfo *debug = rz_analysis_get_debug_info(core->analysis);
	RzTypeDB *db = rz_analysis_get_type_db(core->analysis);
	ut64 shift = 0;
	bool relocated = false;
	bool mapped = line_shift(core, &shift, &relocated);
	ut64 pc = f->addr - shift;
	if (relocated && mapped) {
		mapped = code_section(NULL, core, pc);
	}
	RzAnalysisDwarfFunction *decl = mapped && debug && debug->function_by_addr
		? ht_up_find(debug->function_by_addr, pc, NULL)
		: NULL;
	if (decl) {
		pj_ko(j, "declaration");
		if (rz_vector_len(&decl->variables) > MCP_FUNCTION_VAR_LIMIT || !function_body(j, db, decl, MCP_TYPE_FACET_BYTES)) {
			return false;
		}
		pj_end(j);
	}
	RzBinSourceLineInfo *info = lines(core);
	const RzBinSourceLineSample *sample = info && mapped
		? rz_bin_source_line_info_get_first_at(info, pc)
		: NULL;
	if (sample && (!relocated || sample->address == pc)) {
		pj_ko(j, "source_location");
		pj_kn(j, "sample_index", sample - info->samples);
		if (relocated) {
			code_section(j, core, sample->address);
		}
		line(j, sample, shift, true);
		pj_end(j);
	}
	pj_ka(j, "variables");
	void **it;
	rz_pvector_foreach (&f->vars, it) {
		if (!pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_TYPE_FACET_BYTES) {
			return false;
		}
		RzAnalysisVar *var = *it;
		bool dwarf = var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_DWARF;
		pj_o(j);
		pj_ks(j, "name", var->name ? var->name : "");
		pj_ks(j, "basis", dwarf ? "declared" : "inferred");
		pj_ks(j, "source", dwarf ? "DWARF" : "analysis");
		if (dwarf && var->origin.dw_var) {
			pj_kn(j, "die_offset", var->origin.dw_var->offset);
		}
		pj_kb(j, "parameter", rz_analysis_var_is_arg(var));
		type_text(j, db, "type", var->type);
		pj_end(j);
	}
	pj_end(j);
	return pj_string(j) && rz_strbuf_length(&j->sb) <= MCP_TYPE_FACET_BYTES;
}

/** Commit only whole debug rows. Include the separator and closing bracket in the budget. */
RZ_IPI bool rz_mcp_debug_append(PJ *page, PJ *row, size_t shown) {
	size_t used = rz_strbuf_length(&page->sb) + !!shown + 1;
	if (!pj_string(row) || used >= MCP_DEBUG_PAGE_BYTES || rz_strbuf_length(&row->sb) > MCP_DEBUG_PAGE_BYTES - used) {
		return false;
	}
	pj_j(page, pj_string(row));
	return true;
}

static RzMcpDebugResult debug_types(PJ *j, RzCore *core, bool functions, const char *filter, size_t start, size_t limit) {
	RzAnalysisDebugInfo *debug = rz_analysis_get_debug_info(core->analysis);
	RzTypeDB *db = rz_analysis_get_type_db(core->analysis);
	RzVector types;
	rz_vector_init(&types, sizeof(Declaration), NULL, NULL);
	ut64 shift = 0;
	bool relocated = false, unresolved = false, missing = false;
	bool mapped = functions && line_shift(core, &shift, &relocated);
	HtUP *index = debug && debug->dw ? (functions ? debug->function_by_offset : debug->base_type_by_offset) : NULL;
	if (index) {
		ht_up_foreach(index, collect_declaration, &types);
	}
	rz_vector_sort(&types, by_offset, false, NULL);
	size_t remaining = DEBUG_CHILD_LIMIT;
	bool full = false;
	size_t total = 0, shown = 0;
	Declaration *item;
	pj_ka(j, "declarations");
	rz_vector_foreach (&types, item) {
		if (!item->value) {
			missing = true;
			continue;
		}
		const RzBaseType *t = functions ? NULL : item->value;
		const RzAnalysisDwarfFunction *f = functions ? item->value : NULL;
		const char *name = f ? f->name : t->name;
		if (filter && (!name || strcmp(name, filter))) {
			continue;
		}
		if (total++ < start || shown >= limit || full) {
			continue;
		}
		// Never append a prefix of one declaration or skip a row that did not fit.
		size_t used = rz_strbuf_length(&j->sb) + !!shown + 1;
		if (used >= MCP_DEBUG_PAGE_BYTES) {
			full = true;
			continue;
		}
		size_t budget = MCP_DEBUG_PAGE_BYTES - used;
		PJ *row = pj_new_limited(budget);
		if (!row) {
			full = true;
			continue;
		}
		bool fits;
		bool unmapped = false;
		if (f) {
			pj_o(row);
			pj_ks(row, "kind", "function");
			pj_ks(row, "name", name ? name : "");
			if (mapped && debug->function_by_addr && ht_up_find(debug->function_by_addr, f->low_pc, NULL) == f &&
				(!relocated || code_section(row, core, f->low_pc))) {
				pj_kn(row, "address", f->low_pc + shift);
			} else {
				pj_knull(row, "address");
				if (relocated) {
					pj_ks(row, "mapping_reason", "dwarf_pc_unresolved");
					unmapped = true;
				}
			}
			size_t count = rz_vector_len(&f->variables);
			fits = count <= remaining && function_body(row, db, f, budget);
			if (fits) {
				remaining -= count;
				pj_end(row);
			}
		} else {
			fits = declaration(row, db, t, item->offset, budget, &remaining);
		}
		full = !fits || !rz_mcp_debug_append(j, row, shown);
		if (!full) {
			unresolved |= unmapped;
		}
		pj_free(row);
		if (full) {
			continue;
		}
		shown++;
	}
	pj_end(j);
	bool incomplete = missing || (index && rz_vector_len(&types) < ht_up_size(index));
	rz_vector_fini(&types);
	pj_kn(j, "indexed", total);
	bool more = shown && start + shown < total;
	if (more) {
		pj_kn(j, "next_offset", start + shown);
	}
	if (!debug || !debug->dw || !index) {
		return (RzMcpDebugResult){ "unavailable", "dwarf_unavailable", false };
	}
	if (incomplete || unresolved || (!shown && start < total)) {
		const char *reason = incomplete ? "dwarf_index_incomplete" : unresolved ? "dwarf_pc_unresolved"
											: "dwarf_page_budget";
		return (RzMcpDebugResult){ "partial", reason, more };
	}
	return (RzMcpDebugResult){ total ? "ok" : "no_match", NULL, more };
}

typedef struct {
	ut64 entries[64];
	size_t count;
	size_t steps;
} LineOwners;

static bool collect_owners(RzAnalysisBlock *block, void *user) {
	LineOwners *owners = user;
	if (++owners->steps > 1024) {
		return false;
	}
	RzListIter *it;
	RzAnalysisFunction *f;
	rz_list_foreach (block->fcns, it, f) {
		if (++owners->steps > 1024) {
			return false;
		}
		size_t i = 0;
		while (i < owners->count && owners->entries[i] != f->addr) {
			i++;
		}
		if (i == owners->count) {
			if (i == RZ_ARRAY_SIZE(owners->entries)) {
				return false;
			}
			owners->entries[owners->count++] = f->addr;
		}
	}
	return true;
}

/** A source sample is declared; its function ownership is a separate analysis result. */
RZ_IPI bool rz_mcp_line_owners(PJ *j, RzMcp *mcp, ut64 address, bool mapped) {
	LineOwners owners = { 0 };
	bool analyzed = strcmp(mcp->profile, "none") != 0;
	bool complete = !mapped || !analyzed ||
		rz_analysis_blocks_foreach_in(mcp->core->analysis, address, collect_owners, &owners);
	const char *status = !mapped ? "unavailable" : !analyzed ? "not_analyzed"
		: !complete                                      ? "partial"
		: owners.count                                   ? "ok"
								 : "no_match";
	pj_ks(j, "function_status", status);
	pj_ka(j, "functions");
	for (size_t i = 0; i < owners.count; i++) {
		pj_n(j, owners.entries[i]);
	}
	pj_end(j);
	return complete;
}

static RzMcpDebugResult debug_lines(PJ *j, RzMcp *mcp, size_t start, size_t limit) {
	RzCore *core = mcp->core;
	bool complete = true;
	RzBinSourceLineInfo *info = lines(core);
	ut64 shift = 0;
	bool relocated = false;
	bool mapped = line_shift(core, &shift, &relocated);
	pj_ks(j, "source", "binary_line_table");
	bool all_mapped = mapped;
	if (relocated) {
		pj_ks(j, "debug_address_space", "object_va");
	}
	pj_ka(j, "lines");
	size_t i = start, shown = 0;
	for (; info && i < info->samples_count; i++) {
		const RzBinSourceLineSample *sample = &info->samples[i];
		if (rz_bin_source_line_sample_is_closing(sample)) {
			continue;
		}
		if (shown >= limit || (sample->file && rz_str_nlen(sample->file, MCP_DEBUG_PAGE_BYTES) >= MCP_DEBUG_PAGE_BYTES)) {
			break;
		}
		PJ *row = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
		if (!row) {
			break;
		}
		pj_o(row);
		pj_kn(row, "sample_index", i);
		bool valid = mapped && sample->address != UT64_MAX && (!relocated || code_section(row, core, sample->address));
		if (!valid) {
			pj_ks(row, "mapping_reason", "dwarf_pc_unresolved");
		}
		line(row, sample, shift, valid);
		bool owners = rz_mcp_line_owners(row, mcp, sample->address + shift, valid);
		pj_end(row);
		bool accepted = rz_mcp_debug_append(j, row, shown);
		pj_free(row);
		if (!accepted) {
			break;
		}
		all_mapped &= valid;
		complete &= owners;
		shown++;
	}
	pj_end(j);
	pj_kb(j, "mapped", all_mapped && shown);
	if (!info || !info->samples_count) {
		return (RzMcpDebugResult){ "unavailable", "line_table_unavailable", false };
	}
	bool more = i < info->samples_count;
	if (more && !shown) {
		return (RzMcpDebugResult){ "partial", "line_page_budget", false };
	}
	if (more) {
		pj_kn(j, "next_offset", i);
	}
	if (!complete) {
		return (RzMcpDebugResult){ "partial", "function_owner_budget", more };
	}
	if (!all_mapped && shown) {
		return (RzMcpDebugResult){ "partial", "dwarf_pc_unresolved", more };
	}
	return (RzMcpDebugResult){ shown || start ? "ok" : "no_match", NULL, more };
}

/** A later index page does not imply missing or invalid data on the present page. */
RZ_IPI RZ_OWN char *rz_mcp_types(RzMcp *mcp, const char *name, const RzJson *args) {
	RzCore *core = mcp->core;
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	const char *type = json_string(args, "type");
	ut64 requested = offset ? offset->num.u_value : 0;
	size_t start = RZ_MIN(requested, SIZE_MAX);
	size_t count = limit ? limit->num.u_value : 100;
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	RzMcpDebugResult result;
	bool pdb = json_get(args, "pdb_path") != NULL;
	const char *kind = json_string(args, "declaration_kind");
	bool functions = kind && !strcmp(kind, "function");
	bool query_lines = !strcmp(name, "query_debug_lines");
	if (!strcmp(name, "inspect_native_data_type")) {
		RzTypeDB *db = rz_analysis_get_type_db(core->analysis);
		// Lookup first: the type DB applies deferred library loads on demand.
		RzBaseType *t = db && db->types ? rz_type_db_get_base_type(db, type) : NULL;
		size_t indexed = db && db->types ? ht_sp_size(db->types) : 0;
		pj_kn(j, "indexed", indexed);
		pj_ks(j, "scope", "type_database");
		pj_ks(j, "limitations", "Named entry in the active type database; not proof of a debug declaration");
		if (t) {
			PJ *row = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
			size_t remaining = DEBUG_CHILD_LIMIT;
			if (row && declaration(row, db, t, UT64_MAX, MCP_DEBUG_PAGE_BYTES, &remaining)) {
				pj_k(j, "definition");
				pj_j(j, pj_string(row));
				result = (RzMcpDebugResult){ "ok", NULL, false };
			} else {
				result = (RzMcpDebugResult){ "partial", row ? "type_budget_exceeded" : "resource_limit", false };
			}
			pj_free(row);
		} else {
			result = indexed ? (RzMcpDebugResult){ "no_match", "type_unavailable", false }
					 : (RzMcpDebugResult){ "unavailable", "type_database_unavailable", false };
		}
	} else {
		pj_kn(j, "offset", requested);
		pj_kn(j, "limit", count);
		pj_ks(j, "limitations", query_lines ? "Indexed source samples only; function ownership depends on analysis" : "Indexed declarations only; names need not be unique and do not prove runtime layout");
		if (pdb && query_lines) {
			result = rz_mcp_pdb_lines(j, mcp, args, start, count);
		} else if (pdb && functions) {
			result = rz_mcp_pdb_functions(j, mcp, args, type, start, count);
		} else if (pdb) {
			result = rz_mcp_pdb_types(j, core, args, type, start, count);
		} else if (query_lines) {
			result = debug_lines(j, mcp, start, count);
		} else {
			pj_ks(j, "scope", "DWARF");
			result = debug_types(j, core, functions, type, start, count);
		}
		pj_kb(j, "has_more", result.more);
	}
	if (result.reason) {
		pj_ks(j, "reason", result.reason);
	}
	pj_ks(j, "status", result.status);
	pj_kb(j, "partial", strcmp(result.status, "ok") && strcmp(result.status, "no_match"));
	pj_end(j);
	return pj_drain(j);
}

static bool has_type(const RzJson *row, const char *key, RzJsonType type) {
	const RzJson *v = json_get(row, key);
	return v && v->type == type;
}

/** Recheck the encoded size, including escaping, before publishing provider type data. */
RZ_IPI bool rz_mcp_type_fits(const RzJson *value, size_t limit) {
	PJ *copy = pj_new_limited(limit);
	if (!copy) {
		return false;
	}
	rz_json_to_pj(value, copy, false);
	bool fits = pj_string(copy) != NULL;
	pj_free(copy);
	return fits;
}

static bool unsigned_field(const RzJson *row, const char *key) {
	const RzJson *v = json_get(row, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0;
}

static bool nullable_type(const RzJson *row, const char *key) {
	return has_type(row, key, RZ_JSON_STRING) || has_type(row, key, RZ_JSON_NULL);
}

/** Only the common native and embedded DWARF renderer emits this layout. */
static bool valid_layout(const RzJson *row, bool dwarf, size_t *remaining) {
	const char *kind = json_string(row, "kind");
	const RzJson *size = json_get(row, "size_bits");
	if (!kind || (size && (!unsigned_field(row, "size_bits") || !size->num.u_value))) {
		return false;
	}
	size_t fields = (dwarf ? 5 : 3) + !!size;
	if (!strcmp(kind, "atomic") || !strcmp(kind, "typedef")) {
		return row->children.count == fields + !!json_get(row, "type") &&
			(!json_get(row, "type") || nullable_type(row, "type"));
	}
	bool cases = !strcmp(kind, "enum");
	const RzJson *children = json_get(row, cases ? "cases" : "members");
	if ((!cases && strcmp(kind, "struct") && strcmp(kind, "union")) || row->children.count != fields + 1 ||
		!children || children->type != RZ_JSON_ARRAY || children->children.count > *remaining) {
		return false;
	}
	*remaining -= children->children.count;
	for (const RzJson *v = children->children.first; v; v = v->next) {
		if (!json_string(v, "name")) {
			return false;
		}
		if (cases) {
			if (v->children.count != 2 || !has_type(v, "value", RZ_JSON_INTEGER)) {
				return false;
			}
		} else {
			const RzJson *bits = json_get(v, "bitfield_width");
			if (v->children.count != 3 + !!bits || !unsigned_field(v, "offset_bytes") || !nullable_type(v, "type") ||
				(bits && (!unsigned_field(v, "bitfield_width") || !bits->num.u_value))) {
				return false;
			}
		}
	}
	return true;
}

static bool valid_dwarf_function(const RzJson *row, size_t *remaining) {
	const RzJson *vars = json_get(row, "variables");
	if (!vars || vars->type != RZ_JSON_ARRAY || vars->children.count > *remaining ||
		!nullable_type(row, "return_type") || (!unsigned_field(row, "address") && !has_type(row, "address", RZ_JSON_NULL))) {
		return false;
	}
	*remaining -= vars->children.count;
	for (const RzJson *v = vars->children.first; v; v = v->next) {
		if (v->children.count != 4 || !unsigned_field(v, "die_offset") || !json_string(v, "name") ||
			!has_type(v, "parameter", RZ_JSON_BOOLEAN) || !nullable_type(v, "type")) {
			return false;
		}
	}
	HtUU *index = rz_mcp_dwarf_variable_index(vars);
	if (!index) {
		return false;
	}
	ht_uu_free(index);
	return true;
}

static bool bounded_field(const RzJson *row, const char *key, ut64 max) {
	return unsigned_field(row, key) && json_get(row, key)->num.u_value <= max;
}

/** TPI definitions are ordered by index; each spelling must refer to its own member type. */
static bool valid_pdb_layout(const RzJson *row, const char *kind) {
	const RzJson *members = json_get(row, "members"), *size = json_get(row, "size_bits");
	if ((strcmp(kind, "class") && strcmp(kind, "struct") && strcmp(kind, "union")) ||
		!bounded_field(row, "type_index", UT32_MAX) || json_get(row, "type_index")->num.u_value < 0x1000 ||
		!members || members->type != RZ_JSON_ARRAY || !has_type(row, "incomplete", RZ_JSON_BOOLEAN) ||
		row->children.count != 7 + !!size || (size && (!unsigned_field(row, "size_bits") || !size->num.u_value || size->num.u_value % 8))) {
		return false;
	}
	for (const RzJson *v = members->children.first; v; v = v->next) {
		const RzJson *detail = json_get(v, "type_detail");
		if (!json_string(v, "name") || v->children.count != 5 || !unsigned_field(v, "offset_bytes") ||
			!bounded_field(v, "type_index", UT32_MAX) || !bounded_field(detail, "type_index", UT32_MAX) ||
			json_get(v, "type_index")->num.u_value != json_get(detail, "type_index")->num.u_value) {
			return false;
		}
		if (has_type(v, "type", RZ_JSON_NULL)) {
			if (!json_get(row, "incomplete")->num.u_value || !json_string(detail, "reason")) {
				return false;
			}
		} else if (!json_string(v, "type") || !json_string(detail, "kind") || json_get(detail, "reason")) {
			return false;
		}
	}
	return true;
}

static bool pdb_index(const RzJson *row, const char *key, ut64 expected) {
	return bounded_field(row, key, UT32_MAX) && json_get(row, key)->num.u_value == expected;
}

static bool pdb_spelling(const RzJson *row, const char *key, const RzJson *detail, ut64 index, bool incomplete) {
	if (has_type(row, key, RZ_JSON_NULL)) {
		return incomplete && json_string(detail, "reason") && pdb_index(detail, "type_index", index);
	}
	return json_string(row, key) && json_string(detail, "kind") && !json_get(detail, "reason") &&
		pdb_index(detail, "type_index", index);
}

/** An unresolved IPI item is not a TPI type, even when the two indices coincide. */
static bool pdb_signature(const RzJson *row, bool root, bool incomplete) {
	const RzJson *signature = json_get(row, "signature_detail");
	if (json_get(row, "ipi_reason")) {
		if (!incomplete || !json_string(row, "ipi_reason") || !bounded_field(row, "ipi_index", UT32_MAX)) {
			return false;
		}
		if (!root) {
			return !signature && !json_get(row, "signature") && !json_get(row, "type_index");
		}
		if (!pdb_index(row, "type_index", 0)) {
			return false;
		}
	} else if (!root || json_get(row, "ipi_index")) {
		if (!bounded_field(row, "ipi_index", UT32_MAX) || !bounded_field(row, "ipi_offset", UT32_MAX) ||
			!json_string(row, "ipi_name") ||
			bounded_field(row, "parent_scope_id", UT32_MAX) == bounded_field(row, "class_type_index", UT32_MAX)) {
			return false;
		}
	}
	if (!bounded_field(row, "type_index", UT32_MAX)) {
		return false;
	}
	if (root) {
		const RzJson *ret = json_get(row, "return_type_detail");
		if (!bounded_field(row, "return_type_index", UT32_MAX) ||
			!pdb_spelling(row, "return_type", ret, json_get(row, "return_type_index")->num.u_value, incomplete)) {
			return false;
		}
	}
	ut64 index = json_get(row, "type_index")->num.u_value;
	/* Invalid procedure records use the zero sentinel rather than decoding an unrelated leaf. */
	if (root && incomplete && has_type(row, "signature", RZ_JSON_NULL) && pdb_index(signature, "type_index", 0)) {
		return pdb_index(row, "return_type_index", 0) && json_string(signature, "reason");
	}
	if (!pdb_spelling(row, "signature", signature, index, incomplete)) {
		return false;
	}
	if (has_type(row, "signature", RZ_JSON_NULL)) {
		return true;
	}
	const char *kind = json_string(signature, "kind");
	const RzJson *params = json_get(signature, "parameters");
	const RzJson *ret = json_get(signature, "returns");
	if (index < 0x1000 || (strcmp(kind, "procedure") && strcmp(kind, "member_function")) ||
		!params || params->type != RZ_JSON_ARRAY || !bounded_field(signature, "parameter_count", UT16_MAX) ||
		!has_type(signature, "variadic", RZ_JSON_BOOLEAN) || !bounded_field(ret, "type_index", UT32_MAX) ||
		(root && !pdb_index(row, "return_type_index", json_get(ret, "type_index")->num.u_value))) {
		return false;
	}
	for (const RzJson *param = params->children.first; param; param = param->next) {
		if (!bounded_field(param, "type_index", UT32_MAX) || !json_string(param, "kind") || json_get(param, "reason")) {
			return false;
		}
	}
	ut64 count = json_get(signature, "parameter_count")->num.u_value;
	return count == params->children.count || (json_get(signature, "variadic")->num.u_value && count == params->children.count + 1);
}

static bool pdb_local(const RzJson *v, bool incomplete) {
	const char *storage = json_string(v, "storage");
	bool local = RZ_STR_EQ(storage, "local");
	bool reg = RZ_STR_EQ(storage, "register") || RZ_STR_EQ(storage, "register_relative");
	bool relative = RZ_STR_EQ(storage, "frame_relative") || RZ_STR_EQ(storage, "register_relative");
	const RzJson *disp = json_get(v, "displacement");
	return (local || reg || relative) && json_string(v, "name") && bounded_field(v, "type_index", UT32_MAX) &&
		has_type(v, "parameter", local ? RZ_JSON_BOOLEAN : RZ_JSON_NULL) &&
		(reg ? bounded_field(v, "codeview_register", UT16_MAX) : !json_get(v, "codeview_register")) &&
		(relative ? disp && disp->type == RZ_JSON_INTEGER && disp->num.dbl_value >= ST32_MIN && disp->num.dbl_value <= ST32_MAX : !disp) &&
		pdb_spelling(v, "type", json_get(v, "type_detail"), json_get(v, "type_index")->num.u_value, incomplete);
}

/** Merge the two ordered streams so direct locals cannot fall inside a child scope. */
static bool valid_pdb_scope(const RzJson *row, unsigned depth, bool partial) {
	if (row->type != RZ_JSON_OBJECT || row->children.count > 40 ||
		!bounded_field(row, "module_stream", UT16_MAX) || !bounded_field(row, "symbol_offset", UT32_MAX) ||
		!bounded_field(row, "end_offset", UT32_MAX) || !has_type(row, "incomplete", RZ_JSON_BOOLEAN)) {
		return false;
	}
	ut64 owner = json_get(row, "symbol_offset")->num.u_value;
	ut64 end = json_get(row, "end_offset")->num.u_value;
	bool incomplete = json_get(row, "incomplete")->num.u_value;
	bool block = RZ_STR_EQ(json_string(row, "kind"), "block");
	if (owner < 4 || end <= owner || (block ? !bounded_field(row, "code_size", UT32_MAX) : !pdb_signature(row, !depth, incomplete))) {
		return false;
	}
	if (!depth || block) {
		if (!RZ_STR_EQ(json_string(row, "source"), "PDB") || !RZ_STR_EQ(json_string(row, "basis"), "declared") ||
			!bounded_field(row, "section_index", UT16_MAX) || !bounded_field(row, "section_offset", UT32_MAX) ||
			!(unsigned_field(row, "address") ? bounded_field(row, "debug_address", UT32_MAX) && !json_get(row, "mapping_reason")
							 : partial && has_type(row, "address", RZ_JSON_NULL) && RZ_STR_EQ(json_string(row, "mapping_reason"), "pdb_rva_unresolved"))) {
			return false;
		}
	} else if (!RZ_STR_EQ(json_string(row, "kind"), "inline") || !bounded_field(row, "annotation_bytes", UT32_MAX)) {
		return false;
	}
	const RzJson *vars = json_get(row, "variables"), *scopes = json_get(row, "scopes");
	const char *reason = json_string(row, "scope_reason");
	if (depth == 16) {
		return incomplete && !vars && !scopes && RZ_STR_EQ(reason, "scope_depth_limit");
	}
	if (!vars || vars->type != RZ_JSON_ARRAY || (!scopes && !reason) || (scopes && scopes->type != RZ_JSON_ARRAY) ||
		(json_get(row, "scope_reason") && (!incomplete || !(RZ_STR_EQ(reason, "invalid_scope") || RZ_STR_EQ(reason, "scope_budget"))))) {
		return false;
	}
	ut64 previous = owner;
	const RzJson *v = vars->children.first, *s = scopes ? scopes->children.first : NULL;
	while (v || s) {
		if ((v && (v->type != RZ_JSON_OBJECT || v->children.count > 11 || !bounded_field(v, "symbol_offset", UT32_MAX))) ||
			(s && (s->type != RZ_JSON_OBJECT || s->children.count > 40 || !bounded_field(s, "symbol_offset", UT32_MAX)))) {
			return false;
		}
		bool local = !s || (v && json_get(v, "symbol_offset")->num.u_value < json_get(s, "symbol_offset")->num.u_value);
		const RzJson *child = local ? v : s;
		ut64 at = json_get(child, "symbol_offset")->num.u_value;
		if (at <= previous || at >= end || !pdb_index(child, "module_stream", json_get(row, "module_stream")->num.u_value) ||
			!pdb_index(child, "scope_offset", owner)) {
			return false;
		}
		if (local) {
			if (!pdb_local(v, incomplete)) {
				return false;
			}
			previous = at;
			v = v->next;
		} else {
			if (!valid_pdb_scope(s, depth + 1, partial) || (!incomplete && json_get(s, "incomplete")->num.u_value)) {
				return false;
			}
			previous = json_get(s, "end_offset")->num.u_value;
			if (previous >= end) {
				return false;
			}
			s = s->next;
		}
	}
	return true;
}

static bool valid_declaration(const RzJson *row, bool pdb, bool partial, const RzJson *args, size_t *remaining) {
	const char *source = json_string(row, "source");
	const char *basis = json_string(row, "basis");
	const char *kind = json_string(row, "kind");
	const char *name = json_string(row, "name");
	const char *filter = json_string(args, "type");
	const char *selector = json_string(args, "declaration_kind");
	bool function = selector && !strcmp(selector, "function");
	if (!source || strcmp(source, pdb ? "PDB" : "DWARF") || !basis || strcmp(basis, "declared") ||
		!name || (filter && strcmp(filter, name)) || !kind || function != !strcmp(kind, "function") ||
		!unsigned_field(row, pdb ? "type_index" : "die_offset")) {
		return false;
	}
	if (!pdb) {
		return function ? valid_dwarf_function(row, remaining) : valid_layout(row, true, remaining);
	}
	if (!function) {
		return valid_pdb_layout(row, kind);
	}
	return valid_pdb_scope(row, 0, partial);
}

/** OMAP translation and final address validation are distinct: translation alone is not a mapping. */
static bool valid_pdb_sample(const RzJson *row, bool mapped, bool partial) {
	const char *omap = json_string(row, "omap_status");
	const RzJson *original = json_get(row, "original_rva");
	const char *file = json_string(row, "file");
	if (!RZ_STR_EQ(json_string(row, "basis"), "declared") || !bounded_field(row, "module_stream", UT16_MAX) ||
		!bounded_field(row, "line_offset", UT32_MAX) || !bounded_field(row, "section_index", UT16_MAX) ||
		!bounded_field(row, "section_offset", UT32_MAX) || !bounded_field(row, "line", 0xffffff) ||
		!json_get(row, "line")->num.u_value || !bounded_field(row, "column", UT16_MAX) ||
		(mapped && !bounded_field(row, "debug_address", UT32_MAX)) ||
		(!file && (!partial || !RZ_STR_EQ(json_string(row, "reason"), "pdb_filename_unavailable"))) ||
		row->children.count != 14 + !!omap + !!original) {
		return false;
	}
	if (!omap) {
		return !original;
	}
	if (mapped && strcmp(omap, "translated")) {
		return false;
	}
	if (!strcmp(omap, "invalid_source")) {
		return !original;
	}
	return bounded_field(row, "original_rva", UT32_MAX) &&
		(!strcmp(omap, "translated") || !strcmp(omap, "unmapped") || !strcmp(omap, "missing_forward_map"));
}

static bool valid_embedded_sample(const RzJson *row, bool mapped, bool relocated) {
	const char *file = json_string(row, "file"), *section = json_string(row, "section");
	bool located = mapped && relocated;
	return (unsigned_field(row, "debug_address") || (!mapped && has_type(row, "debug_address", RZ_JSON_NULL))) &&
		(!section || located) && (!located || unsigned_field(row, "section_offset")) &&
		row->children.count == 8 + !mapped + !!file + !!section + located;
}

/** Only publish debug evidence whose source identity and page boundaries match the request. */
RZ_IPI bool rz_mcp_valid_debug(const char *name, const RzJson *result, const RzJson *args, bool analyzed) {
	const char *status = json_string(result, "status");
	bool ok = !strcmp(status, "ok");
	bool empty = !strcmp(status, "no_match");
	bool absent = !strcmp(status, "unavailable") || !strcmp(status, "failed");
	bool partial = !strcmp(status, "partial");
	if ((!ok && !empty && !absent && !partial) ||
		json_get(result, "partial")->num.u_value != (absent || partial) ||
		((absent || partial) && !json_string(result, "reason"))) {
		return false;
	}
	size_t children = DEBUG_CHILD_LIMIT;
	if (!strcmp(name, "inspect_native_data_type")) {
		const RzJson *def = json_get(result, "definition");
		const char *reason = json_string(result, "reason");
		ut64 indexed = json_get(result, "indexed")->num.u_value;
		if (!RZ_STR_EQ(json_string(result, "scope"), "type_database") || !unsigned_field(result, "indexed")) {
			return false;
		}
		if (ok) {
			return indexed && !json_get(result, "reason") && RZ_STR_EQ(json_string(def, "basis"), "type_database") &&
				RZ_STR_EQ(json_string(def, "name"), json_string(args, "type")) && valid_layout(def, false, &children) && rz_mcp_type_fits(def, MCP_DEBUG_PAGE_BYTES);
		}
		if (def) {
			return false;
		}
		if (!indexed) {
			return !strcmp(status, "unavailable") && RZ_STR_EQ(reason, "type_database_unavailable");
		}
		return empty ? RZ_STR_EQ(reason, "type_unavailable") : partial && (RZ_STR_EQ(reason, "type_budget_exceeded") || RZ_STR_EQ(reason, "resource_limit"));
	}
	bool pdb = json_get(args, "pdb_path") != NULL;
	bool samples = !strcmp(name, "query_debug_lines");
	const char *source = json_string(result, samples ? "source" : "scope");
	const char *expected = json_string(args, "pdb_sha256");
	const char *hash = json_string(result, "pdb_sha256");
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	ut64 start = offset ? offset->num.u_value : 0;
	ut64 count = limit ? limit->num.u_value : 100;
	const RzJson *rows = json_get(result, samples ? "lines" : "declarations");
	size_t shown = rows->children.count;
	const RzJson *next = json_get(result, "next_offset");
	bool more = json_get(result, "has_more")->num.u_value;
	if (strcmp(source, pdb ? "PDB" : samples ? "binary_line_table"
						 : "DWARF") ||
		json_get(result, "offset")->num.u_value != start || json_get(result, "limit")->num.u_value != count ||
		shown > count || !rz_mcp_type_fits(rows, MCP_DEBUG_PAGE_BYTES) || ((empty || absent) && shown) || (!shown && !start && ok) ||
		more != !!next || (next && (!shown || next->type != RZ_JSON_INTEGER || next->num.u_value < start + shown))) {
		return false;
	}
	if (hash && (!pdb || strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64)) {
		return false;
	}
	if (pdb && !absent && (!hash || !json_string(result, "guid_age") || (start && !expected) || (expected && strcmp(expected, hash)))) {
		return false;
	}
	if (!samples) {
		ut64 indexed = json_get(result, "indexed")->num.u_value;
		ut64 remaining = start < indexed ? indexed - start : 0;
		if (!unsigned_field(result, "indexed") || (!pdb && indexed > 65536)) {
			return false;
		}
		if (pdb && partial && !shown && remaining && !more && RZ_STR_EQ(json_string(result, "reason"), "pdb_page_budget")) {
			return true;
		}
		if (!pdb && partial && !shown && remaining && !more &&
			(RZ_STR_EQ(json_string(result, "reason"), "dwarf_page_budget") ||
				RZ_STR_EQ(json_string(result, "reason"), "dwarf_index_incomplete"))) {
			return true;
		}
		if (shown > remaining || more != (shown < remaining) || (next && next->num.u_value != start + shown) ||
			(ok && !indexed) || ((empty || absent) && indexed)) {
			return false;
		}
		const RzJson *previous = NULL;
		for (const RzJson *row = rows->children.first; row; row = row->next) {
			if (!valid_declaration(row, pdb, partial, args, &children)) {
				return false;
			}
			if (pdb && !partial && (json_get(row, "incomplete")->num.u_value || has_type(row, "address", RZ_JSON_NULL))) {
				return false;
			}
			if (!pdb || !RZ_STR_EQ(json_string(row, "kind"), "function")) {
				const RzJson *position = json_get(row, pdb ? "type_index" : "die_offset");
				if (previous && position->num.u_value <= previous->num.u_value) {
					return false;
				}
				previous = position;
			}
		}
		return true;
	}
	const char *space = json_string(result, "debug_address_space");
	const char *reason = json_string(result, "reason");
	if ((pdb ? !RZ_STR_EQ(space, "rva") : json_get(result, "debug_address_space") && !RZ_STR_EQ(space, "object_va")) ||
		((ok || empty) && json_get(result, "reason")) || (empty && (pdb || start))) {
		return false;
	}
	bool mapped = shown != 0, owner_limit = false, have_shift = false;
	ut64 ordinal = start, shift = 0;
	for (const RzJson *row = rows->children.first; row; row = row->next) {
		const RzJson *index = json_get(row, "sample_index");
		const char *origin = json_string(row, "source");
		if (!index || index->type != RZ_JSON_INTEGER || index->num.u_value > ST64_MAX ||
			index->num.u_value < ordinal || (pdb && index->num.u_value != ordinal) ||
			!origin || strcmp(source, origin) || !bounded_field(row, "line", UT32_MAX) ||
			!bounded_field(row, "column", UT32_MAX) || !has_type(row, "functions", RZ_JSON_ARRAY)) {
			return false;
		}
		const RzJson *owners = json_get(row, "functions");
		const char *ownership = json_string(row, "function_status");
		bool valid = unsigned_field(row, "address");
		if (pdb ? !valid_pdb_sample(row, valid, partial) : !valid_embedded_sample(row, valid, !!space)) {
			return false;
		}
		if (valid) {
			ut64 delta = json_get(row, "address")->num.u_value - json_get(row, "debug_address")->num.u_value;
			if (json_get(row, "mapping_reason") || (have_shift && shift != delta)) {
				return false;
			}
			shift = delta;
			have_shift = true;
		}
		const char *expected_owner = !valid ? "unavailable" : !analyzed ? "not_analyzed"
			: owners->children.count                                ? "ok"
										: "no_match";
		bool truncated = valid && analyzed && partial && ownership && !strcmp(ownership, "partial");
		if (!ownership || owners->children.count > 64 || ((!valid || !analyzed) && owners->children.count) ||
			(!truncated && strcmp(ownership, expected_owner))) {
			return false;
		}
		owner_limit |= truncated;
		for (const RzJson *owner = owners->children.first; owner; owner = owner->next) {
			if (owner->type != RZ_JSON_INTEGER || owner->num.dbl_value < 0) {
				return false;
			}
			for (const RzJson *prev = owners->children.first; prev != owner; prev = prev->next) {
				if (owner->num.u_value == prev->num.u_value) {
					return false;
				}
			}
		}
		ordinal = index->num.u_value + 1;
		if (!valid) {
			if (!has_type(row, "address", RZ_JSON_NULL) || !partial ||
				!RZ_STR_EQ(json_string(row, "mapping_reason"), pdb ? "pdb_rva_unresolved" : "dwarf_pc_unresolved")) {
				return false;
			}
			mapped = false;
		}
	}
	if (!pdb && partial && !(owner_limit ? RZ_STR_EQ(reason, "function_owner_budget") : shown ? !mapped && RZ_STR_EQ(reason, "dwarf_pc_unresolved")
												  : RZ_STR_EQ(reason, "line_page_budget"))) {
		return false;
	}
	return mapped == json_get(result, "mapped")->num.u_value &&
		(!next || (pdb ? next->num.u_value == ordinal : next->num.u_value >= ordinal));
}

/** Save a reviewable index, not a serialized engine image to trust on reload. */
RZ_IPI void rz_mcp_snapshot_index(PJ *j, RzCore *core) {
	RzList *functions = rz_analysis_function_list(core->analysis);
	RzListIter *it;
	RzAnalysisFunction *f;
	bool partial = false;
	size_t budget = 8 * 1024 * 1024;
	pj_kn(j, "fingerprint_version", 1);
	pj_ka(j, "functions");
	rz_list_foreach (functions, it, f) {
		if (!pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_DEBUG_PAGE_BYTES) {
			partial = true;
			break;
		}
		PJ *row = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
		if (!row) {
			partial = true;
			break;
		}
		pj_o(row);
		pj_kn(row, "address", f->addr);
		pj_ks(row, "name", f->name);
		char *signature = rz_analysis_function_get_signature(f);
		if (signature) {
			pj_ks(row, "signature", signature);
			free(signature);
		}
		const char *comment = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, f->addr);
		if (comment) {
			pj_ks(row, "comment", comment);
		}
		if (!rz_mcp_fingerprint(row, core, f, &budget)) {
			pj_ks(row, "fingerprint_unavailable", budget ? "unsupported_or_incomplete_body" : "budget");
		}
		if (!rz_mcp_function_types(row, core, f)) {
			pj_free(row);
			partial = true;
			break;
		}
		RzList *refs = rz_analysis_function_get_xrefs_from(f);
		RzListIter *ri;
		RzAnalysisXRef *ref;
		pj_ka(row, "calls");
		rz_list_foreach (refs, ri, ref) {
			if (!pj_string(row)) {
				break;
			}
			if (ref->type == RZ_ANALYSIS_XREF_TYPE_CALL) {
				pj_o(row);
				pj_kn(row, "site", ref->from);
				pj_kn(row, "target", ref->to);
				pj_end(row);
			}
		}
		rz_list_free(refs);
		pj_end(row);
		pj_end(row);
		if (!pj_string(row) || rz_strbuf_length(&j->sb) + rz_strbuf_length(&row->sb) + 2 > MCP_DEBUG_PAGE_BYTES) {
			pj_free(row);
			partial = true;
			break;
		}
		pj_j(j, pj_string(row));
		pj_free(row);
	}
	pj_end(j);
	RzMcpDebugResult types = debug_types(j, core, false, NULL, 0, 65536);
	partial |= types.more || !strcmp(types.status, "partial");
	pj_kb(j, "index_truncated", partial);
}
