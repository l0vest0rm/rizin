// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_graph.h"
#include <rz_vector.h>
#include <rz_il/rz_il_opcodes.h>

RZ_IPI size_t rz_mcp_node_index(const Graph *g, ut64 address) {
	for (size_t i = 0; i < g->count; i++) {
		if (g->nodes[i].address == address) {
			return i;
		}
	}
	return SIZE_MAX;
}

/** Charge each inspected instruction or index entry, not just emitted edges. */
RZ_IPI bool rz_mcp_graph_step(Graph *g) {
	if (g->index_steps == g->max_index_steps) {
		g->index_exhausted = g->truncated = true;
		return false;
	}
	g->index_steps++;
	return true;
}

typedef struct {
	Graph *budget;
	RzPVector *refs;
	bool data;
	bool failed;
} ReferenceScan;

static bool select_reference(void *user, const ut64 key, const void *value) {
	ReferenceScan *scan = user;
	if (!rz_mcp_graph_step(scan->budget)) {
		return false;
	}
	const RzAnalysisXRef *ref = value;
	bool data = ref->type == RZ_ANALYSIS_XREF_TYPE_DATA || ref->type == RZ_ANALYSIS_XREF_TYPE_STRING;
	if ((scan->data ? data : ref->type == RZ_ANALYSIS_XREF_TYPE_CALL) &&
		!rz_pvector_push(scan->refs, (void *)ref)) {
		scan->failed = true;
		return false;
	}
	return true;
}

static int compare_reference(const void *a, const void *b, void *user) {
	const RzAnalysisXRef *left = a, *right = b;
	if (left->from != right->from) {
		return left->from < right->from ? -1 : 1;
	}
	return (left->to > right->to) - (left->to < right->to);
}

/** Borrow matching rows only during this synchronous read of the analysis index. */
static bool scan_references(Graph *g, RzAnalysisFunction *f, bool incoming, bool data, RzPVector *refs) {
	HtUP *index = incoming ? rz_analysis_get_xrefs_to(f->analysis) : rz_analysis_get_xrefs_from(f->analysis);
	if (!index || !f->bbs) {
		return false;
	}
	ReferenceScan scan = { g, refs, data, false };
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		for (size_t i = 0; i < bb->ninstr; i++) {
			if (!rz_mcp_graph_step(g)) {
				goto done;
			}
			ut64 at = rz_analysis_block_get_op_addr(bb, i);
			HtUP *bucket = ht_up_find(index, at, NULL);
			if (bucket) {
				ht_up_foreach(bucket, select_reference, &scan);
				if (scan.failed) {
					return false;
				}
				if (g->index_exhausted) {
					goto done;
				}
			}
		}
	}
done:
	rz_pvector_sort(refs, compare_reference, NULL);
	return true;
}

/** Collect only data/string references under the same index budget as the graph walk. */
RZ_IPI void rz_mcp_function_strings(PJ *j, RzCore *core, RzAnalysisFunction *f) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	Graph scan = { .max_index_steps = MCP_INDEX_STEP_LIMIT };
	RzPVector refs;
	rz_pvector_init(&refs, NULL);
	pj_ko(j, "strings");
	pj_ks(j, "basis", "derived");
	if (!obj || !scan_references(&scan, f, false, true, &refs)) {
		pj_ks(j, "status", "unavailable");
		pj_ks(j, "reason", "reference_index_unavailable");
		goto done;
	}
	pj_ks(j, "status", "partial");
	pj_ks(j, "limitations", "Only exact indexed string references; indirect references may be absent");
	pj_kn(j, "index_steps", scan.index_steps);
	pj_kn(j, "max_index_steps", scan.max_index_steps);
	pj_kb(j, "index_exhausted", scan.index_exhausted);
	pj_ka(j, "value");
	size_t count = 0, remaining = MCP_STRING_FACET_BYTES;
	const char *reason = scan.index_exhausted ? "index_step_limit" : NULL;
	void **it;
	rz_pvector_foreach (&refs, it) {
		const RzAnalysisXRef *ref = *it;
		// The loader indexes image VAs; analysis references use the rebased address.
		RzBinString *str = rz_bin_object_get_string_at(obj, ref->to - obj->baddr_shift, true);
		if (!str || !str->string) {
			continue;
		}
		if (count == MCP_CALL_EDGE_LIMIT || rz_str_nlen(str->string, remaining + 1) > remaining) {
			reason = "facet_budget_exceeded";
			break;
		}
		PJ *row = pj_new_limited(remaining);
		if (!row) {
			reason = "resource_limit";
			break;
		}
		pj_o(row);
		pj_ks(row, "string", str->string);
		pj_kn(row, "site", ref->from);
		pj_kn(row, "address", ref->to);
		pj_end(row);
		size_t size = rz_strbuf_length(&row->sb) + !!count;
		if (!pj_string(row) || size > remaining) {
			pj_free(row);
			reason = "facet_budget_exceeded";
			break;
		}
		remaining -= size;
		pj_j(j, pj_string(row));
		pj_free(row);
		count++;
	}
	pj_end(j);
	pj_kb(j, "truncated", !!reason);
	if (reason) {
		pj_ks(j, "reason", reason);
	}
done:
	pj_end(j);
	rz_pvector_fini(&refs);
}

/** BFS expands each function once but retains every indexed call site, including back edges. */
static bool traverse(Graph *g, RzAnalysisFunction *root) {
	g->nodes[g->count++] = (Node){ .address = root->addr, .name = root->name };
	for (size_t i = 0; i < g->count; i++) {
		Node *node = g->nodes + i;
		RzAnalysisFunction *f = i ? rz_analysis_get_function_at(root->analysis, node->address) : root;
		if (!f) {
			g->unknown++;
			continue;
		}
		RzPVector refs;
		rz_pvector_init(&refs, NULL);
		if (!scan_references(g, f, g->reverse, false, &refs)) {
			rz_pvector_fini(&refs);
			return false;
		}
		void **it;
		const RzAnalysisXRef *previous = NULL;
		rz_pvector_foreach (&refs, it) {
			const RzAnalysisXRef *ref = *it;
			if (previous && previous->from == ref->from && previous->to == ref->to) {
				continue;
			}
			previous = ref;
			if (g->edge_count >= g->max_edges) {
				g->truncated = true;
				rz_pvector_fini(&refs);
				return true;
			}
			ut64 addr = g->reverse ? ref->from : ref->to;
			RzAnalysisFunction *next = rz_analysis_get_function_at(root->analysis, addr);
			if (!next) {
				next = rz_analysis_first_function_in(root->analysis, addr);
			}
			if (!next) {
				g->unknown++;
				continue;
			}
			size_t other = rz_mcp_node_index(g, next->addr);
			if (other == SIZE_MAX) {
				if (node->depth == g->max_depth || g->count == g->max_nodes) {
					g->truncated = true;
					continue;
				}
				other = g->count++;
				g->nodes[other] = (Node){ .address = next->addr, .name = next->name, .depth = node->depth + 1 };
			}
			g->edges[g->edge_count++] = (Edge){
				.from = g->reverse ? other : i, .to = g->reverse ? i : other,
				.site = ref->from, .target = ref->to
			};
		}
		rz_pvector_fini(&refs);
		if (g->index_exhausted) {
			break;
		}
	}
	return true;
}

static void emit_edge(PJ *j, const Graph *g, const Edge *edge) {
	pj_o(j);
	pj_kn(j, "caller", g->nodes[edge->from].address);
	pj_kn(j, "callee", g->nodes[edge->to].address);
	pj_kn(j, "site", edge->site);
	pj_kn(j, "target", edge->target);
	pj_ks(j, "source", edge->record ? "retained_call" : "call_xref");
	if (edge->record) {
		pj_ks(j, "evidence_id", edge->record);
		pj_ks(j, "path", edge->path);
	}
	pj_ks(j, "confidence", "derived");
	pj_end(j);
}

typedef struct {
	PJ *out;
	const RzJson *cursor;
	const Edge *stack[32];
	size_t remaining;
	bool invalid;
} PathWalk;

/** Index advancing edges once, preserving the original order of parallel call sites. */
static void predecessors(Graph *g) {
	for (size_t i = g->edge_count; i; i--) {
		Edge *edge = g->edges + i - 1;
		Node *to = g->nodes + edge->to;
		if (g->nodes[edge->from].depth + 1 == to->depth) {
			edge->next = to->incoming;
			to->incoming = i;
		}
	}
}

/** Emit or verify the exact bounded prefix, without rescanning the graph at each hop. */
static bool paths(PathWalk *walk, const Graph *g, size_t index, size_t length) {
	const Node *node = g->nodes + index;
	if (!node->depth) {
		if (!walk->remaining) {
			return false;
		}
		walk->remaining--;
		if (walk->out) {
			pj_a(walk->out);
			for (size_t i = 0; i < length; i++) {
				emit_edge(walk->out, g, walk->stack[i]);
			}
			pj_end(walk->out);
			return true;
		}
		const RzJson *path = walk->cursor;
		if (!path || path->children.count != length) {
			walk->invalid = true;
			return false;
		}
		size_t i = 0;
		for (const RzJson *edge = path->children.first; edge; edge = edge->next) {
			if (!rz_json_eq(edge, walk->stack[i++]->row)) {
				walk->invalid = true;
				return false;
			}
		}
		walk->cursor = path->next;
		return true;
	}
	for (size_t i = node->incoming; i;) {
		const Edge *edge = g->edges + i - 1;
		walk->stack[node->depth - 1] = edge;
		if (!paths(walk, g, edge->from, length)) {
			return false;
		}
		i = edge->next;
	}
	return true;
}

static size_t bound(const RzJson *args, const char *key, size_t fallback) {
	const RzJson *value = json_get(args, key);
	return value ? value->num.u_value : fallback;
}

typedef struct {
	const RzAnalysisXRef **rows;
	ut64 skip;
	size_t remaining;
} ReferencePage;

static bool collect_reference(void *user, const ut64 site, const void *value) {
	ReferencePage *page = user;
	if (page->skip) {
		page->skip--;
		return true;
	}
	*page->rows++ = value;
	return --page->remaining != 0;
}

/** Borrow only the requested window. Unlike listxrefs, UT64_MAX is not a wildcard. */
RZ_IPI bool rz_mcp_reference_page(RzAnalysis *analysis, ut64 address, bool incoming,
	ut64 offset, size_t limit, const RzAnalysisXRef **rows, size_t *total) {
	HtUP *index = incoming ? rz_analysis_get_xrefs_to(analysis) : rz_analysis_get_xrefs_from(analysis);
	if (!index || !limit) {
		return false;
	}
	HtUP *refs = ht_up_find(index, address, NULL);
	*total = refs ? ht_up_size(refs) : 0;
	if (offset >= *total) {
		return true;
	}
	ReferencePage page = { rows, offset, limit };
	ht_up_foreach(refs, collect_reference, &page);
	return limit - page.remaining == RZ_MIN(limit, *total - offset);
}

#define FACET_REFERENCES 64

static bool reference_parameter(const char *key) {
	return !strcmp(key, "analysis_id") || !strcmp(key, "detail") || !strcmp(key, "token_budget") || !strcmp(key, "max_result_bytes");
}

/** Share the exact incoming index and page shape between a function facet and standalone queries. */
RZ_IPI bool rz_mcp_references(PJ *j, RzAnalysis *analysis, ut64 address, const RzJson *args, bool facet) {
	const RzAnalysisXRef *rows[500];
	ut64 offset = facet ? 0 : bound(args, "offset", 0);
	size_t limit = facet ? FACET_REFERENCES : bound(args, "limit", 100);
	size_t total;
	if (limit > RZ_ARRAY_SIZE(rows) || !rz_mcp_reference_page(analysis, address, true, offset, limit, rows, &total)) {
		if (facet) {
			pj_ks(j, "basis", "unknown");
			pj_ks(j, "status", "unavailable");
			pj_ks(j, "reason", "reference_index_unavailable");
		}
		return false;
	}
	if (facet) {
		pj_ks(j, "basis", "derived");
		pj_ks(j, "status", total > limit ? "partial" : "ok");
		if (total > limit) {
			pj_ks(j, "reason", "reference_limit");
		}
		pj_k(j, "value");
	}
	pj_o(j);
	pj_kn(j, "address", address);
	pj_ks(j, "status", total ? "ok" : "no_match");
	pj_kn(j, "total", total);
	pj_kn(j, "offset", offset);
	pj_kn(j, "limit", limit);
	pj_ka(j, "items");
	for (size_t i = 0; i < limit && offset + i < total; i++) {
		const RzAnalysisXRef *ref = rows[i];
		pj_o(j);
		pj_kn(j, "site", ref->from);
		pj_kn(j, "target", ref->to);
		pj_ks(j, "kind", rz_analysis_xrefs_type_tostring(ref->type));
		pj_ks(j, "source", "analysis");
		pj_ks(j, "basis", "derived");
		pj_end(j);
	}
	pj_end(j);
	if (offset < total && total - offset > limit) {
		pj_kn(j, "next_offset", offset + limit);
		pj_ko(j, "next");
		pj_ks(j, "tool", "procedure_references");
		pj_ko(j, "arguments");
		char selector[32];
		snprintf(selector, sizeof(selector), "0x%" PFMT64x, address);
		pj_ks(j, "procedure", selector);
		pj_kn(j, "offset", offset + limit);
		pj_kn(j, "limit", limit);
		for (const RzJson *v = args->children.first; v; v = v->next) {
			if (reference_parameter(v->key)) {
				rz_json_to_pj(v, j, true);
			}
		}
		pj_end(j);
		pj_end(j);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_ks(j, "limitations", "Exact analysis address; index order within this revision only. Absence does not exclude runtime references.");
	pj_end(j);
	return !facet || total <= limit;
}

static bool reference_number(const RzJson *obj, const char *key, ut64 n) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0 && v->num.u_value == n;
}

/** Continuations can only advance this address in the same analysis and delivery scope. */
static bool reference_next(const RzJson *link, const RzJson *args, ut64 address, ut64 next, ut64 limit) {
	const RzJson *params = json_get(link, "arguments");
	char selector[32];
	snprintf(selector, sizeof(selector), "0x%" PFMT64x, address);
	if (!RZ_STR_EQ(json_string(link, "tool"), "procedure_references") || link->children.count != 2 ||
		!RZ_STR_EQ(json_string(params, "procedure"), selector) ||
		!reference_number(params, "offset", next) || !reference_number(params, "limit", limit)) {
		return false;
	}
	size_t count = 3;
	for (const RzJson *v = args->children.first; v; v = v->next) {
		if (reference_parameter(v->key)) {
			const RzJson *copy = json_get(params, v->key);
			if (!copy || copy->type != v->type || !rz_json_eq(copy, v)) {
				return false;
			}
			count++;
		}
	}
	return params->children.count == count;
}

static bool reference_kind(const char *kind) {
	return kind && (!strcmp(kind, "CALL") || !strcmp(kind, "CODE") || !strcmp(kind, "DATA") ||
		!strcmp(kind, "STRING") || !strcmp(kind, "MEM_WRITE") || !strcmp(kind, "UNKNOWN"));
}

/** Validate the page against its request before publishing any reference evidence. */
RZ_IPI bool rz_mcp_valid_references(const RzJson *result, const RzJson *args, bool facet) {
	if (!rz_mcp_valid_record("procedure_references", result)) {
		return false;
	}
	ut64 offset = facet ? 0 : bound(args, "offset", 0);
	ut64 limit = facet ? FACET_REFERENCES : bound(args, "limit", 100);
	ut64 total = json_get(result, "total")->num.u_value;
	ut64 address = json_get(result, "address")->num.u_value;
	ut64 available = offset < total ? total - offset : 0;
	const RzJson *next = json_get(result, "next_offset");
	const RzJson *link = json_get(result, "next");
	const RzJson *items = json_get(result, "items");
	const char *procedure = json_string(args, "procedure");
	ut64 expected;
	if (procedure && (!strncmp(procedure, "0x", 2) || !strncmp(procedure, "0X", 2)) &&
		rz_mcp_parse_hex(procedure, &expected) && expected != address) {
		return false;
	}
	if (!next || total > UT32_MAX || !reference_number(result, "address", address) ||
		!reference_number(result, "offset", offset) || !reference_number(result, "limit", limit) ||
		items->children.count != RZ_MIN(available, limit) || result->children.count != 8 + !!link ||
		!*json_string(result, "limitations") || strcmp(json_string(result, "status"), total ? "ok" : "no_match")) {
		return false;
	}
	if (available > limit) {
		if (!reference_number(result, "next_offset", offset + limit) || !reference_next(link, args, address, offset + limit, limit)) {
			return false;
		}
	} else if (link || next->type != RZ_JSON_NULL) {
		return false;
	}
	RzSetU *sites = rz_set_u_new();
	if (!sites) {
		return false;
	}
	bool valid = false;
	for (const RzJson *row = items->children.first; row; row = row->next) {
		const RzJson *site = json_get(row, "site");
		if (!site || site->type != RZ_JSON_INTEGER || site->num.dbl_value < 0 || row->children.count != 5 ||
			!reference_number(row, "target", address) || site->num.u_value == address ||
			!reference_kind(json_string(row, "kind")) || !RZ_STR_EQ(json_string(row, "basis"), "derived") ||
			!RZ_STR_EQ(json_string(row, "source"), "analysis")) {
			goto done;
		}
		rz_set_u_add(sites, site->num.u_value);
	}
	valid = rz_set_u_size(sites) == items->children.count;
done:
	rz_set_u_free(sites);
	return valid;
}

RZ_IPI bool rz_mcp_graph_init(Graph *g, const RzJson *args) {
	g->max_index_steps = bound(args, "max_index_steps", MCP_INDEX_STEP_LIMIT);
	g->max_depth = bound(args, "max_depth", 4);
	g->max_nodes = bound(args, "max_nodes", 128);
	g->max_edges = bound(args, "max_edges", 1024);
	g->nodes = RZ_NEWS(Node, g->max_nodes);
	g->edges = RZ_NEWS(Edge, g->max_edges);
	return g->nodes && g->edges;
}

RZ_IPI void rz_mcp_graph_fini(Graph *g) {
	free(g->nodes);
	free(g->edges);
}

static bool edge_source(const RzJson *row, const RzJson *ids) {
	const char *source = json_string(row, "source");
	if (!ids) {
		return row->children.count == 6 && !strcmp(source, "call_xref");
	}
	const char *id = json_string(row, "evidence_id");
	const char *path = json_string(row, "path");
	if (row->children.count != 8 || strcmp(source, "retained_call") || !id || !path || *path != '.') {
		return false;
	}
	for (const RzJson *v = ids->children.first; v; v = v->next) {
		if (!strcmp(v->str_value, id)) {
			return true;
		}
	}
	return false;
}

/** Replay discovery in wire order. Back edges are legal; invented nodes and depth jumps are not. */
static bool replay_edges(Graph *g, HtUU *index, const RzJson *edges, const RzJson *ids) {
	size_t discovered = 1, last = 0;
	for (const RzJson *row = edges->children.first; row; row = row->next) {
		bool caller, callee;
		Edge *edge = g->edges + g->edge_count;
		*edge = (Edge){
			.from = ht_uu_find(index, json_get(row, "caller")->num.u_value, &caller),
			.to = ht_uu_find(index, json_get(row, "callee")->num.u_value, &callee),
			.site = json_get(row, "site")->num.u_value,
			.target = json_get(row, "target")->num.u_value,
			.row = row
		};
		size_t here = g->reverse ? edge->to : edge->from;
		size_t other = g->reverse ? edge->from : edge->to;
		if (!caller || !callee || !edge_source(row, ids) || here < last || here >= discovered || other > discovered) {
			return false;
		}
		if (g->edge_count && last == here) {
			const Edge *prev = edge - 1;
			if (prev->site > edge->site || (prev->site == edge->site &&
				    (prev->target > edge->target || (prev->target == edge->target && prev->from == edge->from && prev->to == edge->to)))) {
				return false;
			}
		}
		if (other == discovered) {
			if (g->nodes[other].depth != g->nodes[here].depth + 1) {
				return false;
			}
			discovered++;
		}
		last = here;
		g->edge_count++;
	}
	return discovered == g->count;
}

/** After registry type checks, bind traversal results to the actual request, not just global maxima. */
RZ_IPI bool rz_mcp_valid_traversal(const RzJson *payload, const RzJson *args, const char *name) {
	const RzJson *nodes = json_get(payload, "nodes"), *edges = json_get(payload, "edges");
	const RzJson *ids = json_get(args, "evidence_ids");
	bool query = !strcmp(name, "find_call_paths");
	bool truncated = json_get(payload, "truncated")->num.u_value;
	ut64 steps = json_get(payload, "index_steps")->num.u_value;
	ut64 unknown = json_get(payload, "unresolved_refs")->num.u_value;
	if (payload->children.count != 11 + (query ? 3 : 0) + !!ids || !*json_string(payload, "limitations") ||
		edges->children.count > steps || (!ids && (unknown > steps - edges->children.count ||
			!!json_get(payload, "partial")->num.u_value != (truncated || unknown)))) {
		return false;
	}
	Graph g = { .reverse = !strcmp(name, "trace_callers") };
	HtUU *index = ht_uu_new();
	bool valid = false;
	if (!index || !rz_mcp_graph_init(&g, args) || nodes->children.count > g.max_nodes || edges->children.count > g.max_edges) {
		goto done;
	}
	for (const RzJson *v = nodes->children.first; v; v = v->next) {
		const RzJson *address = json_get(v, "address");
		const char *label = json_string(v, "name");
		ut64 depth = json_get(v, "depth")->num.u_value;
		if (v->children.count != 2 + !!label || address->num.dbl_value < 0 || depth > g.max_depth ||
			!ht_uu_insert(index, address->num.u_value, g.count)) {
			goto done;
		}
		g.nodes[g.count++] = (Node){ .address = address->num.u_value, .name = label, .depth = depth };
	}
	if (!replay_edges(&g, index, edges, ids)) {
		goto done;
	}
	bool cut = json_get(payload, "index_exhausted")->num.u_value || g.count == g.max_nodes ||
		g.edge_count == g.max_edges || g.nodes[g.count - 1].depth == g.max_depth;
	if (query) {
		const RzJson *goal = json_get(payload, "destination");
		bool found;
		size_t pos = ht_uu_find(index, goal->num.u_value, &found);
		if (goal->num.dbl_value < 0 || found != !!json_get(payload, "found")->num.u_value) {
			goto done;
		}
		if (found) {
			PathWalk walk = {
				.cursor = json_get(payload, "paths")->children.first,
				.remaining = bound(args, "max_paths", 16)
			};
			predecessors(&g);
			bool more = !paths(&walk, &g, pos, g.nodes[pos].depth);
			if (walk.invalid || walk.cursor || (more && !truncated)) {
				goto done;
			}
			cut |= more;
		}
	}
	valid = !truncated || cut;
done:
	ht_uu_free(index);
	rz_mcp_graph_fini(&g);
	return valid;
}

/** Live and retained graphs share path enumeration and the same truncation contract. */
RZ_IPI void rz_mcp_graph_emit(PJ *j, Graph *g, const ut64 *goal, const RzJson *args) {
	pj_kn(j, "root", g->nodes[0].address);
	pj_ka(j, "nodes");
	for (size_t i = 0; i < g->count; i++) {
		Node *node = g->nodes + i;
		pj_o(j);
		pj_kn(j, "address", node->address);
		if (node->name) {
			pj_ks(j, "name", node->name);
		}
		pj_kn(j, "depth", node->depth);
		pj_end(j);
	}
	pj_end(j);
	pj_ka(j, "edges");
	for (size_t i = 0; i < g->edge_count; i++) {
		emit_edge(j, g, g->edges + i);
	}
	pj_end(j);
	bool matched = g->edge_count != 0;
	if (goal) {
		size_t index = rz_mcp_node_index(g, *goal);
		pj_kn(j, "destination", *goal);
		pj_ka(j, "paths");
		if (index != SIZE_MAX) {
			PathWalk walk = { .out = j, .remaining = bound(args, "max_paths", 16) };
			predecessors(g);
			g->truncated |= !paths(&walk, g, index, g->nodes[index].depth);
		}
		pj_end(j);
		matched = index != SIZE_MAX;
		pj_kb(j, "found", matched);
	}
	pj_kn(j, "index_steps", g->index_steps);
	pj_kn(j, "max_index_steps", g->max_index_steps);
	pj_kb(j, "index_exhausted", g->index_exhausted);
	pj_kn(j, "unresolved_refs", g->unknown);
	pj_kb(j, "truncated", g->truncated);
	bool partial = g->partial || g->truncated || g->unknown;
	pj_kb(j, "partial", partial);
	pj_ks(j, "status", partial ? "partial" : matched ? "ok"
							 : "no_match");
	pj_ks(j, "limitations", g->retained ? "Only supplied evidence from one revision; missing edges do not prove unreachability" : "Only indexed call references; absence does not prove unreachability");
}

RZ_IPI char *rz_mcp_trace(RzAnalysisFunction *root, RzAnalysisFunction *goal,
	bool reverse, const RzJson *args) {
	Graph g = { .reverse = reverse };
	PJ *j = pj_new_limited(RESULT_MAX);
	char *out = NULL;
	if (j && rz_mcp_graph_init(&g, args) && traverse(&g, root)) {
		pj_o(j);
		rz_mcp_graph_emit(j, &g, goal ? &goal->addr : NULL, args);
		pj_end(j);
		out = pj_drain(j);
		j = NULL;
	}
	pj_free(j);
	rz_mcp_graph_fini(&g);
	return out;
}

/** Resolve an import only at a matching flag or relocation, not from a guessed pointer. */
RZ_IPI const char *rz_mcp_import_at(RzCore *core, ut64 addr) {
	if (addr == UT64_MAX) {
		return NULL;
	}
	const RzList *flags = rz_flag_get_list(core->flags, addr);
	RzFlagItem *flag;
	RzListIter *it;
	rz_list_foreach (flags, it, flag) {
		if (flag->name && !strncmp(flag->name, "sym.imp.", 8)) {
			return flag->name + 8;
		}
	}
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	if (!obj || !obj->relocs) {
		return NULL;
	}
	RzBinReloc *rel = rz_bin_reloc_storage_get_reloc_in(obj->relocs, addr, 1);
	return rel && rel->import ? rel->import->name : NULL;
}

typedef struct {
	ut64 site;
	ut64 target;
	const char *kind;
	const char *reason;
	const char *symbol;
	RzMcpStaticPointer pointer;
	ut64 definition;
	char reg[32];
} Step;

/** The immediately preceding instruction must define the exact transfer register.
 * Do not follow values through block joins, partial writes or memory loads.
 */
static void constant_register(RzMcp *mcp, const RzAnalysisOp *op, Step *step) {
	if (!op->reg || (op->type != RZ_ANALYSIS_OP_TYPE_RCALL && op->type != RZ_ANALYSIS_OP_TYPE_RJMP)) {
		return;
	}
	RzCore *core = mcp->core;
	const char *arch = rz_config_get_string(core->config, "asm.arch");
	ut64 bits = rz_config_get_integer(core->config, "asm.bits");
	bool arm = arch && !strcmp(arch, "arm") && bits == 64;
	bool x86 = arch && !strcmp(arch, "x86") && (bits == 32 || bits == 64);
	if (!arm && !x86) {
		return;
	}
	RzList *blocks = rz_analysis_get_blocks_in(core->analysis, op->addr);
	RzAnalysisBlock *bb = blocks && rz_list_length(blocks) == 1 ? rz_list_first_val(blocks) : NULL;
	int index = bb ? rz_analysis_block_get_op_index_in(bb, op->addr) : -1;
	ut64 pc = index > 0 ? rz_analysis_block_get_op_addr(bb, index - 1) : UT64_MAX;
	rz_list_free(blocks);
	if (pc >= op->addr) {
		return;
	}
	RzAnalysisOp *def = rz_core_analysis_op(core, pc, RZ_ANALYSIS_OP_MASK_IL);
	const RzILOpEffect *il = def ? def->il_op : NULL;
	if (!il || il->code != RZ_IL_OP_SET || il->op.set.is_local ||
		!il->op.set.v || strcmp(il->op.set.v, op->reg) || def->size <= 0 ||
		(ut64)def->size != op->addr - pc) {
		goto done;
	}
	const RzILOpPure *value = il->op.set.x;
	if (!value || value->code != RZ_IL_OP_BITV || rz_bv_len(value->op.bitv.value) != bits) {
		goto done;
	}
	ut64 constant = rz_bv_to_ut64(value->op.bitv.value);
	if ((arm && (def->type != RZ_ANALYSIS_OP_TYPE_LEA || constant != def->ptr)) ||
		(x86 && def->type != RZ_ANALYSIS_OP_TYPE_MOV)) {
		goto done;
	}
	snprintf(step->reg, sizeof(step->reg), "%s", op->reg);
	step->definition = pc;
	step->reason = arm && (constant & 3) ? "unaligned_target" : rz_mcp_code_address(mcp, constant, x86, &step->target);
done:
	rz_analysis_op_free(def);
}

static const char *step_source(const Step *step) {
	if (*step->reg) {
		return "rzil_constant";
	}
	return step->pointer.width && !step->symbol ? "static_pointer" : "decoded_operand";
}

static void indirect_step(RzMcp *mcp, const RzAnalysisOp *op, Step *step) {
	RzMcpStaticPointer *ptr = &step->pointer;
	ptr->slot = op->ireg || (op->reg && strcmp(op->reg, "rip")) ? UT64_MAX : op->ptr;
	ptr->target = UT64_MAX;
	step->reason = "indirect_operand";
	if (ptr->slot == UT64_MAX) {
		constant_register(mcp, op, step);
		return;
	}
	step->symbol = rz_mcp_import_at(mcp->core, ptr->slot);
	if (!step->symbol) {
		const char *error = rz_mcp_static_pointer(mcp, op, ptr);
		step->symbol = rz_mcp_import_at(mcp->core, ptr->slot);
		if (!step->symbol) {
			step->target = ptr->target;
			step->reason = error;
		}
	}
}

/** Share the same import exclusions between call edges and ABI recovery. */
RZ_IPI ut64 rz_mcp_indirect_target(RzMcp *mcp, const RzAnalysisOp *op) {
	Step step = { .target = UT64_MAX };
	indirect_step(mcp, op, &step);
	return step.target;
}

static void pointer_fields(PJ *j, const Step *step) {
	const RzMcpStaticPointer *ptr = &step->pointer;
	if (*step->reg) {
		pj_ks(j, "register", step->reg);
		pj_kn(j, "definition_site", step->definition);
	}
	if (ptr->slot != UT64_MAX) {
		pj_kn(j, "slot", ptr->slot);
	}
	if (ptr->width && !step->symbol) {
		pj_kn(j, "slot_file_offset", ptr->file_offset);
		pj_kn(j, "pointer_width", ptr->width);
		pj_kn(j, "pointer_va", ptr->pointer);
	}
}

/** Only recognize a straight jump or a call immediately followed by a return. */
static const char *forwarder(RzMcp *mcp, ut64 entry, Step *step) {
	RzCore *core = mcp->core;
	ut64 pc = entry;
	bool called = false;
	for (size_t i = 0; i < 8; i++) {
		RzAnalysisOp *op = rz_core_analysis_op(core, pc, RZ_ANALYSIS_OP_MASK_BASIC);
		if (!op || op->size <= 0 || pc > UT64_MAX - op->size) {
			rz_analysis_op_free(op);
			return "decode_failed";
		}
		ut64 next = pc + op->size;
		ut32 type = op->type;
		if (called) {
			rz_analysis_op_free(op);
			return type == RZ_ANALYSIS_OP_TYPE_RET ? NULL : "not_forwarder";
		}
		if (type == RZ_ANALYSIS_OP_TYPE_NOP) {
			rz_analysis_op_free(op);
			pc = next;
			continue;
		}
		bool jump = type == RZ_ANALYSIS_OP_TYPE_JMP;
		bool call = type == RZ_ANALYSIS_OP_TYPE_CALL;
		bool indirect = type == RZ_ANALYSIS_OP_TYPE_IRJMP || type == RZ_ANALYSIS_OP_TYPE_IJMP || type == RZ_ANALYSIS_OP_TYPE_MJMP ||
			type == RZ_ANALYSIS_OP_TYPE_UJMP || type == RZ_ANALYSIS_OP_TYPE_RJMP;
		bool icall = type == RZ_ANALYSIS_OP_TYPE_IRCALL || type == RZ_ANALYSIS_OP_TYPE_ICALL || type == RZ_ANALYSIS_OP_TYPE_UCALL ||
			type == RZ_ANALYSIS_OP_TYPE_RCALL;
		if (!jump && !call && !indirect && !icall) {
			rz_analysis_op_free(op);
			return "not_forwarder";
		}
		step->site = pc;
		step->target = jump || call ? op->jump : UT64_MAX;
		step->kind = call || icall ? "call_return" : "jump";
		step->pointer.slot = UT64_MAX;
		step->reason = "direct_target_unavailable";
		if (indirect || icall) {
			// A caller entering this thunk did not execute the preceding instruction.
			if (op->type == RZ_ANALYSIS_OP_TYPE_RCALL || op->type == RZ_ANALYSIS_OP_TYPE_RJMP) {
				step->reason = "indirect_operand";
			} else {
				indirect_step(mcp, op, step);
			}
		}
		rz_analysis_op_free(op);
		if (jump || indirect) {
			return NULL;
		}
		called = true;
		pc = next;
	}
	return "instruction_limit";
}

/** Emit one forwarding path. A path ends at a symbol or a static analysis boundary. */
static const char *forward_path(PJ *j, RzMcp *mcp, ut64 entry, size_t limit, bool *partial) {
	RzCore *core = mcp->core;
	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		pj_null(j);
		*partial = true;
		return NULL;
	}
	ut64 addr = entry;
	const char *reason = "depth_limit";
	const char *symbol = NULL;
	pj_o(j);
	pj_kn(j, "entry", entry);
	pj_ka(j, "path");
	for (size_t i = 0; i <= limit; i++) {
		if (rz_set_u_contains(seen, addr)) {
			reason = "cycle";
			break;
		}
		rz_set_u_add(seen, addr);
		symbol = rz_mcp_import_at(core, addr);
		if (symbol) {
			reason = "import";
			break;
		}
		Step step = { 0 };
		const char *stop = forwarder(mcp, addr, &step);
		if (stop) {
			reason = stop;
			break;
		}
		if (i == limit) {
			break;
		}
		pj_o(j);
		pj_kn(j, "entry", addr);
		pj_kn(j, "site", step.site);
		pj_ks(j, "kind", step.kind);
		pj_ks(j, "source", step_source(&step));
		pointer_fields(j, &step);
		if (step.target == UT64_MAX) {
			symbol = step.symbol;
			pj_knull(j, "target");
			pj_ks(j, "confidence", symbol ? "derived" : "unknown");
			reason = symbol ? "import" : step.reason;
			pj_ks(j, "reason", reason);
			pj_end(j);
			break;
		}
		pj_kn(j, "target", step.target);
		pj_ks(j, "confidence", "derived");
		pj_end(j);
		addr = step.target;
	}
	pj_end(j);
	pj_kn(j, "last_address", addr);
	pj_ks(j, "stop", reason);
	if (symbol) {
		pj_ks(j, "import", symbol);
	}
	bool incomplete = !symbol && strcmp(reason, "not_forwarder");
	*partial |= incomplete;
	pj_kb(j, "partial", incomplete);
	pj_ks(j, "limitations", "Static forwarding patterns do not establish semantic equivalence");
	pj_end(j);
	rz_set_u_free(seen);
	return symbol;
}

RZ_IPI char *rz_mcp_thunks(RzMcp *mcp, ut64 entry, const RzJson *args) {
	PJ *j = pj_new_limited(RESULT_MAX);
	if (!j) {
		return NULL;
	}
	bool partial = false;
	forward_path(j, mcp, entry, bound(args, "max_depth", 8), &partial);
	return pj_drain(j);
}

#define CALL_INSTRUCTION_LIMIT 65536

static void edge_fields(PJ *j, ut64 site, ut64 target, const char *source, const char *reason) {
	pj_kn(j, "site", site);
	pj_ks(j, "source", source);
	if (target == UT64_MAX) {
		pj_knull(j, "target");
		pj_ks(j, "confidence", "unknown");
		pj_ks(j, "reason", reason);
	} else {
		pj_kn(j, "target", target);
		pj_ks(j, "confidence", "derived");
	}
}

/** Only indexed incoming calls and outgoing data references belong in these lists. */
static bool reference_edges(PJ *j, RzAnalysisFunction *f, bool incoming, bool *matched, Graph *budget) {
	RzPVector refs;
	rz_pvector_init(&refs, NULL);
	if (!scan_references(budget, f, incoming, !incoming, &refs)) {
		rz_pvector_fini(&refs);
		return false;
	}
	size_t count = rz_pvector_len(&refs);
	pj_ka(j, incoming ? "callers" : "data_references");
	for (size_t i = 0; i < count && i < MCP_CALL_EDGE_LIMIT; i++) {
		const RzAnalysisXRef *ref = rz_pvector_at(&refs, i);
		pj_o(j);
		budget->partial |= ref->to == UT64_MAX;
		edge_fields(j, ref->from, ref->to, incoming ? "call_xref" : "data_xref", "missing_reference_target");
		pj_end(j);
	}
	pj_end(j);
	*matched |= count > 0;
	budget->truncated |= count > MCP_CALL_EDGE_LIMIT;
	rz_pvector_fini(&refs);
	return true;
}

/** WASM function indices exclude imported tables, memories and globals. */
static void wasm_imports(RzPVector *index, RzBinObject *obj) {
	const RzPVector *all = rz_bin_object_get_imports(obj);
	void **it;
	rz_pvector_foreach (all, it) {
		RzBinImport *item = *it;
		if (item->type && !strcmp(item->type, "FUNC") && !rz_pvector_push(index, item)) {
			break;
		}
	}
}

/** Walk indexed instructions once. Never rewrite a direct operand to the end of a thunk. */
RZ_IPI char *rz_mcp_call_edges(RzMcp *mcp, RzAnalysisFunction *f, bool graph, PJ *imports, bool *partial) {
	RzSetU *targets = rz_set_u_new();
	RzSetU *seen = rz_set_u_new();
	PJ *j = pj_new_limited(RESULT_MAX / 4);
	PJ *jumps = pj_new_limited(RESULT_MAX / 4);
	if (!targets || !seen || !j || !jumps) {
		pj_free(j);
		pj_free(jumps);
		rz_set_u_free(targets);
		rz_set_u_free(seen);
		return NULL;
	}
	pj_o(j);
	pj_kn(j, "function", f->addr);
	pj_ks(j, "name", f->name);
	pj_ks(j, "analysis_id", mcp->analysis_id);
	bool truncated = false, incomplete = false, references = false;
	if (graph) {
		Graph budget = { .max_index_steps = MCP_INDEX_STEP_LIMIT };
		if (!reference_edges(j, f, true, &references, &budget) ||
			!reference_edges(j, f, false, &references, &budget)) {
			pj_free(j);
			pj_free(jumps);
			rz_set_u_free(targets);
			rz_set_u_free(seen);
			return NULL;
		}
		incomplete = budget.partial;
		truncated = budget.truncated;
		pj_kn(j, "max_index_steps", budget.max_index_steps);
		pj_kn(j, "index_steps", budget.index_steps);
		pj_kb(j, "index_exhausted", budget.index_exhausted);
	}
	pj_a(jumps);
	pj_ka(j, graph ? "callees" : "targets");
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	bool wasm = obj && obj->plugin && !strcmp(obj->plugin->name, "wasm");
	RzPVector functions;
	rz_pvector_init(&functions, NULL);
	if (wasm) {
		wasm_imports(&functions, obj);
	}
	size_t calls = 0, unresolved = 0, failures = 0, branches = 0, paths = 0, visited = 0;
	RzMcpFlow *flow = NULL;
	bool attempted = false;
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		for (size_t i = 0; i < bb->ninstr; i++) {
			if (++visited > CALL_INSTRUCTION_LIMIT || calls + branches >= MCP_CALL_EDGE_LIMIT ||
				!pj_string(j) || !pj_string(jumps) || rz_strbuf_length(&j->sb) + rz_strbuf_length(&jumps->sb) > RESULT_MAX / 4 - 65536) {
				truncated = true;
				goto finish;
			}
			ut64 site = rz_analysis_block_get_op_addr(bb, i);
			if (rz_set_u_contains(seen, site)) {
				continue;
			}
			rz_set_u_add(seen, site);
			RzAnalysisOp *op = rz_core_analysis_op(mcp->core, site, RZ_ANALYSIS_OP_MASK_BASIC);
			if (!op || op->size <= 0) {
				failures++;
				rz_analysis_op_free(op);
				continue;
			}
			ut32 base = op->type & RZ_ANALYSIS_OP_TYPE_MASK & ~RZ_ANALYSIS_OP_TYPE_COND;
			bool call = rz_analysis_op_is_call(op);
			RzAnalysisSwitchOp *sw = bb->switch_op;
			if (graph && !call && sw && sw->addr == site && !rz_list_empty(sw->cases)) {
				// Preserve case values even when several entries share a destination.
				RzListIter *ci;
				RzAnalysisCaseOp *entry;
				rz_list_foreach (sw->cases, ci, entry) {
					if (calls + branches >= MCP_CALL_EDGE_LIMIT) {
						truncated = true;
						break;
					}
					pj_o(jumps);
					edge_fields(jumps, site, entry->jump, "indexed_switch", "missing_case_target");
					pj_kn(jumps, "case_value", entry->value);
					pj_kb(jumps, "conditional", true);
					pj_end(jumps);
					incomplete |= entry->jump == UT64_MAX;
					branches++;
				}
				rz_analysis_op_free(op);
				continue;
			}
			if (!call && (!graph || (base != RZ_ANALYSIS_OP_TYPE_JMP && base != RZ_ANALYSIS_OP_TYPE_UJMP))) {
				rz_analysis_op_free(op);
				continue;
			}
			bool indirect = op->type & (RZ_ANALYSIS_OP_TYPE_MEM | RZ_ANALYSIS_OP_TYPE_REG | RZ_ANALYSIS_OP_TYPE_IND);
			bool direct = !indirect && (base == RZ_ANALYSIS_OP_TYPE_CALL || base == RZ_ANALYSIS_OP_TYPE_JMP);
			ut64 target = direct ? op->jump : UT64_MAX;
			PJ *edge = call ? j : jumps;
			pj_o(edge);
			const RzBinImport *imported = wasm && call && direct && op->val < rz_pvector_len(&functions)
				? rz_pvector_at(&functions, op->val)
				: NULL;
			Step step = { .target = UT64_MAX, .reason = "indirect_operand" };
			if (!direct && !wasm) {
				indirect_step(mcp, op, &step);
				target = step.target;
				pointer_fields(edge, &step);
				if (op->ireg && op->ptr != UT64_MAX) {
					pj_kn(edge, "table_base", op->ptr);
				}
			}
			const char *source = step_source(&step);
			if (!direct && !wasm && !*step.reg && op->reg && target == UT64_MAX &&
				(op->type == RZ_ANALYSIS_OP_TYPE_RCALL || op->type == RZ_ANALYSIS_OP_TYPE_RJMP)) {
				if (!attempted) {
					attempted = true;
					const char *arch = rz_config_get_string(mcp->core->config, "asm.arch");
					if (arch && !strcmp(arch, "x86") && rz_config_get_integer(mcp->core->config, "asm.bits") == 64) {
						flow = rz_mcp_constant_flow(mcp, f);
					}
				}
				RzMcpCallConstant proof;
				if (rz_mcp_call_constant(flow, site, &proof)) {
					source = "ssa_constant";
					target = proof.target;
					pj_ks(edge, "register", op->reg);
					rz_mcp_constant_fields(edge, &proof);
				}
			}
			edge_fields(edge, site, target, source,
				imported ? "external_function" : direct ? "direct_target_unavailable"
									: step.reason);
			if (wasm && call && direct && op->val != UT64_MAX) {
				pj_kn(edge, "function_index", op->val);
			}
			pj_kb(edge, "conditional", !!(op->type & RZ_ANALYSIS_OP_TYPE_COND));
			const char *symbol = imported ? imported->name : step.symbol;
			if (imported && imported->classname) {
				pj_ks(edge, "module", imported->classname);
			}
			if (call) {
				calls++;
				if (target == UT64_MAX) {
					unresolved++;
				} else {
					rz_set_u_add(targets, target);
					if (graph && paths++ < MCP_FORWARD_PATH_LIMIT) {
						pj_k(edge, "forwarding");
						symbol = forward_path(edge, mcp, target, 8, &incomplete);
					} else if (graph) {
						truncated = true;
						pj_ks(edge, "forwarding_omitted", "path_limit");
					}
				}
			} else {
				branches++;
				incomplete |= target == UT64_MAX;
			}
			if (symbol) {
				pj_ks(edge, "import", symbol);
				// Once over budget the whole projection is omitted, not a successful prefix.
				if (pj_string(imports) && rz_strbuf_length(&imports->sb) < MCP_IMPORT_FACET_BYTES) {
					pj_o(imports);
					pj_kn(imports, "site", site);
					pj_ks(imports, "name", symbol);
					pj_ks(imports, "kind", call ? "call" : "jump");
					if (imported) {
						pj_kn(imports, "function_index", op->val);
						if (imported->classname) {
							pj_ks(imports, "module", imported->classname);
						}
					} else {
						pj_kn(imports, "address", target == UT64_MAX ? step.pointer.slot : target);
					}
					pj_end(imports);
				}
			}
			pj_end(edge);
			rz_analysis_op_free(op);
		}
	}
finish:
	rz_mcp_flow_free(flow);
	rz_pvector_fini(&functions);
	pj_end(j);
	pj_end(jumps);
	bool valid_jumps = pj_string(jumps) != NULL;
	if (graph && valid_jumps) {
		pj_k(j, "jumps");
		pj_j(j, pj_string(jumps));
	}
	*partial = incomplete || truncated || unresolved || failures;
	pj_ks(j, "status", *partial ? "partial" : (calls || branches || references) ? "ok"
										    : "no_match");
	pj_kn(j, "call_sites", calls);
	pj_kn(j, "unique_targets", rz_set_u_size(targets));
	pj_kn(j, "unresolved", unresolved);
	pj_kn(j, "decode_failures", failures);
	pj_kb(j, "truncated", truncated);
	pj_kb(j, "partial", *partial);
	pj_ks(j, "limitations", graph ? "Indexed blocks and references; static forwarding only, at most 256 paths of depth 8" : "Indexed blocks only; runtime targets are not observed");
	pj_end(j);
	pj_free(jumps);
	rz_set_u_free(targets);
	rz_set_u_free(seen);
	if (!valid_jumps || !pj_string(j) || !rz_mcp_wire_json(pj_string(j), MCP_REPLY_ENTRIES / 3)) {
		pj_free(j);
		return NULL;
	}
	return pj_drain(j);
}
