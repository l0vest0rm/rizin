// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_evidence.h"
#include "mcp_graph.h"

#define INPUT_EDGE_LIMIT 65536
#define INPUT_NODE_LIMIT 32768

typedef struct {
	ut64 caller, site, target, callee;
	size_t order;
	const char *id;
	char path[96];
} Link;

typedef struct {
	ut64 address;
	bool expanded;
	char name[257];
} Label;

typedef struct {
	RzVector links;
	RzVector labels;
	size_t missing;
	size_t unfinished;
	size_t duplicates;
} Index;

static ut64 address(const RzJson *item, const char *key) {
	const RzJson *n = json_get(item, key);
	return n && n->type == RZ_JSON_INTEGER ? n->num.u_value : UT64_MAX;
}

static bool label(Index *idx, ut64 addr, const char *name, bool expanded) {
	if (addr == UT64_MAX || rz_vector_len(&idx->labels) >= INPUT_NODE_LIMIT) {
		return false;
	}
	Label item = { .address = addr, .expanded = expanded };
	if (name && strlen(name) < sizeof(item.name)) {
		memcpy(item.name, name, strlen(name) + 1);
	}
	return rz_vector_push(&idx->labels, &item) != NULL;
}

static int compare_link(const void *lhs, const void *rhs, void *user) {
	const Link *a = lhs, *b = rhs;
	if (a->caller != b->caller) {
		return a->caller < b->caller ? -1 : 1;
	}
	if (a->site != b->site) {
		return a->site < b->site ? -1 : 1;
	}
	if (a->target != b->target) {
		return a->target < b->target ? -1 : 1;
	}
	if (a->callee != b->callee) {
		return a->callee < b->callee ? -1 : 1;
	}
	return (a->order > b->order) - (a->order < b->order);
}

/** Only consume outgoing calls. Jumps, data references and forwarding hints are not calls. */
static const char *collect(Index *idx, Graph *g, const Record *rec, const RzJson *graph,
	const char *prefix, const char *key) {
	const RzJson *edges = json_get(graph, key);
	if (!edges || edges->type != RZ_JSON_ARRAY) {
		idx->missing++;
		return NULL;
	}
	bool trace = !strcmp(key, "edges");
	ut64 caller = address(graph, "function");
	const RzJson *truncated = json_get(graph, "truncated");
	bool complete = !truncated || !truncated->num.u_value;
	if (trace) {
		const RzJson *nodes = json_get(graph, "nodes");
		if (!nodes || nodes->type != RZ_JSON_ARRAY) {
			return "invalid_evidence";
		}
		const RzJson *unknown = json_get(graph, "unresolved_refs");
		if (unknown && unknown->type == RZ_JSON_INTEGER) {
			g->unknown += unknown->num.u_value;
		}
		bool outgoing = strcmp(rec->operation, "trace_callers") && !json_get(graph, "scope");
		for (const RzJson *n = nodes->children.first; n; n = n->next) {
			if (!label(idx, address(n, "address"), json_string(n, "name"), complete && outgoing)) {
				return "resource_limit";
			}
		}
	} else if (!label(idx, caller, json_string(graph, "name"), complete)) {
		return "resource_limit";
	}
	size_t row = 0;
	for (const RzJson *v = edges->children.first; v; v = v->next, row++) {
		ut64 target = address(v, "target");
		if (target == UT64_MAX) {
			g->unknown++;
			continue;
		}
		Link link = {
			.caller = trace ? address(v, "caller") : caller,
			.site = address(v, "site"),
			.target = target,
			.callee = trace ? address(v, "callee") : target,
			.order = rz_vector_len(&idx->links),
			.id = rec->id,
		};
		if (link.caller == UT64_MAX || link.callee == UT64_MAX || link.site == UT64_MAX) {
			return "invalid_evidence";
		}
		snprintf(link.path, sizeof(link.path), "%s.%s[%zu]", prefix, key, row);
		if (link.order >= INPUT_EDGE_LIMIT || !rz_vector_push(&idx->links, &link)) {
			return "resource_limit";
		}
	}
	return NULL;
}

static const char *ingest(Index *idx, Graph *g, const Record *rec, const RzJson *data) {
	const char *op = rec->operation;
	g->partial |= rec->partial;
	if (!strcmp(op, "trace_callers") || !strcmp(op, "trace_callees") || !strcmp(op, "find_call_paths")) {
		return collect(idx, g, rec, data, "", "edges");
	}
	if (!strcmp(op, "call_graph") || !strcmp(op, "resolve_call_targets")) {
		return collect(idx, g, rec, data, "", !strcmp(op, "call_graph") ? "callees" : "targets");
	}
	if (!strcmp(op, "analyze_function")) {
		return collect(idx, g, rec, json_get(json_get(data, "calls"), "value"), ".calls.value", "callees");
	}
	if (strcmp(op, "analyze_functions")) {
		return "unsupported_evidence";
	}
	const RzJson *items = json_get(data, "items");
	if (!items || items->type != RZ_JSON_ARRAY) {
		return "invalid_evidence";
	}
	const RzJson *requested = json_get(data, "requested");
	if (requested && requested->num.u_value > items->children.count) {
		idx->unfinished += requested->num.u_value - items->children.count;
	}
	size_t i = 0;
	for (const RzJson *v = items->children.first; v; v = v->next) {
		char prefix[64];
		snprintf(prefix, sizeof(prefix), ".items[%zu].result.calls.value", i++);
		const RzJson *calls = json_get(json_get(v, "result"), "calls");
		const char *error = collect(idx, g, rec, json_get(calls, "value"), prefix, "callees");
		if (error) {
			return error;
		}
	}
	return NULL;
}

static const char *resolve(const Index *idx, const char *selector, ut64 *addr) {
	if (!strncmp(selector, "0x", 2) || !strncmp(selector, "0X", 2)) {
		return rz_mcp_parse_hex(selector, addr) ? NULL : "invalid_address";
	}
	bool found = false;
	Label *item;
	rz_vector_foreach (&idx->labels, item) {
		if (*item->name && !strcmp(item->name, selector)) {
			if (found && *addr != item->address) {
				return "ambiguous_function";
			}
			found = true;
			*addr = item->address;
		}
	}
	return found || rz_mcp_parse_hex(selector, addr) ? NULL : "evidence_function_unavailable";
}

static int compare_label(const void *lhs, const void *rhs, void *user) {
	const Label *a = lhs, *b = rhs;
	return (a->address > b->address) - (a->address < b->address);
}

static int compare_caller(ut64 addr, const void *entry) {
	const Link *link = entry;
	return (addr > link->caller) - (addr < link->caller);
}

static int compare_address(ut64 addr, const void *entry) {
	const Label *label = entry;
	return (addr > label->address) - (addr < label->address);
}

static void expand(Index *idx, Graph *g, ut64 root) {
	rz_vector_sort(&idx->links, compare_link, false, NULL);
	g->nodes[g->count++] = (Node){ .address = root };
	for (size_t i = 0; i < g->count; i++) {
		const Node *node = g->nodes + i;
		const Link *prev = NULL;
		size_t k;
		rz_vector_lower_bound(&idx->links, node->address, k, compare_caller);
		for (; k < rz_vector_len(&idx->links); k++) {
			const Link *link = rz_vector_index_ptr(&idx->links, k);
			if (link->caller != node->address) {
				break;
			}
			if (!rz_mcp_graph_step(g)) {
				return;
			}
			if (prev && prev->site == link->site && prev->target == link->target && prev->callee == link->callee) {
				idx->duplicates++;
				continue;
			}
			prev = link;
			if (g->edge_count == g->max_edges) {
				g->truncated = true;
				return;
			}
			size_t next = rz_mcp_node_index(g, link->callee);
			if (next == SIZE_MAX) {
				if (node->depth == g->max_depth || g->count == g->max_nodes) {
					g->truncated = true;
					continue;
				}
				next = g->count++;
				g->nodes[next] = (Node){ .address = link->callee, .depth = node->depth + 1 };
			}
			g->edges[g->edge_count++] = (Edge){
				.from = i, .to = next, .site = link->site, .target = link->target,
				.record = link->id, .path = link->path
			};
		}
	}
}

/** Report the reached functions whose outgoing calls were not fully supplied. */
static const char *coverage(PJ *j, const Index *idx, Graph *g, ut64 goal) {
	pj_ka(j, "uncovered");
	for (size_t i = 0; i < g->count; i++) {
		Node *node = g->nodes + i;
		bool expanded = false, known = false;
		size_t k;
		rz_vector_lower_bound(&idx->labels, node->address, k, compare_address);
		for (; k < rz_vector_len(&idx->labels); k++) {
			const Label *item = rz_vector_index_ptr(&idx->labels, k);
			if (item->address != node->address) {
				break;
			}
			known = true;
			expanded |= item->expanded;
			if (*item->name) {
				node->name = item->name;
			}
		}
		if (!i && !known) {
			return "evidence_function_unavailable";
		}
		if (!expanded) {
			pj_n(j, node->address);
			g->partial |= node->address != goal;
		}
	}
	pj_end(j);
	return NULL;
}

/** No worker access: parse one immutable record at a time and retain only bounded graph inputs. */
RZ_IPI const char *rz_mcp_evidence_paths(PJ *j, const Record **records, size_t count, const RzJson *args) {
	Graph g = { .retained = true };
	Index idx = { 0 };
	rz_vector_init(&idx.links, sizeof(Link), NULL, NULL);
	rz_vector_init(&idx.labels, sizeof(Label), NULL, NULL);
	const char *error = rz_mcp_graph_init(&g, args) ? NULL : "resource_limit";
	for (size_t i = 0; !error && i < count; i++) {
		char *copy = rz_str_dup(records[i]->data);
		RzJson *data = copy ? rz_json_parse(copy) : NULL;
		error = data ? ingest(&idx, &g, records[i], data) : "invalid_evidence";
		rz_json_free(data);
		free(copy);
	}
	ut64 root = 0, goal = 0;
	if (!error && !rz_vector_len(&idx.labels)) {
		error = "call_evidence_unavailable";
	}
	if (!error) {
		error = resolve(&idx, json_string(args, "function"), &root);
	}
	if (!error) {
		error = resolve(&idx, json_string(args, "destination"), &goal);
	}
	if (!error) {
		rz_vector_sort(&idx.labels, compare_label, false, NULL);
		expand(&idx, &g, root);
		pj_o(j);
		pj_ko(j, "scope");
		pj_ks(j, "source", "retained_call_evidence");
		pj_kn(j, "records", count);
		pj_kn(j, "missing_facets", idx.missing);
		pj_kn(j, "unfinished", idx.unfinished);
		pj_kn(j, "duplicate_edges", idx.duplicates);
		error = coverage(j, &idx, &g, goal);
		pj_end(j);
		if (!error) {
			g.partial |= idx.missing > 0;
			rz_mcp_graph_emit(j, &g, &goal, args);
			pj_end(j);
		}
	}
	rz_mcp_graph_fini(&g);
	rz_vector_fini(&idx.labels);
	rz_vector_fini(&idx.links);
	return error;
}
