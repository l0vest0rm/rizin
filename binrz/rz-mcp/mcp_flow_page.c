// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include "mcp_flow.h"

typedef struct {
	const RzJson *defines;
	ut64 address;
	size_t first;
	bool phi;
	bool input;
	bool visited;
} Vertex;

typedef struct {
	size_t next;
	size_t id;
} Link;

/** Only graph-valued flow operations share this contract. */
RZ_IPI bool rz_mcp_flow_tool(const char *name) {
	return !strcmp(name, "dataflow") || !strcmp(name, "get_function_ir") ||
		!strcmp(name, "get_def_use") || !strcmp(name, "trace_value") ||
		!strcmp(name, "backward_slice") || !strcmp(name, "forward_slice");
}

static bool equal(const RzJson *row, const char *key, const char *expected) {
	const char *text = json_string(row, key);
	return text && !strcmp(text, expected);
}

static bool natural(const RzJson *v) {
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0;
}

static size_t index_of(const RzJson *row, const char *key, size_t max) {
	const RzJson *v = json_get(row, key);
	return natural(v) && v->num.u_value <= max ? (size_t)v->num.u_value : 0;
}

static bool defines(const Vertex *v, const char *name) {
	if (v->defines) {
		for (const RzJson *item = v->defines->children.first; item; item = item->next) {
			if (!strcmp(item->str_value, name)) {
				return true;
			}
		}
	}
	return false;
}

static bool read_vertex(Vertex *vertex, const RzJson *row, bool instruction, bool ir, bool incomplete, const char *filter) {
	const RzJson *block = json_get(row, "block"), *address = json_get(row, "address");
	const RzJson *lifted = json_get(row, "lifted"), *il = json_get(row, "rzil");
	const RzJson *barrier = json_get(row, "unknown_effects");
	const RzJson *vars = json_get(row, "defines");
	vertex->input = equal(row, "kind", "input");
	vertex->phi = equal(row, "kind", "phi");
	if (!vars || vars->type != RZ_JSON_ARRAY || vars->children.count > FLOW_VARS ||
		(vertex->input ? !!block : !natural(block))) {
		return false;
	}
	if (instruction) {
		if (!equal(row, "kind", "instruction") || !natural(address) ||
			!lifted || lifted->type != RZ_JSON_BOOLEAN || !!il != (ir && lifted->num.u_value) ||
			(il && !json_string(il, "opcode")) ||
			(barrier && (!incomplete || barrier->type != RZ_JSON_BOOLEAN || !barrier->num.u_value))) {
			return false;
		}
		vertex->address = address->num.u_value;
	} else if ((!vertex->input && !vertex->phi) || vars->children.count != 1 || address || il || lifted || barrier) {
		return false;
	}
	for (const RzJson *item = vars->children.first; item; item = item->next) {
		if (item->type != RZ_JSON_STRING || !*item->str_value || strlen(item->str_value) > 256 ||
			(filter && strcmp(item->str_value, filter))) {
			return false;
		}
		for (const RzJson *prior = vars->children.first; prior != item; prior = prior->next) {
			if (!strcmp(item->str_value, prior->str_value)) {
				return false;
			}
		}
	}
	vertex->defines = vars;
	return true;
}

/** A slice is connected in the requested direction, even if the node limit cut a cycle. */
static bool connected(Vertex *vertices, const Link *links, size_t root, size_t count) {
	size_t queue[FLOW_SLICE_MAX] = { root };
	size_t n = 1;
	vertices[root].visited = true;
	for (size_t i = 0; i < n; i++) {
		for (size_t p = vertices[queue[i]].first; p; p = links[p].next) {
			size_t id = links[p].id;
			if (!vertices[id].visited) {
				vertices[id].visited = true;
				queue[n++] = id;
			}
		}
	}
	return n == count;
}

static bool read_edges(Vertex *vertices, const RzJson *edges, size_t max, size_t root,
	size_t count, const char *variable, bool forward) {
	Link *links = root ? RZ_NEWS0(Link, edges->children.count + 1) : NULL;
	if (root && !links) {
		return false;
	}
	size_t index = 0;
	bool valid = false;
	for (const RzJson *row = edges->children.first; row; row = row->next) {
		size_t from = index_of(row, "from", max), to = index_of(row, "to", max);
		const char *name = json_string(row, "variable");
		const RzJson *pred = json_get(row, "predecessor");
		if (!from || !to || !name || !*name || strlen(name) > 256 || !vertices[to].defines ||
			vertices[to].input || !defines(&vertices[from], name) ||
			(vertices[to].phi && !defines(&vertices[to], name)) ||
			(pred && (!natural(pred) || !vertices[to].phi)) ||
			(variable && (!root || to == root) && strcmp(variable, name))) {
			goto done;
		}
		if (root) {
			size_t source = forward ? from : to;
			links[++index] = (Link){ vertices[source].first, forward ? to : from };
			vertices[source].first = index;
		}
	}
	valid = !root || connected(vertices, links, root, count);
done:
	free(links);
	return valid;
}

/** Check whole-function counts separately from projected or sliced nodes before retention. */
RZ_IPI bool rz_mcp_valid_flow(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name) {
	const RzJson *nodes = json_get(payload, "nodes"), *edges = json_get(payload, "edges");
	ut64 lifted = json_get(payload, "lifted")->num.u_value, gaps = json_get(payload, "unlifted")->num.u_value;
	ut64 total = json_get(payload, "graph_nodes")->num.u_value, ne = json_get(payload, "graph_edges")->num.u_value;
	bool truncated = json_get(payload, "truncated")->num.u_value;
	bool incomplete = json_get(payload, "incomplete_effects")->num.u_value;
	bool partial = incomplete || gaps || truncated;
	const char *variable = json_string(payload, "variable"), *address = json_string(args, "address");
	bool full = !address && !json_get(args, "variable");
	size_t count = nodes->children.count;
	if (!slot || !equal(payload, "analysis_id", slot->analysis_id) || !natural(json_get(payload, "entry")) ||
		!*json_string(payload, "limitations") || total >= FLOW_NODES || ne >= FLOW_EDGES ||
		lifted > FLOW_INSNS || gaps > FLOW_INSNS - lifted || !(lifted + gaps) || total < lifted + gaps ||
		count > total || edges->children.count > ne || (full && (count != total || edges->children.count != ne)) ||
		(json_get(args, "variable") ? !variable || !*variable || strlen(variable) > 256 : !!json_get(payload, "variable")) ||
		json_get(payload, "partial")->num.u_value != partial ||
		!equal(payload, "status", partial ? "partial" : count ? "ok"
								      : "no_match")) {
		return false;
	}
	size_t root = index_of(payload, "root_id", lifted + gaps);
	const RzJson *site = json_get(payload, "site");
	if (address) {
		ut64 requested;
		const RzJson *limit = json_get(args, "max_nodes");
		size_t max = limit ? limit->num.u_value : FLOW_SLICE_DEFAULT;
		if (!root || !natural(site) || !count || count > max || count > FLOW_SLICE_MAX ||
			(truncated && (count != max || count == total)) ||
			(rz_mcp_parse_hex(address, &requested) ? requested != site->num.u_value : !rz_mcp_valid_address_id(address, slot))) {
			return false;
		}
	} else if (site || json_get(payload, "root_id") || truncated) {
		return false;
	}
	Vertex *vertices = RZ_NEWS0(Vertex, total + 1);
	if (!vertices) {
		return false;
	}
	bool valid = false, ir = !strcmp(name, "get_function_ir");
	size_t previous = 0, good = 0, bad = 0;
	for (const RzJson *row = nodes->children.first; row; row = row->next) {
		size_t id = index_of(row, "id", total);
		bool instruction = id <= lifted + gaps;
		if (id <= previous || !read_vertex(&vertices[id], row, instruction, ir, incomplete, root ? NULL : variable)) {
			goto done;
		}
		if (instruction) {
			if (json_get(row, "lifted")->num.u_value) {
				good++;
			} else {
				bad++;
			}
		}
		previous = id;
	}
	if (good > lifted || bad > gaps || (root && (!vertices[root].defines || vertices[root].address != site->num.u_value))) {
		goto done;
	}
	valid = read_edges(vertices, edges, total, root, count, variable, !strcmp(name, "forward_slice"));
done:
	free(vertices);
	return valid;
}
