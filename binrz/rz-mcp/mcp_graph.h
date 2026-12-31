// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifndef RZ_MCP_GRAPH_H
#define RZ_MCP_GRAPH_H

#include "rz-mcp.h"

typedef struct {
	ut64 address;
	const char *name;
	size_t depth;
	size_t incoming; // One-based head of the shortest-path predecessor chain.
} Node;

typedef struct {
	size_t from;
	size_t to;
	ut64 site;
	ut64 target;
	const char *record;
	const char *path;
	size_t next;
	const RzJson *row; // Borrowed only while validating an incoming trace.
} Edge;

typedef struct {
	Node *nodes;
	size_t count;
	size_t max_nodes;
	size_t max_depth;
	Edge *edges;
	size_t edge_count;
	size_t max_edges;
	size_t unknown;
	size_t index_steps;
	size_t max_index_steps;
	bool index_exhausted;
	bool truncated;
	bool reverse;
	bool retained;
	bool partial;
} Graph;

RZ_IPI bool rz_mcp_graph_step(Graph *g);
RZ_IPI bool rz_mcp_graph_init(Graph *g, const RzJson *args);
RZ_IPI void rz_mcp_graph_fini(Graph *g);
RZ_IPI size_t rz_mcp_node_index(const Graph *g, ut64 address);
RZ_IPI void rz_mcp_graph_emit(PJ *j, Graph *g, const ut64 *goal, const RzJson *args);
#endif
