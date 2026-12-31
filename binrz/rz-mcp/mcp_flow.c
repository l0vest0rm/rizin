// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_il/rz_il_opcodes.h>
#include "mcp_abi.h"

#include "mcp_flow.h"

typedef struct {
	ut64 addr;
	int block, first_in, first_out;
	bool reads[FLOW_VARS], writes[FLOW_VARS];
	bool selected, barrier, call, lifted;
	bool stack_store, has_constant, analysis_address;
	ut64 return_pc;
	ut64 constant;
	const char *copy_reg, *transfer_reg, *target_source;
	ut64 stack_offset;
	const char *const *clobbers;
	const char *cc, *ret, *args[RZ_ANALYSIS_CC_MAXARG];
	int slots;
	ut64 target;
	const char *kind;
	char *il;
} Node;

typedef struct {
	int from, to, var, next_in, next_out, predecessor;
} Edge;

typedef struct {
	RzAnalysisBlock *bb;
	int first, end, pred;
	int entry[FLOW_VARS], last[FLOW_VARS];
} Block;

typedef struct rz_mcp_flow_t {
	RzReg *regs;
	RzMcp *mcp;
	int x86_bits;
	RzAnalysis *analysis;
	const RzBinInfo *info;
	ut64 entry;
	Block blocks[FLOW_BLOCKS];
	struct {
		int block, next;
	} preds[FLOW_EDGES];
	Node nodes[FLOW_NODES];
	Edge edges[FLOW_EDGES];
	const char *vars[FLOW_VARS];
	int inputs[FLOW_VARS];
	int nb, np, nn, ne, nv, current, lifted, gaps, successors;
	size_t bytes;
	bool failed, partial, unsafe_constants;
} Flow;

// Node zero is the unresolved sentinel. A version is the pair (variable, producer ID).
static int add_node(Flow *g, int block, const char *kind, int var) {
	if (g->nn == FLOW_NODES - 1) {
		g->failed = true;
		return 0;
	}
	Node *n = &g->nodes[++g->nn];
	n->block = block;
	n->kind = kind;
	if (var >= 0) {
		n->writes[var] = true;
	}
	return g->nn;
}

static void add_edge(Flow *g, int from, int to, int v, int pred) {
	if (!from || !to || g->ne == FLOW_EDGES - 1) {
		g->failed = true;
		return;
	}
	Node *a = &g->nodes[from], *b = &g->nodes[to];
	g->edges[++g->ne] = (Edge){ from, to, v, b->first_in, a->first_out, pred };
	a->first_out = b->first_in = g->ne;
}

static bool successor(ut64 addr, void *user) {
	Flow *g = user;
	if (++g->successors >= FLOW_EDGES) {
		g->failed = true;
		return false;
	}
	for (int i = 0; i < g->nb; i++) {
		Block *b = &g->blocks[i];
		if (b->bb->addr != addr) {
			continue;
		}
		g->preds[++g->np].block = g->current;
		g->preds[g->np].next = b->pred;
		b->pred = g->np;
		return true;
	}
	g->unsafe_constants = g->partial = true;
	return true;
}

static int input(Flow *g, int v) {
	if (!g->inputs[v]) {
		g->inputs[v] = add_node(g, -1, "input", v);
	}
	return g->inputs[v];
}

// Resolve only live-in variables. Publish the phi before walking a back edge.
static int reaching(Flow *g, int i, int v, int depth) {
	Block *b = &g->blocks[i];
	if (b->entry[v] || g->failed) {
		return b->entry[v];
	}
	if (depth >= g->nb || !b->pred) {
		if (b->bb->addr != g->entry) {
			g->partial = true;
		}
		return input(g, v);
	}
	bool root = b->bb->addr == g->entry;
	bool merge = root || g->preds[b->pred].next;
	if (merge) {
		b->entry[v] = add_node(g, i, "phi", v);
		if (root) {
			add_edge(g, input(g, v), b->entry[v], v, -1);
		}
	}
	for (int p = b->pred; p && !g->failed; p = g->preds[p].next) {
		int prev = g->preds[p].block;
		int def = g->blocks[prev].last[v];
		if (!def) {
			def = reaching(g, prev, v, depth + 1);
		}
		if (!merge) {
			return b->entry[v] = def;
		}
		add_edge(g, def, b->entry[v], v, prev);
	}
	return b->entry[v];
}

/** Map x86 subregisters to the containing GPR in this target's register profile. */
static RzRegItem *full_register(Flow *g, RzRegItem *reg) {
	if (!reg || reg->type != RZ_REG_TYPE_GPR || reg->size >= g->x86_bits ||
		reg->offset < 0 || reg->offset % 8 || reg->size < 8) {
		return reg;
	}
	int byte = reg->offset / 8;
	RzRegItem *full = rz_reg_get_at(g->regs, RZ_REG_TYPE_GPR, g->x86_bits, byte);
	if (!full && reg->size == 8 && byte > 0) {
		full = rz_reg_get_at(g->regs, RZ_REG_TYPE_GPR, g->x86_bits, byte - 1);
	}
	return full && full->arena == reg->arena ? full : reg;
}

static const char *canonical(Flow *g, const char *name) {
	RzRegItem *reg = name ? full_register(g, rz_reg_get(g->regs, name, -1)) : NULL;
	return reg ? reg->name : name;
}

static void access_reg(Flow *g, Node *n, const char *name, int access) {
	RzRegItem *reg = name ? rz_reg_get(g->regs, name, -1) : NULL;
	if (!reg) {
		return; // Instruction-local IL bindings are not machine state.
	}
	RzRegItem *full = full_register(g, reg);
	if (full != reg && (access & RZ_ANALYSIS_ACC_W) && reg->size < 32) {
		access |= RZ_ANALYSIS_ACC_R; // Partial writes preserve the other bits.
	}
	reg = full;
	int v = 1;
	while (v < g->nv && strcmp(g->vars[v], reg->name)) {
		v++;
	}
	if (v == FLOW_VARS) {
		g->failed = true;
		return;
	}
	if (v == g->nv) {
		g->vars[g->nv++] = reg->name;
	}
	n->reads[v] |= !!(access & RZ_ANALYSIS_ACC_R);
	n->writes[v] |= !!(access & RZ_ANALYSIS_ACC_W);
}

// Use the public RzIL export rather than parsing formatted assembly or executing IL.
static void visit_il(Flow *g, Node *n, const RzJson *j) {
	if (j->type != RZ_JSON_OBJECT && j->type != RZ_JSON_ARRAY) {
		return;
	}
	const char *op = json_string(j, "opcode");
	if (op && !strcmp(op, "var")) {
		access_reg(g, n, json_string(j, "value"), RZ_ANALYSIS_ACC_R);
	} else if (op && !strcmp(op, "set")) {
		access_reg(g, n, json_string(j, "dst"), RZ_ANALYSIS_ACC_W);
	} else if (op && (!strcmp(op, "load") || !strcmp(op, "loadw"))) {
		n->reads[0] = true;
	} else if (op && (!strcmp(op, "store") || !strcmp(op, "storew"))) {
		n->reads[0] = n->writes[0] = true;
	}
	for (const RzJson *c = j->children.first; c; c = c->next) {
		visit_il(g, n, c);
	}
}

static bool opcode(const RzJson *j, const char *name) {
	const char *op = json_string(j, "opcode");
	return op && !strcmp(op, name);
}

/** Only nonnegative, aligned, constant offsets from the unmodified stack pointer. */
static bool stack_address(const RzJson *key, ut64 *offset) {
	if (opcode(key, "var") && RZ_STR_EQ(json_string(key, "value"), "rsp")) {
		*offset = 0;
		return true;
	}
	const RzJson *x = json_get(key, "x");
	const RzJson *y = json_get(key, "y");
	const char *reg = json_string(x, "value");
	return opcode(key, "+") && opcode(x, "var") && reg && !strcmp(reg, "rsp") &&
		opcode(y, "bitv") && rz_mcp_parse_hex(json_string(y, "bits"), offset) &&
		*offset < 256 && !(*offset % 8);
}

static bool full_width_value(Flow *g, const RzJson *value) {
	if (opcode(value, "var")) {
		const char *name = json_string(value, "value");
		RzRegItem *reg = name ? rz_reg_get(g->regs, name, -1) : NULL;
		return reg && reg->size == 64;
	}
	const RzJson *width = opcode(value, "bitv") ? json_get(value, "len") : opcode(value, "cast") ? json_get(value, "length")
												     : NULL;
	return width && width->type == RZ_JSON_INTEGER && width->num.u_value == 64;
}

/** Capture only whole-register assignments and full-width stack stores. */
static void value_source(Flow *g, Node *n, const RzJson *j, const RzAnalysisOp *op) {
	const RzJson *src;
	if (n->stack_store) {
		src = json_get(j, "value");
	} else if (opcode(j, "set")) {
		const char *name = json_string(j, "dst");
		RzRegItem *dst = name ? rz_reg_get(g->regs, name, -1) : NULL;
		if (!dst || dst->type != RZ_REG_TYPE_GPR || dst->size != 64) {
			return;
		}
		src = json_get(j, "src");
	} else {
		return;
	}
	if (!full_width_value(g, src)) {
		return;
	}
	if (opcode(src, "var")) {
		n->copy_reg = canonical(g, json_string(src, "value"));
		return;
	}
	if (opcode(src, "cast")) {
		const RzJson *fill = json_get(src, "fill");
		const RzJson *bit = json_get(fill, "value");
		if (!opcode(fill, "bool") || !bit || bit->type != RZ_JSON_BOOLEAN || bit->num.u_value) {
			return;
		}
		src = json_get(src, "value");
	}
	if (op->type == RZ_ANALYSIS_OP_TYPE_LEA) {
		const RzJson *x = json_get(src, "x"), *y = json_get(src, "y");
		ut64 pc, displacement;
		if (opcode(src, "+") && opcode(x, "bitv") && opcode(y, "bitv") &&
			full_width_value(g, x) && full_width_value(g, y) &&
			rz_mcp_parse_hex(json_string(x, "bits"), &pc) && pc == op->addr + op->size &&
			rz_mcp_parse_hex(json_string(y, "bits"), &displacement) &&
			op->ptr != UT64_MAX && op->ptr == pc + displacement) {
			n->constant = op->ptr;
			n->analysis_address = n->has_constant = true;
		}
		return;
	}
	const RzJson *width = json_get(src, "len");
	if (opcode(src, "bitv") && width && width->num.u_value > 0 && width->num.u_value <= 64) {
		n->has_constant = rz_mcp_parse_hex(json_string(src, "bits"), &n->constant);
	}
}

static void call_convention(Flow *g, Node *n) {
	if (!n->cc && g->info) {
		n->cc = g->info->default_cc;
	}
	if (!n->cc && g->x86_bits == 64 && g->info && g->info->rclass &&
		(!strcmp(g->info->rclass, "elf") || !strcmp(g->info->rclass, "mach0"))) {
		n->cc = "amd64";
	}
	const RzMcpGprAbi *abi = g->x86_bits == 64 ? rz_mcp_gpr_abi(n->cc) : NULL;
	if (abi) {
		n->clobbers = abi->clobbers;
		// The amd64 database lists XMM slots after the GPRs. They are a separate class.
		n->slots = abi->slots;
		memcpy(n->args, abi->args, abi->slots * sizeof(n->args[0]));
		n->ret = "rax";
	} else if (n->cc && rz_analysis_cc_exist(g->analysis, n->cc)) {
		n->slots = rz_analysis_cc_max_arg(g->analysis, n->cc);
		for (int i = 0; i < n->slots; i++) {
			n->args[i] = rz_analysis_cc_arg(g->analysis, n->cc, i);
		}
		n->ret = rz_analysis_cc_ret(g->analysis, n->cc);
	}
}

static void lift(Flow *g, Node *n, RzAnalysisOp *op, bool keep) {
	bool lifted = false;
	PJ *pj = op && op->il_op ? pj_new() : NULL;
	if (pj) {
		rz_il_op_effect_json(op->il_op, pj);
		char *raw = pj_drain(pj);
		if (!raw || (g->bytes += strlen(raw)) > (keep ? 2 : 16) * 1024 * 1024) {
			g->failed = true;
			free(raw);
			return;
		}
		char *buf = keep ? rz_str_dup(raw) : raw;
		RzJson *j = buf ? rz_json_parse(buf) : NULL;
		if (j) {
			visit_il(g, n, j);
			if (g->x86_bits == 64 && opcode(j, "storew")) {
				n->stack_store = full_width_value(g, json_get(j, "value")) &&
					stack_address(json_get(j, "key"), &n->stack_offset);
			}
			if (g->x86_bits == 64 && (op->type == RZ_ANALYSIS_OP_TYPE_MOV || op->type == RZ_ANALYSIS_OP_TYPE_LEA)) {
				value_source(g, n, j, op);
			}
			g->lifted++;
			n->lifted = lifted = true;
			rz_json_free(j);
		}
		free(buf);
		if (keep) {
			if (lifted) {
				n->il = raw;
			} else {
				free(raw);
			}
		}
	}
	if (!lifted) {
		g->gaps++;
		RzListIter *it;
		RzAnalysisValue *a;
		if (op && op->access) {
			rz_list_foreach (op->access, it, a) {
				if (a->type == RZ_ANALYSIS_VAL_MEM) {
					n->reads[0] = true;
					n->writes[0] |= !!(a->access & RZ_ANALYSIS_ACC_W);
					if (a->regdelta) {
						access_reg(g, n, a->regdelta->name, RZ_ANALYSIS_ACC_R);
					}
				}
				if (a->reg) {
					access_reg(g, n, a->reg->name,
						a->type == RZ_ANALYSIS_VAL_MEM ? RZ_ANALYSIS_ACC_R : a->access);
				}
			}
		}
	}
	if (g->x86_bits == 64 && op && op->reg && (op->type == RZ_ANALYSIS_OP_TYPE_RCALL || op->type == RZ_ANALYSIS_OP_TYPE_RJMP)) {
		RzRegItem *reg = rz_reg_get(g->regs, op->reg, RZ_REG_TYPE_GPR);
		if (reg && reg->size == 64) {
			n->transfer_reg = reg->name;
			access_reg(g, n, reg->name, RZ_ANALYSIS_ACC_R);
		}
	}
	if (op && rz_analysis_op_is_call(op)) {
		n->call = true;
		n->return_pc = op->size > 0 && (ut64)op->size <= UT64_MAX - n->addr ? n->addr + op->size : 0;
		n->target = op->jump;
		n->target_source = "decoded_operand";
		if (n->target == UT64_MAX) {
			n->target = rz_mcp_indirect_target(g->mcp, op);
			n->target_source = n->target == UT64_MAX ? "unresolved" : "indirect_static";
		}
		RzAnalysisFunction *callee = n->target == UT64_MAX ? NULL
								   : rz_analysis_get_function_at(g->analysis, n->target);
		n->cc = callee && callee->cc ? callee->cc : rz_analysis_cc_default(g->analysis);
		call_convention(g, n);
		g->unsafe_constants |= !n->clobbers;
		for (int i = 0; i < n->slots; i++) {
			access_reg(g, n, n->args[i], RZ_ANALYSIS_ACC_R);
		}
		access_reg(g, n, n->ret, RZ_ANALYSIS_ACC_W);
		for (const char *const *reg = n->clobbers; reg && *reg; reg++) {
			access_reg(g, n, *reg, RZ_ANALYSIS_ACC_W);
		}
	}
	if (!op || n->call || (!lifted && rz_list_empty(op->access))) {
		n->barrier = true;
		n->reads[0] = n->writes[0] = true;
		g->partial = true;
	}
}

static bool build(Flow *g, RzCore *core, RzAnalysisFunction *f, bool keep) {
	g->entry = f->addr;
	g->analysis = core->analysis;
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	g->info = obj ? rz_bin_object_get_info(obj) : NULL;
	g->regs = rz_analysis_get_reg(core->analysis);
	const char *arch = rz_config_get_string(core->config, "asm.arch");
	if (arch && !strcmp(arch, "x86")) {
		g->x86_bits = rz_config_get_integer(core->config, "asm.bits");
	}
	g->vars[g->nv++] = "memory";
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		if (g->nb == FLOW_BLOCKS) {
			return false;
		}
		Block *b = &g->blocks[g->nb];
		b->bb = *it;
		b->first = g->nn + 1;
		ut64 expected = b->bb->addr;
		for (size_t k = 0; k < b->bb->ninstr; k++) {
			if (g->nn == FLOW_INSNS) {
				return false;
			}
			int id = add_node(g, g->nb, "instruction", -1);
			Node *n = &g->nodes[id];
			n->addr = rz_analysis_block_get_op_addr(b->bb, k);
			RzAnalysisOp *op = rz_core_analysis_op(core, n->addr,
				RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_IL);
			if (!op || op->size <= 0 || n->addr != expected || n->addr > UT64_MAX - op->size) {
				g->unsafe_constants = true;
			} else {
				expected += op->size;
			}
			lift(g, n, op, keep);
			rz_analysis_op_free(op);
			if (g->failed) {
				return false;
			}
			for (int v = 0; v < g->nv; v++) {
				if (n->writes[v]) {
					b->last[v] = id;
				}
			}
		}
		g->unsafe_constants |= expected - b->bb->addr != b->bb->size;
		b->end = g->nn + 1;
		g->nb++;
	}
	for (int i = 0; i < g->nb; i++) {
		g->current = i;
		if (!rz_analysis_block_successor_addrs_foreach(g->blocks[i].bb, successor, g)) {
			return false;
		}
	}
	for (int i = 0; i < g->nb && !g->failed; i++) {
		Block *b = &g->blocks[i];
		int defs[FLOW_VARS] = { 0 };
		for (int id = b->first; id < b->end; id++) {
			Node *n = &g->nodes[id];
			for (int v = 0; v < g->nv; v++) {
				if (n->reads[v]) {
					int def = defs[v] ? defs[v] : reaching(g, i, v, 0);
					add_edge(g, def, id, v, -1);
				}
				if (n->writes[v]) {
					defs[v] = id;
				}
			}
		}
	}
	return !g->failed;
}

static bool slice(Flow *g, int start, int var, bool forward, int limit) {
	int queue[FLOW_SLICE_MAX] = { start };
	int count = 1;
	bool truncated = false;
	g->nodes[start].selected = true;
	for (int i = 0; i < count; i++) {
		Node *n = &g->nodes[queue[i]];
		for (int p = forward ? n->first_out : n->first_in; p;) {
			Edge *e = &g->edges[p];
			p = forward ? e->next_out : e->next_in;
			int other = forward ? e->to : e->from;
			if ((i == 0 && var >= 0 && var != e->var) || g->nodes[other].selected) {
				continue;
			}
			if (count == limit) {
				truncated = true;
				continue;
			}
			g->nodes[other].selected = true;
			queue[count++] = other;
		}
	}
	return truncated;
}

static void location(PJ *j, Flow *g, int id) {
	Node *n = &g->nodes[id];
	pj_o(j);
	pj_kn(j, "id", id);
	pj_ks(j, "kind", n->kind);
	if (n->block >= 0) {
		pj_kn(j, "block", g->blocks[n->block].bb->addr);
	}
	if (!strcmp(n->kind, "instruction")) {
		pj_kn(j, "address", n->addr);
	}
	pj_end(j);
}

typedef struct {
	bool read[RZ_ANALYSIS_CC_MAXARG], written[RZ_ANALYSIS_CC_MAXARG];
	bool stack[MCP_STACK_SLOTS], stack_barrier;
} Access;

typedef struct {
	ut64 regs[RZ_ANALYSIS_CC_MAXARG], stack[MCP_STACK_SLOTS];
	bool reg_used[RZ_ANALYSIS_CC_MAXARG], stack_used[MCP_STACK_SLOTS];
	ut64 transfer_site[RZ_ANALYSIS_CC_MAXARG];
	const char *transfer_kind[RZ_ANALYSIS_CC_MAXARG];
} CallInputs;

/** A constant must agree along every incoming phi edge. Cycles exhaust a shared visit budget. */
static bool constant_value(Flow *g, int id, int *remaining, ut64 *out, bool *analysis_address, RzMcpCallConstant *proof) {
	if (!id || --*remaining < 0) {
		return false;
	}
	const Node *n = &g->nodes[id];
	if (n->has_constant) {
		if (proof) {
			if (proof->count >= RZ_ARRAY_SIZE(proof->sites)) {
				return false;
			}
			proof->sites[proof->count++] = n->addr;
		}
		*out = n->constant;
		*analysis_address = n->analysis_address;
		return true;
	}
	bool merge = !strcmp(n->kind, "phi");
	if (!merge && !n->copy_reg) {
		return false;
	}
	bool found = false;
	for (int p = n->first_in; p; p = g->edges[p].next_in) {
		const Edge *e = &g->edges[p];
		if (!merge && strcmp(g->vars[e->var], n->copy_reg)) {
			continue;
		}
		ut64 value;
		bool analysis;
		if (!constant_value(g, e->from, remaining, &value, &analysis, proof) ||
			(found && (value != *out || analysis != *analysis_address))) {
			return false;
		}
		*out = value;
		*analysis_address = analysis;
		found = true;
	}
	return found;
}

/** A callback target is conditional on this caller, not a global edge in the callee. */
static void slot_value(PJ *j, Flow *g, int id, int index, const RzMcpSignature *sig, const CallInputs *inputs) {
	ut64 value;
	bool analysis;
	int budget = MCP_ABI_WINDOW;
	if (g->gaps || g->unsafe_constants || !constant_value(g, id, &budget, &value, &analysis, NULL)) {
		return;
	}
	pj_kn(j, "constant_bits", value);
	if (analysis) {
		pj_ks(j, "constant_space", "analysis");
	}
	if (!sig->mapped || !sig->callback[index]) {
		return;
	}
	ut64 target;
	const char *error = rz_mcp_code_address(g->mcp, value, !analysis, &target);
	if (error) {
		pj_ks(j, "callback_reason", error);
		return;
	}
	pj_kn(j, "callback_address", target);
	if (index < RZ_ANALYSIS_CC_MAXARG && inputs->transfer_kind[index]) {
		pj_ko(j, "contextual_transfer");
		pj_ks(j, "basis", "derived");
		pj_ks(j, "kind", inputs->transfer_kind[index]);
		pj_kn(j, "site", inputs->transfer_site[index]);
		pj_kn(j, "target", target);
		pj_end(j);
	}
}

/** Reuse one function-local graph for all unresolved register transfers in a request. */
RZ_IPI RZ_OWN RzMcpFlow *rz_mcp_constant_flow(RzMcp *mcp, RzAnalysisFunction *f) {
	Flow *g = RZ_NEW0(Flow);
	if (g) {
		g->mcp = mcp;
		if (!build(g, mcp->core, f, false) || g->unsafe_constants || g->gaps) {
			rz_mcp_flow_free(g);
			return NULL;
		}
	}
	return g;
}

/** Only a single indexed transfer with unanimous reaching definitions can establish a target. */
RZ_IPI bool rz_mcp_call_constant(RzMcpFlow *g, ut64 site, RzMcpCallConstant *result) {
	if (!g || g->unsafe_constants || g->gaps || g->x86_bits != 64) {
		return false;
	}
	const Node *call = NULL;
	for (int i = 1; i <= g->nn; i++) {
		if (g->nodes[i].addr == site && g->nodes[i].transfer_reg) {
			if (call) {
				return false;
			}
			call = &g->nodes[i];
		}
	}
	if (!call) {
		return false;
	}
	for (int p = call->first_in; p; p = g->edges[p].next_in) {
		const Edge *e = &g->edges[p];
		if (strcmp(g->vars[e->var], call->transfer_reg)) {
			continue;
		}
		int remaining = MCP_ABI_WINDOW;
		*result = (RzMcpCallConstant){ 0 };
		bool analysis;
		if (!constant_value(g, e->from, &remaining, &result->value, &analysis, result) ||
			rz_mcp_code_address(g->mcp, result->value, !analysis, &result->target)) {
			return false;
		}
		if (analysis) {
			result->value -= rz_bin_cur_object(g->mcp->core->bin)->baddr_shift;
		}
		return true;
	}
	return false;
}

/** Retain every contributing assignment rather than choosing one predecessor. */
RZ_IPI void rz_mcp_constant_fields(PJ *j, const RzMcpCallConstant *result) {
	pj_kn(j, "constant_va", result->value);
	pj_ka(j, "definition_sites");
	for (size_t i = 0; i < result->count; i++) {
		pj_n(j, result->sites[i]);
	}
	pj_end(j);
}

static void inspect_access(Flow *g, Node *call, Access *a, const RzJson *j) {
	if (j->type != RZ_JSON_OBJECT && j->type != RZ_JSON_ARRAY) {
		return;
	}
	if (opcode(j, "var") || opcode(j, "set")) {
		bool write = opcode(j, "set");
		const char *reg = canonical(g, json_string(j, write ? "dst" : "value"));
		if (reg) {
			a->stack_barrier |= write && !strcmp(reg, "rsp");
			for (int i = 0; i < call->slots; i++) {
				if (call->args[i] && !strcmp(reg, call->args[i])) {
					a->written[i] |= write;
					a->read[i] |= !write;
				}
			}
		}
	} else if (opcode(j, "storew") || opcode(j, "store")) {
		a->stack_barrier = true;
	} else if (opcode(j, "loadw")) {
		ut64 offset;
		ut64 base = rz_mcp_gpr_abi(call->cc)->shadow + 8;
		const RzJson *bits = json_get(j, "bits");
		if (bits && bits->num.u_value == 64 && stack_address(json_get(j, "key"), &offset) &&
			offset >= base && offset < base + MCP_STACK_SLOTS * 8) {
			a->stack[(offset - base) / 8] = true;
		}
	}
	for (const RzJson *c = j->children.first; c; c = c->next) {
		inspect_access(g, call, a, c);
	}
}

/** Only count reads before a write in the callee entry block. A slot is not an argument by itself. */
static void callee_inputs(Flow *g, Node *call, CallInputs *inputs) {
	if (!call->clobbers || call->target == UT64_MAX || !rz_analysis_get_function_at(g->analysis, call->target)) {
		return;
	}
	RzAnalysisBlock *bb = rz_analysis_get_block_at(g->analysis, call->target);
	if (!bb) {
		return;
	}
	bool killed[RZ_ANALYSIS_CC_MAXARG] = { 0 };
	bool stack = true;
	size_t bytes = 0;
	for (size_t i = 0; i < bb->ninstr && i < MCP_ABI_WINDOW; i++) {
		ut64 pc = rz_analysis_block_get_op_addr(bb, i);
		RzAnalysisOp *op = rz_core_analysis_op(g->mcp->core, pc, RZ_ANALYSIS_OP_MASK_IL);
		if (op && op->reg && (op->type == RZ_ANALYSIS_OP_TYPE_RCALL || op->type == RZ_ANALYSIS_OP_TYPE_RJMP)) {
			for (int k = 0; k < call->slots; k++) {
				if (!killed[k] && !strcmp(call->args[k], op->reg)) {
					inputs->transfer_site[k] = pc;
					inputs->transfer_kind[k] = rz_analysis_op_is_call(op) ? "call" : "jump";
				}
			}
		}
		if (!op || !op->il_op || rz_analysis_op_is_call(op)) {
			rz_analysis_op_free(op);
			break;
		}
		PJ *pj = pj_new();
		if (!pj) {
			rz_analysis_op_free(op);
			break;
		}
		rz_il_op_effect_json(op->il_op, pj);
		rz_analysis_op_free(op);
		char *buf = pj_drain(pj);
		RzJson *il = buf && (bytes += strlen(buf)) <= 262144 ? rz_json_parse(buf) : NULL;
		if (!il) {
			free(buf);
			break;
		}
		Access a = { 0 };
		inspect_access(g, call, &a, il);
		rz_json_free(il);
		free(buf);
		for (int k = 0; k < call->slots; k++) {
			killed[k] |= a.written[k];
			if (!killed[k] && a.read[k] && !inputs->reg_used[k]) {
				inputs->reg_used[k] = true;
				inputs->regs[k] = pc;
			}
		}
		stack &= !a.stack_barrier;
		for (int k = 0; stack && k < MCP_STACK_SLOTS; k++) {
			if (a.stack[k] && !inputs->stack_used[k]) {
				inputs->stack_used[k] = true;
				inputs->stack[k] = pc;
			}
		}
	}
}

/** Pair a local store with the corresponding entry read after the return address and optional shadow space. */
static void stack_candidates(PJ *j, Flow *g, int start, const CallInputs *inputs, const RzMcpSignature *sig) {
	Node *call = &g->nodes[start];
	ut64 base = rz_mcp_gpr_abi(call->cc)->shadow;
	int sources[MCP_STACK_SLOTS] = { 0 };
	int first = RZ_MAX(g->blocks[call->block].first, start - MCP_ABI_WINDOW);
	for (int id = start - 1; id >= first; id--) {
		Node *n = &g->nodes[id];
		if (!n->lifted || n->barrier || (n->writes[0] && !n->stack_store)) {
			break;
		}
		bool changes_sp = false;
		for (int v = 1; v < g->nv; v++) {
			changes_sp |= n->writes[v] && !strcmp(g->vars[v], "rsp");
		}
		if (changes_sp) {
			break;
		}
		if (n->stack_store && n->stack_offset >= base && n->stack_offset < base + MCP_STACK_SLOTS * 8) {
			int index = (n->stack_offset - base) / 8;
			if (!sources[index]) {
				sources[index] = id;
			}
		}
	}
	for (int i = 0; i < MCP_STACK_SLOTS; i++) {
		if (!sources[i] && !(sig->mapped && i + call->slots < sig->count)) {
			continue;
		}
		pj_o(j);
		pj_kn(j, "index", i + call->slots);
		pj_kn(j, "caller_rsp_offset", base + 8 * i);
		pj_kn(j, "callee_rsp_offset", base + 8 + 8 * i);
		if (sources[i]) {
			pj_k(j, "source");
			location(j, g, sources[i]);
			slot_value(j, g, sources[i], i + call->slots, sig, inputs);
		} else {
			pj_ks(j, "source_status", "unresolved");
		}
		rz_mcp_classify_slot(j, g->analysis, sig, i + call->slots, inputs->stack_used[i]);
		if (inputs->stack_used[i]) {
			pj_kn(j, "callee_read", inputs->stack[i]);
		}
		pj_end(j);
	}
}

static char *arguments(Flow *g, int start, bool *failed) {
	Node *n = &g->nodes[start];
	if (!n->call) {
		return rz_str_dup("{\"error\":{\"code\":\"call_site_required\",\"message\":\"expected a call site\"}}");
	}
	if (!n->return_pc) {
		return rz_str_dup("{\"error\":{\"code\":\"invalid_call_range\"}}");
	}
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	pj_ks(j, "analysis_id", g->mcp->analysis_id);
	pj_kn(j, "entry", g->entry);
	pj_kn(j, "return_pc", n->return_pc);
	pj_kn(j, "site", n->addr);
	RzMcpCallConstant proof;
	if (n->target == UT64_MAX && n->transfer_reg && rz_mcp_call_constant(g, n->addr, &proof)) {
		n->target_source = "ssa_constant";
		rz_mcp_constant_fields(j, &proof);
		n->target = proof.target;
	}
	pj_ks(j, "target_source", n->target_source);
	if (n->target != UT64_MAX) {
		pj_kn(j, "target", n->target);
	}
	pj_kb(j, "partial", true);
	pj_ks(j, "limitations", "Static entry reads, not runtime arity; Win64/SysV local 64-bit stack stores only. "
				"Volatile GPRs only; return uses are immediate SSA consumers.");
	RzMcpSignature sig = { 0 };
	RzMcpCallSite site = {
		.core = g->mcp->core, .entry = g->entry, .target = n->target, .return_pc = n->return_pc, .args = n->args, .slots = n->clobbers ? n->slots : 0
	};
	rz_mcp_call_signature(j, &site, &sig);
	CallInputs inputs = { 0 };
	callee_inputs(g, n, &inputs);
	pj_ka(j, "clobbered_gprs");
	for (const char *const *reg = n->clobbers; reg && *reg; reg++) {
		pj_s(j, *reg);
	}
	pj_end(j);
	pj_ka(j, "stack_candidates");
	if (n->clobbers) {
		stack_candidates(j, g, start, &inputs, &sig);
	}
	pj_end(j);
	const char *ret = n->ret;
	if (n->cc) {
		pj_ks(j, "calling_convention", n->cc);
	}
	if (!n->slots && !ret) {
		pj_ks(j, "reason", "calling_convention_unavailable");
	}
	pj_ka(j, "candidates");
	for (int i = 0; i < n->slots; i++) {
		const char *reg = n->args[i];
		if (!reg) {
			continue;
		}
		pj_o(j);
		pj_kn(j, "index", i);
		pj_ks(j, "variable", reg);
		rz_mcp_classify_slot(j, g->analysis, &sig, i, inputs.reg_used[i]);
		if (inputs.reg_used[i]) {
			pj_kn(j, "callee_read", inputs.regs[i]);
		}
		for (int p = n->first_in; p; p = g->edges[p].next_in) {
			Edge *e = &g->edges[p];
			if (!strcmp(g->vars[e->var], canonical(g, reg))) {
				Node *producer = &g->nodes[e->from];
				if (producer->call && producer->clobbers) {
					pj_ks(j, "source_status", "call_clobber");
				}
				pj_k(j, "source");
				location(j, g, e->from);
				slot_value(j, g, e->from, i, &sig, &inputs);
				break;
			}
		}
		pj_end(j);
	}
	pj_end(j);
	if (ret) {
		pj_ks(j, "return_variable", ret);
		pj_ka(j, "return_uses");
		for (int p = n->first_out; p; p = g->edges[p].next_out) {
			Edge *e = &g->edges[p];
			if (!strcmp(g->vars[e->var], canonical(g, ret))) {
				location(j, g, e->to);
			}
		}
		pj_end(j);
	}
	pj_end(j);
	*failed = false;
	return pj_drain(j);
}

static char *report(const RzMcp *mcp, Flow *g, const char *name, const RzJson *args, bool *failed) {
	const char *variable = json_string(args, "variable");
	const char *address = json_string(args, "address");
	int var = -1, start = 0;
	bool truncated = false;
	*failed = true;
	if (variable) {
		variable = canonical(g, variable);
		for (int v = 0; v < g->nv; v++) {
			if (!strcmp(g->vars[v], variable)) {
				var = v;
			}
		}
		if (var < 0) {
			return rz_str_dup("{\"error\":{\"code\":\"unknown_variable\",\"message\":\"unknown flow variable\"}}");
		}
	}
	if (address) {
		ut64 site;
		const char *error = rz_mcp_address(mcp, address, NULL, &site);
		if (error) {
			return rz_str_newf("{\"error\":{\"code\":\"%s\"}}", error);
		}
		for (int i = 1; i <= g->nn; i++) {
			Node *n = &g->nodes[i];
			if (n->addr == site && !strcmp(n->kind, "instruction")) {
				start = i;
				break;
			}
		}
		if (!start || (var >= 0 && !g->nodes[start].reads[var])) {
			return rz_str_dup("{\"error\":{\"code\":\"unknown_instruction_input\",\"message\":\"unknown instruction or input at site\"}}");
		}
		if (!strcmp(name, "inspect_call_arguments")) {
			return arguments(g, start, failed);
		}
		const RzJson *limit = json_get(args, "max_nodes");
		truncated = slice(g, start, var, !strcmp(name, "forward_slice"),
			limit ? limit->num.u_value : FLOW_SLICE_DEFAULT);
	} else {
		for (int i = 1; i <= g->nn; i++) {
			Node *n = &g->nodes[i];
			n->selected = var < 0 || n->writes[var] || n->reads[var];
		}
	}
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	bool partial = truncated || g->partial || g->gaps;
	pj_ks(j, "analysis_id", mcp->analysis_id);
	pj_kn(j, "entry", g->entry);
	pj_kn(j, "graph_nodes", g->nn);
	pj_kn(j, "graph_edges", g->ne);
	pj_kb(j, "incomplete_effects", g->partial);
	if (start) {
		pj_kn(j, "root_id", start);
		pj_kn(j, "site", g->nodes[start].addr);
	}
	if (variable) {
		pj_ks(j, "variable", variable);
	}
	pj_kn(j, "lifted", g->lifted);
	pj_kn(j, "unlifted", g->gaps);
	pj_kb(j, "truncated", truncated);
	pj_kb(j, "partial", partial);
	pj_ks(j, "limitations", "Instruction-level may dependencies; single alias set for memory; "
				"no control dependence; GPR aliases on x86 and volatile GPRs for ms/amd64 only.");
	size_t selected = 0;
	pj_ka(j, "nodes");
	for (int i = 1; i <= g->nn; i++) {
		Node *n = &g->nodes[i];
		if (!n->selected) {
			continue;
		}
		selected++;
		pj_o(j);
		pj_kn(j, "id", i);
		pj_ks(j, "kind", n->kind);
		if (n->block >= 0) {
			pj_kn(j, "block", g->blocks[n->block].bb->addr);
		}
		if (!strcmp(n->kind, "instruction")) {
			pj_kn(j, "address", n->addr);
			pj_kb(j, "lifted", n->lifted);
			if (n->barrier) {
				pj_kb(j, "unknown_effects", true);
			}
			if (n->il) {
				pj_k(j, "rzil");
				pj_j(j, n->il);
			}
		}
		pj_ka(j, "defines");
		for (int v = 0; v < g->nv; v++) {
			if (n->writes[v] && (address || var < 0 || var == v)) {
				pj_s(j, g->vars[v]);
			}
		}
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	pj_ks(j, "status", partial ? "partial" : selected ? "ok" : "no_match");
    pj_ka(j, "edges");
	for (int i = 1; i <= g->ne; i++) {
		Edge *e = &g->edges[i];
		if (!g->nodes[e->from].selected || !g->nodes[e->to].selected ||
			(var >= 0 && (!address || e->to == start) && e->var != var)) {
			continue;
		}
		pj_o(j);
		pj_kn(j, "from", e->from);
		pj_kn(j, "to", e->to);
		pj_ks(j, "variable", g->vars[e->var]);
		if (e->predecessor >= 0) {
			pj_kn(j, "predecessor", g->blocks[e->predecessor].bb->addr);
		}
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	*failed = false;
	return pj_drain(j);
}

/** Build a bounded function-local SSA graph without executing the target. */
RZ_IPI RZ_OWN char *rz_mcp_flow(RzMcp *mcp, RzAnalysisFunction *f, const char *name,
	const RzJson *args, bool *failed) {
	*failed = true;
	if (!f || !f->bbs || !rz_pvector_len(f->bbs)) {
		return rz_str_newf("{\"error\":{\"code\":\"%s\"}}", !strcmp(mcp->profile, "none") ? "analysis_required" : !f ? "function_unavailable"
															     : "basic_blocks_unavailable");
	}
	Flow *g = RZ_NEW0(Flow);
	if (!g) {
		return NULL;
	}
	g->mcp = mcp;
	char *out = NULL;
	if (build(g, mcp->core, f, !strcmp(name, "get_function_ir"))) {
		out = g->lifted || g->gaps ? report(mcp, g, name, args, failed)
					   : rz_str_dup("{\"error\":{\"code\":\"instructions_unavailable\"}}");
	}
	rz_mcp_flow_free(g);
	return out;
}

/** Release the graph and any serialized instruction effects retained for IR display. */
RZ_IPI void rz_mcp_flow_free(RzMcpFlow *g) {
	if (g) {
		for (int i = 1; i <= g->nn; i++) {
			free(g->nodes[i].il);
		}
		free(g);
	}
}
