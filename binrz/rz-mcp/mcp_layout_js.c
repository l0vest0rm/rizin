// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

#define JS_TOKENS 262144
#define JS_DEPTH  256

typedef struct {
	ut32 start, end, close;
	ut8 kind;
} Token;

typedef struct {
	ut32 first, name, body, last;
	const char *format;
} Module;

typedef struct {
	RzMcpLayout *layout;
	RzVector tokens, modules;
	HtSU *bindings;
} Bundle;

static bool identifier_byte(ut8 c) {
	return IS_ALPHANUM(c) || c == '_' || c == '$' || c >= 0x80;
}

static bool budget(Bundle *b) {
	b->layout->error = "layout_budget_exceeded";
	return false;
}

/** A conservative lexer for emitted wrappers. Unknown slash syntax is never treated as executable text. */
static bool tokenize(Bundle *b) {
	RzMcpLayout *l = b->layout;
	const ut8 *p = l->bytes;
	ut32 stack[JS_DEPTH], depth = 0;
	for (ut32 i = 0; i < l->size;) {
		ut32 start = i;
		ut8 c = p[i++];
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') {
			continue;
		}
		if (c == '/') {
			if (p[i] == '/') {
				while (i < l->size && p[i] != '\r' && p[i] != '\n') {
					i++;
				}
				continue;
			}
			if (p[i] == '*') {
				const char *end = strstr((const char *)p + i + 1, "*/");
				if (!end) {
					return false;
				}
				i = (const ut8 *)end - p + 2;
				continue;
			}
			l->unsupported = "ambiguous_js_slash";
			return true;
		}
		Token token = { .start = start, .kind = c };
		if (c == '"' || c == '\'' || c == '`') {
			while (i < l->size && p[i] != c) {
				if (c == '`' && p[i] == '$' && p[i + 1] == '{') {
					l->unsupported = "js_template_expression";
					return true;
				}
				if (p[i] == '\\') {
					if (++i == l->size) {
						return false;
					}
				} else if (c != '`' && (p[i] == '\n' || p[i] == '\r')) {
					return false;
				}
				i++;
			}
			if (i == l->size) {
				return false;
			}
			i++;
		} else if (identifier_byte(c)) {
			token.kind = 'w';
			while (i < l->size && identifier_byte(p[i])) {
				i++;
			}
		} else if (c == '(' || c == '[' || c == '{') {
			if (depth == JS_DEPTH) {
				return budget(b);
			}
			stack[depth++] = rz_vector_len(&b->tokens);
		} else if (c == ')' || c == ']' || c == '}') {
			if (!depth) {
				return false;
			}
			Token *open = rz_vector_index_ptr(&b->tokens, stack[--depth]);
			if (open->kind != (c == ')' ? '(' : c == ']' ? '['
								     : '{')) {
				return false;
			}
			open->close = rz_vector_len(&b->tokens);
		}
		token.end = i;
		if (rz_vector_len(&b->tokens) >= JS_TOKENS || !rz_vector_push(&b->tokens, &token)) {
			return budget(b);
		}
	}
	return depth == 0;
}

static bool equal(const Bundle *b, const Token *t, const char *word) {
	return t->end - t->start == strlen(word) && !memcmp(b->layout->bytes + t->start, word, t->end - t->start);
}

static bool binding_name(const Bundle *b, const Token *token, char name[129]) {
	size_t n = token->end - token->start;
	if (token->kind != 'w' || n > 128) {
		return false;
	}
	memcpy(name, b->layout->bytes + token->start, n);
	name[n] = 0;
	return true;
}

/** Recognize the complete esbuild named factory shape, not a comment containing a filename. */
static bool factories(Bundle *b) {
	const Token *t = rz_vector_head(&b->tokens);
	ut32 count = rz_vector_len(&b->tokens);
	for (ut32 i = 0; i + 11 < count; i++) {
		if ((!equal(b, &t[i], "var") && !equal(b, &t[i], "const") && !equal(b, &t[i], "let")) ||
			t[i + 1].kind != 'w' || t[i + 2].kind != '=' || t[i + 4].kind != '(' || t[i + 5].kind != '{') {
			continue;
		}
		bool esm = equal(b, &t[i + 3], "__esm");
		if (!esm && !equal(b, &t[i + 3], "__commonJS")) {
			continue;
		}
		const Token *label = &t[i + 6];
		ut32 last = t[i + 4].close;
		if ((label->kind != '"' && label->kind != '\'') || t[i + 7].kind != '(' ||
			t[i + 5].close + 1 != last || t[i + 7].close + 1 >= last) {
			b->layout->unsupported = "unsupported_js_factory";
			continue;
		}
		ut32 body = t[i + 7].close + 1;
		char name[129];
		if (t[body].kind != '{' || t[body].close + 2 != last || label->end - label->start <= 2 ||
			label->end - label->start > LABEL_MAX + 2 ||
			memchr(b->layout->bytes + label->start, '\\', label->end - label->start) ||
			!binding_name(b, &t[i + 1], name)) {
			b->layout->unsupported = "unsupported_js_factory";
			continue;
		}
		Module m = { i, i + 6, body, last, esm ? "esbuild_esm" : "esbuild_commonjs" };
		if (!rz_vector_push(&b->modules, &m)) {
			return budget(b);
		}
		bool found = false;
		ht_su_find(b->bindings, name, &found);
		if (!ht_su_update(b->bindings, name, found ? UT64_MAX : t[i].start)) {
			return budget(b);
		}
		i = last;
	}
	if (!rz_vector_len(&b->modules) && !b->layout->unsupported) {
		b->layout->unsupported = "no_named_js_factories";
	}
	return true;
}

/** Match direct wrapper invocations by spelling only. Duplicate bindings stay unresolved. */
static void module_row(Bundle *b, const Module *m) {
	RzMcpLayout *l = b->layout;
	const Token *t = rz_vector_head(&b->tokens);
	const Token *label = &t[m->name];
	ut32 start = t[m->first].start;
	if (!rz_mcp_layout_row(l, "js_module", start, t[m->last].end - start)) {
		return;
	}
	PJ *j = l->j;
	char name[LABEL_MAX + 1];
	size_t n = label->end - label->start - 2;
	memcpy(name, l->bytes + label->start + 1, n);
	name[n] = 0;
	pj_ks(j, "name", name);
	pj_ks(j, "wrapper", m->format);
	pj_ks(j, "basis", "heuristic");
	binding_name(b, &t[m->first + 1], name);
	pj_ks(j, "binding", name);
	pj_kn(j, "body_offset", t[m->body].end);
	pj_kn(j, "body_size", t[t[m->body].close].start - t[m->body].end);
	pj_ka(j, "references");
	size_t refs = 0;
	for (ut32 i = m->body + 1; i + 2 < t[m->body].close; i++) {
		if (t[i - 1].kind == '.' || t[i + 1].kind != '(' || t[i + 2].kind != ')' || !binding_name(b, &t[i], name)) {
			continue;
		}
		bool found = false;
		ut64 target = ht_su_find(b->bindings, name, &found);
		if (!found) {
			continue;
		}
		if (++refs > MCP_LAYOUT_JS_REFS) {
			l->unsupported = "js_reference_limit";
			break;
		}
		pj_o(j);
		pj_ks(j, "binding", name);
		pj_kn(j, "offset", t[i].start);
		if (target == UT64_MAX) {
			pj_ks(j, "reason", "ambiguous_binding");
		} else {
			pj_kn(j, "target_offset", target);
		}
		pj_end(j);
	}
	pj_end(j);
	pj_kb(j, "references_truncated", refs > MCP_LAYOUT_JS_REFS);
	pj_end(j);
}

/** Parse only explicitly selected bundle documents. No code, imports or source paths are opened. */
RZ_IPI bool rz_mcp_layout_js(RzMcpLayout *l, ut8 *bytes) {
	if (l->size > 8 * 1024 * 1024) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	bytes[l->size] = 0;
	if (memchr(bytes, 0, l->size) || !rz_str_is_utf8((const char *)bytes)) {
		l->unsupported = "non_utf8_js";
		return true;
	}
	Bundle b = { .layout = l, .bindings = ht_su_new(HT_STR_DUP) };
	rz_vector_init(&b.tokens, sizeof(Token), NULL, NULL);
	rz_vector_init(&b.modules, sizeof(Module), NULL, NULL);
	bool ok = b.bindings && tokenize(&b);
	if (ok && !l->unsupported && (ok = factories(&b))) {
		Module *module;
		rz_vector_foreach (&b.modules, module) {
			module_row(&b, module);
		}
	}
	rz_vector_fini(&b.modules);
	rz_vector_fini(&b.tokens);
	ht_su_free(b.bindings);
	return ok;
}
