// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

static bool ident(char c) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

/** Restrict registry hints to release versions, without guessing prerelease boundaries. */
static bool release(const char *s) {
	for (int i = 0; i < 3; i++) {
		const char *start = s;
		while (*s >= '0' && *s <= '9') {
			s++;
		}
		if (s == start || (s - start > 1 && *start == '0')) {
			return false;
		}
		if (i < 2 && *s++ != '.') {
			return false;
		}
	}
	return !*s;
}

/** Match a bounded suffix; Rust literals can be adjacent without NUL terminators. */
static void candidate(RzMcpLayout *l, ut64 off, ut64 remaining, bool compiler) {
	char path[LABEL_MAX + 1];
	size_t n = 0;
	for (; n < RZ_MIN(remaining, LABEL_MAX); n++) {
		char c = l->bytes[off + n];
		if (c == '\\') {
			c = '/';
		}
		if (!ident(c) && c != '/' && c != '.') {
			return;
		}
		path[n] = c;
		if (n >= 2 && !memcmp(path + n - 2, ".rs", 3)) {
			break;
		}
	}
	if (n >= RZ_MIN(remaining, LABEL_MAX)) {
		return;
	}
	path[++n] = 0;
	if (strstr(path, "//") || strstr(path + 1, "/.")) {
		return;
	}
	char *crate, *commit = NULL, *version = NULL;
	if (compiler) {
		if (strncmp(path, "/rustc/", 7)) {
			return;
		}
		commit = path + 7;
		if (strspn(commit, "0123456789abcdef") != 40 || strncmp(commit + 40, "/library/", 9)) {
			return;
		}
		commit[40] = 0;
		crate = commit + 49;
	} else {
		const char prefix[] = "/.cargo/registry/src/";
		if (strncmp(path, prefix, sizeof(prefix) - 1)) {
			return;
		}
		char *registry = path + sizeof(prefix) - 1;
		crate = strchr(registry, '/');
		if (!crate || *registry == '.') {
			return;
		}
		crate++;
	}
	char *src = strchr(crate, '/');
	if (!src || strncmp(src, "/src/", 5) || strstr(src, "/.") || strlen(src) < 9) {
		return;
	}
	*src = 0;
	if (!compiler) {
		version = strrchr(crate, '-');
		if (!version || !release(version + 1)) {
			return;
		}
		*version++ = 0;
	}
	if (!*crate || strlen(crate) > 128) {
		return;
	}
	for (const char *p = crate; *p; p++) {
		if (!ident(*p)) {
			return;
		}
	}
	if (rz_mcp_layout_row(l, "rust_source", off, n)) {
		pj_ks(l->j, "basis", "heuristic");
		pj_ks(l->j, "marker", compiler ? "rustc" : "registry");
		pj_ks(l->j, "crate", crate);
		pj_ks(l->j, "source_path", src + 1);
		if (commit) {
			pj_ks(l->j, "compiler_commit", commit);
		} else {
			pj_ks(l->j, "version", version);
		}
		pj_end(l->j);
	}
}

/** Count repeated section ranges and candidate lookahead against a single document budget. */
RZ_IPI bool rz_mcp_layout_rust(RzMcpLayout *l, const char *name, ut64 off, ut64 size) {
	if (!name || (strcmp(name, ".rodata") && strncmp(name, ".rodata.", 8) && strcmp(name, ".rdata") && strcmp(name, "__const") && strcmp(name, "__cstring"))) {
		return true;
	}
	if (!layout_range(l->size, off, size)) {
		l->error = "invalid_layout_range";
		return false;
	}
	if (size > MEMBER_MAX - l->rust_bytes) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	l->rust_bytes += size;
	for (ut64 i = 0; i + 7 <= size; i++) {
		const ut8 *p = l->bytes + off + i;
		if ((*p != '/' && *p != '\\') || (memcmp(p + 1, "rustc", 5) && memcmp(p + 1, ".cargo", 6))) {
			continue;
		}
		if (++l->work > MCP_LAYOUT_STEPS) {
			l->error = "layout_budget_exceeded";
			return false;
		}
		candidate(l, off + i, size - i, p[1] == 'r');
		if (l->error) {
			return false;
		}
	}
	return true;
}
