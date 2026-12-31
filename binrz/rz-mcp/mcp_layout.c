// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

typedef struct {
	const char *name;
	size_t index;
} Member;

static const char *basename_of(const char *name) {
	const char *start = name;
	for (const char *p = name; *p; p++) {
		if (*p == '/' || *p == '\\') {
			start = p + 1;
		}
	}
	return start;
}

static int compare_member(const void *a, const void *b, void *user) {
	const Member *x = a, *y = b;
	const RzMcpLayout *l = user;
	int cmp = l->pe ? strcasecmp(x->name, y->name) : strcmp(x->name, y->name);
	return cmp ? cmp : (x->index > y->index) - (x->index < y->index);
}

static bool members(RzMcpLayout *l, zip_t *zip, RzMcpAsar *asar, size_t source, bool full_path) {
	size_t count = zip ? zip_get_num_entries(zip, 0) : asar ? rz_vector_len(&asar->entries)
								: 0;
	size_t bytes = 0;
	for (size_t i = 0; i < count; i++) {
		if (i == source) {
			continue;
		}
		const RzMcpAsarEntry *entry = asar ? rz_vector_index_ptr(&asar->entries, i) : NULL;
		if (entry && strcmp(entry->kind, "file")) {
			continue;
		}
		const char *name = entry ? entry->name : zip_get_name(zip, i, 0);
		if (!name || strlen(name) > LABEL_MAX || (bytes += strlen(name)) > 8 * 1024 * 1024) {
			return false;
		}
		Member m = { full_path ? name : basename_of(name), i };
		if (*m.name && !rz_vector_push(&l->members, &m)) {
			return false;
		}
	}
	rz_vector_sort(&l->members, compare_member, false, l);
	return true;
}

RZ_IPI const char *rz_mcp_layout_string(const ut8 *p, ut64 size) {
	const char *name = (const char *)p;
	return memchr(p, 0, RZ_MIN(size, LABEL_MAX + 1)) && rz_str_is_utf8(name) ? name : NULL;
}

/** Keep counting after the byte cutoff. The reserve covers an escaped row and the page trailer. */
RZ_IPI bool rz_mcp_layout_select(RzMcpLayout *l) {
	if (l->total++ < l->start || l->emitted >= l->limit || l->full) {
		return false;
	}
	if (rz_strbuf_length(&l->j->sb) > MCP_DOCUMENT_BYTES - MCP_LAYOUT_RESERVE) {
		l->full = true;
		return false;
	}
	l->emitted++;
	return true;
}

/** Count the entire selection but materialize only the page. Offset is always document-relative. */
RZ_IPI bool rz_mcp_layout_row(RzMcpLayout *l, const char *kind, ut64 off, ut64 size) {
	if (l->error) {
		return false;
	}
	if (++l->work > MCP_LAYOUT_STEPS) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	if (!layout_range(l->size, off, size)) {
		l->error = "invalid_layout_range";
		return false;
	}
	if ((l->category && strcmp(kind, l->category)) || !rz_mcp_layout_select(l)) {
		return false;
	}
	pj_o(l->j);
	pj_ks(l->j, "kind", kind);
	pj_kn(l->j, "offset", l->base + off);
	pj_kn(l->j, "size", size);
	if (l->slice != SIZE_MAX) {
		pj_kn(l->j, "slice_index", l->slice);
		pj_kn(l->j, "slice_offset", l->base);
		pj_kn(l->j, "slice_size", l->size);
	}
	return true;
}

/** Only scan file-backed sections for the language selected by the caller. */
RZ_IPI bool rz_mcp_layout_language_section(RzMcpLayout *l, const char *name, ut64 off, ut64 size) {
	if (l->category && !strcmp(l->category, "rust_source")) {
		return rz_mcp_layout_rust(l, name, off, size);
	}
	return rz_mcp_layout_go(l, name, off, size);
}

static size_t lower_member(RzMcpLayout *l, const Member *key) {
	size_t lo = 0, hi = rz_vector_len(&l->members);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (compare_member(key, rz_vector_index_ptr(&l->members, mid), l) > 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo;
}

/** Only a unique, exact archive path can provide a reusable document handle. */
RZ_IPI void rz_mcp_layout_asset_link(RzMcpLayout *l, const char *name) {
	Member key = { name, 0 };
	size_t lo = lower_member(l, &key);
	size_t count = rz_vector_len(&l->members);
	const Member *item = lo < count ? rz_vector_index_ptr(&l->members, lo) : NULL;
	const Member *next = lo + 1 < count ? rz_vector_index_ptr(&l->members, lo + 1) : NULL;
	if (!item || strcmp(name, item->name)) {
		pj_ks(l->j, "link", "missing");
	} else if (next && !strcmp(name, next->name)) {
		pj_ks(l->j, "link", "ambiguous");
	} else {
		char id[192];
		rz_mcp_document_key(id, l->mcp, item->index);
		pj_ks(l->j, "link", "indexed");
		pj_ks(l->j, "asset_document_id", id);
	}
}

/** Link by basename only, never by opening embedded paths or consulting the host loader. */
RZ_IPI bool rz_mcp_layout_dependency(RzMcpLayout *l, ut64 off, ut64 size,
	const char *name, const char *source) {
	if (!name || !*name) {
		return false;
	}
	if (!rz_mcp_layout_row(l, "dependency", off, size)) {
		return !l->error;
	}
	PJ *j = l->j;
	pj_ks(j, "name", name);
	pj_ks(j, "source", source);
	Member key = { basename_of(name), 0 };
	size_t lo = lower_member(l, &key);
	key.index = SIZE_MAX;
	size_t matches = lower_member(l, &key) - lo;
	pj_kn(j, "candidate_count", matches);
	pj_ka(j, "candidates");
	for (size_t k = 0; k < RZ_MIN(matches, MCP_LAYOUT_LINKS); k++) {
		const Member *m = rz_vector_index_ptr(&l->members, lo + k);
		char id[192];
		rz_mcp_document_key(id, l->mcp, m->index);
		pj_s(j, id);
	}
	pj_end(j);
	pj_kb(j, "truncated", matches > MCP_LAYOUT_LINKS);
	pj_ks(j, "status", !matches ? "unresolved" : matches == 1 ? "candidate"
								  : "ambiguous");
	pj_end(j);
	return true;
}

/** Shared by the parser and supervisor, independent of the active analysis architecture. */
RZ_IPI bool rz_mcp_layout_supports(const char *format, const char *kind) {
	if (!strcmp(format, "javascript")) {
		return !strcmp(kind, "js_module");
	}
	if (!strcmp(format, "flutter_asset_manifest")) {
		return !strcmp(kind, "flutter_asset");
	}
	if (!strcmp(format, "wasm")) {
		return !strcmp(kind, "section") || !strcmp(kind, "wasm_type") || !strcmp(kind, "wasm_function") ||
			!strcmp(kind, "wasm_export") || !strcmp(kind, "wasm_element");
	}
	if (!strcmp(format, "ihex") || !strcmp(format, "srec")) {
		return !strcmp(kind, "segment") || !strcmp(kind, "record");
	}
	bool pe = !strcmp(format, "pe"), elf = !strcmp(format, "elf");
	if (!pe && !elf && strcmp(format, "mach-o")) {
		return false;
	}
	if (!strcmp(kind, "section") || !strcmp(kind, "dependency") || !strcmp(kind, "rust_source") ||
		!strcmp(kind, "go_build") || !strcmp(kind, "go_function")) {
		return true;
	}
	if (pe) {
		return !strcmp(kind, "debug") || !strcmp(kind, "resource") || !strcmp(kind, "dotnet_stream") ||
			!strcmp(kind, "dotnet_type") || !strcmp(kind, "dotnet_reference") ||
			!strcmp(kind, "dotnet_field") || !strcmp(kind, "dotnet_method");
	}
	if (!strcmp(kind, "segment") || !strcmp(kind, "swift_type") || !strcmp(kind, "swift_field")) {
		return true;
	}
	return elf ? !strcmp(kind, "note") || !strcmp(kind, "version") || !strcmp(kind, "relocation")
		   : !strcmp(kind, "slice") || !strcmp(kind, "command");
}

RZ_IPI const char *rz_mcp_document_layout(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *zip,
	RzMcpAsar *asar, size_t index, const char *document, ut8 *bytes, size_t size, ut64 offset, size_t limit) {
	RzMcpLayout l = {
		.j = j,
		.mcp = mcp,
		.bytes = bytes,
		.size = size,
		.slice = SIZE_MAX,
		.start = offset,
		.limit = limit,
		.category = json_get(args, "reference_kind") ? "dependency" : json_string(args, "category"),
		.go_name = json_string(args, "go_name"),
		.swift_name = json_string(args, "swift_name"),
		.dotnet_name = json_string(args, "dotnet_name"),
		.flutter_key = json_string(args, "flutter_key"),
		.pe = size >= 2 && !memcmp(bytes, "MZ", 2),
	};
	if (l.go_name) {
		if (!*l.go_name || strlen(l.go_name) > 128 || (l.category && strcmp(l.category, "go_function"))) {
			return "invalid_layout_selector";
		}
		l.category = "go_function";
	}
	bool javascript = l.category && !strcmp(l.category, "js_module");
	bool flutter = l.category && !strcmp(l.category, "flutter_asset");
	if (l.flutter_key && (!flutter || !*l.flutter_key || strlen(l.flutter_key) > LABEL_MAX)) {
		return "invalid_layout_selector";
	}
	bool wasm = !flutter && size >= 4 && !memcmp(bytes, "\0asm", 4);
	bool elf = size >= 4 && !memcmp(bytes, "\177ELF", 4);
	bool ihex = size && bytes[0] == ':';
	bool firmware = ihex || (size >= 2 && bytes[0] == 'S' && IS_DIGIT(bytes[1]));
	l.swift = l.category && (!strcmp(l.category, "swift_type") || !strcmp(l.category, "swift_field"));
	if (l.dotnet_name && (!*l.dotnet_name || strlen(l.dotnet_name) > LABEL_MAX || !l.category || strncmp(l.category, "dotnet_", 7) || !strcmp(l.category, "dotnet_stream"))) {
		return "invalid_layout_selector";
	}
	if (l.swift_name && (!l.swift || !*l.swift_name || strlen(l.swift_name) > LABEL_MAX)) {
		return "invalid_layout_selector";
	}
	rz_vector_init(&l.sections, sizeof(RzMcpSwiftSection), NULL, NULL);
	rz_vector_init(&l.members, sizeof(Member), NULL, NULL);
	pj_ko(j, "result");
	pj_ka(j, "items");
	const char *format;
	bool ok;
	if (javascript) {
		format = "javascript";
		ok = rz_mcp_layout_js(&l, bytes);
	} else if (wasm) {
		format = "wasm";
		ok = rz_mcp_layout_wasm(&l);
	} else if (firmware && !flutter) {
		format = ihex ? "ihex" : "srec";
		ok = rz_mcp_layout_firmware(&l, ihex);
	} else {
		format = l.pe ? "pe" : elf ? "elf"
					   : "mach-o";
		if (flutter) {
			format = "flutter_asset_manifest";
			l.pe = false;
		}
		ok = members(&l, zip, asar, index, flutter);
		if (!ok) {
			l.error = "layout_budget_exceeded";
		} else if (flutter) {
			ok = rz_mcp_layout_flutter(&l, document, bytes, zip || asar);
		} else if (l.pe) {
			ok = rz_mcp_layout_pe(&l);
		} else {
			ok = elf ? rz_mcp_layout_elf(&l) : rz_mcp_layout_mach(&l);
		}
	}
	rz_vector_fini(&l.members);
	rz_vector_fini(&l.sections);
	if (!ok || l.error) {
		return l.error ? l.error : "invalid_document_layout";
	}
	pj_end(j);
	pj_ks(j, "format", format);
	const char *category = l.category;
	bool go = category && (!strcmp(category, "go_build") || !strcmp(category, "go_function"));
	bool rust = category && !strcmp(category, "rust_source") && !wasm && !firmware;
	if (rust && !l.rust_bytes) {
		l.unsupported = "rust_literal_sections_absent";
	}
	bool supported = !category || rz_mcp_layout_supports(format, category);
	pj_kn(j, "layout_steps", l.work);
	if (l.full) {
		pj_ks(j, "page_reason", "page_byte_limit");
	}
	const char *status = l.total ? "ok" : "no_match";
	if (l.swift_incomplete) {
		status = "partial";
		pj_ks(j, "reason", "incomplete_swift_reflection");
	} else if (l.unsupported || !supported) {
		status = l.total ? "partial" : "unsupported";
		pj_ks(j, "reason", l.unsupported ? l.unsupported : "category_not_supported_for_format");
	}
	pj_ks(j, "status", status);
	pj_ks(j, "offset_space", l.offset_space ? l.offset_space : "document");
	if (l.decoded_bytes) {
		pj_kn(j, "decoded_bytes", l.decoded_bytes);
	}
	if (rust) {
		pj_ks(j, "limitations", "Embedded Rust path candidates in literal sections only. Paths may be remapped or unrelated to linked code; no dependency or compiler attribution.");
	} else if (javascript) {
		pj_ks(j, "limitations", "Named esbuild factories only. Binding references are lexical candidates, not proof of resolution or execution.");
	} else if (wasm) {
		pj_ks(j, "limitations", "Static module declarations only. Function indices include function imports. No instruction validation, runtime table resolution or argument values.");
	} else if (flutter) {
		pj_ks(j, "limitations", "Manifest declarations only. Links match literal container paths, not runtime asset selection. JSON positions are entry and variant indexes.");
	} else if (l.swift && supported) {
		pj_ks(j, "limitations", "Static Swift descriptors only. Field record offsets are not instance offsets. No symbolic reference expansion or runtime type instantiation.");
	} else if (l.pe && category && !strncmp(category, "dotnet_", 7)) {
		pj_ks(j, "limitations", "Static CLR metadata only. Tokens are module-local. Offsets refer to streams or metadata rows, not runtime addresses. IL ranges exclude headers and exception sections.");
	} else if (go && !firmware) {
		pj_ks(j, "limitations", "Static Go metadata only. PC offsets are relative to runtime.text, not document offsets. PE tables are signature candidates. Build settings are omitted.");
	} else {
		pj_ks(j, "limitations", firmware ? "Encoded record spans and declared memory addresses only; no hole filling or architecture inference." : "Static declarations; basename candidates do not prove loading or binding.");
	}
	pj_kn(j, "total", l.total);
	pj_kn(j, "offset", offset);
	pj_kn(j, "limit", limit);
	if (offset + l.emitted < l.total) {
		pj_kn(j, "next_offset", offset + l.emitted);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", !supported || l.unsupported || l.swift_incomplete);
	return NULL;
}
