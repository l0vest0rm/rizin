// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_documents.h"

#define HEADER_MAX     (8 * 1024 * 1024)
#define PATH_BYTES_MAX (16 * 1024 * 1024)

typedef RzMcpAsarEntry Entry;

static void entry_free(void *value, void *user) {
	Entry *entry = value;
	free(entry->name);
}

RZ_IPI void rz_mcp_asar_free(RzMcpAsar *asar) {
	if (asar) {
		rz_vector_fini(&asar->sorted);
		rz_vector_fini(&asar->entries);
		free(asar);
	}
}

static bool component(const char *name) {
	return name && *name && strcmp(name, ".") && strcmp(name, "..") &&
		!strpbrk(name, "/\\:") && strlen(name) <= LABEL_MAX && rz_str_is_utf8(name);
}

static bool location(const RzMcpAsar *asar, const RzJson *item, Entry *entry) {
	const RzJson *files = json_get(item, "files");
	const RzJson *link = json_get(item, "link");
	const RzJson *size = json_get(item, "size");
	const RzJson *external = json_get(item, "unpacked");
	const RzJson *offset = json_get(item, "offset");
	if (external && external->type != RZ_JSON_BOOLEAN) {
		return false;
	}
	if (files) {
		entry->kind = "directory";
		return files->type == RZ_JSON_OBJECT && !link && !offset && !size;
	}
	if (link) {
		entry->kind = "link";
		return link->type == RZ_JSON_STRING && !offset && !size;
	}
	if (!size || size->type != RZ_JSON_INTEGER || size->num.u_value > ST64_MAX) {
		return false;
	}
	entry->size = size->num.u_value;
	if (external && external->num.u_value) {
		entry->kind = "unpacked";
		return true;
	}
	const char *digits = json_string(item, "offset");
	if (!digits || !*digits || strlen(digits) > 20 || digits[strspn(digits, "0123456789")]) {
		return false;
	}
	errno = 0;
	ut64 relative = strtoull(digits, NULL, 10);
	if (errno || relative > asar->size - asar->base) {
		return false;
	}
	entry->offset = asar->base + relative;
	entry->kind = "file";
	return entry->size <= asar->size - entry->offset;
}

// Keep duplicate JSON member names as distinct indexed entries, not last-writer-wins.
static bool walk(RzMcpAsar *asar, const RzJson *files, const char *prefix, size_t parent, size_t depth) {
	if (!files || files->type != RZ_JSON_OBJECT || depth > 48) {
		return false;
	}
	for (const RzJson *item = files->children.first; item; item = item->next) {
		Entry entry = { .index = rz_vector_len(&asar->entries), .parent = parent };
		if (entry.index >= ENTRY_MAX || !component(item->key) || !location(asar, item, &entry)) {
			return false;
		}
		entry.name = prefix ? rz_str_newf("%s/%s", prefix, item->key) : rz_str_dup(item->key);
		if (!entry.name || strlen(entry.name) > LABEL_MAX ||
			(asar->path_bytes += strlen(entry.name)) > PATH_BYTES_MAX ||
			!rz_vector_push(&asar->entries, &entry)) {
			free(entry.name);
			return false;
		}
		const RzJson *children = json_get(item, "files");
		if (children && !walk(asar, children, entry.name, entry.index, depth + 1)) {
			return false;
		}
	}
	return true;
}

static int by_name(const void *left, const void *right, void *user) {
	const Entry *a = *(Entry *const *)left, *b = *(Entry *const *)right;
	return strcmp(a->name, b->name);
}

static RzJson *parse_object(char *text, size_t length) {
	if (!text || memchr(text, 0, length) || strstr(text, "\\u0000") ||
		!rz_str_is_utf8(text) || !rz_json_validate_single(text)) {
		return NULL;
	}
	RzJson *value = rz_json_parse(text);
	if (value && value->type != RZ_JSON_OBJECT) {
		rz_json_free(value);
		return NULL;
	}
	return value;
}

/** Validate both nested pickle lengths and the aligned string before parsing the directory. */
RZ_IPI RZ_OWN RzMcpAsar *rz_mcp_asar_open(FILE *file, size_t size) {
	ut8 prefix[16];
	if (fread(prefix, 1, sizeof(prefix), file) != sizeof(prefix) || rz_read_le32(prefix) != 4) {
		return NULL;
	}
	ut64 header = rz_read_le32(prefix + 4);
	ut64 length = rz_read_le32(prefix + 12);
	if (header > HEADER_MAX || header + 8 > size || header != 4ULL + rz_read_le32(prefix + 8) ||
		header != 8 + ((length + 3) & ~3ULL)) {
		return NULL;
	}
	char *text = calloc(1, length + 1);
	RzJson *root = text && fread(text, 1, length, file) == length ? parse_object(text, length) : NULL;
	RzMcpAsar *asar = root ? RZ_NEW0(RzMcpAsar) : NULL;
	if (asar) {
		asar->file = file;
		asar->size = size;
		asar->base = 8 + header;
		rz_vector_init(&asar->entries, sizeof(Entry), entry_free, NULL);
		rz_vector_init(&asar->sorted, sizeof(Entry *), NULL, NULL);
		bool ok = walk(asar, json_get(root, "files"), NULL, SIZE_MAX, 0);
		if (ok) {
			Entry *entry;
			rz_vector_foreach (&asar->entries, entry) {
				if (!rz_vector_push(&asar->sorted, &entry)) {
					ok = false;
					break;
				}
			}
		}
		if (ok) {
			rz_vector_sort(&asar->sorted, by_name, false, NULL);
		} else {
			rz_mcp_asar_free(asar);
			asar = NULL;
		}
	}
	rz_json_free(root);
	free(text);
	return asar;
}

RZ_IPI RZ_OWN ut8 *rz_mcp_asar_read(RzMcpAsar *asar, const Entry *entry, size_t *size) {
	if (!entry->offset || entry->size > MEMBER_MAX || fseek(asar->file, entry->offset, SEEK_SET)) {
		return NULL;
	}
	ut8 *data = malloc(entry->size + 1);
	if (!data || fread(data, 1, entry->size, asar->file) != entry->size) {
		free(data);
		return NULL;
	}
	*size = entry->size;
	data[*size] = 0;
	return data;
}

static const Entry *lookup(const RzMcpAsar *asar, const char *name, bool *ambiguous) {
	size_t lo = 0, hi = rz_vector_len(&asar->sorted);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const Entry *entry = *(Entry **)rz_vector_index_ptr(&asar->sorted, mid);
		int cmp = strcmp(name, entry->name);
		if (cmp < 0) {
			hi = mid;
		} else if (cmp > 0) {
			lo = mid + 1;
		} else {
			const Entry *prev = mid ? *(Entry **)rz_vector_index_ptr(&asar->sorted, mid - 1) : NULL;
			const Entry *next = mid + 1 < rz_vector_len(&asar->sorted)
				? *(Entry **)rz_vector_index_ptr(&asar->sorted, mid + 1)
				: NULL;
			*ambiguous = (prev && !strcmp(prev->name, name)) || (next && !strcmp(next->name, name));
			return *ambiguous ? NULL : entry;
		}
	}
	return NULL;
}

static bool describe(PJ *j, RzMcp *mcp, const Entry *entry, bool ambiguous) {
	const char *status = ambiguous ? "ambiguous" : "missing";
	if (entry) {
		char key[192];
		rz_mcp_document_key(key, mcp, entry->index);
		pj_ks(j, "document_id", key);
		pj_ks(j, "document", entry->name);
		pj_kn(j, "size", entry->size);
		if (entry->offset) {
			pj_kn(j, "file_offset", entry->offset);
		}
		status = entry->offset ? "embedded" : entry->kind;
	}
	pj_ks(j, "status", status);
	return entry && entry->offset;
}

/** Enumerate literal embedded paths. A trailing slash restricts lookup to directory indexes. */
static const char *candidate(char *path, const char *main, size_t index) {
	static const char *suffixes[] = { "", ".js", ".json", ".node", "/index.js", "/index.json", "/index.node" };
	while (rz_str_startswith(main, "./")) {
		main += 2;
	}
	if (!strcmp(main, ".")) {
		main = "";
	}
	bool directory = !*main || rz_str_endswith(main, "/");
	if (directory) {
		index += 4;
	}
	if (index >= RZ_ARRAY_SIZE(suffixes)) {
		return NULL;
	}
	snprintf(path, LABEL_MAX + 16, "%s%s", main, suffixes[index] + directory);
	return path;
}

RZ_IPI bool rz_mcp_asar_entry_matches(const char *main, const char *name) {
	char path[LABEL_MAX + 16];
	for (size_t i = 0; candidate(path, main, i); i++) {
		if (!strcmp(path, name)) {
			return true;
		}
	}
	return false;
}

static bool entrypoint(PJ *j, RzMcp *mcp, RzMcpAsar *asar, const RzJson *manifest) {
	bool declared = json_get(manifest, "main") != NULL;
	const char *main = declared ? json_string(manifest, "main") : "index.js";
	pj_ks(j, "source", declared ? "declared" : "default");
	if (!main || !*main || strlen(main) > LABEL_MAX) {
		pj_ks(j, "status", "invalid_main");
		return false;
	}
	pj_ks(j, "requested", main);
	char path[LABEL_MAX + 16];
	bool ambiguous = false;
	const Entry *entry = NULL;
	for (size_t i = 0; candidate(path, main, i); i++) {
		entry = lookup(asar, path, &ambiguous);
		if (ambiguous || (entry && strcmp(entry->kind, "directory"))) {
			break;
		}
		entry = NULL;
	}
	return describe(j, mcp, entry, ambiguous);
}

typedef struct {
	ut64 offset;
	size_t limit, total, emitted, unavailable, invalid_groups, ceiling;
	bool full;
} AppPage;

static AppPage app_page(const RzJson *args, bool deps, size_t start) {
	const RzJson *offset = json_get(args, deps ? "dependency_offset" : "offset");
	const RzJson *limit = json_get(args, deps ? "dependency_limit" : "limit");
	AppPage page = {
		.offset = offset ? offset->num.u_value : 0,
		.limit = limit ? limit->num.u_value : 20,
		.ceiling = start + MCP_ASAR_PAGE_BYTES - MCP_DOCUMENT_RESERVE,
	};
	return page;
}

/** Keep counting after the page fills. Missing declarations elsewhere still affect completeness. */
static bool page_row(PJ *j, AppPage *page, bool available) {
	page->unavailable += !available;
	if (page->total++ < page->offset || page->emitted >= page->limit) {
		return false;
	}
	if (page->full || rz_strbuf_length(&j->sb) > page->ceiling) {
		page->full = true;
		return false;
	}
	page->emitted++;
	pj_o(j);
	return true;
}

static bool page_summary(PJ *j, const AppPage *page, bool deps) {
	bool complete = !page->unavailable && !page->invalid_groups;
	pj_ks(j, deps ? "status" : "native_status", !complete ? "partial" : page->total ? "ok"
											: "no_match");
	pj_kn(j, "total", page->total);
	pj_kn(j, "unavailable", page->unavailable);
	pj_kn(j, "offset", page->offset);
	pj_kn(j, "limit", page->limit);
	if (page->full) {
		pj_ks(j, "reason", "page_byte_limit");
	}
	if (page->offset + page->emitted < page->total) {
		pj_kn(j, "next_offset", page->offset + page->emitted);
	} else {
		pj_knull(j, "next_offset");
	}
	return complete;
}

/** Keep each declaration in source order, including invalid rows and repeated package names. */
static bool dependencies(PJ *j, RzMcp *mcp, RzMcpAsar *asar, const RzJson *manifest, const RzJson *args) {
	AppPage page = app_page(args, true, 0);
	const char *groups[] = { "dependencies", "optionalDependencies" };
	pj_ka(j, "dependencies");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(groups); i++) {
		const RzJson *deps = json_get(manifest, groups[i]);
		if (!deps) {
			continue;
		}
		if (deps->type != RZ_JSON_OBJECT) {
			page.invalid_groups++;
			continue;
		}
		for (const RzJson *dep = deps->children.first; dep; dep = dep->next) {
			if (!dep->key || !*dep->key || strlen(dep->key) > LABEL_MAX ||
				dep->type != RZ_JSON_STRING || strlen(dep->str_value) > LABEL_MAX) {
				if (page_row(j, &page, false)) {
					pj_ks(j, "group", groups[i]);
					pj_ks(j, "status", "invalid_declaration");
					pj_end(j);
				}
				continue;
			}
			char path[LABEL_MAX + 32];
			snprintf(path, sizeof(path), "node_modules/%s/package.json", dep->key);
			bool ambiguous = false;
			const Entry *entry = lookup(asar, path, &ambiguous);
			if (!page_row(j, &page, entry && entry->offset)) {
				continue;
			}
			pj_ks(j, "name", dep->key);
			pj_ks(j, "group", groups[i]);
			pj_ks(j, "requested", dep->str_value);
			describe(j, mcp, entry, ambiguous);
			pj_end(j);
		}
	}
	pj_end(j);
	pj_ko(j, "dependency_page");
	pj_kn(j, "invalid_groups", page.invalid_groups);
	bool complete = page_summary(j, &page, true);
	pj_end(j);
	pj_kb(j, "dependencies_complete", complete);
	return complete;
}

/** Never make a first-key or last-key choice for a duplicate root selector. */
static bool duplicate_selectors(const RzJson *manifest) {
	const char *keys[] = { "main", "dependencies", "optionalDependencies" };
	bool seen[RZ_ARRAY_SIZE(keys)] = { false };
	for (const RzJson *v = manifest->children.first; v; v = v->next) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
			if (!strcmp(v->key, keys[i])) {
				if (seen[i]) {
					return true;
				}
				seen[i] = true;
			}
		}
	}
	return false;
}

/** Static package relationships only: no filesystem traversal, link resolution or JavaScript. */
RZ_IPI bool rz_mcp_electron(PJ *j, RzMcp *mcp, RzMcpAsar *asar, const RzJson *args) {
	if (!asar) {
		return false;
	}
	bool ambiguous = false;
	const Entry *package = lookup(asar, "package.json", &ambiguous);
	pj_ks(j, "container", "asar");
	pj_kn(j, "container_size", asar->size);
	pj_kn(j, "document_count", rz_vector_len(&asar->entries));
	pj_ko(j, "result");
	pj_ks(j, "scope", "root package.json and direct embedded paths only; no runtime resolution");
	pj_ko(j, "manifest");
	bool embedded = describe(j, mcp, package, ambiguous);
	size_t length = 0;
	char *text = embedded && package->size <= MCP_ASAR_MANIFEST
		? (char *)rz_mcp_asar_read(asar, package, &length)
		: NULL;
	const char *reason = NULL;
	RzJson *manifest = NULL;
	if (embedded) {
		if (!text) {
			reason = package->size > MCP_ASAR_MANIFEST ? "manifest_too_large" : "manifest_read_failed";
		} else {
			reason = rz_mcp_document_json(text, "invalid_manifest", "manifest_budget_exceeded");
			if (!reason) {
				manifest = parse_object(text, length);
				if (!manifest) {
					reason = "invalid_manifest";
				} else if (duplicate_selectors(manifest)) {
					reason = "ambiguous_manifest";
				}
			}
		}
		if (reason) {
			pj_ks(j, "reason", reason);
		}
	}
	pj_end(j);
	bool partial = !manifest || reason;
	if (!partial) {
		pj_ko(j, "entry");
		partial |= !entrypoint(j, mcp, asar, manifest);
		pj_end(j);
		partial |= !dependencies(j, mcp, asar, manifest, args);
	}
	rz_json_free(manifest);
	free(text);
	AppPage page = app_page(args, false, rz_strbuf_length(&j->sb));
	pj_ka(j, "native_modules");
	Entry *entry;
	rz_vector_foreach (&asar->entries, entry) {
		if (!rz_str_endswith_icase(entry->name, ".node") || !strcmp(entry->kind, "directory") ||
			!page_row(j, &page, entry->offset != 0)) {
			continue;
		}
		describe(j, mcp, entry, false);
		pj_end(j);
	}
	pj_end(j);
	partial |= !page_summary(j, &page, false);
	pj_ks(j, "status", partial ? "partial" : "ok");
	pj_end(j);
	pj_kb(j, "partial", partial);
	return true;
}
