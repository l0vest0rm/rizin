// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include "../../librz/bin/format/dex/dex.h"
#include <zip.h>

#define MEMBER_MAX      (64ULL * 1024 * 1024)
#define ENTRY_MAX       100000
#define LABEL_MAX       1024
#define PAGE_MAX        500
#define DEX_HEADER_SIZE 112

typedef struct {
	PJ *json;
	const RzJson *fields;
	ut64 offset;
	ut64 limit;
	ut64 total;
	ut64 emitted;
	size_t context;
} DocumentPage;

/** Count all matches, serializing only the requested slice. */
static bool page_row(DocumentPage *page) {
	if (page->total++ < page->offset || page->emitted >= page->limit) {
		return false;
	}
	page->emitted++;
	pj_o(page->json);
	return true;
}

/** Apply projection only after matching the full record. */
static bool selected(const DocumentPage *page, const char *key) {
	if (!page->fields) {
		return true;
	}
	for (const RzJson *it = page->fields->children.first; it; it = it->next) {
		if (it->type == RZ_JSON_STRING && !strcmp(key, it->str_value)) {
			return true;
		}
	}
	return false;
}

static void number(DocumentPage *page, const char *key, ut64 n) {
	if (selected(page, key)) {
		pj_kn(page->json, key, n);
	}
}

static void label(DocumentPage *page, const char *key, const char *text) {
	if (selected(page, key)) {
		pj_ks(page->json, key, text);
	}
}

/** Never extract archive paths to disk. A member must be unique and unencrypted. */
static RZ_OWN ut8 *read_member(RZ_NONNULL RZ_BORROW zip_t *archive,
	RZ_NONNULL const char *name, RZ_OUT RZ_NONNULL size_t *size) {
	zip_stat_t st;
	zip_int64_t idx = zip_name_locate(archive, name, 0);
	if (idx < 0 || zip_stat_index(archive, idx, 0, &st) ||
		st.encryption_method != ZIP_EM_NONE || st.size > MEMBER_MAX) {
		return NULL;
	}
	zip_int64_t count = zip_get_num_entries(archive, 0);
	for (zip_int64_t i = 0; i < count; i++) {
		const char *other = zip_get_name(archive, i, 0);
		if (!other || (idx != i && !strcmp(other, name))) {
			return NULL;
		}
	}
	zip_file_t *member = zip_fopen_index(archive, idx, 0);
	if (!member) {
		return NULL;
	}
	ut8 *bytes = malloc(st.size + 1);
	// Read through EOF so bad CRCs and size mismatches cannot look like misses.
	zip_int64_t n = bytes ? zip_fread(member, bytes, st.size + 1) : -1;
	if (zip_fclose(member) || n < 0 || (ut64)n != st.size) {
		free(bytes);
		return NULL;
	}
	*size = st.size;
	return bytes;
}

/** Offsets refer to the uncompressed member, never to a virtual address. */
static void find_bytes(DocumentPage *page, const ut8 *bytes, size_t size,
	const ut8 *needle, size_t len, const char *encoding) {
	size_t start = 0;
	while (len && start < size) {
		const ut8 *hit = rz_mem_mem(bytes + start, size - start, needle, len);
		if (!hit) {
			break;
		}
		size_t offset = hit - bytes;
		if (page_row(page)) {
			number(page, "offset", offset);
			label(page, "encoding", encoding);
			if (page->context && selected(page, "context_hex")) {
				size_t first = offset - RZ_MIN(page->context, offset);
				size_t end = RZ_MIN(size, offset + len + page->context);
				char *hex = rz_hex_bin2strdup(bytes + first, end - first);
				if (hex) {
					pj_kn(page->json, "context_offset", first);
					pj_ks(page->json, "context_hex", hex);
					free(hex);
				}
			}
			pj_end(page->json);
		}
		start = offset + 1;
	}
}

/** Filter declarations, not imports, references or arbitrary strings in method bodies. */
static bool dex_members(DocumentPage *page, RzBinDex *dex, RzList *list,
	const char *descriptor, const char *selector, bool methods) {
	RzListIter *it;
	void *value;
	rz_list_foreach (list, it, value) {
		DexEncodedMethod *method = methods ? value : NULL;
		DexEncodedField *field = methods ? NULL : value;
		ut64 idx = methods ? method->method_idx : field->field_idx;
		RzPVector *ids = methods ? dex->method_ids : dex->field_ids;
		if (idx >= rz_pvector_len(ids)) {
			return false;
		}
		void *entry = rz_pvector_at(ids, idx);
		ut32 name_idx = methods ? ((DexMethodId *)entry)->name_idx : ((DexFieldId *)entry)->name_idx;
		char *name = rz_bin_dex_resolve_string_by_idx(dex, name_idx);
		if (!name || !rz_str_is_utf8(name)) {
			free(name);
			return false;
		}
		if (!strcmp(name, selector) && page_row(page)) {
			label(page, "class", descriptor);
			label(page, methods ? "method" : "field", name);
			number(page, "index", idx);
			number(page, "offset", methods ? method->offset : field->offset);
			if (method && method->code_offset && method->code_offset < dex->file_size) {
				number(page, "code_offset", method->code_offset);
			}
			pj_end(page->json);
		}
		free(name);
	}
	return true;
}

/** Parse only an explicitly selected DEX. Class names accept dotted or descriptor syntax. */
static bool dex_page(DocumentPage *page, RzMcp *mcp, const RzJson *args,
	const ut8 *bytes, size_t size) {
	const char *method = json_string(args, "method");
	const char *field = json_string(args, "field");
	const char *klass = json_string(args, "class");
	if (!klass || !*klass || strlen(klass) > LABEL_MAX || (method && field) ||
		(method && (!*method || strlen(method) > LABEL_MAX)) ||
		(field && (!*field || strlen(field) > LABEL_MAX))) {
		return false;
	}
	// Only standard standalone DEX layouts have member-relative offsets.
	if (size < DEX_HEADER_SIZE || memcmp(bytes, "dex\n", 4) || bytes[7] ||
		rz_read_le32(bytes + 32) != size || rz_read_le32(bytes + 36) != DEX_HEADER_SIZE) {
		return false;
	}
	RzBuffer *buf = rz_buf_new_with_pointers(bytes, size, false);
	RzBinDex *dex = buf ? rz_bin_dex_new(buf, 0, mcp->core->sdb) : NULL;
	rz_buf_free(buf);
	if (!dex) {
		return false;
	}
	char query[LABEL_MAX + 1];
	rz_str_ncpy(query, klass, sizeof(query));
	rz_str_replace_char(query, '.', '/');
	bool ok = true;
	void **iter;
	rz_pvector_foreach (dex->class_defs, iter) {
		DexClassDef *def = *iter;
		char *name = rz_bin_dex_resolve_class_by_idx(dex, def->class_idx);
		if (!name || strlen(name) > LABEL_MAX || !rz_str_is_utf8(name)) {
			free(name);
			ok = false;
			break;
		}
		if (!strcmp(query, "*") || strstr(name, query)) {
			if (method || field) {
				const char *selector = method ? method : field;
				ok = dex_members(page, dex, method ? def->direct_methods : def->static_fields,
					     name, selector, method != NULL) &&
					dex_members(page, dex, method ? def->virtual_methods : def->instance_fields,
						name, selector, method != NULL);
			} else if (page_row(page)) {
				label(page, "class", name);
				number(page, "offset", def->offset);
				number(page, "methods", rz_list_length(def->direct_methods) + rz_list_length(def->virtual_methods));
				number(page, "fields", rz_list_length(def->static_fields) + rz_list_length(def->instance_fields));
				pj_end(page->json);
			}
		}
		free(name);
		if (!ok) {
			break;
		}
	}
	rz_bin_dex_free(dex);
	return ok;
}

static void finish_page(DocumentPage *page) {
	PJ *j = page->json;
	pj_end(j);
	pj_kn(j, "total", page->total);
	pj_kn(j, "offset", page->offset);
	pj_kn(j, "limit", page->limit);
	if (page->offset + page->emitted < page->total) {
		pj_kn(j, "next_offset", page->offset + page->emitted);
	} else {
		pj_knull(j, "next_offset");
	}
}

static bool literal(DocumentPage *page, const ut8 *bytes, size_t size, const char *needle) {
	ut16 *wide = rz_str_utf8_to_utf16(needle, false);
	if (!wide) {
		return false;
	}
	find_bytes(page, bytes, size, (const ut8 *)needle, strlen(needle), "utf8");
	find_bytes(page, bytes, size, (const ut8 *)wide,
		rz_str_utf8_get_width_utf16(needle) - sizeof(ut16), "utf16le");
	free(wide);
	return true;
}

/** Consume a verified target stream, listing members or reading just one bounded member. */
RZ_IPI RZ_OWN char *rz_mcp_documents(RZ_NONNULL RZ_BORROW RzMcp *mcp,
	RZ_NONNULL const char *operation, RZ_NONNULL const RzJson *args,
	RZ_NONNULL RZ_OWN FILE *file, RZ_NONNULL RZ_OUT const char **error) {
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	DocumentPage page = {
		.fields = json_get(args, "fields"),
		.offset = offset ? offset->num.u_value : 0,
		.limit = limit ? limit->num.u_value : 20,
	};
	if (!page.limit || page.limit > PAGE_MAX || page.offset > ST64_MAX) {
		*error = "Invalid document pagination";
		fclose(file);
		return NULL;
	}
	bool listing = !strcmp(operation, "list_documents");
	bool search = !strcmp(operation, "search_binary");
	const char *document = json_string(args, "document");
	const char *path = rz_file_basename(mcp->path);
	ut8 magic[4];
	bool zipped = fread(magic, 1, sizeof(magic), file) == sizeof(magic) &&
		(!memcmp(magic, "PK\x03\x04", 4) || !memcmp(magic, "PK\x05\x06", 4));
	rewind(file);
	zip_t *archive = NULL;
	size_t size = 0;
	if (zipped || rz_str_endswith_icase(path, ".apk") || rz_str_endswith_icase(path, ".zip")) {
		zip_source_t *src = zip_source_filep_create(file, 0, -1, NULL);
		if (!src) {
			fclose(file);
			return NULL;
		}
		archive = zip_open_from_source(src, ZIP_RDONLY, NULL);
		if (!archive) {
			zip_source_free(src);
			*error = "Cannot open ZIP directory";
			return NULL;
		}
	} else {
		if (fseek(file, 0, SEEK_END) || ftell(file) < 0) {
			fclose(file);
			return NULL;
		}
		size = ftell(file);
		rewind(file);
	}
	zip_int64_t count = archive ? zip_get_num_entries(archive, 0) : 1;
	PJ *j = page.json = pj_new();
	ut8 *bytes = NULL;
	char *out = NULL;
	if (!j || count < 0 || count > ENTRY_MAX) {
		*error = "Invalid or oversized document inventory";
		goto cleanup;
	}
	pj_o(j);
	pj_ks(j, "provider", "rizin");
	pj_ks(j, "target_sha256", mcp->sha256);
	pj_kn(j, "generation", mcp->generation);
	pj_ks(j, "operation", operation);
	pj_kb(j, "static_analysis", true);
	pj_kb(j, "source_bytes_modified", false);
	pj_ks(j, "provenance", archive ? "ZIP directory and selected member" : "standalone target");
	pj_ka(j, "limitations");
	pj_s(j, "Static file contents only; no runtime-loaded code or encrypted members");
	pj_end(j);
	if (!listing) {
		if (search && archive && !document) {
			*error = "Specify a ZIP member with document";
			goto cleanup;
		}
		if (!document) {
			document = archive ? "classes.dex" : path;
		}
		if (archive) {
			bytes = read_member(archive, document, &size);
		} else if (!strcmp(document, path) && size <= MEMBER_MAX) {
			bytes = malloc(size + 1);
			if (bytes && fread(bytes, 1, size, file) != size) {
				goto cleanup;
			}
		}
		if (!bytes) {
			*error = "Missing, ambiguous, encrypted, invalid or oversized document";
			goto cleanup;
		}
		pj_ks(j, "document", document);
	}
	pj_ko(j, "result");
	const RzJson *patterns = json_get(args, "patterns");
	const RzJson *context = json_get(args, "context");
	page.context = context ? context->num.u_value : 0;
	if (patterns) {
		pj_ka(j, "groups");
		for (const RzJson *it = patterns->children.first; it; it = it->next) {
			DocumentPage group = page;
			pj_o(j);
			pj_ks(j, "pattern", it->str_value);
			pj_ka(j, "items");
			if (!literal(&group, bytes, size, it->str_value)) {
				goto cleanup;
			}
			finish_page(&group);
			pj_end(j);
		}
		pj_end(j);
		goto finish;
	}
	pj_ka(j, "items");
	if (listing) {
		for (zip_int64_t i = 0; i < count; i++) {
			zip_stat_t st = { 0 };
			if (archive && zip_stat_index(archive, i, 0, &st)) {
				goto cleanup;
			}
			const char *name = archive ? st.name : path;
			if (!name || strlen(name) > LABEL_MAX || !rz_str_is_utf8(name)) {
				*error = "Invalid or oversized document name";
				goto cleanup;
			}
			if ((!document || strstr(name, document)) && page_row(&page)) {
				label(&page, "document", name);
				number(&page, "size", archive ? st.size : size);
				if (archive && selected(&page, "encrypted")) {
					pj_kb(j, "encrypted", st.encryption_method != ZIP_EM_NONE);
				}
				pj_end(j);
			}
		}
	} else if (search) {
		if (!literal(&page, bytes, size, json_string(args, "pattern"))) {
			goto cleanup;
		}
	} else if (!dex_page(&page, mcp, args, bytes, size)) {
		*error = "Invalid DEX document or incompatible selectors";
		goto cleanup;
	}
	finish_page(&page);
finish:
	pj_end(j);
	pj_end(j);
	out = pj_drain(j);
	j = NULL;
cleanup:
	if (archive) {
		zip_discard(archive);
	} else {
		fclose(file);
	}
	free(bytes);
	pj_free(j);
	return out;
}
