// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_documents.h"

typedef struct {
	PJ *json;
	const RzJson *fields;
	ut64 offset;
	ut64 limit;
	ut64 total;
	ut64 emitted;
	size_t context;
	bool full;
} DocumentPage;

/** Count all matches, serializing only the requested slice. */
static bool page_row(DocumentPage *page) {
	if (page->total++ < page->offset || page->emitted >= page->limit) {
		return false;
	}
	// Allow up to three 1024-byte labels with JSON escaping, IDs and the envelope tail.
	if (page->full || rz_strbuf_length(&page->json->sb) > MCP_DOCUMENT_BYTES - MCP_DOCUMENT_RESERVE) {
		page->full = true;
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

/** A central-directory index is unambiguous even when member names collide. */
RZ_IPI void rz_mcp_document_key(char key[192], const RzMcp *mcp, ut64 index) {
	snprintf(key, 192, "%s:document:%" PFMT64u, mcp->analysis_id, index);
}

static zip_int64_t select_document(const RzMcp *mcp, zip_t *archive, RzMcpAsar *asar, zip_int64_t count,
		const char *name, const char *handle) {
	zip_int64_t match = -1;
	for (zip_int64_t i = 0; i < count; i++) {
		if (handle) {
			char key[192];
			rz_mcp_document_key(key, mcp, i);
			if (!strcmp(handle, key)) {
				return i;
			}
		} else {
			const RzMcpAsarEntry *entry = asar ? rz_vector_index_ptr(&asar->entries, i) : NULL;
			const char *candidate = archive ? zip_get_name(archive, i, 0)
				: entry ? entry->name : rz_file_basename(mcp->path);
			if (!candidate || (match >= 0 && !strcmp(candidate, name))) {
				return -1;
			}
			if (!strcmp(candidate, name)) {
				match = i;
			}
		}
	}
	return match;
}

/** Apply the document entry budget before parsing. */
RZ_IPI const char *rz_mcp_document_json(const char *text, const char *invalid, const char *budget) {
	return rz_mcp_bounded_json(text, 262144, invalid, budget);
}

/** Never extract archive paths to disk. */
RZ_IPI RZ_OWN ut8 *rz_mcp_read_member(RZ_NONNULL RZ_BORROW zip_t *archive,
	zip_int64_t idx, RZ_OUT RZ_NONNULL size_t *size) {
	zip_stat_t st;
	if (idx < 0 || zip_stat_index(archive, idx, 0, &st) ||
		st.encryption_method != ZIP_EM_NONE || st.size > MEMBER_MAX) {
		return NULL;
	}
	zip_file_t *member = zip_fopen_index(archive, idx, 0);
	if (!member) {
		return NULL;
	}
	ut8 *bytes = malloc(st.size + 1);
	// libzip can return all bytes and defer the CRC error until the next read.
	zip_int64_t n = bytes ? zip_fread(member, bytes, st.size) : -1;
	bool complete = n >= 0 && (ut64)n == st.size && zip_fread(member, bytes + st.size, 1) == 0;
	if (zip_fclose(member) || !complete) {
		free(bytes);
		return NULL;
	}
	*size = st.size;
	return bytes;
}

/** Filter declarations, not imports, references or arbitrary strings in method bodies. */
static bool dex_members(DocumentPage *page, RzBinDex *dex, RzList *list,
	ut32 owner, const char *descriptor, const char *selector, bool methods, const char *prototype) {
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
		if (!entry || (methods ? ((DexMethodId *)entry)->class_idx : ((DexFieldId *)entry)->class_idx) != owner ||
			(methods ? method->offset : field->offset) >= dex->file_size) {
			return false;
		}
		ut32 name_idx = methods ? ((DexMethodId *)entry)->name_idx : ((DexFieldId *)entry)->name_idx;
		char *name = rz_bin_dex_resolve_string_by_idx(dex, name_idx);
		if (!name || !rz_str_is_utf8(name)) {
			free(name);
			return false;
		}
		char *signature = NULL;
		if (!strcmp(name, selector)) {
			signature = methods ? rz_bin_dex_resolve_proto_by_idx(dex, ((DexMethodId *)entry)->proto_idx)
					    : rz_bin_dex_resolve_type_id_by_idx(dex, ((DexFieldId *)entry)->type_idx);
			if (!signature || !*signature || !rz_str_is_utf8(signature) || strlen(signature) > LABEL_MAX) {
				free(signature);
				free(name);
				return false;
			}
		}
		if (!strcmp(name, selector) && (!prototype || (signature && !strcmp(signature, prototype))) &&
			page_row(page)) {
			label(page, methods ? "prototype" : "field_type", signature);
			number(page, "access_flags", methods ? method->access_flags : field->access_flags);
			label(page, "class", descriptor);
			label(page, methods ? "method" : "field", name);
			number(page, "index", idx);
			number(page, "offset", methods ? method->offset : field->offset);
			if (method && method->code_offset && method->code_offset < dex->file_size) {
				number(page, "code_offset", method->code_offset);
			}
			pj_end(page->json);
		}
		free(signature);
		free(name);
	}
	return true;
}

RZ_IPI RZ_OWN RzBinDex *rz_mcp_parse_dex(RzMcp *mcp, const ut8 *bytes, size_t size) {
	// Only standard standalone DEX layouts have member-relative offsets.
	if (size < MCP_DEX_HEADER_SIZE || memcmp(bytes, "dex\n", 4) || bytes[7] ||
		rz_read_le32(bytes + 32) != size || rz_read_le32(bytes + 36) != MCP_DEX_HEADER_SIZE) {
		return NULL;
	}
	RzBuffer *buf = rz_buf_new_with_pointers(bytes, size, false);
	RzBinDex *dex = buf ? rz_bin_dex_new(buf, 0, mcp->core->sdb) : NULL;
	rz_buf_free(buf);
	return dex;
}

/** Parse only an explicitly selected DEX. Class names accept dotted or descriptor syntax. */
static bool dex_page(DocumentPage *page, RzMcp *mcp, const RzJson *args,
	const ut8 *bytes, size_t size) {
	const char *method = json_string(args, "method");
	const char *field = json_string(args, "field");
	const char *prototype = json_string(args, "prototype");
	const char *klass = json_string(args, "class");
	if (!klass || !*klass || strlen(klass) > LABEL_MAX || (method && field) ||
		(prototype && (!method || !*prototype || strlen(prototype) > LABEL_MAX)) ||
		(method && (!*method || strlen(method) > LABEL_MAX)) ||
		(field && (!*field || strlen(field) > LABEL_MAX))) {
		return false;
	}
	RzBinDex *dex = rz_mcp_parse_dex(mcp, bytes, size);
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
					     def->class_idx, name, selector, method != NULL, prototype) &&
					dex_members(page, dex, method ? def->virtual_methods : def->instance_fields,
						def->class_idx, name, selector, method != NULL, prototype);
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
	pj_ks(j, "status", page->total ? "ok" : "no_match");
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
}

/** Offsets refer to the uncompressed member, never to a virtual address. */
static bool emit_matches(DocumentPage page, const RzMcpLiteral *g, const ut8 *bytes, size_t size) {
	PJ *j = page.json;
	page.total = g->total;
	page.emitted = g->emitted;
	pj_ka(j, "items");
	for (size_t i = 0; i < g->emitted; i++) {
		size_t offset = g->offsets[i];
		bool wide = i >= g->wide_begin;
		pj_o(j);
		number(&page, "offset", offset);
		label(&page, "encoding", wide ? "utf16le" : "utf8");
		if (page.context && selected(&page, "context_hex")) {
			size_t first = offset - RZ_MIN(page.context, offset);
			size_t end = RZ_MIN(size, offset + g->width[wide] + page.context);
			char *hex = rz_hex_bin2strdup(bytes + first, end - first);
			if (!hex) {
				return false;
			}
			pj_kn(j, "context_offset", first);
			pj_ks(j, "context_hex", hex);
			free(hex);
		}
		pj_end(j);
	}
	finish_page(&page);
	return true;
}

/** Bound the combined page before allocating context strings, not just each group. */
static bool search_page(DocumentPage page, const RzJson *args, const ut8 *bytes, size_t size) {
	const RzJson *patterns = json_get(args, "patterns");
	const RzJson *context = json_get(args, "context");
	page.context = context ? context->num.u_value : 0;
	size_t count = patterns ? patterns->children.count : 1;
	if (!count || count > MCP_SEARCH_GROUPS) {
		return false;
	}
	RzMcpLiteral *groups = RZ_NEWS0(RzMcpLiteral, count);
	if (!groups) {
		return false;
	}
	const RzJson *it = patterns ? patterns->children.first : json_get(args, "pattern");
	for (size_t i = 0; i < count; i++, it = it->next) {
		groups[i].pattern = it->str_value;
	}
	page.limit = rz_mcp_search_limit(page.limit, count, page.context && selected(&page, "context_hex"));
	bool ok = rz_mcp_document_search(groups, count, bytes, size, page.offset, page.limit);
	if (ok && patterns) {
		bool matched = false;
		pj_ka(page.json, "groups");
		for (size_t i = 0; i < count && ok; i++) {
			pj_o(page.json);
			pj_ks(page.json, "pattern", groups[i].pattern);
			ok = emit_matches(page, groups + i, bytes, size);
			matched |= groups[i].total != 0;
			pj_end(page.json);
		}
		pj_end(page.json);
		pj_ks(page.json, "status", matched ? "ok" : "no_match");
	} else if (ok) {
		ok = emit_matches(page, groups, bytes, size);
	}
	free(groups);
	return ok;
}

typedef struct {
	const char *name;
	ut64 index;
} ZipDir;

static int compare_dir(const void *lhs, const void *rhs, void *user) {
	const ZipDir *a = lhs, *b = rhs;
	return strcmp(a->name, b->name);
}

static bool index_directories(RzVector *dirs, zip_t *zip, zip_int64_t count) {
	for (zip_int64_t i = 0; i < count; i++) {
		const char *name = zip_get_name(zip, i, 0);
		if (!name || !*name || strlen(name) > LABEL_MAX) {
			return false;
		}
		if (name[strlen(name) - 1] == '/') {
			ZipDir entry = { name, i };
			if (!rz_vector_push(dirs, &entry)) {
				return false;
			}
		}
	}
	rz_vector_sort(dirs, compare_dir, false, NULL);
	return true;
}

static int dir_name(const char *name, const void *entry) {
	return strcmp(name, ((const ZipDir *)entry)->name);
}

/** Keep archive paths literal. Implicit and duplicate directories have no unique parent ID. */
static void zip_parent(DocumentPage *page, const RzMcp *mcp, const RzVector *dirs, const char *name) {
	size_t len = strlen(name);
	bool directory = len && name[len - 1] == '/';
	label(page, "kind", directory ? "directory" : "file");
	if (directory) {
		len--;
	}
	while (len && name[len - 1] != '/') {
		len--;
	}
	if (!len) {
		label(page, "parent_status", "root");
		return;
	}
	char path[LABEL_MAX + 1];
	memcpy(path, name, len);
	path[len] = 0;
	label(page, "parent_path", path);
	size_t start, end;
	rz_vector_lower_bound(dirs, path, start, dir_name);
	rz_vector_upper_bound(dirs, path, end, dir_name);
	label(page, "parent_status", start == end ? "implicit" : end - start == 1 ? "indexed" : "ambiguous");
	if (end - start == 1) {
		const ZipDir *parent = rz_vector_index_ptr(dirs, start);
		char key[192];
		rz_mcp_document_key(key, mcp, parent->index);
		label(page, "parent_id", key);
	}
}

/** Link only literal sibling names; no path normalization, URL decoding or I/O. */
RZ_IPI bool rz_mcp_map_sibling_name(char *sibling, const char *document, const char *url) {
	if (!strncmp(url, "./", 2)) {
		url += 2;
	}
	if (!*url || !strcmp(url, ".") || !strcmp(url, "..") || strpbrk(url, "/\\:?#%")) {
		return false;
	}
	const char *slash = strrchr(document, '/');
	size_t prefix = slash ? slash + 1 - document : 0;
	size_t length = strlen(url);
	if (prefix + length > LABEL_MAX) {
		return false;
	}
	memcpy(sibling, document, prefix);
	memcpy(sibling + prefix, url, length + 1);
	if (!strcmp(document, sibling)) {
		return false;
	}
	return true;
}

static void map_sibling(PJ *j, RzMcp *mcp, zip_t *archive, RzMcpAsar *asar, zip_int64_t count,
	const char *document, const char *url) {
	char sibling[LABEL_MAX + 1];
	if (!rz_mcp_map_sibling_name(sibling, document, url)) {
		return;
	}
	zip_int64_t target = select_document(mcp, archive, asar, count, sibling, NULL);
	if (target < 0) {
		return;
	}
	if (asar) {
		const RzMcpAsarEntry *entry = rz_vector_index_ptr(&asar->entries, target);
		if (strcmp(entry->kind, "file")) {
			return;
		}
	}
	char key[192];
	rz_mcp_document_key(key, mcp, target);
	pj_ks(j, "map_document_id", key);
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
	if (!page.limit || page.limit > MCP_DOCUMENT_PAGE || page.offset > ST64_MAX) {
		*error = "Invalid document pagination";
		fclose(file);
		return NULL;
	}
	const char *ref = json_string(args, "reference_kind");
	bool dependency = ref && !strcmp(ref, "dependency");
	bool source_map = !strcmp(operation, "query_source_map");
	bool references = !strcmp(operation, "query_cross_document_references");
	bool layout = !strcmp(operation, "query_document_layout") || dependency;
	if (dependency && (json_get(args, "class") || json_get(args, "method") || json_get(args, "prototype"))) {
		*error = "DEX selectors cannot filter native dependencies";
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
	RzMcpAsar *asar = NULL;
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
		if (rz_str_endswith_icase(path, ".asar")) {
			asar = rz_mcp_asar_open(file, size);
			if (!asar) {
				*error = "Invalid, truncated or oversized ASAR header or member";
				fclose(file);
				return NULL;
			}
		}
	}
	zip_int64_t count = archive ? zip_get_num_entries(archive, 0) : asar ? (zip_int64_t)rz_vector_len(&asar->entries) : 1;
	RzVector dirs;
	rz_vector_init(&dirs, sizeof(ZipDir), NULL, NULL);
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
	pj_ks(j, "provenance", archive ? "ZIP directory and selected member" : asar ? "ASAR header and embedded members" : "standalone target");
	pj_ka(j, "limitations");
	pj_s(j, "Static file contents only; no runtime-loaded code or encrypted members");
	pj_end(j);
	if (!strcmp(operation, "inspect_android_app")) {
		if (!archive || !rz_mcp_android(j, mcp, archive, page.offset, page.limit)) {
			*error = "Expected an APK with AndroidManifest.xml";
			goto cleanup;
		}
		goto finish_envelope;
	}
	if (!strcmp(operation, "inspect_electron_app")) {
		if (!asar || !rz_mcp_electron(j, mcp, asar, args)) {
			*error = "Expected a valid ASAR application";
			goto cleanup;
		}
		goto finish_envelope;
	}
	zip_int64_t index = -1;
	if (listing || source_map || references || layout || !strcmp(operation, "inspect_dex_class")) {
		pj_ks(j, "container", archive ? "zip" : asar ? "asar" : "standalone");
		pj_kn(j, "document_count", count);
	}
	if (!listing) {
		const char *handle = json_string(args, "document_id");
		if ((document && handle) || ((search || layout || source_map) && (archive || asar) && !document && !handle)) {
			*error = "Select a single member by document or document_id";
			goto cleanup;
		}
		if (!document) {
			document = archive ? "classes.dex" : path;
		}
		index = select_document(mcp, archive, asar, count, document, handle);
		if (index < 0) {
			*error = "Unknown, ambiguous or stale document reference";
			goto cleanup;
		}
		char key[192];
		rz_mcp_document_key(key, mcp, index);
		pj_ks(j, "document_id", key);
		if (archive) {
			document = zip_get_name(archive, index, 0);
			if (!document || strlen(document) > LABEL_MAX || !rz_str_is_utf8(document)) {
				*error = "Invalid or oversized document name";
				goto cleanup;
			}
			bytes = rz_mcp_read_member(archive, index, &size);
		} else if (asar) {
			const RzMcpAsarEntry *entry = rz_vector_index_ptr(&asar->entries, index);
			document = entry->name;
			bytes = rz_mcp_asar_read(asar, entry, &size);
		} else if (size <= MEMBER_MAX) {
			document = path;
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
		if (search || source_map || references || layout || !strcmp(operation, "inspect_dex_class")) {
			pj_kn(j, "document_size", size);
		}
	}
	if (source_map) {
		const char *external = NULL;
		const char *reason = rz_mcp_source_map(j, args, bytes, size, page.offset, page.limit, &external);
		if (reason) {
			*error = reason;
			goto cleanup;
		}
		if (external && (archive || asar)) {
			map_sibling(j, mcp, archive, asar, count, document, external);
		}
		goto finish_envelope;
	}
	if (layout) {
		const char *reason = rz_mcp_document_layout(j, mcp, args, archive, asar,
			index, document, bytes, size, page.offset, page.limit);
		if (reason) {
			*error = reason;
			goto cleanup;
		}
		goto finish_envelope;
	}
	if (references) {
		if (!rz_mcp_dex_refs(j, mcp, args, archive, index, bytes, size, error)) {
			goto cleanup;
		}
		goto finish_envelope;
	}
	pj_ko(j, "result");
	if (search) {
		if (!search_page(page, args, bytes, size)) {
			*error = "resource_limit";
			goto cleanup;
		}
		goto finish;
	}
	pj_ka(j, "items");
	if (listing) {
		if (archive && !index_directories(&dirs, archive, count)) {
			*error = "Invalid or oversized ZIP directory";
			goto cleanup;
		}
		for (zip_int64_t i = 0; i < count; i++) {
			zip_stat_t st = { 0 };
			if (archive && zip_stat_index(archive, i, 0, &st)) {
				goto cleanup;
			}
			const RzMcpAsarEntry *entry = asar ? rz_vector_index_ptr(&asar->entries, i) : NULL;
			const char *name = archive ? st.name : entry ? entry->name : path;
			if (!name || strlen(name) > LABEL_MAX || !rz_str_is_utf8(name)) {
				*error = "Invalid or oversized document name";
				goto cleanup;
			}
			if ((!document || strstr(name, document)) && page_row(&page)) {
				char key[192];
				rz_mcp_document_key(key, mcp, i);
				label(&page, "document_id", key);
				label(&page, "document", name);
				number(&page, "size", archive ? st.size : entry ? entry->size : size);
				if (entry) {
					label(&page, "kind", entry->kind);
					if (entry->offset) {
						number(&page, "file_offset", entry->offset);
					}
					if (entry->parent != SIZE_MAX) {
						rz_mcp_document_key(key, mcp, entry->parent);
						label(&page, "parent_id", key);
					}
				}
				if (archive) {
					zip_parent(&page, mcp, &dirs, name);
				} else if (!entry) {
					label(&page, "kind", "file");
					label(&page, "parent_status", "root");
				} else {
					label(&page, "parent_status", entry->parent == SIZE_MAX ? "root" : "indexed");
				}
				if (archive && selected(&page, "encrypted")) {
					pj_kb(j, "encrypted", st.encryption_method != ZIP_EM_NONE);
				}
				pj_end(j);
			}
		}
	} else if (!dex_page(&page, mcp, args, bytes, size)) {
		*error = "Invalid DEX document or incompatible selectors";
		goto cleanup;
	}
	finish_page(&page);
finish:
	pj_end(j);
finish_envelope:
	pj_end(j);
	out = pj_drain(j);
	j = NULL;
cleanup:
	rz_vector_fini(&dirs);
	rz_mcp_asar_free(asar);
	if (archive) {
		zip_discard(archive);
	} else {
		fclose(file);
	}
	free(bytes);
	pj_free(j);
	return out;
}
