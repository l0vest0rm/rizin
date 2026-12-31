// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_documents.h"
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_set.h>

#define EXPORT_BYTES (8 * 1024 * 1024)
#define JNI_NATIVE   0x100

static void identity(PJ *j, const RzMcp *mcp, ut64 index) {
	char key[192];
	rz_mcp_document_key(key, mcp, index);
	pj_ks(j, "document_id", key);
}

/** Classify literal archive paths, excluding directory entries. */
RZ_IPI const char *rz_mcp_android_role(const char *name) {
	if (!name || !*name || rz_str_endswith(name, "/")) {
		return NULL;
	}
	if (!strcmp(name, "AndroidManifest.xml")) {
		return "manifest";
	}
	if (!strcmp(name, "resources.arsc")) {
		return "resource_table";
	}
	if (rz_str_startswith(name, "assets/")) {
		return "asset";
	}
	if (rz_str_endswith_icase(name, ".dex")) {
		return "dex";
	}
	if (rz_str_endswith_icase(name, ".so")) {
		return "native";
	}
	return rz_str_startswith(name, "res/") ? "resource" : NULL;
}

// Only dereference bounded string pool entries needed for the root declaration.
static char *pool_string(const ut8 *pool, size_t length, ut32 index) {
	if (!pool || length < 28 || index >= rz_read_le32(pool + 8)) {
		return NULL;
	}
	ut64 table = rz_read_le16(pool + 2);
	ut64 base = rz_read_le32(pool + 20);
	if (table < 28 || table + 4ULL * rz_read_le32(pool + 8) > base || base > length) {
		return NULL;
	}
	ut64 pos = base + rz_read_le32(pool + table + 4ULL * index);
	if (pos + 2 > length) {
		return NULL;
	}
	if (rz_read_le32(pool + 16) & 0x100) {
		size_t units = pool[pos++];
		if (units & 0x80) {
			units = ((units & 127) << 8) | pool[pos++];
		}
		if (pos + 2 > length) {
			return NULL;
		}
		size_t n = pool[pos++];
		if (n & 0x80) {
			n = ((n & 127) << 8) | pool[pos++];
		}
		if (n > LABEL_MAX || pos + n >= length || pool[pos + n] || memchr(pool + pos, 0, n)) {
			return NULL;
		}
		const char *text = (const char *)pool + pos;
		return rz_str_is_utf8(text) && rz_str_utf8_get_width_utf16(text) == (units + 1) * sizeof(ut16)
			? rz_str_ndup(text, n)
			: NULL;
	}
	ut16 n = rz_read_le16(pool + pos);
	pos += 2;
	if (n > LABEL_MAX || pos + 2ULL * n + 2 > length || rz_read_le16(pool + pos + 2 * n)) {
		return NULL;
	}
	for (size_t i = 0; i < n * 2;) {
		RzCodePoint cp;
		size_t width = rz_utf16_decode(pool + pos + i, n * 2 - i, &cp, false, false);
		if (!width || !cp) {
			return NULL;
		}
		i += width;
	}
	return n ? (char *)rz_str_utf16_to_utf8(pool + pos, n * 2, false) : NULL;
}

/** Validate chunk boundaries and element pairing before trusting the root package attribute. */
static char *package_name(const ut8 *data, size_t size, size_t *attribute) {
	if (size < 8 || rz_read_le16(data) != 3 || rz_read_le16(data + 2) != 8 ||
		rz_read_le32(data + 4) != size) {
		return NULL;
	}
	const ut8 *pool = NULL;
	size_t length = 0, depth = 0;
	ut64 tags[256];
	ut32 value = UT32_MAX;
	bool seen = false;
	for (size_t pos = 8; pos < size;) {
		if (size - pos < 8) {
			return NULL;
		}
		const ut8 *p = data + pos;
		ut16 type = rz_read_le16(p);
		ut16 header = rz_read_le16(p + 2);
		ut32 n = rz_read_le32(p + 4);
		if (header < 8 || n < header || n > size - pos) {
			return NULL;
		}
		if (type == 1) {
			if (pool || seen) {
				return NULL;
			}
			pool = p;
			length = n;
		} else if (type == 0x103) {
			if (header != 16 || n < 24 || !depth || tags[--depth] != rz_read_le64(p + 16)) {
				return NULL;
			}
		} else if (type == 0x102) {
			if (n < 36 || header != 16 || depth == RZ_ARRAY_SIZE(tags)) {
				return NULL;
			}
			size_t start = 16 + rz_read_le16(p + 24);
			size_t stride = rz_read_le16(p + 26);
			size_t count = rz_read_le16(p + 28);
			if (start < 36 || start > n || stride < 20 || count > (n - start) / stride) {
				return NULL;
			}
			tags[depth++] = rz_read_le64(p + 16);
			if (depth > 1) {
				pos += n;
				continue;
			}
			char *root = pool_string(pool, length, rz_read_le32(p + 20));
			bool manifest = root && !strcmp(root, "manifest");
			free(root);
			if (seen || !manifest || rz_read_le32(p + 16) != UT32_MAX || count > 256) {
				return NULL;
			}
			seen = true;
			for (size_t i = 0; i < count; i++) {
				const ut8 *attr = p + start + stride * i;
				if (rz_read_le32(attr) != UT32_MAX) {
					continue;
				}
				char *name = pool_string(pool, length, rz_read_le32(attr + 4));
				if (!name) {
					return NULL;
				}
				bool package = !strcmp(name, "package");
				free(name);
				if (package) {
					if (value != UT32_MAX || rz_read_le16(attr + 12) != 8 || attr[15] != 3) {
						return NULL;
					}
					value = rz_read_le32(attr + 16);
					if (value == UT32_MAX) {
						return NULL;
					}
					*attribute = attr - data;
				}
			}
		}
		pos += n;
	}
	return !depth && seen && value != UT32_MAX ? pool_string(pool, length, value) : NULL;
}

typedef struct {
	zip_int64_t index;
	ut64 size;
	size_t count, attribute;
	bool encrypted;
	char *package;
	const char *reason;
} Manifest;

/** Resolve the manifest once per request, independently of the requested member page. */
static bool read_manifest(Manifest *info, zip_t *archive, zip_int64_t count) {
	for (zip_int64_t i = 0; i < count; i++) {
		const char *name = zip_get_name(archive, i, 0);
		if (!name || strlen(name) > LABEL_MAX || !rz_str_is_utf8(name)) {
			return false;
		}
		if (!strcmp(name, "AndroidManifest.xml")) {
			info->index = i;
			info->count++;
		}
	}
	if (info->count > 1) {
		info->reason = "duplicate_manifest";
		return true;
	}
	zip_stat_t st;
	if (!info->count || zip_stat_index(archive, info->index, 0, &st)) {
		return false;
	}
	info->size = st.size;
	info->encrypted = st.encryption_method != ZIP_EM_NONE;
	if (info->encrypted || st.size > MCP_MANIFEST_BYTES) {
		info->reason = info->encrypted ? "manifest_encrypted" : "manifest_too_large";
		return true;
	}
	size_t length = 0;
	ut8 *data = rz_mcp_read_member(archive, info->index, &length);
	if (!data) {
		info->reason = "manifest_read_failed";
		return true;
	}
	info->package = package_name(data, length, &info->attribute);
	free(data);
	if (!info->package || !*info->package || strlen(info->package) > LABEL_MAX || !rz_str_is_utf8(info->package)) {
		RZ_FREE(info->package);
		info->reason = "binary_manifest_package_unavailable";
	}
	return true;
}

RZ_IPI bool rz_mcp_android(PJ *j, RzMcp *mcp, zip_t *archive, ut64 offset, size_t limit) {
	zip_int64_t count = zip_get_num_entries(archive, 0);
	Manifest info = { 0 };
	if (!read_manifest(&info, archive, count)) {
		return false;
	}
	size_t total = 0, shown = 0;
	bool full = false;
	pj_ks(j, "container", "zip");
	pj_kn(j, "document_count", count);
	pj_kb(j, "partial", info.reason != NULL);
	pj_ko(j, "result");
	pj_ks(j, "scope", "APK containment and root manifest package, not runtime bindings");
	pj_ks(j, "status", info.reason ? "partial" : "ok");
	pj_kn(j, "manifest_count", info.count);
	pj_ko(j, "manifest");
	pj_ks(j, "status", info.count > 1 ? "ambiguous" : info.reason ? "unavailable"
								      : "ok");
	if (info.count == 1) {
		identity(j, mcp, info.index);
		pj_kn(j, "size", info.size);
		pj_kb(j, "encrypted", info.encrypted);
	}
	if (info.reason) {
		pj_ks(j, "reason", info.reason);
	} else {
		pj_ks(j, "package", info.package);
		pj_kn(j, "attribute_offset", info.attribute);
	}
	pj_end(j);
	pj_ka(j, "items");
	for (zip_int64_t i = 0; i < count; i++) {
		const char *kind = rz_mcp_android_role(zip_get_name(archive, i, 0));
		if (!kind || total++ < offset || shown >= limit) {
			continue;
		}
		if (full || rz_strbuf_length(&j->sb) > MCP_DOCUMENT_BYTES - MCP_DOCUMENT_RESERVE) {
			full = true;
			continue;
		}
		zip_stat_t st;
		if (zip_stat_index(archive, i, 0, &st)) {
			free(info.package);
			return false;
		}
		pj_o(j);
		identity(j, mcp, i);
		pj_ks(j, "document", st.name);
		pj_ks(j, "role", kind);
		pj_kn(j, "size", st.size);
		pj_kb(j, "encrypted", st.encryption_method != ZIP_EM_NONE);
		if (!strcmp(kind, "manifest")) {
			pj_ks(j, info.reason ? "reason" : "package", info.reason ? info.reason : info.package);
		}
		pj_end(j);
		shown++;
	}
	free(info.package);
	pj_end(j);
	pj_kn(j, "total", total);
	pj_kn(j, "offset", offset);
	pj_kn(j, "limit", limit);
	if (full) {
		pj_ks(j, "reason", "page_byte_limit");
	}
	if (offset + shown < total) {
		pj_kn(j, "next_offset", offset + shown);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	return true;
}

typedef struct {
	char *name;
	ut64 doc, address, offset, size;
} Export;

typedef struct {
	RzVector symbols;
	size_t libraries, skipped, bytes, strings;
	bool limited;
} Libraries;

static void export_free(void *value, void *user) {
	Export *symbol = value;
	free(symbol->name);
}

static int export_order(const void *a, const void *b, void *user) {
	const Export *x = a, *y = b;
	int cmp = strcmp(x->name, y->name);
	if (cmp) {
		return cmp;
	}
	if (x->doc != y->doc) {
		return x->doc > y->doc ? 1 : -1;
	}
	return (x->address > y->address) - (x->address < y->address);
}

static bool collect_elf(Libraries *libs, ut64 doc, const ut8 *data, size_t size) {
	if (size < 64 || memcmp(data, "\x7f"
				      "ELF",
				 4) ||
		data[5] != 1 ||
		(data[4] != 1 && data[4] != 2) || rz_read_le16(data + 16) != 3) {
		return false;
	}
	RzBuffer *buf = rz_buf_new_with_pointers(data, size, false);
	RzBin *bin = rz_bin_new();
	if (!buf || !bin) {
		rz_buf_free(buf);
		rz_bin_free(bin);
		return false;
	}
	rz_bin_load_filter(bin, RZ_BIN_REQ_SYMBOLS | RZ_BIN_REQ_INFO);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	opt.filename = "embedded.so";
	opt.pluginname = data[4] == 2 ? "elf64" : "elf";
	RzBinFile *file = rz_bin_open_buf(bin, buf, &opt);
	const RzPVector *symbols = file && file->o ? rz_bin_object_get_symbols(file->o) : NULL;
	bool ok = symbols != NULL;
	if (symbols) {
		void **it;
		rz_pvector_foreach (symbols, it) {
			RzBinSymbol *sym = *it;
			if (sym->is_imported || !sym->name || strncmp(sym->name, "Java_", 5) ||
				!sym->type || strcmp(sym->type, RZ_BIN_TYPE_FUNC_STR) || !sym->bind ||
				(strcmp(sym->bind, RZ_BIN_BIND_GLOBAL_STR) && strcmp(sym->bind, RZ_BIN_BIND_WEAK_STR))) {
				continue;
			}
			if (rz_vector_len(&libs->symbols) >= MCP_JNI_EXPORTS ||
				(libs->strings += strlen(sym->name)) > EXPORT_BYTES) {
				libs->limited = true;
				break;
			}
			Export item = { rz_str_dup(sym->name), doc, sym->vaddr, sym->paddr, size };
			if (!item.name || !rz_vector_push(&libs->symbols, &item)) {
				free(item.name);
				libs->limited = true;
				break;
			}
		}
	}
	rz_bin_free(bin);
	rz_buf_free(buf);
	return ok;
}

static void libraries(Libraries *libs, zip_t *archive, size_t size) {
	rz_vector_init(&libs->symbols, sizeof(Export), export_free, NULL);
	libs->bytes = size;
	zip_int64_t count = archive ? zip_get_num_entries(archive, 0) : 0;
	for (zip_int64_t i = 0; i < count; i++) {
		zip_stat_t st;
		if (zip_stat_index(archive, i, 0, &st) || !st.name || !rz_str_endswith_icase(st.name, ".so")) {
			continue;
		}
		if (libs->limited || libs->libraries + libs->skipped >= MCP_JNI_LIBS || st.size > MEMBER_MAX - libs->bytes) {
			libs->skipped++;
			continue;
		}
		libs->bytes += st.size;
		size_t len = 0;
		ut8 *data = rz_mcp_read_member(archive, i, &len);
		if (data && collect_elf(libs, i, data, len)) {
			libs->libraries++;
		} else {
			libs->skipped++;
		}
		free(data);
	}
	rz_vector_sort(&libs->symbols, export_order, false, NULL);
}

static bool escape_jni(RzStrBuf *sb, const char *text) {
	if (!*text) {
		return true;
	}
	ut16 *units = rz_str_utf8_to_utf16(text, false);
	if (!units) {
		return false;
	}
	for (ut16 *u = units; *u; u++) {
		ut16 c = rz_read_le16(u);
		if (c < 128 && isalnum(c)) {
			rz_strbuf_appendf(sb, "%c", c);
		} else if (c == '/' || c == '_' || c == ';' || c == '[') {
			rz_strbuf_append(sb, c == '/' ? "_" : c == '_' ? "_1"
					: c == ';'                     ? "_2"
								       : "_3");
		} else {
			rz_strbuf_appendf(sb, "_0%04x", c);
		}
	}
	free(units);
	return true;
}

static char *jni_name(const char *klass, const char *method, const char *proto) {
	size_t n = strlen(klass);
	if (n < 3 || klass[0] != 'L' || klass[n - 1] != ';') {
		return NULL;
	}
	char *owner = rz_str_ndup(klass + 1, n - 2);
	RzStrBuf *sb = rz_strbuf_new("Java_");
	bool ok = sb && owner && escape_jni(sb, owner) && rz_strbuf_append(sb, "_") &&
		escape_jni(sb, method);
	free(owner);
	if (ok && proto) {
		const char *end = strchr(proto, ')');
		char *args = *proto == '(' && end ? rz_str_ndup(proto + 1, end - proto - 1) : NULL;
		ok = args && rz_strbuf_append(sb, "__") && escape_jni(sb, args);
		free(args);
	}
	if (!ok) {
		rz_strbuf_free(sb);
		return NULL;
	}
	return rz_strbuf_drain(sb);
}

/** A symbol match is only a naming candidate; never load the library. */
RZ_IPI bool rz_mcp_valid_jni_name(const RzJson *row, const RzJson *candidate) {
	const char *basis = json_string(candidate, "basis");
	const char *symbol = json_string(candidate, "symbol");
	if (!basis || !symbol || (strcmp(basis, "jni_short") && strcmp(basis, "jni_parameter_descriptor"))) {
		return false;
	}
	char *expected = jni_name(json_string(row, "class"), json_string(row, "method"),
		!strcmp(basis, "jni_short") ? NULL : json_string(row, "prototype"));
	bool ok = expected && !strcmp(expected, symbol);
	free(expected);
	return ok;
}

static size_t matches(PJ *j, RzMcp *mcp, Libraries *libs, const char *key, const char *basis) {
	size_t lo = 0, hi = rz_vector_len(&libs->symbols);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		Export *value = rz_vector_index_ptr(&libs->symbols, mid);
		if (strcmp(value->name, key) < 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	size_t count = 0;
	const Export *prev = NULL;
	for (; lo < rz_vector_len(&libs->symbols); lo++) {
		const Export *value = rz_vector_index_ptr(&libs->symbols, lo);
		if (strcmp(value->name, key)) {
			break;
		}
		if (prev && !export_order(prev, value, NULL)) {
			continue;
		}
		prev = value;
		if (++count > 8) {
			continue;
		}
		pj_o(j);
		identity(j, mcp, value->doc);
		pj_ks(j, "basis", basis);
		pj_ks(j, "symbol", value->name);
		pj_kn(j, "elf_address", value->address);
		pj_kn(j, "document_size", value->size);
		if (value->offset < value->size) {
			pj_kn(j, "file_offset", value->offset);
		}
		pj_end(j);
	}
	return count;
}

static DexMethodId *native_method(RzBinDex *dex, DexClassDef *def, DexEncodedMethod *method) {
	if (!(method->access_flags & JNI_NATIVE) || method->method_idx >= rz_pvector_len(dex->method_ids)) {
		return NULL;
	}
	DexMethodId *id = rz_pvector_at(dex->method_ids, method->method_idx);
	return id->class_idx == def->class_idx ? id : NULL;
}

static bool selector(const RzJson *args, const char *key, const char *value, size_t *invalid) {
	const char *filter = json_string(args, key);
	if (!value || !*value || strlen(value) > LABEL_MAX || !rz_str_is_utf8(value)) {
		(*invalid)++;
		return false;
	}
	return !filter || !strcmp(filter, value);
}

static bool report_native(PJ *j, RzMcp *mcp, Libraries *libs, ut64 source, DexEncodedMethod *m,
	const char *owner, const char *name, const char *proto, bool overloaded) {
	char *short_name = jni_name(owner, name, NULL);
	char *long_name = jni_name(owner, name, proto);
	pj_o(j);
	identity(j, mcp, source);
	pj_ks(j, "class", owner);
	pj_ks(j, "method", name);
	pj_ks(j, "prototype", proto);
	pj_kn(j, "method_index", m->method_idx);
	pj_kn(j, "declaration_offset", m->offset);
	pj_kb(j, "overloaded", overloaded);
	pj_ka(j, "candidates");
	size_t shorts = short_name ? matches(j, mcp, libs, short_name, "jni_short") : 0;
	size_t longs = long_name ? matches(j, mcp, libs, long_name, "jni_parameter_descriptor") : 0;
	pj_end(j);
	pj_kn(j, "candidate_count", shorts + longs);
	pj_kb(j, "candidates_truncated", shorts > 8 || longs > 8);
	bool ambiguous = (shorts && overloaded) || shorts + longs > 1;
	pj_ks(j, "status", ambiguous ? "ambiguous" : shorts + longs ? "candidate"
								    : "unresolved");
	if (!shorts && !longs) {
		pj_ks(j, "reason", "no_matching_defined_elf_function_in_scanned_libraries");
	}
	pj_end(j);
	free(short_name);
	free(long_name);
	return !ambiguous && shorts + longs == 1;
}

RZ_IPI bool rz_mcp_jni(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *archive,
	ut64 source, RzBinDex *dex, size_t size) {
	Libraries libs = { 0 };
	libraries(&libs, archive, size);
	const RzJson *start = json_get(args, "offset"), *length = json_get(args, "limit");
	ut64 offset = start ? start->num.u_value : 0;
	size_t limit = length ? length->num.u_value : 20;
	size_t total = 0, shown = 0, invalid = 0;
	bool full = false;
	bool partial = libs.skipped || libs.limited;
	pj_ko(j, "result");
	pj_ks(j, "scope", MCP_JNI_SCOPE);
	pj_kn(j, "libraries_scanned", libs.libraries);
	pj_kn(j, "libraries_skipped", libs.skipped);
	pj_kb(j, "symbol_limit", libs.limited);
	pj_ka(j, "items");
	void **it;
	rz_pvector_foreach (dex->class_defs, it) {
		DexClassDef *def = *it;
		char *owner = rz_bin_dex_resolve_class_by_idx(dex, def->class_idx);
		if (!selector(args, "class", owner, &invalid)) {
			free(owner);
			continue;
		}
		RzList *lists[] = { def->direct_methods, def->virtual_methods };
		RzSetU *seen = rz_set_u_new(), *overloaded = rz_set_u_new();
		if (!seen || !overloaded) {
			free(owner);
			rz_set_u_free(seen);
			rz_set_u_free(overloaded);
			rz_vector_fini(&libs.symbols);
			return false;
		}
		for (size_t pass = 0; pass < 2; pass++) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(lists); i++) {
				RzListIter *iter;
				DexEncodedMethod *m;
				rz_list_foreach (lists[i], iter, m) {
					DexMethodId *id = native_method(dex, def, m);
					if (!id) {
						if (!pass && (m->access_flags & JNI_NATIVE)) {
							invalid++;
						}
						continue;
					}
					if (!pass) {
						if (rz_set_u_contains(seen, id->name_idx)) {
							rz_set_u_add(overloaded, id->name_idx);
						}
						rz_set_u_add(seen, id->name_idx);
						continue;
					}
					char *name = rz_bin_dex_resolve_string_by_idx(dex, id->name_idx);
					char *proto = rz_bin_dex_resolve_proto_by_idx(dex, id->proto_idx);
					if (selector(args, "method", name, &invalid) && selector(args, "prototype", proto, &invalid) &&
						total++ >= offset && shown < limit && !full) {
						PJ *row = pj_new();
						if (!row) {
							free(name);
							free(proto);
							free(owner);
							rz_set_u_free(seen);
							rz_set_u_free(overloaded);
							rz_vector_fini(&libs.symbols);
							return false;
						}
						bool unique = report_native(row, mcp, &libs, source, m, owner, name, proto,
							rz_set_u_contains(overloaded, id->name_idx));
						full = rz_strbuf_length(&j->sb) + rz_strbuf_length(&row->sb) > MCP_DOCUMENT_BYTES - 1024;
						if (!full) {
							pj_j(j, pj_string(row));
							partial |= !unique;
							shown++;
						}
						pj_free(row);
					}
					free(name);
					free(proto);
				}
			}
		}
		rz_set_u_free(seen);
		rz_set_u_free(overloaded);
		free(owner);
	}
	rz_vector_fini(&libs.symbols);
	pj_end(j);
	if (full) {
		pj_ks(j, "reason", "page_byte_limit");
	}
	partial |= invalid != 0;
	pj_kn(j, "invalid", invalid);
	pj_ks(j, "status", partial ? "partial" : total ? "ok"
						       : "no_match");
	pj_kn(j, "total", total);
	pj_kn(j, "offset", offset);
	pj_kn(j, "limit", limit);
	if (offset + shown < total) {
		pj_kn(j, "next_offset", offset + shown);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", partial);
	return true;
}
