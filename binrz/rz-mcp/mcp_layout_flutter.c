// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"
#include <math.h>

typedef struct {
	RzMcpLayout *l;
	const char *document;
	size_t prefix;
	bool container;
	bool binary, web;
	ut64 at;
} Manifest;

static bool relative_path(const char *name) {
	if (!*name || strpbrk(name, "\\:?#")) {
		return false;
	}
	const char *part = name;
	for (;;) {
		const char *slash = strchr(part, '/');
		size_t n = slash ? (size_t)(slash - part) : strlen(part);
		if (!n || (n == 1 && *part == '.') || (n == 2 && !memcmp(part, "..", 2))) {
			return false;
		}
		if (!slash) {
			return true;
		}
		part = slash + 1;
	}
}

static bool label(const char *name) {
	return name && *name && strlen(name) <= LABEL_MAX && rz_str_is_utf8(name);
}

static bool variant(Manifest *m, const char *key, const char *asset, ut32 entry, ut32 index, double dpr, ut64 start) {
	RzMcpLayout *l = m->l;
	if (++l->work > MCP_LAYOUT_STEPS) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	if (!label(asset)) {
		return false;
	}
	if ((l->flutter_key && strcmp(l->flutter_key, key)) || !rz_mcp_layout_select(l)) {
		return true;
	}
	PJ *j = l->j;
	pj_o(j);
	pj_ks(j, "kind", "flutter_asset");
	pj_ks(j, "encoding", m->web ? "json_base64_codec_le" : m->binary ? "standard_message_codec_le"
									 : "json");
	pj_kn(j, "entry_index", entry);
	pj_kn(j, "variant_index", index);
	if (m->binary) {
		pj_kn(j, m->web ? "decoded_offset" : "offset", start);
		pj_kn(j, m->web ? "decoded_size" : "size", m->at - start);
	}
	pj_ks(j, "key", key);
	pj_ks(j, "asset", asset);
	pj_kb(j, "same_path", !strcmp(key, asset));
	if (dpr > 0) {
		pj_kd(j, "dpr", dpr);
	}
	char name[LABEL_MAX + 1];
	if (!m->container) {
		pj_ks(j, "link", "standalone");
	} else if (m->prefix + strlen(asset) > LABEL_MAX || !relative_path(asset) || !relative_path(m->document)) {
		pj_ks(j, "link", "not_resolved");
	} else {
		memcpy(name, m->document, m->prefix);
		memcpy(name + m->prefix, asset, strlen(asset) + 1);
		rz_mcp_layout_asset_link(l, name);
	}
	pj_end(j);
	return true;
}

static bool binary(Manifest *m);

static bool json_manifest(Manifest *m, char *text) {
	RzMcpLayout *l = m->l;
	text[l->size] = 0;
	if (memchr(text, 0, l->size) || !rz_str_is_utf8(text)) {
		return false;
	}
	l->error = rz_mcp_document_json(text, "invalid_document_layout", "layout_budget_exceeded");
	if (l->error) {
		return false;
	}
	RzJson *root = rz_json_parse(text);
	if (root && root->type == RZ_JSON_STRING) {
		// The web wrapper contains one Base64 string, not document byte positions.
		const char *payload = root->str_value;
		size_t length = strlen(payload);
		size_t body = strspn(payload, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
		bool ok = false;
		if (length && !(length % 4) && length - body <= 2 && strspn(payload + body, "=") == length - body) {
			ut8 *data = malloc(length + 1);
			st64 size = data ? rz_base64_decode(data, payload, length) : -1;
			if (size > 0) {
				const ut8 *original = l->bytes;
				ut64 original_size = l->size;
				l->bytes = data;
				l->offset_space = "decoded_offset";
				l->decoded_bytes = size;
				l->size = size;
				m->binary = m->web = true;
				ok = binary(m);
				l->bytes = original;
				l->size = original_size;
			}
			free(data);
		}
		rz_json_free(root);
		return ok;
	}
	bool ok = root && root->type == RZ_JSON_OBJECT;
	ut32 entry = 0;
	for (const RzJson *list = ok ? root->children.first : NULL; list && ok; list = list->next, entry++) {
		if (!label(list->key) || list->type != RZ_JSON_ARRAY || !list->children.count) {
			ok = false;
			break;
		}
		ut32 index = 0;
		for (const RzJson *item = list->children.first; item; item = item->next, index++) {
			if (item->type != RZ_JSON_STRING || !variant(m, list->key, item->str_value, entry, index, 0, 0)) {
				ok = false;
				break;
			}
		}
	}
	rz_json_free(root);
	return ok;
}

// Decode only the map/list/string subset of Flutter's StandardMessageCodec
// used by AssetManifest.bin. Length prefixes are not alignment padded.
static bool count(Manifest *m, ut8 tag, ut32 *n) {
	const ut8 *p = m->l->bytes;
	if (!layout_range(m->l->size, m->at, 2) || p[m->at++] != tag) {
		return false;
	}
	*n = p[m->at++];
	if (*n >= 254) {
		size_t width = *n == 254 ? 2 : 4;
		if (!layout_range(m->l->size, m->at, width)) {
			return false;
		}
		*n = width == 2 ? rz_read_le16(p + m->at) : rz_read_le32(p + m->at);
		m->at += width;
	}
	return true;
}

static bool read_label(Manifest *m, char out[LABEL_MAX + 1]) {
	ut32 n;
	if (!count(m, 7, &n) || !n || n > LABEL_MAX || !layout_range(m->l->size, m->at, n)) {
		return false;
	}
	memcpy(out, m->l->bytes + m->at, n);
	out[n] = 0;
	m->at += n;
	return !memchr(out, 0, n) && rz_str_is_utf8(out);
}

static bool binary_variant(Manifest *m, const char *key, ut32 entry, ut32 index) {
	ut64 start = m->at;
	ut32 fields;
	if (!count(m, 13, &fields) || !fields || fields > 2) {
		return false;
	}
	char asset[LABEL_MAX + 1] = { 0 };
	double dpr = 0;
	bool ratio = false;
	for (ut32 i = 0; i < fields; i++) {
		char field[LABEL_MAX + 1];
		if (!read_label(m, field)) {
			return false;
		}
		if (!strcmp(field, "asset") && !*asset) {
			if (!read_label(m, asset)) {
				return false;
			}
		} else if (!strcmp(field, "dpr") && !ratio && m->at < m->l->size) {
			ratio = true;
			ut8 tag = m->l->bytes[m->at++];
			if (!tag) {
				continue;
			}
			m->at = (m->at + 7) & ~(ut64)7;
			if (tag != 6 || !layout_range(m->l->size, m->at, 8)) {
				return false;
			}
			dpr = rz_read_le_double(m->l->bytes + m->at);
			if (!isfinite(dpr) || dpr <= 0 || dpr > 1024) {
				return false;
			}
			m->at += 8;
		} else {
			return false;
		}
	}
	return variant(m, key, asset, entry, index, dpr, start);
}

static bool binary(Manifest *m) {
	ut32 entries;
	if (!count(m, 13, &entries)) {
		return false;
	}
	for (ut32 i = 0; i < entries; i++) {
		char key[LABEL_MAX + 1];
		ut32 variants;
		if (!read_label(m, key) || !count(m, 12, &variants) || !variants) {
			return false;
		}
		for (ut32 k = 0; k < variants; k++) {
			if (!binary_variant(m, key, i, k)) {
				return false;
			}
		}
	}
	return m->at == m->l->size;
}

/** Inspect a selected Flutter manifest. No referenced asset is opened. */
RZ_IPI bool rz_mcp_layout_flutter(RzMcpLayout *l, const char *document, ut8 *bytes, bool container) {
	if (l->size > 8 * 1024 * 1024) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	const char *slash = strrchr(document, '/');
	Manifest m = { .l = l, .document = document, .container = container, .prefix = slash ? slash + 1 - document : 0 };
	const char *file = document + m.prefix;
	ut64 at = 0;
	while (at < l->size && (IS_WHITESPACE(bytes[at]) || bytes[at] == '\r' || bytes[at] == '\n')) {
		at++;
	}
	// A leading CR is both JSON whitespace and the codec's map discriminator.
	bool json = at < l->size && (bytes[at] == '{' || bytes[at] == '"') && !memchr(bytes, 0, l->size);
	bool named = !strncmp(file, "AssetManifest.", 14);
	m.binary = !strcmp(file, "AssetManifest.bin") || (!named && !json && l->size && bytes[0] == 13);
	if (m.binary) {
		return binary(&m);
	}
	if (!json && !named) {
		l->offset_space = "unavailable";
		l->unsupported = "unsupported_flutter_manifest";
		return true;
	}
	l->offset_space = "manifest_index";
	return json_manifest(&m, (char *)bytes);
}
