// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

#define GO_MAX_MODULES (4 * 1024 * 1024)

/** Inline build strings use unsigned varint lengths. Only bounded lengths are meaningful here. */
static bool go_string(const ut8 *p, size_t size, size_t *pos, size_t *start, size_t *length) {
	ut64 n = 0;
	for (unsigned shift = 0; shift < 32 && *pos < size; shift += 7) {
		ut8 b = p[(*pos)++];
		n |= (ut64)(b & 127) << shift;
		if (!(b & 128)) {
			if (n > size - *pos) {
				return false;
			}
			*start = *pos;
			*length = n;
			*pos += n;
			return true;
		}
	}
	return false;
}

static bool label(char out[LABEL_MAX + 1], const ut8 *value, size_t size) {
	if (!size || size > LABEL_MAX || memchr(value, 0, size)) {
		return false;
	}
	memcpy(out, value, size);
	out[size] = 0;
	return rz_str_is_utf8(out);
}

/** Keep module declarations and replacement links, not arbitrary settings or linker flags. */
static bool modules(RzMcpLayout *l, ut64 off, size_t size) {
	const ut8 *p = l->bytes + l->base + off;
	const ut8 *end = p + size;
	ut64 previous = UT64_MAX;
	while (p < end) {
		const ut8 *newline = memchr(p, '\n', end - p);
		if (!newline) {
			return false;
		}
		const ut8 *start = p;
		ut64 line = start - (l->bytes + l->base);
		p = newline + 1;
		const ut8 *tab = memchr(start, '\t', newline - start);
		if (!tab && newline != start) {
			return false;
		}
		size_t n = tab ? tab - start : 0;
		const char *role = NULL;
		if (n == 4 && !memcmp(start, "path", 4)) {
			role = "package";
		} else if (n == 3 && !memcmp(start, "mod", 3)) {
			role = "main";
		} else if (n == 3 && !memcmp(start, "dep", 3)) {
			role = "dependency";
		} else if (n == 2 && !memcmp(start, "=>", 2)) {
			if (previous == UT64_MAX) {
				return false;
			}
			role = "replacement";
		} else {
			previous = UT64_MAX;
			if (++l->work > MCP_LAYOUT_STEPS) {
				l->error = "layout_budget_exceeded";
				return false;
			}
			continue;
		}
		const ut8 *name = tab + 1;
		const ut8 *version = memchr(name, '\t', newline - name);
		char path[LABEL_MAX + 1], value[LABEL_MAX + 1] = { 0 };
		if ((n == 4) != !version || !label(path, name, (version ? version : newline) - name)) {
			return false;
		}
		if (version) {
			version++;
			const ut8 *sum = memchr(version, '\t', newline - version);
			size_t len = (sum ? sum : newline) - version;
			if (len && !label(value, version, len)) {
				return false;
			}
		}
		if (rz_mcp_layout_row(l, "go_build", line, newline - start)) {
			pj_ks(l->j, "role", role);
			pj_ks(l->j, "path", path);
			if (*value) {
				pj_ks(l->j, "version", value);
			}
			if (n == 2) {
				pj_kn(l->j, "replaces_offset", l->base + previous);
			}
			pj_end(l->j);
		}
		if (l->error) {
			return false;
		}
		previous = n == 3 ? line : UT64_MAX;
	}
	return true;
}

static bool build(RzMcpLayout *l, ut64 off, size_t size) {
	const ut8 *p = l->bytes + l->base + off;
	if (size < 32 || memcmp(p, "\xff Go buildinf:", 14) || (p[14] != 4 && p[14] != 8)) {
		return false;
	}
	if (p[15] != 2 && p[15] != 3) {
		l->unsupported = "unsupported_go_build_encoding";
		return true;
	}
	size_t pos = 32, start, length;
	char version[LABEL_MAX + 1];
	if (!go_string(p, size, &pos, &start, &length) || !label(version, p + start, length)) {
		return false;
	}
	if (rz_mcp_layout_row(l, "go_build", off, pos)) {
		pj_ks(l->j, "role", "toolchain");
		pj_ks(l->j, "version", version);
		pj_kn(l->j, "pointer_size", p[14]);
		pj_ks(l->j, "endian", p[15] & 1 ? "big" : "little");
		pj_end(l->j);
	}
	if (l->error || !go_string(p, size, &pos, &start, &length)) {
		return false;
	}
	if (!length) {
		return true;
	}
	if (length > GO_MAX_MODULES) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	// Go surrounds its module text with two fixed 16-byte markers.
	if (length < 32 || memcmp(p + start, "\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6", 16) ||
		memcmp(p + pos - 16, "\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2", 16)) {
		return false;
	}
	return modules(l, off + start + 16, length - 32);
}

static bool pc_header(const ut8 *p) {
	return !p[4] && !p[5] && (p[6] == 1 || p[6] == 2 || p[6] == 4) && (p[7] == 4 || p[7] == 8);
}

static bool magic(ut32 value) {
	return value == 0xfffffff0 || value == 0xfffffff1;
}

/** The PC table stores offsets relative to runtime.text, not necessarily relocated addresses. */
static bool functions(RzMcpLayout *l, ut64 off, size_t size) {
	const ut8 *p = l->bytes + l->base + off;
	if (size < 8 || !pc_header(p)) {
		return false;
	}
	bool be = magic(rz_read_be32(p));
	if (!be && !magic(rz_read_le32(p))) {
		l->unsupported = "unsupported_go_pclntab_version";
		return true;
	}
	unsigned width = p[7];
	size_t header = 8 + width * 8;
	if (size < header) {
		return false;
	}
	ut64 words[8];
	for (unsigned i = 0; i < 8; i++) {
		words[i] = rz_read_ble(p + 8 + i * width, be, width * 8);
		if (i >= 3 && (words[i] < (i == 3 ? header : words[i - 1]) || words[i] > size)) {
			return false;
		}
	}
	ut64 count = words[0], names = words[3], table = words[7];
	if (count > 262144) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	ut64 entries = count * 8 + 4;
	if (!count || !layout_range(size, table, entries)) {
		return false;
	}
	for (ut64 i = 0; i < count && !l->error; i++) {
		const ut8 *item = p + table + i * 8;
		ut32 pc = rz_read_ble32(item, be);
		ut32 info = rz_read_ble32(item + 4, be);
		ut32 next = rz_read_ble32(item + 8, be);
		if (next <= pc || info < entries || !layout_range(size - table, info, 8)) {
			return false;
		}
		const ut8 *data = p + table + info;
		ut32 index = rz_read_ble32(data + 4, be);
		if (rz_read_ble32(data, be) != pc || index >= words[4] - names) {
			return false;
		}
		const char *name = rz_mcp_layout_string(p + names + index, words[4] - names - index);
		if (!name || !*name) {
			return false;
		}
		if (l->go_name && !strstr(name, l->go_name)) {
			if (++l->work > MCP_LAYOUT_STEPS) {
				l->error = "layout_budget_exceeded";
				return false;
			}
			continue;
		}
		if (rz_mcp_layout_row(l, "go_function", off + table + i * 8, 8)) {
			pj_ks(l->j, "name", name);
			pj_kn(l->j, "index", i);
			pj_kn(l->j, "text_offset", pc);
			pj_kn(l->j, "next_text_offset", next);
			pj_kn(l->j, "metadata_offset", l->base + off + table + info);
			pj_kn(l->j, "name_offset", l->base + off + names + index);
			pj_kn(l->j, "pclntab_offset", l->base + off);
			pj_end(l->j);
		}
	}
	return !l->error;
}

/** ELF and Mach-O have named tables; PE embeds them in ordinary data sections. */
RZ_IPI bool rz_mcp_layout_go(RzMcpLayout *l, const char *name, ut64 off, ut64 size) {
	if (!l->category || !name || !size || l->error) {
		return !l->error;
	}
	bool info = !strcmp(l->category, "go_build");
	if (!info && strcmp(l->category, "go_function")) {
		return true;
	}
	if (l->pe) {
		if (strcmp(name, info ? ".data" : ".rdata")) {
			return true;
		}
	} else if (info ? strcmp(name, ".go.buildinfo") && strcmp(name, "__go_buildinfo")
			: strcmp(name, ".gopclntab") && strcmp(name, "__gopclntab")) {
		return true;
	}
	if (!layout_range(l->size, off, size)) {
		return false;
	}
	if (size > MEMBER_MAX - l->go_bytes) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	l->go_bytes += size;
	if (l->pe) {
		const ut8 *p = l->bytes + off;
		size_t i = 0;
		for (; i + (info ? 14 : 8) <= size; i += info ? 16 : 4) {
			if (info ? !memcmp(p + i, "\xff Go buildinf:", 14)
				 : pc_header(p + i) && (magic(rz_read_le32(p + i)) || magic(rz_read_be32(p + i)))) {
				break;
			}
		}
		if (i + (info ? 14 : 8) > size) {
			return true;
		}
		off += i;
		size -= i;
	}
	return info ? build(l, off, size) : functions(l, off, size);
}
