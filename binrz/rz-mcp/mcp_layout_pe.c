// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_utf8.h>

struct rz_mcp_pe_t {
	RzMcpLayout *layout;
	const ut8 *sections;
	ut16 count;
	ut32 headers;
	ut64 resource;
	ut64 length;
	ut32 path[3];
	ut32 parents[3];
	size_t visits;
};

/** Reject zero-fill and ambiguous RVAs instead of treating them as physical offsets. */
RZ_IPI bool rz_mcp_pe_locate(const RzMcpPe *pe, ut32 rva, ut64 size, ut64 *off, ut64 *available) {
	bool found = rva < pe->headers;
	ut64 bytes = found ? pe->headers - rva : 0;
	*off = rva;
	for (size_t i = 0; i < pe->count; i++) {
		const ut8 *s = pe->sections + i * 40;
		ut32 start = rz_read_le32(s + 12);
		ut32 len = rz_read_le32(s + 16);
		ut32 vm = rz_read_le32(s + 8);
		if (rva < start || rva - start >= (vm ? vm : len)) {
			continue;
		}
		if (found || rva - start >= len) {
			return false;
		}
		*off = (ut64)rz_read_le32(s + 20) + (rva - start);
		bytes = RZ_MIN(len, vm ? vm : len) - (rva - start);
		found = true;
	}
	if (available) {
		*available = bytes;
	}
	return found && size <= bytes && layout_range(pe->layout->size, *off, bytes);
}

static bool resource_name(RzMcpPe *pe, ut32 id, bool emit) {
	if (!(id & 0x80000000u)) {
		if (emit) {
			pj_n(pe->layout->j, id);
		}
		return true;
	}
	ut64 pos = id & 0x7fffffff;
	if (!layout_range(pe->length, pos, 2)) {
		return false;
	}
	const ut8 *p = pe->layout->bytes + pe->resource + pos;
	size_t size = rz_read_le16(p) * 2;
	if (!size || size > 512 || !layout_range(pe->length, pos + 2, size)) {
		return false;
	}
	ut8 name[1025];
	size_t used = 0;
	for (size_t i = 0; i < size;) {
		RzCodePoint ch;
		size_t len = rz_utf16_decode(p + 2 + i, size - i, &ch, false, false);
		if (!len || !ch) {
			return false;
		}
		used += rz_utf8_encode(name + used, ch);
		i += len;
	}
	name[used] = 0;
	if (emit) {
		pj_s(pe->layout->j, (const char *)name);
	}
	return true;
}

static bool resources(RzMcpPe *pe, ut32 pos, unsigned depth) {
	if (depth >= 3 || !layout_range(pe->length, pos, 16)) {
		return false;
	}
	for (unsigned i = 0; i < depth; i++) {
		if (pe->parents[i] == pos) {
			return false;
		}
	}
	pe->parents[depth] = pos;
	RzMcpLayout *l = pe->layout;
	const ut8 *base = l->bytes + pe->resource;
	const ut8 *dir = base + pos;
	size_t count = rz_read_le16(dir + 12) + rz_read_le16(dir + 14);
	if (!layout_range(pe->length, (ut64)pos + 16, count * 8)) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		if (++pe->visits > 65536) {
			l->error = "layout_budget_exceeded";
			return false;
		}
		const ut8 *entry = dir + 16 + i * 8;
		pe->path[depth] = rz_read_le32(entry);
		if (!resource_name(pe, pe->path[depth], false)) {
			return false;
		}
		ut32 link = rz_read_le32(entry + 4);
		if (link & 0x80000000u) {
			if (!resources(pe, link & 0x7fffffff, depth + 1)) {
				return false;
			}
			continue;
		}
		if (!layout_range(pe->length, link, 16)) {
			return false;
		}
		const ut8 *data = base + link;
		ut32 rva = rz_read_le32(data);
		ut32 size = rz_read_le32(data + 4);
		ut64 off;
		if (!rz_mcp_pe_locate(pe, rva, size, &off, NULL)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "resource", off, size)) {
			pj_kn(l->j, "rva", rva);
			pj_kn(l->j, "code_page", rz_read_le32(data + 8));
			pj_kn(l->j, "descriptor_offset", pe->resource + link);
			pj_ka(l->j, "path");
			for (unsigned k = 0; k <= depth; k++) {
				if (!resource_name(pe, pe->path[k], true)) {
					return false;
				}
			}
			pj_end(l->j);
			pj_end(l->j);
		}
	}
	return true;
}

/** CodeView paths are untrusted metadata, never a request to open an external PDB. */
static bool debug_directory(RzMcpPe *pe, ut64 off, ut32 size) {
	RzMcpLayout *l = pe->layout;
	if (size % 28) {
		return false;
	}
	for (ut64 i = 0; i < size && !l->error; i += 28) {
		const ut8 *entry = l->bytes + off + i;
		ut32 type = rz_read_le32(entry + 12);
		ut32 length = rz_read_le32(entry + 16);
		ut32 raw = rz_read_le32(entry + 24);
		if (!layout_range(l->size, raw, length)) {
			return false;
		}
		const ut8 *data = l->bytes + raw;
		const char *name = NULL;
		if (type == 2 && length >= 4 && !memcmp(data, "RSDS", 4)) {
			if (length < 25 || !(name = rz_mcp_layout_string(data + 24, length - 24))) {
				return false;
			}
		}
		if (rz_mcp_layout_row(l, "debug", raw, length)) {
			pj_kn(l->j, "type", type);
			pj_kn(l->j, "descriptor_offset", off + i);
			pj_kn(l->j, "rva", rz_read_le32(entry + 20));
			if (name) {
				char guid[33];
				rz_hex_bin2str(data + 4, 16, guid);
				pj_ks(l->j, "signature", "RSDS");
				pj_ks(l->j, "guid_bytes", guid);
				pj_kn(l->j, "age", rz_read_le32(data + 20));
				pj_ks(l->j, "pdb", name);
			}
			pj_end(l->j);
		}
	}
	return !l->error;
}

static bool imports(RzMcpPe *pe, ut64 off, ut32 size) {
	RzMcpLayout *l = pe->layout;
	for (ut64 i = 0; i + 20 <= size; i += 20) {
		const ut8 *entry = l->bytes + off + i;
		ut32 rva = rz_read_le32(entry + 12);
		if (!rva) {
			return !memcmp(entry, (ut8[20]){ 0 }, 20);
		}
		ut64 name, remaining;
		if (!rz_mcp_pe_locate(pe, rva, 1, &name, &remaining) ||
			!rz_mcp_layout_dependency(l, off + i, 20, rz_mcp_layout_string(l->bytes + name, remaining), "import_descriptor")) {
			return false;
		}
	}
	return false;
}

RZ_IPI bool rz_mcp_layout_pe(RzMcpLayout *l) {
	if (l->size < 64) {
		return false;
	}
	ut64 pos = rz_read_le32(l->bytes + 60);
	if (!layout_range(l->size, pos, 24) || memcmp(l->bytes + pos, "PE\0\0", 4)) {
		return false;
	}
	const ut8 *coff = l->bytes + pos + 4;
	ut16 count = rz_read_le16(coff + 2);
	ut16 length = rz_read_le16(coff + 16);
	if (count > 256 || length < 96 || !layout_range(l->size, pos + 24, length + count * 40)) {
		return false;
	}
	const ut8 *opt = coff + 20;
	ut16 magic = rz_read_le16(opt);
	size_t dirs = magic == 0x20b ? 112 : 96;
	if ((magic != 0x10b && magic != 0x20b) || length < dirs) {
		return false;
	}
	ut32 n = rz_read_le32(opt + dirs - 4);
	RzMcpPe pe = { .layout = l, .sections = opt + length, .count = count, .headers = rz_read_le32(opt + 60) };
	if (pe.headers > l->size || n > (length - dirs) / 8) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		const ut8 *s = pe.sections + i * 40;
		ut32 size = rz_read_le32(s + 16);
		char name[9] = { 0 };
		memcpy(name, s, 8);
		if (!rz_mcp_layout_language_section(l, name, rz_read_le32(s + 20), size)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "section", rz_read_le32(s + 20), size)) {
			if (rz_str_is_utf8(name)) {
				pj_ks(l->j, "name", name);
			}
			pj_kn(l->j, "rva", rz_read_le32(s + 12));
			pj_kn(l->j, "virtual_size", rz_read_le32(s + 8));
			pj_kn(l->j, "characteristics", rz_read_le32(s + 36));
			pj_end(l->j);
		}
	}
	if (l->category && !strncmp(l->category, "dotnet_", 7)) {
		const ut8 *dir = n > 14 ? opt + dirs + 14 * 8 : NULL;
		ut32 rva = dir ? rz_read_le32(dir) : 0;
		ut32 size = dir ? rz_read_le32(dir + 4) : 0;
		if (!rva && !size) {
			l->unsupported = "clr_directory_absent";
			return true;
		}
		ut64 off;
		return rva && rz_mcp_pe_locate(&pe, rva, size, &off, NULL) && rz_mcp_layout_dotnet(l, &pe, off, size);
	}
	const unsigned indexes[] = { 1, 2, 6 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(indexes); i++) {
		unsigned index = indexes[i];
		if (index >= n) {
			continue;
		}
		const ut8 *dir = opt + dirs + index * 8;
		ut32 rva = rz_read_le32(dir);
		ut32 size = rz_read_le32(dir + 4);
		if (!rva && !size) {
			continue;
		}
		ut64 off;
		if (!rva || !size || !rz_mcp_pe_locate(&pe, rva, size, &off, NULL)) {
			return false;
		}
		if (index == 2) {
			pe.resource = off;
			pe.length = size;
			if (!resources(&pe, 0, 0)) {
				return false;
			}
		} else if (index == 1 ? !imports(&pe, off, size) : !debug_directory(&pe, off, size)) {
			return false;
		}
	}
	return !l->error;
}
