// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"
#include "../../librz/bin/format/mach0/mach0_defines.h"

#define FAT64_BE 0xcafebabfu
#define FAT64_LE 0xbfbafecau

static void fixed_name(PJ *j, const ut8 *p) {
	char name[17] = { 0 };
	memcpy(name, p, 16);
	if (rz_str_is_utf8(name)) {
		pj_ks(j, "name", name);
	}
}

static bool segment(RzMcpLayout *l, const ut8 *cmd, ut32 length, bool be, bool wide) {
	size_t header = wide ? 72 : 56;
	size_t stride = wide ? 80 : 68;
	if (length < header) {
		return false;
	}
	ut32 count = rz_read_ble32(cmd + header - 8, be);
	if (count > (length - header) / stride) {
		return false;
	}
	ut64 fileoff = wide ? rz_read_ble64(cmd + 40, be) : rz_read_ble32(cmd + 32, be);
	ut64 size = wide ? rz_read_ble64(cmd + 48, be) : rz_read_ble32(cmd + 36, be);
	PJ *j = l->j;
	if (rz_mcp_layout_row(l, "segment", fileoff, size)) {
		fixed_name(j, cmd + 8);
		pj_kn(j, "va", rz_read_ble(cmd + 24, be, wide ? 64 : 32));
		pj_kn(j, "virtual_size", wide ? rz_read_ble64(cmd + 32, be) : rz_read_ble32(cmd + 28, be));
		pj_kn(j, "protection", rz_read_ble32(cmd + header - 12, be));
		pj_end(j);
	}
	for (ut32 i = 0; i < count && !l->error; i++) {
		const ut8 *s = cmd + header + i * stride;
		ut32 type = rz_read_ble32(s + (wide ? 64 : 56), be) & 255;
		bool zero = type == S_ZEROFILL || type == S_GB_ZEROFILL || type == S_THREAD_LOCAL_ZEROFILL;
		ut64 start = rz_read_ble32(s + (wide ? 48 : 40), be);
		ut64 len = wide ? rz_read_ble64(s + 40, be) : rz_read_ble32(s + 36, be);
		char name[17] = { 0 };
		memcpy(name, s, 16);
		if (!zero && (!rz_mcp_layout_language_section(l, name, start, len) || !rz_mcp_swift_section(l, name, rz_read_ble(s + 32, be, wide ? 64 : 32), start, len))) {
			return false;
		}
		if (rz_mcp_layout_row(l, "section", zero ? 0 : start, zero ? 0 : len)) {
			fixed_name(j, s);
			pj_kn(j, "va", rz_read_ble(s + 32, be, wide ? 64 : 32));
			pj_kn(j, "virtual_size", len);
			pj_kb(j, "zero_fill", zero);
			pj_end(j);
		}
	}
	return !l->error;
}

static const char *dylib(ut32 type) {
	switch (type) {
	case LC_LOAD_DYLIB: return "LC_LOAD_DYLIB";
	case LC_LOAD_WEAK_DYLIB: return "LC_LOAD_WEAK_DYLIB";
	case LC_REEXPORT_DYLIB: return "LC_REEXPORT_DYLIB";
	case LC_LAZY_LOAD_DYLIB: return "LC_LAZY_LOAD_DYLIB";
	case LC_LOAD_UPWARD_DYLIB: return "LC_LOAD_UPWARD_DYLIB";
	default: return NULL;
	}
}

static bool slice(RzMcpLayout *l, ut32 cpu) {
	const ut8 *p = l->bytes + l->base;
	if (l->size < 28) {
		return false;
	}
	ut32 magic = rz_read_be32(p);
	bool be = magic == MH_MAGIC || magic == MH_MAGIC_64;
	bool wide = magic == MH_MAGIC_64 || magic == MH_CIGAM_64;
	if (!be && magic != MH_CIGAM && magic != MH_CIGAM_64) {
		return false;
	}
	ut32 actual = rz_read_ble32(p + 4, be);
	ut32 count = rz_read_ble32(p + 16, be);
	ut32 bytes = rz_read_ble32(p + 20, be);
	ut64 pos = wide ? 32 : 28;
	if ((cpu && cpu != actual) || !layout_range(l->size, pos, bytes) || count > bytes / 8) {
		return false;
	}
	PJ *j = l->j;
	if (rz_mcp_layout_row(l, "slice", 0, l->size)) {
		pj_kn(j, "cpu_type", actual);
		pj_kn(j, "cpu_subtype", rz_read_ble32(p + 8, be));
		pj_kn(j, "bits", wide ? 64 : 32);
		pj_kn(j, "commands", count);
		pj_ks(j, "endian", be ? "big" : "little");
		pj_end(j);
	}
	ut64 end = pos + bytes;
	for (ut32 i = 0; i < count && !l->error; i++) {
		if (!layout_range(end, pos, 8)) {
			return false;
		}
		const ut8 *cmd = p + pos;
		ut32 type = rz_read_ble32(cmd, be);
		ut32 size = rz_read_ble32(cmd + 4, be);
		if (size < 8 || size > end - pos ||
			(type == LC_MAIN && (size < 24 || rz_read_ble64(cmd + 8, be) >= l->size))) {
			return false;
		}
		const char *source = dylib(type);
		const char *name = NULL;
		if (source || type == LC_ID_DYLIB || type == LC_RPATH || type == LC_LOAD_DYLINKER) {
			ut32 min = source || type == LC_ID_DYLIB ? 24 : 12;
			if (size < min) {
				return false;
			}
			ut32 off = rz_read_ble32(cmd + 8, be);
			if (off < min || off >= size || !(name = rz_mcp_layout_string(cmd + off, size - off))) {
				return false;
			}
		}
		if (rz_mcp_layout_row(l, "command", pos, size)) {
			pj_kn(j, "index", i);
			pj_kn(j, "type", type);
			if (name) {
				pj_ks(j, "name", name);
			}
			if (type == LC_MAIN) {
				pj_kn(j, "entry_offset", rz_read_ble64(cmd + 8, be));
			}
			pj_end(j);
		}
		if (source && !rz_mcp_layout_dependency(l, pos, size, name, source)) {
			return false;
		}
		if ((type == LC_SEGMENT || type == LC_SEGMENT_64) && !segment(l, cmd, size, be, type == LC_SEGMENT_64)) {
			return false;
		}
		pos += size;
	}
	return pos == end && !l->error && rz_mcp_swift_finish(l, be, rz_read_ble32(p + 12, be) == MH_OBJECT);
}

/** Inspect every architecture without loading a second RzCore or changing the active slice. */
RZ_IPI bool rz_mcp_layout_mach(RzMcpLayout *l) {
	ut32 magic = l->size >= 4 ? rz_read_be32(l->bytes) : 0;
	bool be = magic == FAT_MAGIC || magic == FAT64_BE;
	bool wide = magic == FAT64_BE || magic == FAT64_LE;
	l->slice = 0;
	if (!be && magic != FAT_CIGAM && magic != FAT64_LE) {
		if (magic != MH_MAGIC && magic != MH_MAGIC_64 && magic != MH_CIGAM && magic != MH_CIGAM_64) {
			l->error = "unsupported_document_format";
			return false;
		}
		return slice(l, 0);
	}
	if (l->size < 8) {
		return false;
	}
	ut32 count = rz_read_ble32(l->bytes + 4, be);
	size_t stride = wide ? 32 : 20;
	ut64 size = l->size;
	if (!count || count > 128 || count > (size - 8) / stride) {
		return false;
	}
	ut64 starts[128], ends[128];
	for (ut32 i = 0; i < count; i++) {
		const ut8 *arch = l->bytes + 8 + i * stride;
		ut32 align = rz_read_ble32(arch + (wide ? 24 : 16), be);
		l->slice = i;
		l->base = rz_read_ble(arch + 8, be, wide ? 64 : 32);
		l->size = rz_read_ble(arch + (wide ? 16 : 12), be, wide ? 64 : 32);
		if (l->base < 8 + count * stride || align > 31 || l->base % (1ULL << align) ||
			!layout_range(size, l->base, l->size)) {
			return false;
		}
		starts[i] = l->base;
		ends[i] = l->base + l->size;
		for (ut32 k = 0; k < i; k++) {
			if (starts[k] < ends[i] && starts[i] < ends[k]) {
				return false;
			}
		}
		if (!slice(l, rz_read_ble32(arch, be))) {
			return false;
		}
	}
	return true;
}
