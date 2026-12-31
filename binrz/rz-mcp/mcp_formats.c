// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"
#include <rz_endian.h>
#include <rz_util/rz_buf.h>

static bool table_fits(ut64 size, ut64 offset, ut64 count, ut64 stride, ut64 minimum) {
	return !count || (offset && offset <= size && stride >= minimum && count <= (size - offset) / stride);
}

static bool elf_layout(const ut8 *header, ut64 size) {
	bool wide = header[4] == 2;
	bool be = header[5] == 2;
	if ((header[4] != 1 && !wide) || (header[5] != 1 && !be) || size < (wide ? 64 : 52)) {
		return false;
	}
	ut64 ph = wide ? rz_read_ble64(header + 32, be) : rz_read_ble32(header + 28, be);
	ut64 sh = wide ? rz_read_ble64(header + 40, be) : rz_read_ble32(header + 32, be);
	const ut8 *fields = header + (wide ? 52 : 40);
	ut16 phnum = rz_read_ble16(fields + 4, be);
	ut16 shnum = rz_read_ble16(fields + 8, be);
	// Extended numbering is stored in section zero; leave its interpretation to the loader.
	return rz_read_ble16(fields, be) == (wide ? 64 : 52) &&
		table_fits(size, ph, phnum == UT16_MAX ? 1 : phnum, rz_read_ble16(fields + 2, be), wide ? 56 : 32) &&
		table_fits(size, sh, sh && !shnum ? 1 : shnum, rz_read_ble16(fields + 6, be), wide ? 64 : 40);
}

static const char *mach_layout(RzBuffer *buf, const ut8 *header, ut64 size, bool be, bool wide) {
	ut64 pos = wide ? 32 : 28;
	ut32 commands = rz_read_ble32(header + 16, be);
	ut32 bytes = rz_read_ble32(header + 20, be);
	if (size < pos || bytes > size - pos || commands > bytes / 8) {
		return "invalid_mach_commands";
	}
	if (commands > 65536) {
		return "layout_budget_exceeded";
	}
	ut64 end = pos + bytes;
	for (ut32 i = 0; i < commands; i++) {
		ut8 cmd[8];
		if (end - pos < 8 || rz_buf_read_at(buf, pos, cmd, 8) != 8) {
			return "invalid_mach_commands";
		}
		ut32 length = rz_read_ble32(cmd + 4, be);
		if (length < 8 || length > end - pos) {
			return "invalid_mach_commands";
		}
		pos += length;
	}
	return pos == end ? NULL : "invalid_mach_commands";
}

/** Some loaders salvage partial files. Do not commit such a candidate as a complete image. */
RZ_IPI const char *rz_mcp_check_image(RzBuffer *buf, ut64 size) {
	ut8 header[112] = { 0 };
	st64 count = RZ_MIN(size, sizeof(header));
	if (!buf || (count && rz_buf_read_at(buf, 0, header, count) != count)) {
		return "target_unavailable";
	}
	if (count < 4) {
		return NULL;
	}
	if (!memcmp(header, "\0asm", 4)) {
		if (count < 8 || rz_read_le32(header + 4) != 1) {
			return count < 8 ? "invalid_wasm_header" : "unsupported_wasm_version";
		}
		return rz_mcp_wasm_layout(buf, size);
	}
	if (!memcmp(header, "\x7f" "ELF", 4)) {
		return elf_layout(header, size) ? NULL : "invalid_elf_header";
	}
	if (!memcmp(header, "dex\n", 4)) {
		bool be = rz_read_le32(header + 40) == 0x78563412;
		ut32 declared = rz_read_ble32(header + 32, be);
		ut32 length = rz_read_ble32(header + 36, be);
		if (count < 112 || length < 112 || declared < length || declared > size ||
			rz_read_ble32(header + 40, be) != 0x12345678) {
			return "invalid_dex_header";
		}
	}
	ut32 magic = rz_read_le32(header);
	if (magic == 0xfeedface || magic == 0xfeedfacf || magic == 0xcefaedfe || magic == 0xcffaedfe) {
		return mach_layout(buf, header, size, magic == 0xcefaedfe || magic == 0xcffaedfe,
			magic == 0xfeedfacf || magic == 0xcffaedfe);
	}
	return NULL;
}
