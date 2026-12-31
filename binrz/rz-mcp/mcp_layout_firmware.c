// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"
#include <rz_util/rz_hex.h>

typedef struct {
	ut64 address, length, offset, end;
	size_t first, count;
} Run;

typedef struct {
	RzMcpLayout *layout;
	RzVector runs;
	ut64 base;
	size_t records, data_count;
	unsigned width;
	bool entry, counted, done, segmented;
} Firmware;

static int by_address(const void *a, const void *b, void *user) {
	const Run *left = a, *right = b;
	return (left->address > right->address) - (left->address < right->address);
}

/** Keep physical provenance: join only consecutive data records with contiguous addresses. */
static bool data_run(Firmware *fw, ut64 address, size_t length, size_t offset, size_t end) {
	if (!length || !layout_range(1ULL << 32, address, length)) {
		return false;
	}
	Run *last = rz_vector_tail(&fw->runs);
	if (last && last->first + last->count == fw->records && address == last->address + last->length) {
		last->length += length;
		last->end = end;
		last->count++;
	} else {
		Run run = { address, length, offset, end, fw->records, 1 };
		if (!rz_vector_push(&fw->runs, &run)) {
			return false;
		}
	}
	fw->data_count++;
	return true;
}

static bool record(Firmware *fw, size_t offset, size_t end, unsigned type, const char *role, ut64 address, size_t length) {
	RzMcpLayout *l = fw->layout;
	if (rz_mcp_layout_row(l, "record", offset, end - offset)) {
		pj_kn(l->j, "index", fw->records);
		pj_kn(l->j, "type", type);
		pj_ks(l->j, "role", role);
		if (!strcmp(role, "count")) {
			pj_kn(l->j, "data_record_count", address);
		} else if (strcmp(role, "end") && strcmp(role, "header")) {
			pj_kn(l->j, "address", address);
		}
		pj_kn(l->j, "payload_size", length);
		pj_end(l->j);
	}
	fw->records++;
	return !l->error;
}

static bool intel(Firmware *fw, const ut8 *p, size_t n, size_t offset, size_t end) {
	if (n < 5 || n != p[0] + 5U) {
		return false;
	}
	ut64 address = rz_read_be16(p + 1);
	unsigned type = p[3];
	const char *role;
	if (type && address) {
		return false;
	}
	switch (type) {
	case 0:
		role = "data";
		address += fw->base;
		if ((fw->segmented && address - fw->base + p[0] > 65536) || !data_run(fw, address, p[0], offset, end)) {
			return false;
		}
		break;
	case 1:
		if (p[0]) {
			return false;
		}
		role = "end";
		fw->done = true;
		break;
	case 2:
	case 4:
		if (p[0] != 2) {
			return false;
		}
		role = "base";
		fw->segmented = type == 2;
		fw->base = address = (ut64)rz_read_be16(p + 4) << (fw->segmented ? 4 : 16);
		break;
	case 3:
	case 5:
		if (p[0] != 4 || fw->entry) {
			return false;
		}
		role = "entry";
		fw->entry = true;
		address = type == 3 ? (ut32)rz_read_be16(p + 4) * 16 + rz_read_be16(p + 6) : rz_read_be32(p + 4);
		break;
	default:
		return false;
	}
	return record(fw, offset, end, type, role, address, p[0]);
}

static bool motorola(Firmware *fw, const ut8 *p, size_t n, size_t offset, size_t end, unsigned type) {
	static const unsigned widths[] = { 2, 2, 3, 4, 0, 2, 3, 4, 3, 2 };
	if (type >= RZ_ARRAY_SIZE(widths) || !widths[type] || n < widths[type] + 2 || n != p[0] + 1U) {
		return false;
	}
	unsigned width = widths[type];
	size_t length = n - width - 2;
	ut64 address = 0;
	for (unsigned i = 1; i <= width; i++) {
		address = address * 256 + p[i];
	}
	const char *role;
	if (!type) {
		if (fw->records || address) {
			return false;
		}
		role = "header";
	} else if (type <= 3) {
		if (fw->counted || (fw->width && fw->width != width) ||
			!layout_range(1ULL << (8 * width), address, length) ||
			!data_run(fw, address, length, offset, end)) {
			return false;
		}
		fw->width = width;
		role = "data";
	} else if (type <= 6) {
		if (length || fw->counted || address != fw->data_count) {
			return false;
		}
		fw->counted = true;
		role = "count";
	} else {
		if (length || fw->width != width) {
			return false;
		}
		fw->done = true;
		role = "entry";
	}
	return record(fw, offset, end, type, role, address, length);
}

/** Validate length and checksum on every line, including records outside the selected page. */
static bool parse(Firmware *fw, bool ihex) {
	const RzMcpLayout *l = fw->layout;
	const ut8 *b = l->bytes;
	size_t pos = 0;
	while (pos < l->size) {
		size_t start = pos;
		if (fw->done || b[pos++] != (ihex ? ':' : 'S') || pos >= l->size) {
			return false;
		}
		unsigned type = ihex ? 0 : b[pos++] - '0';
		ut8 decoded[260] = { 0 };
		size_t n = 0;
		ut8 sum = 0;
		while (pos < l->size && b[pos] != '\n' && b[pos] != '\r') {
			if (n == sizeof(decoded) || l->size - pos < 2 || rz_hex_to_byte(decoded + n, b[pos]) ||
				rz_hex_to_byte(decoded + n, b[pos + 1])) {
				return false;
			}
			sum += decoded[n++];
			pos += 2;
		}
		if (sum != (ihex ? 0 : 255) || !(ihex ? intel(fw, decoded, n, start, pos) : motorola(fw, decoded, n, start, pos, type))) {
			return false;
		}
		if (pos < l->size && b[pos] == '\r') {
			pos++;
		}
		if (pos < l->size && b[pos] == '\n') {
			pos++;
		}
	}
	return fw->done && fw->data_count;
}

/** Never materialize holes, infer an architecture or apply a last-writer-wins policy. */
RZ_IPI bool rz_mcp_layout_firmware(RzMcpLayout *l, bool ihex) {
	Firmware fw = { .layout = l };
	rz_vector_init(&fw.runs, sizeof(Run), NULL, NULL);
	bool ok = parse(&fw, ihex);
	if (ok) {
		rz_vector_sort(&fw.runs, by_address, false, NULL);
		ut64 previous = 0;
		Run *run;
		rz_vector_foreach (&fw.runs, run) {
			if (previous > run->address) {
				l->error = "overlapping_firmware_segments";
				break;
			}
			if (rz_mcp_layout_row(l, "segment", run->offset, run->end - run->offset)) {
				pj_kn(l->j, "address", run->address);
				pj_kn(l->j, "memory_size", run->length);
				pj_kn(l->j, "first_record", run->first);
				pj_kn(l->j, "record_count", run->count);
				pj_end(l->j);
			}
			if (l->error) {
				break;
			}
			previous = run->address + run->length;
		}
	}
	rz_vector_fini(&fw.runs);
	return ok && !l->error;
}
