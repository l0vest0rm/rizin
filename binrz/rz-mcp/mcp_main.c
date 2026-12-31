// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"
#include <rz_util/rz_sys.h>

/** Private pipe framing: protocol version, direction, child PID and exact payload length. */
RZ_IPI void rz_mcp_header(char *header, char type, unsigned pid, size_t bytes) {
	snprintf(header, MCP_HEADER_SIZE + 1, "RZM1 %c %08x %08x:", type, pid, (unsigned)bytes);
}

/** Decode a fixed-size header without reading into a possibly incomplete payload.
 * Zero is never a valid JSON payload length. */
RZ_IPI size_t rz_mcp_frame_payload(const char *header, char type, unsigned pid) {
	size_t bytes = 0;
	for (size_t i = MCP_HEADER_SIZE - 9; i < MCP_HEADER_SIZE - 1; i++) {
		char ch = header[i];
		if (ch >= '0' && ch <= '9') {
			bytes = bytes * 16 + (ch - '0');
		} else if (ch >= 'a' && ch <= 'f') {
			bytes = bytes * 16 + (ch - 'a' + 10);
		} else {
			return 0;
		}
	}
	if (!bytes || bytes > (type == 'Q' ? REQUEST_MAX : RESULT_MAX)) {
		return 0;
	}
	char expected[MCP_HEADER_SIZE + 1];
	rz_mcp_header(expected, type, pid, bytes);
	return memcmp(header, expected, MCP_HEADER_SIZE) ? 0 : bytes;
}

/** Bound JSON allocation and nesting before materializing the object tree. */
static const char *bounded_json(const char *text, size_t limit, const char *invalid, const char *budget, size_t *used) {
	size_t depth = 0, entries = 0;
	bool quoted = false;
	for (const char *p = text; *p; p++) {
		if (*p == '"') {
			quoted = !quoted;
		} else if (quoted) {
			if (*p == '\\') {
				if (!p[1] || !strncmp(p + 1, "u0000", 5)) {
					return invalid;
				}
				p++;
			}
		} else if (*p == '[' || *p == '{' || *p == ',') {
			if (++entries > limit || (*p != ',' && ++depth > 64)) {
				return budget;
			}
		} else if (*p == ']' || *p == '}') {
			if (!depth) {
				return invalid;
			}
			depth--;
		}
	}
	if (!rz_json_validate_single(text)) {
		return invalid;
	}
	if (used) {
		*used += entries;
	}
	return NULL;
}

/** Keep document-specific errors independent of the transport. */
RZ_IPI const char *rz_mcp_bounded_json(const char *text, size_t limit, const char *invalid, const char *budget) {
	return bounded_json(text, limit, invalid, budget, NULL);
}

/** Charge only complete items. Reserve room for the parent, separators and a recovery block. */
RZ_IPI bool rz_mcp_batch_json(const char *text, size_t *used) {
	const size_t limit = MCP_REPLY_ENTRIES - 1024;
	return *used < limit && rz_str_is_utf8(text) && !bounded_json(text, limit - *used, "invalid", "budget", used);
}

/** Wire messages use C strings; reject embedded NULs and bound nodes before parsing. */
RZ_IPI bool rz_mcp_wire_json(const char *text, size_t limit) {
	return rz_str_is_utf8(text) && !rz_mcp_bounded_json(text, limit, "invalid", "budget");
}

static int compare_keys(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/** Check decoded keys, including escape aliases. Do not alter member order or array multiplicity. */
RZ_IPI bool rz_mcp_unique_json(const RzJson *node) {
	if (!node || (node->type != RZ_JSON_ARRAY && node->type != RZ_JSON_OBJECT)) {
		return !!node;
	}
	if (node->type == RZ_JSON_OBJECT && node->children.count > 1) {
		const char *local[24];
		size_t count = node->children.count;
		const char **keys = count <= RZ_ARRAY_SIZE(local) ? local : RZ_NEWS(const char *, count);
		if (!keys) {
			return false;
		}
		size_t n = 0;
		for (const RzJson *item = node->children.first; item; item = item->next) {
			keys[n++] = item->key;
		}
		qsort(keys, n, sizeof(*keys), compare_keys);
		bool unique = true;
		for (size_t i = 1; i < n; i++) {
			if (!strcmp(keys[i - 1], keys[i])) {
				unique = false;
				break;
			}
		}
		if (keys != local) {
			free(keys);
		}
		if (!unique) {
			return false;
		}
	}
	for (const RzJson *v = node->children.first; v; v = v->next) {
		if (!rz_mcp_unique_json(v)) {
			return false;
		}
	}
	return true;
}

/** Validate one complete pipe record, not a valid prefix of a JSON stream. */
RZ_IPI bool rz_mcp_check_frame(char *frame, size_t size, char type, unsigned pid) {
	// A progress frame can carry the entry block: each instruction adds four structural markers.
	size_t limit = type == 'Q' ? MCP_REQUEST_ENTRIES : type == 'P' ? 256 + 4 * MCP_FALLBACK_OPS : 256;
	return size > MCP_HEADER_SIZE && rz_mcp_frame_payload(frame, type, pid) == size - MCP_HEADER_SIZE &&
		!memchr(frame, 0, size) && rz_mcp_wire_json(frame + MCP_HEADER_SIZE, limit);
}

int rz_mcp_worker_main(void) {
	RzMcp mcp = { 0 };
	char *line = malloc(REQUEST_MAX + MCP_HEADER_SIZE + 2);
	if (!line) {
		return 1;
	}
	while (fgets(line, REQUEST_MAX + MCP_HEADER_SIZE + 2, stdin)) {
		size_t length = strlen(line);
		if (!length || line[length - 1] != '\n') {
			break;
		}
		line[--length] = 0;
		if (!rz_mcp_check_frame(line, length, 'Q', rz_sys_getpid())) {
			break;
		}
		rz_mcp_handle(&mcp, line + MCP_HEADER_SIZE);
	}
	free(line);
	rz_mcp_session_fini(&mcp);
	return 0;
}
