// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_pdb.h"
#include "../../librz/bin/pdb/symbol_enum.h"

#define PDB_MAX_BYTES (32 * 1024 * 1024)

static bool matches_pe(const RzPdb *pdb, const char *expected) {
	const RzPdbGuid *g = &pdb->s_pdb->hdr.unique_id;
	const ut8 *d = g->data4;
	char key[41];
	rz_strf(key, "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
		g->data1, g->data2, g->data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], pdb->s_pdb->hdr.age);
	return !strcmp(expected, key);
}

/** Distinguish an unavailable stream from invalid bytes and an incomplete decode. */
static RzMcpDebugResult pdb_result(const char *reason, size_t matched, size_t shown, bool more) {
	const char *status = matched ? "ok" : "no_match";
	if (reason) {
		if (shown || !strcmp(reason, "pdb_page_budget") || !strcmp(reason, "pdb_type_budget") || !strcmp(reason, "pdb_types_incomplete") ||
			!strcmp(reason, "pdb_c13_incomplete") || !strcmp(reason, "pdb_procedures_incomplete")) {
			status = "partial";
		} else if (!strcmp(reason, "pe_codeview_unavailable") || !strcmp(reason, "pdb_tpi_unavailable") ||
			!strcmp(reason, "pdb_c13_unavailable") || !strcmp(reason, "pdb_procedures_unavailable")) {
			status = "unavailable";
		} else {
			status = "failed";
		}
	}
	return (RzMcpDebugResult){ status, reason, more };
}

/** Hash and parse the same snapshot. A GUID/age match alone cannot bind two pages. */
static RzPdb *snapshot(PJ *j, RzCore *core, const RzJson *args, const char **reason) {
	const char *path = json_string(args, "pdb_path");
	const char *expected = json_string(args, "pdb_sha256");
	const RzJson *offset = json_get(args, "offset");
	if (offset && offset->num.u_value && !expected) {
		*reason = "pdb_digest_required";
		return NULL;
	}
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	if (!obj || !obj->info || !obj->info->guid || !obj->info->rclass || strcmp(obj->info->rclass, "pe")) {
		*reason = "pe_codeview_unavailable";
		return NULL;
	}
	if (!rz_mcp_absolute_path(path) || !rz_file_is_regular(path)) {
		*reason = "pdb_path_invalid";
		return NULL;
	}
	ut64 size = rz_file_size(path);
	if (size < 56 || size > PDB_MAX_BYTES) {
		*reason = "pdb_size_invalid";
		return NULL;
	}
	int n = 0;
	ut8 *data = (ut8 *)rz_file_slurp_range(path, 0, size + 1, &n);
	if (!data || n != size || memcmp(data, PDB_SIGNATURE, PDB_SIGNATURE_LEN)) {
		free(data);
		*reason = "pdb_invalid";
		return NULL;
	}
	ut32 block = rz_read_le32(data + 32);
	if (block < 512 || block > 32768 || (block & (block - 1)) || rz_read_le32(data + 44) > size) {
		free(data);
		*reason = "pdb_invalid";
		return NULL;
	}
	char *hash = rz_hash_cfg_calculate_small_block_string(core->hash, "sha256", data, size, NULL, false);
	if (hash && expected && strcmp(hash, expected)) {
		pj_ks(j, "pdb_sha256", hash);
		free(hash);
		free(data);
		*reason = "pdb_digest_mismatch";
		return NULL;
	}
	RzBuffer *buf = hash ? rz_buf_new_with_pointers(data, size, true) : NULL;
	if (!buf) {
		free(hash);
		free(data);
		*reason = "pdb_snapshot_failed";
		return NULL;
	}
	pj_ks(j, "pdb_sha256", hash);
	free(hash);
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	if (!pdb || !pdb->s_pdb) {
		rz_bin_pdb_free(pdb);
		*reason = "pdb_parse_failed";
		return NULL;
	}
	if (!matches_pe(pdb, obj->info->guid)) {
		rz_bin_pdb_free(pdb);
		*reason = "pdb_identity_mismatch";
		return NULL;
	}
	pj_ks(j, "guid_age", obj->info->guid);
	return pdb;
}

static bool aggregate(PJ *j, RzPdbTpiStream *stream, RzPdbTpiType *t, const char *name) {
	pj_o(j);
	pj_ks(j, "name", name);
	pj_ks(j, "basis", "declared");
	pj_ks(j, "source", "PDB");
	pj_kn(j, "type_index", t->index);
	pj_ks(j, "kind", t->kind == TpiKind_UNION ? "union" : (t->leaf == 0x1505 || t->leaf == 0x1609 || t->leaf == 0x1005 ? "struct" : "class"));
	ut64 size = rz_bin_pdb_get_type_val(t);
	if (size && size <= UT64_MAX / 8) {
		pj_kn(j, "size_bits", size * 8);
	}
	pj_ka(j, "members");
	RzPVector *members = rz_bin_pdb_get_type_members(stream, t);
	bool partial = !members;
	if (members) {
		void **it;
		rz_pvector_foreach (members, it) {
			RzPdbTpiType *field = *it;
			if (!pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_DEBUG_PAGE_BYTES) {
				partial = true;
				break;
			}
			if (!field || field->kind != TpiKind_MEMBER || !field->data) {
				partial = true;
				continue;
			}
			ut32 index = rz_bin_pdb_member_type_index(field);
			const char *key = rz_bin_pdb_get_type_name(field);
			pj_o(j);
			pj_ks(j, "name", key ? key : "");
			pj_kn(j, "offset_bytes", rz_bin_pdb_get_type_val(field));
			pj_kn(j, "type_index", index);
			partial |= !rz_mcp_pdb_reference(j, stream, "type", index);
			pj_end(j);
		}
	}
	pj_end(j);
	pj_kb(j, "incomplete", partial);
	pj_end(j);
	return partial;
}

/** Read TPI aggregate definitions without importing them into the session type DB. */
RZ_IPI RzMcpDebugResult rz_mcp_pdb_types(PJ *j, RzCore *core, const RzJson *args, const char *filter, size_t start, size_t limit) {
	const char *reason = NULL;
	RzPdb *pdb = snapshot(j, core, args, &reason);
	RzPdbTpiStream *stream = pdb ? pdb->s_tpi : NULL;
	size_t total = 0, shown = 0;
	bool partial = false, full = false;
	pj_ks(j, "scope", "PDB");
	pj_ka(j, "declarations");
	if (stream) {
		ut32 begin = stream->header.TypeIndexBegin, end = stream->header.TypeIndexEnd;
		if (end <= begin || begin < 0x1000) {
			reason = "pdb_tpi_unavailable";
		}
		for (ut32 i = begin; !reason && i < end; i++) {
			if (i - begin >= 65536) {
				reason = "pdb_type_budget";
				break;
			}
			RzPdbTpiType *t = rz_bin_pdb_get_type_by_index(stream, i);
			if (!t || !t->data) {
				partial = true;
				continue;
			}
			if ((t->kind != TpiKind_CLASS && t->kind != TpiKind_UNION) || rz_bin_pdb_type_is_fwdref(t)) {
				continue;
			}
			const char *name = rz_bin_pdb_get_type_name(t);
			if (!name || (filter && strcmp(name, filter))) {
				continue;
			}
			if (total++ < start || shown >= limit || full) {
				continue;
			}
			PJ *row = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
			bool incomplete = row && aggregate(row, stream, t, name);
			full = !row || !rz_mcp_debug_append(j, row, shown);
			pj_free(row);
			if (!full) {
				partial |= incomplete;
				shown++;
			}
		}
	} else if (!reason) {
		reason = "pdb_tpi_unavailable";
	}
	pj_end(j);
	pj_kn(j, "indexed", total);
	bool more = shown && start + shown < total;
	if (more) {
		pj_kn(j, "next_offset", start + shown);
	}
	rz_bin_pdb_free(pdb);
	if (full && !shown) {
		reason = "pdb_page_budget";
	}
	return pdb_result(reason ? reason : partial ? "pdb_types_incomplete"
						    : NULL,
		total, shown, more);
}

typedef struct {
	const ut8 *data;
	ut64 size;
} Span;

static Span bytes(RzBuffer *buf) {
	Span result = { 0 };
	if (buf) {
		result.data = rz_buf_get_whole_hot_paths(buf, &result.size);
	}
	return result;
}

static Span stream_bytes(RzPdb *pdb, ut32 index) {
	RzPdbMsfStream *s = index < rz_pvector_len(pdb->streams) ? rz_pvector_at(pdb->streams, index) : NULL;
	return bytes(s ? s->stream_data : NULL);
}

static const char *string_at(Span table, ut32 offset) {
	if (!table.data || offset >= table.size) {
		return NULL;
	}
	const char *s = (const char *)table.data + offset;
	return memchr(s, 0, RZ_MIN(4096, table.size - offset)) ? s : NULL;
}

// Resolve /names through the named stream map, not a guessed stream number.
static Span name_table(RzPdb *pdb) {
	Span info = stream_bytes(pdb, PDB_STREAM_PDB);
	Span empty = { 0 };
	if (!info.data || info.size < 40) {
		return empty;
	}
	Span keys = { info.data + 32, rz_read_le32(info.data + 28) };
	if (keys.size > info.size - 40) {
		return empty;
	}
	ut64 at = 32 + keys.size;
	ut32 count = rz_read_le32(info.data + at);
	at += 8;
	// Skip the present and deleted bit vectors preceding key/value pairs.
	for (size_t i = 0; i < 2; i++) {
		if (at + 4 > info.size) {
			return empty;
		}
		at += 4 + (ut64)rz_read_le32(info.data + at) * 4;
	}
	if (count > 65536 || at + count * 8 > info.size) {
		return empty;
	}
	for (ut32 i = 0; i < count; i++, at += 8) {
		const char *key = string_at(keys, rz_read_le32(info.data + at));
		if (!key || strcmp(key, "/names")) {
			continue;
		}
		Span names = stream_bytes(pdb, rz_read_le32(info.data + at + 4));
		if (!names.data || names.size < 12 || rz_read_le32(names.data) != 0xeffeeffe) {
			return empty;
		}
		ut32 length = rz_read_le32(names.data + 8);
		if (length <= names.size - 12) {
			return (Span){ names.data + 12, length };
		}
	}
	return empty;
}

typedef struct {
	RzMcp *mcp;
	RzPdb *pdb;
	PJ *j;
	Span names, ipi;
	ut32 module_stream;
	ut32 *ipi_offsets;
	ut32 ipi_count;
	bool ipi_checked;
	size_t start, limit, indexed, shown;
	bool partial, more, mapped, has_procedures, full;
} DebugPage;

static ut64 code_location(DebugPage *page, PDBSectionOffset where) {
	PJ *j = page->j;
	RzCore *core = page->mcp->core;
	ut64 base = rz_bin_cur_object(core->bin)->opts.baseaddr;
	ut64 rva = rz_bin_pdb_to_rva(page->pdb, &where);
	if (page->pdb->s_omap || page->pdb->s_omap_to_src || page->pdb->s_pe_original) {
		ut64 original = rz_bin_pdb_source_rva(page->pdb, &where);
		if (original != UT64_MAX) {
			pj_kn(j, "original_rva", original);
		}
		pj_ks(j, "omap_status", original == UT64_MAX ? "invalid_source" : !page->pdb->s_omap ? "missing_forward_map"
				: rva == UT64_MAX                                                    ? "unmapped"
												     : "translated");
	}
	ut64 address = 0;
	pj_ks(j, "source", "PDB");
	pj_ks(j, "basis", "declared");
	pj_kn(j, "section_index", where.section_index);
	pj_kn(j, "section_offset", where.offset);
	if (rva <= UT32_MAX && rva <= UT64_MAX - base &&
		!rz_mcp_code_address(page->mcp, base + rva, false, &address)) {
		pj_kn(j, "debug_address", rva);
		pj_kn(j, "address", address);
		return address;
	} else {
		pj_knull(j, "address");
		pj_ks(j, "mapping_reason", "pdb_rva_unresolved");
		page->mapped = false;
		page->partial = true;
	}
	return UT64_MAX;
}

static void source_row(DebugPage *page, PDBSectionOffset where, const char *file, ut32 line, ut16 column, ut64 line_offset) {
	PJ *j = page->j;
	pj_o(j);
	pj_kn(j, "module_stream", page->module_stream);
	pj_kn(j, "line_offset", line_offset);
	pj_kn(j, "sample_index", page->indexed - 1);
	ut64 address = code_location(page, where);
	if (file) {
		pj_ks(j, "file", file);
	} else {
		pj_ks(j, "reason", "pdb_filename_unavailable");
		page->partial = true;
	}
	pj_kn(j, "line", line);
	pj_kn(j, "column", column);
	page->partial |= !rz_mcp_line_owners(j, page->mcp, address, address != UT64_MAX);
	pj_end(j);
	page->shown++;
}

static bool line_blocks(DebugPage *page, Span lines, Span checksums, ut64 origin) {
	if (lines.size < 12) {
		return false;
	}
	ut32 base = rz_read_le32(lines.data);
	ut16 section = rz_read_le16(lines.data + 4);
	bool columns = rz_read_le16(lines.data + 6) & 1;
	ut32 length = rz_read_le32(lines.data + 8);
	for (ut64 at = 12; at < lines.size;) {
		if (lines.size - at < 12) {
			return false;
		}
		const ut8 *block = lines.data + at;
		ut32 file_offset = rz_read_le32(block);
		ut32 count = rz_read_le32(block + 4);
		ut32 size = rz_read_le32(block + 8);
		if (size > lines.size - at || size != 12 + (ut64)count * (columns ? 12 : 8)) {
			return false;
		}
		const char *file = NULL;
		if ((ut64)file_offset + 6 <= checksums.size) {
			const ut8 *record = checksums.data + file_offset;
			if ((ut64)file_offset + 6 + record[4] <= checksums.size) {
				file = string_at(page->names, rz_read_le32(record));
			}
		}
		for (ut32 i = 0; i < count; i++) {
			const ut8 *entry = block + 12 + i * 8;
			ut32 offset = rz_read_le32(entry);
			ut32 line = rz_read_le32(entry + 4) & 0xffffff;
			if (!line || line == 0xfeefee || line == 0xf00f00) {
				continue;
			}
			if (offset >= length || offset > UT32_MAX - base) {
				page->partial = true;
				continue;
			}
			if (page->indexed++ < page->start) {
				continue;
			}
			if (page->shown >= page->limit) {
				page->more = true;
				return true;
			}
			ut16 column = columns ? rz_read_le16(block + 12 + count * 8 + i * 4) : 0;
			// A deferred row must not change this page's ownership or mapping status.
			DebugPage candidate = *page;
			candidate.j = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
			if (candidate.j) {
				source_row(&candidate, (PDBSectionOffset){ base + offset, section }, file, line, column, origin + at + 12 + (ut64)i * 8);
			}
			page->full = !candidate.j || !rz_mcp_debug_append(page->j, candidate.j, page->shown);
			pj_free(candidate.j);
			if (page->full) {
				page->more = page->shown != 0;
				return true;
			}
			page->partial = candidate.partial;
			page->mapped = candidate.mapped;
			page->shown = candidate.shown;
		}
		at += size;
	}
	return true;
}

static bool module_lines(DebugPage *page, PDBModuleInfo *module) {
	Span stream = bytes(module->stream);
	ut64 begin = (ut64)module->symbols_size + module->line_size;
	ut64 end = begin + module->c13_line_size;
	if (!stream.data || end > stream.size) {
		return false;
	}
	Span checksums = { 0 };
	// File checksums often follow the lines that reference them.
	for (size_t pass = 0; pass < 2; pass++) {
		for (ut64 at = begin; at < end && !page->more && !page->full;) {
			if (end - at < 8) {
				return false;
			}
			ut32 kind = rz_read_le32(stream.data + at);
			Span part = { stream.data + at + 8, rz_read_le32(stream.data + at + 4) };
			if (part.size > end - at - 8) {
				return false;
			}
			if (!pass && kind == 0xf4) {
				checksums = part;
			} else if (pass && kind == 0xf2 && !line_blocks(page, part, checksums, at + 8)) {
				return false;
			}
			at += 8 + ((part.size + 3) & ~(ut64)3);
		}
	}
	return true;
}

/** Page C13 source samples in module order without opening any referenced source files. */
RZ_IPI RzMcpDebugResult rz_mcp_pdb_lines(PJ *j, RzMcp *mcp, const RzJson *args, size_t start, size_t limit) {
	const char *reason = NULL;
	RzPdb *pdb = snapshot(j, mcp->core, args, &reason);
	DebugPage page = { .mcp = mcp, .pdb = pdb, .j = j, .start = start, .limit = limit, .mapped = true };
	pj_ks(j, "source", "PDB");
	pj_ks(j, "debug_address_space", "rva");
	pj_ka(j, "lines");
	if (pdb && pdb->module_infos) {
		page.names = name_table(pdb);
		void **it;
		rz_pvector_foreach (pdb->module_infos, it) {
			PDBModuleInfo *module = *it;
			page.module_stream = module->stream_index;
			if (module->line_size) {
				page.partial = true;
			}
			if (module->c13_line_size && !module_lines(&page, module)) {
				reason = "pdb_c13_invalid";
			}
			if (page.more || page.full) {
				break;
			}
		}
	}
	pj_end(j);
	pj_kb(j, "mapped", page.shown && page.mapped);
	if (page.more) {
		pj_kn(j, "next_offset", start + page.shown);
	}
	if (page.full && !page.shown) {
		reason = "pdb_page_budget";
	}
	if (!reason && (!page.indexed || page.partial)) {
		reason = page.partial ? "pdb_c13_incomplete" : "pdb_c13_unavailable";
	}
	rz_bin_pdb_free(pdb);
	return pdb_result(reason, page.indexed, page.shown, page.more);
}

static bool symbol_record(Span symbols, ut32 at, Span *record, ut16 *kind) {
	if ((ut64)at + 4 > symbols.size) {
		return false;
	}
	record->data = symbols.data + at;
	record->size = rz_read_le16(record->data) + 2;
	*kind = rz_read_le16(record->data + 2);
	return record->size >= 4 && at + record->size <= symbols.size;
}

/** Stream 4 is the independent item-ID namespace. Index only complete, bounded V80 records. */
static bool index_ipi(DebugPage *page) {
	if (page->ipi_checked) {
		return page->ipi_offsets != NULL;
	}
	page->ipi_checked = true;
	Span data = stream_bytes(page->pdb, 4);
	if (!data.data || data.size < 56 || rz_read_le32(data.data) != V80 ||
		rz_read_le32(data.data + 8) != 0x1000) {
		return false;
	}
	ut32 at = rz_read_le32(data.data + 4);
	ut32 end = rz_read_le32(data.data + 12);
	ut32 length = rz_read_le32(data.data + 16);
	if (at < 56 || at > data.size || length > data.size - at ||
		end <= 0x1000 || end - 0x1000 > 65536 || end - 0x1000 > length / 4) {
		return false;
	}
	data.size = at + length;
	ut32 *offsets = RZ_NEWS(ut32, end - 0x1000);
	if (!offsets) {
		return false;
	}
	for (ut32 i = 0; i < end - 0x1000; i++) {
		Span record;
		ut16 kind;
		if (!symbol_record(data, at, &record, &kind)) {
			free(offsets);
			return false;
		}
		offsets[i] = at;
		at += record.size;
	}
	if (at != data.size) {
		free(offsets);
		return false;
	}
	page->ipi = data;
	page->ipi_offsets = offsets;
	page->ipi_count = end - 0x1000;
	return true;
}

/** Resolve LF_FUNC_ID or LF_MFUNC_ID to its TPI signature. Never interpret an unresolved IPI ID as TPI. */
static ut32 function_id(DebugPage *page, ut32 id) {
	PJ *j = page->j;
	pj_kn(j, "ipi_index", id);
	ut32 index = id & 0x7fffffff;
	Span record;
	ut16 kind;
	if (index < 0x1000 || !index_ipi(page) || index - 0x1000 >= page->ipi_count ||
		!symbol_record(page->ipi, page->ipi_offsets[index - 0x1000], &record, &kind) ||
		(kind != 0x1601 && kind != 0x1602)) {
		pj_ks(j, "ipi_reason", "ipi_function_unavailable");
		return 0;
	}
	const char *name = string_at(record, 12);
	if (!name || !rz_str_is_utf8(name)) {
		pj_ks(j, "ipi_reason", "invalid_ipi_name");
		return 0;
	}
	pj_kn(j, "ipi_offset", page->ipi_offsets[index - 0x1000]);
	pj_ks(j, "ipi_name", name);
	pj_kn(j, kind == 0x1601 ? "parent_scope_id" : "class_type_index", rz_read_le32(record.data + 4));
	ut32 signature = rz_read_le32(record.data + 8);
	RzPdbTpiType *t = rz_bin_pdb_get_type_by_index(page->pdb->s_tpi, signature);
	if (!t || !t->data || t->kind != (kind == 0x1601 ? TpiKind_PROCEDURE : TpiKind_MFUNCTION)) {
		pj_ks(j, "ipi_reason", "invalid_ipi_signature");
		return 0;
	}
	return signature;
}

/** Only S_LOCAL encodes a parameter flag. Legacy locations do not imply parameter status. */
static bool local_symbol(DebugPage *page, Span r, ut16 kind, ut32 at, ut32 owner) {
	const char *name = string_at(r, kind == S_BPREL32 ? 12 : kind == S_REGREL32 ? 14
										    : 10);
	if (!name || !rz_str_is_utf8(name)) {
		return false;
	}
	PJ *j = page->j;
	ut32 index = rz_read_le32(r.data + (kind == S_BPREL32 || kind == S_REGREL32 ? 8 : 4));
	pj_o(j);
	pj_ks(j, "name", name);
	pj_kn(j, "symbol_offset", at);
	pj_kn(j, "module_stream", page->module_stream);
	pj_kn(j, "scope_offset", owner);
	pj_kn(j, "type_index", index);
	if (kind == S_LOCAL) {
		pj_ks(j, "storage", "local");
		pj_kb(j, "parameter", rz_read_le16(r.data + 8) & 1);
	} else {
		pj_knull(j, "parameter");
		pj_ks(j, "storage", kind == S_REGISTER ? "register" : kind == S_REGREL32 ? "register_relative"
											 : "frame_relative");
		if (kind != S_REGISTER) {
			pj_kN(j, "displacement", (st32)rz_read_le32(r.data + 4));
		}
		if (kind != S_BPREL32) {
			pj_kn(j, "codeview_register", rz_read_le16(r.data + (kind == S_REGISTER ? 8 : 12)));
		}
	}
	bool ok = rz_mcp_pdb_reference(j, page->pdb->s_tpi, "type", index);
	pj_end(j);
	return ok;
}

/** Traverse direct locals first, then child scopes, without flattening inlinees into their caller. */
static bool scope_contents(DebugPage *page, Span symbols, ut32 owner, ut32 begin, ut32 end, unsigned depth) {
	PJ *j = page->j;
	bool complete = true;
	if (depth >= 16) {
		pj_ks(j, "scope_reason", "scope_depth_limit");
		return false;
	}
	for (unsigned pass = 0; pass < 2; pass++) {
		pj_ka(j, pass ? "scopes" : "variables");
		for (ut32 at = begin; at < end;) {
			Span record;
			ut16 kind;
			if (!symbol_record(symbols, at, &record, &kind) || record.size > end - at ||
				!pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_DEBUG_PAGE_BYTES) {
				goto invalid;
			}
			ut32 offset = at;
			at += record.size;
			if (kind == S_INLINESITE || kind == S_INLINESITE2 || kind == S_BLOCK32) {
				bool block = kind == S_BLOCK32;
				if (record.size < (block ? 23 : kind == S_INLINESITE2 ? 20
										      : 16) ||
					rz_read_le32(record.data + 4) != owner) {
					goto invalid;
				}
				ut32 stop = rz_read_le32(record.data + 8);
				Span last;
				ut16 terminator;
				if (stop < at || stop >= end || !symbol_record(symbols, stop, &last, &terminator) ||
					last.size > end - stop || terminator != (block ? S_END : S_INLINESITE_END)) {
					goto invalid;
				}
				if (pass) {
					pj_o(j);
					pj_ks(j, "kind", block ? "block" : "inline");
					pj_kn(j, "symbol_offset", offset);
					pj_kn(j, "module_stream", page->module_stream);
					pj_kn(j, "scope_offset", owner);
					pj_kn(j, "end_offset", stop);
					bool ok = true;
					if (block) {
						const char *name = string_at(record, 22);
						ok = name && rz_str_is_utf8(name);
						if (ok) {
							pj_ks(j, "name", name);
						}
						pj_kn(j, "code_size", rz_read_le32(record.data + 12));
						PDBSectionOffset where = { rz_read_le32(record.data + 16), rz_read_le16(record.data + 20) };
						code_location(page, where);
					} else {
						ut32 type = function_id(page, rz_read_le32(record.data + 12));
						ok = type != 0;
						if (ok) {
							pj_kn(j, "type_index", type);
							ok = rz_mcp_pdb_reference(j, page->pdb->s_tpi, "signature", type);
						}
						pj_kn(j, "annotation_bytes", record.size - (kind == S_INLINESITE2 ? 20 : 16));
					}
					ok &= scope_contents(page, symbols, offset, at, stop, depth + 1);
					pj_kb(j, "incomplete", !ok);
					pj_end(j);
					complete &= ok;
				}
				at = stop + last.size;
			} else if (kind == S_END || kind == S_INLINESITE_END || kind == S_PROC_ID_END ||
				kind == S_GPROC32 || kind == S_LPROC32 || kind == S_GPROC32_ID || kind == S_LPROC32_ID) {
				goto invalid;
			} else if (!pass && (kind == S_LOCAL || kind == S_REGISTER || kind == S_BPREL32 || kind == S_REGREL32)) {
				complete &= local_symbol(page, record, kind, offset, owner);
			}
		}
		pj_end(j);
	}
	return complete;
invalid:
	pj_end(j);
	pj_ks(j, "scope_reason", !pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_DEBUG_PAGE_BYTES ? "scope_budget" : "invalid_scope");
	return false;
}

static bool procedures(DebugPage *page, PDBModuleInfo *module, const char *filter) {
	Span symbols = bytes(module->stream);
	if (!symbols.data || module->symbols_size > symbols.size || module->symbols_size < 4) {
		return false;
	}
	symbols.size = module->symbols_size;
	PJ *out = page->j;
	for (ut32 at = 4; at < symbols.size;) {
		Span record;
		ut16 kind;
		if (!symbol_record(symbols, at, &record, &kind)) {
			return false;
		}
		ut32 offset = at;
		at += record.size;
		bool by_id = kind == S_LPROC32_ID || kind == S_GPROC32_ID;
		if (!by_id && kind != S_LPROC32 && kind != S_GPROC32) {
			continue;
		}
		const char *name = string_at(record, 39);
		if (!name) {
			return false;
		}
		ut32 end = rz_read_le32(record.data + 8);
		Span last;
		ut16 terminator;
		if (end < at || !symbol_record(symbols, end, &last, &terminator) ||
			(terminator != S_END && !(by_id && terminator == S_PROC_ID_END))) {
			return false;
		}
		page->has_procedures = true;
		ut32 begin = at;
		at = end + last.size;
		if ((filter && strcmp(filter, name)) || page->indexed++ < page->start) {
			continue;
		}
		if (page->shown >= page->limit || page->full) {
			continue;
		}
		PJ *j = pj_new_limited(MCP_DEBUG_PAGE_BYTES);
		if (!j) {
			page->full = true;
			continue;
		}
		bool previous = page->partial;
		page->j = j;
		ut32 index = rz_read_le32(record.data + 28);
		PDBSectionOffset where = { rz_read_le32(record.data + 32), rz_read_le16(record.data + 36) };
		pj_o(j);
		pj_ks(j, "kind", "function");
		pj_ks(j, "name", name);
		page->module_stream = module->stream_index;
		pj_kn(j, "module_stream", module->stream_index);
		pj_kn(j, "symbol_offset", offset);
		pj_kn(j, "end_offset", end);
		if (by_id) {
			index = function_id(page, index);
		}
		RzPdbTpiType *t = rz_bin_pdb_get_type_by_index(page->pdb->s_tpi, index);
		bool procedure = t && t->data && (t->kind == TpiKind_PROCEDURE || t->kind == TpiKind_MFUNCTION);
		ut32 ret = procedure ? rz_bin_pdb_return_type_index(t) : 0;
		pj_kn(j, "type_index", index);
		code_location(page, where);
		pj_kn(j, "return_type_index", ret);
		bool complete = rz_mcp_pdb_reference(j, page->pdb->s_tpi, "signature", procedure ? index : 0);
		complete &= rz_mcp_pdb_reference(j, page->pdb->s_tpi, "return_type", ret);
		complete &= scope_contents(page, symbols, offset, begin, end, 0);
		pj_kb(j, "incomplete", !complete);
		pj_end(j);
		page->j = out;
		page->full = !rz_mcp_debug_append(out, j, page->shown);
		pj_free(j);
		if (page->full) {
			page->partial = previous;
		} else {
			page->partial |= !complete;
			page->shown++;
		}
	}
	return true;
}

/** Query declared module procedures; do not substitute public labels or inferred prototypes. */
RZ_IPI RzMcpDebugResult rz_mcp_pdb_functions(PJ *j, RzMcp *mcp, const RzJson *args, const char *filter, size_t start, size_t limit) {
	const char *reason = NULL;
	RzPdb *pdb = snapshot(j, mcp->core, args, &reason);
	DebugPage page = { .mcp = mcp, .pdb = pdb, .j = j, .start = start, .limit = limit };
	pj_ks(j, "scope", "PDB");
	pj_ks(j, "debug_address_space", "rva");
	pj_ka(j, "declarations");
	if (pdb && pdb->module_infos && pdb->s_tpi) {
		void **it;
		rz_pvector_foreach (pdb->module_infos, it) {
			PDBModuleInfo *module = *it;
			if (module->symbols_size && !procedures(&page, module, filter)) {
				reason = "pdb_symbols_invalid";
			}
		}
	}
	pj_end(j);
	pj_kn(j, "indexed", page.indexed);
	if (page.shown && start + page.shown < page.indexed) {
		pj_kn(j, "next_offset", start + page.shown);
		page.more = true;
	}
	if (page.full && !page.shown) {
		reason = "pdb_page_budget";
	}
	if (!reason && (page.partial || !page.has_procedures)) {
		reason = page.partial ? "pdb_procedures_incomplete" : "pdb_procedures_unavailable";
	}
	free(page.ipi_offsets);
	rz_bin_pdb_free(pdb);
	return pdb_result(reason, page.indexed, page.shown, page.more);
}
