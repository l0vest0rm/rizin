// SPDX-FileCopyrightText: 2014-2016 iniside <inisider@gmail.com>
// SPDX-FileCopyrightText: 2014-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pdb.h"

struct rz_pdb_omap_stream_t {
	OmapEntry *entries;
	size_t count;
};

RZ_IPI bool omap_stream_parse(RzPdb *pdb, RzPdbMsfStream *stream) {
	rz_return_val_if_fail(pdb && stream, false);
	RzPdbOmapStream **slot = stream->stream_idx == (ut16)pdb->s_dbi->dbg_hdr.sn_omap_to_src
		? &pdb->s_omap_to_src
		: &pdb->s_omap;
	RzBuffer *buf = stream->stream_data;
	ut64 size = rz_buf_size(buf);
	if (*slot || !size || size % 8 || size > UT32_MAX) {
		return false;
	}
	RzPdbOmapStream *map = RZ_NEW0(RzPdbOmapStream);
	if (!map) {
		return false;
	}
	map->count = size / 8;
	map->entries = RZ_NEWS(OmapEntry, map->count);
	if (!map->entries) {
		free(map);
		return false;
	}
	for (size_t i = 0; i < map->count; i++) {
		OmapEntry *entry = &map->entries[i];
		if (!rz_buf_read_le32(buf, &entry->from) ||
			!rz_buf_read_le32(buf, &entry->to) ||
			(i && entry->from <= map->entries[i - 1].from)) {
			omap_stream_free(map);
			return false;
		}
	}
	*slot = map;
	return true;
}

RZ_IPI void omap_stream_free(RzPdbOmapStream *stream) {
	if (stream) {
		free(stream->entries);
		free(stream);
	}
}

/** Each key starts an interval; a zero destination discards the interval. */
static ut64 pdb_omap_remap(const RzPdbOmapStream *map, ut64 address) {
	size_t low = 0, high = map->count;
	while (low < high) {
		size_t mid = low + (high - low) / 2;
		if (map->entries[mid].from <= address) {
			low = mid + 1;
		} else {
			high = mid;
		}
	}
	if (!low) {
		return UT64_MAX;
	}
	const OmapEntry *entry = &map->entries[low - 1];
	ut64 result = entry->to + (address - entry->from);
	return entry->to && result <= UT32_MAX ? result : UT64_MAX;
}

/**
 * \brief Convert a CodeView section offset to its pre-optimization RVA.
 * \return UT64_MAX for missing source sections or an invalid offset.
 */
RZ_API ut64 rz_bin_pdb_source_rva(
	RZ_BORROW RZ_NONNULL const RzPdb *pdb,
	RZ_BORROW RZ_NONNULL const PDBSectionOffset *section_offset) {
	rz_return_val_if_fail(pdb && section_offset, UT64_MAX);
	const RzPdbPeStream *source = pdb->s_pe_original;
	if (!source && !pdb->s_omap && !pdb->s_omap_to_src) {
		source = pdb->s_pe;
	}
	if (!source || !section_offset->section_index) {
		return UT64_MAX;
	}
	const PeImageSectionHeader *hdr = pdb_section_hdr_by_index(source, section_offset->section_index);
	if (!hdr || section_offset->offset >= RZ_MAX(hdr->misc.virtual_address, hdr->size_of_raw_data)) {
		return UT64_MAX;
	}
	ut64 rva = (ut64)hdr->virtual_address + section_offset->offset;
	return rva <= UT32_MAX ? rva : UT64_MAX;
}

/**
 * \brief Convert a CodeView section offset to a final image RVA.
 * \return UT64_MAX if unmapped, discarded or missing the forward OMAP.
 */
RZ_API ut64 rz_bin_pdb_to_rva(
	RZ_BORROW RZ_NONNULL const RzPdb *pdb,
	RZ_BORROW RZ_NONNULL const PDBSectionOffset *section_offset) {
	ut64 rva = rz_bin_pdb_source_rva(pdb, section_offset);
	if (rva == UT64_MAX) {
		return UT64_MAX;
	}
	if (pdb->s_omap) {
		return pdb_omap_remap(pdb->s_omap, rva);
	}
	return pdb->s_pe_original || pdb->s_omap_to_src ? UT64_MAX : rva;
}
