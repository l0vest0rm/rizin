// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"
#include "../../librz/bin/format/elf/elf_specs.h"

typedef struct {
	ut32 type, name, link;
	ut64 off, size, addr, stride;
} Section;

typedef struct {
	RzMcpLayout *layout;
	bool be, wide;
	const ut8 *ph;
	size_t phnum, phsize, count;
	Section *sections;
} ElfLayout;

static ut64 word(const ElfLayout *e, const ut8 *p) {
	return rz_read_ble(p, e->be, e->wide ? 64 : 32);
}

static const char *string_at(const ElfLayout *e, const Section *strings, ut64 index) {
	if (!strings || strings->type != SHT_STRTAB || index >= strings->size) {
		return NULL;
	}
	return rz_mcp_layout_string(e->layout->bytes + strings->off + index, strings->size - index);
}

static const Section *linked(const ElfLayout *e, const Section *s) {
	return s->link < e->count ? e->sections + s->link : NULL;
}

static bool symbol(const ElfLayout *e, const Section *symbols, ut64 index, const char **name) {
	if (!symbols || (symbols->type != SHT_SYMTAB && symbols->type != SHT_DYNSYM) ||
		symbols->stride < (e->wide ? 24 : 16) || index >= symbols->size / symbols->stride) {
		return false;
	}
	const ut8 *p = e->layout->bytes + symbols->off + index * symbols->stride;
	*name = string_at(e, linked(e, symbols), rz_read_ble32(p, e->be));
	return *name != NULL;
}

/** Preserve both the in-file record position and the relocation's own address space. */
static bool records(ElfLayout *e, const Section *s) {
	RzMcpLayout *l = e->layout;
	bool version = s->type == SHT_GNU_versym;
	bool addend = s->type == SHT_RELA;
	size_t width = e->wide ? 8 : 4;
	size_t stride = version ? 2 : width * (addend ? 3 : 2);
	if (s->stride != stride || s->size % stride) {
		return false;
	}
	for (ut64 i = 0; i < s->size && !l->error; i += stride) {
		const ut8 *p = l->bytes + s->off + i;
		ut64 info = version ? rz_read_ble16(p, e->be) : word(e, p + width);
		ut64 index = version ? i / 2 : info >> (e->wide ? 32 : 8);
		const char *name;
		if (!symbol(e, linked(e, s), index, &name)) {
			return false;
		}
		if (!rz_mcp_layout_row(l, version ? "version" : "relocation", s->off + i, stride)) {
			continue;
		}
		pj_kn(l->j, "symbol_index", index);
		pj_ks(l->j, "symbol", name);
		if (version) {
			pj_ks(l->j, "source", "versym");
			pj_kn(l->j, "version_index", info & 0x7fff);
			pj_kb(l->j, "hidden", !!(info & 0x8000));
		} else {
			pj_kn(l->j, "relocation_offset", word(e, p));
			pj_kn(l->j, "type", info & (e->wide ? UT32_MAX : UT8_MAX));
			if (addend) {
				ut64 raw = word(e, p + 2 * width);
				pj_kN(l->j, "addend", e->wide ? (st64)raw : (st32)raw);
			}
		}
		pj_end(l->j);
	}
	return !l->error;
}

/** GNU version requirements and definitions are two nested relative-offset chains. */
static bool versions(ElfLayout *e, const Section *s) {
	RzMcpLayout *l = e->layout;
	bool need = s->type == SHT_GNU_verneed;
	size_t header = need ? 16 : 20, stride = need ? 16 : 8;
	const Section *strings = linked(e, s);
	for (ut64 pos = 0; pos < s->size && !l->error;) {
		if (!layout_range(s->size, pos, header)) {
			return false;
		}
		const ut8 *p = l->bytes + s->off + pos;
		ut16 count = rz_read_ble16(p + (need ? 2 : 6), e->be);
		ut32 next = rz_read_ble32(p + header - 4, e->be);
		ut64 end = next ? pos + next : s->size;
		ut64 aux = pos + rz_read_ble32(p + header - 8, e->be);
		const char *lib = need ? string_at(e, strings, rz_read_ble32(p + 4, e->be)) : NULL;
		if (!count || end > s->size || aux < pos + header || (need && !lib)) {
			return false;
		}
		for (size_t i = 0; i < count && !l->error; i++) {
			if (!layout_range(end, aux, stride)) {
				return false;
			}
			const ut8 *v = l->bytes + s->off + aux;
			const char *name = string_at(e, strings, rz_read_ble32(v + stride - 8, e->be));
			ut16 index = rz_read_ble16(need ? v + 6 : p + 4, e->be);
			ut32 step = rz_read_ble32(v + stride - 4, e->be);
			if (!name || (i + 1 < count ? step < stride : step != 0)) {
				return false;
			}
			if (rz_mcp_layout_row(l, "version", s->off + aux, stride)) {
				pj_ks(l->j, "source", need ? "verneed" : i ? "verdef_parent"
									   : "verdef");
				pj_ks(l->j, "name", name);
				pj_kn(l->j, "version_index", index & 0x7fff);
				if (lib) {
					pj_ks(l->j, "library", lib);
				}
				pj_end(l->j);
			}
			aux += step;
		}
		pos = end;
	}
	return !l->error;
}

static bool notes(ElfLayout *e, ut64 pos, ut64 size) {
	RzMcpLayout *l = e->layout;
	ut64 end = pos + size;
	while (pos < end && !l->error) {
		if (end - pos < 12) {
			return false;
		}
		const ut8 *note = l->bytes + pos;
		ut64 name = rz_read_ble32(note, e->be);
		ut64 desc = rz_read_ble32(note + 4, e->be);
		ut64 payload = 12 + ((name + 3) & ~3ULL);
		ut64 len = payload + ((desc + 3) & ~3ULL);
		if (len > end - pos) {
			return false;
		}
		if (rz_mcp_layout_row(l, "note", pos, len)) {
			const char *owner = rz_mcp_layout_string(note + 12, name);
			if (owner) {
				pj_ks(l->j, "owner", owner);
			}
			pj_kn(l->j, "type", rz_read_ble32(note + 8, e->be));
			pj_kn(l->j, "descriptor_offset", pos + payload);
			pj_kn(l->j, "descriptor_size", desc);
			if (desc && desc <= 64) {
				char hex[129];
				rz_hex_bin2str(note + payload, desc, hex);
				pj_ks(l->j, "descriptor_hex", hex);
			}
			pj_end(l->j);
		}
		pos += len;
	}
	return !l->error;
}

static bool dynamic(ElfLayout *e, ut64 off, ut64 size, const Section *strings) {
	RzMcpLayout *l = e->layout;
	size_t width = e->wide ? 8 : 4;
	ut64 va = 0, length = 0;
	if (size % (2 * width)) {
		return false;
	}
	if (size / (2 * width) > 65536 || (l->work += size / (2 * width)) > MCP_LAYOUT_STEPS) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	Section fallback = { .type = SHT_STRTAB };
	if (!strings) {
		for (ut64 i = 0; i < size; i += 2 * width) {
			const ut8 *p = l->bytes + off + i;
			ut64 tag = word(e, p);
			if (tag == DT_NULL) {
				break;
			}
			if (tag == DT_STRTAB) {
				va = word(e, p + width);
			} else if (tag == DT_STRSZ) {
				length = word(e, p + width);
			}
		}
		for (size_t i = 0; i < e->phnum && length; i++) {
			const ut8 *p = e->ph + i * e->phsize;
			ut64 start = word(e, p + (e->wide ? 16 : 8));
			ut64 bytes = word(e, p + (e->wide ? 32 : 16));
			if (rz_read_ble32(p, e->be) == PT_LOAD && start <= va && layout_range(bytes, va - start, length)) {
				if (strings) {
					return false;
				}
				fallback.off = word(e, p + (e->wide ? 8 : 4)) + (va - start);
				fallback.size = length;
				strings = &fallback;
			}
		}
	}
	for (ut64 i = 0; i < size; i += 2 * width) {
		const ut8 *p = l->bytes + off + i;
		ut64 tag = word(e, p);
		if (tag == DT_NULL) {
			return true;
		}
		if (tag == DT_NEEDED && !rz_mcp_layout_dependency(l, off + i, 2 * width, string_at(e, strings, word(e, p + width)), "DT_NEEDED")) {
			return false;
		}
	}
	return false;
}

static bool tables(ElfLayout *e, const ut8 *sh, size_t stride, size_t names) {
	RzMcpLayout *l = e->layout;
	bool have_notes = false, have_dynamic = false;
	for (size_t i = 0; i < e->count; i++) {
		const ut8 *p = sh + i * stride;
		Section *s = e->sections + i;
		s->type = rz_read_ble32(p + 4, e->be);
		s->name = rz_read_ble32(p, e->be);
		s->addr = word(e, p + (e->wide ? 16 : 12));
		s->off = word(e, p + (e->wide ? 24 : 16));
		s->size = word(e, p + (e->wide ? 32 : 20));
		s->link = rz_read_ble32(p + (e->wide ? 40 : 24), e->be);
		s->stride = word(e, p + (e->wide ? 56 : 36));
		if (s->type != SHT_NOBITS && !layout_range(l->size, s->off, s->size)) {
			return false;
		}
		have_notes |= s->type == SHT_NOTE;
		have_dynamic |= s->type == SHT_DYNAMIC;
	}
	ut64 dyn = 0, dynsize = 0;
	for (size_t i = 0; i < e->phnum && !l->error; i++) {
		const ut8 *p = e->ph + i * e->phsize;
		ut32 type = rz_read_ble32(p, e->be);
		ut64 off = word(e, p + (e->wide ? 8 : 4));
		ut64 size = word(e, p + (e->wide ? 32 : 16));
		if (type == PT_NULL) {
			continue;
		}
		if (!layout_range(l->size, off, size)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "segment", off, size)) {
			pj_kn(l->j, "index", i);
			pj_kn(l->j, "type", type);
			pj_kn(l->j, "va", word(e, p + (e->wide ? 16 : 8)));
			pj_kn(l->j, "virtual_size", word(e, p + (e->wide ? 40 : 20)));
			pj_end(l->j);
		}
		if (!have_dynamic && type == PT_DYNAMIC) {
			if (dynsize) {
				return false;
			}
			dyn = off;
			dynsize = size;
		}
		if (!have_notes && type == PT_NOTE && !notes(e, off, size)) {
			return false;
		}
	}
	if (dynsize && !dynamic(e, dyn, dynsize, NULL)) {
		return false;
	}
	for (size_t i = 1; i < e->count && !l->error; i++) {
		const Section *s = e->sections + i;
		bool zero = s->type == SHT_NOBITS;
		if (s->type == SHT_NULL) {
			continue;
		}
		const char *name = names ? string_at(e, e->sections + names, s->name) : NULL;
		if (!zero && l->swift && (word(e, sh + i * stride + 8) & SHF_ALLOC) &&
			!rz_mcp_swift_section(l, name, s->addr, s->off, s->size)) {
			return false;
		}
		if (!zero && !rz_mcp_layout_language_section(l, name, s->off, s->size)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "section", zero ? 0 : s->off, zero ? 0 : s->size)) {
			if (name) {
				pj_ks(l->j, "name", name);
			}
			pj_kn(l->j, "index", i);
			pj_kn(l->j, "type", s->type);
			pj_kn(l->j, "va", s->addr);
			pj_kn(l->j, "virtual_size", s->size);
			pj_kb(l->j, "zero_fill", zero);
			pj_end(l->j);
		}
		switch (s->type) {
		case SHT_DYNAMIC:
			if (!linked(e, s) || !dynamic(e, s->off, s->size, linked(e, s))) {
				return false;
			}
			break;
		case SHT_NOTE:
			if (!notes(e, s->off, s->size)) {
				return false;
			}
			break;
		case SHT_GNU_verneed:
		case SHT_GNU_verdef:
			if (!versions(e, s)) {
				return false;
			}
			break;
		case SHT_GNU_versym:
		case SHT_REL:
		case SHT_RELA:
			if (!records(e, s)) {
				return false;
			}
			break;
		}
	}
	return !l->error;
}

RZ_IPI bool rz_mcp_layout_elf(RzMcpLayout *l) {
	const ut8 *p = l->bytes;
	if (l->size < 52 || (p[4] != ELFCLASS32 && p[4] != ELFCLASS64) ||
		(p[5] != ELFDATA2LSB && p[5] != ELFDATA2MSB)) {
		return false;
	}
	ElfLayout e = { .layout = l, .wide = p[4] == ELFCLASS64, .be = p[5] == ELFDATA2MSB };
	size_t header = e.wide ? 64 : 52;
	if (l->size < header) {
		return false;
	}
	ut64 ph = word(&e, p + (e.wide ? 32 : 28));
	ut64 sh = word(&e, p + (e.wide ? 40 : 32));
	const ut8 *fields = p + header - 12;
	e.phsize = rz_read_ble16(fields + 2, e.be);
	e.phnum = rz_read_ble16(fields + 4, e.be);
	size_t stride = rz_read_ble16(fields + 6, e.be);
	e.count = rz_read_ble16(fields + 8, e.be);
	size_t names = rz_read_ble16(fields + 10, e.be);
	if ((e.count && sh < header) || (e.phnum && ph < header) ||
		rz_read_ble16(fields, e.be) != header || (e.phnum && e.phsize < (e.wide ? 56 : 32)) ||
		(e.count && stride < (e.wide ? 64 : 40)) || (!e.count && sh) ||
		!layout_range(l->size, ph, (ut64)e.phnum * e.phsize) ||
		!layout_range(l->size, sh, (ut64)e.count * stride) || (names && names >= e.count)) {
		return false;
	}
	e.ph = p + ph;
	e.sections = e.count ? RZ_NEWS0(Section, e.count) : NULL;
	bool ok = (!e.count || e.sections) && tables(&e, p + sh, stride, names);
	free(e.sections);
	return ok && rz_mcp_swift_finish(l, e.be, rz_read_ble16(p + 16, e.be) == ET_REL);
}
