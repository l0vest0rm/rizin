// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_demangler.h>
#include <rz_endian.h>
#include <limits.h>

#define CPP_MAX_SPAN  65536
#define CPP_MAX_BYTES (8 * 1024 * 1024)

typedef struct {
	PJ *page, *j;
	size_t before;
	bool full;
	RzMcp *mcp;
	FILE *file;
	ut64 size;
	RzVector symbols;
	const char *filter, *kind, *error;
	ut64 offset;
	size_t limit, total, emitted, incomplete, work, bytes, candidates;
	unsigned width;
	bool be;
} Classes;

typedef struct {
	const RzBinSymbol *symbol;
	const char *name;
} Entry;

static int by_address(const void *a, const void *b, void *user) {
	const Entry *x = a, *y = b;
	ut64 left = x->symbol->vaddr, right = y->symbol->vaddr;
	return left == right ? strcmp(x->name, y->name) : left > right ? 1
								       : -1;
}

/** Lookup in the original image VA space, retaining aliases at the same address. */
static const Entry *lookup(Classes *c, ut64 va, const char *prefix) {
	size_t lo = 0, hi = rz_vector_len(&c->symbols);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const Entry *e = rz_vector_index_ptr(&c->symbols, mid);
		if (e->symbol->vaddr < va) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	for (; lo < rz_vector_len(&c->symbols); lo++) {
		const Entry *e = rz_vector_index_ptr(&c->symbols, lo);
		if (e->symbol->vaddr != va) {
			break;
		}
		if (++c->work > 262144) {
			c->error = "cpp_budget_exceeded";
			break;
		}
		if (!prefix || rz_str_startswith(e->name, prefix)) {
			return e;
		}
	}
	return NULL;
}

static ut64 word(const Classes *c, const ut8 *data) {
	return rz_read_ble(data, c->be, c->width * 8);
}

static st64 signed_word(const Classes *c, const ut8 *data) {
	ut64 raw = word(c, data);
	return c->width == 8 ? (st64)raw : (st32)raw;
}

static bool read_at(Classes *c, ut64 off, ut8 *out, size_t length) {
	if (length > CPP_MAX_BYTES - c->bytes) {
		c->error = "cpp_budget_exceeded";
		return false;
	}
	c->bytes += length;
	if (off > LONG_MAX || fseek(c->file, (long)off, SEEK_SET) || fread(out, 1, length, c->file) != length) {
		c->error = "read_failed";
		return false;
	}
	return true;
}

/** Verify typeinfo.name against the same Itanium encoding as the defining symbol. */
static bool matches_name(Classes *c, ut64 va, const char *encoding) {
	ut64 off, span;
	size_t length = strlen(encoding) + 1;
	ut8 buffer[1025];
	return length <= sizeof(buffer) && rz_mcp_image_span(c->mcp, c->size, va, &off, &span) &&
		span >= length && read_at(c, off, buffer, length) && !memcmp(buffer, encoding, length);
}

/** A symbol alone is not sufficient evidence for a parent or vtable header. */
static bool type_target(Classes *c, const Entry *e) {
	ut64 off, span;
	ut8 bytes[16];
	size_t header = 2 * c->width;
	if (!rz_mcp_image_span(c->mcp, c->size, e->symbol->vaddr, &off, &span) || span < header ||
		(e->symbol->size && e->symbol->size < header) || !read_at(c, off, bytes, header)) {
		return false;
	}
	ut64 text = word(c, bytes + c->width);
	return matches_name(c, c->width == 8 ? text & ST64_MAX : text, e->name + 4);
}

static char *class_name(const Entry *e) {
	char *text = rz_demangler_cxx(e->name, RZ_DEMANGLER_FLAG_BASE);
	const char *prefix = e->name[3] == 'I' ? "typeinfo for " : "vtable for ";
	if (!text || !rz_str_startswith(text, prefix) || strlen(text) > 2048 || !rz_str_is_utf8(text)) {
		free(text);
		return NULL;
	}
	size_t n = strlen(prefix);
	memmove(text, text + n, strlen(text + n) + 1);
	return text;
}

static bool row(Classes *c, const char *kind, const char *name, ut64 va, ut64 off) {
	if (c->error) {
		return false;
	}
	if (++c->work > 262144) {
		c->error = "cpp_budget_exceeded";
		return false;
	}
	if ((c->kind && strcmp(c->kind, kind)) || c->total++ < c->offset || c->emitted >= c->limit || c->full) {
		return false;
	}
	c->j = pj_new();
	if (!c->j) {
		c->error = "resource_limit";
		return false;
	}
	c->before = c->mcp->address_count;
	pj_o(c->j);
	pj_ks(c->j, "kind", kind);
	pj_kn(c->j, "candidate_index", c->candidates - 1);
	pj_kn(c->j, "ordinal", c->total - 1);
	pj_ks(c->j, "class", name);
	pj_ks(c->j, "basis", "heuristic");
	pj_kn(c->j, "record_va", va);
	pj_kn(c->j, "record_offset", off);
	return true;
}

/** Do not issue an address handle for a slot deferred to the next page. */
static void finish_row(Classes *c) {
	pj_end(c->j);
	if (!rz_mcp_append_symbol(c->page, c->j, &c->full)) {
		c->error = "cpp_budget_exceeded";
	} else if (c->full) {
		c->mcp->address_count = c->before;
	} else {
		c->emitted++;
	}
	c->j = NULL;
}

static bool type_info(Classes *c, const Entry *e, const char *name, const ut8 *p, size_t size, ut64 off) {
	unsigned w = c->width;
	ut64 va = e->symbol->vaddr;
	if (size < 2 * w) {
		return false;
	}
	ut64 text = word(c, p + w);
	// Some Apple binaries tag non-unique type names with the high bit.
	if (w == 8) {
		text &= ST64_MAX;
	}
	if (!matches_name(c, text, e->name + 4)) {
		return false;
	}
	size_t first = 2 * w;
	bool single = size == 3 * w;
	ut32 count = single ? 1 : 0;
	if (!single && size > first) {
		if (size < first + 8) {
			return false;
		}
		count = rz_read_ble32(p + first + 4, c->be);
		first += 8;
		if (!count || count > 1024 || size != first + count * 2 * w) {
			return false;
		}
	}
	if (row(c, "type_info", name, va, off)) {
		pj_ks(c->j, "symbol", e->symbol->name);
		pj_kn(c->j, "name_va", text);
		pj_kn(c->j, "base_count", count);
		pj_ks(c->j, "layout", single ? "si" : count ? "vmi"
							    : "class");
		if (!single && count) {
			pj_kn(c->j, "flags", rz_read_ble32(p + 2 * w, c->be));
		}
		finish_row(c);
	}
	for (ut32 i = 0; i < count && !c->error; i++) {
		size_t pos = first + i * 2 * w;
		ut64 target = word(c, p + pos);
		const Entry *parent = target != va ? lookup(c, target, "_ZTI") : NULL;
		char *base = parent && type_target(c, parent) ? class_name(parent) : NULL;
		if (!base) {
			c->incomplete++;
		}
		if (row(c, "base", name, va + pos, off + pos)) {
			pj_kn(c->j, "type_info_va", va);
			pj_ks(c->j, "layout", single ? "si" : "vmi");
			pj_kn(c->j, "base_type_info_va", target);
			pj_kn(c->j, "index", i);
			if (base) {
				pj_ks(c->j, "base_class", base);
			} else {
				pj_ks(c->j, "reason", "unresolved_base_type");
			}
			st64 flags = single ? 2 : signed_word(c, p + pos + w);
			pj_kb(c->j, "virtual", flags & 1);
			pj_kb(c->j, "public", flags & 2);
			pj_kN(c->j, flags & 1 ? "vbase_slot_offset" : "object_offset", flags >> 8);
			finish_row(c);
		}
		free(base);
	}
	return !c->error;
}

/** Only accept address points preceded by an offset-to-top and matching typeinfo symbol. */
static bool tables(Classes *c, const Entry *e, const char *name, const ut8 *p, size_t size, ut64 off) {
	unsigned w = c->width;
	ut64 va = e->symbol->vaddr;
	size_t table = 0, slot = 0;
	ut64 point = 0;
	if (size % w) {
		return false;
	}
	for (size_t pos = 0; pos < size && !c->error;) {
		ut64 target = word(c, p + pos);
		const Entry *info = size - pos >= 3 * w ? lookup(c, word(c, p + pos + w), "_ZTI") : NULL;
		if (info && !strcmp(info->name + 4, e->name + 4)) {
			st64 top = signed_word(c, p + pos);
			if (!type_target(c, info) || (!table && top) || (table && (top > 0 || !slot))) {
				return false;
			}
			point = va + pos + 2 * w;
			if (row(c, "vtable", name, va + pos, off + pos)) {
				pj_ks(c->j, "symbol", e->symbol->name);
				pj_kn(c->j, "table_index", table);
				pj_kn(c->j, "address_point_va", point);
				pj_kn(c->j, "type_info_va", info->symbol->vaddr);
				pj_kN(c->j, "offset_to_top", top);
				finish_row(c);
			}
			table++;
			slot = 0;
			pos += 2 * w;
			continue;
		}
		if (!table) {
			// Prefix words may contain virtual base offsets, not method pointers.
			pos += w;
			continue;
		}
		ut64 address;
		const char *reason = target ? rz_mcp_code_address(c->mcp, target, true, &address) : "null_entry";
		if (reason) {
			c->incomplete++;
		}
		const Entry *method = reason ? NULL : lookup(c, target, NULL);
		if (row(c, "slot", name, va + pos, off + pos)) {
			pj_kn(c->j, "table_index", table - 1);
			pj_kn(c->j, "address_point_va", point);
			pj_kn(c->j, "slot_index", slot);
			pj_kn(c->j, "target_va", target);
			if (reason) {
				pj_kb(c->j, "mapped", false);
				pj_ks(c->j, "mapping_reason", reason);
			} else {
				RzBinSymbol dest = { .vaddr = target, .paddr = UT64_MAX };
				rz_mcp_symbol_location(c->j, c->mcp, &dest);
				if (method) {
					pj_ks(c->j, "symbol", method->symbol->name);
					char *display = rz_demangler_cxx(method->name, RZ_DEMANGLER_FLAG_BASE);
					if (display && strlen(display) <= 2048 && rz_str_is_utf8(display)) {
						pj_ks(c->j, "display", display);
					}
					free(display);
				}
			}
			finish_row(c);
		}
		slot++;
		pos += w;
	}
	return table && slot && !c->error;
}

static bool inspect(Classes *c, const Entry *e, ut64 next) {
	char *name = class_name(e);
	if (!name) {
		return false;
	}
	if (c->filter && strcmp(c->filter, name)) {
		free(name);
		return true;
	}
	ut64 off, span;
	ut64 va = e->symbol->vaddr;
	bool ok = rz_mcp_image_span(c->mcp, c->size, va, &off, &span);
	if (ok) {
		ut64 size = e->symbol->size ? e->symbol->size : RZ_MIN(next - va, span);
		if (size > CPP_MAX_SPAN && size <= span && size <= next - va) {
			c->error = "cpp_budget_exceeded";
			ok = false;
		} else if (size > span || size > next - va || size < 2 * c->width) {
			ok = false;
		} else {
			ut8 *data = malloc(size);
			ok = data && read_at(c, off, data, size) &&
				(e->name[3] == 'I' ? type_info(c, e, name, data, size, off) : tables(c, e, name, data, size, off));
			free(data);
		}
	}
	free(name);
	return ok;
}

static void collect(Classes *c, const RzPVector *symbols) {
	if (rz_pvector_len(symbols) > 262144) {
		c->error = "cpp_budget_exceeded";
		return;
	}
	void **it;
	rz_pvector_foreach (symbols, it) {
		const RzBinSymbol *s = *it;
		if (!s || s->is_imported || s->vaddr == UT64_MAX || !s->name || !*s->name) {
			continue;
		}
		if ((c->bytes += strlen(s->name)) > CPP_MAX_BYTES) {
			c->error = "cpp_budget_exceeded";
			return;
		}
		if (strlen(s->name) > 1024 || !rz_str_is_utf8(s->name)) {
			c->incomplete++;
			continue;
		}
		Entry e = { s, rz_str_startswith(s->name, "__Z") ? s->name + 1 : s->name };
		if (!rz_vector_push(&c->symbols, &e)) {
			c->error = "resource_limit";
			return;
		}
	}
	rz_vector_sort(&c->symbols, by_address, false, NULL);
	size_t n = rz_vector_len(&c->symbols);
	for (size_t i = 0; i < n && !c->error;) {
		const Entry *first = rz_vector_index_ptr(&c->symbols, i);
		size_t end = i + 1;
		ut64 next = UT64_MAX;
		while (end < n) {
			const Entry *following = rz_vector_index_ptr(&c->symbols, end);
			if (following->symbol->vaddr != first->symbol->vaddr) {
				next = following->symbol->vaddr;
				break;
			}
			end++;
		}
		for (; i < end && !c->error; i++) {
			const Entry *e = rz_vector_index_ptr(&c->symbols, i);
			if (strncmp(e->name, "_ZTI", 4) && strncmp(e->name, "_ZTV", 4)) {
				continue;
			}
			// Ignore primitive and pointer typeinfo objects, and duplicate dynamic/static symbols.
			if (!IS_DIGIT(e->name[4]) && e->name[4] != 'N' && e->name[4] != 'Z') {
				continue;
			}
			if (e != first && !strcmp(e->name, (e - 1)->name)) {
				continue;
			}
			if (++c->candidates > 16384 || ++c->work > 262144) {
				c->error = "cpp_budget_exceeded";
				return;
			}
			if (!inspect(c, e, next)) {
				c->incomplete++;
			}
		}
	}
}

/** Read bounded Itanium RTTI and vtable groups without changing RzAnalysis classes. */
RZ_IPI const char *rz_mcp_cpp(PJ *j, RzMcp *mcp, const RzJson *args, FILE *file, ut64 size) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	const RzJson *start = json_get(args, "offset"), *count = json_get(args, "limit");
	Classes c = {
		.page = j,
		.mcp = mcp,
		.file = file,
		.size = size,
		.filter = json_string(args, "class"),
		.kind = json_string(args, "cpp_kind"),
		.offset = start ? start->num.u_value : 0,
		.limit = count ? count->num.u_value : 20,
		.width = obj->info ? obj->info->bits / 8 : 0,
		.be = obj->info && obj->info->big_endian,
	};
	if (c.filter && (!*c.filter || strlen(c.filter) > 2048)) {
		return "invalid_class_selector";
	}
	const char *loader = obj->plugin ? obj->plugin->name : NULL;
	bool supported = loader && (c.width == 4 || c.width == 8) &&
		(!strcmp(loader, "elf") || !strcmp(loader, "elf64") || !strcmp(loader, "mach0") || !strcmp(loader, "mach064"));
	bool relocatable = supported && obj->info->type &&
		(!strcmp(obj->info->type, "Relocatable object") || !strcmp(obj->info->type, "REL (Relocatable file)"));
	size_t initial = mcp->address_count;
	rz_vector_init(&c.symbols, sizeof(Entry), NULL, NULL);
	pj_o(j);
	pj_ks(j, "abi", "itanium");
	pj_ks(j, "source", "itanium_symbols_and_bytes");
	pj_ks(j, "limitations", "Static symbol-guided candidates only. Requires resolved absolute pointers. Slot targets may be thunks, not final overrides.");
	pj_ka(j, "items");
	if (supported && !relocatable && obj->symbols) {
		collect(&c, obj->symbols);
	}
	rz_vector_fini(&c.symbols);
	if (c.error) {
		mcp->address_count = initial;
		return c.error;
	}
	pj_end(j);
	const char *status = c.total ? "ok" : "no_match";
	if (relocatable) {
		status = "unsupported";
		pj_ks(j, "reason", "unapplied_cpp_relocations");
	} else if (!supported || !obj->symbols || !rz_pvector_len(obj->symbols)) {
		status = "unsupported";
		pj_ks(j, "reason", supported ? "missing_symbol_table" : "requires_itanium_elf_or_mach_o");
	} else if (c.incomplete) {
		status = "partial";
		pj_ks(j, "reason", "unresolved_cpp_metadata");
	}
	pj_ks(j, "status", status);
	pj_kn(j, "pointer_bytes", supported ? c.width : 0);
	pj_kn(j, "index_steps", c.work);
	pj_kn(j, "scan_bytes", c.bytes);
	pj_kn(j, "candidate_symbols", c.candidates);
	if (c.full) {
		pj_ks(j, "page_reason", "byte_budget");
	}
	pj_kn(j, "unresolved", c.incomplete);
	pj_kn(j, "total", c.total);
	pj_kn(j, "offset", c.offset);
	pj_kn(j, "limit", c.limit);
	if (c.offset + c.emitted < c.total) {
		pj_kn(j, "next_offset", c.offset + c.emitted);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", c.incomplete || !strcmp(status, "unsupported"));
	return NULL;
}

static bool equal(const RzJson *row, const char *key, const char *value) {
	const char *s = json_string(row, key);
	return s && !strcmp(s, value);
}

static ut64 integer(const RzJson *row, const char *key) {
	const RzJson *v = json_get(row, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0 ? v->num.u_value : UT64_MAX;
}

static bool text_field(const RzJson *row, const char *key, size_t max) {
	const char *s = json_string(row, key);
	return s && *s && strlen(s) <= max && rz_str_is_utf8(s);
}

static bool symbol_prefix(const RzJson *row, const char *prefix) {
	const char *s = json_string(row, "symbol");
	return text_field(row, "symbol", 1024) && rz_str_startswith(s + (s[1] == '_'), prefix);
}

static bool valid_type(const RzJson *row, unsigned w, ut64 remaining) {
	ut64 count = integer(row, "base_count");
	bool multi = equal(row, "layout", "vmi");
	if (!symbol_prefix(row, "_ZTI") || integer(row, "name_va") > (w == 4 ? UT32_MAX : ST64_MAX) || count > 1024) {
		return false;
	}
	if (multi) {
		return row->children.count == 12 && count && integer(row, "flags") <= UT32_MAX &&
			remaining >= 2 * w + 8 + count * 2 * w;
	}
	return row->children.count == 11 && ((!count && equal(row, "layout", "class")) || (count == 1 && equal(row, "layout", "si") && remaining >= 3 * w));
}

static bool valid_parent(const RzJson *row, unsigned w, ut64 remaining) {
	bool single = equal(row, "layout", "si");
	ut64 index = integer(row, "index"), va = integer(row, "record_va");
	ut64 owner = integer(row, "type_info_va"), parent = integer(row, "base_type_info_va");
	const RzJson *virt = json_get(row, "virtual"), *pub = json_get(row, "public");
	const RzJson *target = json_get(row, "base_type_info_va");
	if (row->children.count != 15 || !virt || virt->type != RZ_JSON_BOOLEAN || !pub || pub->type != RZ_JSON_BOOLEAN ||
		(!single && !equal(row, "layout", "vmi")) || index >= 1024 || owner > va ||
		va - owner != 2 * w + (single ? 0 : 8 + index * 2 * w) || !target || target->type != RZ_JSON_INTEGER || target->num.dbl_value < 0 || (w == 4 && parent > UT32_MAX) || remaining < (single ? w : 2 * w)) {
		return false;
	}
	const RzJson *offset = json_get(row, virt->num.u_value ? "vbase_slot_offset" : "object_offset");
	st64 bound = (st64)1 << (w * 8 - 9);
	if (!offset || offset->type != RZ_JSON_INTEGER || offset->num.s_value < -bound || offset->num.s_value >= bound ||
		(offset->num.s_value < 0) != (offset->num.dbl_value < 0) || (single && (index || virt->num.u_value || !pub->num.u_value || offset->num.u_value))) {
		return false;
	}
	return json_get(row, "reason") ? equal(row, "reason", "unresolved_base_type")
				       : parent != owner && text_field(row, "base_class", 2048);
}

static bool valid_table(const RzJson *row, unsigned w, ut64 remaining) {
	ut64 index = integer(row, "table_index"), va = integer(row, "record_va");
	const RzJson *top = json_get(row, "offset_to_top");
	return row->children.count == 12 && symbol_prefix(row, "_ZTV") && remaining >= 3 * w &&
		top && top->type == RZ_JSON_INTEGER && (index ? top->num.dbl_value <= 0 : !top->num.u_value) && (w != 4 || top->num.s_value >= ST32_MIN) &&
		index < CPP_MAX_SPAN / (3 * w) && integer(row, "type_info_va") != UT64_MAX &&
		va <= UT64_MAX - 2 * w && integer(row, "address_point_va") == va + 2 * w;
}

static bool valid_slot(const RzJson *row, unsigned w, const RzMcpSlot *slot) {
	ut64 index = integer(row, "slot_index"), point = integer(row, "address_point_va");
	ut64 va = integer(row, "record_va");
	const RzJson *target = json_get(row, "target_va");
	bool symbol = json_get(row, "symbol") != NULL, display = json_get(row, "display") != NULL;
	if (!target || target->type != RZ_JSON_INTEGER || target->num.dbl_value < 0 || (w == 4 && target->num.u_value > UT32_MAX) || point > va || index >= CPP_MAX_SPAN / w ||
		va - point != index * w || integer(row, "table_index") >= CPP_MAX_SPAN / (3 * w) ||
		!rz_mcp_valid_location(row, slot, "target_va", 11 + symbol + display)) {
		return false;
	}
	if (!json_get(row, "mapped")->num.u_value) {
		return !symbol && !display;
	}
	return target->num.u_value && (!symbol || text_field(row, "symbol", 1024)) &&
		(!display || (symbol && text_field(row, "display", 2048)));
}

/** Check record coordinates independently of any mapped code address. */
static bool valid_record(const RzJson *row, const RzJson *args, const RzMcpSlot *slot, unsigned w) {
	const char *kind = json_string(args, "cpp_kind"), *owner = json_string(args, "class");
	ut64 off = integer(row, "record_offset"), va = integer(row, "record_va");
	if (!equal(row, "basis", "heuristic") || !text_field(row, "class", 2048) || (owner && !equal(row, "class", owner)) ||
		(kind && !equal(row, "kind", kind)) || va == UT64_MAX || va < slot->image_base ||
		off >= slot->target_size || slot->target_size - off < w) {
		return false;
	}
	ut64 remaining = slot->target_size - off;
	if (equal(row, "kind", "type_info")) {
		return remaining >= 2 * w && valid_type(row, w, remaining);
	}
	if (equal(row, "kind", "base")) {
		return valid_parent(row, w, remaining);
	}
	if (equal(row, "kind", "vtable")) {
		return valid_table(row, w, remaining);
	}
	return equal(row, "kind", "slot") && valid_slot(row, w, slot);
}

/** Validate the Itanium page before committing it as evidence, including empty and unsupported pages. */
RZ_IPI bool rz_mcp_valid_cpp(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot) {
	const RzJson *page = json_get(payload, "result"), *partial = json_get(payload, "partial");
	ut64 total = integer(page, "total"), candidates = integer(page, "candidate_symbols");
	ut64 failures = integer(page, "unresolved"), steps = integer(page, "index_steps"), bytes = integer(page, "scan_bytes");
	ut64 width = integer(page, "pointer_bytes");
	if (!equal(page, "abi", "itanium") || !equal(page, "source", "itanium_symbols_and_bytes") ||
		!partial || partial->type != RZ_JSON_BOOLEAN || candidates > 16384 || failures > 524288 ||
		bytes > CPP_MAX_BYTES || steps > 262144 || steps < candidates + total || (total && (!candidates || !bytes))) {
		return false;
	}
	bool supported = width == 4 || width == 8;
	if (equal(page, "status", "unsupported")) {
		return partial->num.u_value && !total && !failures && !steps && !bytes &&
			(!width ? equal(page, "reason", "requires_itanium_elf_or_mach_o")
				: supported && (equal(page, "reason", "missing_symbol_table") || equal(page, "reason", "unapplied_cpp_relocations")));
	}
	if ((!slot->elf && !slot->mach_o) || !supported || partial->num.u_value != !!failures ||
		(failures ? !equal(page, "status", "partial") || !equal(page, "reason", "unresolved_cpp_metadata")
			  : !equal(page, "status", total ? "ok" : "no_match") || json_get(page, "reason"))) {
		return false;
	}
	size_t unresolved = 0;
	ut64 ordinal = integer(page, "offset");
	const RzJson *previous = NULL;
	for (const RzJson *row = json_get(page, "items")->children.first; row; row = row->next) {
		ut64 candidate = integer(row, "candidate_index");
		if (candidate >= candidates || integer(row, "ordinal") != ordinal++ ||
			!valid_record(row, args, slot, (unsigned)width)) {
			return false;
		}
		if (previous) {
			ut64 prior = integer(previous, "candidate_index");
			if (candidate < prior) {
				return false;
			}
			if (candidate == prior) {
				ut64 va = integer(row, "record_va"), off = integer(row, "record_offset");
				ut64 last_va = integer(previous, "record_va"), last_off = integer(previous, "record_offset");
				if (va <= last_va || off <= last_off || va - last_va != off - last_off ||
					!equal(row, "class", json_string(previous, "class"))) {
					return false;
				}
			}
		}
		previous = row;
		unresolved += json_get(row, "reason") || json_get(row, "mapping_reason");
	}
	return unresolved <= failures;
}
