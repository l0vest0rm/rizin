// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_demangler.h>

#define NAME_BYTES   2048
#define SYMBOL_BYTES (8 * 1024 * 1024)

typedef struct {
	const char *language;
	const char *encoding;
	const char *role;
	const char *input;
	RzDemanglerPluginCb decode;
} Candidate;

/** Legacy Rust shares the Itanium prefix; require the trailing hashed path component. */
static bool rust_hash(const char *name) {
	if (strncmp(name, "ZN", 2)) {
		return false;
	}
	const char *end = strstr(name, ".llvm.");
	end = end ? end : name + strlen(name);
	if (end - name < 22 || end[-1] != 'E' || memcmp(end - 20, "17h", 3)) {
		return false;
	}
	return strspn(end - 17, "0123456789abcdef") == 16;
}

static const char *swift_role(const char *name) {
	if (rz_str_endswith(name, "Mn")) {
		return "nominal_type_descriptor";
	}
	if (rz_str_endswith(name, "Ma")) {
		return "metadata_accessor";
	}
	if (rz_str_endswith(name, "Mp")) {
		return "protocol_descriptor";
	}
	if (rz_str_endswith(name, "Mc")) {
		return "conformance_descriptor";
	}
	if (rz_str_endswith(name, "N")) {
		return "type_metadata";
	}
	return "symbol";
}

/** Match spelling only. Keep undecodable candidates separate from decoded names. */
static bool classify(Candidate *c, const char *raw) {
	const char *name = raw;
	if (name[0] == '_' && name[1] == '_') {
		name++;
	}
	const char *bare = name + (*name == '_');
	c->input = name;
	c->role = "symbol";
	if (!strncmp(name, "_R", 2) && name[2] && strchr("CMXYNIB", name[2])) {
		c->language = "rust";
		c->encoding = "v0";
		c->decode = rz_demangler_rust;
	} else if (rust_hash(bare)) {
		c->language = "rust";
		c->encoding = "legacy";
		c->decode = rz_demangler_rust;
	} else if (!strncmp(bare, "$s", 2) || !strncmp(bare, "$S", 2) || !strncmp(name, "_T0", 3)) {
		c->language = "swift";
		c->encoding = "swift";
		c->role = swift_role(name);
		c->decode = rz_demangler_swift;
	} else if (!strncmp(name, "_Z", 2)) {
		c->language = "cpp";
		c->encoding = "itanium";
		c->decode = rz_demangler_cxx;
		if (!strncmp(name, "_ZTV", 4)) {
			c->role = "vtable";
		} else if (!strncmp(name, "_ZTI", 4)) {
			c->role = "type_info";
		} else if (!strncmp(name, "_ZTS", 4)) {
			c->role = "type_name";
		}
	} else if (*name == '?') {
		c->language = "cpp";
		c->encoding = "msvc";
		c->decode = rz_demangler_msvc;
		if (!strncmp(name, "??_7", 4)) {
			c->role = "vtable";
		} else if (!strncmp(name, "??_R", 4)) {
			c->role = "type_info";
		}
	} else if ((*bare == '-' || *bare == '+') && bare[1] == '[') {
		c->language = "objc";
		c->encoding = "objc_method";
		c->role = *bare == '+' ? "class_method" : "instance_method";
		c->input = bare;
	} else if (!strncmp(bare, "OBJC_CLASS_$_", 13) || !strncmp(bare, "OBJC_METACLASS_$_", 17)) {
		c->language = "objc";
		c->encoding = "objc_class";
		c->role = bare[5] == 'M' ? "metaclass" : "class";
		c->input = bare;
	} else {
		return false;
	}
	return true;
}

static bool objc_parts(const Candidate *c, char *owner, char *selector) {
	const char *p = c->input;
	if (!strcmp(c->encoding, "objc_class")) {
		const char *start = strchr(p, '$') + 2;
		return *start && rz_str_ncpy(owner, start, NAME_BYTES + 1);
	}
	const char *split = strchr(p + 2, ' ');
	size_t n = strlen(p);
	if (!split || split == p + 2 || split + 2 >= p + n || p[n - 1] != ']') {
		return false;
	}
	size_t length = split - (p + 2);
	memcpy(owner, p + 2, length);
	owner[length] = 0;
	length = p + n - 2 - split;
	memcpy(selector, split + 1, length);
	selector[length] = 0;
	return true;
}

static void emit(PJ *j, RzMcp *mcp, const RzBinSymbol *symbol, const Candidate *c,
	size_t index, const char *decoded, const char *owner, const char *selector) {
	pj_o(j);
	pj_kn(j, "symbol_index", index);
	pj_ks(j, "language", c->language);
	pj_ks(j, "encoding", c->encoding);
	pj_ks(j, "role", c->role);
	pj_ks(j, "raw", symbol->name);
	pj_ks(j, "status", decoded ? "decoded" : "unresolved");
	if (decoded) {
		pj_ks(j, "display", decoded);
		if (*owner) {
			pj_ks(j, "class", owner);
		}
		if (*selector) {
			pj_ks(j, "selector", selector);
		}
	}
	pj_kb(j, "imported", symbol->is_imported);
	rz_mcp_symbol_location(j, mcp, symbol);
	pj_end(j);
}

#define SYMBOL_WINDOW_DEFAULT 16384

/** Windows bound work before demangling; result offsets stay relative to the filtered window. */
static bool symbol_window(const RzJson *args, ut64 *begin, ut64 *end) {
	const RzJson *start = json_get(args, "scan_start");
	const RzJson *count = json_get(args, "scan_count");
	*begin = start ? start->num.u_value : 0;
	*end = *begin + (count ? count->num.u_value : SYMBOL_WINDOW_DEFAULT);
	return start || count;
}

/** Read only the active loader's symbol vector. No language runtime, subprocess or target execution. */
RZ_IPI RZ_OWN char *rz_mcp_language_symbols(RzMcp *mcp, const RzJson *args, const char **error) {
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	const RzPVector *symbols = obj && obj->plugin && obj->plugin->symbols ? rz_bin_object_get_symbols(obj) : NULL;
	const char *language = json_string(args, "symbol_language");
	const char *pattern = json_string(args, "pattern");
	const RzJson *start = json_get(args, "offset"), *count = json_get(args, "limit");
	ut64 offset = start ? start->num.u_value : 0;
	size_t limit = count ? count->num.u_value : 20;
	if (pattern && (!*pattern || strlen(pattern) > 128)) {
		*error = "invalid_symbol_pattern";
		return NULL;
	}
	PJ *j = pj_new();
	if (!j) {
		*error = "resource_limit";
		return NULL;
	}
	pj_o(j);
	pj_ks(j, "provider", "rizin");
	pj_ks(j, "target_sha256", mcp->sha256);
	pj_kb(j, "static_analysis", true);
	pj_kb(j, "source_bytes_modified", false);
	bool full = false;
	pj_ko(j, "result");
	pj_ks(j, "source", "loader_symbols");
	pj_ks(j, "limitations", "Language and role are spelling candidates; no runtime binding, inheritance or type layout is implied.");
	pj_ka(j, "items");
	size_t total = 0, emitted = 0, bytes = 0, attempts = 0, unresolved = 0, skipped = 0;
	size_t initial_addresses = mcp->address_count;
	size_t n = symbols ? rz_pvector_len(symbols) : 0;
	ut64 begin, end;
	bool window = symbol_window(args, &begin, &end);
	if (window) {
		if (n > UT32_MAX) {
			goto budget;
		}
		n = RZ_MIN(n, end);
	} else if (n > 262144) {
		goto budget;
	}
	for (size_t i = begin; i < n; i++) {
		RzBinSymbol *s = rz_pvector_at(symbols, i);
		if (!s || !s->name || !*s->name) {
			continue;
		}
		size_t length = strlen(s->name);
		if ((bytes += length) > SYMBOL_BYTES) {
			goto budget;
		}
		if (length > NAME_BYTES || !rz_str_is_utf8(s->name)) {
			skipped++;
			continue;
		}
		Candidate c = { 0 };
		if (!classify(&c, s->name) || (language && strcmp(language, c.language))) {
			continue;
		}
		if (++attempts > 32768) {
			goto budget;
		}
		char owner[NAME_BYTES + 1] = { 0 }, selector[NAME_BYTES + 1] = { 0 };
		char *owned = c.decode ? c.decode(c.input, RZ_DEMANGLER_FLAG_BASE) : NULL;
		const char *decoded = c.decode ? owned : objc_parts(&c, owner, selector) ? c.input
											 : NULL;
		if (owned && (bytes += strlen(owned)) > SYMBOL_BYTES) {
			free(owned);
			goto budget;
		}
		if (decoded && (!*decoded || strlen(decoded) > 4096 || !rz_str_is_utf8(decoded) || (owned && !strcmp(owned, c.input)))) {
			decoded = NULL;
		}
		if (!decoded) {
			unresolved++;
		}
		if ((!pattern || strstr(s->name, pattern) || (decoded && strstr(decoded, pattern))) &&
			total++ >= offset && emitted < limit && !full) {
			PJ *row = pj_new();
			if (!row) {
				free(owned);
				goto budget;
			}
			size_t before = mcp->address_count;
			emit(row, mcp, s, &c, i, decoded, owner, selector);
			if (!rz_mcp_append_symbol(j, row, &full)) {
				free(owned);
				goto budget;
			}
			if (full) {
				mcp->address_count = before;
			} else {
				emitted++;
			}
		}
		free(owned);
	}
	pj_end(j);
	bool partial = !symbols || skipped || unresolved;
	const char *status = !symbols ? "unsupported" : partial ? "partial"
		: total                                         ? "ok"
								: "no_match";
	pj_ks(j, "status", status);
	if (!symbols) {
		pj_ks(j, "reason", obj && obj->plugin && obj->plugin->symbols ? "symbol_table_unavailable" : "loader_without_symbols");
	}
	if (window) {
		size_t indexed = symbols ? rz_pvector_len(symbols) : 0;
		pj_kn(j, "indexed_symbols", indexed);
		pj_kn(j, "scan_start", begin);
		pj_kn(j, "scanned", n > begin ? n - begin : 0);
		if (n < indexed) {
			pj_kn(j, "next_scan_start", n);
		} else {
			pj_knull(j, "next_scan_start");
		}
	}
	pj_kn(j, "unresolved", unresolved);
	pj_kn(j, "skipped", skipped);
	pj_kn(j, "total", total);
	pj_kn(j, "offset", offset);
	pj_kn(j, "limit", limit);
	if (full) {
		pj_ks(j, "page_reason", "byte_budget");
	}
	if (offset + emitted < total) {
		pj_kn(j, "next_offset", offset + emitted);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", partial);
	pj_end(j);
	return pj_drain(j);
budget:
	mcp->address_count = initial_addresses;
	pj_free(j);
	*error = "symbol_budget_exceeded";
	return NULL;
}

#define SYMBOL_PAGE_BYTES (512 * 1024)
#define SYMBOL_ROW_BYTES  (80 * 1024)
#define SYMBOL_TRAILER    1024

/** Consume one complete row. Never publish a prefix of a spelling or address. */
RZ_IPI bool rz_mcp_append_symbol(PJ *page, PJ *row, bool *full) {
	size_t bytes = rz_strbuf_length(&row->sb);
	bool valid = bytes && bytes <= SYMBOL_ROW_BYTES;
	if (valid) {
		*full = rz_strbuf_length(&page->sb) + bytes + SYMBOL_TRAILER > SYMBOL_PAGE_BYTES;
		if (!*full) {
			pj_j(page, pj_string(row));
		}
	}
	pj_free(row);
	return valid;
}

static bool equal(const RzJson *obj, const char *key, const char *expected) {
	const char *value = json_string(obj, key);
	return value && !strcmp(value, expected);
}

static bool flag(const RzJson *obj, const char *key, bool expected) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_BOOLEAN && v->num.u_value == expected;
}

static ut64 ordinal(const RzJson *obj, const char *key) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0 ? v->num.u_value : UT64_MAX;
}

static bool spelling(const char *value, size_t max) {
	return value && *value && strlen(value) <= max && rz_str_is_utf8(value);
}

/** Recheck spelling classifications without invoking a demangler in the supervisor. */
static bool valid_candidate(const RzJson *row, const RzJson *args) {
	const char *raw = json_string(row, "raw"), *decoded = json_string(row, "display");
	const char *language = json_string(args, "symbol_language"), *pattern = json_string(args, "pattern");
	Candidate c = { 0 };
	if (!spelling(raw, NAME_BYTES) || !classify(&c, raw) || !equal(row, "language", c.language) ||
		!equal(row, "encoding", c.encoding) || !equal(row, "role", c.role) ||
		(language && strcmp(language, c.language)) || (pattern && !strstr(raw, pattern) && (!decoded || !strstr(decoded, pattern))) ||
		(!flag(row, "imported", false) && !flag(row, "imported", true)) ||
		!equal(row, "status", decoded ? "decoded" : "unresolved") ||
		(decoded ? !spelling(decoded, 4096) : json_get(row, "display") != NULL)) {
		return false;
	}
	if (c.decode) {
		return (!decoded || strcmp(decoded, c.input)) && !json_get(row, "class") && !json_get(row, "selector");
	}
	char owner[NAME_BYTES + 1] = { 0 }, selector[NAME_BYTES + 1] = { 0 };
	bool parsed = objc_parts(&c, owner, selector);
	return (parsed ? equal(row, "display", c.input) : !decoded) &&
		(parsed && *owner ? equal(row, "class", owner) : !json_get(row, "class")) &&
		(parsed && *selector ? equal(row, "selector", selector) : !json_get(row, "selector"));
}

static bool valid_method(const RzJson *row, const RzJson *args) {
	const char *fields[] = { "class", "selector", "dispatch" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		const char *filter = json_string(args, fields[i]);
		const char *value = json_string(row, fields[i]);
		if (!spelling(value, 1024) || !strcmp(value, "some_encrypted_data") || (filter && strcmp(filter, value))) {
			return false;
		}
	}
	// Reject out-of-filter worker rows before publishing their address handles.
	const char *pattern = json_string(args, "pattern");
	if (pattern && !rz_str_casestr(json_string(row, "class"), pattern) &&
		!rz_str_casestr(json_string(row, "selector"), pattern)) {
		return false;
	}
	const RzJson *imp = json_get(row, "imp_va");
	return imp && imp->type == RZ_JSON_INTEGER && imp->num.dbl_value >= 0 && equal(row, "basis", "derived") &&
		!rz_str_startswith(json_string(row, "class"), "UnnamedClass") &&
		(!json_get(row, "superclass") || spelling(json_string(row, "superclass"), 1024)) &&
		(equal(row, "dispatch", "class") || equal(row, "dispatch", "instance"));
}

/** Validate the actual page, not only the outer record, before retaining evidence. */
RZ_IPI bool rz_mcp_valid_symbol_page(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name, size_t bytes) {
	bool methods = !strcmp(name, "query_objc_methods"), cpp = !strcmp(name, "query_cpp_classes");
	const RzJson *page = json_get(payload, "result");
	const RzJson *items = json_get(page, "items"), *next = json_get(page, "next_offset");
	ut64 offset = json_get(args, "offset") ? ordinal(args, "offset") : 0;
	ut64 limit = json_get(args, "limit") ? ordinal(args, "limit") : 20;
	ut64 total = ordinal(page, "total"), skipped = ordinal(page, "skipped");
	if (bytes > SYMBOL_PAGE_BYTES || !equal(payload, "provider", "rizin") || !equal(payload, "target_sha256", slot->target_id) ||
		!flag(payload, "static_analysis", true) || !flag(payload, "source_bytes_modified", false) ||
		!spelling(json_string(page, "limitations"), 512) || !items || items->type != RZ_JSON_ARRAY || !next ||
		ordinal(page, "offset") != offset || ordinal(page, "limit") != limit || total > 262144) {
		return false;
	}
	ut64 count = items->children.count;
	ut64 expected = offset < total ? RZ_MIN(total - offset, limit) : 0;
	bool short_page = count && count < expected && bytes > SYMBOL_PAGE_BYTES - SYMBOL_ROW_BYTES - SYMBOL_TRAILER;
	if (count > expected || (count < expected && !short_page) ||
		(short_page ? !equal(page, "page_reason", "byte_budget") : json_get(page, "page_reason") != NULL) ||
		(offset + count < total ? ordinal(page, "next_offset") != offset + count : next->type != RZ_JSON_NULL)) {
		return false;
	}
	if (cpp) {
		return rz_mcp_valid_cpp(payload, args, slot);
	}
	if (skipped > 327680 || !equal(page, "source", methods ? "mach_o_objc_method_lists" : "loader_symbols")) {
		return false;
	}
	bool unsupported = equal(page, "status", "unsupported");
	ut64 begin, end;
	if (!methods && symbol_window(args, &begin, &end)) {
		ut64 indexed = ordinal(page, "indexed_symbols");
		const RzJson *more = json_get(page, "next_scan_start");
		end = RZ_MIN(end, indexed);
		ut64 scanned = end > begin ? end - begin : 0;
		if (indexed > UT32_MAX || (unsupported && indexed) || !more ||
			ordinal(page, "scan_start") != begin || ordinal(page, "scanned") != scanned ||
			total + skipped > scanned || ordinal(page, "unresolved") > scanned - skipped ||
			(end < indexed ? ordinal(page, "next_scan_start") != end : more->type != RZ_JSON_NULL)) {
			return false;
		}
	} else {
		begin = 0;
		end = 262144;
	}
	ut64 classes = ordinal(page, "indexed_classes"), previous = 0, unresolved = 0, unmapped = 0;
	for (const RzJson *row = items->children.first; row; row = row->next) {
		ut64 index = ordinal(row, methods ? "method_index" : "symbol_index");
		size_t fields = methods ? 7 + !!json_get(row, "superclass")
					: 7 + !!json_get(row, "display") + !!json_get(row, "class") + !!json_get(row, "selector");
		if (index < begin || index >= end || !rz_mcp_valid_location(row, slot, methods ? "imp_va" : NULL, fields)) {
			return false;
		}
		if (methods) {
			ut64 owner = ordinal(row, "class_index");
			if (owner >= classes || !valid_method(row, args)) {
				return false;
			}
			index += owner * 262144;
			unmapped += flag(row, "mapped", false);
		} else {
			if (!valid_candidate(row, args)) {
				return false;
			}
			unresolved += equal(row, "status", "unresolved");
		}
		if (row != items->children.first && index <= previous) {
			return false;
		}
		previous = index;
	}
	bool partial = unsupported || skipped;
	if (unsupported && (total || skipped)) {
		return false;
	}
	if (methods) {
		ut64 incomplete = ordinal(page, "incomplete_classes");
		bool unavailable = equal(page, "reason", "no_indexed_methods_for_metadata");
		if ((!slot->mach_o && !unsupported) || classes > 65536 || incomplete > classes || skipped > 262144 - total + classes || (!classes && (total || skipped)) || ordinal(page, "unmapped_on_page") != unmapped ||
			(unsupported                  ? classes || !equal(page, "reason", "requires_mach_o_class_loader")
					: unavailable ? total != 0
					: incomplete  ? !equal(page, "reason", "incomplete_method_lists")
						      : json_get(page, "reason") != NULL)) {
			return false;
		}
		partial |= unavailable || incomplete || unmapped;
	} else {
		ut64 failures = ordinal(page, "unresolved");
		if (failures > 32768 || failures < unresolved || total > 32768 || failures + count - unresolved > 32768 ||
			skipped > 262144 - RZ_MAX(total, failures + count - unresolved) ||
			(!json_get(args, "pattern") && (failures > total || (count == total && failures != unresolved))) ||
			(unsupported ? failures || (!equal(page, "reason", "symbol_table_unavailable") && !equal(page, "reason", "loader_without_symbols"))
				     : json_get(page, "reason") != NULL)) {
			return false;
		}
		partial |= failures != 0;
	}
	return flag(payload, "partial", partial) && equal(page, "status", unsupported ? "unsupported" : partial ? "partial"
								    : total                                     ? "ok"
														: "no_match");
}
