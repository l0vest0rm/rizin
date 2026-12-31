// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"

static bool usable(const char *value) {
	return value && *value && strlen(value) <= 1024 && rz_str_is_utf8(value) &&
		strcmp(value, "some_encrypted_data");
}

static bool objc_sections(RzBinObject *obj) {
	void **it;
	if (obj->sections) {
		rz_pvector_foreach (obj->sections, it) {
			RzBinSection *s = *it;
			if (s->name && s->size && (rz_str_endswith(s->name, "__objc_classlist") || rz_str_endswith(s->name, "__objc_catlist"))) {
				return true;
			}
		}
	}
	return false;
}

/** Preserve every declaration, including duplicate selectors and unmapped IMPs. */
static bool method_row(PJ *j, RzMcp *mcp, const RzBinClass *klass, const RzBinSymbol *method,
	size_t owner, size_t index, const char *dispatch) {
	pj_o(j);
	pj_kn(j, "class_index", owner);
	pj_kn(j, "method_index", index);
	pj_ks(j, "class", klass->name);
	if (usable(klass->super)) {
		pj_ks(j, "superclass", klass->super);
	}
	pj_ks(j, "selector", method->name);
	pj_ks(j, "dispatch", dispatch);
	pj_kn(j, "imp_va", method->vaddr);
	pj_ks(j, "basis", "derived");
	ut64 address;
	const char *reason = rz_mcp_code_address(mcp, method->vaddr, true, &address);
	if (reason) {
		pj_kb(j, "mapped", false);
		pj_ks(j, "mapping_reason", reason);
	} else {
		// Class methods from the Mach-O loader carry a VA, not a symbol file offset.
		RzBinSymbol location = { .vaddr = method->vaddr, .paddr = UT64_MAX };
		rz_mcp_symbol_location(j, mcp, &location);
	}
	pj_end(j);
	return !reason;
}

/** Read indexed Objective-C method lists, never synthesizing them from symbol spellings. */
RZ_IPI RZ_OWN char *rz_mcp_objc_methods(RzMcp *mcp, const RzJson *args, const char **error) {
	const char *pattern = json_string(args, "pattern");
	const char *owner = json_string(args, "class");
	const char *selector = json_string(args, "selector");
	const char *dispatch = json_string(args, "dispatch");
	const RzJson *start = json_get(args, "offset"), *count = json_get(args, "limit");
	ut64 offset = start ? start->num.u_value : 0;
	size_t limit = count ? count->num.u_value : 20;
	if ((pattern && !usable(pattern)) || (owner && !usable(owner)) || (selector && !usable(selector))) {
		*error = "invalid_method_selector";
		return NULL;
	}
	RzBinObject *obj = rz_bin_cur_object(mcp->core->bin);
	const char *loader = obj && obj->plugin ? obj->plugin->name : NULL;
	bool supported = loader && (!strcmp(loader, "mach0") || !strcmp(loader, "mach064")) && obj->plugin->classes;
	const RzPVector *classes = supported ? rz_bin_object_get_classes(obj) : NULL;
	size_t n = classes ? rz_pvector_len(classes) : 0;
	size_t initial = mcp->address_count;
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
	pj_ks(j, "source", "mach_o_objc_method_lists");
	pj_ks(j, "limitations", "Indexed method lists only; missing entries, runtime overrides and dynamic dispatch cannot be ruled out.");
	pj_ka(j, "items");
	size_t total = 0, emitted = 0, missing = 0, unmapped = 0, visited = 0, incomplete = 0;
	if (n > 65536) {
		goto budget;
	}
	for (size_t i = 0; i < n; i++) {
		RzBinClass *klass = rz_pvector_at(classes, i);
		if (!klass || !usable(klass->name) || rz_str_startswith(klass->name, "UnnamedClass")) {
			missing++;
			continue;
		}
		incomplete += klass->methods_incomplete;
		if (!klass->methods) {
			continue;
		}
		// Test the owner once; a matching class includes all its eligible methods.
		bool match_selector = pattern && !rz_str_casestr(klass->name, pattern);
		RzListIter *it;
		RzBinSymbol *method;
		size_t index = 0;
		rz_list_foreach (klass->methods, it, method) {
			if (++visited > 262144) {
				goto budget;
			}
			size_t ordinal = index++;
			if (!method || !usable(method->name)) {
				missing++;
				continue;
			}
			const char *kind = method->method_flags & RZ_BIN_METH_CLASS ? "class" : "instance";
			if ((owner && strcmp(owner, klass->name)) || (selector && strcmp(selector, method->name)) ||
				(match_selector && !rz_str_casestr(method->name, pattern)) ||
				(dispatch && strcmp(dispatch, kind)) || total++ < offset || emitted >= limit || full) {
				continue;
			}
			PJ *row = pj_new();
			if (!row) {
				goto budget;
			}
			size_t before = mcp->address_count;
			bool mapped = method_row(row, mcp, klass, method, i, ordinal, kind);
			if (!rz_mcp_append_symbol(j, row, &full)) {
				goto budget;
			}
			if (full) {
				mcp->address_count = before;
			} else {
				unmapped += !mapped;
				emitted++;
			}
		}
	}
	pj_end(j);
	bool unavailable = supported && !visited && objc_sections(obj);
	bool partial = !supported || unavailable || missing || unmapped || incomplete;
	const char *status = !supported ? "unsupported" : partial ? "partial"
		: total                                           ? "ok"
								  : "no_match";
	pj_ks(j, "status", status);
	if (!supported) {
		pj_ks(j, "reason", "requires_mach_o_class_loader");
	} else if (unavailable) {
		pj_ks(j, "reason", "no_indexed_methods_for_metadata");
	} else if (incomplete) {
		pj_ks(j, "reason", "incomplete_method_lists");
	}
	pj_kn(j, "indexed_classes", n);
	pj_kn(j, "incomplete_classes", incomplete);
	pj_kn(j, "skipped", missing);
	pj_kn(j, "unmapped_on_page", unmapped);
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
	mcp->address_count = initial;
	pj_free(j);
	*error = "method_budget_exceeded";
	return NULL;
}
