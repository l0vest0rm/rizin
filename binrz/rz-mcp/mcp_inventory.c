// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"

/** A missing loader callback is not evidence of an empty import or symbol table. */
RZ_IPI bool rz_mcp_inventory_unsupported(RzCore *core, const char *command) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzBinPlugin *loader = obj ? obj->plugin : NULL;
	return (!strcmp(command, "iij") && (!loader || !loader->imports)) ||
		(!strcmp(command, "iEj") && (!loader || !loader->symbols)) ||
		(!strcmp(command, "iSj") && (!loader || !loader->sections));
}

static const struct {
	const char *kind;
	const char *command;
} indexes[] = {
	{ "functions", "aflj" },
	{ "imports", "iij" },
	{ "exports", "iEj" },
	{ "strings", "izj" },
	{ "sections", "iSj" }
};

RZ_IPI const char *rz_mcp_inventory_command(const char *kind) {
	for (size_t i = 0; kind && i < RZ_ARRAY_SIZE(indexes); i++) {
		if (!strcmp(kind, indexes[i].kind)) {
			return indexes[i].command;
		}
	}
	return NULL;
}

static const struct {
	const char *name;
	const char *terms[8];
} rules[] = {
	{ "network", { "socket", "connect", "send", "recv", "http", "dns" } },
	{ "file_io", { "open", "read", "write", "fopen", "unlink" } },
	{ "process_creation", { "exec", "spawn", "fork", "system", "popen" } },
	{ "crypto", { "crypt", "sha", "aes", "des", "md5", "rsa" } },
	{ "anti_debug", { "ptrace", "sysctl", "debug", "isDebugger" } },
	{ "persistence", { "launch", "service", "registry", "startup" } }
};

typedef struct {
	const char *name;
	const char *term;
	size_t index;
} ImportMatch;

/** Term order, not substring position, breaks ties within a rule. */
static const char *first_term(size_t rule, const char *name) {
	for (size_t k = 0; rules[rule].terms[k]; k++) {
		const char *term = rules[rule].terms[k];
		if (rz_str_casestr(name, term)) {
			return term;
		}
	}
	return NULL;
}

typedef struct {
	ImportMatch matches[RZ_ARRAY_SIZE(rules)];
	char names[RZ_ARRAY_SIZE(rules)][4097];
} ImportScan;

/** Copy only the first matched name per rule; each parsed row expires after this visit. */
static const char *classify_import(void *user, const RzJson *item, size_t index) {
	ImportScan *scan = user;
	ImportMatch *matches = scan->matches;
	const char *name = json_string(item, "name");
	if (!name || !*name) {
		return "missing_import_name";
	}
	if (strlen(name) > 4096) {
		return "import_name_too_large";
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules); i++) {
		if (matches[i].name) {
			continue;
		}
		const char *term = first_term(i, name);
		if (term) {
			memcpy(scan->names[i], name, strlen(name) + 1);
			matches[i] = (ImportMatch){ scan->names[i], term, index };
		}
	}
	return NULL;
}

/** A failed or incomplete scan cannot substantiate either a match or a negative. */
static const char *capabilities(PJ *j, RzMcp *mcp) {
	ImportScan scan = { 0 };
	bool unsupported = rz_mcp_inventory_unsupported(mcp->core, "iij");
	size_t count = 0;
	const char *error = unsupported ? "loader_callback_absent" : rz_mcp_scan_inventory(mcp->core, "iij", classify_import, &scan, &count);
	if (error && !unsupported) {
		return error;
	}
	const char *status = unsupported ? "unsupported" : "no_match";
	pj_ka(j, "capabilities");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules); i++) {
		const ImportMatch *match = scan.matches + i;
		pj_o(j);
		pj_ks(j, "name", rules[i].name);
		pj_ks(j, "basis", error ? "unknown" : "heuristic");
		pj_ks(j, "status", error ? status : match->name ? "ok"
								: "no_match");
		if (error) {
			pj_ks(j, "reason", error);
		} else if (match->name) {
			status = "ok";
			pj_kn(j, "import_index", match->index);
			pj_ks(j, "import_name", match->name);
			pj_ks(j, "matched_term", match->term);
		}
		pj_end(j);
	}
	pj_end(j);
	if (error) {
		pj_ks(j, "reason", error);
	} else {
		pj_kn(j, "imports_scanned", count);
	}
	pj_ks(j, "status", status);
	pj_kb(j, "partial", error != NULL);
	pj_ks(j, "limitations", "First case-insensitive substring match per rule in import names only; neither proof nor exclusion of runtime behavior");
	return NULL;
}

/** Hold only one provider buffer at a time. Never substitute zero for an unavailable count. */
static void analysis_status(PJ *j, RzMcp *mcp) {
	bool analyzed = strcmp(mcp->profile, "none") != 0;
	bool partial = false;
	pj_ks(j, "analysis_profile", mcp->profile);
	pj_kb(j, "profile_completed", analyzed);
	pj_ka(j, "indexes");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(indexes); i++) {
		const char *command = indexes[i].command;
		const char *reason = NULL;
		const char *status = "ok";
		size_t count = 0;
		if (!analyzed && !strcmp(command, "aflj")) {
			reason = "analysis_required";
			status = "not_analyzed";
		} else if (rz_mcp_inventory_unsupported(mcp->core, command)) {
			reason = "loader_callback_absent";
			status = "unsupported";
		} else {
			reason = rz_mcp_scan_inventory(mcp->core, command, NULL, NULL, &count);
			status = reason ? "failed" : count ? "ok"
							   : "no_match";
		}
		pj_o(j);
		pj_ks(j, "kind", indexes[i].kind);
		pj_ks(j, "source", command);
		pj_ks(j, "status", status);
		pj_ks(j, "basis", reason ? "unknown" : "derived");
		if (reason) {
			partial = true;
			pj_ks(j, "reason", reason);
		} else {
			pj_kn(j, "count", count);
		}
		pj_end(j);
	}
	pj_end(j);
	const char *coverage = rz_mcp_coverage(j, mcp, NULL);
	if (!coverage) {
		pj_knull(j, "coverage");
		pj_ks(j, "coverage_status", "unavailable");
		pj_ks(j, "reason", "coverage_unavailable");
	}
	pj_kb(j, "partial", partial || !coverage || strcmp(coverage, "ok"));
	pj_ks(j, "limitations", "Counts are static indexes; they do not prove execution, reachability, or complete analysis");
}

RZ_IPI const char *rz_mcp_inventory_report(PJ *j, RzMcp *mcp, bool classify) {
	pj_o(j);
	if (classify) {
		const char *error = capabilities(j, mcp);
		if (error) {
			return error;
		}
	} else {
		analysis_status(j, mcp);
	}
	pj_end(j);
	return NULL;
}

/** Validate the typed fields and their relationships before issuing an evidence ID. */
static bool valid_capabilities(const RzJson *report) {
	const RzJson *rows = json_get(report, "capabilities");
	const RzJson *count = json_get(report, "imports_scanned");
	bool unsupported = json_get(report, "partial")->num.u_value;
	if (rows->children.count != RZ_ARRAY_SIZE(rules) ||
		(unsupported ? count != NULL : !count || count->type != RZ_JSON_INTEGER || count->num.u_value > MCP_INVENTORY_ROWS)) {
		return false;
	}
	if (unsupported ? !RZ_STR_EQ(json_string(report, "reason"), "loader_callback_absent") : json_get(report, "reason") != NULL) {
		return false;
	}
	ImportMatch matches[RZ_ARRAY_SIZE(rules)] = { 0 };
	bool any = false;
	size_t i = 0;
	for (const RzJson *row = rows->children.first; row; row = row->next, i++) {
		const RzJson *index = json_get(row, "import_index");
		const char *term = json_string(row, "matched_term");
		const char *name = json_string(row, "import_name");
		const char *status = json_string(row, "status");
		if (!RZ_STR_EQ(json_string(row, "name"), rules[i].name) ||
			!RZ_STR_EQ(json_string(row, "basis"), unsupported ? "unknown" : "heuristic") ||
			(unsupported ? !RZ_STR_EQ(json_string(row, "reason"), "loader_callback_absent") : json_get(row, "reason") != NULL)) {
			return false;
		}
		if (unsupported || !index) {
			if (index || json_get(row, "import_name") || json_get(row, "matched_term") ||
				!RZ_STR_EQ(status, unsupported ? "unsupported" : "no_match")) {
				return false;
			}
			continue;
		}
		if (index->type != RZ_JSON_INTEGER || index->num.u_value >= count->num.u_value ||
			!RZ_STR_EQ(status, "ok") || !name || !term || strlen(name) > 4096 ||
			!RZ_STR_EQ(first_term(i, name), term)) {
			return false;
		}
		matches[i] = (ImportMatch){ name, term, (size_t)index->num.u_value };
		any = true;
	}
	// All reported names are witnesses for every rule, even those claiming no match.
	// Names not present in the reply cannot be verified here.
	for (i = 0; i < RZ_ARRAY_SIZE(matches); i++) {
		const ImportMatch *hit = &matches[i];
		if (!hit->name) {
			continue;
		}
		for (size_t k = 0; k < RZ_ARRAY_SIZE(matches); k++) {
			const ImportMatch *other = &matches[k];
			if (other->name && other->index == hit->index && strcmp(other->name, hit->name)) {
				return false;
			}
			if ((!other->name || other->index > hit->index) && first_term(k, hit->name)) {
				return false;
			}
		}
	}
	const char *expected = unsupported ? "unsupported" : (any ? "ok" : "no_match");
	return RZ_STR_EQ(json_string(report, "status"), expected);
}

/** Only callback-backed indexes can be unsupported; scanner failures are distinct. */
static bool valid_index_failure(const RzJson *row, bool pending, const char *command) {
	const char *status = json_string(row, "status");
	const char *reason = json_string(row, "reason");
	if (pending) {
		return RZ_STR_EQ(status, "not_analyzed") && RZ_STR_EQ(reason, "analysis_required");
	}
	if (RZ_STR_EQ(status, "unsupported")) {
		return RZ_STR_EQ(reason, "loader_callback_absent") &&
			(!strcmp(command, "iij") || !strcmp(command, "iEj") || !strcmp(command, "iSj"));
	}
	return RZ_STR_EQ(status, "failed") && (RZ_STR_EQ(reason, "provider_failed") || RZ_STR_EQ(reason, "inventory_budget_exceeded") || RZ_STR_EQ(reason, "invalid_inventory"));
}

/** Called after the registry has checked the required top-level types. */
RZ_IPI bool rz_mcp_valid_inventory_report(const RzJson *report, bool classify) {
	if (classify) {
		return valid_capabilities(report);
	}
	const RzJson *rows = json_get(report, "indexes");
	bool analyzed = json_get(report, "profile_completed")->num.u_value;
	bool partial = strcmp(json_string(report, "coverage_status"), "ok") != 0;
	if (rows->children.count != RZ_ARRAY_SIZE(indexes) || analyzed == !strcmp(json_string(report, "analysis_profile"), "none")) {
		return false;
	}
	size_t i = 0;
	for (const RzJson *row = rows->children.first; row; row = row->next, i++) {
		const RzJson *count = json_get(row, "count");
		const char *status = json_string(row, "status");
		bool pending = !analyzed && !strcmp(indexes[i].kind, "functions");
		if (!RZ_STR_EQ(json_string(row, "kind"), indexes[i].kind) ||
			!RZ_STR_EQ(json_string(row, "source"), indexes[i].command) ||
			!RZ_STR_EQ(json_string(row, "basis"), count ? "derived" : "unknown") ||
			pending != RZ_STR_EQ(status, "not_analyzed")) {
			return false;
		}
		if (count) {
			if (count->type != RZ_JSON_INTEGER || count->num.u_value > MCP_INVENTORY_ROWS || json_get(row, "reason") ||
				!RZ_STR_EQ(status, count->num.u_value ? "ok" : "no_match")) {
				return false;
			}
		} else {
			if (!valid_index_failure(row, pending, indexes[i].command)) {
				return false;
			}
			partial = true;
		}
	}
	return partial == json_get(report, "partial")->num.u_value;
}
