// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include <rz_core.h>
#include <rz_util/rz_annotated_code.h>
#include <rz_cmd.h>
#include <rz_lib.h>
#include <rz_build_version.h>
#include <rz_util/rz_sys.h>

/** Deterministic provider responses for stdio tests, never installed with Rizin. */
static RzCmdStatus fixture_code(RzCore *core, int argc, const char **argv) {
	if (core->offset == 0x1040 || core->offset == 0x1060 || core->offset == 0x1080) {
		char *line = core->offset == 0x1080 ? rz_str_repeat("\x01", 384)
			: core->offset == 0x1060    ? rz_str_repeat("x\nx\nx\n", 21846)
						    : rz_str_repeat("中文\t", 900);
		if (!line) {
			return RZ_CMD_STATUS_ERROR;
		}
		RzAnnotatedCode *long_code = rz_annotated_code_new(line);
		if (!long_code) {
			free(line);
			return RZ_CMD_STATUS_ERROR;
		}
		rz_core_annotated_code_print_json(long_code, core->cons);
		rz_annotated_code_free(long_code);
		return RZ_CMD_STATUS_OK;
	}
	if (core->offset == 0x1050) {
		// Commit pages while silent, so only a supervisor timer can detect pressure.
		const size_t bytes = 64 * 1024 * 1024;
		volatile ut8 *scratch = malloc(bytes);
		if (!scratch) {
			return RZ_CMD_STATUS_ERROR;
		}
		for (size_t i = 0; i < bytes; i += 4096) {
			scratch[i] = 1;
		}
		rz_sys_sleep(5);
		free((void *)scratch);
		return RZ_CMD_STATUS_ERROR;
	}
	if (core->offset == 0x1030) {
		rz_sys_sleep(5);
		return RZ_CMD_STATUS_ERROR;
	}
	if (core->offset == 0x1020) {
		rz_cons_println(core->cons, "{\"error\":\"no output\"}");
		return RZ_CMD_STATUS_OK;
	}
	const char *text = "int demo(int arg) {\n  /* 示例 */ int value = arg;\n  return value;\n}\n";
	RzAnnotatedCode *code = rz_annotated_code_new(rz_str_dup(text));
	if (!code) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzCodeAnnotation datatype = {
		.start = 0, .end = 3, .type = RZ_CODE_ANNOTATION_TYPE_SYNTAX_HIGHLIGHT,
		.syntax_highlight.type = RZ_SYNTAX_HIGHLIGHT_TYPE_DATATYPE
	};
	rz_annotated_code_add_annotation(code, &datatype);
	RzCodeAnnotation function = {
		.start = 4, .end = 8, .type = RZ_CODE_ANNOTATION_TYPE_FUNCTION_NAME,
		.reference.name = rz_str_dup("demo"), .reference.offset = core->offset
	};
	rz_annotated_code_add_annotation(code, &function);
	size_t param = strstr(text, "arg") - text;
	size_t local = strstr(text, "value") - text;
	size_t end = strstr(text, "return") - text;
	RzCodeAnnotation span = {
		.start = local, .end = end + 6, .type = RZ_CODE_ANNOTATION_TYPE_OFFSET, .offset.offset = core->offset
	};
	rz_annotated_code_add_annotation(code, &span);
	span.end = local + 5;
	rz_annotated_code_add_annotation(code, &span);
	span.offset.offset += 5;
	rz_annotated_code_add_annotation(code, &span);
	if (core->offset == 0x1010) {
		// Deliberately disagree with the provider annotation in this isolated test worker.
		RzAnalysisFunction *f = rz_analysis_get_function_at(core->analysis, core->offset);
		if (f && !f->ret_type) {
			RzTypeDB *db = rz_analysis_get_type_db(core->analysis);
			if (!rz_type_db_get_base_type(db, "void")) {
				RzBaseType *type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
				if (!type) {
					rz_annotated_code_free(code);
					return RZ_CMD_STATUS_ERROR;
				}
				type->name = rz_str_dup("void");
				rz_type_db_save_base_type(db, type);
			}
			f->ret_type = rz_type_identifier_of_base_type_str(db, "void");
		}
		span.start = strstr(text, "示") - text + 1;
		rz_annotated_code_add_annotation(code, &span);
		span.start = 0;
		span.end = strlen(text) + 1;
		rz_annotated_code_add_annotation(code, &span);
	}
	RzCodeAnnotation variable = {
		.start = param, .end = param + 3, .type = RZ_CODE_ANNOTATION_TYPE_FUNCTION_PARAMETER, .variable.name = rz_str_dup("arg")
	};
	datatype.start = param - 4;
	datatype.end = param - 1;
	rz_annotated_code_add_annotation(code, &datatype);
	rz_annotated_code_add_annotation(code, &variable);
	datatype.start = local - 4;
	datatype.end = local - 1;
	rz_annotated_code_add_annotation(code, &datatype);
	variable.start = local;
	variable.end = local + 5;
	variable.type = RZ_CODE_ANNOTATION_TYPE_LOCAL_VARIABLE;
	variable.variable.name = rz_str_dup("value");
	rz_annotated_code_add_annotation(code, &variable);
	rz_core_annotated_code_print_json(code, core->cons);
	rz_annotated_code_free(code);
	return RZ_CMD_STATUS_OK;
}

static bool fixture_init(RzCore *core, void **user) {
	static const RzCmdDescArg args[] = { { 0 } };
	static const RzCmdDescHelp help = { .summary = "Test provider", .args = args };
	*user = rz_core_plugin_cmd_desc_argv_new(core, "pdgj", fixture_code, &help);
	return *user != NULL;
}

static bool fixture_fini(RzCore *core, void *user) {
	return rz_core_plugin_cmd_desc_remove(core, user);
}

static RzCorePlugin fixture = {
	.name = "mcp-test-provider",
	.desc = "MCP test fixture",
	.author = "Rizin contributors",
	.license = "LGPL-3.0-only",
	.version = "fixture-1",
	.init = fixture_init,
	.fini = fixture_fini,
};

RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_CORE,
	.data = &fixture,
	.version = RZ_VERSION,
};
