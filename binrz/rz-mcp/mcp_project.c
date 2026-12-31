// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_util/rz_file.h>

/** Project paths are host configuration, never paths supplied by a tool or a target. */
RZ_IPI const char *rz_mcp_project_path(void) {
#ifdef RZ_MCP_SQLITE
	const char *path = getenv("RZ_MCP_PROJECT");
#ifdef _WIN32
	bool absolute = path && isalpha((ut8)path[0]) && path[1] == ':' &&
		(path[2] == '/' || path[2] == '\\');
#else
	bool absolute = path && path[0] == '/';
#endif
	if (absolute && rz_str_endswith(path, ".rzmcp")) {
		return path;
	}
#endif
	return NULL;
}

RZ_IPI bool rz_mcp_project_writable(void) {
	const char *permission = getenv("RZ_MCP_PROJECT_WRITE");
	return rz_mcp_project_path() && permission && !strcmp(permission, "1");
}

/** Refuse the database and its sidecars as analysis inputs. */
RZ_IPI bool rz_mcp_project_reserved(const char *path) {
	const char *db = rz_mcp_project_path();
	if (!db || !path) {
		return false;
	}
	size_t n = strlen(db);
	if (!strncmp(path, db, n) && (!path[n] || path[n] == '-')) {
		return true;
	}
#ifndef _WIN32
	struct stat file, project;
	if (!stat(path, &file) && !stat(db, &project)) {
		return file.st_dev == project.st_dev && file.st_ino == project.st_ino;
	}
#endif
	return false;
}

#ifdef RZ_MCP_SQLITE
#include <sqlite3.h>

// A dedicated application ID distinguishes a project from unrelated SQLite databases.
static const char schema[] =
	"BEGIN IMMEDIATE;"
	"PRAGMA application_id=0x525a4d43;"
	"PRAGMA user_version=1;"
	"CREATE TABLE archive(id INTEGER PRIMARY KEY,sha256 TEXT,engine TEXT,config TEXT,"
	"summary TEXT NOT NULL,document TEXT NOT NULL);"
	"CREATE INDEX by_analysis ON archive(sha256,engine,config,id);"
	"COMMIT;";

static const char *open_project(sqlite3 **db, bool write) {
	const char *path = rz_mcp_project_path();
	if (!path) {
		return "project_disabled";
	}
	if (write && !rz_mcp_project_writable()) {
		return "project_read_only";
	}
	struct stat st;
#ifndef _WIN32
	bool exists = !lstat(path, &st);
#else
	bool exists = !stat(path, &st);
#endif
	if (!exists && (errno != ENOENT || !write)) {
		return "project_unavailable";
	}
	if (exists) {
		if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
			return "unsafe_project_path";
		}
		ut8 header[72];
		FILE *f = fopen(path, "rb");
		bool known = f && fread(header, 1, sizeof(header), f) == sizeof(header) &&
			!memcmp(header, "SQLite format 3", 16) && !memcmp(header + 68, "RZMC", 4);
		if (f) {
			fclose(f);
		}
		if (!known) {
			return "not_a_project";
		}
	}
	int flags = write ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
#ifdef SQLITE_OPEN_NOFOLLOW
	flags |= SQLITE_OPEN_NOFOLLOW;
#endif
	if (!exists) {
#ifndef _WIN32
		int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
		if (fd < 0) {
			return "project_create_failed";
		}
		close(fd);
#else
		flags |= SQLITE_OPEN_CREATE;
#endif
	}
	// Resolve the host-selected parent (e.g. /var on macOS), never the final component.
	char *parent = rz_file_dirname(path);
	char *absolute = parent ? rz_file_abspath(parent) : NULL;
	char *filename = absolute ? rz_file_path_join(absolute, rz_file_basename(path)) : NULL;
	free(parent);
	free(absolute);
	int result = filename ? sqlite3_open_v2(filename, db, flags, NULL) : SQLITE_CANTOPEN;
	free(filename);
	if (result != SQLITE_OK) {
		return "project_unavailable";
	}
	sqlite3_limit(*db, SQLITE_LIMIT_LENGTH, 2 * MCP_PROJECT_BYTES);
	sqlite3_db_config(*db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL);
	sqlite3_db_config(*db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL);
	sqlite3_db_config(*db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, NULL);
	if (!exists && sqlite3_exec(*db, schema, NULL, NULL, NULL) != SQLITE_OK) {
		return "project_create_failed";
	}
	sqlite3_stmt *stmt = NULL;
	bool ok = sqlite3_prepare_v2(*db, "PRAGMA user_version", -1, &stmt, NULL) == SQLITE_OK &&
		sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1;
	sqlite3_finalize(stmt);
	return ok ? NULL : "project_schema_mismatch";
}

/** Never overwrite a checkpoint. SQLite rolls back an interrupted append. */
RZ_IPI const char *rz_mcp_project_store(const char *document, const char *summary, ut64 *key) {
	sqlite3 *db = NULL;
	const char *error = open_project(&db, true);
	sqlite3_stmt *stmt = NULL;
	if (!error) {
		const char *sql = "INSERT INTO archive(summary,document,sha256,engine,config)"
				  " VALUES(?1,?2,?3,?4,?5)";
		char *copy = rz_str_dup(summary);
		RzJson *meta = copy ? rz_json_parse(copy) : NULL;
		if (!meta || sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK ||
			sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
			sqlite3_bind_text(stmt, 1, summary, -1, SQLITE_STATIC) != SQLITE_OK ||
			sqlite3_bind_text(stmt, 2, document, -1, SQLITE_STATIC) != SQLITE_OK ||
			sqlite3_bind_text(stmt, 3, json_string(meta, "target_id"), -1, SQLITE_TRANSIENT) != SQLITE_OK ||
			sqlite3_bind_text(stmt, 4, json_string(meta, "engine_version"), -1, SQLITE_TRANSIENT) != SQLITE_OK ||
			sqlite3_bind_text(stmt, 5, json_string(meta, "analysis_profile_hash"), -1, SQLITE_TRANSIENT) != SQLITE_OK ||
			sqlite3_step(stmt) != SQLITE_DONE ||
			sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
			sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
			error = "project_write_failed";
		} else {
			*key = sqlite3_last_insert_rowid(db);
		}
		rz_json_free(meta);
		free(copy);
	}
	sqlite3_finalize(stmt);
	sqlite3_close(db);
	return error;
}

static const char *checked_json(sqlite3_stmt *stmt, int column, size_t limit) {
	const char *value = (const char *)sqlite3_column_text(stmt, column);
	size_t bytes = sqlite3_column_bytes(stmt, column);
	return value && bytes <= limit && *value == '{' && strlen(value) == bytes &&
			rz_str_is_utf8(value) && rz_json_validate_single(value)
		? value
		: NULL;
}

RZ_IPI const char *rz_mcp_project_read(ut64 key, char **document) {
	sqlite3 *db = NULL;
	const char *error = open_project(&db, false);
	sqlite3_stmt *stmt = NULL;
	if (!error) {
		const char *sql = "SELECT document FROM archive WHERE id=?1";
		if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
			sqlite3_bind_int64(stmt, 1, key) != SQLITE_OK) {
			error = "project_read_failed";
		} else {
			int rc = sqlite3_step(stmt);
			const char *data = rc == SQLITE_ROW ? checked_json(stmt, 0, MCP_PROJECT_BYTES) : NULL;
			if (!data || !(*document = rz_str_dup(data))) {
				error = rc == SQLITE_DONE ? "checkpoint_unavailable" : "invalid_checkpoint";
			}
		}
	}
	sqlite3_finalize(stmt);
	sqlite3_close(db);
	return error;
}

RZ_IPI const char *rz_mcp_project_list(PJ *j, const RzJson *args, size_t offset, size_t limit) {
	sqlite3 *db = NULL;
	const char *error = open_project(&db, false);
	sqlite3_stmt *stmt = NULL;
	const char *sql = "SELECT id,summary FROM archive WHERE "
			  "(?3 IS NULL OR sha256=?3) AND (?4 IS NULL OR engine=?4) AND (?5 IS NULL OR config=?5) "
			  "ORDER BY id DESC LIMIT ?1 OFFSET ?2";
	if (!error && (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || sqlite3_bind_int64(stmt, 1, limit + 1) != SQLITE_OK || sqlite3_bind_int64(stmt, 2, offset) != SQLITE_OK || sqlite3_bind_text(stmt, 3, json_string(args, "target_id"), -1, SQLITE_STATIC) != SQLITE_OK || sqlite3_bind_text(stmt, 4, json_string(args, "engine_version"), -1, SQLITE_STATIC) != SQLITE_OK || sqlite3_bind_text(stmt, 5, json_string(args, "analysis_profile_hash"), -1, SQLITE_STATIC) != SQLITE_OK)) {
		error = "project_read_failed";
	}
	if (!error) {
		pj_o(j);
		pj_ka(j, "items");
		size_t count = 0;
		int rc;
		while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && count < limit) {
			const char *summary = checked_json(stmt, 1, 4096);
			if (!summary) {
				error = "invalid_checkpoint";
				break;
			}
			pj_o(j);
			pj_kn(j, "checkpoint_id", sqlite3_column_int64(stmt, 0));
			pj_k(j, "summary");
			pj_j(j, summary);
			pj_end(j);
			count++;
		}
		pj_end(j);
		if (rc == SQLITE_ROW) {
			pj_kn(j, "next_offset", offset + count);
		} else if (rc != SQLITE_DONE) {
			error = "project_read_failed";
		}
		pj_end(j);
	}
	sqlite3_finalize(stmt);
	sqlite3_close(db);
	return error;
}
#else
RZ_IPI const char *rz_mcp_project_store(const char *document, const char *summary, ut64 *key) {
	return "sqlite_unavailable";
}

RZ_IPI const char *rz_mcp_project_read(ut64 key, char **document) {
	return "sqlite_unavailable";
}

RZ_IPI const char *rz_mcp_project_list(PJ *j, const RzJson *args, size_t offset, size_t limit) {
	return "sqlite_unavailable";
}
#endif
