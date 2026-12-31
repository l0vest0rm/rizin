// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifdef _WIN32
#include <rz_windows.h>
#endif
#include "rz-mcp.h"
#include <rz_util/rz_time.h>

#define EXIT_GRACE_MS 250
#define EXIT_FORCE_MS 1000
#define QUARANTINE_MESSAGE "Worker cleanup unconfirmed; slot quarantined"

#ifndef _WIN32
#include <poll.h>
#if defined(__APPLE__) || defined(RZ_MCP_SPAWN_CLOSEFROM)
#include <spawn.h>
#include <rz_util/rz_sys.h>
#else
#include <dirent.h>
#include <limits.h>
#endif
#if defined(__APPLE__) && MCP_RSS_SUPPORTED
#include <libproc.h>
#endif

typedef struct {
	pid_t pid;
	int input;
	int output;
} WorkerProcess;

#if defined(__APPLE__) || defined(RZ_MCP_SPAWN_CLOSEFROM)
/** Map only the protocol streams and stderr into the child. No host descriptors
 * or pipe endpoints belonging to other slots should survive the exec. */
static pid_t launch_worker(const char *self, int input, int output) {
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attr;
	if (posix_spawn_file_actions_init(&actions)) {
		return -1;
	}
	if (posix_spawnattr_init(&attr)) {
		posix_spawn_file_actions_destroy(&actions);
		return -1;
	}
	bool ok = !posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) &&
		!posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO);
#ifdef __APPLE__
	ok = ok && !posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) &&
		!posix_spawn_file_actions_addinherit_np(&actions, STDERR_FILENO);
#else
	ok = ok && !posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1);
#endif
	pid_t pid = -1;
	char *argv[] = { (char *)self, "--worker", NULL };
	if (ok && posix_spawn(&pid, self, &actions, &attr, argv, rz_sys_get_environ())) {
		pid = -1;
	}
	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&actions);
	return pid;
}
#else
/** On older libc implementations, mark all non-stdio descriptors in the single
 * threaded supervisor before forking. Do not guess a maximum descriptor number. */
static bool protect_descriptors(void) {
	DIR *fds = opendir("/proc/self/fd");
	if (!fds) {
		fds = opendir("/dev/fd");
	}
	if (!fds) {
		return false;
	}
	bool ok = false;
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(fds);
		if (!entry) {
			ok = !errno;
			break;
		}
		char *end;
		long fd = strtol(entry->d_name, &end, 10);
		if (*end || fd <= STDERR_FILENO || fd > INT_MAX || fd == dirfd(fds)) {
			continue;
		}
		int flags = fcntl((int)fd, F_GETFD);
		if (flags < 0 || fcntl((int)fd, F_SETFD, flags | FD_CLOEXEC)) {
			break;
		}
	}
	return !closedir(fds) && ok;
}

static pid_t launch_worker(const char *self, int input, int output) {
	if (!protect_descriptors()) {
		return -1;
	}
	pid_t pid = fork();
	if (!pid) {
		if (dup2(input, STDIN_FILENO) < 0 || dup2(output, STDOUT_FILENO) < 0) {
			_exit(126);
		}
		execl(self, self, "--worker", (char *)NULL);
		_exit(127);
	}
	return pid;
}
#endif

static bool spawn_worker(const char *self, WorkerProcess *worker) {
	int in[2], out[2];
	if (pipe(in)) {
		return false;
	}
	if (pipe(out)) {
		close(in[0]);
		close(in[1]);
		return false;
	}
	// Finish all fallible descriptor setup before creating a child to reap.
	pid_t pid = -1;
	if (!fcntl(in[1], F_SETFL, O_NONBLOCK)) {
		pid = launch_worker(self, in[0], out[1]);
	}
	close(in[0]);
	close(out[1]);
	if (pid < 0) {
		close(in[1]);
		close(out[0]);
		return false;
	}
	*worker = (WorkerProcess){ pid, in[1], out[0] };
	return true;
}

/** Reap with a deadline even after SIGKILL: an uninterruptible child must not
 * hold up shutdown indefinitely. Zero means the process has not yet exited. */
static pid_t wait_worker(pid_t pid, int *state, ut64 timeout_ms) {
	ut64 end = rz_time_now_mono() + timeout_ms * 1000;
	do {
		pid_t done = waitpid(pid, state, WNOHANG);
		if (done == pid || (done < 0 && errno != EINTR)) {
			return done;
		}
		poll(NULL, 0, 2);
	} while (rz_time_now_mono() < end);
	return 0;
}

static bool stop_worker(WorkerProcess *worker, bool graceful) {
	pid_t pid = worker->pid;
	bool ok = !close(worker->input);
	ok &= !close(worker->output);
	worker->pid = -1;
	if (graceful) {
		int state;
		pid_t done = wait_worker(pid, &state, EXIT_GRACE_MS);
		if (done) {
			return ok && done == pid && WIFEXITED(state) && WEXITSTATUS(state) == 0;
		}
		fprintf(stderr, "rz-mcp: worker cleanup timed out; forcing termination\n");
	}
	if (kill(pid, SIGKILL) && errno != ESRCH) {
		ok = false;
	}
	pid_t done = wait_worker(pid, NULL, EXIT_FORCE_MS);
	return ok && done == pid;
}

#else
#include <psapi.h>

typedef struct {
	HANDLE process;
	HANDLE input;
	HANDLE output;
} WorkerProcess;

static void release_handle(HANDLE handle) {
	if (handle && handle != INVALID_HANDLE_VALUE) {
		CloseHandle(handle);
	}
}

/** Duplicate stderr rather than changing the caller's handle inheritance flags. */
static HANDLE worker_stderr(SECURITY_ATTRIBUTES *attr) {
	HANDLE stderr_copy = NULL;
	HANDLE process = GetCurrentProcess();
	HANDLE source = GetStdHandle(STD_ERROR_HANDLE);
	if (source && source != INVALID_HANDLE_VALUE &&
		DuplicateHandle(process, source, process, &stderr_copy, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
		return stderr_copy;
	}
	return CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
		attr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}

/** Use the current binary and an explicit allowlist, even when the host passed inheritable handles. */
static bool spawn_worker(const char *self, WorkerProcess *worker) {
	(void)self;
	WCHAR path[32768];
	WCHAR command[] = L"rz-mcp --worker";
	DWORD length = GetModuleFileNameW(NULL, path, RZ_ARRAY_SIZE(path));
	if (!length || length >= RZ_ARRAY_SIZE(path)) {
		return false;
	}
	SIZE_T bytes = 0;
	InitializeProcThreadAttributeList(NULL, 1, 0, &bytes);
	STARTUPINFOEXW startup = { 0 };
	startup.lpAttributeList = bytes ? malloc(bytes) : NULL;
	if (!startup.lpAttributeList || !InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &bytes)) {
		free(startup.lpAttributeList);
		return false;
	}
	SECURITY_ATTRIBUTES attr = { sizeof(attr), NULL, TRUE };
	PROCESS_INFORMATION child = { 0 };
	STARTUPINFOW *info = &startup.StartupInfo;
	info->cb = sizeof(startup);
	info->dwFlags = STARTF_USESTDHANDLES;
	info->hStdError = worker_stderr(&attr);
	HANDLE input = NULL, output = NULL;
	bool ok = info->hStdError && info->hStdError != INVALID_HANDLE_VALUE &&
		CreatePipe(&info->hStdInput, &input, &attr, REQUEST_MAX + MCP_HEADER_SIZE + 2) &&
		SetHandleInformation(input, HANDLE_FLAG_INHERIT, 0) &&
		CreatePipe(&output, &info->hStdOutput, &attr, 0) &&
		SetHandleInformation(output, HANDLE_FLAG_INHERIT, 0);
	HANDLE handles[] = { info->hStdInput, info->hStdOutput, info->hStdError };
	if (ok) {
		ok = UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
			     handles, sizeof(handles), NULL, NULL) &&
			CreateProcessW(path, command, NULL, NULL, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
				NULL, NULL, info, &child);
	}
	DeleteProcThreadAttributeList(startup.lpAttributeList);
	free(startup.lpAttributeList);
	release_handle(info->hStdInput);
	release_handle(info->hStdOutput);
	release_handle(info->hStdError);
	if (!ok) {
		release_handle(input);
		release_handle(output);
		return false;
	}
	release_handle(child.hThread);
	*worker = (WorkerProcess){ child.hProcess, input, output };
	return true;
}

static bool stop_worker(WorkerProcess *worker, bool graceful) {
	bool ok = CloseHandle(worker->input) != 0;
	ok &= CloseHandle(worker->output) != 0;
	DWORD state = WaitForSingleObject(worker->process, graceful ? EXIT_GRACE_MS : 0);
	if (state == WAIT_TIMEOUT) {
		if (graceful) {
			fprintf(stderr, "rz-mcp: worker cleanup timed out; forcing termination\n");
		}
		TerminateProcess(worker->process, 1);
		state = WaitForSingleObject(worker->process, EXIT_FORCE_MS);
	} else if (graceful && state == WAIT_OBJECT_0) {
		DWORD code;
		ok &= GetExitCodeProcess(worker->process, &code) && !code;
	}
	ok &= CloseHandle(worker->process) != 0;
	*worker = (WorkerProcess){ 0 };
	return ok && state == WAIT_OBJECT_0;
}

static bool ready_pipe(HANDLE pipe) {
	DWORD bytes = 0;
	return !PeekNamedPipe(pipe, NULL, 0, NULL, &bytes, NULL) || bytes;
}

static ssize_t read_pipe(HANDLE pipe, char *buffer, size_t capacity) {
	DWORD n = 0;
	if (ReadFile(pipe, buffer, (DWORD)capacity, &n, NULL)) {
		return n;
	}
	errno = EIO;
	return GetLastError() == ERROR_BROKEN_PIPE ? 0 : -1;
}
#endif

/** Measure the child from the supervisor: an engine blocked inside a plugin cannot cooperate.
 * Zero denotes an unavailable sample, never proof of zero memory use. */
static ut64 worker_rss(const WorkerProcess *worker) {
#if defined(_WIN32)
	PROCESS_MEMORY_COUNTERS counters = { 0 };
	counters.cb = sizeof(counters);
	return GetProcessMemoryInfo(worker->process, &counters, sizeof(counters)) ? counters.WorkingSetSize : 0;
#elif defined(__APPLE__) && MCP_RSS_SUPPORTED
	struct proc_taskinfo info;
	int n = proc_pidinfo(worker->pid, PROC_PIDTASKINFO, 0, &info, sizeof(info));
	return n == sizeof(info) ? info.pti_resident_size : 0;
#elif defined(__linux__)
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/statm", (int)worker->pid);
	FILE *file = fopen(path, "r");
	if (!file) {
		return 0;
	}
	unsigned long long pages = 0;
	int n = fscanf(file, "%*s %llu", &pages);
	fclose(file);
	long unit = sysconf(_SC_PAGESIZE);
	return n == 1 && unit > 0 && pages <= UT64_MAX / unit ? (ut64)pages * unit : 0;
#else
	(void)worker;
	return 0;
#endif
}

static unsigned worker_pid(const WorkerProcess *worker) {
#ifdef _WIN32
	return GetProcessId(worker->process);
#else
	return worker->pid;
#endif
}

typedef struct {
	char *line;
	char *id;
	size_t sent;
	size_t bytes;
	ut64 deadline;
	ut64 queue_deadline;
	ut64 started;
	ut64 last_progress;
	size_t progress;
	size_t step;
	RzMcpBatch batch;
	const char *partial_ref;
	char *copy;
	RzJson *packet;
} Request;

typedef struct {
	RzMcpService *service;
	RzMcpSlot *slot;
	WorkerProcess worker;
	char *output;
	Request active;
	Request queue[MCP_QUEUE_LIMIT];
	size_t count;
	size_t received;
	ut64 last_sample;
} Scheduler;

/** Preserve type and escaping; a string ID must never match a numeric one. */
static char *encoded_id(const RzJson *value) {
	if (!value || (value->type != RZ_JSON_STRING && value->type != RZ_JSON_INTEGER)) {
		return NULL;
	}
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	rz_json_to_pj(value, j, false);
	return pj_drain(j);
}

static void finish_request(Request *req, int code, const char *reason, bool discarded) {
	if (code && req->id) {
		PJ *j = pj_new();
		pj_o(j);
		pj_ks(j, "jsonrpc", "2.0");
		pj_k(j, "id");
		pj_j(j, req->id);
		pj_ko(j, "error");
		pj_ki(j, "code", code);
		pj_ks(j, "message", reason);
		rz_mcp_rpc_data(j, code, discarded, req->partial_ref);
		pj_end(j);
		pj_end(j);
		puts(pj_string(j));
		fflush(stdout);
		pj_free(j);
	}
	for (size_t i = 0; i < req->batch.completed; i++) {
		free(req->batch.items[i]);
	}
	pj_free(req->batch.fallback);
	rz_json_free(req->packet);
	free(req->copy);
	free(req->line);
	free(req->id);
	*req = (Request){ 0 };
}

static void release_reply(Scheduler *s) {
	free(s->output);
	s->output = NULL;
	s->received = 0;
	s->slot->reply_buffer_bytes = 0;
}

static void release_worker(Scheduler *s, bool graceful) {
	if (s->slot->running) {
		if (!stop_worker(&s->worker, graceful)) {
			s->slot->cleanup_failures++;
			fprintf(stderr, "rz-mcp: worker cleanup unconfirmed\n");
		}
		s->slot->running = false;
		s->slot->rss_bytes = 0;
		s->slot->rss_checked = false;
	}
	release_reply(s);
}

static void discard(Scheduler *s, int code, const char *reason) {
	release_worker(s, false);
	if (s->active.batch.completed || ((code == -32003 || code == -32007) && s->active.batch.fallback)) {
		s->active.partial_ref = rz_mcp_service_batch(s->service, s->slot, s->active.packet, &s->active.batch, code);
	}
	rz_mcp_service_reset(s->slot);
	s->slot->failures++;
	s->slot->busy = false;
	s->slot->queued = 0;
	s->slot->pending_bytes = 0;
	finish_request(&s->active, code, reason, true);
	for (size_t i = 0; i < s->count; i++) {
		if (s->slot->cleanup_failures) {
			finish_request(&s->queue[i], -32008, QUARANTINE_MESSAGE, true);
		} else {
			finish_request(&s->queue[i], -32001, "Session discarded before dispatch", true);
		}
	}
	s->count = s->received = 0;
}

/** Waiting deadlines never reset or cancel the worker executing another request. */
static void expire_queue(Scheduler *s, int *wait_ms) {
	ut64 now = rz_time_now_mono();
	for (size_t i = 0; i < s->count;) {
		Request *req = &s->queue[i];
		if (req->queue_deadline && now >= req->queue_deadline) {
			s->slot->pending_bytes -= req->bytes;
			finish_request(req, -32006, "Queue deadline exceeded before dispatch", false);
			s->count--;
			memmove(req, req + 1, (s->count - i) * sizeof(*req));
			s->slot->queued = s->count;
			continue;
		}
		if (wait_ms && req->queue_deadline) {
			int remaining = (req->queue_deadline - now + 999) / 1000;
			*wait_ms = RZ_MIN(*wait_ms, remaining);
		}
		i++;
	}
}

static void dispatch(Scheduler *s, int *wait_ms) {
	expire_queue(s, wait_ms);
	if (!s->active.line && s->count) {
		s->active = s->queue[0];
		Request *req = &s->active;
		const RzJson *params = json_get(req->packet, "params");
		const RzJson *meta = json_get(params, "_meta");
		const char *name = json_string(params, "name");
		RzMcpSlot *slot = s->slot;
		snprintf(slot->executing, sizeof(slot->executing), "%s", name);
		slot->executing_profile[0] = 0;
		if (!strcmp(name, "run_analysis")) {
			const char *profile = json_string(json_get(params, "arguments"), "profile");
			snprintf(slot->executing_profile, sizeof(slot->executing_profile), "%s",
				profile ? profile : slot->requested_profile);
		}
		const RzJson *limit = json_get(meta, "timeout_ms");
		req->started = rz_time_now_mono();
		req->deadline = req->started + (limit ? limit->num.u_value : 120000) * 1000;
		s->count--;
		memmove(s->queue, s->queue + 1, s->count * sizeof(Request));
	}
}

static Scheduler *owner(Scheduler *pool, const char *id, bool cancel) {
	for (size_t k = 0; id && k < MCP_SLOT_COUNT; k++) {
		Scheduler *s = &pool[k];
		if (s->active.id && !strcmp(id, s->active.id)) {
			if (cancel) {
				discard(s, -32800, "Cancelled; session discarded");
			}
			return s;
		}
		for (size_t i = 0; i < s->count; i++) {
			if (!strcmp(id, s->queue[i].id)) {
				if (cancel) {
					s->slot->pending_bytes -= s->queue[i].bytes;
					finish_request(&s->queue[i], -32800, "Cancelled before dispatch", false);
					s->count--;
					memmove(s->queue + i, s->queue + i + 1,
						(s->count - i) * sizeof(Request));
					s->slot->queued = s->count;
				}
				return s;
			}
		}
	}
	return NULL;
}

/** Validate and route once on admission; the worker checks the revision again at execution. */
static void admit(Scheduler *pool, const char *line) {
	char *copy = rz_str_dup(line);
	RzJson *packet = copy && rz_mcp_wire_json(copy, MCP_REQUEST_ENTRIES) ? rz_json_parse(copy) : NULL;
	const char *method = json_string(packet, "method");
	if (!method || !RZ_STR_EQ(json_string(packet, "jsonrpc"), "2.0") || !rz_mcp_unique_json(packet)) {
		rpc_error(NULL, packet ? -32600 : -32700, "Invalid request");
	} else if (!strcmp(method, "notifications/cancelled")) {
		char *id = encoded_id(json_get(json_get(packet, "params"), "requestId"));
		owner(pool, id, true);
		free(id);
	} else if (json_get(packet, "id")) {
		Request req = { .id = encoded_id(json_get(packet, "id")), .bytes = strlen(line) };
		const RzJson *meta = json_get(json_get(packet, "params"), "_meta");
		const RzJson *limit = json_get(meta, "timeout_ms");
		const RzJson *token = json_get(meta, "progressToken");
		const RzJson *queue = json_get(meta, "queue_timeout_ms");
		size_t index = 0;
		char *wire = NULL;
		if (owner(pool, req.id, false)) {
			free(req.id);
			rpc_error(NULL, -32600, "Duplicate outstanding request ID");
		} else if ((limit && (limit->type != RZ_JSON_INTEGER || limit->num.u_value < 1 || limit->num.u_value > 120000)) ||
			(queue && (queue->type != RZ_JSON_INTEGER || queue->num.u_value < 1 || queue->num.u_value > 120000)) ||
			(token && token->type != RZ_JSON_STRING && token->type != RZ_JSON_INTEGER)) {
			free(req.id);
			rpc_error(json_get(packet, "id"), -32602, "Invalid progress token, timeout_ms or queue_timeout_ms");
		} else if (!req.id) {
			rpc_error(NULL, -32600, "Expected a string or integer request ID");
		} else if (rz_mcp_service_local(pool->service, packet, &index, &wire)) {
			free(req.id);
		} else if (index >= MCP_SLOT_COUNT) {
			finish_request(&req, -32602, "Invalid slot", false);
		} else if (pool[index].slot->cleanup_failures) {
			finish_request(&req, -32008, QUARANTINE_MESSAGE, true);
		} else if (pool[index].count == MCP_QUEUE_LIMIT ||
			(req.bytes = strlen(wire ? wire : line)) > MCP_PENDING_BYTES - pool[index].slot->pending_bytes) {
			finish_request(&req, -32002, "Request queue full", false);
		} else if (!(req.line = malloc(MCP_HEADER_SIZE + req.bytes + 1))) {
			finish_request(&req, -32603, "Cannot allocate request", false);
		} else {
			Scheduler *s = &pool[index];
			strcpy(req.line + MCP_HEADER_SIZE, wire ? wire : line);
			req.queue_deadline = queue ? rz_time_now_mono() + queue->num.u_value * 1000 : 0;
			req.copy = copy;
			req.packet = packet;
			copy = NULL;
			packet = NULL;
			s->slot->pending_bytes += req.bytes;
			s->queue[s->count++] = req;
			dispatch(s, NULL);
			s->slot->busy = !!s->active.line;
			s->slot->queued = s->count;
		}
		free(wire);
	}
	rz_json_free(packet);
	free(copy);
}

/** Count observations, not a fabricated percentage of analysis completion. */
static void report_progress(Request *req, bool finished, bool first_item) {
	const RzJson *params = json_get(req->packet, "params");
	const RzJson *token = json_get(json_get(params, "_meta"), "progressToken");
	ut64 now = rz_time_now_mono();
	if (!token || (!finished && !first_item && req->progress && now - req->last_progress < 500000)) {
		return;
	}
	req->last_progress = now;
	char message[192];
	const char *stage = finished ? "provider replied" : req->batch.completed ? "batch items confirmed"
		: !req->sent ? "dispatching" : req->line[req->sent] ? "sending request" : "waiting for provider";
	ut64 elapsed = (now - req->started) / 1000;
	const char *name = json_string(params, "name");
	if (req->step && !finished) {
		stage = !strcmp(name, "run_analysis") ? "target verified; analyzing"
			: req->step == 1 ? "digest verified; loading" : "maps verified; checking source";
	}
	if (!strcmp(name, "analyze_functions")) {
		snprintf(message, sizeof(message), "%s: %s; %zu completed, %zu errors (%" PFMT64u " ms)",
			name, stage, req->batch.completed, req->batch.errors, elapsed);
	} else {
		snprintf(message, sizeof(message), "%s: %s (%" PFMT64u " ms)", name, stage, elapsed);
	}
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	pj_ks(j, "method", "notifications/progress");
	pj_ko(j, "params");
	pj_k(j, "progressToken");
	rz_json_to_pj(token, j, false);
	pj_kn(j, "progress", ++req->progress);
	pj_ks(j, "message", message);
	pj_end(j);
	pj_end(j);
	puts(pj_string(j));
	fflush(stdout);
	pj_free(j);
}

static bool send_request(WorkerProcess *worker, Request *req) {
#ifdef _WIN32
	DWORD n = 0;
	if (!WriteFile(worker->input, req->line + req->sent,
		    (DWORD)strlen(req->line + req->sent), &n, NULL)) {
		return false;
	}
#else
	ssize_t n = write(worker->input, req->line + req->sent, strlen(req->line + req->sent));
	if (n < 0) {
		return errno == EAGAIN || errno == EINTR;
	}
#endif
	req->sent += n;
	return n > 0;
}

/** A worker may acknowledge only the next requested selector, exactly once. */
static bool accept_item(Scheduler *s, const RzJson *reply, const RzJson *functions, const RzJson *args) {
	Request *req = &s->active;
	RzMcpBatch *batch = &req->batch;
	const RzJson *index = json_get(reply, "index");
	const char *item = json_string(reply, "item");
	if (!functions || batch->completed >= functions->children.count ||
		batch->completed >= RZ_ARRAY_SIZE(batch->items) || reply->children.count != 3 ||
		!index || index->type != RZ_JSON_INTEGER || index->num.u_value != batch->completed ||
		!item || strlen(item) + batch->bytes > RESULT_MAX / 2 || !rz_mcp_batch_json(item, &batch->entries)) {
		return false;
	}
	char *copy = rz_str_dup(item);
	RzJson *row = copy ? rz_json_parse(copy) : NULL;
	const char *selector = json_string(row, "selector");
	const RzJson *expected = rz_json_item(functions, batch->completed);
	const RzJson *result = json_get(row, "result");
	const char *error = json_string(json_get(row, "error"), "code");
	bool valid = selector && expected && rz_mcp_unique_json(row) && !strcmp(selector, expected->str_value) &&
		row->children.count == 2 && (!!result != !!error) &&
		(result ? rz_mcp_valid_function(result, args, s->slot) : json_get(row, "error")->children.count == 1 && (!strcmp(error, "analysis_required") || !strcmp(error, "function_unavailable") || !strcmp(error, "resource_limit") || !strcmp(error, "batch_result_limit")));
	if (valid) {
		char *saved = rz_str_dup(item);
		if (saved) {
			pj_free(batch->fallback);
			batch->fallback = NULL;
			batch->items[batch->completed++] = saved;
			batch->bytes += strlen(saved);
			batch->errors += !!error;
			batch->partial |= result && json_get(result, "partial")->num.u_value;
			report_progress(req, false, batch->completed == 1);
		} else {
			valid = false;
		}
	}
	rz_json_free(row);
	free(copy);
	return valid;
}

static bool staged_field(const RzJson *row, const char *key, const char *expected) {
	const char *value = json_string(row, key);
	return value && !strcmp(value, expected);
}

/** Keep only the current selector's provisional disassembly, outside the completed prefix. */
static bool accept_fallback(Scheduler *s, const RzJson *reply, const RzJson *args, const RzJson *functions) {
	RzMcpBatch *batch = &s->active.batch;
	const RzJson *row = json_get(reply, "fallback");
	const RzJson *index = json_get(reply, "index");
	const RzJson *include = json_get(args, "include");
	bool requested = false;
	for (const RzJson *v = include ? include->children.first : NULL; v; v = v->next) {
		requested |= v->type == RZ_JSON_STRING && !strcmp(v->str_value, "pseudocode");
	}
	if (!requested || batch->fallback || reply->children.count != 4 ||
		!index || index->type != RZ_JSON_INTEGER || index->num.u_value != batch->completed ||
		(functions && batch->completed >= functions->children.count) ||
		!rz_mcp_function_identity(row, args, s->slot) || row->children.count != 7 || !json_get(row, "partial")->num.u_value) {
		return false;
	}
	const char *expected = json_string(args, "handle");
	const char *selector = json_string(reply, "selector");
	const char *original = functions ? rz_json_item(functions, batch->completed)->str_value : expected ? expected
													   : json_string(args, "function");
	if (!selector || !original || strcmp(selector, original)) {
		return false;
	}
	const RzJson *code = json_get(row, "pseudocode");
	const RzJson *summary = json_get(row, "summary");
	const RzJson *instructions = json_get(row, "instructions");
	const RzJson *value = json_get(instructions, "value");
	const RzJson *ops = json_get(value, "ops");
	if (!staged_field(code, "status", "pending") || !staged_field(code, "basis", "unknown") || code->children.count != 2 ||
		!staged_field(summary, "status", "partial") || summary->children.count != 3 ||
		!staged_field(instructions, "status", "partial") || !staged_field(instructions, "basis", "derived") ||
		!staged_field(instructions, "scope", "entry_block_prefix") || instructions->children.count != 5 || !value || value->children.count != 2 ||
		!ops || ops->type != RZ_JSON_ARRAY || !ops->children.count || ops->children.count > MCP_FALLBACK_OPS) {
		return false;
	}
	ut64 next = json_get(row, "address")->num.u_value;
	const RzJson *block = json_get(summary, "entry_block_size");
	const RzJson *addr = json_get(value, "addr");
	const RzJson *count = json_get(summary, "entry_block_instructions");
	const RzJson *cut = json_get(instructions, "block_truncated");
	if (!addr || addr->type != RZ_JSON_INTEGER || addr->num.u_value != next ||
		!count || count->type != RZ_JSON_INTEGER || count->num.dbl_value < 0 || count->num.u_value < ops->children.count ||
		!cut || cut->type != RZ_JSON_BOOLEAN || cut->num.u_value != (count->num.u_value > ops->children.count) ||
		!block || block->type != RZ_JSON_INTEGER || block->num.dbl_value < 0 || block->num.u_value > UT64_MAX - next) {
		return false;
	}
	ut64 end = next + block->num.u_value;
	for (const RzJson *v = ops->children.first; v; v = v->next) {
		const RzJson *pc = json_get(v, "offset");
		const RzJson *size = json_get(v, "size");
		const char *opcode = json_string(v, "opcode");
		if (v->children.count != 3 || !pc || pc->type != RZ_JSON_INTEGER || pc->num.dbl_value < 0 || pc->num.u_value != next ||
			!opcode || !*opcode || strlen(opcode) > 256 || !rz_str_is_utf8(opcode) ||
			!size || size->type != RZ_JSON_INTEGER || size->num.dbl_value <= 0 || size->num.u_value > end - next) {
			return false;
		}
		next += size->num.u_value;
	}
	PJ *j = pj_new();
	if (!j) {
		return false;
	}
	pj_o(j);
	for (const RzJson *v = row->children.first; v; v = v->next) {
		if (strcmp(v->key, "pseudocode")) {
			rz_json_to_pj(v, j, true);
		}
	}
	batch->fallback = j;
	return true;
}

/** Verify the typed worker envelope before dispatching a progress or terminal frame. */
static bool process_frame(Scheduler *s, char *frame, size_t length, bool progress) {
	if (!rz_mcp_check_frame(frame, length, progress ? 'P' : 'R', worker_pid(&s->worker))) {
		return false;
	}
	Request *req = &s->active;
	const RzJson *params = json_get(req->packet, "params");
	const char *name = json_string(params, "name");
	bool batch = !strcmp(name, "analyze_functions");
	const RzJson *functions = batch ? json_get(json_get(params, "arguments"), "functions") : NULL;
	RzJson *reply = rz_json_parse(frame + MCP_HEADER_SIZE);
	char *id = encoded_id(json_get(reply, "id"));
	bool valid = id && !strcmp(id, req->id) && rz_mcp_unique_json(reply);
	if (valid && progress && json_get(reply, "fallback")) {
		valid = length <= MCP_FALLBACK_BYTES + MCP_HEADER_SIZE && (batch || !strcmp(name, "analyze_function")) &&
			accept_fallback(s, reply, json_get(params, "arguments"), functions);
	} else if (valid && progress && !batch) {
		const RzJson *step = json_get(reply, "step");
		size_t limit = !strcmp(name, "open_target") ? 2 : !strcmp(name, "run_analysis") ? 1 : 0;
		valid = json_get(json_get(params, "_meta"), "progressToken") && reply->children.count == 2 &&
			step && step->type == RZ_JSON_INTEGER && step->num.u_value == req->step + 1 && req->step < limit;
		if (valid) {
			req->step++;
			report_progress(req, false, req->step == 1);
		}
	} else if (valid && progress) {
		valid = accept_item(s, reply, functions, json_get(params, "arguments"));
	} else if (valid && (req->batch.completed || json_get(reply, "completed"))) {
		const RzJson *done = json_get(reply, "completed");
		valid = functions && reply->children.count == 2 && done && done->type == RZ_JSON_INTEGER &&
			done->num.u_value == req->batch.completed && req->batch.completed == functions->children.count;
		if (valid) {
			report_progress(req, true, false);
			rz_mcp_service_batch(s->service, s->slot, req->packet, &req->batch, 0);
		}
	} else if (valid && batch && !json_get(reply, "error") &&
		(!json_get(reply, "failed") || !json_get(reply, "failed")->num.u_value)) {
		valid = false;
	} else if (valid) {
		report_progress(req, true, false);
		valid = rz_mcp_service_accept(s->service, s->slot, req->packet, reply, worker_pid(&s->worker));
	}
	free(id);
	rz_json_free(reply);
	return valid;
}

/** Grow only after receiving the bytes, never on the strength of a peer's length claim. */
static bool reserve_reply(Scheduler *s) {
	RzMcpSlot *slot = s->slot;
	if (s->received < slot->reply_buffer_bytes) {
		return true;
	}
	size_t capacity = s->received ? RZ_MIN(2 * s->received, RESULT_MAX + MCP_HEADER_SIZE + 1) : 4096;
	if (capacity <= s->received) {
		return false;
	}
	char *output = realloc(s->output, capacity);
	if (!output) {
		return false;
	}
	s->output = output;
	slot->reply_buffer_bytes = capacity;
	slot->reply_buffer_peak_bytes = RZ_MAX(slot->reply_buffer_peak_bytes, capacity);
	return true;
}

/** A single pipe read can contain several items and a partial or complete terminal frame. */
static bool receive_reply(Scheduler *s) {
	if (!s->active.id || !reserve_reply(s)) {
		return false;
	}
	char *output = s->output;
	size_t available = s->slot->reply_buffer_bytes - s->received;
#ifdef _WIN32
	ssize_t n = read_pipe(s->worker.output, output + s->received, available);
#else
	ssize_t n = read(s->worker.output, output + s->received, available);
#endif
	if (n < 0 && errno == EINTR) {
		return true;
	}
	if (n <= 0) {
		return false;
	}
	// Only the newly read suffix can contain the next delimiter.
	size_t scan = s->received;
	s->received += n;
	size_t consumed = 0;
	while (consumed < s->received) {
		char *frame = output + consumed;
		char *end = memchr(output + scan, '\n', s->received - scan);
		if (!end) {
			// Validate a partial suffix only after committing any preceding progress.
			if (memchr(output + scan, 0, s->received - scan)) {
				return false;
			}
			size_t partial = s->received - consumed;
			if (partial >= MCP_HEADER_SIZE) {
				size_t bytes = rz_mcp_frame_payload(frame, frame[5] == 'P' ? 'P' : 'R', worker_pid(&s->worker));
				if (!bytes || partial > MCP_HEADER_SIZE + bytes) {
					return false;
				}
			}
			break;
		}
		size_t length = end - frame;
		*end = 0;
		consumed += length + 1;
		bool progress = length > MCP_HEADER_SIZE && frame[5] == 'P';
		if ((!progress && consumed != s->received) || !process_frame(s, frame, length, progress)) {
			return false;
		}
		if (progress) {
			scan = consumed;
			continue;
		}
		release_reply(s);
		s->slot->pending_bytes -= s->active.bytes;
		finish_request(&s->active, 0, NULL, false);
		s->slot->busy = false;
		s->slot->executing[0] = s->slot->executing_profile[0] = 0;
		if (!s->slot->session) {
			// The terminal frame already committed the session update. A failed
			// teardown must not send a second reply or launch a replacement.
			release_worker(s, true);
			if (s->slot->cleanup_failures) {
				discard(s, -32008, QUARANTINE_MESSAGE);
			}
		}
		return true;
	}
	s->received -= consumed;
	if (consumed && s->received) {
		memmove(output, output + consumed, s->received);
	}
	return s->received <= RESULT_MAX + MCP_HEADER_SIZE;
}

typedef struct {
	bool writing;
	bool replied;
	bool writable;
} Ready;

/** One poll covers all workers; a slow worker cannot postpone another deadline. */
static bool poll_pool(Scheduler *pool, Ready *ready, bool eof, bool *readable, int wait_ms) {
#ifdef _WIN32
	*readable = !eof && ready_pipe(GetStdHandle(STD_INPUT_HANDLE));
	bool any = *readable;
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		ready[i].replied = pool[i].slot->running && ready_pipe(pool[i].worker.output);
		ready[i].writable = ready[i].writing;
		any |= ready[i].replied || ready[i].writable;
	}
	if (!any) {
		Sleep(RZ_MIN(10, wait_ms));
	}
#else
	struct pollfd fds[1 + 2 * MCP_SLOT_COUNT];
	fds[0] = (struct pollfd){ eof ? -1 : STDIN_FILENO, POLLIN, 0 };
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		Scheduler *s = &pool[i];
		fds[1 + 2 * i] = (struct pollfd){ s->slot->running ? s->worker.output : -1, POLLIN, 0 };
		fds[2 + 2 * i] = (struct pollfd){ ready[i].writing ? s->worker.input : -1, POLLOUT, 0 };
	}
	if (poll(fds, RZ_ARRAY_SIZE(fds), wait_ms) < 0) {
		return errno == EINTR;
	}
	*readable = fds[0].revents;
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		ready[i].replied = fds[1 + 2 * i].revents;
		ready[i].writable = fds[2 + 2 * i].revents;
	}
#endif
	return true;
}

static bool prepare(Scheduler *s, const char *self, Ready *ready, int *wait_ms) {
	dispatch(s, wait_ms);
	if (!s->active.line) {
		return false;
	}
	if (!s->slot->running) {
		if (!spawn_worker(self, &s->worker)) {
			discard(s, -32004, "Cannot start worker");
			return false;
		}
		s->last_sample = rz_time_now_mono();
		s->slot->running = true;
		s->slot->starts++;
	}
	s->slot->busy = true;
	s->slot->queued = s->count;
	report_progress(&s->active, false, false);
	ut64 now = rz_time_now_mono();
	int remaining = s->active.deadline > now ? (s->active.deadline - now + 999) / 1000 : 0;
	*wait_ms = RZ_MIN(*wait_ms, remaining);
	if (!s->active.sent) {
		char header[MCP_HEADER_SIZE + 1];
		size_t length = s->active.bytes - 1;
		rz_mcp_header(header, 'Q', worker_pid(&s->worker), length);
		memcpy(s->active.line, header, MCP_HEADER_SIZE);
	}
	ready->writing = s->active.line[s->active.sent] != 0;
	return true;
}

static ut64 sample_interval(const Scheduler *s) {
	return (s->active.line ? MCP_RSS_SAMPLE_MS : MCP_RSS_IDLE_MS) * 1000;
}

/** Refresh the entire pool together, never evict a peer based on stale RSS. */
static void enforce_memory(Scheduler *pool, const Ready *ready) {
	if (!MCP_RSS_SUPPORTED) {
		return;
	}
	ut64 now = rz_time_now_mono();
	bool due = false;
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		Scheduler *s = &pool[i];
		if (s->active.line && now >= s->active.deadline) {
			discard(s, -32003, "Deadline exceeded; session discarded");
		} else if (s->slot->running && (ready[i].replied || now - s->last_sample >= sample_interval(s))) {
			due = true;
		}
	}
	if (!due) {
		return;
	}
	ut64 total = 0;
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		Scheduler *s = &pool[i];
		RzMcpSlot *slot = s->slot;
		if (!slot->running) {
			continue;
		}
		s->last_sample = now;
		slot->rss_checked = true;
		slot->rss_bytes = worker_rss(&s->worker);
		if (!slot->rss_bytes) {
			slot->rss_failures++;
			continue;
		}
		slot->rss_peak = RZ_MAX(slot->rss_peak, slot->rss_bytes);
		total += slot->rss_bytes;
	}
	size_t budget = rz_mcp_service_rss_budget(pool->service, total);
	// Individual violations take precedence; do not evict a second worker unnecessarily.
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		RzMcpSlot *slot = pool[i].slot;
		if (slot->rss_bytes > slot->rss_limit) {
			total -= slot->rss_bytes;
			slot->rss_discards++;
			discard(&pool[i], -32007, "Worker resident memory limit exceeded; session discarded");
		}
	}
	while (total > budget) {
		// Protect idle sessions from growing requests unless idle RSS alone exceeds the budget.
		ut64 idle = 0;
		for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
			if (!pool[i].slot->busy) {
				idle += pool[i].slot->rss_bytes;
			}
		}
		bool evict_busy = idle <= budget;
		Scheduler *largest = NULL;
		for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
			RzMcpSlot *slot = pool[i].slot;
			if (slot->busy != evict_busy || !slot->rss_bytes) {
				continue;
			}
			if (!largest || slot->rss_bytes > largest->slot->rss_bytes) {
				largest = &pool[i];
			}
		}
		if (!largest) {
			break;
		}
		total -= largest->slot->rss_bytes;
		largest->slot->rss_discards++;
		largest->slot->pool_discards++;
		discard(largest, -32007, "Worker pool resident memory limit exceeded; session discarded");
	}
}

static void service_worker(Scheduler *s, Ready *ready) {
	if (!s->slot->running) {
		return;
	}
	if (s->active.line && rz_time_now_mono() >= s->active.deadline) {
		discard(s, -32003, "Deadline exceeded; session discarded");
	} else if (ready->replied && !receive_reply(s)) {
		discard(s, -32004, "Worker exited or sent invalid reply; session discarded");
	} else if (s->active.line && ready->writable && !send_request(&s->worker, &s->active)) {
		discard(s, -32004, "Worker input closed; session discarded");
	}
}

/** Poll both pipe directions so even incomplete input cannot stall deadlines. */
int rz_mcp_supervisor_main(const char *self) {
#ifndef _WIN32
	// Do not let a worker pipe accidentally become the supervisor's stderr.
	if (fcntl(STDIN_FILENO, F_GETFD) < 0 || fcntl(STDOUT_FILENO, F_GETFD) < 0 ||
		(fcntl(STDERR_FILENO, F_GETFD) < 0 && open("/dev/null", O_WRONLY) != STDERR_FILENO)) {
		return 1;
	}
#endif
	Scheduler pool[MCP_SLOT_COUNT] = { 0 };
	RzMcpService *service = rz_mcp_service_new(self);
	char *input = malloc(REQUEST_MAX + 2);
	size_t used = 0;
	bool eof = false;
	int status = 1;
#ifndef _WIN32
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, SIG_DFL);
#endif
	if (!service || !input) {
		free(input);
		rz_mcp_service_free(service);
		return 1;
	}
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		pool[i].service = service;
		pool[i].slot = rz_mcp_service_slot(service, i);
	}
	for (;;) {
		Ready ready[MCP_SLOT_COUNT] = { 0 };
		bool busy = false, readable = false;
		int wait_ms = 250;
		for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
			Scheduler *s = pool + i;
			busy |= prepare(s, self, &ready[i], &wait_ms);
			if (MCP_RSS_SUPPORTED && s->slot->running) {
				ut64 now = rz_time_now_mono();
				ut64 due = s->last_sample + sample_interval(s);
				int remaining = due > now ? (due - now + 999) / 1000 : 0;
				wait_ms = RZ_MIN(wait_ms, remaining);
			}
		}
		if (eof && !busy) {
			status = 0;
			break;
		}
		if (!poll_pool(pool, ready, eof, &readable, wait_ms)) {
			break;
		}
		enforce_memory(pool, ready);
		for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
			service_worker(&pool[i], &ready[i]);
		}
		if (!readable) {
			continue;
		}
#ifdef _WIN32
		ssize_t n = read_pipe(GetStdHandle(STD_INPUT_HANDLE), input + used, REQUEST_MAX + 1 - used);
#else
		ssize_t n = read(STDIN_FILENO, input + used, REQUEST_MAX + 1 - used);
#endif
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n < 0) {
			break;
		}
		eof = !n;
		used += n;
		input[used] = 0;
		size_t start = 0;
		for (size_t i = 0; i < used; i++) {
			if (input[i] == '\n') {
				char saved = input[i + 1];
				input[i + 1] = 0;
				if (memchr(input + start, 0, i - start)) {
					rpc_error(NULL, -32700, "Embedded NUL in request");
				} else {
					admit(pool, input + start);
				}
				input[i + 1] = saved;
				start = i + 1;
			}
		}
		used -= start;
		memmove(input, input + start, used);
		if (used > REQUEST_MAX || (eof && used)) {
			rpc_error(NULL, -32600, "Oversized or incomplete request");
			break;
		}
	}
	for (size_t i = 0; i < MCP_SLOT_COUNT; i++) {
		if (eof && !pool[i].active.line && !pool[i].count) {
			release_worker(&pool[i], true);
		} else {
			discard(&pool[i], -32004, "Supervisor stopped");
		}
		if (pool[i].slot->cleanup_failures) {
			status = 1;
		}
	}
	rz_mcp_service_free(service);
	free(input);
	return status;
}
