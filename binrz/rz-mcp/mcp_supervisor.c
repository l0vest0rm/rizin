#include "rz-mcp.h"

#ifndef _WIN32
typedef struct { pid_t pid; int input; int output; } WorkerProcess;
typedef struct { char *line; bool call; char id[128]; } QueuedRequest;

static bool spawn_worker(const char *self, WorkerProcess *worker) {
	int to_child[2], from_child[2];
	if (pipe(to_child) || pipe(from_child)) return false;
	pid_t pid = fork();
	if (pid < 0) return false;
	if (pid == 0) {
		dup2(to_child[0], STDIN_FILENO);
		dup2(from_child[1], STDOUT_FILENO);
		close(to_child[0]); close(to_child[1]);
		close(from_child[0]); close(from_child[1]);
		execl(self, self, "--worker", (char *)NULL);
		_exit(127);
	}
	close(to_child[0]);
	close(from_child[1]);
	worker->pid = pid;
	worker->input = to_child[1];
	worker->output = from_child[0];
	return true;
}

static void stop_worker(WorkerProcess *worker) {
	if (worker->input >= 0) close(worker->input);
	if (worker->output >= 0) close(worker->output);
	if (worker->pid > 0) {
		kill(worker->pid, SIGKILL);
		waitpid(worker->pid, NULL, 0);
	}
	worker->input = worker->output = -1;
	worker->pid = -1;
}

static bool line_is_call(const char *line, char *id, size_t id_size) {
	char *copy = rz_str_dup(line);
	RzJson *json = rz_json_parse(copy);
	if (!json) { free(copy); return false; }
	const RzJson *method = json_get(json, "method");
	const RzJson *value = json_get(json, "id");
	bool call = method && method->type == RZ_JSON_STRING && !strcmp(method->str_value, "tools/call") && value;
	if (call && id && id_size) {
		if (value->type == RZ_JSON_INTEGER) snprintf(id, id_size, "%llu", (unsigned long long)value->num.u_value);
		else if (value->type == RZ_JSON_STRING) snprintf(id, id_size, "\"%s\"", value->str_value);
		else id[0] = '\0';
	}
	rz_json_free(json);
	free(copy);
	return call;
}

static bool line_is_cancel(const char *line) {
	char *copy = rz_str_dup(line);
	RzJson *json = rz_json_parse(copy);
	if (!json) { free(copy); return false; }
	const RzJson *method = json_get(json, "method");
	bool cancel = method && method->type == RZ_JSON_STRING && !strcmp(method->str_value, "notifications/cancelled");
	rz_json_free(json);
	free(copy);
	return cancel;
}

static void supervisor_error(const char *id, const char *message) {
	if (!id || !*id) return;
	printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32800,\"message\":\"%s\"}}\n", id, message);
	fflush(stdout);
}

int rz_mcp_supervisor_main(const char *self) {
	WorkerProcess worker = { .pid = -1, .input = -1, .output = -1 };
	if (!spawn_worker(self, &worker)) return 1;
	char input[REQUEST_MAX + 2];
	char output[REQUEST_MAX + 2];
	size_t output_len = 0;
	char pending_id[128] = { 0 };
	struct timespec started = { 0 };
	bool pending = false;
	bool stdin_closed = false;
	QueuedRequest queue[32] = { 0 };
	size_t queue_head = 0, queue_size = 0;
	for (;;) {
		fd_set readfds;
		FD_ZERO(&readfds);
		if (!stdin_closed) FD_SET(STDIN_FILENO, &readfds);
		FD_SET(worker.output, &readfds);
		int maxfd = worker.output > STDIN_FILENO ? worker.output : STDIN_FILENO;
		struct timeval timeout = { .tv_sec = 1, .tv_usec = 0 };
		int ready = select(maxfd + 1, &readfds, NULL, NULL, &timeout);
		if (ready < 0 && errno == EINTR) continue;
		if (ready < 0) break;
		if (pending) {
			struct timespec now;
			clock_gettime(CLOCK_MONOTONIC, &now);
			if (now.tv_sec - started.tv_sec >= 120) {
				stop_worker(&worker);
				supervisor_error(pending_id, "Worker operation exceeded 120 seconds; session discarded");
				if (!spawn_worker(self, &worker)) break;
				pending = false;
			}
		}
		if (!pending && queue_size) {
			QueuedRequest *next = &queue[queue_head];
			size_t length = strlen(next->line);
			if (write(worker.input, next->line, length) != (ssize_t)length) break;
			if (next->call) {
				strncpy(pending_id, next->id, sizeof(pending_id) - 1);
				clock_gettime(CLOCK_MONOTONIC, &started);
				pending = true;
			}
			free(next->line);
			next->line = NULL;
			queue_head = (queue_head + 1) % 32;
			queue_size--;
		}
		if (stdin_closed && !pending && !queue_size && worker.input >= 0) {
			close(worker.input);
			worker.input = -1;
		}
		if (!stdin_closed && FD_ISSET(STDIN_FILENO, &readfds)) {
			if (!fgets(input, sizeof(input), stdin)) {
				stdin_closed = true;
				continue;
			}
			if (line_is_cancel(input) && pending) {
				stop_worker(&worker);
				supervisor_error(pending_id, "Cancelled; worker session discarded");
				if (!spawn_worker(self, &worker)) break;
				pending = false;
				continue;
			}
			size_t length = strlen(input);
			if (length > REQUEST_MAX) break;
			char request_id[128] = { 0 };
			bool call = line_is_call(input, request_id, sizeof(request_id));
			if (pending || queue_size) {
				if (queue_size >= 32) {
					supervisor_error(request_id, "Request queue full");
					continue;
				}
			QueuedRequest *item = &queue[(queue_head + queue_size) % 32];
			item->line = rz_str_dup(input);
			item->call = call;
			strncpy(item->id, request_id, sizeof(item->id) - 1);
			queue_size++;
			} else {
				if (write(worker.input, input, length) != (ssize_t)length) break;
				if (call) {
					strncpy(pending_id, request_id, sizeof(pending_id) - 1);
					clock_gettime(CLOCK_MONOTONIC, &started);
					pending = true;
				}
			}
		}
		if (FD_ISSET(worker.output, &readfds)) {
			ssize_t n = read(worker.output, output + output_len, sizeof(output) - output_len - 1);
			if (n <= 0) {
				if (pending) supervisor_error(pending_id, "Worker exited; active analysis session discarded");
				for (size_t i = 0; i < queue_size; i++) {
					QueuedRequest *item = &queue[(queue_head + i) % 32];
					supervisor_error(item->id, "Worker exited before queued request; session discarded");
					free(item->line);
					item->line = NULL;
				}
				queue_size = 0;
				pending = false;
				stop_worker(&worker);
				if (stdin_closed || !spawn_worker(self, &worker)) break;
				continue;
			}
			output_len += (size_t)n;
			output[output_len] = '\0';
			char *newline;
			while ((newline = strchr(output, '\n'))) {
				*newline = '\0';
				write(STDOUT_FILENO, output, strlen(output));
				write(STDOUT_FILENO, "\n", 1);
				output_len -= (size_t)(newline - output) + 1;
				memmove(output, newline + 1, output_len);
				pending = false;
			}
			if (output_len + 1 >= sizeof(output)) break;
		}
	}
	for (size_t i = 0; i < queue_size; i++) free(queue[(queue_head + i) % 32].line);
	stop_worker(&worker);
	return 0;
}
#endif
