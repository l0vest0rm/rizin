#!/usr/bin/env python3
"""Black-box protocol regression for rz-mcp (session handles included)."""
import json, pathlib, subprocess
root = pathlib.Path(__file__).resolve().parents[1]
binary = pathlib.Path("/Users/terry/.local/bin/rz-mcp")
if not binary.exists():
    raise SystemExit(f"missing {binary}; build with ninja -C build-mcp binrz/rz-mcp/rz-mcp")
proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def call(request):
    proc.stdin.write(json.dumps(request) + "\n"); proc.stdin.flush()
    return json.loads(proc.stdout.readline())
responses = []
responses.append(call({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}))
responses.append(call({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
responses.append(call({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open_target","arguments":{"path":"/bin/ls"}}}))
responses.append(call({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"target_session","arguments":{}}}))
handle = json.loads(responses[-1]["result"]["content"][0]["text"])["analysis_id"]
calls = [
 ("target_summary",{}),("run_analysis",{"profile":"fast"}),("query_symbols",{"kind":"functions","limit":2}),
 ("inspect_address",{"address":"0x1000"}),("read_bytes",{"address":"0x1000","length":8}),
 ("inspect_function",{"function":"entry0","facet":"summary"}),("search_binary",{"kind":"strings","pattern":"main"}),
 ("compare_functions",{"left":"entry0","right":"entry0"}),("compare_targets",{"left":"/bin/ls","right":"/bin/ls"}),
 ("explain_function",{"function":"entry0"}),("detect_capabilities",{}),("binary_overview",{}),("list_segments",{}),
 ("inspect_native_instruction",{"address":"0x1000"}),("procedure_references",{"procedure":"entry0"}),
 ("query_debug_types",{}),("query_debug_lines",{})]
for i, (name, args) in enumerate(calls, 5):
    args["analysis_id"] = handle
    responses.append(call({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":name,"arguments":args}}))
responses.append(call({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"close_target","arguments":{}}}))
proc.stdin.close(); proc.wait(timeout=30)
assert [x["id"] for x in responses] == list(range(1,23))
assert len(responses[1]["result"]["tools"]) >= 16
assert responses[2]["result"]["content"] and "sha256" in responses[2]["result"]["content"][0]["text"]
print(f"rz-mcp protocol regression passed ({len(responses)} responses)")
