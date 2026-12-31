#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Compare local MCP delivery costs on the same inert graph, without model requests."""
import json
import os
import pathlib
import resource
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from verify_mcp_graph import image


def trial(binary, fixture, profile, mode):
    proc = subprocess.Popen([binary], env=dict(os.environ, RZ_MCP_CATALOG=profile),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    samples = []
    wire = [0, 0]

    def read():
        line = proc.stdout.readline()
        wire[1] += len(line)
        return json.loads(line)

    def rpc(method, params):
        serial = len(samples) + 1
        req = dict(jsonrpc='2.0', id=serial, method=method, params=params)
        line = (json.dumps(req, separators=(',', ':')) + '\n').encode()
        wire[0] += len(line)
        start = time.perf_counter()
        proc.stdin.write(line)
        proc.stdin.flush()
        reply = read()
        samples.append(time.perf_counter() - start)
        assert reply['id'] == serial, reply
        return reply['result']

    def invoke(name, **kwargs):
        result = rpc('tools/call', dict(name=name, arguments=kwargs))
        assert not result['isError'], result
        return result['structuredContent']

    try:
        rpc('initialize', dict(protocolVersion='2025-06-18'))
        tools = rpc('tools/list', {})['tools']
        catalog_bytes = len(json.dumps(tools, separators=(',', ':')).encode())
        if mode == 'batch' and not any(t['name'] == 'analyze_functions' for t in tools):
            change = invoke('discover_tools', names=['analyze_functions'], load=True)
            assert change['changed'] and read()['method'] == 'notifications/tools/list_changed'
            assert any(t['name'] == 'analyze_functions' for t in rpc('tools/list', {})['tools'])
        opened = invoke('open_target', path=fixture)
        live = invoke('run_analysis', analysis_id=opened['analysis_id'], profile='standard')
        args = dict(analysis_id=live['analysis_id'], include=['cfg', 'variables'], detail='complete')
        selectors = ['entry0', '0x1020', '0x1040', '0x1060']
        if mode == 'batch':
            records = [invoke('analyze_functions', functions=selectors, **args)]
            rows = [i['result'] for i in records[0]['normalized_result']['items']]
        else:
            records = [invoke('analyze_function', function=name, **args) for name in selectors]
            rows = [record['normalized_result'] for record in records]
        expected = [(4096, 3), (4128, 2), (4160, 2), (4192, 2)]
        observed = [(row['address'], row['cfg']['value'][0]['instruction_count']) for row in rows]
        assert expected == observed
        before = invoke('server_status')['provider_dispatches']
        for record in records:
            view = invoke('inspect_analysis_view', evidence_id=record['evidence_id'], view='complete')
            assert view == record
        after = invoke('server_status')['provider_dispatches']
        assert before == after
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=30) == 0
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return dict(profile=profile, mode=mode, requests=len(samples), provider_dispatches=after,
                sent_bytes=wire[0], received_bytes=wire[1], initial_catalog_bytes=catalog_bytes,
                rpc_ms=round(sum(samples) * 1000, 2), slowest_ms=round(max(samples) * 1000, 2),
                max_child_rss_bytes=rss if sys.platform == 'darwin' else rss * 1024,
                evidence_reads=len(records), reuse_rate=1 - (after - before) / len(records),
                correct_functions=len(observed), expected_functions=len(expected),
                client_tokens=None, estimated_tokens=None)


if __name__ == '__main__':
    if len(sys.argv) == 5:
        print(json.dumps(trial(*sys.argv[1:])))
    else:
        binary = sys.argv[1] if len(sys.argv) == 2 else os.environ.get('RZ_MCP', 'rz-mcp')
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / 'graph.exe'
            target.write_bytes(image([(0, 'e81b000000 e836000000 c3'), (32, 'e83b000000 c3'),
                                      (64, 'e81b000000 c3'), (96, 'e89bffffff c3')]))
            for profile in ['full', 'compact']:
                for mode in ['single', 'batch']:
                    subprocess.check_call([sys.executable, __file__, binary, str(target),
                                           profile, mode], timeout=60)
