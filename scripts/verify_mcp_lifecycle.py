#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Verify real stdio session transitions, typed cancellation, and call edges."""
import json
import os
import pathlib
import subprocess
import sys


def request(serial, name, **args):
    return dict(jsonrpc='2.0', id=serial, method='tools/call',
                params=dict(name=name, arguments=args))


def cancel(serial):
    return dict(jsonrpc='2.0', method='notifications/cancelled',
                params=dict(requestId=serial))


def verify(process, path):
    def exchange(*packets):
        wire = ''.join(json.dumps(packet) + '\n' for packet in packets)
        process.stdin.write(wire)
        process.stdin.flush()
        expected = {p['id'] for p in packets if 'id' in p}
        replies = {}
        for _ in expected:
            reply = json.loads(process.stdout.readline())
            assert reply['id'] not in replies
            replies[reply['id']] = reply
        assert expected == set(replies)
        return replies

    def invoke(name, fail=False, **args):
        if name in ('analyze_function', 'dataflow'):
            args['detail'] = 'complete'
        result = exchange(request(100, name, **args))[100]['result']
        assert result['isError'] == fail, (name, str(result)[:500])
        payload = json.loads(result['content'][0]['text'])
        if not fail:
            assert payload == result['structuredContent']
            if 'evidence_id' in payload:
                assert payload['subject']['analysis_id'] == args['analysis_id']
                payload = payload['normalized_result']
        return payload

    for token in [5, 'quoted"token']:
        packet = request(23, 'capability_status')
        packet['params']['_meta'] = dict(progressToken=token, timeout_ms=30000)
        process.stdin.write(json.dumps(packet) + '\n')
        process.stdin.flush()
        updates = []
        while True:
            response = json.loads(process.stdout.readline())
            if 'id' in response:
                assert response['id'] == 23 and not response['result']['isError']
                break
            assert response['method'] == 'notifications/progress'
            update = response['params']
            assert update['progressToken'] == token and 'total' not in update
            assert update['progress'] == len(updates) + 1
            updates.append(update)
        assert 'dispatching' in updates[0]['message']
        assert 'provider replied' in updates[-1]['message']
    packet = request(24, 'target_session')
    packet['params']['_meta'] = dict(timeout_ms=0)
    assert exchange(packet)[24]['error']['code'] == -32602
    initial = invoke('open_target', path=path)
    assert initial['analysis_profile'] == 'none'
    assert initial['target_id'] == initial['sha256']
    for args in [dict(path=path, sha256='0' * 64), dict(path=path + '/missing')]:
        invoke('open_target', fail=True, **args)
        assert invoke('target_session') == initial
    first = initial['analysis_id']
    result = invoke('run_analysis', analysis_id=first, profile='fast')
    current = result['analysis_id']
    assert current != first and result['session_id'] == initial['session_id']
    assert result['analysis_profile'] == 'fast' and result['revision'] > initial['revision']
    assert invoke('target_session') == result
    assert exchange(request(1, 'binary_overview', analysis_id=first))[1]['error']['code'] == -32001
    summary = invoke('analyze_function', analysis_id=current, function='entry0')
    ref = summary['function_handle']
    assert invoke('analyze_function', analysis_id=current, handle=ref) == summary
    invoke('analyze_function', analysis_id=current, handle='different:function:entry0', fail=True)
    disasm = invoke('analyze_function', analysis_id=current, handle=ref, include=['instructions'])
    direct = {(op['offset'], op['jump']) for op in disasm['instructions']['value']['ops']
              if op['type'] == 'call' and 'jump' in op}
    assert direct
    for name, field in [('call_graph', 'callees'), ('resolve_call_targets', 'targets')]:
        edges = invoke(name, handle=ref, analysis_id=current)
        resolved = {(e['site'], e['target']) for e in edges[field] if e['target'] is not None}
        assert direct == resolved, (direct - resolved, resolved - direct)
        assert edges['unique_targets'] == len({target for _, target in resolved})
        assert edges['call_sites'] == len(resolved) + edges['unresolved']
    invoke('dataflow', handle=ref, analysis_id=current)
    updated = invoke('annotate_function', analysis_id=current, handle=ref, comment='sample note')
    invoke('analyze_function', analysis_id=updated['analysis_id'], handle=ref, fail=True)
    reopened = invoke('open_target', path=path)
    assert reopened['session_id'] != initial['session_id']
    invoke('analyze_function', analysis_id=reopened['analysis_id'], handle=ref, fail=True)
    if os.name == 'posix':
        long_id = 'quoted"\\' * 30
        replies = exchange(request(7, 'target_session'), request('7', 'target_session'),
                           request(long_id, 'target_session'), cancel('7'), cancel(long_id),
                           cancel(999), request(-2, 'target_session'))
        assert replies['7']['error']['code'] == replies[long_id]['error']['code'] == -32800
        for key in [7, -2]:
            assert replies[key]['result']['structuredContent'] == reopened
        replies = exchange(request(8, 'target_session'), cancel(7), request(9, 'target_session'),
                           cancel(8))
        assert replies[8]['error']['code'] == -32800
        assert replies[9]['error']['code'] == -32001
        assert not invoke('target_session')['active']
        fresh = invoke('open_target', path=path)
        assert fresh['analysis_id'] != first
        packet = request(25, 'run_analysis', profile='deep', analysis_id=fresh['analysis_id'])
        packet['params']['_meta'] = dict(timeout_ms=1)
        assert exchange(packet)[25]['error']['code'] == -32003
        assert not invoke('target_session')['active']
    invoke('close_target')
    print('rz-mcp lifecycle passed: {} direct sites, {} destinations'.format(
        len(direct), len({addr for _, addr in direct})))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    target = str(pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else '/bin/ls').absolute())
    proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            universal_newlines=True)
    try:
        verify(proc, target)
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=30) == 0
