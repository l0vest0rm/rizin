#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Verify atomic, connection-scoped MCP catalog discovery and refresh."""
import json
import os
import subprocess
import sys


class Client:
    def __init__(self, binary, full=False):
        env = os.environ.copy()
        env.pop('RZ_MCP_CATALOG', None)
        if full:
            env['RZ_MCP_CATALOG'] = 'full'
        self.proc = subprocess.Popen([binary], env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, universal_newlines=True)
        self.serial = 0

    def close(self):
        self.proc.stdin.close()
        assert self.proc.wait(timeout=20) == 0
        assert not self.proc.stdout.read()

    def rpc(self, method, params, invalid=False):
        self.serial += 1
        packet = dict(jsonrpc='2.0', id=self.serial, method=method, params=params)
        self.proc.stdin.write(json.dumps(packet) + '\n')
        self.proc.stdin.flush()
        reply = json.loads(self.proc.stdout.readline())
        assert reply['id'] == self.serial, reply
        if invalid:
            assert reply['error']['code'] == -32602
            return
        return reply['result']

    def tools(self):
        rows = self.rpc('tools/list', {})['tools']
        tools = {row['name']: row for row in rows}
        assert len(tools) == len(rows)
        return tools

    def discover(self, invalid=False, **args):
        reply = self.rpc('tools/call', dict(name='discover_tools', arguments=args), invalid)
        if invalid:
            return
        result = reply['structuredContent']
        assert result == json.loads(reply['content'][0]['text'])
        if result['changed']:
            assert json.loads(self.proc.stdout.readline()) == {
                'jsonrpc': '2.0', 'method': 'notifications/tools/list_changed'}
        return result

    def fingerprint(self):
        return self.rpc('tools/call', dict(name='server_status', arguments={})
                        )['structuredContent']['catalog_fingerprint']


def verify(first, second, full):
    init = first.rpc('initialize', dict(protocolVersion='2025-06-18'))
    assert init['capabilities']['tools']['listChanged']
    fallback = second.rpc('initialize', dict(protocolVersion='unknown'))
    assert init['protocolVersion'] == fallback['protocolVersion'] == '2025-06-18'
    assert init['serverInfo']['instance'] != fallback['serverInfo']['instance']
    for client, handshake in [(first, init), (second, fallback)]:
        instance = handshake['serverInfo']['instance']
        assert instance.startswith(str(client.proc.pid) + ':')
        status = client.rpc('tools/call', dict(name='server_status', arguments={}))['structuredContent']
        assert status['instance'] == instance
    initial = first.tools()
    all_tools = full.tools()
    assert initial == second.tools()
    assert initial.keys() < all_tools.keys()
    assert init['serverInfo']['catalog_fingerprint'] == first.fingerprint()
    assert first.fingerprint() != full.fingerprint()
    assert {'open_target', 'discover_tools', 'inspect_analysis_view'} <= initial.keys()
    matches = first.discover(query='TRACE_CALL')['matches']
    assert {row['name'] for row in matches} == {'trace_callers', 'trace_callees'}
    assert not any(row['loaded'] for row in matches)
    first.discover(names=['trace_callers', 'nonexistent'], load=True, invalid=True)
    first.discover(families=['types', 'nonexistent'], load=True, invalid=True)
    assert first.tools() == initial
    args = dict(families=['graph', 'types'], names=['read_bytes'], load=True)
    loaded = first.discover(**args)
    additions = {row['name'] for row in loaded['matches']}
    assert loaded['changed'] and all(row['loaded'] for row in loaded['matches'])
    assert {'read_bytes', 'trace_callees', 'query_debug_lines'} <= additions
    assert first.tools().keys() == initial.keys() | additions
    assert not first.discover(**args)['changed']
    assert first.discover(load=True)['changed']
    assert first.tools() == all_tools
    assert first.fingerprint() == full.fingerprint()
    assert not full.discover(load=True)['changed']
    assert second.tools() == initial
    print('catalog passed: {} initial, {} full'.format(len(initial), len(all_tools)))


if __name__ == '__main__':
    exe = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    clients = [Client(exe), Client(exe), Client(exe, full=True)]
    try:
        verify(*clients)
    finally:
        for client in clients:
            client.close()
