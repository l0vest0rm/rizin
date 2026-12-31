#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Verify SSA dependencies on inert PE fixtures."""
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_native import pe
from verify_mcp_formats import pe64


def image(blocks):
    data = pe()
    data[512:] = b'\xcc' * 512
    for off, code in blocks:
        instructions = bytes.fromhex(code)
        data[512 + off:512 + off + len(instructions)] = instructions
    return data


def verify(proc, directory):
    session = {}
    serial = 0

    def call(name, invalid=False, record=False, error=None, **kwargs):
        nonlocal serial
        serial += 1
        params = dict(name=name, arguments=kwargs if name == 'inspect_analysis_view' else dict(session, **kwargs))
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call', params=params)
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial
        if invalid:
            assert reply['error']['code'] == -32602
            return
        result = reply['result']
        if error:
            assert result['isError'] and 'structuredContent' not in result
            assert json.loads(result['content'][0]['text'])['error']['code'] == error
            return
        assert not result['isError'], (name, result)
        obj = result['structuredContent']
        assert obj == json.loads(result['content'][0]['text'])
        if name == 'inspect_analysis_view':
            return obj
        if 'analysis_id' in obj:
            session['analysis_id'] = obj['analysis_id']
            return obj
        assert obj['subject']['analysis_id'] == session['analysis_id']
        return obj if record else obj['normalized_result']

    target = directory / 'flow.exe'
    target.write_bytes(image([(0, '85ff 7407 b801000000 eb05 b802000000 89c3 8919 8b11 c3')]))
    call('open_target', path=str(target))
    call('dataflow', function='absent', error='analysis_required')
    call('run_analysis', profile='standard')
    call('dataflow', function='absent', error='function_unavailable')
    call('get_def_use', function='entry0', variable='not_a_register', error='unknown_variable')
    call('trace_value', function='entry0', address='0x1010', variable='edi', error='unknown_instruction_input')

    def flow(name, **args):
        return call(name, function='entry0', detail='complete', **args)

    graph = flow('dataflow')
    ir = flow('get_function_ir')
    assert graph['lifted'] == 9 and not graph['partial']
    assert graph['status'] == 'ok' and graph['analysis_id'] == session['analysis_id']
    assert graph['graph_nodes'] == len(graph['nodes']) and graph['graph_edges'] == len(graph['edges'])
    assert not graph['incomplete_effects']
    assert all(n['lifted'] for n in graph['nodes'] if n['kind'] == 'instruction')
    assert graph['edges'] == ir['edges']
    assert all('rzil' in n for n in ir['nodes'] if n['kind'] == 'instruction')
    nodes = {n['id']: n for n in graph['nodes']}
    assert all(e['variable'] in nodes[e['from']]['defines'] for e in graph['edges'])
    uses = flow('get_def_use', variable='eax')
    assert len(uses['edges']) == 3
    phi, = [n for n in uses['nodes'] if n['kind'] == 'phi']
    assert phi['block'] == 0x1010
    incoming = [e for e in uses['edges'] if e['to'] == phi['id']]
    assert {e['predecessor'] for e in incoming} == {0x1004, 0x100b}
    assert all(e['variable'] == 'eax' for e in uses['edges'])

    def sites(result):
        ids = {n['id'] for n in result['nodes']}
        assert len(ids) == len(result['nodes'])
        assert all(e['from'] in ids and e['to'] in ids for e in result['edges'])
        return {n['address'] for n in result['nodes'] if 'address' in n}

    trace = flow('trace_value', address='0x1010', variable='eax')
    ref = call('resolve_address', address='0x1010')['result']['address_id']
    assert flow('trace_value', address=ref, variable='eax') == trace
    assert sites(trace) == {0x1004, 0x100b, 0x1010}
    assert trace['site'] == 0x1010 and nodes[trace['root_id']]['address'] == trace['site']
    assert trace['variable'] == 'eax' and trace['graph_nodes'] == graph['graph_nodes']
    record = flow('trace_value', address='0x1010', variable='eax', record=True)
    claims = []
    args = dict(view='findings', evidence_id=record['evidence_id'], token_budget=1024, limit=3)
    while True:
        page = call('inspect_analysis_view', **args)
        assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
        claims.extend(page['items'])
        if page['delivery']['complete']:
            break
        args = page['delivery']['next']['arguments']
    assert len(claims) == 2 + len(trace['nodes']) + len(trace['edges'])
    assert claims[1]['site'] == trace['site'] and claims[1]['root_id'] == trace['root_id']
    for node, fact in zip(trace['nodes'], claims[2:]):
        assert fact['node_id'] == node['id'] and fact['function_address'] == trace['entry']
        assert fact['kind'] == node['kind'] and fact.get('site') == node.get('address')
        assert fact['basis'] == ('derived' if node['kind'] == 'instruction' else 'inferred')
    for edge, fact in zip(trace['edges'], claims[2 + len(trace['nodes']):]):
        assert fact['basis'] == 'inferred'
        assert all(fact[key] == value for key, value in edge.items())
    assert sites(flow('forward_slice', address='0x1004')) == {
        0x1004, 0x1010, 0x1012, 0x1014, 0x1016}
    assert sites(flow('backward_slice', address='0x1014')) == {
        0x1004, 0x100b, 0x1010, 0x1012, 0x1014}
    short = flow('backward_slice', address='0x1014', max_nodes=2)
    assert short['status'] == 'partial' and short['partial'] and short['truncated'] and len(short['nodes']) == 2
    minimal = flow('backward_slice', address='0x1014', max_nodes=1, record=True)
    status = call('inspect_analysis_view', evidence_id=minimal['evidence_id'], view='findings')['items'][1]
    assert status['status'] == 'partial' and status['reason'] == 'node_limit' and status['site'] == 0x1014
    call('forward_slice', invalid=True, function='entry0', address='0x1004', max_nodes=2049)

    # Two different register-indirect destinations may alias the final load.
    target = directory / 'stores.exe'
    target.write_bytes(image([(0, '8901 891f 8b32 c3')]))
    session.clear()
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    assert sites(flow('trace_value', address='0x1004', variable='memory')) == {
        0x1000, 0x1002, 0x1004}

    target = directory / 'loop.exe'
    target.write_bytes(image([(0, 'b801000000 40 75fd 89c3 c3')]))
    session.clear()
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    loop = flow('trace_value', address='0x1008', variable='eax')
    assert sites(loop) == {0x1000, 0x1005, 0x1008}
    assert any(n['kind'] == 'phi' for n in loop['nodes'])
    target = directory / 'call.exe'
    data = image([(0, '48c7c107000000 e814000000 4889c3 c3'), (32, '4889c8 c3')])
    struct.pack_into('<H', data, 0x84, 0x8664)
    struct.pack_into('<H', data, 0x98, 0x20b)
    struct.pack_into('<Q', data, 0x98 + 24, 0x140000000)
    target.write_bytes(data)
    session.clear()
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    evidence = flow('inspect_call_arguments', address='0x1007', record=True)
    claims = call('inspect_analysis_view', evidence_id=evidence['evidence_id'], view='findings', limit=50)
    by_path = {row['path']: row for row in claims['items']}
    assert by_path['.candidates[0]']['basis'] == 'inferred'
    assert all(by_path['.candidates[%d]' % i]['basis'] == 'heuristic' for i in range(1, 4))
    abi = evidence['normalized_result']
    assert abi['partial'] and abi['target'] == 0x1020
    assert abi['entry'] == 0x1000 and abi['return_pc'] == 0x100c and abi['analysis_id'] == session['analysis_id']
    assert by_path['.target']['source'] == abi['target_source'] == 'decoded_operand'
    assert by_path['.target']['target'] == abi['target']
    assert by_path['.runtime_argument_count']['reason'] == 'runtime_not_observed'
    assert by_path['.argument_evidence']['reason'] == 'call_site_unavailable'
    assert by_path['.candidates[0]']['callee_read'] == 0x1020
    assert by_path['.candidates[0].source']['definition_site'] == 0x1000
    assert by_path['.candidates[0].constant_bits']['basis'] == 'inferred'
    assert by_path['.candidates[1].source']['reason'] == 'external_input'
    assert by_path['.return_uses[0]']['use_site'] == abi['return_pc']
    site = call('resolve_address', address='0x1007')['result']['address_id']
    assert flow('inspect_call_arguments', address=site) == abi
    call('inspect_call_arguments', function='entry0', address='1000', error='call_site_required')
    pages = []
    args = dict(view='findings', evidence_id=evidence['evidence_id'], token_budget=1024, limit=50)
    while True:
        part = call('inspect_analysis_view', **args)
        assert len(json.dumps(part['items'], separators=(',', ':')).encode()) <= 1024
        pages.extend(part['items'])
        if part['delivery']['complete']:
            break
        args = part['delivery']['next']['arguments']
    assert pages == claims['items']
    assert abi['calling_convention'] == 'ms' and abi['return_variable'] == 'rax'
    assert [c['variable'] for c in abi['candidates']] == ['rcx', 'rdx', 'r8', 'r9']
    assert abi['candidates'][0]['source']['address'] == 0x1000
    assert [use['address'] for use in abi['return_uses']] == [0x100c]
    assert sites(flow('trace_value', address='0x1007', variable='rcx')) == {0x1000, 0x1007}
    assert abi['candidates'][0]['classification'] == 'inferred_argument'
    assert abi['candidates'][0]['callee_read'] == 0x1020
    assert all(item['classification'] == 'candidate' for item in abi['candidates'][1:])
    assert set(abi['clobbered_gprs']) == {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'}
    assert flow('trace_value', address='1007', variable='ecx') == flow('trace_value', address='1007', variable='rcx')
    assert flow('get_def_use', variable='ah') == flow('get_def_use', variable='rax')

    def check_call(label, prefix, body):
        target = directory / (label + '.exe')
        data = pe64()
        head = bytes.fromhex(prefix)
        code = head + b'\xe8' + struct.pack('<i', 64 - len(head) - 5) + b'\xc3'
        data[512:512 + len(code)] = code
        callee = bytes.fromhex(body)
        data[576:576 + len(callee)] = callee
        target.write_bytes(data)
        session.clear()
        call('open_target', path=str(target))
        call('run_analysis', profile='standard')
        return flow('inspect_call_arguments', address=hex(0x1000 + len(head)))

    # Read the fifth argument at entry RSP+40, accounting for the pushed return address.
    prefix = '4883ec38 b907000000 48c74424202a000000 '
    body = '4889c8 4803442428 c3'
    abi = check_call('stack', prefix + '48894c2420 48894c2428', body)
    fifth, sixth = abi['stack_candidates']
    assert fifth['index'] == 4 and fifth['source']['address'] == 0x1012
    assert (fifth['caller_rsp_offset'], fifth['callee_rsp_offset']) == (32, 40)
    assert fifth['classification'] == 'inferred_argument' and fifth['callee_read'] == 0x1043
    assert sixth['index'] == 5 and sixth['classification'] == 'candidate'
    assert 'callee_read' not in sixth
    for label, barrier in [('adjust', '4883ec08'), ('alias', '48890b')]:
        assert not check_call(label, prefix + barrier, body)['stack_candidates']
    overwritten = check_call('overwrite', prefix, '31c9 4889c8 c3')
    assert overwritten['candidates'][0]['classification'] == 'candidate'
    assert overwritten['stack_candidates'][0]['classification'] == 'candidate'
    # A second call cannot reuse RCX from before the first call as a known value.
    second = check_call('clobber', 'b907000000 e836000000', body)
    arg = second['candidates'][0]
    assert arg['source_status'] == 'call_clobber' and arg['source']['address'] == 0x1005
    assert sites(flow('trace_value', address='100a', variable='ecx')) >= {0x1005, 0x100a}
    # An indirect transfer must agree on every incoming path, including a register copy.
    mov = '48b84010004001000000'
    for label, prefix, sites_expected in [
            ('copy', mov + ' 4889c2', [0x1000]),
            ('join', '85c9 740c ' + mov + ' eb0a ' + mov + ' 4889c2', [0x1004, 0x1010]),
            ('disagree', '85c9 740c ' + mov + ' eb0a 48b84110004001000000 4889c2', []),
            ('partial', mov + ' b001 4889c2', []),
            ('volatile', mov + ' e831000000 4889c2', []),
            ('unknown', '85c9 740a ' + mov + ' 4889c2', []),
            ('outside', '48b84010004003000000 4889c2', [])]:
        data = pe64()
        head = bytes.fromhex(prefix)
        code = head + bytes.fromhex('ffd2 c3')
        data[512:512 + len(code)] = code
        data[576:578] = bytes.fromhex('c3 c3')
        target = directory / ('indirect-' + label + '.exe')
        target.write_bytes(data)
        session.clear()
        call('open_target', path=str(target))
        call('run_analysis', profile='standard')
        site = 0x1000 + len(head)
        abi = flow('inspect_call_arguments', address=hex(site))
        edge = flow('call_graph')['callees'][-1]
        other = flow('resolve_call_targets')['targets'][-1]
        assert edge['site'] == other['site'] == site
        assert edge['target'] == other['target'] == abi.get('target'), (label, edge, other, abi)
        if sites_expected:
            assert edge['target'] == 0x1040 and edge['source'] == abi['target_source'] == 'ssa_constant'
            assert edge['constant_va'] == abi['constant_va'] == 0x140001040
            assert sorted(edge['definition_sites']) == sorted(abi['definition_sites']) == sites_expected
            assert abi['candidates'][1]['constant_bits'] == 0x140001040
        else:
            assert edge['target'] is None and 'definition_sites' not in abi, (label, edge)
            if label != 'outside':
                assert 'constant_bits' not in abi['candidates'][1], (label, abi)
    print('rz-mcp flow passed: {} requests'.format(serial))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as folder:
        process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   universal_newlines=True)
        try:
            verify(process, pathlib.Path(folder))
        finally:
            process.stdin.close()
            assert process.wait(timeout=30) == 0
