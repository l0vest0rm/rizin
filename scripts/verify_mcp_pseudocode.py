#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise retained code and provenance using a test-only pdgj provider."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_graph import image


def client(proc):
    serial = 0

    def call(name, error=None, **args):
        nonlocal serial
        serial += 1
        msg = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(msg) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, obj
        else:
            assert not result.get('isError'), obj
        return obj

    return call


def verify(proc, path, enabled):
    call = client(proc)

    def search(**args):
        return call('search_pseudocode', **dict({'pattern': 'value'}, **args))

    first = call('open_target', path=str(path))
    key = call('run_analysis', analysis_id=first['analysis_id'], profile='standard')['analysis_id']
    provider = call('capability_status')['decompiler']
    assert provider['loaded'] == enabled, provider
    args = dict(analysis_id=key, include=['pseudocode'])
    bad = call('analyze_function', function='0x1020', **args)['normalized_result']
    assert bad['partial'] and bad['instructions']['status'] == bad['cfg']['status'] == 'ok', bad
    if not enabled:
        assert bad['pseudocode']['reason'] == 'provider_missing'
        assert search()['scope']['unavailable'] == 1
        return
    assert bad['pseudocode']['reason'] == 'invalid_provider_result'
    assert provider['plugin_file_sha256'] == hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
    assert provider['plugin_version_status'] == 'reported'
    assert provider['name'] == 'mcp-test-provider' and provider['plugin_version'] == 'fixture-1', provider
    assert call('capability_status')['decompiler']['target_support'] == 'unknown_until_decompile'
    record = call('analyze_function', function='entry0', **args)
    ref = record['evidence_id']
    facet = record['normalized_result']['pseudocode']
    code = facet['value']['code'].encode()
    assert facet['mapping_status'] == 'ok' and 'return_type_source' in facet
    assert facet['provider_return_type'] == 'int'
    assert all(row['type'] == 'int' for row in facet['variables'])
    assert facet['line_to_addresses'] == [dict(line=2, addresses=[4096, 4101]), dict(line=3, addresses=[4096])]
    assert facet['address_to_lines'] == [dict(address=4096, lines=[2, 3]), dict(address=4101, lines=[2])]
    assert [v['kind'] for v in facet['variables']] == ['function_parameter', 'local_variable']
    for v in facet['variables']:
        assert code[v['start']:v['end']] == v['name'].encode()
    assert call('capability_status')['decompiler']['target_support'] == 'observed_success'
    initial = search(limit=1)['delivery']['next']['arguments']
    scoped = search(limit=1, evidence_id=ref)['delivery']['next']['arguments']
    batch = call('analyze_functions', functions=['entry0', 'absent', '0x1020'], **args)
    call('analyze_function', function='entry0', analysis_id=key, include=['summary'])
    mismatch = call('analyze_function', function='0x1010', **args)
    malformed = mismatch['normalized_result']['pseudocode']
    assert mismatch['normalized_result']['partial'] and malformed['status'] == 'ok'
    assert 'instructions' not in mismatch['normalized_result']
    assert malformed['return_type_spelling_differs'], malformed
    assert malformed['provider_return_type'] == 'int' and malformed['return_type'] == 'void', repr(malformed['return_type'])
    assert malformed['mapping_status'] == 'partial' and malformed['invalid_annotations'] == 2
    call('close_target')
    before = call('server_status')['provider_dispatches']
    call('search_pseudocode', 'invalid_cursor', **initial)
    assert search(**scoped)['items'][0]['line'] == 3
    page = search(limit=1)
    assert page['total'] == 6 and page['scope']['indexed'] == 3, page
    assert page['scope']['failed'] == 3 and page['scope']['not_requested'] == 1
    cursor = page['delivery']['next']['arguments']
    for change in [dict(pattern='demo'), dict(limit=2), dict(cursor=cursor['cursor'].split(':')[0] + ':2')]:
        call('search_pseudocode', 'invalid_cursor', **dict(cursor, **change))
    for index in range(6):
        hit, = page['items']
        if index < 4:
            assert hit['evidence_id'] == (ref if index < 2 else batch['evidence_id'])
        assert hit['path'] == ('.items[0].result' if 2 <= index < 4 else '') + '.pseudocode.value.code'
        assert hit['analysis_id'] == key
        assert hit['function_address'] == (4096 if index < 4 else 4112)
        pos = hit['byte_offset']
        assert code[pos:pos + hit['byte_length']] == b'value'
        assert hit['line'] == 2 + index % 2 and hit['column_bytes'] == len(code[:pos].split(b'\n')[-1])
        if index < 5:
            page = search(**page['delivery']['next']['arguments'])
    assert page['delivery']['complete']
    limited = search(token_budget=1024)
    ids = []
    while True:
        assert len(json.dumps(limited['items'], ensure_ascii=False, separators=(',', ':')).encode()) <= 1024
        ids.extend((hit['evidence_id'], hit['line']) for hit in limited['items'])
        if limited['delivery']['complete']:
            break
        more = limited['delivery']['next']['arguments']
        assert more['token_budget'] == 1024
        call('search_pseudocode', 'invalid_cursor', **dict(more, token_budget=2048))
        limited = search(**more)
    assert len(ids) == len(set(ids)) == 6
    assert search(pattern='VALUE')['status'] == 'no_match'
    assert search(target_id='0' * 64)['status'] == 'not_indexed'
    assert search(target_id=hit['target_id'], pattern='示例')['items'][0]['byte_length'] == 6
    call('search_pseudocode', 'evidence_unavailable', evidence_id='missing', pattern='demo')
    bundle = call('get_evidence_bundle', evidence_ids=[ref, batch['evidence_id']])
    paths = {row['path']: row for row in bundle['findings']}
    assert paths['.pseudocode']['basis'] == 'inferred'
    assert paths['.pseudocode.variables[0]']['basis'] == 'inferred'
    claims = call('inspect_analysis_view', view='findings', evidence_id=mismatch['evidence_id'])['items']
    gap, = [c for c in claims if c['path'] == '.pseudocode.mapping_status']
    assert gap['basis'] == 'unknown' and gap['status'] == 'partial' and gap['reason'] == 'invalid_annotations'
    assert not any('.value.annotations' in c['path'] for c in claims)
    conflict, = [c for c in claims if c['status'] == 'conflict']
    assert conflict['left_path'] == '.pseudocode.return_type' and conflict['left_source'] == 'analysis'
    assert conflict['right_path'] == '.pseudocode.provider_return_type'
    assert conflict['right_source'] == 'provider_annotation'
    assert conflict['reason'] == 'return_type_spelling_differs'
    assert paths['.items[0].result.pseudocode']['target_id'] == hit['target_id']
    assert paths['.items[1]']['status'] == 'failed'
    assert paths['.items[2].result.pseudocode']['basis'] == 'unknown'
    for source, path_key in [(ref, '.pseudocode.value.code'),
                             (batch['evidence_id'], '.items[0].result.pseudocode.value.code')]:
        page = call('inspect_analysis_view', evidence_id=source, view='lines', path=path_key, limit=1)
        parts = []
        while True:
            row, = page['items']
            assert row['offset'] == len(''.join(parts).encode()) and row['line'] == len(parts) + 1
            parts.append(row['text'])
            if page['delivery']['complete']:
                break
            more = page['delivery']['next']['arguments']
            call('inspect_analysis_view', 'invalid_cursor', **dict(more, limit=2))
            page = call('inspect_analysis_view', **more)
        assert ''.join(parts).encode() == code
    call('inspect_analysis_view', 'invalid_text_path', evidence_id=ref, view='lines', path='.pseudocode')
    call('inspect_analysis_view', 'invalid_view', evidence_id=ref, view='lines', path='.name', fields=['name'])
    assert before == call('server_status')['provider_dispatches']


    wide = path.with_name('wide.exe')
    wide.write_bytes(image([(0, 'e83b000000 e856000000 e871000000 c3'), (64, 'c3'), (96, 'c3'), (128, 'c3')]))
    first = call('open_target', path=str(wide))
    live = call('run_analysis', analysis_id=first['analysis_id'], profile='standard')
    evidence = call('analyze_function', function='0x1040', analysis_id=live['analysis_id'], include=['pseudocode'])
    assert evidence['normalized_result']['partial']
    assert evidence['normalized_result']['pseudocode']['mapping_status'] == 'unavailable'
    huge = call('analyze_function', function='0x1060', analysis_id=live['analysis_id'],
                include=['pseudocode'], detail='complete')['normalized_result']
    assert huge['partial'] and huge['pseudocode']['mapping_status'] == 'truncated'
    assert huge['pseudocode']['value']['code'] == 'x\n' * 65538 and 'instructions' not in huge
    page = call('inspect_analysis_view', view='lines', path='.pseudocode.value.code',
                evidence_id=evidence['evidence_id'], token_budget=1024)
    text = ''
    while True:
        row, = page['items']
        assert row['line'] == 1 and row['offset'] == row['column_bytes'] == len(text.encode())
        assert len(json.dumps(page['items'], ensure_ascii=False, separators=(',', ':')).encode()) <= 1024
        text += row['text']
        assert row['continues'] != page['delivery']['complete']
        if page['delivery']['complete']:
            break
        page = call('inspect_analysis_view', **page['delivery']['next']['arguments'])
    assert text == '中文\t' * 900
    escaped = call('analyze_function', function='0x1080', analysis_id=live['analysis_id'], include=['pseudocode'])
    code = escaped['normalized_result']['pseudocode']['value']['code']
    assert code == '\x01' * 384
    call('close_target')
    before = call('server_status')['provider_dispatches']
    query = dict(pattern=code[:128], evidence_id=escaped['evidence_id'])
    full = search(**query)
    assert full['total'] == len(full['items']) == 3
    page = search(token_budget=1024, **query)
    for index, original in enumerate(full['items']):
        hit, = page['items']
        assert page['offset'] == index and page['total'] == 3
        assert len(json.dumps(page['items'], ensure_ascii=False, separators=(',', ':')).encode()) <= 1024
        assert hit['reason'] == 'item_exceeds_budget' and 'snippet' in hit['omitted']
        assert hit['byte_offset'] == index * 128 and hit['byte_length'] == 128
        for field, value in original.items():
            if field in hit['omitted']:
                assert field not in hit
            else:
                assert hit[field] == value, field
        step = hit['delivery']['next']
        assert not hit['delivery']['complete'] and step['tool'] == 'inspect_analysis_view'
        assert step['arguments'] == dict(view='lines', evidence_id=query['evidence_id'], path=hit['path'], token_budget=1024)
        text = ''
        while True:
            lines = call(step['tool'], **step['arguments'])
            text += ''.join(row['text'] for row in lines['items'])
            if lines['delivery']['complete']:
                break
            step = lines['delivery']['next']
        assert text == code
        assert page['delivery']['complete'] == (index == 2)
        if index < 2:
            page = search(**page['delivery']['next']['arguments'])
    assert before == call('server_status')['provider_dispatches']

    verify_interruptions(proc, path, call, -32003)
    return call('server_status')['slots'][0].get('rss_peak_bytes')


def verify_interruptions(proc, path, call, code):
    serial = 0
    # An interrupted selector must never advance the acknowledged batch prefix.
    pressure = code == -32007
    address = 0x1050 if pressure else 0x1030
    reason = 'worker_memory_exceeded' if pressure else 'deadline_exceeded'
    slow = path.with_name('slow.exe')
    slow.write_bytes(image([(0, 'e8{:02x}000000 c3'.format(address - 0x1005)), (address - 0x1000, '90' * 80 + 'c3')]))
    for prefix in (None, [], ['entry0']):
        first = call('open_target', path=str(slow))
        subject = call('run_analysis', analysis_id=first['analysis_id'], profile='standard')
        base = dict(analysis_id=subject['analysis_id'], include=['pseudocode'])
        if prefix is None:
            tool = 'analyze_function'
            summary = call('analyze_function', analysis_id=subject['analysis_id'], function=hex(address))
            base['handle'] = summary['normalized_result']['function_handle']
        else:
            tool = 'analyze_functions'
            base['functions'] = prefix + [hex(address), 'entry0']
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call',
                      params=dict(name=tool, arguments=base, _meta=dict(timeout_ms=3000 if pressure else 700)))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and reply['error']['code'] == code, str(reply)[:500]
        data = reply['error']['data']
        assert data['session_state'] == 'discarded' and 'partial_evidence_id' in data, data
        assert not call('target_session')['active']
        serial += 1
        stale = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=tool, arguments=base))
        proc.stdin.write(json.dumps(stale) + '\n')
        proc.stdin.flush()
        assert json.loads(proc.stdout.readline())['error']['code'] == -32001
        link = data['next']
        record = call(link['tool'], **link['arguments'])
        assert record['subject'] == subject and record['status'] == 'partial'
        result = record['normalized_result']
        if prefix is not None:
            assert result['interrupted'] == code
            assert result['completed'] == len(result['items']) == len(prefix)
            assert result['interrupted_item']['index'] == len(prefix)
            assert result['interrupted_item']['selector'] == hex(address)
            result = result['interrupted_item']['result']
        assert result['interrupted'] == code
        assert result['address'] == address and result['partial']
        assert result['pseudocode']['reason'] == reason and 'value' not in result['pseudocode']
        assert result['instructions']['block_truncated']
        ops = result['instructions']['value']['ops']
        assert [op['offset'] for op in ops] == list(range(address, address + 64))
        assert all(op['opcode'] == 'nop' for op in ops)


if __name__ == '__main__':
    env = os.environ.copy()
    env.pop('RZ_MCP_GHIDRA_PLUGIN', None)
    with tempfile.TemporaryDirectory() as root:
        path = pathlib.Path(root) / 'sample.exe'
        path.write_bytes(image([(0, 'e81b000000 e806000000 c3'), (16, 'c3'), (32, 'c3')]))
        for enabled in (False, True):
            if enabled:
                env['RZ_MCP_GHIDRA_PLUGIN'] = str(pathlib.Path(sys.argv[2]).resolve())
            with subprocess.Popen([sys.argv[1]], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  universal_newlines=True) as proc:
                peak = verify(proc, path, enabled)
                proc.stdin.close()
                assert proc.wait(timeout=10) == 0

        if sys.platform in ('darwin', 'linux', 'win32'):
            assert peak and peak < (960 << 20), peak
            env['RZ_MCP_WORKER_RSS_BYTES'] = str(peak + (24 << 20))
            with subprocess.Popen([sys.argv[1]], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  universal_newlines=True) as proc:
                call = client(proc)
                neighbor = call('open_target', slot=1, path=str(path))
                verify_interruptions(proc, path, call, -32007)
                assert call('target_session', slot=1) == neighbor
                slots = call('server_status')['slots']
                assert slots[0]['rss_discards'] == 3 and not slots[1]['rss_discards']
                proc.stdin.close()
                assert proc.wait(timeout=10) == 0
