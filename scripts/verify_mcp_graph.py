#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Check graph semantics against an inert PE diamond with a cycle and known padding."""
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_native import pe


def image(blocks):
    data = pe()
    data[512:] = b'\xcc' * 512
    for off, code in blocks:
        instructions = bytes.fromhex(code)
        data[512 + off:512 + off + len(instructions)] = instructions
    return data


def imported():
    """Rebased PE32: two branches call a jump thunk and a call-return wrapper."""
    data = image([(0, '68e0110000 7509 e814000000 c3'), (16, 'e82b000000 c3'),
                  (32, 'ff25a0110000'), (64, 'ff15a0110000 c3')])
    # The loader's image base is 0x400000, but analysis uses base zero.
    struct.pack_into('<II', data, 0x98 + 104, 0x1100, 40)
    data[768:] = bytes(256)
    struct.pack_into('<5I', data, 768, 0x1180, 0, 0, 0x1160, 0x11a0)
    data[864:877] = b'KERNEL32.dll\0'
    for off in (896, 928):
        struct.pack_into('<I', data, off, 0x11c0)
    data[962:974] = b'GetTickCount'
    data[992:1004] = b'hello world\0'
    return data


def verify(proc, directory):
    session = {}
    serial = 0

    def call(name, invalid=False, record=False, error=None, **kwargs):
        nonlocal serial
        serial += 1
        params = dict(name=name, arguments=dict(session, **kwargs))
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
            assert json.loads(result['content'][0]['text'])['error']['code'] == error, result
            return
        assert not result['isError'], (name, result)
        obj = result['structuredContent']
        assert obj == json.loads(result['content'][0]['text'])
        if not session and name != 'open_target':
            return obj
        if 'analysis_id' in obj:
            session['analysis_id'] = obj['analysis_id']
            return obj
        assert obj['subject']['analysis_id'] == session['analysis_id']
        return obj if record else obj['normalized_result']

    target = directory / 'diamond.exe'
    target.write_bytes(image([(0, 'e81b000000 e836000000 c3'), (32, 'e83b000000 c3'),
                              (64, 'e81b000000 c3'), (96, 'e89bffffff c3')]))
    call('open_target', path=str(target))
    pending = call('resolve_address', address='1000')['result']['navigation']
    assert pending['status'] == 'partial'
    for key in ('containing', 'previous', 'next_function', 'incoming', 'outgoing'):
        assert pending['value'][key] == dict(status='unavailable', reason='analysis_required')
    call('compare_functions', left='entry0', right='0x1020', error='analysis_required')
    call('procedure_references', procedure='0x1060', error='analysis_required')
    for tool in ('trace_callers', 'trace_callees'):
        call(tool, function='entry0', error='analysis_required')
    call('find_call_paths', function='entry0', destination='entry0', error='analysis_required')
    pending_gaps = call('analysis_coverage', record=True)
    before = pending_gaps['normalized_result']
    assert before['covered_bytes'] == 0
    assert before['partial'] and before['coverage_status'] == 'not_analyzed'
    assert before['coverage'] is None and before['reason'] == 'analysis_required'
    call('run_analysis', profile='standard')
    coverage = call('analysis_coverage')
    status = call('analysis_status')
    assert coverage['coverage_status'] == 'ok' and not coverage['partial']
    assert coverage['executable_bytes'] == 512
    assert coverage['covered_bytes'] == 29 and coverage['uncovered_bytes'] == 483
    assert coverage['coverage'] == status['coverage'] == 29 / 512
    assert [(g['start'], g['end']) for g in coverage['uncovered']] == [
        (0x100b, 0x1020), (0x1026, 0x1040), (0x1046, 0x1060), (0x1066, 0x1200)]
    assert coverage['source_bytes'] == target.stat().st_size and coverage['total'] == 4
    assert not coverage['has_more'] and coverage['next_offset'] is None and 'next' not in coverage
    first_gaps = call('analysis_coverage', limit=2, token_budget=1024, record=True)
    first_page = first_gaps['normalized_result']
    assert not first_page['partial'] and first_page['has_more'] and first_page['next_offset'] == 2
    resume = first_page['next']
    assert resume == dict(tool='analysis_coverage',
                          arguments=dict(session, limit=2, offset=2, token_budget=1024))
    tail_gaps = call(resume['tool'], record=True, **resume['arguments'])
    last_page = tail_gaps['normalized_result']
    assert first_page['uncovered'] + last_page['uncovered'] == coverage['uncovered']
    for part in (first_page, last_page):
        assert part['total'] == 4 and part['coverage'] == coverage['coverage']
        assert part['uncovered_bytes_before'] + sum(row['size'] for row in part['uncovered']) + part['uncovered_bytes_after'] == 483
    assert not last_page['has_more'] and 'next' not in last_page
    for offset in (4, (1 << 63) - 1):
        past = call('analysis_coverage', offset=offset)
        assert past['offset'] == offset and not past['uncovered'] and past['uncovered_bytes_before'] == 483
        assert not past['has_more'] and past['next_offset'] is None and 'next' not in past
    for opts in (dict(limit=501), dict(limit=0), dict(offset=-1)):
        call('analysis_coverage', invalid=True, **opts)
    # Two call-return blocks target the same function with different relative operands.
    match = call('compare_functions', left='0x1020', right='0x1040', record=True)
    result = match['normalized_result']
    assert match['status'] == 'ok' and not result['partial']
    pair = result['comparison']
    assert pair['status'] == 'normalized_match' and pair['different_entries'] and 'moved' not in pair
    assert pair['same_normalized_body'] and pair['same_cfg'] and not pair['same_bytes']
    assert pair['basis'] == 'explicit_selection' and pair['confidence'] == 'structural'
    for side, address in [('left', 0x1020), ('right', 0x1040)]:
        assert result[side]['address'] == address == pair[side]['address']
        assert result[side]['instructions']['value']['ops'][0]['offset'] == address
        assert result['fingerprints'][side]['masked_bytes'] == 4
    fp = result['fingerprints']
    assert fp['left']['bytes'] != fp['right']['bytes'] and fp['left']['normalized'] == fp['right']['normalized']
    assert call('compare_functions', left='entry0', right='entry0')['comparison']['status'] == 'unchanged'
    different = call('compare_functions', left='entry0', right='0x1020')['comparison']
    assert different['status'] == 'modified' and not different['same_normalized_body']

    ref = call('analyze_function', function='entry0')['function_handle']
    refs = call('procedure_references', procedure='0x1060', record=True)
    incoming = refs['normalized_result']
    assert incoming['address'] == 0x1060 and incoming['status'] == 'ok' and incoming['total'] == 2
    assert incoming['next_offset'] is None and incoming['limitations']
    assert {item['site'] for item in incoming['items']} == {0x1020, 0x1040}
    assert all(item == dict(site=item['site'], target=0x1060, source='analysis', basis='derived', kind='CALL')
               for item in incoming['items'])
    first = call('procedure_references', procedure='0x1060', limit=1)
    second = call('procedure_references', procedure='0x1060', limit=1, offset=first['next_offset'])
    assert first['next_offset'] == 1 and second['next_offset'] is None
    assert first['next'] == dict(tool='procedure_references', arguments=dict(session, procedure='0x1060', offset=1, limit=1))
    assert call(first['next']['tool'], **first['next']['arguments']) == second and 'next' not in second
    assert first['items'] + second['items'] == incoming['items']
    past = call('procedure_references', procedure='0x1060', offset=2**63 - 1)
    assert past['status'] == 'ok' and past['total'] == 2 and not past['items'] and past['next_offset'] is None
    assert call('procedure_references', handle=ref)['items'][0]['site'] == 0x1060
    for address in ('0x11ff', '0xffffffffffffffff'):
        absent = call('procedure_references', procedure=address)
        assert absent['status'] == 'no_match' and not absent['items'] and absent['total'] == 0
    call('procedure_references', procedure='unknown_name', error='unknown_reference')
    call('procedure_references', handle='wrong:function:1', error='stale_handle')
    call('procedure_references', procedure='0x1060', limit=501, invalid=True)
    selected = ['entry0', 'not_a_real_function', '0x1020', 'entry0']
    batch = call('analyze_functions', functions=selected, include=['variables', 'cfg'])
    assert batch['errors'] == 1 and batch['partial']
    assert [i['selector'] for i in batch['items']] == selected
    assert batch['items'][1]['error']['code'] == 'function_unavailable'
    assert batch['items'][0] == batch['items'][3]
    assert batch['items'][2]['result'] == call('analyze_function', function='0x1020',
                                              include=['variables', 'cfg'])
    call('analyze_functions', invalid=True, functions=['entry0'] * 33)
    edges = {(0x1000, 0x1020), (0x1005, 0x1040), (0x1020, 0x1060),
             (0x1040, 0x1060), (0x1060, 0x1000)}
    traces = [call('trace_callees', handle=ref, record=True),
              call('trace_callers', function='0x1060', record=True)]
    for trace in traces:
        graph = trace['normalized_result']
        assert graph['status'] == 'ok' and not graph['truncated']
        assert len(graph['nodes']) == len({n['address'] for n in graph['nodes']}) == 4
        assert [(n['depth']) for n in graph['nodes']] == [0, 1, 1, 2]
        assert {(e['site'], e['target']) for e in graph['edges']} == edges
    args = dict(handle=ref, destination='0x1060')
    paths = call('find_call_paths', **args)
    assert paths['status'] == 'ok' and paths['found'] and not paths['truncated']
    assert {tuple(e['site'] for e in path) for path in paths['paths']} == {
        (0x1000, 0x1020), (0x1005, 0x1040)}
    assert call('find_call_paths', handle=ref, destination='entry0')['paths'] == [[]]
    assert paths['max_index_steps'] == 131072 and not paths['index_exhausted']
    exact_budget = call('find_call_paths', max_index_steps=paths['index_steps'], **args)
    assert not exact_budget['index_exhausted'] and exact_budget['paths'] == paths['paths']
    for tool in ('trace_callers', 'trace_callees'):
        exhausted = call(tool, function='entry0', max_index_steps=1, record=True)
        assert exhausted['status'] == 'partial'
        result = exhausted['normalized_result']
        assert result['index_steps'] == 1 and result['index_exhausted'] and not result['edges']
    call('trace_callers', function='entry0', max_index_steps=131073, invalid=True)
    for param, limit in [('max_index_steps', 1), ('max_nodes', 2), ('max_edges', 2), ('max_depth', 1), ('max_paths', 1)]:
        limited = call('find_call_paths', **dict(args, **{param: limit}))
        assert limited['status'] == 'partial' and limited['truncated'] and limited['partial']
        if param == 'max_paths':
            assert len(limited['paths']) == 1
        else:
            assert not limited['found']
        call('find_call_paths', invalid=True, **dict(args, **{param: 0}))
    call('find_call_paths', invalid=True, max_depth=33, **args)
    chain = call('resolve_thunks', function='0x1020')
    assert chain['stop'] == 'not_forwarder'
    assert [e['target'] for e in chain['path']] == [0x1060, 0x1000]
    assert call('resolve_thunks', function='0x1020', max_depth=1)['stop'] == 'depth_limit'
    # Assemble paths across immutable records without reopening the target.
    entry = call('call_graph', function='entry0', record=True)
    left = call('analyze_function', function='0x1020', include=['calls'], record=True)
    right = call('analyze_functions', functions=['0x1040', '0x1060'], include=['calls'], record=True)
    direct = call('resolve_call_targets', function='entry0', record=True)
    empty = call('analyze_function', function='entry0', include=['summary'], record=True)
    wrong = call('read_bytes', address='1000', length=1, record=True)
    ids = [row['evidence_id'] for row in (entry, left, right, direct)]
    request = dict(function='entry0', destination='0x1060')
    call('find_call_paths', invalid=True, evidence_ids=ids, **request)
    call('run_analysis', profile='fast')
    newer = call('call_graph', function='entry0', record=True)
    session.clear()
    call('close_target')
    before_dispatch = call('server_status')['provider_dispatches']
    pending = call('inspect_analysis_view', evidence_id=pending_gaps['evidence_id'], view='findings')['items']
    assert pending[-1]['path'] == '.uncovered[0]' and pending[-1]['basis'] == 'unknown'
    assert pending[-1]['status'] == 'not_analyzed' and pending[-1]['reason'] == 'analysis_required'
    tail = call('inspect_analysis_view', evidence_id=tail_gaps['evidence_id'], view='findings')['items']
    assert [row['gap_index'] for row in tail if 'gap_index' in row] == [2, 3]
    claims = call('inspect_analysis_view', evidence_id=first_gaps['evidence_id'], view='findings')['items']
    gaps = [row for row in claims if row['path'].startswith('.uncovered[')]
    assert [row['path'] for row in gaps] == ['.uncovered[0]', '.uncovered[1]']
    assert all(row['space'] == 'analysis' and row['basis'] == 'derived' for row in gaps)
    assert [(r['start'], r['end'], r['size']) for r in gaps] == [(0x100b, 0x1020, 21), (0x1026, 0x1040, 26)]
    rows = call('inspect_analysis_view', evidence_id=refs['evidence_id'], view='findings')['items']
    assert [(r['path'], r['site']) for r in rows if r.get('source') == 'analysis' and r['basis'] == 'derived'] == [
        ('.items[{}]'.format(i), item['site']) for i, item in enumerate(incoming['items'])]

    call('find_call_paths', invalid=True, **request)
    call('find_call_paths', invalid=True, handle=ref, destination='0x1060', evidence_ids=ids)
    call('find_call_paths', invalid=True, evidence_ids=[], **request)
    call('find_call_paths', invalid=True, evidence_ids=ids * 5, **request)
    for reason, sources in [('unsupported_evidence', [wrong['evidence_id']]),
                            ('call_evidence_unavailable', [empty['evidence_id']]),
                            ('duplicate_evidence', ids[:1] * 2),
                            ('evidence_unavailable', ['missing']),
                            ('incompatible_evidence', ids + [newer['evidence_id']])]:
        call('find_call_paths', error=reason, evidence_ids=sources, **request)
    one = call('find_call_paths', evidence_ids=ids[:1], **request)['normalized_result']
    assert one['status'] == 'partial' and not one['found'] and one['partial'] and one['scope']['uncovered'] == [0x1020, 0x1040]
    for trace in traces:
        replay = call('find_call_paths', evidence_ids=[trace['evidence_id']], **request)['normalized_result']
        assert {tuple(e['site'] for e in path) for path in replay['paths']} == {
            (0x1000, 0x1020), (0x1005, 0x1040)}
        assert all(e['path'].startswith('.edges[') for e in replay['edges'])
    bad_name = dict(request, function='not_indexed_here')
    call('find_call_paths', evidence_ids=ids, error='evidence_function_unavailable', **bad_name)
    derived = call('find_call_paths', evidence_ids=ids, **request)
    assert derived['subject'] == entry['subject'] and derived['parent_ids'] == ids
    merged = derived['normalized_result']
    assert merged['status'] == 'ok' and merged['found'] and not merged['truncated'] and not merged['partial'], merged
    assert merged['scope']['duplicate_edges'] == 2 and merged['scope']['uncovered'] == []
    assert {tuple(e['site'] for e in path) for path in merged['paths']} == {
        (0x1000, 0x1020), (0x1005, 0x1040)}
    assert len(merged['edges']) == 5 and len(merged['nodes']) == 4
    for edge in merged['edges']:
        by_site = {0x1000: (ids[0], '.callees[0]'), 0x1005: (ids[0], '.callees[1]'),
                   0x1020: (ids[1], '.calls.value.callees[0]'),
                   0x1040: (ids[2], '.items[0].result.calls.value.callees[0]'),
                   0x1060: (ids[2], '.items[1].result.calls.value.callees[0]')}
        assert (edge['evidence_id'], edge['path']) == by_site[edge['site']]
    for parent in ids:
        lineage = call('query_evidence', parent_id=parent)
        assert derived['evidence_id'] in {r['evidence_id'] for r in lineage['items']}
    bundle = call('get_evidence_bundle', evidence_ids=[derived['evidence_id']])
    assert bundle['findings'][0]['parent_ids'] == ids
    claims = {row['path']: row for row in bundle['findings']}
    assert claims['.status']['found'] and claims['.status']['basis'] == 'derived'
    for i, path in enumerate(merged['paths']):
        assert claims['.paths[{}]'.format(i)]['hops'] == 2
        for hop, edge in enumerate(path):
            fact = claims['.paths[{}][{}]'.format(i, hop)]
            assert fact['parent_evidence_id'] == edge['evidence_id'] and fact['parent_path'] == edge['path']
            assert all(fact[k] == edge[k] for k in ('caller', 'callee', 'site', 'target', 'source'))
    page = call('inspect_analysis_view', view='findings', evidence_id=derived['evidence_id'], token_budget=1024)
    restored = []
    while True:
        assert page['offset'] == len(restored) and page['items']
        assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
        restored.extend(page['items'])
        if page['delivery']['complete']:
            break
        step = page['delivery']['next']
        page = call(step['tool'], **step['arguments'])
    assert restored == bundle['findings']
    assert not merged['index_exhausted'] and merged['index_steps'] == 7
    for option in ('max_index_steps', 'max_depth', 'max_nodes', 'max_paths', 'max_edges'):
        record = call('find_call_paths', evidence_ids=ids, **dict(request, **{option: 1}))
        limited = record['normalized_result']
        claims = call('inspect_analysis_view', view='findings', evidence_id=record['evidence_id'])['items']
        status, = [row for row in claims if row['path'] == '.status']
        assert status['basis'] == 'unknown' and status['status'] == 'partial'
        assert status['reason'] == ('index_step_limit' if option == 'max_index_steps' else 'traversal_limit')
        assert limited['status'] == 'partial' and limited['truncated'] and limited['partial']
        if option == 'max_index_steps':
            assert limited['index_exhausted'] and limited['index_steps'] == 1 and len(limited['edges']) == 1
    page = call('find_call_paths', evidence_ids=ids, token_budget=1024, **request)
    pieces = []
    while not page['delivery']['complete']:
        link = page['delivery']['next']
        page = call(link['tool'], **link['arguments'])
        pieces.append(page['json_chunk'])
    assert json.loads(''.join(pieces)) == merged
    exact = call('find_call_paths', evidence_ids=ids, function='entry0', destination='entry0')
    assert exact['normalized_result']['paths'] == [[]]
    missing = call('find_call_paths', evidence_ids=ids + [empty['evidence_id']], **request)
    assert missing['status'] == 'partial' and missing['normalized_result']['scope']['missing_facets'] == 1
    assert call('server_status')['provider_dispatches'] == before_dispatch
    session.clear()
    target = directory / 'fan-in.exe'
    sites = list(range(0, 400, 5))
    data = image([(400, 'c3'), (448, 'c3')])
    for off in sites:
        struct.pack_into('<Bi', data, 512 + off, 0xe8, 448 - off - 5)
    target.write_bytes(data)
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    assert call('trace_callers', function='entry0')['status'] == 'no_match'
    assert call('trace_callees', function='0x11c0')['status'] == 'no_match'
    assert call('resolve_call_targets', function='0x11c0')['status'] == 'no_match'
    assert call('call_graph', function='0x11c0')['status'] == 'ok'  # incoming only
    unreachable = call('find_call_paths', function='0x11c0', destination='entry0')
    assert unreachable['status'] == 'no_match' and not unreachable['found'] and not unreachable['partial']
    missing_refs = call('analyze_function', function='entry0', include=['xrefs'])['xrefs']
    assert missing_refs['status'] == 'ok' and missing_refs['value']['status'] == 'no_match'
    assert not missing_refs['value']['items'] and 'next' not in missing_refs['value']
    args = dict(include=['xrefs'], detail='complete', token_budget=65536, record=True)
    dossier = call('analyze_function', function='0x11c0', **args)
    batch = call('analyze_functions', functions=['0x11c0', 'entry0'], **args)
    assert batch['status'] == dossier['status'] == 'partial'
    assert batch['normalized_result']['items'][0]['result'] == dossier['normalized_result']
    refs = dossier['normalized_result']['xrefs']
    assert refs['status'] == 'partial' and refs['reason'] == 'reference_limit'
    exact = refs['value']
    assert exact['next_offset'] == len(exact['items']) == 64 and exact['total'] == len(sites)
    step = exact['next']
    assert step == dict(tool='procedure_references', arguments=dict(session, procedure='0x11c0', offset=64,
                                                                     limit=64, token_budget=65536, detail='complete'))
    follow = call(step['tool'], record=True, **step['arguments'])
    last = follow['normalized_result']
    assert last['next_offset'] is None and 'next' not in last and len(last['items']) == 16
    nav = call('resolve_address', address='11c0')['result']['navigation']['value']['incoming']
    assert nav['total'] == len(sites) and nav['status'] == 'partial' and nav['reason'] == 'reference_limit'
    assert len(nav['items']) == 16 and nav['next']['arguments']['offset'] == 16
    tail = call(nav['next']['tool'], **nav['next']['arguments'])
    assert tail['next_offset'] is None
    joined = [item['address'] for item in nav['items']] + [item['site'] for item in tail['items']]
    record = call('procedure_references', procedure='0x11c0', token_budget=1024, record=True)
    assert record['status'] == 'ok' and not record['delivery']['complete']
    session.clear()
    call('close_target')
    before = call('server_status')['provider_dispatches']
    for source, prefix, count, start in [(dossier, '.xrefs.value', 64, 0), (batch, '.items[0].result.xrefs.value', 64, 0),
                                         (follow, '', 16, 64)]:
        bundle = call('get_evidence_bundle', evidence_ids=[source['evidence_id']])
        rows = bundle['findings']
        index = next(r for r in rows if r['path'] == prefix + '.status')
        assert index['has_more'] == (start == 0) and index['total'] == 80 and index['target'] == 0x11c0
        claims = [r for r in rows if r['path'].startswith(prefix + '.items[')]
        assert len(claims) == count
        assert [r['reference_index'] for r in claims] == list(range(start, start + count))
        assert all(r['source'] == 'analysis' and r['kind'] == 'CALL' and r['target'] == 0x11c0 for r in claims)
        assert [r['site'] for r in claims] == joined[start:start + count]
        if source is batch:
            assert next(r for r in rows if r['path'] == '.items[1].result.xrefs.value.status')['status'] == 'no_match'
    assert call('server_status')['provider_dispatches'] == before
    page = record
    chunks = []
    while not page['delivery']['complete']:
        step = page['delivery']['next']
        page = call(step['tool'], **step['arguments'])
        chunks.append(page['json_chunk'])
    rebuilt = json.loads(''.join(chunks))
    assert rebuilt['total'] == len(sites)
    assert exact['items'] + last['items'] == rebuilt['items']
    assert [item['site'] for item in rebuilt['items']] == joined
    assert sorted(item['site'] for item in rebuilt['items']) == [0x1000 + site for site in sites]
    target = directory / 'cycle.exe'
    target.write_bytes(image([(0, 'eb1e'), (32, 'ebde')]))
    call('open_target', path=str(target))
    call('run_analysis', profile='fast')
    chain = call('resolve_thunks', function='entry0')
    assert chain['stop'] == 'cycle' and chain['partial']
    assert [e['target'] for e in chain['path']] == [0x1020, 0x1000]
    assert call('analysis_coverage')['covered_bytes'] == 4
    session.clear()
    target = directory / 'import.exe'
    target.write_bytes(imported())
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    def follow(action):
        assert action['arguments']['analysis_id'] == session['analysis_id']
        return call(action['tool'], **action['arguments'])

    nav = call('resolve_address', address='1000')['result']['navigation']
    assert nav == call('analyze_function', function='entry0', include=['navigation'])['navigation']
    context = nav['value']
    assert context['location']['va'] == '0x401000'
    assert context['containing']['name'] == 'entry0'
    assert context['previous']['reason'] == 'no_indexed_function'
    assert follow(context['next_function']['next'])['address'] == 0x1020
    string = follow(context['outgoing']['items'][0]['next'])['result']['navigation']['value']
    assert string['string'] == dict(status='ok', value='hello world')
    assert string['incoming']['items'][0]['address'] == 0x1000
    iat = call('resolve_address', address='11a0')['result']['navigation']['value']
    assert iat['symbol']['value'] == 'GetTickCount'
    assert iat['import']['value'].endswith('GetTickCount')
    assert {v['address'] for v in iat['incoming']['items']} == {0x1020, 0x1040}
    assert iat['outgoing']['reason'] == 'no_indexed_reference'
    call('find_call_paths', invalid=True, evidence_ids=ids, **request)
    live_session = session.copy()
    this_graph = call('call_graph', function='entry0', record=True)
    session.clear()
    call('find_call_paths', error='incompatible_evidence', evidence_ids=[ids[0], this_graph['evidence_id']], **request)
    session.update(live_session)
    inventory = call('query_inventory', kind='imports')['result']
    assert inventory['total'] == 1 and inventory['items'][0]['plt'] == 0x11a0
    graph = call('call_graph', function='entry0')
    assert not graph['partial'] and not graph['truncated']
    assert graph['call_sites'] == graph['unique_targets'] == 2
    assert {(e['site'], e['target']) for e in graph['callees']} == {(0x1007, 0x1020), (0x1010, 0x1040)}
    assert [(e['site'], e['target']) for e in graph['data_references']] == [(0x1000, 0x11e0)]
    assert [(e['site'], e['target'], e['conditional']) for e in graph['jumps']] == [
        (0x1005, 0x1010, True)]
    for edge in graph['callees']:
        address = edge['target']
        path = edge['forwarding']
        assert path == call('resolve_thunks', function=hex(address))
        assert path['entry'] == address and path['stop'] == 'import'
        assert path['import'] == edge['import'] and edge['import'].endswith('GetTickCount')
        assert len(path['path']) == 1 and path['path'][0]['slot'] == 0x11a0
        assert path['path'][0]['kind'] == ('jump' if address == 0x1020 else 'call_return')
        nested = call('call_graph', function=hex(address))
        assert [e['site'] for e in nested['callers']] == [edge['site']]
        assert nested['call_sites'] == nested['unresolved'] == int(address == 0x1040)
        indirect = (nested['callees'] or nested['jumps'])[0]
        assert indirect['target'] is None and indirect['reason'] == 'indirect_operand'
        assert indirect['slot'] == 0x11a0 and indirect['import'] == edge['import']
    facets = ['signature', 'instructions', 'cfg', 'calls', 'imports', 'strings',
              'variables', 'types', 'xrefs', 'pseudocode']
    single = call('analyze_function', function='entry0', include=facets, detail='complete')
    assert all(single[key]['status'] in ('ok', 'partial', 'failed', 'unavailable') for key in facets)
    assert single['signature']['value'] == single['summary']['signature']
    assert single['variables']['status'] == 'ok' and single['types']['basis'] == 'inferred'
    assert single['calls']['value'] == graph and len(single['cfg']['value']) == 3
    assert single['strings']['value'] == [dict(site=0x1000, address=0x11e0, string='hello world')]
    assert {i['site'] for i in single['imports']['value']} == {0x1007, 0x1010}
    if single['pseudocode']['status'] != 'ok':
        assert single['pseudocode']['reason'] and single['partial']
        assert single['instructions']['value']['ops']
    batch = call('analyze_functions', functions=['entry0', 'absent'], include=facets, detail='complete')
    assert batch['items'][0]['result'] == single and batch['errors'] == 1
    assert batch['items'][1]['error']['code'] == 'function_unavailable'
    # The two wrappers end in slots, not observed runtime destinations.
    imports = call('analyze_functions', functions=['entry0', '0x1020', '0x1040'],
                   include=['imports', 'strings', 'calls'], record=True, detail='complete')
    session.clear()
    call('close_target')
    key = imports['evidence_id']
    page = call('inspect_analysis_view', evidence_id=key, view='findings', limit=3, token_budget=1024)
    claims = {}
    while True:
        claims.update((row['path'], row) for row in page['items'])
        if page['delivery']['complete']:
            break
        more = page['delivery']['next']
        page = call(more['tool'], **more['arguments'])
    for i, item in enumerate(imports['normalized_result']['items']):
        prefix = '.items[{}].result.'.format(i)
        facet = item['result']['imports']
        assert facet['scan_status'] == ('partial' if i else 'ok')
        assert len(facet['value']) == (1 if i else 2)
        for k, symbol in enumerate(facet['value']):
            fact = claims[prefix + 'imports.value[{}]'.format(k)]
            group = 'jumps' if i == 1 else 'callees'
            assert fact['edge_path'] == prefix + 'calls.value.{}[{}]'.format(group, k)
            assert fact['site'] == symbol['site'] == claims[fact['edge_path']]['site']
            assert fact['kind'] == symbol['kind'] and fact['source'] == 'static_import'
            if i:
                assert fact['slot'] == 0x11a0 and 'target_address' not in fact
            else:
                assert fact['target_address'] == symbol['address']
    text = claims['.items[0].result.strings.value[0]']
    assert text['site'] == 0x1000 and text['target_address'] == 0x11e0 and text['source'] == 'string_index'
    session.clear()
    target = directory / 'variables.exe'
    target.write_bytes(image([(0, '5589e583ec108b45088945fc8b45fcc9c3')]))
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    args = dict(function='entry0', record=True)
    basic = call('analyze_function', **args)['normalized_result']
    dossier = call('analyze_function', include=['variables', 'types', 'strings'], **args)
    stored = call('analyze_function', include=['variables'], **args)
    body = dossier['normalized_result']
    assert body['summary'] == basic['summary']
    assert body['summary']['arguments'] == body['summary']['locals'] == 1
    assert body['strings']['index_steps'] == 8 and not body['strings']['index_exhausted']
    assert body['strings']['max_index_steps'] == 131072 and not body['strings']['truncated']
    assert body['variables'] == stored['normalized_result']['variables']
    session.clear()
    call('close_target')
    for record in (dossier, stored):
        bundle = call('get_evidence_bundle', evidence_ids=[record['evidence_id']])
        facts = {f['path']: f for f in bundle['findings']}
        assert sorted(row['storage']['stack'] for row in body['variables']['stack']) == [-8, 4]
        for i, row in enumerate(body['variables']['stack']):
            typed = body['types']['variables'][row['variable_index']]
            claim = facts['.variables.stack[{}]'.format(i)]
            assert row['name'] == typed['name'] and row['type'] == typed['type']
            assert claim['basis'] == typed['basis'] == row['basis'] == 'inferred'
            assert claim['parameter'] == typed['parameter'] == row['arg'] == (row['storage']['stack'] == 4)
            assert claim['stack_offset'] == row['storage']['stack']
            if record is dossier:
                assert facts[claim['type_path']]['source'] == 'analysis'
            else:
                assert 'type_path' not in claim
    target = directory / 'switch.exe'
    table = image([(0, '83f802 771b ff248580100000'), (32, 'c3'),
                   (48, 'b801000000 c3'), (64, 'b802000000 c3')])
    struct.pack_into('<4I', table, 640, 0x1030, 0x1040, 0x1030, 0)
    target.write_bytes(table)
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    graph = call('call_graph', function='entry0')
    assert graph['status'] == 'ok' and graph['call_sites'] == 0 and not graph['partial']
    cases = [e for e in graph['jumps'] if e['source'] == 'indexed_switch']
    assert all(e['site'] == 0x1005 and e['confidence'] == 'derived' for e in cases)
    assert [(e['case_value'], e['target']) for e in cases] == [(0, 0x1030), (1, 0x1040), (2, 0x1030)]
    assert [e['target'] for e in graph['jumps'] if e['site'] == 0x1003] == [0x1020]
    # CFG findings preserve duplicate switch edges, including in a batch after closing the target.
    one = call('analyze_function', function='entry0', include=['cfg', 'instructions'], record=True)
    many = call('analyze_functions', functions=['absent', 'entry0'], include=['cfg', 'instructions'], record=True)
    session.clear()
    call('close_target')
    dispatched = call('server_status')['provider_dispatches']
    for record, prefix in [(one, ''), (many, '.items[1].result')]:
        key = record['evidence_id']
        bundle = call('get_evidence_bundle', evidence_ids=[key])
        page = call('inspect_analysis_view', view='findings', evidence_id=key, token_budget=1024, limit=3)
        rows = []
        while True:
            assert page['offset'] == len(rows) and page['total'] == len(bundle['findings'])
            assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
            rows.extend(page['items'])
            if page['delivery']['complete']:
                break
            step = page['delivery']['next']
            page = call(step['tool'], **step['arguments'])
        assert rows == bundle['findings']
        claims = {r['path']: r for r in rows}
        assert len(claims) == len(rows)
        if prefix:
            assert claims['.items[0]']['reason'] == 'function_unavailable'
        for field in ('signature', 'arguments', 'locals'):
            assert claims[prefix + '.summary.' + field]['basis'] == 'inferred'
        for field in ('size', 'basic_blocks', 'cyclomatic_complexity'):
            assert claims[prefix + '.summary.' + field]['basis'] == 'derived'
        root = prefix + '.cfg.value'
        blocks = one['normalized_result']['cfg']['value']
        decoded = one['normalized_result']['instructions']['value']
        assert decoded['size'] == 25 and len(decoded['ops']) == 8
        assert decoded['blocks'] == [{k: v for k, v in b.items() if k != 'successors'} for b in blocks]
        owners = [i for i, b in enumerate(blocks) for _ in range(b['instruction_count'])]
        for index, op in enumerate(decoded['ops']):
            path = prefix + '.instructions.value.ops[{}]'.format(index)
            fact = claims[path]
            assert fact['space'] == 'analysis' and fact['source'] == 'rizin'
            assert fact['bytes_path'] == path + '.bytes' and fact['size'] == len(bytes.fromhex(op['bytes']))
            assert fact['offset'] == op['offset'] and fact['cfg_path'] == root + '[{}]'.format(owners[index])
            assert fact['block_path'] == prefix + '.instructions.value.blocks[{}]'.format(owners[index])
        assert len(blocks) == 5 and sum(b['size'] for b in blocks) < one['normalized_result']['summary']['size']
        for index, block in enumerate(blocks):
            path = root + '[{}]'.format(index)
            fact = claims[path]
            assert fact['function_address'] == 0x1000 and fact['block_address'] == block['address']
            assert fact['instruction_count'] == block['instruction_count'] and fact['size'] == block['size']
            assert fact['successor_count'] == len(block['successors'])
            for ordinal, destination in enumerate(block['successors']):
                edge = claims[path + '.successors[{}]'.format(ordinal)]
                assert edge['space'] == 'analysis' and edge['basis'] == 'derived' and edge['status'] == 'ok'
                assert edge['block_address'] == block['address'] and edge['target_address'] == destination
                assert claims[edge['target_path']]['block_address'] == destination
        assert [r['target_address'] for r in rows if '.successors[' in r['path'] and
                r['block_address'] == 0x1005] == [0x1030, 0x1040, 0x1030]
    assert call('server_status')['provider_dispatches'] == dispatched
    # A register call has no statically verified destination.
    session.clear()
    target = directory / 'unknown.exe'
    target.write_bytes(image([(0, 'ffd0 c3')]))
    call('open_target', path=str(target))
    call('run_analysis', profile='standard')
    record = call('call_graph', function='entry0', record=True)
    graph = record['normalized_result']
    session.clear()
    claims = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')
    unresolved, = [v for v in claims['items'] if v['path'] == '.callees[0]']
    assert unresolved['basis'] == 'unknown' and unresolved['status'] == 'unresolved'
    assert unresolved['site'] == 0x1000 and unresolved['reason'] == 'indirect_operand'
    assert graph['status'] == 'partial' and graph['partial'] and graph['call_sites'] == graph['unresolved'] == 1
    indirect = graph['callees'][0]
    assert indirect['target'] is None and indirect['confidence'] == 'unknown'
    assert indirect['site'] == 0x1000 and indirect['reason'] == 'indirect_operand'
    assert 'import' not in indirect and 'forwarding' not in indirect
    if shutil.which('clang'):
        # A local destination allows the assembler to resolve both calls without
        # a linker. Offsets are fixed by the two rel32 instructions and ret.
        obj = directory / 'two-sites.o'
        source = (b'.text\n.globl main\n.type main, @function\nmain:\n'
                  b'call leaf\ncall leaf\nret\n.size main, .-main\n'
                  b'.type leaf, @function\nleaf:\nret\n.size leaf, .-leaf\n')
        subprocess.run(['clang', '--target=x86_64-unknown-linux-gnu', '-x', 'assembler',
                        '-c', '-', '-o', str(obj)], input=source, check=True)
        call('open_target', path=str(obj))
        call('run_analysis', profile='standard')
        live = call('call_graph', function='sym.main', record=True)
        refs_id = live['evidence_id']
        graph = live['normalized_result']
        start = graph['function']
        target = hex(start + 11)
        assert graph['call_sites'] == 2 and graph['unique_targets'] == 1 and graph['status'] == 'ok'
        assert [(row['site'], row['target']) for row in graph['callees']] == [
            (start, start + 11), (start + 5, start + 11)]
        refs = call('procedure_references', procedure=target)
        assert sorted(row['site'] for row in refs['items']) == [start, start + 5]
        path = call('find_call_paths', function='sym.main', destination=target, max_paths=1)
        assert path['status'] == 'partial' and path['found'] and len(path['paths']) == 1
        trace = call('trace_callers', function=target)
        assert trace['status'] == 'ok' and len(trace['edges']) == 2
        session.clear()
        call('close_target')
        replay = call('find_call_paths', evidence_ids=[refs_id], function=hex(start), destination=target)
        assert replay['normalized_result']['status'] == 'ok'
        assert sorted(path[0]['site'] for path in replay['normalized_result']['paths']) == [start, start + 5]
        # Each Clang symbol has exactly one indexed byte and fifteen padding bytes.
        obj = directory / 'gaps.o'
        source = '.text\n' + ''.join(
            '.globl f{0}\n.type f{0}, @function\nf{0}:\nret\n.size f{0}, .-f{0}\n.fill 15, 1, 0x90\n'.format(i)
            for i in range(519))
        subprocess.run(['clang', '--target=x86_64-unknown-linux-gnu', '-x', 'assembler',
                        '-c', '-', '-o', str(obj)], input=source.encode(), check=True)
        call('open_target', path=str(obj))
        call('run_analysis', profile='standard')
        ir = call('get_function_ir', function='sym.f2')
        assert ir['lifted'] == 1 and ir['nodes'][0]['rzil'] and ir['nodes'][0]['lifted']
        default = call('analysis_coverage')
        assert default['limit'] == len(default['uncovered']) == 100 and default['total'] == 519
        summary = call('analysis_coverage', limit=500, token_budget=4096, record=True)
        assert not summary['delivery']['complete'] and summary['status'] == 'ok'
        key = session.pop('analysis_id')
        dispatches = call('server_status')['provider_dispatches']
        chunks = []
        while not summary['delivery']['complete']:
            link = summary['delivery']['next']
            assert link['tool'] == 'inspect_analysis_view'
            summary = call(link['tool'], **link['arguments'])
            chunks.append(summary['json_chunk'])
        assert len(chunks) > 1 and call('server_status')['provider_dispatches'] == dispatches
        large = json.loads(''.join(chunks))
        assert large['coverage'] == 1 / 16 and large['uncovered_bytes'] == 519 * 15
        assert len(large['uncovered']) == large['next_offset'] == 500 and large['uncovered_bytes_after'] == 19 * 15
        assert large['next']['arguments'] == dict(analysis_id=key, offset=500, limit=500, token_budget=4096)
        session['analysis_id'] = key
        tail = call(large['next']['tool'], **large['next']['arguments'])
        assert tail['uncovered_bytes_before'] == 500 * 15 and not tail['has_more']
        gaps = large['uncovered'] + tail['uncovered']
        base = ir['entry'] - 32
        assert gaps == [dict(start=base + i * 16 + 1, end=base + i * 16 + 16, size=15) for i in range(519)]
    print('rz-mcp graph passed: {} requests'.format(serial))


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
