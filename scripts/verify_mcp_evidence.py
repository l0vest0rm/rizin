#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise the parent-owned evidence store through public stdio, never a worker."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile


def verify(proc, other):
    serial = 0

    def rpc(method, params):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method=method, params=params)
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, str(reply)[:300]
        return reply['result']

    def call(name, expected_error=None, **args):
        result = rpc('tools/call', dict(name=name, arguments=args))
        obj = json.loads(result['content'][0]['text'])
        if expected_error:
            assert result['isError'] and obj['error']['code'] == expected_error, obj
            assert 'structuredContent' not in result
        else:
            assert not result['isError'] and obj == result['structuredContent'], str(obj)[:300]
            assert result['_meta']['provenance']['untrusted_content']
        return obj

    def advance(response):
        continuation = response['delivery']['next']
        assert continuation['tool'] == 'inspect_analysis_view'
        return call(continuation['tool'], **continuation['arguments'])

    init = rpc('initialize', dict(protocolVersion='2025-06-18'))
    assert init['protocolVersion'] == '2025-06-18'
    status = call('server_status')
    assert status['catalog_fingerprint'] == init['serverInfo']['catalog_fingerprint']
    assert status['provider_dispatches'] == status['records'] == 0
    capabilities = call('capability_status')
    assert not capabilities['target_active']
    start = call('open_target', path='/bin/ls')
    live = call('run_analysis', analysis_id=start['analysis_id'], profile='fast')
    args = dict(analysis_id=live['analysis_id'], function='entry0', include=['instructions'])
    record = call('analyze_function', token_budget=1024, **args)
    key = record['evidence_id']
    assert record['parent_ids'] == []
    assert record['parameters'] == args and record['subject'] == live
    assert not record['delivery']['complete'] and 'normalized_result' not in record
    before = call('server_status')['provider_dispatches']
    chunks = []
    page = record
    while not page['delivery']['complete']:
        assert page['delivery']['next']['arguments']['token_budget'] == 1024
        page = advance(page)
        assert len(json.dumps(page['json_chunk'], ensure_ascii=False).encode()) <= 1024
        assert page['offset'] == len(''.join(chunks).encode())
        chunks.append(page['json_chunk'])
    assert len(chunks) > 1
    full = call('inspect_analysis_view', evidence_id=key, view='complete')
    assert full['normalized_result'] == json.loads(''.join(chunks))
    assert full['delivery']['complete']
    limited = call('inspect_analysis_view', evidence_id=key, view='complete', token_budget=1024)
    assert limited == record
    rows = full['normalized_result']['instructions']['value']['ops']
    page = call('inspect_analysis_view', evidence_id=key, view='page',
                path='.instructions.value.ops', fields=['offset'], limit=17)
    next_args = page['delivery']['next']['arguments']
    call('inspect_analysis_view', 'invalid_cursor', **dict(next_args, fields=['size']))
    call('inspect_analysis_view', 'invalid_cursor', **dict(next_args, limit=18))
    assert advance(page) == advance(page)
    forged = next_args['cursor'].split(':')[0] + ':1'
    call('inspect_analysis_view', 'invalid_cursor', **dict(next_args, cursor=forged))
    call('inspect_analysis_view', 'invalid_cursor', **dict(next_args, token_budget=1024))
    actual = page['items']
    while not page['delivery']['complete']:
        page = advance(page)
        actual.extend(page['items'])
    assert actual == [{'offset': row['offset']} for row in rows]
    page = call('inspect_analysis_view', evidence_id=key, view='page', token_budget=1024,
                path='.instructions.value.ops', fields=['offset'], limit=500)
    projected = []
    while True:
        assert page['offset'] == len(projected)
        assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
        projected.extend(page['items'])
        if page['delivery']['complete']:
            break
        page = advance(page)
    assert projected == actual
    assert call('server_status')['provider_dispatches'] == before

    caps = call('capability_status')
    assert caps['target_active'] and caps['architecture']
    dossier = call('analyze_function', analysis_id=live['analysis_id'], function='entry0',
                   include=['variables', 'pseudocode', 'calls', 'strings', 'imports',
                            'cfg', 'xrefs', 'types'], detail='complete')
    facets = dossier['normalized_result']
    assert facets['cfg']['status'] == facets['summary']['status'] == 'ok'
    assert len(facets['cfg']['value']) == facets['summary']['basic_blocks']
    assert sum(b['instruction_count'] for b in facets['cfg']['value']) == len(rows)
    assert facets['variables']['status'] == facets['xrefs']['status'] == 'ok'
    if not caps['decompiler']['loaded']:
        assert facets['pseudocode']['status'] == 'unavailable'
        assert facets['pseudocode']['reason'] == 'provider_missing'
        assert facets['pseudocode']['action'] == 'check_decompiler_configuration'
        assert not facets['pseudocode']['retryable']
        assert facets['instructions']['value']['ops'] == rows
        assert dossier['status'] == 'partial' and dossier['delivery']['complete']
    second = call('open_target', path=str(other), raw=dict(language='x86'))
    assert second['target_id'] != live['target_id']
    sample = call('read_bytes', analysis_id=second['analysis_id'], address='0', length=3)
    right = sample['evidence_id']
    before = call('server_status')['provider_dispatches']
    call('inspect_analysis_view', 'invalid_cursor', **dict(next_args, evidence_id=right))
    records = call('get_evidence_bundle', evidence_ids=[right, key])['records']
    ids = [right, key, dossier['evidence_id'], right]
    original = call('get_evidence_bundle', evidence_ids=ids)
    page = call('get_evidence_bundle', evidence_ids=ids, token_budget=1024)
    first_link = page['delivery']['next']['arguments']
    for changes in [dict(evidence_ids=ids[::-1]), dict(evidence_ids=ids[:-1]), dict(token_budget=2048),
                    dict(cursor=first_link['cursor'] + '0'), dict(cursor='0:0:1:0')]:
        call('get_evidence_bundle', 'invalid_cursor', **dict(first_link, **changes))
    call('get_evidence_bundle', 'invalid_cursor', evidence_ids=ids, cursor=first_link['cursor'])
    replay = call('get_evidence_bundle', **first_link)
    assert call('get_evidence_bundle', **first_link) == replay
    pieces, visited, cursors = [], [], set()
    while True:
        part = (page['section'], page['record_index'])
        if not visited or visited[-1] != part:
            visited.append(part)
        assert page['json_chunk'] and len(json.dumps(page['json_chunk'], ensure_ascii=False).encode()) <= 1024
        pieces.append(page['json_chunk'])
        if page['delivery']['complete']:
            assert 'next' not in page['delivery']
            break
        follow = page['delivery']['next']
        assert follow['tool'] == 'get_evidence_bundle'
        params = follow['arguments']
        assert params['evidence_ids'] == ids and params['token_budget'] == 1024
        assert params['cursor'] not in cursors
        cursors.add(params['cursor'])
        page = call(follow['tool'], **params)
    assert visited == [(section, i) for section in ('records', 'findings') for i in range(len(ids))]
    assert json.loads(''.join(pieces)) == original
    assert records == [sample, full]
    expected = call('get_evidence_bundle', evidence_ids=[key])['findings']
    page = call('inspect_analysis_view', evidence_id=key, view='findings', limit=10, token_budget=1024)
    follow = page['delivery']['next']['arguments']
    call('inspect_analysis_view', 'invalid_cursor', **dict(follow, token_budget=2048))
    call('inspect_analysis_view', 'invalid_view', **dict(follow, path='.summary'))
    call('inspect_analysis_view', 'invalid_view', **dict(follow, fields=['path']))
    findings = []
    while True:
        assert page['offset'] == len(findings) and page['total'] == len(expected)
        assert len(json.dumps(page['items'], ensure_ascii=False, separators=(',', ':')).encode()) <= 1024
        findings.extend(page['items'])
        if page['delivery']['complete']:
            break
        page = advance(page)
    assert findings == expected
    ops = [v for v in findings if v['path'].startswith('.instructions.value.ops[')]
    assert [v['offset'] for v in ops] == [row['offset'] for row in rows]
    assert all(v['basis'] == 'derived' and v['target_id'] == live['target_id'] for v in ops)
    facets = call('inspect_analysis_view', evidence_id=dossier['evidence_id'], view='findings', limit=500)
    claims = {}
    while True:
        claims.update((v['path'], v) for v in facets['items'])
        if facets['delivery']['complete']:
            break
        facets = advance(facets)
    assert claims['.cfg.value[0]']['basis'] == 'derived'
    if not caps['decompiler']['loaded']:
        assert claims['.pseudocode']['basis'] == 'unknown'
    comparison = call('compare_evidence', left=key, right=right)
    assert comparison['parent_ids'] == [key, right] and comparison['basis'] == 'derived'
    compared = comparison['normalized_result']
    assert not compared['equal']
    assert compared['left']['subject'] == live and compared['right']['subject'] == second
    child = comparison['evidence_id']
    origin_a = dict(target_id=live['target_id'], analysis_id=live['analysis_id'], left=True, right=False)
    origin_b = dict(target_id=second['target_id'], analysis_id=second['analysis_id'], left=False, right=True)
    assert comparison['subject'] == dict(left=key, right=right, sources=[origin_a, origin_b])
    assert call('query_evidence', parent_id=right)['items'][0]['evidence_id'] == child
    assert call('inspect_analysis_view', evidence_id=child, view='complete') == comparison
    claims = call('inspect_analysis_view', evidence_id=child, view='findings')['items']
    assert claims[0]['parent_ids'] == [key, right]
    assert claims[1]['path'] == '.equal' and claims[1]['status'] == 'ok'
    assert claims[1]['left_path'] == '.left' and claims[1]['right_path'] == '.right'
    same = call('compare_evidence', left=key, right=key, path='.instructions.value.ops')
    assert same['normalized_result']['equal'] and same['parent_ids'] == [key, key]
    derived = call('compare_evidence', left=child, right=same['evidence_id'], path='.equal')
    assert not derived['normalized_result']['equal']
    assert derived['parent_ids'] == [child, same['evidence_id']]
    both = dict(origin_a, right=True)
    assert same['subject']['sources'] == [both]
    assert derived['subject']['sources'] == [both, dict(origin_b, left=True, right=False)]
    assert derived['normalized_result']['left']['subject'] == comparison['subject']
    matching = dict(operation='compare_evidence', source_target_id=second['target_id'])
    history = call('query_evidence', **matching)
    assert [row['evidence_id'] for row in history['items']] == [child, derived['evidence_id']]
    assert call('query_evidence', parent_id=child, **matching)['items'] == history['items'][1:]
    assert call('query_evidence', target_id=live['target_id'], **matching)['total'] == 0
    assert call('query_evidence', source_target_id=live['target_id'])['total'] == 5
    call('compare_evidence', 'invalid_comparison_path', left=key, right=right, path='.missing')
    assert call('query_evidence', target_id=live['target_id'])['total'] == 2
    assert call('query_evidence', operation='read_bytes')['items'][0]['evidence_id'] == right
    assert call('server_status')['provider_dispatches'] == before

    if os.name == 'posix':
        # One pipe write ensures both requests are admitted before provider dispatch.
        packet = dict(jsonrpc='2.0', id=9000, method='tools/call',
                      params=dict(name='target_session', arguments={}))
        cancel = dict(jsonrpc='2.0', method='notifications/cancelled', params=dict(requestId=9000))
        proc.stdin.write(json.dumps(packet) + '\n' + json.dumps(cancel) + '\n')
        proc.stdin.flush()
        assert json.loads(proc.stdout.readline())['error']['code'] == -32800
        assert not call('server_status')['session_active']
        assert call('inspect_analysis_view', evidence_id=key, view='complete') == full
        second = call('open_target', path=str(other), raw=dict(language='x86'))
    # A comparison survives eviction of its source records and keeps their exact identities.
    count = call('server_status')['records']
    for _ in range(status['record_limit'] - count + 3):
        call('read_bytes', analysis_id=second['analysis_id'], address='0', length=1)
    assert call('inspect_analysis_view', evidence_id=child, view='complete') == comparison
    claims = call('inspect_analysis_view', evidence_id=child, view='findings')['items']
    assert claims[0]['parent_ids'] == [key, right]
    assert claims[1]['path'] == '.equal' and claims[1]['status'] == 'ok'
    assert claims[1]['left_path'] == '.left' and claims[1]['right_path'] == '.right'
    assert call('query_evidence', parent_id=right)['items'][0]['evidence_id'] == child
    call('inspect_analysis_view', 'evidence_unavailable', evidence_id=right)
    assert call('query_evidence', **matching) == history
    assert claims[1]['left_evidence_id'] == key and claims[1]['right_evidence_id'] == right
    for _ in range(count - 3):
        call('read_bytes', analysis_id=second['analysis_id'], address='0', length=1)
    now = call('server_status')
    assert now['records'] == status['record_limit'] and now['bytes'] <= now['capacity']
    call('inspect_analysis_view', 'evidence_unavailable', evidence_id=key)
    call('get_evidence_bundle', 'evidence_unavailable', evidence_ids=[right])
    call('get_evidence_bundle', 'evidence_unavailable', **first_link)
    # No comparisons from the original pair survive this round of FIFO eviction.
    residual = call('query_evidence', **matching)
    assert residual['total'] == 0
    # A listing is a prefix snapshot: later publications cannot shift its row/byte cursors.
    scope = dict(operation='read_bytes', source_target_id=second['target_id'], offset=1)
    reference = call('query_evidence', limit=128, **scope)
    assert reference['delivery']['complete'] and len(reference['items']) == reference['total'] - 1
    # Count brackets and commas, stop before (not after) an overflowing row.
    size = len(json.dumps(reference['items'][:2], ensure_ascii=False, separators=(',', ':')).encode())
    exact = call('query_evidence', token_budget=size, **scope)
    assert exact['items'] == reference['items'][:2] and exact['reason'] == 'page_byte_limit'
    short = call('query_evidence', token_budget=size - 1, **scope)
    assert short['items'] == reference['items'][:1] and short['next_offset'] == 2
    first = call('query_evidence', limit=2, **scope)
    step = first['delivery']['next']
    assert step['tool'] == 'query_evidence' and first['next_offset'] == 3
    saved = call(step['tool'], **step['arguments'])
    assert saved['items'] == reference['items'][2:4]
    for change in [dict(offset=0), dict(limit=3), dict(token_budget=1024), dict(operation='read'),
                   dict(source_target_id=live['target_id']), dict(cursor=step['arguments']['cursor'] + '1')]:
        call('query_evidence', 'invalid_cursor', **dict(step['arguments'], **change))
    call('read_bytes', analysis_id=second['analysis_id'], address='0', length=2)
    call(step['tool'], 'invalid_cursor', **step['arguments'])
    # Keep file-only identities distinct from analyzed revisions of the same target.
    left = call('read_bytes', analysis_id=second['analysis_id'], address='0', length=1)
    pair = call('compare_targets', analysis_id=second['analysis_id'], right=str(other))
    combined = call('compare_evidence', left=pair['evidence_id'], right=left['evidence_id'])
    origins = combined['subject']['sources']
    assert origins == [dict(target_id=second['target_id'], analysis_id=second['analysis_id'], left=True, right=True),
                       dict(target_id=second['target_id'], left=True, right=False)]
    # Distinct revisions of one digest must not collapse. Overflow cannot evict a prior record.
    for ordinal in range(15):
        reopened = call('open_target', path=str(other), raw=dict(language='x86'))
        item = call('read_bytes', analysis_id=reopened['analysis_id'], address='0', length=1)
        args = dict(left=combined['evidence_id'], right=item['evidence_id'])
        if ordinal == 14:
            prior = call('server_status')
            error = call('compare_evidence', 'comparison_source_limit', **args)
            assert error['recovery']['action'] == 'narrow_query'
            current = call('server_status')
            for field in ('bytes', 'records', 'evicted_records', 'provider_dispatches'):
                assert current[field] == prior[field]
            assert call('inspect_analysis_view', view='complete', evidence_id=args['left']) == combined
            break
        combined = call('compare_evidence', detail='complete', **args)
        origins = [dict(row, left=True, right=False) for row in origins]
        origins.append(dict(target_id=reopened['target_id'], analysis_id=reopened['analysis_id'], left=False, right=True))
        assert combined['subject']['sources'] == origins
    assert len(origins) == 16
    scope = dict(operation='compare_evidence', source_target_id=second['target_id'])
    expected = call('query_evidence', **scope)
    assert expected['delivery']['complete'] and expected['total'] == 15
    page = call('query_evidence', token_budget=1024, **scope)
    link = page['delivery']['next']
    saved = call(link['tool'], **link['arguments'])
    call('compare_evidence', left=args['right'], right=args['right'])
    assert call(link['tool'], **link['arguments']) == saved
    assert call('query_evidence', **scope)['total'] == 16
    restored, fragments = [], bytearray()
    before = call('server_status')
    while True:
        assert page['total'] == expected['total'] and page['offset'] == len(restored)
        if 'item_chunk' in page:
            assert 'items' not in page and page['reason'] == 'item_exceeds_budget'
            assert page['item_offset'] == len(fragments)
            assert len(json.dumps(page['item_chunk'], ensure_ascii=False).encode()) <= 1024
            fragments.extend(page['item_chunk'].encode())
            if page['item_complete']:
                assert len(fragments) == page['item_bytes']
                restored.append(json.loads(fragments.decode()))
                fragments.clear()
            else:
                assert page['next_offset'] is None
        else:
            assert not fragments and page['items']
            assert len(json.dumps(page['items'], ensure_ascii=False, separators=(',', ':')).encode()) <= 1024
            restored.extend(page['items'])
        if page['delivery']['complete']:
            assert page['next_offset'] is None and not fragments
            break
        next_call = page['delivery']['next']
        assert next_call['tool'] == 'query_evidence' and next_call['arguments']['token_budget'] == 1024
        page = call(next_call['tool'], **next_call['arguments'])
    assert restored == expected['items']
    after = call('server_status')
    for field in ('bytes', 'records', 'provider_dispatches'):
        assert before[field] == after[field]
    call('query_evidence', 'invalid_cursor', **dict(link['arguments'], token_budget=2048))
    # Evict all inputs, including the immediate parents, before comparing the last child.
    # A newer leaf and the append-only comparison follow the last combined child.
    for _ in range(status['record_limit'] - 3):
        call('read_bytes', analysis_id=reopened['analysis_id'], address='0', length=1)
    for parent in combined['parent_ids']:
        call('inspect_analysis_view', 'evidence_unavailable', evidence_id=parent)
    before = call('server_status')['provider_dispatches']
    ref = combined['evidence_id']
    again = call('compare_evidence', left=ref, right=ref, path='.equal', detail='summary')
    assert again['subject']['sources'] == [dict(row, left=True, right=True) for row in origins]
    assert again['parent_ids'] == [ref, ref] and again['omitted'] == ['normalized_result']
    call('inspect_analysis_view', 'evidence_unavailable', evidence_id=ref)
    surviving = call('query_evidence', parent_id=ref, source_target_id=second['target_id'])
    assert surviving['total'] == 1 and surviving['items'][0]['subject'] == again['subject']
    # Each claim must remain attributable without looking up an evicted ancestor.
    child_id = again['evidence_id']
    claims = call('get_evidence_bundle', evidence_ids=[child_id])['findings']
    assert [row['path'] for row in claims] == ['', '.equal']
    for row in claims:
        assert row['sources'] == again['subject']['sources']
        assert not {'target_id', 'analysis_id', 'right_target_id'}.intersection(row)
    page = call('inspect_analysis_view', view='findings', evidence_id=child_id, token_budget=1024)
    restored, fragments = [], bytearray()
    while True:
        assert page['total'] == len(claims) and page['offset'] == len(restored)
        assert 'items' not in page and page['item_offset'] == len(fragments)
        assert page['item_chunk'] and len(json.dumps(page['item_chunk'], ensure_ascii=False).encode()) <= 1024
        fragments.extend(page['item_chunk'].encode())
        if page['item_complete']:
            assert len(fragments) == page['item_bytes']
            restored.append(json.loads(fragments))
            fragments.clear()
        if page['delivery']['complete']:
            break
        step = page['delivery']['next']
        assert step['tool'] == 'inspect_analysis_view' and step['arguments']['token_budget'] == 1024
        page = call(step['tool'], **step['arguments'])
    assert restored == claims and not fragments
    assert call('server_status')['provider_dispatches'] == before
    print('rz-mcp evidence passed: {} requests, {} pages, {} instructions'.format(
        serial, len(chunks), len(rows)))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as folder:
        target = pathlib.Path(folder) / 'small.bin'
        target.write_bytes(bytes.fromhex('9090c3'))
        process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   universal_newlines=True)
        try:
            verify(process, target)
        finally:
            process.stdin.close()
            assert process.wait(timeout=30) == 0
