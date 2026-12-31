#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Replay the same bounded evidence across operation families over public stdio."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
from verify_mcp_graph import image, imported


def check_item_stream(call, root):
    """Reassemble heterogeneous row pages, including a replay after cache replacement."""
    path = root / 'rows.zip'
    labels = ['short', '样本😀"' * 92, 'x' + '日"' * 250, 'tail']
    with zipfile.ZipFile(str(path), 'w') as out:
        for name in labels:
            out.writestr(name, b'abc')
    session = call('open_target', path=str(path))
    report = call('list_documents', analysis_id=session['analysis_id'], detail='complete')
    call('close_target')
    original = report['normalized_result']['result']['items']
    assert [r['document'] for r in original] == labels
    before = call('server_status')
    for fields in [dict(fields=['document']), {}]:
        scope = dict(evidence_id=report['evidence_id'], path='.result.items', view='page', limit=3,
                     token_budget=1024, **fields)
        page = call('inspect_analysis_view', **scope)
        rows, pieces, seen = [], [], set()
        while True:
            assert page['offset'] == len(rows) and page['total'] == len(original)
            if 'items' in page:
                assert not pieces and page['items']
                rows.extend(page['items'])
            else:
                assert page['reason'] == 'item_exceeds_budget' and 'json_chunk' not in page
                assert page['item_offset'] == len(''.join(pieces).encode())
                chunk = page['item_chunk']
                assert chunk and len(json.dumps(chunk, ensure_ascii=False).encode()) <= 1024
                pieces.append(chunk)
                assert page['item_complete'] == (len(''.join(pieces).encode()) == page['item_bytes'])
                if page['item_complete']:
                    rows.append(json.loads(''.join(pieces)))
                    pieces = []
            if page['delivery']['complete']:
                assert 'next' not in page['delivery']
                break
            more = page['delivery']['next']
            args = more['arguments']
            assert more['tool'] == 'inspect_analysis_view' and args == dict(scope, cursor=args['cursor'])
            assert args['cursor'] not in seen
            seen.add(args['cursor'])
            if pieces and len(rows) == 1:
                saved = args
                for change in [dict(cursor=args['cursor'] + '0'), dict(path='.result'), dict(limit=2),
                               dict(fields=['size']), dict(token_budget=2048)]:
                    call('inspect_analysis_view', 'invalid_cursor', **dict(args, **change))
                cached = call(more['tool'], **saved)
            page = call(more['tool'], **args)
        assert not pieces and rows == ([{'document': name} for name in labels] if fields else original)
        assert call('inspect_analysis_view', **saved) == cached
    after = call('server_status')
    assert before['provider_dispatches'] == after['provider_dispatches']
    assert 0 < after['item_cache_bytes'] <= after['item_cache_limit'] <= after['capacity']


def check_document_search(call, root):
    """Compare overlap, suffix, duplicate and cross-block matches with a byte oracle."""
    data = bytearray(b'x' * (65536 * 3))
    for start, encoding in [(65533, 'utf8'), (131067, 'utf-16le'), (180000, 'utf8')]:
        fragment = 'ababa样本😀ababa'.encode(encoding)
        data[start:start + len(fragment)] = fragment
    path = root / 'search.bin'
    path.write_bytes(data)
    key = call('open_target', path=str(path), raw=dict(language='x86'))['analysis_id']
    patterns = ['ababa', 'aba', 'ba', '样本😀a', '😀', '样', 'absent', 'aba']
    patterns += ['z' * i for i in range(1, 24)] + ['aba']
    assert len(patterns) == 32
    expected = []
    for pattern in patterns:
        hits = []
        for encoding in ('utf8', 'utf16le'):
            needle = pattern.encode('utf-16le' if encoding == 'utf16le' else encoding)
            pos = data.find(needle)
            while pos >= 0:
                hits.append(dict(offset=pos, encoding=encoding, context_offset=pos - 2,
                                 context_hex=data[pos - 2:pos + len(needle) + 2].hex()))
                pos = data.find(needle, pos + 1)
        expected.append(hits)
    args = dict(analysis_id=key, kind='document', detail='complete')
    for offset in range(0, max(map(len, expected)) + 3, 3):
        page = call('search_binary', patterns=patterns, context=2, offset=offset, limit=3, **args)
        groups = page['normalized_result']['result']['groups']
        assert [g['pattern'] for g in groups] == patterns
        for group, hits in zip(groups, expected):
            assert group['total'] == len(hits) and group['items'] == hits[offset:offset + 3]
            assert group['next_offset'] == (offset + 3 if len(hits) > offset + 3 else None)
    # Projection must not change matching or hide context offsets on either encoding.
    for fields in (['context_hex'], ['context_hex', 'offset'], ['encoding', 'context_hex']):
        projected = call('search_binary', pattern='😀', fields=fields, context=2, **args)
        assert projected['normalized_result']['result']['items'] == [
            {k: v for k, v in row.items() if k in fields or k == 'context_offset'} for row in expected[4]]
    # Dense matches well past the first block must not allocate every preceding hit.
    dense = ['x' * n for n in range(1, 32)] + ['x' * 128]
    page = call('search_binary', patterns=dense, offset=150000, limit=500, context=64, **args)
    groups = page['normalized_result']['result']['groups']
    assert page['result_bytes'] < 4 * 1024 * 1024
    assert 0 < groups[0]['limit'] < 500
    for g in groups:
        assert g['next_offset'] == 150000 + len(g['items']) and len(g['items']) == g['limit']
        assert g['items'][0]['context_offset'] == g['items'][0]['offset'] - 64
    following = call('search_binary', patterns=dense, offset=groups[0]['next_offset'],
                     limit=1, fields=['offset'], **args)['normalized_result']['result']['groups']
    for g, tail in zip(groups, following):
        assert g['total'] == tail['total'] and tail['items'] == [{'offset': g['items'][-1]['offset'] + 1}]
    report = call('search_binary', patterns=['aba', 'absent', 'aba'], context=2, offset=1, limit=3, **args)
    payload = report['normalized_result']
    assert payload['document_size'] == len(data)
    call('close_target')
    view = call('inspect_analysis_view', view='findings', evidence_id=report['evidence_id'], token_budget=1024)
    findings = []
    while True:
        assert view['offset'] == len(findings)
        findings.extend(view['items'])
        if view['delivery']['complete']:
            break
        more = view['delivery']['next']
        view = call(more['tool'], **more['arguments'])
    claims = {row['path']: row for row in findings}
    assert len(claims) == len(findings) == 11 and view['offset'] > 0
    missing = claims['.result.groups[1]']
    assert missing['basis'] == 'derived' and missing['status'] == 'no_match' and missing['total'] == 0
    for i in (0, 2):
        group = '.result.groups[%d]' % i
        assert claims[group]['total'] == len(expected[1]) and claims[group]['returned'] == 3
        for j, hit in enumerate(expected[1][1:4]):
            claim = claims[group + '.items[%d]' % j]
            assert claim['basis'] == 'observed' and claim['space'] == 'document_offset'
            assert claim['document_id'] == payload['document_id'] and claim['match_index'] == j + 1
            assert (claim['offset'], claim['encoding']) == (hit['offset'], hit['encoding'])


def check_inventory(call, root):
    """Exercise grouped search with a large native string inventory and escaped delimiters."""
    path = root / 'text.bin'
    path.write_bytes(b''.join(b'Counter%04d-}{"\\' % i + b'X' * 500 + b'\0' for i in range(450)))
    key = call('open_target', path=str(path), raw=dict(language='x86'))['analysis_id']
    args = dict(analysis_id=key, kind='strings', detail='complete', limit=500)
    reference = call('search_binary', pattern='COunTer', **args)['normalized_result']['result']
    assert 400 < reference['total'] <= 450 and reference['next_offset'] is None
    # Same rows can match different keywords, but a term that occurs only in a key must not match.
    patterns = ['counter', 'oUnTer', '"', 'paddr'] + ['Counter'] * 28
    offset = 0
    restored = []
    while True:
        record = call('search_binary', patterns=patterns, offset=offset, **args)
        assert record['result_bytes'] <= 4 * 1024 * 1024
        groups = record['normalized_result']['result']['groups']
        assert [g['pattern'] for g in groups] == patterns
        first = groups[0]
        assert first['total'] == reference['total']
        assert first['items'] == groups[1]['items'] == groups[2]['items'] == groups[-1]['items']
        assert groups[3]['status'] == 'no_match' and groups[3]['total'] == 0
        restored.extend(first['items'])
        if first['next_offset'] is None:
            break
        assert first['reason'] == 'page_byte_limit' and first['next_offset'] == len(restored) > offset
        offset = first['next_offset']
    assert offset and restored == reference['items']
    projected = call('search_binary', patterns=patterns[:2], fields=['paddr'], **args)
    assert projected['normalized_result']['result']['groups'][0]['items'] == [
        {'paddr': row['paddr']} for row in restored]
    report = call('search_binary', pattern='counter', **dict(args, offset=5, limit=1))
    claims = call('inspect_analysis_view', evidence_id=report['evidence_id'], view='findings')['items']
    assert claims[-1]['path'] == '.result.items[0]' and claims[-1]['match_index'] == 5
    assert claims[-1]['basis'] == 'derived' and 'document_id' not in claims[-1]
    assert claims[-1]['paddr'] == claims[-1]['vaddr'] == restored[5]['paddr']
    assert claims[-1]['encoding'] == restored[5]['encoding'] == restored[5]['type']
    indexed = call('query_inventory', pattern='Counter', **dict(args, limit=1))
    first = indexed['normalized_result']['result']['items'][0]
    assert first['paddr'] == first['vaddr'] == 0 and first['string'].startswith('Counter0000')
    assert first['encoding'] == first['type'] == restored[0]['type']
    assert 'procedure_references' in first['reference_context']
    missing = call('query_inventory', pattern='procedure_references', **dict(args, limit=1))
    assert missing['normalized_result']['result']['status'] == 'no_match'
    enc = call('query_inventory', pattern='Counter', fields=['encoding'], **dict(args, limit=1))
    assert enc['normalized_result']['result']['items'] == [dict(encoding=first['type'])]
    assert call('server_status')['slots'][0]['cache_bytes'] == 0
    call('close_target')
    projected_claims = call('inspect_analysis_view', evidence_id=projected['evidence_id'], view='findings',
                            limit=4)['items']
    hit, = [c for c in projected_claims if c['path'] == '.result.groups[0].items[0]']
    assert hit['paddr'] == restored[0]['paddr'] and 'vaddr' not in hit and 'encoding' not in hit

    # UTF-16 length is not its byte count, and PE file offsets are not analysis addresses.
    wide = 'first Hello world 1234'
    path.write_bytes(image([(0, 'c3'), (16, (wide + '\0').encode('utf-16le').hex())]))
    key = call('open_target', path=str(path))['analysis_id']
    for tool in ('query_inventory', 'search_binary'):
        rec = call(tool, analysis_id=key, kind='strings', pattern='FIRST')
        row, = rec['normalized_result']['result']['items']
        assert row['type'] == row['encoding'] == 'utf16le' and row['string'] == wide
        assert row['section'] == '.text' and row['size'] - 2 == 2 * row['length'] == 2 * len(wide)
        assert (row['paddr'], row['vaddr']) == (528, 4112)
    call('close_target')
    fact = call('inspect_analysis_view', evidence_id=rec['evidence_id'], view='findings')['items'][-1]
    assert (fact['paddr'], fact['vaddr'], fact['encoding']) == (528, 4112, 'utf16le')

    # Source work is independent of the number of requested hits or projected fields.
    path.write_bytes(b'CounterA\0' * 270000)
    key = call('open_target', path=str(path), raw=dict(language='x86'))['analysis_id']
    before = call('server_status')['records']
    for tool in ('query_inventory', 'search_binary'):
        failed = call(tool, analysis_id=key, kind='strings', pattern='absent', limit=1, fields=['paddr'],
                      error='inventory_budget_exceeded')
        assert failed['recovery']['session_valid'] and not failed['recovery']['retryable']
        assert failed['recovery']['next'] == dict(tool='analysis_status', arguments=dict(analysis_id=key))
    assert call('server_status')['records'] == before
    status = call('analysis_status', analysis_id=key)['normalized_result']
    row, = [entry for entry in status['indexes'] if entry['kind'] == 'strings']
    assert row['status'] == 'failed' and row['reason'] == 'inventory_budget_exceeded' and 'count' not in row
    call('close_target')


def check_target_comparison(call, root, replay):
    """Reassemble ordinal pages and transport chunks against independent file offsets."""
    left, right = root / 'left.bin', root / 'right.bin'
    data = b'a' * (65536 + 12)
    left.write_bytes(data)
    other = bytearray(data)
    other[:1200:2] = b'b' * 600
    other[65534:65540] = b'b' * 6
    other[-1:] = b'bbbb'
    right.write_bytes(other)
    expected = [dict(kind='changed', offset=i, size=1) for i in range(0, 1200, 2)]
    expected.extend([dict(kind='changed', offset=65534, size=6),
                     dict(kind='changed', offset=len(data) - 1, size=1),
                     dict(kind='right_only', offset=len(data), size=3)])
    active = call('open_target', path=str(left), raw=dict(language='x86'))
    args = dict(analysis_id=active['analysis_id'], right=str(right), limit=500)
    a, b = (hashlib.sha256(v).hexdigest() for v in (data, other))
    pages, restored = [], []
    while True:
        summary = call('compare_targets', detail='complete', token_budget=1024, **args)
        assert summary['omitted'] == ['normalized_result'] and summary['subject'] == active
        assert summary['comparison_targets'] == dict(left=a, right=b)
        pages.append(summary['evidence_id'])
        result = replay(summary, 'inspect_analysis_view', 1024)
        assert result['left_sha256'] == a and result['right_sha256'] == b
        assert result['left_size'] == len(data) and result['right_size'] == len(other)
        assert result['offset'] == len(restored) and result['status'] == 'ok'
        assert not result['same_bytes'] and not result['same_size']
        assert result['total'] == len(expected) and result['differing_bytes'] == 610
        restored.extend(result['ranges'])
        if result['next_offset'] is None:
            break
        assert len(pages) == 1 and result['next_offset'] == len(restored) == 500
        args.update(sha256=b, offset=len(restored))
    assert restored == expected
    end = call('compare_targets', **dict(args, offset=len(expected)))['normalized_result']
    assert end['status'] == 'ok' and not end['ranges'] and end['next_offset'] is None
    right.write_bytes(b'')
    call('compare_targets', 'comparison_digest_mismatch', **args)
    left_only = call('compare_targets', analysis_id=active['analysis_id'], right=str(right))
    empty = left_only['normalized_result']
    assert empty['ranges'] == [dict(kind='left_only', offset=0, size=len(data))]
    assert empty['right_sha256'] == hashlib.sha256(b'').hexdigest()
    call('compare_targets', 'invalid_comparison_paths', analysis_id=active['analysis_id'], right=str(root))
    call('close_target')
    before = call('server_status')['provider_dispatches']
    for digest in (a, b):
        records = call('query_evidence', operation='compare_targets', target_id=digest)['items']
        assert [row['evidence_id'] for row in records[:2]] == pages
        assert len(records) == (4 if digest == a else 3)
    # Historical evidence remains bound to the old right side, including its one-sided tail.
    record = call('inspect_analysis_view', evidence_id=pages[-1], view='complete')
    assert record['normalized_result']['ranges'] == expected[500:]
    claims = call('inspect_analysis_view', evidence_id=pages[-1], view='findings', limit=500)['items']
    assert len(claims) == len(expected) - 500 + 1
    for ordinal, (claim, span) in enumerate(zip(claims[1:], expected[500:]), 500):
        assert claim['path'] == '.ranges[{}]'.format(ordinal - 500) and claim['ordinal'] == ordinal
        assert claim['basis'] == 'derived' and claim['right_present']
        assert claim['left_present'] == (span['kind'] == 'changed')
        assert claim['target_id'] == a and claim['right_target_id'] == b
        assert claim['space'] == 'file_offset' and all(claim[k] == v for k, v in span.items())
    tail = call('inspect_analysis_view', evidence_id=left_only['evidence_id'], view='findings')['items'][1]
    assert tail['left_present'] and not tail['right_present'] and tail['ordinal'] == 0
    assert tail['target_id'] == a and tail['right_target_id'] == empty['right_sha256']
    assert call('server_status')['provider_dispatches'] == before


def check_range_pages(call, root):
    """Exhaust all five-byte difference patterns with either tail and one run per page."""
    import re
    left, right = root / 'patterns.bin', root / 'variant.bin'
    for extra in (-1, 0, 1):
        left.write_bytes(b'a' * (5 + (extra < 0)))
        key = call('open_target', path=str(left), raw=dict(language='x86'))['analysis_id']
        for mask in range(32):
            body = bytes(98 if mask & (1 << bit) else 97 for bit in range(5))
            data = body + (b'x' if extra > 0 else b'')
            right.write_bytes(data)
            expected = [dict(kind='changed', offset=m.start(), size=len(m.group())) for m in re.finditer(b'b+', body)]
            if extra:
                expected.append(dict(kind='left_only' if extra < 0 else 'right_only', offset=5, size=1))
            for ordinal in range(max(1, len(expected))):
                page = call('compare_targets', analysis_id=key, right=str(right), limit=1, offset=ordinal,
                            sha256=hashlib.sha256(data).hexdigest())['normalized_result']
                assert page['ranges'] == expected[ordinal:ordinal + 1]
                assert page['total'] == len(expected) and page['differing_bytes'] == body.count(b'b') + abs(extra)
                assert page['next_offset'] == (ordinal + 1 if ordinal + 1 < len(expected) else None)
        call('close_target')


def check_byte_evidence(call, root, maximum):
    """Read or compare retained spans without re-opening files or replaying the worker."""
    path = root / 'spans.bin'
    body = bytes(range(256)) * 6
    path.write_bytes(b'prefix' + body + body)
    key = call('open_target', path=str(path), raw=dict(language='x86'))['analysis_id']

    def span(start, length):
        return call('read_bytes', analysis_id=key, address=hex(start), length=length)['evidence_id']

    instruction = call('inspect_address', analysis_id=key, address='0x6')['evidence_id']
    left = span(6, len(body))
    duplicate = span(6, len(body))
    right = span(6 + len(body), len(body))
    short = span(6, len(body) - 2)
    altered = bytearray(body)
    altered[513] = 255
    altered[-1] = 0
    path.write_bytes(b'xx' + altered)
    key = call('open_target', path=str(path), raw=dict(language='x86'))['analysis_id']
    changed = span(2, len(body))
    call('close_target')
    before = call('server_status')
    page = call('inspect_analysis_view', evidence_id=left, view='page', path='.result',
                limit=500, fields=['ignored'], token_budget=1024)
    restored = []
    while True:
        assert page['offset'] == len(restored) and page['total'] == len(body)
        assert 0 < len(page['items']) <= 500
        assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
        restored.extend(page['items'])
        if page['delivery']['complete']:
            break
        link = page['delivery']['next']
        assert link['arguments']['fields'] == ['ignored']
        page = call(link['tool'], **link['arguments'])
    assert bytes(restored) == body
    page = call('inspect_analysis_view', evidence_id=maximum, view='page', path='.result',
                limit=500, token_budget=1024)
    assert page['total'] == 1048576 and page['items'] == [255] * 255
    equal = call('compare_evidence', left=left, right=right, path='.result')['normalized_result']
    assert equal['equal'] and equal['byte_comparison'] == dict(left_size=len(body), right_size=len(body), differing_bytes=0)
    assert call('compare_evidence', left=left, right=duplicate)['normalized_result']['equal']
    assert not call('compare_evidence', left=left, right=maximum)['normalized_result']['equal']
    whole = call('compare_evidence', left=left, right=right)['normalized_result']
    assert not whole['equal'] and 'byte_comparison' not in whole
    pairs = [(left, changed, 513, 2, (519, 1), (515, 255)),
             (left, short, len(body) - 2, 2, (6 + len(body) - 2, 254), None),
             (short, left, len(body) - 2, 2, None, (6 + len(body) - 2, 254))]
    for a, b, first, count, lhs, rhs in pairs:
        record = call('compare_evidence', left=a, right=b, path='.result')
        result = record['normalized_result']
        diff = result['byte_comparison']
        assert not result['equal'] and diff['differing_bytes'] == count and diff['first_difference'] == first
        facts = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')['items']
        fact, = [f for f in facts if f['path'] == '.byte_comparison']
        assert fact['basis'] == 'derived' and fact['status'] == 'different' and fact['space'] == 'file_offset'
        for side, origin, value in [('left', a, lhs), ('right', b, rhs)]:
            assert fact[side + '_evidence_id'] == origin
            assert (side in diff) == (value is not None)
            if value is not None:
                assert diff[side] == dict(file_offset=value[0], value=value[1])
                assert fact[side + '_file_offset'] == value[0]
            else:
                assert side + '_file_offset' not in fact
    # A byte comparison must survive losing both sessions and retain the two physical origins.
    for a, b, index, lhs, rhs in [(left, right, 513, (519, 1), (6 + len(body) + 513, 1)),
                                  (left, changed, 513, (519, 1), (515, 255)),
                                  (maximum, maximum, 1048575, (1048575, 255), (1048575, 255))]:
        path = '.result[{}]'.format(index)
        row = call('compare_evidence', left=a, right=b, path=path)
        result = row['normalized_result']
        equal = lhs[1] == rhs[1]
        assert result['equal'] == equal and 'byte_comparison' not in result
        assert result['byte_selection'] == dict(index=index, left=dict(file_offset=lhs[0], value=lhs[1]),
                                                right=dict(file_offset=rhs[0], value=rhs[1]))
        facts = call('inspect_analysis_view', evidence_id=row['evidence_id'], view='findings')['items']
        claim, = [f for f in facts if f['path'] == '.equal']
        assert claim['comparison_path'] == path and claim['equal'] == equal
        fact, = [f for f in facts if f['path'] == '.byte_selection']
        assert fact['status'] == ('equal' if equal else 'different') and fact['index'] == index
        assert fact['left_evidence_id'] == a and fact['right_evidence_id'] == b
        assert fact['left_file_offset'] == lhs[0] and fact['right_file_offset'] == rhs[0]
    for bad in ['.result[1048576]', '.result[-1]', '.result[0].x', '.result[]', '.result[18446744073709551616]']:
        call('compare_evidence', 'invalid_comparison_path', left=maximum, right=maximum, path=bad)
    call('compare_evidence', 'invalid_comparison_path', left=maximum, right=short, path='.result[1534]')
    for a, b in [(instruction, maximum), (maximum, instruction)]:
        for args in [{}, dict(path='.result'), dict(path='.result[0]')]:
            mixed = call('compare_evidence', left=a, right=b, **args)['normalized_result']
            assert not mixed['equal'] and 'byte_selection' not in mixed and 'byte_comparison' not in mixed
    assert call('compare_evidence', left=maximum, right=left, path='.provider')['normalized_result']['equal']
    assert not call('compare_evidence', left=maximum, right=left, path='.location')['normalized_result']['equal']
    limits = call('inspect_analysis_view', evidence_id=maximum, view='page', path='.limitations')
    assert limits['total'] == 1 and limits['items'][0].startswith('Static mapping')
    call('inspect_analysis_view', 'invalid_array_path', evidence_id=maximum, view='page', path='.result[0]')
    call('inspect_analysis_view', 'invalid_text_path', evidence_id=maximum, view='lines', path='.result')
    lines = call('inspect_analysis_view', evidence_id=maximum, view='lines', path='.provider')
    assert lines['items'] == [dict(line=1, column_bytes=0, offset=0, text='rizin', continues=False)]
    small = call('inspect_analysis_view', evidence_id=left, view='complete')['normalized_result']
    member = '[{}]'.format(list(small).index('result'))
    ordinal = call('inspect_analysis_view', evidence_id=maximum, view='page', path=member, limit=2)
    assert ordinal['items'] == [255, 255] and ordinal['total'] == 1048576
    selected = call('compare_evidence', left=maximum, right=left, path=member + '[0]')['normalized_result']
    assert not selected['equal'] and selected['byte_selection']['index'] == 0
    same = call('compare_evidence', left=maximum, right=maximum, path='.result')['normalized_result']
    assert same['equal'] and same['byte_comparison']['left_size'] == 1048576
    assert call('server_status')['provider_dispatches'] == before['provider_dispatches']


def check_listing_budget(call, root):
    """A single listing can exceed the wire limit even if every retained result is small."""
    path = root / 'listing.bin'
    path.write_bytes(b'listing-budget')
    session = call('open_target', path=str(path), raw=dict(language='x86'))
    # Long projection names inflate only parameters, not the unavailable imports table.
    field = '日"' * 2048 + 'a' * 940000
    ids = []
    for i in range(18):
        row = call('query_inventory', kind='imports', analysis_id=session['analysis_id'], fields=[field + str(i)])
        ids.append(row['evidence_id'])
    call('close_target')
    before = call('server_status')
    args = dict(operation='query_inventory', source_target_id=session['target_id'], limit=128)
    seen, size = [], 0
    while True:
        page = call('query_evidence', **args)
        assert page['total'] == len(ids) and page['offset'] == len(seen) and page['items']
        cost = len(json.dumps(page['items'], ensure_ascii=False, separators=(',', ':')).encode())
        assert cost <= 4 << 20
        size += cost
        for row in page['items']:
            assert row['parameters']['fields'] == [field + str(len(seen))]
            seen.append(row['evidence_id'])
        if page['delivery']['complete']:
            assert page['next_offset'] is None
            break
        assert page['reason'] == 'page_byte_limit' and page['next_offset'] == len(seen)
        step = page['delivery']['next']
        assert step['tool'] == 'query_evidence'
        args = step['arguments']
    assert seen == ids and size > 16 << 20
    after = call('server_status')
    for metric in ('records', 'bytes', 'provider_dispatches'):
        assert after[metric] == before[metric]


def verify(proc, root):
    serial = 0

    def call(name, error=None, **args):
        nonlocal serial
        serial += 1
        packet = dict(id=serial, jsonrpc='2.0', method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, (name, str(reply)[:300])
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, str(obj)[:300]
            assert 'delivery' not in obj
        else:
            assert not result['isError'] and obj == result['structuredContent'], (name, str(obj)[:300])
        return obj

    def replay(page, tool, budget):
        pieces, cursors = [], set()
        while True:
            if 'json_chunk' in page:
                text = page['json_chunk']
                assert text and len(json.dumps(text, ensure_ascii=False).encode()) <= budget
                pieces.append(text)
            if page['delivery']['complete']:
                assert 'next' not in page['delivery']
                return json.loads(''.join(pieces))
            follow = page['delivery']['next']
            args = follow['arguments']
            assert follow['tool'] == tool and args['token_budget'] == budget
            assert args.get('cursor') not in cursors
            cursors.add(args.get('cursor'))
            page = call(tool, **args)

    def bundle(ids, budget):
        page = call('get_evidence_bundle', evidence_ids=ids, token_budget=budget)
        return replay(page, 'get_evidence_bundle', budget)

    check_item_stream(call, root)
    path = root / 'demo.exe'
    path.write_bytes(imported())
    target = call('open_target', path=str(path))
    active = call('run_analysis', analysis_id=target['analysis_id'], profile='standard')
    records = []
    for name, args in [
            ('analyze_function', dict(function='entry0', include=['cfg', 'instructions', 'calls', 'types', 'pseudocode'])),
            ('trace_callees', dict(function='entry0')),
            ('compare_functions', dict(left='entry0', right='0x1020')),
            ('inspect_native_data_type', dict(type='int')),
            ('search_binary', dict(kind='strings', patterns=['hello', 'missing'])),
            ('disassemble_range', dict(address='1000', count=3))]:
        records.append(call(name, analysis_id=active['analysis_id'], token_budget=1024, detail='summary', **args))
    records.append(call('compare_evidence', left=records[0]['evidence_id'], right=records[1]['evidence_id'],
                        detail='summary', token_budget=1024))
    call('close_target')
    before = call('server_status')
    for summary in records:
        assert summary['omitted'] == ['normalized_result']
        complete = call('inspect_analysis_view', evidence_id=summary['evidence_id'], view='complete')
        assert replay(summary, 'inspect_analysis_view', 1024) == complete['normalized_result']
    ids = [record['evidence_id'] for record in records]
    assert bundle(ids, 1024) == call('get_evidence_bundle', evidence_ids=ids)
    assert call('server_status')['provider_dispatches'] == before['provider_dispatches']

    # More than one findings block; many matches, multibyte labels, quoting and backslashes.
    data = root / 'large.bin'
    pattern = '样本😀"\\'
    data.write_bytes(bytes([0x90]) * 256 + pattern.encode() * 500 + bytes([0xff]) * 70000)
    key = call('open_target', path=str(data), raw=dict(language='x86', bits=64))['analysis_id']
    search = call('search_binary', kind='document', pattern=pattern, analysis_id=key, limit=500, context=16,
                  detail='complete')
    assert search['normalized_result']['result']['total'] == 500
    disasm = call('disassemble_range', address='0', count=256, analysis_id=key, detail='complete')
    assert len(disasm['normalized_result']['result']) == 256
    ids = [search['evidence_id'], disasm['evidence_id']]
    expected = call('get_evidence_bundle', evidence_ids=ids)
    assert len(json.dumps(expected['findings']).encode()) > 65536
    assert bundle(ids, 4096) == expected
    status = call('server_status')
    assert 0 < status['bundle_cache_bytes'] <= status['bundle_cache_limit'] == 65536

    # Input records fit the store once, but not the inline transport repeated sixteen times.
    large = call('read_bytes', analysis_id=key, address='0', length=70000, detail='complete')
    assert large['source_range']['size'] == 70000
    ids = [large['evidence_id']] * 16
    call('get_evidence_bundle', 'bundle_too_large', evidence_ids=ids)
    call('close_target')
    before = call('server_status')
    joined = bundle(ids, 65536)
    assert joined['records'] == [large] * 16
    claims = call('inspect_analysis_view', view='findings', evidence_id=ids[0])['items']
    assert len(claims) == 2 and claims[1]['size'] == 70000 and claims[1]['file_offset'] == '0x0'
    assert joined['findings'] == claims * 16
    after = call('server_status')
    for metric in ('records', 'bytes', 'provider_dispatches'):
        assert before[metric] == after[metric], metric
    # A single record larger than the inline cap still has a complete, replayable span.
    maximum = root / 'maximum.bin'
    maximum.write_bytes(bytes([255]) * 1048576)
    key = call('open_target', path=str(maximum), raw=dict(language='x86'))['analysis_id']
    summary = call('read_bytes', analysis_id=key, address='0', length=1048576, detail='complete')
    assert summary['reason'] == 'inline_limit' and summary['omitted'] == ['normalized_result']
    assert 4 * 1048576 < summary['result_bytes'] < 4 * 1048576 + 16384
    assert max(slot['reply_buffer_peak_bytes'] for slot in call('server_status')['slots']) <= 4 * 1048576
    joined = bundle([summary['evidence_id']], 65536)
    assert bytes(joined['records'][0]['normalized_result']['result']) == maximum.read_bytes()
    assert joined['findings'][1]['size'] == 1048576
    call('close_target')
    check_byte_evidence(call, root, summary['evidence_id'])
    # Vary widths across two decoder chunk boundaries and page at a different stride.
    chunks = root / 'chunks.bin'
    chunks.write_bytes(bytes.fromhex('40 89c1') * 256 + b'\xc3')
    opened = call('open_target', path=str(chunks), raw=dict(language='x86', bits=32, base=4096, entry_offsets=[0]))
    key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
    record = call('analyze_function', analysis_id=key, function='0x1000', include=['instructions'], token_budget=1024)
    call('close_target')
    page = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='page', path='.instructions.value.ops',
                fields=['offset', 'size', 'bytes'], token_budget=65536, limit=173)
    ops = list(page['items'])
    while not page['delivery']['complete']:
        more = page['delivery']['next']
        page = call(more['tool'], **more['arguments'])
        ops.extend(page['items'])
    assert len(ops) == 513
    cursor = 4096
    for op, expected in zip(ops, ['40', '89c1'] * 256 + ['c3']):
        assert op == dict(offset=cursor, size=len(expected) // 2, bytes=expected)
        cursor += op['size']
    # A large disassembly is omitted independently; its structural digest remains available.
    big = root / 'long-function.bin'
    big.write_bytes(bytes.fromhex('e80b000000 c3') + b'\xcc' * 10 + b'\x40' * 20000 + b'\xc3')
    opened = call('open_target', path=str(big), raw=dict(language='x86', bits=32, base=4096, entry_offsets=[0]))
    key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
    for tool, selectors in [('analyze_function', dict(function='0x1010')),
                            ('analyze_functions', dict(functions=['0x1010', '0x1000']))]:
        received = call(tool, analysis_id=key, include=['instructions', 'cfg'], detail='complete', **selectors)
        data = received['normalized_result']
        if tool == 'analyze_functions':
            assert data['items'][1]['result']['instructions']['status'] == 'ok'
            data = data['items'][0]['result']
        assert data['partial'] and data['cfg']['status'] == 'ok'
        assert data['instructions'] == dict(status='failed', basis='unknown', retryable=False,
                                             reason='facet_budget_exceeded')
    record = call('compare_functions', analysis_id=key, left='0x1000', right='0x1010', token_budget=1024)
    assert record['status'] == 'partial' and not record['delivery']['complete']
    call('close_target')
    result = replay(record, 'inspect_analysis_view', 1024)
    assert result['comparison']['status'] == 'modified' and result['partial']
    assert result['left']['instructions']['status'] == 'ok'
    assert result['right']['instructions']['reason'] == 'facet_budget_exceeded'
    assert 'value' not in result['right']['instructions']
    findings = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')['items']
    rows = {item['path']: item for item in findings}
    assert rows['.comparison']['right_path'] == '.fingerprints.right'
    assert rows['.right.instructions']['basis'] == 'unknown'
    assert rows['.left.instructions.value.ops[0]']['function_address'] == 0x1000
    check_target_comparison(call, root, replay)
    check_range_pages(call, root)
    check_document_search(call, root)
    check_inventory(call, root)
    check_listing_budget(call, root)
    print('Validated bounded replay across operations: {} requests'.format(serial))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as server:
            verify(server, Path(directory))
            server.stdin.close()
            assert server.wait(timeout=10) == 0
