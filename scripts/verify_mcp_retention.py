#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise publication failure, FIFO eviction and expiry independently of worker state."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile


def verify(proc, path):
    serial = 0

    def call(tool, error=None, **args):
        nonlocal serial
        serial += 1
        request = dict(id=serial, jsonrpc='2.0', method='tools/call',
                       params=dict(name=tool, arguments=args))
        proc.stdin.write(json.dumps(request) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, str(obj)[:300]
            assert 'delivery' not in obj and 'evidence_id' not in obj
            assert not obj['recovery']['retryable']
        else:
            assert not result['isError'] and result['structuredContent'] == obj
        return obj

    session = call('open_target', path=str(path), raw=dict(language='x86'))
    args = dict(analysis_id=session['analysis_id'], address='0')
    first = call('read_bytes', length=1, **args)
    before = call('server_status')
    assert before['capacity'] == 16384 and before['evidence_ttl_seconds'] == 1
    call('read_bytes', 'retention_failed', length=20000, **args)
    after = call('server_status')
    assert after['records'] == 1 and after['bytes'] == before['bytes']
    assert after['rejected_records'] == 1 and after['evicted_records'] == 0
    assert before['span_index_bytes'] == after['span_index_bytes'] == 1 and not after['source_index_bytes']
    # Serialized zeros alone fit; charging the byte index must fail atomically.
    assert before['bytes'] + 5500 * 2 + 128 < before['capacity']
    call('read_bytes', 'retention_failed', length=5500, **args)
    failed = call('server_status')
    assert failed['rejected_records'] == 2 and failed['evicted_records'] == 0
    assert failed['bytes'] == before['bytes'] and failed['span_index_bytes'] == 1
    assert call('inspect_analysis_view', view='complete', evidence_id=first['evidence_id']) == first

    for _ in range(5):
        current = call('read_bytes', length=1200, token_budget=1024, **args)
    status = call('server_status')
    assert status['evicted_records'] > 0 and status['expired_records'] == 0
    assert status['records'] + status['evicted_records'] == 6
    assert status['bytes'] <= status['capacity']
    assert status['span_index_bytes'] == 1200 * status['records']
    call('inspect_analysis_view', 'evidence_unavailable', evidence_id=first['evidence_id'])
    link = current['delivery']['next']
    page = call(link['tool'], **link['arguments'])
    continuation = page['delivery']['next']
    link = call('get_evidence_bundle', evidence_ids=[current['evidence_id']], token_budget=1024)['delivery']['next']
    complete = call('get_evidence_bundle', evidence_ids=[current['evidence_id']], token_budget=65536)
    follow = complete['delivery']['next']
    assert call(follow['tool'], **follow['arguments'])['delivery']['complete']
    assert call('server_status')['bundle_cache_bytes'] > 0
    listing = call('query_evidence', token_budget=1024)['delivery']['next']
    by_id = call('query_evidence', evidence_id=current['evidence_id'], token_budget=1024)['delivery']['next']
    time.sleep(1.1)
    call(listing['tool'], 'invalid_cursor', **listing['arguments'])
    call(by_id['tool'], 'evidence_expired', **by_id['arguments'])
    call(link['tool'], 'evidence_expired', **link['arguments'])
    expired = call(continuation['tool'], 'evidence_expired', **continuation['arguments'])
    assert expired['recovery']['next'] == dict(tool='query_evidence', arguments={})
    ref = current['evidence_id']
    call('get_evidence_bundle', 'evidence_expired', evidence_ids=[ref])
    call('compare_evidence', 'evidence_expired', left=ref, right=ref)
    assert call('query_evidence')['total'] == 0
    final = call('server_status')
    assert final['records'] == final['bytes'] == 0
    assert final['bundle_cache_bytes'] == final['span_index_bytes'] == 0
    assert final['expired_records'] == status['records']
    assert final['provider_dispatches'] == status['provider_dispatches']
    assert call('target_session') == session
    assert call('read_bytes', length=1, **args)['evidence_id'] != first['evidence_id']

    # The comparison is independent of both indexed arrays, even if its own commit evicts a parent.
    a = call('read_bytes', length=1600, **args)['evidence_id']
    b = call('read_bytes', length=1600, **dict(args, address='0x10'))['evidence_id']
    compared = call('compare_evidence', left=a, right=b, path='.result[1599]')
    call('read_bytes', length=2350, **args)
    for parent in (a, b):
        call('inspect_analysis_view', 'evidence_unavailable', evidence_id=parent)
    ref = compared['evidence_id']
    assert call('inspect_analysis_view', view='complete', evidence_id=ref) == compared
    bundle = call('get_evidence_bundle', evidence_ids=[ref])
    selection = bundle['records'][0]['normalized_result']['byte_selection']
    assert selection == dict(index=1599, left=dict(file_offset=1599, value=0), right=dict(file_offset=1615, value=0))
    fact, = [row for row in bundle['findings'] if row['path'] == '.byte_selection']
    assert fact['status'] == 'equal' and fact['left_evidence_id'] == a and fact['right_evidence_id'] == b
    assert fact['left_file_offset'] == 1599 and fact['right_file_offset'] == 1615

    # Eviction and expiry must release the flattened comparison index too.
    for _ in range(5):
        leaf = call('read_bytes', length=1, **args)['evidence_id']
        child = call('compare_evidence', left=leaf, right=leaf)
        assert child['subject']['sources'][0]['analysis_id'] == args['analysis_id']
    meter = call('server_status')
    assert 0 < meter['bytes'] <= meter['capacity'] and meter['evicted_records'] > final['evicted_records']
    assert 0 < meter['source_index_bytes'] < meter['bytes']
    time.sleep(1.1)
    assert call('query_evidence', source_target_id=session['target_id'])['total'] == 0
    meter = call('server_status')
    assert meter['records'] == meter['bytes'] == meter['span_index_bytes'] == meter['source_index_bytes'] == 0

    # An in-flight row must not outlive its record, even if its bytes were cached.
    archive = path.with_suffix('.zip')
    with zipfile.ZipFile(str(archive), 'w') as out:
        out.writestr('日"' * 250, b'demo')
    target = call('open_target', path=str(archive))
    for error in ('evidence_unavailable', 'evidence_expired'):
        record = call('list_documents', analysis_id=target['analysis_id'])
        part = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='page', path='.result.items',
                    fields=['document'], token_budget=1024)
        assert part['item_chunk'] and not part['item_complete']
        next_call = part['delivery']['next']
        meter = call('server_status')
        assert 0 < meter['item_cache_bytes'] <= meter['item_cache_limit'] == 16384
        if error == 'evidence_unavailable':
            for _ in range(8):
                call('list_documents', analysis_id=target['analysis_id'])
        else:
            time.sleep(1.1)
        call(next_call['tool'], error, **next_call['arguments'])
        assert call('server_status')['item_cache_bytes'] == 0


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / 'data.bin'
        target.write_bytes(bytes(20000))
        env = dict(os.environ, RZ_MCP_EVIDENCE_BYTES='16384', RZ_MCP_EVIDENCE_TTL_SECONDS='1')
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=env, universal_newlines=True) as process:
            verify(process, target)
            process.stdin.close()
            assert process.wait(timeout=15) == 0
