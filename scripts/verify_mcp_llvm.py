#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Verify optional LLVM disassembly using the same bytes and evidence APIs as librz."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_formats import pe64
from verify_mcp_native import macho


def verify(proc, root, library, expected):
    serial = 0

    def call(name, error=None, **args):
        nonlocal serial
        serial += 1
        msg = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(msg) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial, reply
        if error == 'invalid':
            assert reply['error']['code'] == -32602, reply
            return
        result = reply['result']
        value = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and value['error']['code'] == error, str(value)[:400]
        else:
            assert not result['isError'] and result['structuredContent'] == value, str(value)[:400]
        return value

    info = call('capability_status')['llvm']
    assert info['status'] == expected, info
    real = expected == 'registered'
    if real:
        assert info['loaded'] and info['version']
        digest = hashlib.sha256()
        with open(library, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                digest.update(chunk)
        assert info['library_sha256'] == digest.hexdigest()
        assert set(info['architectures']) == {'x86_64', 'i386', 'aarch64'}
        assert set(info['operations']) == {'inspect_address', 'inspect_addresses', 'disassemble_range'}
    else:
        assert not info['operations']
    path = root / 'instructions.bin'
    path.write_bytes(bytes.fromhex('f00108 b82a000000 c3 0f f0'))
    active = call('open_target', path=str(path), raw=dict(language='x86', bits=64))
    args = dict(analysis_id=active['analysis_id'])
    caps = call('capability_status')['llvm']
    if library:
        assert active['analysis_config']['llvm'] == caps
    assert caps['status'] == ('ready' if real else expected), caps
    call('inspect_address', 'invalid', decoder='other', address='0', **args)
    call('inspect_address', 'invalid', library_path='test', address='0', **args)
    single = call('inspect_address', address='0', **args)
    native = single['normalized_result']['result'][0]
    assert native['decoder'] == 'rizin' and native['bytes'] == 'f00108'
    record = call('disassemble_range', address='0', count=3, decoder='compare', detail='complete', **args)
    result = record['normalized_result']
    assert result['mapping_provider'] == 'rizin' and result['decoder_request'] == 'compare'
    assert [r['addr'] for r in result['result']] == [0, 3, 8]
    first, second, last = result['result']
    assert first['opcode'] == first['decodings']['rizin']['opcode'] == native['opcode']
    assert first['decoder'] == 'rizin' and last['opcode'] == 'ret'
    assert record['status'] == 'partial' and result['partial']
    if not real:
        assert first['comparison'] == 'single_provider'
        assert first['decodings']['llvm'] == dict(status='unavailable', reason=expected)
        err = call('inspect_address', 'decoder_unavailable', address='0', decoder='llvm', **args)
        assert err['decoder_reason'] == expected and err['recovery']['session_valid'], err
        assert call('read_bytes', address='0', length=1, **args)['normalized_result']['result'] == [240]
    else:
        # LLVM 21 prints the lock prefix separately. Keep both widths, never advance twice.
        assert result['provider'] == 'rizin+llvm' and first['comparison'] == 'size_conflict', first
        assert first['decodings']['llvm']['bytes'] == 'f0' and first['decodings']['llvm']['size'] == 1
        assert first['decodings']['rizin']['size'] == 3
        assert second['comparison'] == 'spelling_differs' and last['comparison'] == 'same_text'
        assert last['decodings']['llvm'] == last['decodings']['rizin']
        strict = call('inspect_address', address='3', decoder='llvm', **args)['normalized_result']
        assert strict['provider'] == 'llvm' and strict['result'][0]['decoder'] == 'llvm'
        assert strict['result'][0]['opcode'] == second['decodings']['llvm']['opcode']
        call('disassemble_range', 'partial_instruction', address='3', end='5', decoder='llvm', **args)
        batch = call('inspect_addresses', addresses=['8', 'a', 'ff'], decoder='compare', **args)
        items = batch['normalized_result']['result']['items']
        assert items[0]['comparison'] == 'same_text' and items[1]['comparison'] == 'single_provider'
        assert items[1]['decoder'] == 'llvm' and items[1]['decodings']['rizin']['reason'] == 'decode_failed'
        assert 'error' in items[2] and batch['status'] == 'partial'
        native_range = call('disassemble_range', address='0', count=3, decoder='rizin', **args)
        independent = call('inspect_addresses', addresses=['8', '0', '3', 'ff'], decoder='llvm', **args)
        repeated = call('inspect_addresses', addresses=['0', '0'], decoder='llvm', **args)
    call('inspect_address', 'decode_failed', address='9', decoder='compare', **args)
    call('close_target')
    before = call('server_status')['provider_dispatches']
    evidence = record['evidence_id']
    findings = call('get_evidence_bundle', evidence_ids=[evidence])['findings']
    page = call('inspect_analysis_view', view='findings', evidence_id=evidence, limit=2, token_budget=1024)
    rows = []
    while True:
        assert page['offset'] == len(rows)
        assert len(json.dumps(page['items'], separators=(',', ':')).encode()) <= 1024
        rows.extend(page['items'])
        if page['delivery']['complete']:
            break
        page = call('inspect_analysis_view', **page['delivery']['next']['arguments'])
    assert rows == findings
    claims = {r['path']: r for r in rows}
    assert claims['.result[0].decodings.rizin']['basis'] == 'derived'
    if real:
        conflict = claims['.result[0].comparison']
        assert conflict['status'] == 'conflict' and conflict['reason'] == 'size_conflict'
        assert claims[conflict['left_path']]['source'] == 'rizin'
        assert claims[conflict['right_path']]['source'] == 'llvm'
        assert claims['.result[1].comparison']['status'] == 'different'
    else:
        assert claims['.result[0].decodings.llvm']['basis'] == 'unknown'
        assert claims['.result[0].decodings.llvm']['reason'] == expected
    same = call('compare_evidence', left=single['evidence_id'], right=evidence)
    summary = same['normalized_result']['decoder_comparison']
    assert summary['status'] == 'no_match' and summary['paired'] == 0
    if real:
        ids = dict(left=native_range['evidence_id'], right=independent['evidence_id'])
        child = call('compare_evidence', **ids)
        assert child['parent_ids'] == [ids['left'], ids['right']]
        page = call('compare_evidence', token_budget=1024, **ids)
        chunks = []
        while not page['delivery']['complete']:
            follow = page['delivery']['next']
            assert follow['tool'] == 'inspect_analysis_view' and follow['arguments']['token_budget'] == 1024
            page = call(follow['tool'], **follow['arguments'])
            assert len(json.dumps(page['json_chunk'], ensure_ascii=False).encode()) <= 1024
            assert page['offset'] == len(''.join(chunks).encode())
            chunks.append(page['json_chunk'])
        assert len(chunks) > 1 and json.loads(''.join(chunks)) == child['normalized_result']
        summary = child['normalized_result']['decoder_comparison']
        assert summary['paired'] == 3 and summary['conflicts'] == summary['spelling_differences'] == 1
        assert not summary['left_unpaired'] and summary['right_unpaired'] == 1
        assert summary['status'] == 'conflict'
        lock, mov, ret = summary['items']
        assert lock['reason'] == 'size_conflict' and lock['left']['size'] == 3 and lock['right']['size'] == 1
        assert lock['left']['evidence_id'] == ids['left'] and lock['left']['path'] == '.result[0]'
        assert lock['right']['evidence_id'] == ids['right'] and lock['right']['path'] == '.result.items[1]'
        assert mov['status'] == 'different' and ret['status'] == 'ok'
        claims = call('inspect_analysis_view', view='findings', evidence_id=child['evidence_id'])['items']
        conflict, = [row for row in claims if row['status'] == 'conflict']
        assert conflict['path'] == '.decoder_comparison.items[0]' and conflict['reason'] == 'size_conflict'
        assert conflict['left_source'] == 'rizin' and conflict['right_source'] == 'llvm'
        reverse = call('compare_evidence', left=ids['right'], right=single['evidence_id'])
        pair, = reverse['normalized_result']['decoder_comparison']['items']
        assert pair['left'] == lock['right'] and pair['right']['source'] == 'rizin'
        duplicate = call('compare_evidence', left=single['evidence_id'], right=repeated['evidence_id'])
        summary = duplicate['normalized_result']['decoder_comparison']
        assert summary['ambiguous_addresses'] == 1 and not summary['items']
        only_field = call('compare_evidence', path='.target_sha256', **ids)
        assert only_field['normalized_result']['equal'] and 'decoder_comparison' not in only_field['normalized_result']
    assert call('server_status')['provider_dispatches'] == before
    if real:
        reopened = call('open_target', path=str(path), raw=dict(language='x86', bits=64))
        other = call('inspect_address', decoder='llvm', address='0', analysis_id=reopened['analysis_id'])
        across = call('compare_evidence', left=single['evidence_id'], right=other['evidence_id'])
        assert 'decoder_comparison' not in across['normalized_result']
    if real:
        for name, image, triple, addr in [('x64.exe', pe64(), 'x86_64', '1000'),
                                          ('arm64.macho', macho(), 'aarch64', 'e0')]:
            source = root / name
            source.write_bytes(image)
            active = call('open_target', path=str(source))
            key = active['analysis_id']
            assert active['analysis_config']['llvm']['triple'] == triple
            values = [call('inspect_address', decoder=d, address=addr, analysis_id=key)
                      ['normalized_result']['result'][0] for d in ('rizin', 'llvm', 'compare')]
            assert len({v['bytes'] for v in values}) == 1, values
            assert values[2]['decodings']['llvm']['opcode'] == values[1]['opcode']
        if sys.platform == 'darwin':
            active = call('open_target', path='/bin/ls')
            key = call('run_analysis', analysis_id=active['analysis_id'], profile='fast')['analysis_id']
            summary = call('analyze_function', analysis_id=key, function='entry0', include=['summary'])
            address = hex(summary['normalized_result']['address'])
            record = call('disassemble_range', analysis_id=key, address=address,
                          count=8, decoder='compare', token_budget=1024)
            assert not record['delivery']['complete']
            page = record
            chunks = []
            while not page['delivery']['complete']:
                page = call('inspect_analysis_view', **page['delivery']['next']['arguments'])
                chunks.append(page['json_chunk'])
            results = json.loads(''.join(chunks))['result']
            assert len(results) == 8 and results[0]['addr'] == int(address, 16)
            for row in results:
                assert row['decodings']['llvm']['bytes'] == row['decodings']['rizin']['bytes']
        active = call('open_target', path=str(path), raw=dict(language='x86', bits=32))
        assert active['analysis_config']['llvm']['triple'] == 'i386'
        call('inspect_address', decoder='llvm', address='8', analysis_id=active['analysis_id'])
        active = call('open_target', path=str(path), raw=dict(language='arm', bits=32))
        assert call('capability_status')['llvm']['status'] == 'unsupported_architecture'
        call('inspect_address', 'decoder_unavailable', decoder='llvm', address='0', analysis_id=active['analysis_id'])
    return serial


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('--library', help='Trusted absolute path to LLVM 21 shared library')
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        invalid = root / 'invalid.so'
        invalid.write_bytes(b'not a library')
        cases = [(None, 'not_configured'), ('relative', 'invalid_library_path'),
                 (str(root / 'missing'), 'library_unavailable'), (str(invalid), 'load_failed')]
        if options.library:
            cases.append((options.library, 'registered'))
        total = 0
        for library, status in cases:
            env = os.environ.copy()
            env.pop('RZ_MCP_LLVM_LIBRARY', None)
            if library:
                env['RZ_MCP_LLVM_LIBRARY'] = library
            with subprocess.Popen([options.binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  universal_newlines=True, env=env) as proc:
                total += verify(proc, root, library, status)
                proc.stdin.close()
                assert proc.wait(timeout=10) == 0
        print('Validated decoder selection: {} cases, {} requests'.format(len(cases), total))
