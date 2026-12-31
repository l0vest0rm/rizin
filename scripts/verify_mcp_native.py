#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Offline contract and address checks. Build a PE with distinct VA, RVA and disk offsets."""
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile


def pe():
    image = bytearray(0x400)
    image[:2] = b'MZ'
    struct.pack_into('<I', image, 60, 0x80)
    struct.pack_into('<4sHHIIIHH', image, 0x80, b'PE\0\0', 0x14c, 1, 0, 0, 0, 224, 0x102)
    opt = 0x98
    struct.pack_into('<H', image, opt, 0x10b)
    struct.pack_into('<6I', image, opt + 16, 0x1000, 0x1000, 0, 0x400000, 4096, 512)
    struct.pack_into('<II', image, opt + 56, 8192, 512)
    struct.pack_into('<H', image, opt + 68, 3)
    struct.pack_into('<I', image, opt + 92, 16)
    struct.pack_into('<8sIIIIIIHHI', image, opt + 224, b'.text', 0x300, 0x1000,
                     512, 512, 0, 0, 0, 0, 0x60000020)
    image[512:519] = bytes.fromhex('68a002821090c3')
    image[528:534] = bytes.fromhex('00000200ffff')
    image[544:548] = bytes.fromhex('00100000')
    image[600:612] = b'order_query\0'
    image[-1] = 0x68  # truncated push imm32, must not consume virtual padding
    return image


def macho():
    """ARM64 __TEXT with VM padding followed by unrelated bytes in the file."""
    data = bytearray(512)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 1, 72, 0, 0)
    struct.pack_into('<II16s4Q4I', data, 32, 0x19, 72, b'__TEXT', 0x100000000,
                     4096, 0, 256, 5, 5, 0, 0)
    data[224:228] = bytes.fromhex('c0035fd6')
    data[256:] = b'X' * 256
    return data


def verify(worker, target):
    serial = 0
    session = {}

    def rpc(method, **params):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method=method, params=params)
        worker.stdin.write(json.dumps(packet) + '\n')
        worker.stdin.flush()
        reply = json.loads(worker.stdout.readline())
        assert reply['id'] == serial
        return reply

    def call(name, fail=False, **kw):
        result = rpc('tools/call', name=name, arguments=dict(session, **kw))['result']
        assert result['isError'] == fail, (name, result)
        obj = json.loads(result['content'][0]['text'])
        if not fail:
            assert result['structuredContent'] == obj
            if session:
                assert obj['subject']['analysis_id'] == session['analysis_id']
                if name in ('inspect_addresses', 'resolve_jump_table'):
                    expected = 'partial' if obj['normalized_result']['partial'] else 'ok'
                    assert obj['status'] == expected
                if name in ('query_inventory', 'search_binary') and kw.get('kind') == 'imports':
                    assert obj['status'] == 'partial' and obj['normalized_result']['partial']
                obj = obj['normalized_result']
        return obj.get('result', obj)

    tools = rpc('tools/list')['result']['tools']
    schema = {tool['name']: tool['inputSchema'] for tool in tools}
    assert len(schema) == len(tools)
    standalone = ('open_target', 'close_target', 'target_session', 'server_status', 'capability_status', 'discover_tools',
                  'resume_analysis', 'export_evidence', 'list_checkpoints', 'inspect_checkpoint', 'compare_checkpoints',
                  'migrate_checkpoint_metadata',
                  'query_evidence', 'search_pseudocode', 'inspect_analysis_view', 'get_evidence_bundle', 'compare_evidence')
    for name, spec in schema.items():
        props = spec['properties']
        assert not spec['additionalProperties']
        assert set(spec.get('required', [])) <= set(props)
        for alt in spec.get('oneOf', []):
            assert set(alt['required']) <= set(props)
        if name == 'find_call_paths':
            assert [v['required'] for v in spec['oneOf']] == [
                ['function', 'analysis_id'], ['handle', 'analysis_id'], ['function', 'evidence_ids']]
            assert spec['required'] == ['destination']
        elif name not in standalone:
            assert 'analysis_id' in spec['required']
    removed = ('target_summary', 'query_symbols', 'function_view', 'inspect_function',
               'function_summary', 'address_to_file_offset', 'inspect_native_instruction',
               'explain_function', 'list_segments')
    for legacy in removed:
        assert legacy not in schema
    for name in ('inspect_address', 'resolve_address', 'read_bytes', 'resolve_jump_table',
                 'disassemble_range'):
        assert 'address' in schema[name]['required']
        assert 'space' in schema[name]['properties']
    assert 'length' in schema['read_bytes']['required']
    assert 'include' in schema['analyze_function']['properties']
    assert {'limit', 'offset', 'fields'} <= set(schema['query_inventory']['properties'])
    assert schema['open_target']['properties']['raw']['properties']['bits']['enum'] == [8, 16, 32, 64]
    malformed = target.with_suffix('.truncated')
    malformed.write_bytes(pe()[:-100])
    error = call('open_target', path=str(malformed), fail=True)['error']
    assert error == {'code': 'invalid_target_mapping', 'session_valid': False}
    assert not call('target_session')['active']
    opened = call('open_target', path=str(target))
    assert opened['target_size'] == len(pe())
    assert opened['image_base'] == '0x400000' and opened['analysis_base'] == '0x0', opened
    session['analysis_id'] = opened['analysis_id']

    def invalid(name, **kw):
        args = kw if name in standalone else dict(session, **kw)
        reply = rpc('tools/call', name=name, arguments=args)
        assert reply.get('error', {}).get('code') == -32602, (name, reply)
        assert reply['error']['data'] == dict(action='correct_request', session_state='unchanged',
                                             retryable=False)

    raw = schema['open_target']['properties']['raw']
    offsets = raw['properties']['entry_offsets']
    assert offsets['uniqueItems'] and offsets['maxItems'] == 32 and offsets['items']['type'] == 'integer'
    assert raw['dependentRequired']['compiler'] == ['language', 'bits']
    for entries in ([], [0, 0], [-1], [True], ['0'], [1.5], list(range(33)), [2**63]):
        invalid('open_target', path=str(target), raw=dict(entry_offsets=entries))
    for config in (dict(entry_offset=0), dict(compiler='gcc'), dict(compiler='clang', bits=64),
                   dict(language='x86', bits=64, compiler='unknown')):
        invalid('open_target', path=str(target), raw=config)
    for tool in ('query_debug_lines', 'query_debug_types'):
        assert schema[tool]['dependentRequired']['pdb_sha256'] == ['pdb_path']
        invalid(tool, pdb_sha256='0' * 64)
        invalid(tool, pdb_path=str(target), pdb_sha256='not-a-digest')
        invalid(tool, pdb_path=str(target), pdb_sha256='A' * 64)
    for name, spec in schema.items():
        args = {} if name in standalone else session.copy()
        # Include all advertised required keys to exercise the unknown-key guard.
        for key in spec.get('required', []):
            args.setdefault(key, {'integer': 1, 'array': ['0x1000']}.get(
                spec['properties'][key]['type'], 'test'))
        if spec.get('oneOf'):
            args[spec['oneOf'][0]['required'][0]] = 'test'
        if 'kind' in args:
            args['kind'] = 'strings'
        reply = rpc('tools/call', name=name, arguments=dict(args, unexpected=True))
        assert reply['error']['code'] == -32602, name
        for key in spec.get('required', []):
            missing = args.copy()
            del missing[key]
            reply = rpc('tools/call', name=name, arguments=missing)
            assert reply['error']['code'] == (-32001 if key == 'analysis_id' else -32602), (name, key)
        if spec.get('oneOf'):
            del args[spec['oneOf'][0]['required'][0]]
            reply = rpc('tools/call', name=name, arguments=args)
            assert reply['error']['code'] == -32602, name
    invalid('read_bytes', address='0x1000')
    invalid('resolve_jump_table', address='1010', count=1, width=3)
    invalid('analyze_function', function='entry0', handle='x')
    invalid('analyze_function', function='entry0', include=42)
    invalid('analyze_function', function='entry0', include=['not_a_facet'])
    invalid('query_inventory', kind='not_a_kind')
    facets = schema['analyze_function']['properties']['include']['items']['enum']
    assert {'summary', 'instructions', 'xrefs', 'cfg', 'pseudocode', 'calls'} <= set(facets)
    invalid('analyze_function', function='entry0', include=[])
    invalid('analyze_function', function='entry0', include=['xrefs', 'unknown'])
    invalid('read_bytes', address='0x1000', length=0)
    invalid('inspect_address', address='0x1000', space='guess')
    invalid('inspect_addresses', addresses=['0'] * 129)
    invalid('inspect_addresses', addresses=[1])
    invalid('disassemble_range', address='1000', count=2, end='1002')
    invalid('disassemble_range', address='1000', count=257)
    invalid('resolve_jump_table', address='1010', width=2, count=2, scale=0)
    invalid('search_binary', kind='document', patterns=['x'], pattern='y')
    invalid('search_binary', kind='document', patterns=[])
    invalid('search_binary', kind='document', patterns=['x'] * 33)
    for prefix in ('generated', 'original'):
        line, column = prefix + '_line', prefix + '_column'
        assert schema['query_source_map']['dependentRequired'][column] == [line]
        invalid('query_source_map', input_kind='map', **{column: 0})
        for value in (-1, 2**32, True, '0'):
            invalid('query_source_map', input_kind='map', **{line: 0, column: value})
    invalid('query_inventory', kind='sections', limit=-1)
    for limit in (0, 501, False, '2'):
        invalid('inspect_electron_app', dependency_limit=limit)
    for offset in (-1, 2**63, True, 1.25):
        invalid('inspect_electron_app', dependency_offset=offset)
    for space, address in [('va', '0x401000'), ('rva', '0x1000'), ('file_offset', '0x200'),
                           ('analysis', '0x1000')]:
        opts = dict(space=space, address=address)
        item = call('resolve_address', **opts)
        assert (item['va'], item['rva'], item['file_offset']) == ('0x401000', '0x1000', '0x200')
        assert item['section'] == '.text' and item['mapped']
        assert call('resolve_address', **opts) == item
        assert call('read_bytes', length=5, **opts) == list(pe()[512:517])
        assert call('inspect_address', **opts)[0]['bytes'] == '68a0028210'
    issued = item['address_id']
    assert call('read_bytes', address=issued, length=5) == list(pe()[512:517])
    assert call('resolve_address', address=issued) == item
    mixed = call('inspect_addresses', addresses=[issued, 'wrong:address:0'])
    assert mixed['items'][0]['address_id'] == issued and mixed['errors'] == 1
    assert mixed['items'][1]['error']['code'] == 'stale_address_id'
    assert call('resolve_address', address=issued, space='rva', fail=True)['error']['code'] == 'address_space_conflict'
    for bad in (issued + '0', issued.replace(':address:', ':function:'), opened['analysis_id'] + ':address:4095'):
        assert call('inspect_address', address=bad, fail=True)['error']['code'] == 'stale_address_id'
    session.clear()
    for kwargs, reason in [(dict(path=str(malformed)), 'invalid_target_mapping'),
                           (dict(path=str(target), raw=dict(language='not_an_arch')), 'unsupported_raw_config'),
                           (dict(path=str(target), sha256='0' * 64), 'target_identity_mismatch')]:
        error = call('open_target', fail=True, **kwargs)['error']
        assert error == {'code': reason, 'session_valid': True}, error
        assert call('target_session') == opened
        session['analysis_id'] = opened['analysis_id']
        assert call('resolve_address', address=issued) == item
        session.clear()
    opened_again = call('open_target', path=str(target))
    assert opened_again['generation'] == opened['generation'] + 1
    session['analysis_id'] = opened_again['analysis_id']
    assert call('resolve_address', address='1000')['address_id'] != issued
    assert call('read_bytes', address=issued, length=1, fail=True)['error']['code'] == 'stale_address_id'
    for name, args in [('read_bytes', {'length': 1}), ('inspect_address', {})]:
        for addr in ['0x401000', '0xfffffffffffffffe', '0x1200', 'oops']:
            err = call(name, fail=True, address=addr, **args)
            assert err['error']['code'] in ('unmapped_address', 'address_overflow',
                                           'not_file_backed', 'invalid_address'), err
    assert call('read_bytes', address='1014', length=2) == [255, 255]
    assert 'error' in call('read_bytes', fail=True, address='11ff', length=2)
    assert 'error' in call('inspect_address', fail=True, address='11ff')
    row = call('inspect_addresses', addresses=['1000', 'f000', '1006'])
    assert row['errors'] == 1 and 'error' in row['items'][1]
    assert row['items'][2]['bytes'] == 'c3'
    assert call('inspect_addresses', fail=True, addresses=['ffffffff'])['errors'] == 1
    seq = call('disassemble_range', address='1000', count=3)
    assert [op['size'] for op in seq] == [5, 1, 1]
    assert seq == call('disassemble_range', address='1000', end='1007')
    assert call('disassemble_range', fail=True, address='1000', end='1002')['error']['code'] == 'partial_instruction'
    jump = call('resolve_jump_table', address='1010', count=3, base='1004',
                width=2, scale=2, signed=True, endian='little')
    assert [v['target'] for v in jump] == ['0x1004', '0x1008', '0x1002']
    assert [v['entry_file_offset'] for v in jump] == ['0x210', '0x212', '0x214']
    assert all(v['source'] == 'relative_table' and v['confidence'] == 'derived' for v in jump)
    mixed = call('resolve_jump_table', address='1010', count=3, base='1004', width=2)
    assert mixed[0]['confidence'] == 'derived' and mixed[2]['confidence'] == 'unknown'
    assert mixed[2]['error']['code'] == 'unmapped_address'
    # Underflow is local to one row; earlier evidence remains usable.
    mixed = call('resolve_jump_table', address='1012', count=2, base='0', width=2, signed=True,
                 scale=2048)
    assert mixed[0]['target'] == '0x1000' and mixed[1]['target'] is None
    assert mixed[1]['error']['code'] == 'address_overflow'
    missing = call('resolve_jump_table', fail=True, address='1014', width=2, count=1)
    assert missing[0]['error']['code'] == 'unmapped_address'
    assert call('resolve_jump_table', address='1020', width=4, count=1)[0]['file_offset'] == '0x200'
    assert call('resolve_jump_table', fail=True, address='1012', width=2, count=1,
                base='ffffffffffffffff')['error']['code'] == 'address_overflow'
    group = call('search_binary', kind='strings', patterns=['order_query', 'absent'])['groups']
    assert [g['total'] for g in group] == [1, 0], group
    assert [g['status'] for g in group] == ['ok', 'no_match']
    call('binary_overview')
    def evidence(name, **args):
        record = rpc('tools/call', name=name, arguments=dict(session, **args))['result']['structuredContent']
        return record['evidence_id']

    table_id = evidence('resolve_jump_table', address='1010', count=3, base='1004', width=2)
    ops_id = evidence('disassemble_range', address='1000', count=3)
    nav_id = evidence('resolve_address', address='1000')
    batch_id = evidence('inspect_addresses', addresses=['1000', 'f000'])
    changed = pe()
    changed[-1] ^= 1
    if os.name == 'posix':
        # The path has the expected SHA-256, but its original loader fd now has different bytes.
        previous = target.with_suffix('.previous')
        target.rename(previous)
        target.write_bytes(pe())
        previous.write_bytes(changed)
        assert call('binary_overview', fail=True)['error']['code'] == 'target_changed_or_unavailable'
        previous.write_bytes(pe())
        call('binary_overview')
    target.write_bytes(changed)
    for tool in ('binary_overview', 'run_analysis', 'analysis_status'):
        assert call(tool, fail=True)['error']['code'] == 'target_changed_or_unavailable'
    target.write_bytes(b'changed')
    assert 'error' in call('read_bytes', fail=True, address='1000', length=1)
    session.clear()
    call('close_target')
    # Only the stored results can supply these locations: the target has changed and is closed.
    def findings(key):
        return call('get_evidence_bundle', evidence_ids=[key])['findings'][1:]

    table = findings(table_id)
    assert [x['entry_file_offset'] for x in table] == ['0x210', '0x212', '0x214']
    assert table[0]['file_offset'] == '0x204' and table[0]['address'] == '0x1004'
    assert table[2]['reason'] == 'unmapped_address' and 'file_offset' not in table[2]
    assert table[2]['basis'] == 'unknown' and table[2]['index'] == 2
    assert [(x['file_offset'], x['size']) for x in findings(ops_id)] == [('0x200', 5), ('0x205', 1), ('0x206', 1)]
    navigation = findings(nav_id)
    assert len(navigation) == 8 and all(x['file_offset'] == '0x200' for x in navigation)
    assert navigation[-1]['basis'] == 'unknown' and navigation[-1]['reason'] == 'analysis_required'
    assert findings(batch_id)[1]['reason'] == 'unmapped_address'
    target.write_bytes(bytes.fromhex('9090c30f'))
    raw = call('open_target', path=str(target), raw=dict(language='x86', bits=32, base=4096))
    overview = rpc('tools/call', name='binary_overview',
                   arguments=dict(analysis_id=raw['analysis_id']))['result']['structuredContent']
    header = overview['normalized_result']['result']
    assert overview['status'] == 'partial' and header['status'] == 'unsupported'
    assert header['reason'] == 'raw_without_header' and 'bin' not in header
    assert header['core']['bits'] == 32 and header['core']['analysis_base'] == '0x1000'
    assert header['core']['format'] == 'any' and header['core']['size'] == 4
    assert call('capability_status')['loader_callbacks']['imports'] == 'unsupported'
    repeat = call('open_target', path=str(target), raw=dict(base=4096, bits=32, language='x86'))
    assert raw['analysis_profile_hash'] == repeat['analysis_profile_hash']
    assert raw['analysis_config']['loader'] == 'any' and raw['analysis_config']['base'] == 4096
    raw = call('open_target', path=str(target), raw=dict(language='x86', bits=64, base=4096))
    assert raw['analysis_config']['bits'] == 64
    assert raw['analysis_profile_hash'] != repeat['analysis_profile_hash']
    session['analysis_id'] = raw['analysis_id']
    assert raw['analysis_base'] == '0x1000'
    report = call('analysis_status')
    unsupported = next(row for row in report['indexes'] if row['kind'] == 'imports')
    assert report['partial'] and unsupported['status'] == 'unsupported' and 'count' not in unsupported
    report = call('detect_capabilities')
    assert report['partial'] and report['status'] == 'unsupported' and 'imports_scanned' not in report
    assert len(report['capabilities']) == 6
    for row in report['capabilities']:
        assert row['status'] == 'unsupported' and row['basis'] == 'unknown'
        assert row['reason'] == 'loader_callback_absent' and 'import_index' not in row
    for tool, args in [('query_inventory', {}), ('search_binary', {'pattern': 'test'})]:
        record = call(tool, kind='imports', **args)
        assert record == {'status': 'unsupported', 'reason': 'loader_callback_absent'}
    assert call('inspect_address', address='1000')[0]['opcode'] == 'nop'
    assert call('inspect_address', address='1003', fail=True)['error']['code'] == 'decode_failed'
    assert call('read_bytes', address='1004', length=1, fail=True)['error']['code'] == 'unmapped_address'
    session.clear()
    call('close_target')
    target.write_bytes(bytes([0, 1]) + bytes(510))
    big = call('open_target', path=str(target), raw=dict(language='ppc', bits=32, endian='big'))
    assert big['analysis_config']['big_endian'] is True
    base = dict(address='0', width=2, count=1, analysis_id=big['analysis_id'])
    saved = []
    for extra, word in [({}, '0x1'), ({'endian': 'little'}, '0x100')]:
        obj = rpc('tools/call', name='resolve_jump_table', arguments=dict(base, **extra))['result']['structuredContent']
        assert obj['parameters'] == dict(base, signed=False, scale=1, space='analysis', endian=extra.get('endian', 'big'))
        assert obj['normalized_result']['result'][0]['entry'] == word
        saved.append(obj)
    call('close_target')
    target.write_bytes(macho())
    arm = call('open_target', path=str(target))
    bundle = call('get_evidence_bundle', evidence_ids=[row['evidence_id'] for row in saved])
    assert bundle['records'] == saved
    assert arm['analysis_config']['architecture'] == 'arm' and arm['analysis_config']['bits'] == 64
    session['analysis_id'] = arm['analysis_id']
    assert call('inspect_address', address='e0')[0]['opcode'] == 'ret'
    assert call('read_bytes', address='ff', length=1) == [0]
    assert call('read_bytes', address='100', length=1, fail=True)['error']['code'] == 'not_file_backed'
    assert call('read_bytes', address='ff', length=2, fail=True)['error']['code'] == 'range_not_file_backed'
    session.clear()
    call('close_target')
    for subtype, cpu, authenticated in [(2, 'arm64e', True), (0x80000002, 'arm64e', True),
                                        (3, 'arm64.x1', False), (0x8000000c, 'arm64e.x1', True)]:
        image = macho()
        struct.pack_into('<I', image, 8, subtype)
        target.write_bytes(image)
        session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
        info = call('binary_overview')['bin']
        assert info['cpu'] == cpu and ('ptr_auth' in info) == authenticated and info.get('ptr_auth', True) is True, info
        session.clear()
        call('close_target')
    print('rz-mcp native regression passed ({} tools; {} requests)'.format(len(tools), serial))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as tmp:
        fixture = pathlib.Path(tmp) / 'sample.exe'
        fixture.write_bytes(pe())
        proc = subprocess.Popen([binary], env=dict(os.environ, RZ_MCP_CATALOG='full'), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                universal_newlines=True)
        try:
            verify(proc, fixture)
        finally:
            proc.stdin.close()
            assert proc.wait(timeout=30) == 0
