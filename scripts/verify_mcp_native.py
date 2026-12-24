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
        return obj.get('result', obj)

    tools = rpc('tools/list')['result']['tools']
    schema = {tool['name']: tool['inputSchema'] for tool in tools}
    assert len(schema) == len(tools)
    for name, spec in schema.items():
        props = spec['properties']
        assert not spec['additionalProperties']
        assert set(spec.get('required', [])) <= set(props)
        for alt in spec.get('oneOf', []):
            assert set(alt['required']) <= set(props)
        if name not in ('open_target', 'close_target', 'target_session'):
            assert 'analysis_id' in spec['required']
    for name in ('inspect_native_instruction', 'inspect_address', 'address_to_file_offset',
                 'resolve_address', 'read_bytes', 'resolve_jump_table', 'disassemble_range'):
        assert 'address' in schema[name]['required']
        assert 'space' in schema[name]['properties']
    assert 'length' in schema['read_bytes']['required']
    assert 'facet' in schema['inspect_function']['properties']
    assert {'limit', 'offset', 'fields'} <= set(schema['query_symbols']['properties'])
    opened = call('open_target', path=str(target))
    assert opened['image_base'] == '0x400000' and opened['analysis_base'] == '0x0', opened
    session['analysis_id'] = opened['analysis_id']

    def invalid(name, **kw):
        reply = rpc('tools/call', name=name, arguments=dict(session, **kw))
        assert reply.get('error', {}).get('code') == -32602, (name, reply)

    for name, spec in schema.items():
        args = {} if name in ('open_target', 'close_target', 'target_session') else session.copy()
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
    invalid('inspect_function', function='entry0', handle='x')
    invalid('inspect_function', function='entry0', facet=42)
    invalid('inspect_function', function='entry0', facet='not_a_facet')
    invalid('query_symbols', kind='not_a_kind')
    assert 'xrefs' in schema['inspect_function']['properties']['facet']['enum']
    assert 'references' in schema['function_view']['properties']['facet']['enum']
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
    invalid('query_symbols', kind='sections', limit=-1)
    for space, address in [('va', '0x401000'), ('rva', '0x1000'), ('file_offset', '0x200'),
                           ('analysis', '0x1000')]:
        opts = dict(space=space, address=address)
        item = call('address_to_file_offset', **opts)
        assert (item['va'], item['rva'], item['file_offset']) == ('0x401000', '0x1000', '0x200')
        assert item['section'] == '.text' and item['mapped']
        assert call('resolve_address', **opts) == item
        assert call('read_bytes', length=5, **opts) == list(pe()[512:517])
        assert call('inspect_native_instruction', **opts)[0]['bytes'] == '68a0028210'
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
    missing = call('resolve_jump_table', fail=True, address='1014', width=2, count=1)
    assert missing[0]['error']['code'] == 'unmapped_address'
    assert call('resolve_jump_table', address='1020', width=4, count=1)[0]['file_offset'] == '0x200'
    assert call('resolve_jump_table', fail=True, address='1012', width=2, count=1,
                base='ffffffffffffffff')['error']['code'] == 'address_overflow'
    group = call('search_binary', kind='strings', patterns=['order_query', 'absent'])['groups']
    assert [g['total'] for g in group] == [1, 0], group
    target.write_bytes(b'changed')
    assert 'error' in call('read_bytes', fail=True, address='1000', length=1)
    session.clear()
    call('close_target')
    target.write_bytes(bytes.fromhex('9090c30f'))
    raw = call('open_target', path=str(target), raw={'language': 'x86', 'base': 4096})
    session['analysis_id'] = raw['analysis_id']
    assert raw['analysis_base'] == '0x1000'
    assert call('inspect_address', address='1000')[0]['opcode'] == 'nop'
    assert call('inspect_address', address='1003', fail=True)['error']['code'] == 'decode_failed'
    assert call('read_bytes', address='1004', length=1, fail=True)['error']['code'] == 'unmapped_address'
    session.clear()
    call('close_target')
    print('rz-mcp native regression passed ({} tools; {} requests)'.format(len(tools), serial))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as tmp:
        fixture = pathlib.Path(tmp) / 'sample.exe'
        fixture.write_bytes(pe())
        proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                universal_newlines=True)
        try:
            verify(proc, fixture)
        finally:
            proc.stdin.close()
            assert proc.wait(timeout=30) == 0
