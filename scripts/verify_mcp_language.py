#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Check static language symbol evidence on inert objects. No target execution."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import verify_mcp_abi
import verify_mcp_cpp
import verify_mcp_objc
import verify_mcp_pdb
import verify_mcp_swift


def image(extra=()):
    names = ['plain', '_ZN4demo4work17h1234567890abcdefE', '_RNvC4demo4work', '_ZN4demo4workEv',
             '_ZTV4Demo', '_ZTI4Demo', '_ZTS4Demo', '$s4Demo5PointVMn', '$s4Demo5PointVMa',
             '_OBJC_CLASS_$_Demo', '-[Demo value:with:]', '+[Demo make]', '_RN', '-[broken']
    names.extend(extra)
    strings = bytearray(b'\0')
    symbols = bytearray(24)
    for i, name in enumerate(names):
        symbols += struct.pack('<IBBHQQ', len(strings), 0x12, 0, 1, 0x400100 + i, 1)
        strings += name.encode() + b'\0'
    data = bytearray(256)
    data[:7] = b'\x7fELF\x02\x01\x01'
    data += b'\xc3' * len(names)
    data += bytes(-len(data) % 8)
    sympos = len(data)
    data += symbols
    strpos = len(data)
    data += strings
    shpos = len(data)
    sections = b'\0.text\0.symtab\0.strtab\0.shstrtab\0'
    data += sections
    data += bytes(-len(data) % 8)
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, 62, 1, 0x400100, 64, len(data), 0, 64, 56, 1, 64, 5, 4)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0x400000, 0x400000, sympos, sympos, 4096)
    data += bytes(64)
    for name, kind, offset, size in [(b'.text', 1, 256, len(names)), (b'.symtab', 2, sympos, len(symbols)),
                                      (b'.strtab', 3, strpos, len(strings)), (b'.shstrtab', 3, shpos, len(sections))]:
        data += struct.pack('<IIQQQQIIQQ', sections.index(name), kind, 6 if kind == 1 else 0,
                            0x400100 if kind == 1 else 0, offset, size, 3 if kind == 2 else 0,
                            int(kind == 2), 1, 24 if kind == 2 else 0)
    return data


def macho():
    # MH_OBJECT, one __text section, one external section symbol at VA zero.
    data = bytearray(288)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x1000007, 3, 1, 2, 176, 0, 0)
    struct.pack_into('<II16s4Q4I', data, 32, 0x19, 152, b'', 0, 8, 256, 8, 7, 7, 1, 0)
    struct.pack_into('<16s16sQQ8I', data, 104, b'__text', b'__TEXT', 0, 8, 256, 0, 0, 0, 0x80000400, 0, 0, 0)
    names = b'\0__RNvC4demo4work\0'
    struct.pack_into('<6I', data, 184, 2, 24, 264, 1, 288, len(names))
    data[256] = 0xc3
    struct.pack_into('<IBBHQ', data, 264, 1, 0x0f, 1, 0, 0)
    return data + names


def verify(proc, root):
    serial = 0

    def call(name, error=None, **args):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, str(obj)[:400]
        else:
            assert not result['isError'] and obj == result['structuredContent'], str(obj)[:400]
        return obj

    def opened(path, **kwargs):
        return call('open_target', path=str(path), **kwargs)['analysis_id']

    def query(**args):
        return call('query_language_symbols', analysis_id=key, detail='complete', **args)['normalized_result']['result']

    target = root / 'symbols'
    target.write_bytes(image())
    key = opened(target)
    all_symbols = query()
    rows = all_symbols['items']
    assert all_symbols['status'] == 'partial' and all_symbols['unresolved'] == 2, all_symbols
    assert len(rows) == 13 and all(r['raw'] != 'plain' for r in rows)
    assert all(int(r['va'], 16) == int(r['file_offset'], 16) + 0x400000 for r in rows)
    for r in rows:
        resolved = call('resolve_address', analysis_id=key, address=r['address_id'])['normalized_result']['result']
        assert all(r[k] == resolved[k] for k in ('va', 'analysis_address', 'file_offset', 'address_id'))
    evidence = call('query_language_symbols', analysis_id=key, symbol_language='rust')
    assert evidence['basis'] == 'heuristic' and evidence['status'] == 'partial'
    bundle = call('get_evidence_bundle', evidence_ids=[evidence['evidence_id']])
    findings = {item['path']: item for item in bundle['findings']}
    assert findings['.result']['source'] == 'loader_symbols' and findings['.result']['unresolved'] == 1
    assert findings['.result.items[0].raw']['basis'] == 'observed'
    assert findings['.result.items[0].role']['basis'] == 'heuristic'
    assert findings['.result.items[0].display']['basis'] == 'derived'
    assert findings['.result.items[2].status']['basis'] == 'unknown'
    for index, row in enumerate(evidence['normalized_result']['result']['items']):
        item = findings['.result.items[{}].raw'.format(index)]
        assert item['source'] == 'loader_symbols' and item['symbol_index'] == row['symbol_index']
        assert item['language'] == 'rust' and item['encoding'] == row['encoding']
    window = call('query_language_symbols', analysis_id=key, scan_start=1, scan_count=4, limit=1)
    first = window['normalized_result']['result']
    assert first['next_offset'] == 1 and first['next_scan_start'] == 5
    rest = query(scan_start=1, scan_count=4, offset=1)
    assert first['items'] + rest['items'] == [r for r in rows if 1 <= r['symbol_index'] < 5]
    bundle = call('get_evidence_bundle', evidence_ids=[window['evidence_id']])
    coverage = next(item for item in bundle['findings'] if item['path'] == '.result')
    for field in ('indexed_symbols', 'scan_start', 'scanned', 'next_scan_start'):
        assert coverage[field] == first[field]
    merged = []
    start = 0
    while start is not None:
        page = query(scan_start=start, scan_count=4)
        assert page['scan_start'] == start and 0 < page['scanned'] <= 4
        merged.extend(page['items'])
        start = page['next_scan_start']
    assert merged == rows
    past = query(scan_start=page['indexed_symbols'] + 1)
    assert past['scanned'] == 0 and past['next_scan_start'] is None and not past['items']
    rust = query(symbol_language='rust', pattern='work')['items']
    assert {r['encoding'] for r in rust} == {'legacy', 'v0'}, rust
    assert all('work' in r['display'] for r in rust)
    cpp = query(symbol_language='cpp')
    assert cpp['status'] == 'ok'
    assert {r['role'] for r in cpp['items']} == {'type_info', 'type_name', 'vtable', 'symbol'}
    swift = query(symbol_language='swift', pattern='Demo.Point')
    assert {r['role'] for r in swift['items']} == {'nominal_type_descriptor', 'metadata_accessor'}, swift
    objc = query(symbol_language='objc', pattern='Demo')['items']
    assert len(objc) == 3 and all(r['class'] == 'Demo' for r in objc)
    assert {r.get('selector') for r in objc} == {None, 'value:with:', 'make'}
    assert query(symbol_language='cpp', pattern='notPresent')['status'] == 'no_match'
    first = query(limit=4)
    assert first['items'] + query(offset=first['next_offset'])['items'] == rows
    call('query_language_symbols', 'invalid_symbol_pattern', analysis_id=key, pattern='x' * 129)
    large = root / 'large'
    large.write_bytes(image(['_ZN4demo5f%04dEv' % i for i in range(80)]))
    key = opened(large)
    record = call('query_language_symbols', analysis_id=key, token_budget=1024, limit=100)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert json.loads(''.join(chunks))['result']['items'] == query(limit=100)['items']
    # Each method spelling appears in raw, display and selector. The first page
    # must stop before the byte cap without dropping the unreturned candidate.
    names = ['-[Wide {}{:03d}]'.format('w' * 1600, i) for i in range(240)]
    wide = root / 'wide'
    wide.write_bytes(image(names))
    key = opened(wide)
    collected = []
    while True:
        page = query(symbol_language='objc', pattern='Wide', offset=len(collected), limit=500)
        assert page['total'] == len(names) and page['items']
        assert page['status'] == 'partial' and page['unresolved'] == 1
        collected.extend(page['items'])
        if page['next_offset'] is None:
            assert 'page_reason' not in page
            break
        assert page['page_reason'] == 'byte_budget' and page['next_offset'] == len(collected)
    assert len(page['items']) < len(names) and [r['raw'] for r in collected] == names
    assert query(offset=2 ** 63 - 1)['items'] == []
    # An ELF interpreter declaration is loader metadata, never a path to execute.
    for value, omitted in [(b'A' * 1024, []), (b'B' * 1025, ['intrp']), (b'x\xff', ['intrp'])]:
        data = image()
        struct.pack_into('<H', data, 56, 2)
        struct.pack_into('<IIQQQQQQ', data, 120, 3, 4, len(data), 0, 0, len(value) + 1, len(value) + 1, 1)
        data += value + bytes(1)
        path = root / 'interpreter.elf'
        path.write_bytes(data)
        key = opened(path)
        snapshot = call('binary_overview', analysis_id=key)
        body = snapshot['normalized_result']['result']
        assert body['omitted'] == omitted and body['core']['size'] == len(data)
        assert body['status'] == snapshot['status'] == ('partial' if omitted else 'ok')
        short = call('binary_overview', analysis_id=key, token_budget=1024)
        chunks = []
        while not short['delivery']['complete']:
            link = short['delivery']['next']
            short = call(link['tool'], **link['arguments'])
            chunks.append(short['json_chunk'])
        assert json.loads(''.join(chunks)) == snapshot['normalized_result']
        call('close_target')
        items = call('get_evidence_bundle', evidence_ids=[snapshot['evidence_id']])['findings']
        claims = {item['path']: item for item in items}
        assert claims['.result.core.size']['basis'] == 'observed'
        assert claims['.result.bin.lang']['basis'] == 'heuristic'
        if omitted:
            assert 'intrp' not in body['bin'] and '.result.bin.intrp' not in claims
            gap = claims['.result.omitted[0]']
            assert gap['field'] == 'intrp' and gap['basis'] == 'unknown'
            assert gap['reason'] == 'invalid_or_oversized_text'
        else:
            assert body['bin']['intrp'].encode() == value
            assert claims['.result.bin.intrp']['basis'] == 'observed'
    obj = root / 'sample.o'
    obj.write_bytes(macho())
    key = opened(obj)
    unsupported = call('query_cpp_classes', analysis_id=key)['normalized_result']['result']
    assert unsupported['reason'] == 'unapplied_cpp_relocations', unsupported
    symbol, = query(symbol_language='rust')['items']
    assert symbol['va'] == '0x0' and symbol['file_offset'] == '0x100' and 'work' in symbol['display']
    old = symbol['address_id']
    raw = root / 'raw.bin'
    raw.write_bytes(b'\xc3' * 128)
    key = opened(raw, raw={'language': 'x86'})
    assert query()['status'] == 'unsupported'
    assert call('query_cpp_classes', analysis_id=key)['normalized_result']['result']['status'] == 'unsupported'
    unsupported = call('query_objc_methods', analysis_id=key)['normalized_result']
    assert unsupported['partial'] and unsupported['result']['status'] == 'unsupported'
    call('resolve_address', 'stale_address_id', analysis_id=key, address=old)
    unavailable = [call(tool, analysis_id=key) for tool in ('query_language_symbols', 'query_objc_methods')]
    call('close_target')
    for record in unavailable:
        coverage = call('get_evidence_bundle', evidence_ids=[record['evidence_id']])['findings'][-1]
        assert coverage['basis'] == 'unknown' and coverage['status'] == 'unsupported'
        assert coverage['reason'] == record['normalized_result']['result']['reason']
        assert coverage['total'] == 0 and coverage['source'] == record['normalized_result']['result']['source']
    if '--compilers' in sys.argv:
        for compiler, filename, code, flags, language, expected in [
            ('rustc', 'demo.rs', 'pub fn sample(x: u32)->u32 { x + 1 }',
             ['--crate-type=lib', '--emit=obj', '-Csymbol-mangling-version=v0'], 'rust', 'sample'),
            ('clang++', 'demo.cpp', 'struct Demo {virtual int sample();}; int Demo::sample(){return 1;}',
             ['-c'], 'cpp', 'Demo::sample'),
            ('swiftc', 'demo.swift', 'public struct Point {public var x: Int}',
             ['-parse-as-library', '-emit-object', '-module-name', 'Demo'], 'swift', 'Demo.Point'),
            ('clang', 'demo.m', '@interface Demo\n- (int)sample;\n@end\n@implementation Demo\n'
             '- (int)sample {return 1;}\n@end\n', ['-Wno-objc-root-class', '-c'], 'objc', 'sample')]:
            assert shutil.which(compiler), compiler
            source = root / filename
            source.write_text(code)
            obj = root / (filename + '.o')
            subprocess.run([compiler] + flags + [str(source), '-o', str(obj)], check=True, cwd=str(root))
            key = opened(obj)
            summary = call('binary_overview', analysis_id=key)['normalized_result']['result']
            assert summary['status'] == 'ok' and summary['core']['size'] == obj.stat().st_size
            assert summary['bin']['bintype'] == 'mach0' and summary['bin']['bits'] == 64
            matches = query(symbol_language=language, pattern=expected)
            assert any(row.get('va') == '0x0' and row['mapped'] for row in matches['items']), matches
            assert any(expected in row.get('display', '') for row in matches['items']), (language, query())
    verify_mcp_abi.verify(root, opened, call)
    verify_mcp_cpp.verify(root, opened, call)
    verify_mcp_objc.verify(root, opened, call)
    verify_mcp_pdb.verify(root, opened, call)
    verify_mcp_swift.verify(root, opened, call)
    print('Validated language symbols: {} requests'.format(serial))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as server:
            verify(server, Path(directory))
            server.stdin.close()
            assert server.wait(timeout=10) == 0
