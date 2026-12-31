# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Symbol-free Objective-C method metadata fixtures for verify_mcp_language."""
import json
import struct
import subprocess
import sys


def image(compact=False, bad=False, count=2, direct=False, padding=0):
    data = bytearray(8192)
    base = 0x100000000
    commands = 2 * 72 + 4 * 80
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x1000007, 3, 6, 2, commands, 0, 0)

    def segment(pos, name, offset, prot, sections):
        length = 72 + len(sections) * 80
        struct.pack_into('<II16s4Q4I', data, pos, 0x19, length, name, base + offset, 4096, offset, 4096,
                         prot, prot, len(sections), 0)
        for i, (section, start, size) in enumerate(sections):
            struct.pack_into('<16s16sQQ8I', data, pos + 72 + 80 * i, section, name, base + start, size,
                             start, 0, 0, 0, 0x80000400 if section == b'__text' else 0, 0, 0, 0)
        return pos + length

    pos = segment(32, b'__TEXT', 0, 5, [(b'__text', 512, 256), (b'__cstring', 768, 128)])
    segment(pos, b'__DATA', 4096, 3, [(b'__objc_classlist', 4096, 8), (b'__objc_const', 4104, 4088)])
    data[512:768] = b'\xc3' * 256
    text = b'Demo\0value:\0i20@0:8i16\0'
    data[768:768 + len(text)] = text
    struct.pack_into('<Q', data, 4096, base + 4120)
    struct.pack_into('<Q', data, 4104, base + 773)
    for meta in (0, 1):
        ro = 4224 + meta * 80
        methods = 4400 + meta * 1640
        struct.pack_into('<5Q', data, 4120 + meta * 40, base + 4160, 0, 0, 0, base + ro)
        struct.pack_into('<4I7Q', data, ro, meta, 0, 8, 0, 0, base + 768, base + methods, 0, 0, 0, 0)
        flags = (0xc000000c if direct else 0x8000000c) if compact else 24
        struct.pack_into('<II', data, methods, flags + padding, count)
        for i in range(count):
            imp = 4096 if bad and i == 0 else 512 + 80 * meta + i
            if compact:
                rec = methods + 8 + (12 + padding) * i
                struct.pack_into('<iii', data, rec, (773 if direct else 4104) - rec, 780 - rec - 4, imp - rec - 8)
            else:
                struct.pack_into('<3Q', data, methods + 8 + (24 + padding) * i, base + 773, base + 780, base + imp)
    return data


def wide_image():
    # Two method lists with repeated, JSON-escaped class and selector spellings.
    data = image()
    data.extend(bytes(12288))
    base = 0x100000000
    segment = 32 + 72 + 2 * 80
    for field in (32, 48):
        struct.pack_into('<Q', data, segment + field, len(data) - 4096)
    struct.pack_into('<Q', data, segment + 72 + 80 + 40, len(data) - 4104)
    struct.pack_into('<Q', data, 32 + 72 + 80 + 40, 768)
    data[768:1009] = b'C' + b'"' * 239 + bytes(1)
    data[1024:1265] = b'S' + b'"' * 239 + bytes(1)
    data[1280:1288] = b'i16@0:8' + bytes(1)
    for meta in (0, 1):
        methods = 4400 + meta * 6400
        struct.pack_into('<Q', data, 4224 + meta * 80 + 32, base + methods)
        struct.pack_into('<II', data, methods, 24, 250)
        for i in range(250):
            struct.pack_into('<3Q', data, methods + 8 + 24 * i, base + 1024, base + 1280,
                             base + 512 + i + 256 * meta)
    return data


def verify(root, opened, call):
    def query(**args):
        return call('query_objc_methods', detail='complete', analysis_id=key, **args)['normalized_result']['result']

    modes = [('absolute', image()), ('relative', image(True)), ('direct', image(True, direct=True)),
             ('padded', image(padding=8)), ('relative-padded', image(True, padding=4))]
    for mode, data in modes:
        path = root / mode
        path.write_bytes(data)
        key = opened(path)
        result = query()
        assert result['status'] == 'ok' and result['total'] == 4, (mode, result)
        assert all(r['class'] == 'Demo' and r['selector'] == 'value:' for r in result['items'])
        assert query(selector='value')['status'] == 'no_match'
        assert query(**{'class': 'demO'})['status'] == 'no_match'
        for index, kind in enumerate(['instance', 'class']):
            methods = query(selector='value:', dispatch=kind, **{'class': 'Demo'})['items']
            assert {int(m['file_offset'], 16) for m in methods} == {512 + 80 * index, 513 + 80 * index}
            for method in methods:
                resolved = call('resolve_address', analysis_id=key, address=method['address_id'])
                assert int(resolved['normalized_result']['result']['va'], 16) == method['imp_va']
        assert query(pattern='eMO')['items'] == result['items']
        assert query(pattern='ALu', dispatch='class')['items'] == result['items'][2:]
        assert query(pattern='missing', selector='value:')['total'] == 0
        assert query(pattern='eMo', selector='value')['total'] == 0
        assert query(pattern='.*')['total'] == 0
        assert query(pattern='VAl', limit=1, offset=1)['items'] == result['items'][1:2]
        page = query(limit=1)
        assert page['items'] + query(offset=page['next_offset'])['items'] == result['items']
    path = root / 'unmapped'
    path.write_bytes(image(bad=True))
    key = opened(path)
    result = query()
    assert result['status'] == 'partial' and result['unmapped_on_page'] == 2
    record = call('query_objc_methods', analysis_id=key)
    findings = call('get_evidence_bundle', evidence_ids=[record['evidence_id']])['findings']
    assert len([f for f in findings if f.get('reason') == 'non_executable_target']) == 2
    assert all(f['basis'] == 'derived' for f in findings[1:])
    assert len(findings) == len(result['items']) + 2
    for finding, method in zip(findings[1:-1], result['items']):
        assert finding['source'] == 'mach_o_objc_method_lists'
        for field in ('class_index', 'method_index', 'imp_va', 'dispatch'):
            assert finding[field] == method[field]
    assert all(r['mapping_reason'] == 'non_executable_target' and 'address_id' not in r
               for r in result['items'] if not r['mapped'])
    call('close_target')
    assert call('get_evidence_bundle', evidence_ids=[record['evidence_id']])['findings'] == findings
    for mode, stride, count in [('short', 8, 2), ('invalid-count', 24, 0x40000000)]:
        data = image()
        for start in [4400, 6040]:
            struct.pack_into('<II', data, start, stride, count)
        path = root / mode
        path.write_bytes(data)
        key = opened(path)
        problem = query()
        assert problem['status'] == 'partial' and problem['reason'] == 'no_indexed_methods_for_metadata', problem
    path = root / 'damaged-instance-list'
    data = image()
    struct.pack_into('<I', data, 4400, 8)
    path.write_bytes(data)
    key = opened(path)
    incomplete = query()
    assert incomplete['status'] == 'partial' and incomplete['reason'] == 'incomplete_method_lists'
    assert incomplete['incomplete_classes'] == 1 and incomplete['total'] == 2
    assert all(m['dispatch'] == 'class' for m in incomplete['items'])
    assert query(dispatch='instance')['status'] == 'partial'
    path = root / 'bad-selector'
    data = image()
    struct.pack_into('<Q', data, 4408, 0)
    path.write_bytes(data)
    key = opened(path)
    incomplete = query()
    assert incomplete['status'] == 'partial' and incomplete['total'] == 3
    assert incomplete['incomplete_classes'] == 1
    path = root / 'many-methods'
    path.write_bytes(image(count=60))
    key = opened(path)
    call('query_objc_methods', 'invalid_method_selector', analysis_id=key, selector='a' * 1025)
    record = call('query_objc_methods', analysis_id=key, limit=120, token_budget=1024)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    whole = json.loads(''.join(chunks))['result']
    assert len(whole['items']) == whole['total'] == 120
    assert whole['items'] == query(limit=60)['items'] + query(offset=60, limit=60)['items']
    path = root / 'wide-methods'
    path.write_bytes(wide_image())
    key = opened(path)
    first = query(limit=500)
    assert first['total'] == 500 and first['status'] == 'ok' and first['page_reason'] == 'byte_budget'
    assert 0 < len(first['items']) == first['next_offset'] < 500
    last = query(offset=first['next_offset'], limit=500)
    assert last['next_offset'] is None and 'page_reason' not in last
    all_methods = first['items'] + last['items']
    assert len(all_methods) == 500 and len({m['address_id'] for m in all_methods}) == 500
    assert all_methods == query(limit=250)['items'] + query(limit=250, offset=250)['items']
    if '--compilers' not in sys.argv:
        return
    source = root / 'class.m'
    source.write_text('__attribute__((objc_root_class)) @interface Example\n'
                      '+ (int)read:(int)n;\n- (int)read:(int)n;\n@end\n@implementation Example\n'
                      '+ (int)read:(int)n {return n+1;}\n- (int)read:(int)n {return n+2;}\n@end\n')
    dylib = root / 'class.dylib'
    subprocess.run(['clang', '-dynamiclib', '-Wl,-no_fixup_chains', '-lobjc', str(source), '-o', str(dylib)],
                   check=True)
    subprocess.run(['strip', '-x', str(dylib)], check=True)
    key = opened(dylib)
    assert not call('query_language_symbols', analysis_id=key, symbol_language='objc',
                    pattern='read:')['normalized_result']['result']['items']
    methods = query(selector='read:', **{'class': 'Example'})['items']
    assert {m['dispatch'] for m in methods} == {'class', 'instance'}, query()
    assert len({m['address_id'] for m in methods}) == 2
