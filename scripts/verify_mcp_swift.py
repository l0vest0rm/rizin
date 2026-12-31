# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Swift reflection fixtures and optional offline swiftc verification."""
import json
import struct
import subprocess
import sys
import zipfile


def image(count=2):
    # Linked ELF with deliberately non-uniform file offset / VA deltas.
    data = bytearray(1024 + count * 16)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 3, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 6, 1)
    names = b'\0.shstrtab\0swift5_type_metadata\0.rodata\0swift5_fieldmd\0swift5_reflstr\0'
    data[464:464 + len(names)] = names

    def section(index, name, start, size, va):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + 64 * index, names.index(name), 3 if index == 1 else 1,
                         0 if index == 1 else 2, va, start, size, 0, 0, 4, 0)

    section(1, b'.shstrtab', 464, len(names), 0)
    section(2, b'swift5_type_metadata', 560, 4, 0x6000)
    section(3, b'.rodata', 608, 64, 0x2000)
    section(4, b'swift5_fieldmd', 1008, 16 + count * 16, 0x8000)
    section(5, b'swift5_reflstr', 768, 64, 0x4000)
    struct.pack_into('<i', data, 560, 0x2010 - 0x6000)
    struct.pack_into('<IIi', data, 608, 0, 0, 0x4000 - 0x2008)
    struct.pack_into('<IiiiiII', data, 624, 0xd1, -20, 0x4005 - 0x2018, 0, 0x8000 - 0x2020, count, 2)
    text = b'Demo\0Point\0x\0y\0Si\0\x01\x00\x00\x00\x00\0'
    data[768:768 + len(text)] = text
    struct.pack_into('<IIHHI', data, 1008, 0, 0, 0, 16, count)
    for i in range(count):
        va = 0x8010 + i * 16
        struct.pack_into('<Iii', data, 1024 + i * 16, 2 if i % 2 else 0,
                         (0x4012 if i % 2 else 0x400f) - va - 4, (0x400d if i % 2 else 0x400b) - va - 8)
    return data


def universal():
    fat = bytearray(6144)
    struct.pack_into('>II', fat, 0, 0xcafebabe, 2)
    for i, cpu in enumerate((0x1000007, 0x100000c)):
        start = 2048 * (1 + i)
        struct.pack_into('>IIIII', fat, 8 + 20 * i, cpu, 0, start, 2048, 11)
        data = image()
        struct.pack_into('<8I', data, 0, 0xfeedfacf, cpu, 0, 6, 1, 72 + 4 * 80, 0, 0)
        struct.pack_into('<II16s4Q4I', data, 32, 0x19, 72 + 4 * 80, b'__TEXT', 0, 0x9000, 0, 2048, 5, 5, 4, 0)
        for k, (name, va, off, size) in enumerate([(b'__swift5_types', 0x6000, 560, 4),
                                                   (b'__const', 0x2000, 608, 64),
                                                   (b'__swift5_fieldmd', 0x8000, 1008, 48),
                                                   (b'__swift5_reflstr', 0x4000, 768, 64)]):
            struct.pack_into('<16s16sQQ8I', data, 104 + k * 80, name, b'__TEXT', va, size, off, 0, 0, 0, 0, 0, 0, 0)
        fat[start:start + len(data)] = data
    return fat


def verify(root, opened, call):
    def query(category, **args):
        return call('query_document_layout', analysis_id=key, category=category,
                    detail='complete', **args)['normalized_result']['result']

    path = root / 'swift.zip'
    bad = {'pointer': (560, 0x7ffffffc), 'bad-name': (632, 0x7fffffff), 'stride': (1016, 8 << 16),
           'overflow': (1020, 0xffffffff), 'bad-reference': (1044, 0x7fffffff), 'overlap': (208, 0x4000)}
    with zipfile.ZipFile(str(path), 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('demo', image())
        z.writestr('universal', universal())
        z.writestr('many', image(96))
        for name, (pos, value) in bad.items():
            data = image()
            struct.pack_into('<I', data, pos, value)
            z.writestr(name, data)
        data = image()
        struct.pack_into('<I', data, 640, 0)
        z.writestr('stripped', data)
        data = image()
        struct.pack_into('<H', data, 16, 1)
        z.writestr('object', data)
        data = image()
        data[560] |= 1
        z.writestr('indirect', data)
    key = opened(path)
    fat = query('swift_field', document='universal', swift_name='Point')
    assert [(r['slice_index'], r['descriptor_offset']) for r in fat['items']] == [(0, 2672)] * 2 + [(1, 4720)] * 2
    assert query('swift_type', document='demo', swift_name='point')['status'] == 'no_match'
    call('query_document_layout', 'invalid_layout_selector', document='demo', analysis_id=key, swift_name='Point')
    parsed = query('swift_type', document='demo')
    item, = parsed['items']
    assert parsed['status'] == 'ok' and item['name'] == 'Point' and item['module'] == 'Demo'
    assert item['type_kind'] == 'struct' and item['generic'] and item['reflected_fields'] == 2
    assert (item['offset'], item['va'], item['field_descriptor_offset']) == (624, 0x2010, 1008)
    a, b = query('swift_field', document='demo')['items']
    assert a['name'] == 'x' and a['type_mangling'] == 'Si' and not a['mutable']
    assert b['name'] == 'y' and b['mutable'] and b['symbolic_reference'] and 'type_mangling' not in b
    assert b['descriptor_offset'] == item['offset'] and b['offset'] - a['offset'] == 16
    assert query('swift_type', document='stripped')['status'] == 'partial'
    assert query('swift_field', document='stripped')['reason'] == 'incomplete_swift_reflection'
    assert query('swift_type', document='object')['reason'] == 'swift_unapplied_relocations'
    assert query('swift_type', document='indirect')['status'] == 'unsupported'
    for name in bad:
        call('query_document_layout', 'invalid_document_layout', analysis_id=key, category='swift_field',
             document=name, limit=1)
    record = call('query_document_layout', analysis_id=key, category='swift_field',
                  document='many', token_budget=1024, limit=96)
    parts = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        parts.append(record['json_chunk'])
    items = json.loads(''.join(parts))['result']['items']
    assert len(items) == 96
    assert items == query('swift_field', document='many', limit=48)['items'] + query(
        'swift_field', document='many', offset=48, limit=48)['items']
    if '--compilers' not in sys.argv:
        return
    source = root / 'types.swift'
    source.write_text('public struct Point {public var x:Int; public let y:Double}\n'
                      'public enum Shade {case red, other(Int)}\n'
                      'public class Sample {public var name:String = ""}\n')
    dylib = root / 'types.dylib'
    subprocess.run(['swiftc', '-emit-library', '-module-name', 'Demo', str(source), '-o', str(dylib)], check=True)
    key = opened(dylib)
    types = query('swift_type')
    assert types['status'] == 'ok', types
    assert {(r['type_kind'], r['name'], r['module']) for r in types['items']} == {
        ('struct', 'Point', 'Demo'), ('enum', 'Shade', 'Demo'), ('class', 'Sample', 'Demo')}
    assert {r['name'] for r in query('swift_field', swift_name='Point')['items']} == {'x', 'y'}
    members = query('swift_field')
    assert members['status'] == 'ok', members
    assert {(r['owner'], r['name'], r.get('type_mangling')) for r in members['items']} == {
        ('Point', 'x', 'Si'), ('Point', 'y', 'Sd'), ('Sample', 'name', 'SS'),
        ('Shade', 'red', None), ('Shade', 'other', 'Si')}
