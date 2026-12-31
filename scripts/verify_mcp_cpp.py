# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Static RTTI, base edges and slot provenance; generated targets are never executed."""
import json
import struct
import subprocess
import sys


def image(slots=2, virtual=False, wide=False):
    base = 0x400000
    rosize = 8192 if wide else 1024
    symtab = 1024 + rosize
    strtab = symtab + 652
    shtab = strtab + (2048 if wide else 500)
    headers = shtab + 384
    data = bytearray(headers + 512)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, 62, 1, base + 512, 64, headers, 0, 64, 56, 2, 64, 6, 5)
    for i, span in enumerate([1024, rosize]):
        struct.pack_into('<IIQQQQQQ', data, 64 + 56 * i, 1, 5 - i, i * 1024,
                         base + i * 1024, base + i * 1024, span, span, 1024)
    strings = bytearray(b'\0')
    symbols = bytearray(24)

    def symbol(name, offset, length):
        code = offset < 1024
        symbols.extend(struct.pack('<IBBHQQ', len(strings), 0x12 if code else 0x11, 0, 1 if code else 2,
                                   base + offset, length))
        strings.extend(name.encode() + b'\0')

    for i, name in enumerate(['_ZN4Both5valueEv', '_ZN4Both4sizeEv', '_ZThn8_N4Both4sizeEv']):
        data[512 + i * 16] = 0xc3
        if wide and i == 0:
            name = '_ZN4Both900' + 'v' * 900 + 'Ev'
        symbol(name, 512 + i * 16, 1)
    for i, name in enumerate(['4Base', '5Other', '6Single', '4Both']):
        string = 1024 + i * 16
        info = 1104 + i * 32
        data[string:string + len(name)] = name.encode()
        symbol('_ZTS' + name, string, len(name) + 1)
        symbol('_ZTI' + name, info, [16, 16, 24, 56][i])
        struct.pack_into('<QQ', data, info, 0, base + string)
    struct.pack_into('<Q', data, 1168 + 16, base + 1104)
    struct.pack_into('<IIQqQq', data, 1216, 0, 2, base + 1104, 2, base + 1136,
                     (-24 * 256 + 3) if virtual else (8 * 256 + 2))
    words = [0, base + 1200] + [base + 512 + i % 2 * 16 for i in range(slots)]
    words.extend([-8, base + 1200, base + 544])
    symbol('_ZTV4Both', 1280, len(words) * 8)
    struct.pack_into('<' + 'q' * len(words), data, 1280, *words)
    data[symtab:symtab + len(symbols)] = symbols
    data[strtab:strtab + len(strings)] = strings
    sections = b'\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0'
    data[shtab:shtab + len(sections)] = sections
    for i, (name, kind, offset, size) in enumerate([(b'.text', 1, 512, 64), (b'.rodata', 1, 1024, rosize),
                                                   (b'.symtab', 2, symtab, len(symbols)),
                                                   (b'.strtab', 3, strtab, len(strings)),
                                                   (b'.shstrtab', 3, shtab, len(sections))], 1):
        struct.pack_into('<IIQQQQIIQQ', data, headers + 64 * i, sections.index(name), kind,
                         6 if i == 1 else 2 if i == 2 else 0, base + offset if kind == 1 else 0,
                         offset, size, 4 if kind == 2 else 0, int(kind == 2), 1, 24 if kind == 2 else 0)
    return data


def verify(root, opened, call):
    def query(kind=None, owner=None, **args):
        if kind:
            args['cpp_kind'] = kind
        if owner:
            args['class'] = owner
        record = call('query_cpp_classes', analysis_id=key, detail='complete', **args)
        assert record['basis'] == 'heuristic'
        return record['normalized_result']['result']

    def check(width=8):
        info = query('type_info')
        assert info['status'] == 'ok', info
        assert {r['class']: r['base_count'] for r in info['items']} == dict(Base=0, Other=0, Single=1, Both=2)
        single, = query('base', 'Single')['items']
        assert single['base_class'] == 'Base' and single['public'] and single['object_offset'] == 0
        bases = query('base', 'Both')['items']
        assert [(b['base_class'], b['object_offset']) for b in bases] == [('Base', 0), ('Other', width)]
        tables = query('vtable', 'Both')['items']
        assert [r['offset_to_top'] for r in tables] == [0, -width], tables
        slots = query('slot', 'Both')['items']
        assert [(s['table_index'], s['slot_index']) for s in slots] == [(0, 0), (0, 1), (1, 0)], slots
        assert all(s['mapped'] and s['address_point_va'] == tables[s['table_index']]['address_point_va'] for s in slots)
        assert 'Both::value' in slots[0]['display']
        assert 'Both::size' in slots[1]['display']
        for slot in slots:
            resolved = call('resolve_address', address=slot['address_id'], analysis_id=key)
            assert int(resolved['normalized_result']['result']['va'], 16) == slot['target_va']
        assert query('slot', 'Absent')['status'] == 'no_match'

    def fixture(name, data):
        path = root / name
        path.write_bytes(data)
        return opened(path)

    key = fixture('inheritance', image())
    check()
    assert query('slot')['items'][0]['record_offset'] == 1296
    record = call('query_cpp_classes', cpp_kind='slot', analysis_id=key)
    findings = call('get_evidence_bundle', evidence_ids=[record['evidence_id']])['findings']
    assert findings[1]['path'] == '.result.items[0]' and findings[1]['basis'] == 'heuristic'
    assert findings[1]['record_offset'] == 1296 and findings[1]['address'] == '0x200'
    assert findings[-1]['source'] == 'itanium_symbols_and_bytes'
    for item, finding in zip(record['normalized_result']['result']['items'], findings[1:-1]):
        for field in ('kind', 'record_va', 'candidate_index', 'ordinal', 'address_point_va',
                      'slot_index', 'table_index', 'target_va'):
            assert finding[field] == item[field]
    call('close_target')
    assert call('get_evidence_bundle', evidence_ids=[record['evidence_id']])['findings'] == findings
    key = fixture('virtual', image(virtual=True))
    base = query('base', 'Both')['items'][1]
    assert base['virtual'] and base['vbase_slot_offset'] == -24 and 'object_offset' not in base
    virtual = call('query_cpp_classes', analysis_id=key, cpp_kind='base', **{'class': 'Both'})
    report = call('get_evidence_bundle', evidence_ids=[virtual['evidence_id']])['findings']
    assert report[2]['virtual'] and report[2]['vbase_slot_offset'] == -24
    assert report[2]['base_type_info_va'] == base['base_type_info_va'] and report[2]['layout'] == 'vmi'
    for pos, value in [(1220, 0xffffffff), (1208, 0x55555555), (1288, 0x400450), (1296, 0x400400)]:
        data = image()
        struct.pack_into('<I', data, pos, value)
        key = fixture('invalid%d' % pos, data)
        problem = query()
        assert problem['status'] == 'partial' and problem['unresolved'], (pos, problem)
        if pos == 1208:
            assert not query('slot', 'Both')['items']
        if pos == 1296:
            slot = query('slot')['items'][0]
            assert slot['mapping_reason'] == 'non_executable_target' and 'address_id' not in slot
    key = fixture('many-slots', image(slots=72))
    record = call('query_cpp_classes', cpp_kind='slot', analysis_id=key, token_budget=1024, limit=100)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    items = json.loads(''.join(chunks))['result']['items']
    assert len(items) == 73
    first = query('slot', limit=40)
    assert first['items'] + query('slot', offset=first['next_offset'], limit=40)['items'] == items
    key = fixture('wide-methods.elf', image(slots=490, wide=True))
    wide = query('slot', limit=500)
    assert wide['status'] == 'ok' and wide['page_reason'] == 'byte_budget'
    assert wide['total'] == 491 and len(wide['items']) == wide['next_offset'] < 491
    tail = query('slot', offset=wide['next_offset'], limit=500)
    assert 'page_reason' not in tail and tail['next_offset'] is None
    assert all(tail[k] == wide[k] for k in ('candidate_symbols', 'pointer_bytes', 'scan_bytes', 'index_steps'))
    joined = wide['items'] + tail['items']
    assert [r['ordinal'] for r in joined] == list(range(491))
    assert joined == query('slot', limit=250)['items'] + query('slot', limit=250, offset=250)['items']
    assert query(offset=2 ** 63 - 1)['items'] == []
    if '--compilers' not in sys.argv:
        return
    source = root / 'inherit.cpp'
    source.write_text('struct Base {virtual int value();}; struct Other {virtual int size();};\n'
                      'struct Single:Base {int value() override;};\n'
                      'struct Both:Base,Other {int value() override;int size() override;};\n'
                      'int Base::value(){return 1;} int Single::value(){return 3;} int Other::size(){return 5;}\n'
                      'int Both::value(){return 4;} int Both::size(){return 6;}\n')
    dylib = root / 'inherit.dylib'
    subprocess.run(['clang++', '-dynamiclib', '-Wl,-no_fixup_chains', str(source), '-o', str(dylib)], check=True)
    key = opened(dylib)
    check()

    if '--rust-lld' in sys.argv:
        linker = sys.argv[sys.argv.index('--rust-lld') + 1]
        for arch, width in [('x86_64', 8), ('i386', 4)]:
            obj = root / ('inherit-' + arch + '.o')
            lib = root / ('inherit-' + arch + '.so')
            subprocess.run(['clang++', '-target', arch + '-linux-gnu', '-fPIC', '-c', str(source), '-o', str(obj)],
                           check=True)
            subprocess.run([linker, '-flavor', 'gnu', '-shared', '-Bsymbolic', '--apply-dynamic-relocs',
                            str(obj), '-o', str(lib)], check=True)
            key = opened(lib)
            check(width)
