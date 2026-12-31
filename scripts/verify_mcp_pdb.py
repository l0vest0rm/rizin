# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Check explicitly supplied CodeView companions. No PE is executed."""
import hashlib
import json
import struct
import subprocess
import sys

from verify_mcp_layout import executable


def fixture(age=7, broken=False, count=1, field_type=0x74, extra=(), symbols=b'', ipi=None, omap=None,
            filename=b'demo.c', block_size=512, members=1, aggregates=1, member_name=b'x', offsets=None):
    """One section, module, aggregate, named source and column-bearing C13 block."""
    pack = struct.pack
    info = pack('<III16s', 20000404, 0, age, bytes(range(16)))
    info += pack('<I7s7I', 7, b'/names\0', 1, 2, 1, 1, 0, 0, 6)
    field_size = 11 + len(member_name)
    assert field_size % 4 == 0
    fields = pack('<HH', 2 + field_size * members, 0x1203)
    fields += b''.join(pack('<HHIH', 0x150d, 3, field_type, i * 4) + member_name + b'\0' for i in range(members))
    definition = pack('<4H3IH6s', 26, 0x1505, members, 0, 0x1000, 0, 0, 4 * members, b'Point\0')
    records = fields + definition * aggregates + b''.join(extra)
    tpi = pack('<5I', 20040203, 56, 0x1000, 0x1001 + aggregates + len(extra), len(records)) + bytes(36) + records
    assert len(tpi) <= block_size
    lines = pack('<IHHI3I', 0, 1, 1, 32, 0, count, 12 + 12 * count)
    offsets = list(range(count)) if offsets is None else offsets
    assert len(offsets) == count
    lines += b''.join(pack('<II', off, 12 + i) for i, off in enumerate(offsets)) + pack('<HH', 5, 8) * count
    c13 = pack('<II', 0xf2, 0xffffffff if broken else len(lines)) + lines + pack('<4I', 0xf4, 8, 1, 0)
    module = bytes(34) + pack('<HIII', 4 if ipi is None else 7, 4 + len(symbols), 0, len(c13)) + bytes(16) + b'a\0b\0'
    header = bytearray(64)
    struct.pack_into('<H2xI', header, 20, 0xffff, len(module))
    dbi = header + module + b'\xff' * 10 + pack('<H', 5) + b'\xff' * 10
    section = pack('<8sIII', b'.text', 512, 4096, 512) + bytes(20)
    names = pack('<III', 0xeffeeffe, 1, len(filename) + 2) + b'\0' + filename + b'\0'
    stream = pack('<I', 4) + symbols + c13
    streams = [info, tpi, dbi, stream if ipi is None else ipi, section, names]
    if ipi is not None:
        streams.append(stream)
    if omap is not None:
        forward, reverse, source = omap
        for slot, pairs in [(4, forward), (3, reverse), (10, source)]:
            if pairs is None:
                continue
            struct.pack_into('<H', dbi, -22 + 2 * slot, len(streams) + 1)
            if slot == 10:
                streams.append(section[:12] + pack('<I', source) + section[16:])
            else:
                streams.append(b''.join(pack('<II', *pair) for pair in pairs))
    assert all(0 < len(data) <= block_size for data in streams)
    blocks = 5 + len(streams)
    directory = pack('<%dI' % (2 + len(streams) * 2), len(streams) + 1, 0, *map(len, streams), *range(5, blocks))
    msf = b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0' + pack('<6I', block_size, 1, blocks, len(directory), 0, 3)
    return b''.join(block.ljust(block_size, b'\0') for block in [msf, b'', b'', pack('<I', 4), directory] + streams)


def large_procedure():
    """A small repeated CodeView type index expands to a large procedure view."""
    pack = struct.pack
    name = b'T' * 901 + b'\0'
    big_type = pack('<4H3IH', 20 + len(name), 0x1505, 1, 0, 0x1000, 0, 0, 4) + name
    args = pack('<HHI', 6, 0x1201, 0)
    sig = pack('<HHIHHI', 14, 0x1008, 0x74, 0, 0, 0x1003)
    locals_ = pack('<HHIH2s', 10, 0x113e, 0x1002, 0, b'x\0') * 1200
    header = pack('<HH8IHB5s', 42, 0x1110, 0, 48 + len(locals_), 0, 16, 0, 0, 0x1004, 0, 1, 0, b'main\0')
    return fixture(extra=[big_type, args, sig], symbols=header + locals_ + pack('<HH', 2, 6), block_size=16384)


def scopes(bad_parent=False, bad_id=False, bad_ipi=False):
    """Use disjoint IPI and TPI records at the same numeric index."""
    pack = struct.pack

    def record(kind, data=b''):
        data = data.ljust((len(data) + 3) & ~3, b'\0')
        return pack('<HH', 2 + len(data), kind) + data

    args = record(0x1201, pack('<II', 1, 0x74))
    sig = record(0x1008, pack('<IHHI', 0x74, 0, 1, 0x1002))
    ids = b''.join(record(0x1601, pack('<II', 0, 0x1003) + name) for name in (b'outer\0', b'inner\0'))
    ipi = pack('<5I', 20040203, 56, 0x1000, 0x1002, len(ids) + int(bad_ipi)) + bytes(36) + ids
    symbols = bytearray(pack('<I', 4))

    def start(kind, body):
        at = len(symbols)
        symbols.extend(record(kind, body))
        return at

    def end(begin, kind):
        struct.pack_into('<I', symbols, begin + 8, len(symbols))
        symbols.extend(record(kind))

    parent = start(0x1147, pack('<8IHB', 0, 0, 0, 16, 0, 0, 0x1000, 0, 1, 0) + b'outer\0')
    symbols.extend(record(0x1106, pack('<IH', 0x74, 17) + b'reg\0'))
    block = start(0x1103, pack('<IIIIH', parent, 0, 8, 0, 1) + b'body\0')
    symbols.extend(record(0x110b, pack('<iI', -12, 0x74) + b'stack\0'))
    site = start(0x114d, pack('<III', 1 if bad_parent else block, 0, 0x1003 if bad_id else 0x1001))
    symbols.extend(record(0x113e, pack('<IH', 0x74, 1) + b'in_arg\0'))
    end(site, 0x114e)
    symbols.extend(record(0x1111, pack('<iIH', 32, 0x74, 335) + b'post\0'))
    end(block, 6)
    end(parent, 0x114f)
    return fixture(extra=[args, sig], symbols=bytes(symbols[4:]), ipi=ipi)


def verify(root, opened, call):
    def query(path, **args):
        return call('query_debug_types', analysis_id=key, detail='complete',
                    pdb_path=str(path), **args)['normalized_result']

    target = root / 'pdb-test.exe'
    target.write_bytes(executable())
    key = opened(target)
    pdb = root / 'demo.pdb'
    pdb.write_bytes(b'x' * 128)
    assert query('demo.pdb')['reason'] == 'pdb_path_invalid', query('demo.pdb')
    bad = query(pdb)
    assert bad['status'] == 'failed' and bad['partial'] and bad['reason'] == 'pdb_invalid' and not bad['declarations'], bad

    def lines(**args):
        return call('query_debug_lines', analysis_id=key, detail='complete',
                    pdb_path=str(pdb), **args)['normalized_result']

    pdb.write_bytes(fixture(age=8))
    assert lines()['reason'] == 'pdb_identity_mismatch', lines()
    pdb.write_bytes(fixture(broken=True))
    assert lines()['reason'] == 'pdb_c13_invalid', lines()
    pdb.write_bytes(fixture())
    evidence = call('query_debug_types', analysis_id=key, detail='complete', pdb_path=str(pdb))
    result = evidence['normalized_result']
    claims = call('inspect_analysis_view', evidence_id=evidence['evidence_id'], view='findings')
    items = {row['path']: row for row in claims['items']}
    decl = items['.declarations[0]']
    assert decl['source'] == 'PDB' and decl['basis'] == 'observed'
    assert decl['type_index'] == result['declarations'][0]['type_index']
    member_fact = items['.declarations[0].members[0]']
    assert member_fact['basis'] == 'observed' and member_fact['source'] == 'PDB'
    assert member_fact['declaration_type_index'] == decl['type_index']
    assert member_fact['type_index'] == result['declarations'][0]['members'][0]['type_index']
    assert items['.status']['pdb_sha256'] == hashlib.sha256(pdb.read_bytes()).hexdigest()
    assert result['status'] == 'ok' and not result['has_more'] and not result['partial']
    assert result['indexed'] == 1 and result['declarations'][0]['name'] == 'Point', result
    assert result['declarations'][0]['members'][0]['name'] == 'x', result
    sample = lines()
    assert sample['status'] == 'ok' and sample['mapped'] and not sample['partial'], sample
    row, = sample['lines']
    assert row['function_status'] == 'not_analyzed' and not row['functions']
    assert (row['module_stream'], row['sample_index'], row['line_offset']) == (4, 0, 36)
    rec = call('query_debug_lines', analysis_id=key, pdb_path=str(pdb))
    facts = call('inspect_analysis_view', evidence_id=rec['evidence_id'], view='findings')['items']
    location, = [item for item in facts if item['path'] == '.lines[0]']
    owners, = [item for item in facts if item['path'] == '.lines[0].functions']
    assert owners['status'] == 'not_analyzed' and owners['basis'] == 'unknown' and owners['source'] == 'analysis'
    assert location['source'] == 'PDB' and location['module_stream'] == 4 and location['line_offset'] == 36
    assert (location['line'], location['column'], location['debug_address']) == (12, 5, 4096)
    assert location['file_field_path'] == '.lines[0].file' and location['basis'] == 'observed'
    mapping, = [item for item in facts if item['path'] == '.lines[0].address']
    assert mapping['basis'] == 'derived' and mapping['sample_address'] == row['address']
    assert (row['file'], row['line'], row['column'], row['debug_address']) == ('demo.c', 12, 5, 4096)
    forward = [(0x3000, 0x1000), (0x3002, 0), (0x3003, 0x1008)]
    reverse = [(0x1000, 0x3000), (0x1008, 0x3003)]
    pdb.write_bytes(fixture(count=4, omap=(forward, reverse, 0x3000)))
    sample = lines()
    rows = sample['lines']
    assert sample['status'] == 'partial' and sample['partial'] and not sample['mapped'], sample
    assert [r['original_rva'] for r in rows] == list(range(0x3000, 0x3004)), rows
    assert [r.get('debug_address') for r in rows] == [4096, 4097, None, 4104], rows
    assert rows[2]['function_status'] == 'unavailable' and not rows[2]['functions']
    assert rows[2]['address'] is None and rows[2]['omap_status'] == 'unmapped', rows
    rec = call('query_debug_lines', analysis_id=key, pdb_path=str(pdb))
    page = call('inspect_analysis_view', evidence_id=rec['evidence_id'], view='findings', token_budget=1024)
    items = []
    while True:
        assert page['offset'] == len(items)
        items.extend(page['items'])
        if page['delivery']['complete']:
            break
        more = page['delivery']['next']
        page = call(more['tool'], **more['arguments'])
    assert items == call('get_evidence_bundle', evidence_ids=[rec['evidence_id']])['findings']
    facts = {item['path']: item for item in items}
    assert facts['.lines[2]']['basis'] == 'observed' and facts['.lines[2]']['original_rva'] == 0x3002
    missing = facts['.lines[2].address']
    assert missing['basis'] == 'unknown' and missing['omap_status'] == 'unmapped'
    assert missing['reason'] == 'pdb_rva_unresolved' and 'sample_address' not in missing
    assert facts['.lines[3].address']['sample_address'] == rows[3]['address']
    for mapping, reason in [
            ((None, reverse, 0x3000), 'missing_forward_map'),
            ((forward, None, None), 'invalid_source'),
            ((forward[1:], None, 0x3000), 'unmapped'),
            (([(0x2fff, 0xffffffff)], None, 0x3000), 'unmapped')]:
        pdb.write_bytes(fixture(omap=mapping))
        row, = lines()['lines']
        assert row['address'] is None and row['omap_status'] == reason, row
    for bad_map in [forward[::-1], forward + forward[-1:]]:
        pdb.write_bytes(fixture(omap=(bad_map, None, 0x3000)))
        assert lines()['reason'] == 'pdb_parse_failed'
    dangling = bytearray(fixture())
    struct.pack_into('<H', dangling, 7 * 512 + 64 + 68 + 8, 99)  # absent OMAP_FROM_SRC
    pdb.write_bytes(dangling)
    assert lines()['reason'] == 'pdb_parse_failed'
    pdb.write_bytes(fixture(count=32))
    expected = lines()
    page = lines(limit=3)
    assert page['status'] == 'ok' and page['has_more'] and not page['partial'] and page['next_offset'] == 3
    identity = page['pdb_sha256']
    missing = lines(offset=3)
    assert missing['status'] == 'failed' and missing['reason'] == 'pdb_digest_required'
    assert not missing['lines'] and not missing['has_more']
    tail = lines(offset=3, pdb_sha256=identity)
    assert tail['lines'] == expected['lines'][3:]
    assert [row['sample_index'] for row in tail['lines']] == list(range(3, 32))
    assert [row['line_offset'] for row in tail['lines']] == [36 + i * 8 for i in range(3, 32)]
    past = lines(offset=2**63 - 1, pdb_sha256=identity)
    assert past['status'] == 'ok' and not past['lines'] and not past['has_more']
    # The same GUID/age and path do not guarantee the same bytes.
    pdb.write_bytes(fixture(count=31))
    assert lines()['guid_age'] == expected['guid_age']
    changed = lines(offset=3, pdb_sha256=identity)
    assert changed['status'] == 'failed' and changed['reason'] == 'pdb_digest_mismatch'
    assert changed['pdb_sha256'] != identity and not changed['lines'] and not changed['has_more']
    for kind in ('type', 'function'):
        changed = query(pdb, declaration_kind=kind, offset=1, pdb_sha256=identity)
        assert changed['status'] == 'failed' and changed['reason'] == 'pdb_digest_mismatch'
        assert changed['declarations'] == [] and not changed['has_more']
    pdb.write_bytes(fixture(count=32))
    record = call('query_debug_lines', analysis_id=key, pdb_path=str(pdb), token_budget=1024)
    pdb.write_bytes(fixture(age=8))
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert json.loads(''.join(chunks)) == expected
    assert lines()['reason'] == 'pdb_identity_mismatch'

    # Repeated names fit the C13 input but not a single escaped JSON page.
    long_name = b'"' * 4000
    positions = [0] * 500
    options = dict(count=500, filename=long_name, block_size=8192, offsets=positions,
                   omap=([(0x3000, 0x1000), (0x3001, 0)], None, 0x3000))
    pdb.write_bytes(fixture(**options))
    first = lines(limit=500)
    assert first['status'] == 'ok' and first['has_more'] and 0 < first['next_offset'] < 500
    assert first['next_offset'] == len(first['lines'])
    last = lines(limit=500, offset=first['next_offset'], pdb_sha256=first['pdb_sha256'])
    assert last['status'] == 'ok' and not last['has_more']
    for part in (first, last):
        assert len(json.dumps(part['lines'], separators=(',', ':')).encode()) <= 2 * 1024 * 1024
        assert all(v['file'].encode() == long_name for v in part['lines'])
    rows = first['lines'] + last['lines']
    assert [v['sample_index'] for v in rows] == list(range(500))
    assert [v['line_offset'] for v in rows] == [36 + 8 * i for i in range(500)]

    # A deferred unmappable row must affect only the page that actually contains it.
    positions[first['next_offset']] = 1
    pdb.write_bytes(fixture(**options))
    replay = lines(limit=500)
    assert replay['mapped'] and replay['status'] == 'ok' and replay['lines'] == first['lines']
    tail = lines(limit=500, offset=replay['next_offset'], pdb_sha256=replay['pdb_sha256'])
    assert not tail['mapped'] and tail['partial'] and tail['lines'][0]['omap_status'] == 'unmapped'
    assert tail['lines'][0]['sample_index'] == replay['next_offset']

    pdb.write_bytes(fixture(members=8, aggregates=280, member_name=b'm' * 1001, block_size=16384))
    first = query(pdb, limit=500)
    assert first['has_more'] and first['status'] == 'ok' and first['next_offset'] == len(first['declarations'])
    last = query(pdb, limit=500, offset=first['next_offset'], pdb_sha256=first['pdb_sha256'])
    assert last['status'] == 'ok' and not last['has_more']
    declarations = first['declarations'] + last['declarations']
    assert [d['type_index'] for d in declarations] == list(range(0x1001, 0x1001 + 280))
    assert all(len(d['members']) == 8 and not d['incomplete'] for d in declarations)
    pdb.write_bytes(large_procedure())
    limited = query(pdb, declaration_kind='function')
    assert limited['status'] == 'partial' and limited['reason'] == 'pdb_page_budget'
    assert limited['indexed'] == 1 and not limited['declarations'] and not limited['has_more']
    assert 'next_offset' not in limited

    def pointer(index):
        return struct.pack('<HHII', 10, 0x1002, index, 0x1000c)

    def member(extra, reason=None):
        pdb.write_bytes(fixture(field_type=0x1002, extra=extra))
        result = query(pdb)
        decl, = result['declarations']
        row, = decl['members']
        assert decl['incomplete'] == result['partial'] == bool(reason), result
        if reason:
            assert row['type'] is None and row['type_detail']['reason'] == reason, row
        return row['type_detail']

    desc = member([pointer(0x1003), struct.pack('<HHIH2s', 10, 0x1001, 0x74, 3, b'\xf2\xf1')])
    assert desc['kind'] == 'pointer' and desc['size_bytes'] == 8
    assert desc['pointee']['qualifiers'] == ['const', 'volatile']
    assert desc['pointee']['base']['size_bytes'] == 4
    member([pointer(0x1002)], 'cyclic_type_reference')
    cyclic = call('query_debug_types', analysis_id=key, pdb_path=str(pdb))
    facts = call('inspect_analysis_view', evidence_id=cyclic['evidence_id'], view='findings')['items']
    field, = [row for row in facts if row['path'] == '.declarations[0].members[0]']
    assert field['status'] == 'partial' and field['reason'] == 'cyclic_type_reference'
    member([pointer(0x4000)], 'missing_type_reference')
    member([pointer(0x1003 + i) for i in range(16)] + [pointer(0x74)], 'type_expansion_limit')
    member([struct.pack('<HHIBB2s', 10, 0x1205, 0x74, 8, 31, b'\xf2\xf1')], 'invalid_bit_range')
    def scoped(**changes):
        pdb.write_bytes(scopes(**changes))
        page = query(pdb, declaration_kind='function')
        assert page['partial'] == bool(changes), page
        decl, = page['declarations']
        return decl

    outer = scoped()
    assert outer['ipi_index'] == 0x1000 and outer['type_index'] == 0x1003 and outer['ipi_name'] == 'outer'
    reg, = outer['variables']
    assert reg['parameter'] is None and reg['storage'] == 'register' and reg['codeview_register'] == 17
    block, = outer['scopes']
    assert block['kind'] == 'block' and block['scope_offset'] == outer['symbol_offset']
    stack, post = block['variables']
    assert stack['storage'] == 'frame_relative' and stack['displacement'] == -12
    assert post['storage'] == 'register_relative' and post['displacement'] == 32
    assert post['parameter'] is None and post['codeview_register'] == 335
    inline, = block['scopes']
    assert inline['kind'] == 'inline' and inline['ipi_name'] == 'inner'
    arg, = inline['variables']
    assert arg['name'] == 'in_arg' and arg['parameter'] and arg['scope_offset'] == inline['symbol_offset']
    record = call('query_debug_types', analysis_id=key, pdb_path=str(pdb), declaration_kind='function')
    claims = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')
    items = {row['path']: row for row in claims['items']}
    path = '.declarations[0].scopes[0].scopes[0]'
    assert items[path]['ipi_index'] == 0x1001 and items[path]['ipi_offset'] == inline['ipi_offset']
    assert items[path]['end_offset'] == inline['end_offset'] < block['end_offset'] < outer['end_offset']
    assert items['.declarations[0]']['end_offset'] == outer['end_offset']
    assert items['.declarations[0]']['return_type_index'] == outer['return_type_index']
    located = items[path + '.variables[0]']
    assert located['scope_offset'] == inline['symbol_offset'] and located['module_stream'] == 7
    assert located['symbol_offset'] == arg['symbol_offset'] and located['basis'] == 'observed'
    assert scoped(bad_parent=True)['scopes'][0]['scope_reason'] == 'invalid_scope'
    assert scoped(bad_ipi=True)['ipi_reason'] == 'ipi_function_unavailable'
    unresolved = scoped(bad_id=True)['scopes'][0]['scopes'][0]
    assert unresolved['ipi_reason'] == 'ipi_function_unavailable' and 'signature' not in unresolved
    if '--rust-lld' not in sys.argv:
        return
    linker = sys.argv[sys.argv.index('--rust-lld') + 1]
    (root / 'demo.c').write_text('struct Pair { char tag; int value; } pair;\n'
                                 'union Value { short a; int b; } value;\n'
                                 'int main(void) {\n return pair.value + value.b;\n}\n'
                                 'int pick(int x) { struct Pair local = pair; return x + local.value; }\n')
    subprocess.run(['clang', '-target', 'x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0',
                    '-c', 'demo.c', '-o', 'demo.obj'], check=True, cwd=str(root))
    subprocess.run([linker, '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib',
                    '/debug:full', '/pdb:demo.pdb', '/out:demo.exe', 'demo.obj'], check=True, cwd=str(root))
    mismatch = query(pdb)
    assert mismatch['reason'] == 'pdb_identity_mismatch' and not mismatch['declarations'], mismatch
    key = opened(root / 'demo.exe', analysis_profile='standard')
    key = call('run_analysis', analysis_id=key, profile='standard')['analysis_id']
    result = query(pdb)
    assert result['scope'] == 'PDB' and result['indexed'] == 2, result
    assert result['pdb_sha256'] == hashlib.sha256(pdb.read_bytes()).hexdigest()
    first = query(pdb, limit=1)
    assert first['declarations'] + query(pdb, offset=first['next_offset'], pdb_sha256=first['pdb_sha256'])['declarations'] == result['declarations']
    pair, = query(pdb, type='Pair')['declarations']
    assert pair['source'] == 'PDB' and pair['basis'] == 'declared' and pair['kind'] == 'struct', pair
    assert pair['size_bits'] == 64 and not pair['incomplete'], pair
    assert [(m['name'], m['offset_bytes']) for m in pair['members']] == [('tag', 0), ('value', 4)], pair
    union, = query(pdb, type='Value')['declarations']
    assert union['kind'] == 'union' and [m['offset_bytes'] for m in union['members']] == [0, 0], union
    absent = query(pdb, type='Missing')
    assert not absent['declarations'] and absent['status'] == 'no_match' and not absent['partial']
    assert query(pdb, declaration_kind='function', type='Missing')['status'] == 'no_match'
    default = call('query_debug_types', analysis_id=key, detail='complete')['normalized_result']
    assert default['scope'] == 'DWARF' and not default['declarations'] and default['status'] == 'unavailable'

    rows = lines()
    assert rows['mapped'] and not rows['partial'] and len(rows['lines']) >= 2, rows
    assert rows['pdb_sha256'] == result['pdb_sha256'] and rows['guid_age'] == result['guid_age']
    assert all(row['file'].endswith('demo.c') and row['source'] == 'PDB' for row in rows['lines']), rows
    assert any(row['line'] == 4 and row['functions'] for row in rows['lines']), rows
    assert all(row['function_status'] == ('ok' if row['functions'] else 'no_match') for row in rows['lines'])
    assert all(row['module_stream'] and row['line_offset'] for row in rows['lines'])
    page = lines(limit=1)
    assert page['lines'] + lines(offset=page['next_offset'], pdb_sha256=page['pdb_sha256'])['lines'] == rows['lines']

    functions = query(pdb, declaration_kind='function')
    assert functions['indexed'] == 2, functions
    record = call('query_debug_types', analysis_id=key, detail='complete',
                  pdb_path=str(pdb), declaration_kind='function', type='pick')
    pick, = record['normalized_result']['declarations']
    claims = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')
    decl, = [row for row in claims['items'] if row['path'] == '.declarations[0]']
    assert decl['source'] == 'PDB' and decl['module_stream'] == pick['module_stream']
    assert decl['symbol_offset'] == pick['symbol_offset'] and decl['basis'] == 'observed'
    assert pick['kind'] == 'function' and pick['source'] == 'PDB' and pick['basis'] == 'declared', pick
    assert pick['address'] in [r['address'] for r in rows['lines'] if r['line'] == 6], pick
    assert pick['return_type'] and not pick['incomplete'], pick
    assert any(v['name'] == 'x' and v['parameter'] and v['type'] == pick['return_type']
               for v in pick['variables']), pick
    assert any(v['name'] == 'local' and not v['parameter'] and v['type'] == 'Pair'
               for v in pick['variables']), pick
    page = query(pdb, declaration_kind='function', limit=1)
    rest = query(pdb, declaration_kind='function', offset=page['next_offset'], pdb_sha256=page['pdb_sha256'])
    assert page['declarations'] + rest['declarations'] == functions['declarations']
    assert pick['signature_detail']['parameters'][0]['type_index'] == pick['return_type_index']
    assert pick['signature_detail']['returns'] == pick['return_type_detail']

    (root / 'compound.c').write_text(
        'struct Node { const volatile int *value; int table[2][3]; struct Node *next;\n'
        ' unsigned low:3; unsigned high:5; int (*apply)(int, const int *); } node;\n'
        'const int *select_item(struct Node *p, int i) { return &p->table[0][i]; }\n'
        'int main(void) { return node.high; }\n')
    subprocess.run(['clang', '-target', 'x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0',
                    '-c', 'compound.c', '-o', 'compound.obj'], check=True, cwd=str(root))
    subprocess.run([linker, '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib',
                    '/debug:full', '/pdb:compound.pdb', '/out:compound.exe', 'compound.obj'], check=True, cwd=str(root))
    key = opened(root / 'compound.exe')
    pdb = root / 'compound.pdb'
    node, = query(pdb, type='Node')['declarations']
    assert not node['incomplete'], node
    fields = {f['name']: f['type_detail'] for f in node['members']}
    assert fields['value']['pointee']['qualifiers'] == ['const', 'volatile']
    assert fields['next']['pointee']['name'] == 'Node'
    assert fields['table']['element_count'] == 2 and fields['table']['size_bytes'] == 24
    assert fields['table']['element']['element_count'] == 3
    assert fields['low']['bit_width'] == 3 and fields['high']['bit_offset'] == 3
    callback = fields['apply']['pointee']
    assert callback['kind'] == 'procedure' and callback['parameter_count'] == 2
    assert callback['parameters'][1]['pointee']['qualifiers'] == ['const']
    fn, = query(pdb, declaration_kind='function', type='select_item')['declarations']
    assert not fn['incomplete'] and fn['signature_detail']['parameters'][0]['pointee']['name'] == 'Node'
    assert fn['return_type_detail']['pointee']['qualifiers'] == ['const']
    record = call('query_debug_types', analysis_id=key, type='Node', pdb_path=str(pdb), token_budget=1024)
    assert not record['delivery']['complete']
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert json.loads(''.join(chunks))['declarations'] == [node]

    (root / 'inline.c').write_text(
        'static __forceinline int add(int a) { int v = a + 7; return v * a; }\n'
        'volatile int input;\nint main(void) { return add(input); }\n')
    subprocess.run(['clang', '-target', 'x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O2',
                    '-c', 'inline.c', '-o', 'inline.obj'], check=True, cwd=str(root))
    subprocess.run([linker, '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib',
                    '/debug:full', '/pdb:inline.pdb', '/out:inline.exe', 'inline.obj'], check=True, cwd=str(root))
    key = opened(root / 'inline.exe')
    main, = query(root / 'inline.pdb', declaration_kind='function', type='main')['declarations']
    assert not main['incomplete'] and not main['variables'], main
    site, = main['scopes']
    assert site['kind'] == 'inline' and site['ipi_name'] == 'add' and site['annotation_bytes']
    assert site['signature_detail']['parameter_count'] == 1
    assert any(v['name'] == 'a' and v['parameter'] for v in site['variables']), site

    # Both producers describe the same entry, with different spellings of unsigned int.
    (root / 'dual.c').write_text(
        'struct Pair {char x; int y;} pair;\n'
        'unsigned int value(void) {return pair.y;}\n'
        'int main(void) {return value();}\n')
    subprocess.run(['clang', '-target', 'x86_64-pc-windows-msvc', '-gdwarf-4', '-gcodeview', '-O0',
                    '-c', 'dual.c', '-o', 'dual.obj'], check=True, cwd=str(root))
    subprocess.run([linker, '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib',
                    '/debug:dwarf', '/debug:full', '/pdb:dual.pdb', '/out:dual.exe', 'dual.obj'],
                   check=True, cwd=str(root))
    key = opened(root / 'dual.exe')
    key = call('run_analysis', analysis_id=key, profile='standard')['analysis_id']

    def declaration(name, external):
        args = dict(type=name, analysis_id=key, detail='complete')
        if name != 'Pair':
            args['declaration_kind'] = 'function'
        if external:
            args['pdb_path'] = str(root / 'dual.pdb')
        return call('query_debug_types', **args)

    def compare(a, b, **kwargs):
        return call('compare_evidence', left=a['evidence_id'], right=b['evidence_id'], **kwargs)

    dwarf = declaration('value', False)
    cv = declaration('value', True)
    other = declaration('main', True)
    assert 'declaration_comparison' not in compare(dwarf, other)['normalized_result']
    assert 'declaration_comparison' not in compare(dwarf, cv, path='.declarations[0].name')['normalized_result']
    result = compare(dwarf, cv)
    diff = result['normalized_result']['declaration_comparison']
    assert diff['match'] == 'name_and_entry' and diff['status'] == 'conflict', diff
    assert diff['address'] == dwarf['normalized_result']['declarations'][0]['address']
    assert diff['left']['die_offset'] == dwarf['normalized_result']['declarations'][0]['die_offset']
    assert diff['left']['return_type'] == 'unsigned int' and diff['right']['return_type'] == 'uint32_t', diff
    assert diff['right']['pdb_sha256'] == cv['normalized_result']['pdb_sha256']
    for field in ['module_stream', 'symbol_offset', 'type_index']:
        assert diff['right'][field] == cv['normalized_result']['declarations'][0][field]
    findings = call('inspect_analysis_view', view='findings', evidence_id=result['evidence_id'])['items']
    conflict, = [v for v in findings if v['status'] == 'conflict']
    assert conflict['left_source'] == 'DWARF' and conflict['right_source'] == 'PDB'
    assert conflict['left_path'] == '.declaration_comparison.left'
    assert conflict['right_path'] == '.declaration_comparison.right'
    assert conflict['reason'] == 'return_type_spelling_differs'
    candidate = compare(declaration('Pair', True), declaration('Pair', False))['normalized_result']
    layout = candidate['declaration_comparison']
    assert layout['match'] == 'name_candidate' and layout['status'] == 'ok', layout
    assert layout['left']['size_bits'] == layout['right']['size_bits'] == 64
