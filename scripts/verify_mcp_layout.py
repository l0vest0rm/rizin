#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Verify native document layouts through stdio. Never load or execute a fixture."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import warnings

sys.dont_write_bytecode = True
import verify_mcp_dotnet
import verify_mcp_flutter
import verify_mcp_go
import verify_mcp_rust
import verify_mcp_wasm
from verify_mcp_asar import archive
from verify_mcp_formats import elf, mach, pe64
from verify_mcp_graph import imported


def universal(wide):
    result = bytearray(1536)
    struct.pack_into('>II', result, 0, 0xcafebabf if wide else 0xcafebabe, 2)
    for i, cpu in enumerate([0x100000c, 0x1000007]):
        offset = 512 + i * 512
        data = mach()
        struct.pack_into('<I', data, 4, cpu)
        struct.pack_into('<II', data, 16, 3, 144)
        struct.pack_into('<6I', data, 128, 12, 48, 24, 0, 0, 0)
        data[152:176] = b'@rpath/libA.dylib'.ljust(24, b'\0')
        result[offset:offset + len(data)] = data
        if wide:
            struct.pack_into('>IIQQII', result, 8 + i * 32, cpu, 0, offset, 512, 9, 0)
        else:
            struct.pack_into('>IIIII', result, 8 + i * 20, cpu, 0, offset, 512, 9)
    return result


def executable():
    data = imported()
    # The debug and resource directories occupy previously unused bytes in .text.
    struct.pack_into('<II', data, 0x98 + 96 + 6 * 8, 0x1050, 28)
    record = b'RSDS' + bytes(range(16)) + struct.pack('<I', 7) + b'demo.pdb\0'
    struct.pack_into('<7I', data, 0x250, 0, 0, 0, 2, len(record), 0x1070, 0x270)
    data[0x270:0x270 + len(record)] = record
    struct.pack_into('<II', data, 0x98 + 96 + 2 * 8, 0x1098, 100)
    data[0x298:0x2fc] = bytes(100)
    for i, ident in enumerate([10, 0x80000058, 1033]):
        pos = 0x298 + 24 * i
        struct.pack_into('<HHII', data, pos + 12, int(i == 1), int(i != 1), ident,
                         0x80000000 + 24 * (i + 1) if i < 2 else 72)
    struct.pack_into('<4I', data, 0x298 + 72, 0x11e0, 11, 65001, 0)
    struct.pack_into('<H', data, 0x298 + 88, 2)
    data[0x298 + 90:0x298 + 94] = '示例'.encode('utf-16le')
    return data


def big_endian():
    data = bytearray(104)
    data[:7] = b'\x7fELF\x01\x02\x01'
    struct.pack_into('>HHIIIIIHHHHHH', data, 16, 2, 20, 1, 0, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    struct.pack_into('>8I', data, 52, 4, 84, 0, 0, 20, 20, 4, 4)
    struct.pack_into('>III4sI', data, 84, 4, 4, 3, b'GNU\0', 0x12345678)
    return data


def shared_object():
    data = bytearray(1536)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 3, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 9, 1)
    strings = b'\0libdep.so\0foo\0DEP_1\0MYLIB\0.dynstr\0.dynsym\0.dynamic\0.rela.dyn\0.note\0.versions\0.needs\0.defs\0'

    def section(index, name, kind, start, payload, link=0, step=0):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + index * 64, strings.index(name), kind, 0,
                         start, start, len(payload), link, 0, 1, step)
        data[start:start + len(payload)] = payload

    section(1, b'.dynstr', 3, 640, strings)
    section(2, b'.dynsym', 11, 768, bytes(24) + struct.pack('<IBBHQQ', 11, 18, 0, 0, 0, 0), 1, 24)
    section(3, b'.dynamic', 6, 832, struct.pack('<4Q', 1, 1, 0, 0), 1, 16)
    section(4, b'.rela.dyn', 4, 880, struct.pack('<QQq', 0x2120, 1 << 32 | 7, -4), 2, 24)
    section(5, b'.note', 7, 920, struct.pack('<III', 4, 4, 3) + b'GNU\0abcd')
    section(6, b'.versions', 0x6fffffff, 960, struct.pack('<HH', 0, 0x8002), 2, 2)
    section(7, b'.needs', 0x6ffffffe, 992,
            struct.pack('<HHIIIIHHII', 1, 1, 1, 16, 0, 0, 0, 2, strings.index(b'DEP_1'), 0), 1)
    section(8, b'.defs', 0x6ffffffd, 1040,
            struct.pack('<HHHHIIIII', 1, 0, 3, 1, 0, 20, 0, strings.index(b'MYLIB'), 0), 1)
    return data


def dense_dependencies():
    """Five hundred repeated DT_NEEDED rows, each with an intentionally long name."""
    data = shared_object()
    strings = data[640:768] + b'z' * 970 + b'.so' + bytes(1)
    struct.pack_into('<QQ', data, 64 + 64 + 24, len(data), len(strings))
    data.extend(strings)
    data.extend(bytes(-len(data) % 16))
    first = len(data)
    dynamic = struct.pack('<QQ', 1, 128) * 500 + bytes(16)
    struct.pack_into('<QQ', data, 64 + 3 * 64 + 24, first, len(dynamic))
    data.extend(dynamic)
    return data, first


def stripped():
    data = elf('x86')
    struct.pack_into('<H', data, 56, 2)
    struct.pack_into('<IIQQQQQQ', data, 120, 2, 4, 320, 0x400140, 0, 64, 64, 8)
    struct.pack_into('<8Q', data, 320, 1, 1, 5, 0x400180, 10, 11, 0, 0)
    data[384:395] = b'\0libdep.so\0'
    return data


def change(data, offset, value):
    result = bytearray(data)
    struct.pack_into('<I', result, offset, value)
    return result


def ihex(kind, address=0, data=b''):
    body = struct.pack('>BHB', len(data), address, kind) + data
    return b':' + (body + bytes([-sum(body) & 255])).hex().upper().encode() + b'\r\n'


def srec(kind, address=0, data=b''):
    width = [2, 2, 3, 4, 0, 2, 3, 4, 3, 2][kind]
    body = bytes([1 + width + len(data)]) + address.to_bytes(width, 'big') + data
    return ('S%d' % kind).encode() + (body + bytes([~sum(body) & 255])).hex().encode() + b'\n'


def firmware_files(z):
    linear = ihex(4, data=b'\x08\x00')
    payload = ihex(0, 16, b'abcd') + ihex(0, 20, b'ef')
    segmented = ihex(2, data=b'\x01\x00')
    start = ihex(3, data=b'\x01\x00\x00\x04')
    done = ihex(1)
    z.writestr('intel', linear + payload + segmented + ihex(0, 4, b'foo') + start + done)
    for kind in (1, 2, 3):
        address = (1 << (8 * (kind + 1))) - 4
        z.writestr('motorola%d' % kind, srec(0, data=b'Rizin') + srec(kind, address, b'abcd') +
                   srec(6 if kind == 3 else 5, 1) + srec(10 - kind, address))
    z.writestr('overlap', payload + ihex(0, 19, b'X') + done)
    z.writestr('spans', b''.join(ihex(0, i * 3, b'A') for i in range(40)) + done)
    z.writestr('too-many', segmented * 262145 + done)
    broken = [segmented + ihex(0, 65535, b'xx') + done, payload, payload + done + payload, payload + b':00000001FE', payload + done[:-3],
              ihex(4, data=b'\xff\xff') + ihex(0, 65535, b'xx') + done,
              payload + start + start + done, ihex(4, data=b'x') + payload + done,
              srec(1, 0, b'y') + srec(8), srec(1, 0, b'x') + srec(5, 4) + srec(9),
              srec(1, 65535, b'Xx') + srec(9), b'S1050000ffff00\n' + srec(9)]
    for i, blob in enumerate(broken):
        z.writestr('bad-fw%d' % i, blob)
    return len(broken)


def verify(proc, root):
    serial = 0
    session = {}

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
            assert result['isError'] and obj['error']['code'] == error, obj
        else:
            assert not result['isError'] and obj == result['structuredContent'], str(obj)[:400]
        return obj

    def opened(path):
        session['analysis_id'] = call('open_target', path=str(path))['analysis_id']

    def layout(**args):
        return call('query_document_layout', detail='complete', **session, **args)['normalized_result']['result']

    def rows(name, **args):
        return layout(document=name, **args)['items']

    pe = executable()
    obj = shared_object()
    fat = universal(False)
    path = root / 'images.zip'
    invalid = {
        'bad-entry': change(fat, 512 + 112, 512),
        'bad-shoff': change(obj, 40, 0),
        'bad-phoff': change(big_endian(), 28, 0),
        'bad-size': change(fat, 512 + 132, 0),
        'bad-slice': change(fat, 36, 0x00020000),
        'resource-loop': change(pe, 0x298 + 20, 0x80000000),
        'resource-rva': change(pe, 0x298 + 72, 0xffffffe0),
        'debug-range': change(pe, 0x250 + 24, 0xffffffe0),
        'bad-note': change(obj, 924, 0xffffffff),
        'bad-string': change(obj, 840, 0xfffe),
        'bad-version': change(obj, 992 + 8, 0xffff),
        'bad-symbol': change(obj, 892, 0xffffffff),
    }
    with zipfile.ZipFile(str(path), 'w', compression=zipfile.ZIP_DEFLATED) as z:
        for name, blob in [('pe64', pe64()), ('be32', big_endian()),
                           ('demo.exe', pe), ('lib.so', obj), ('app', fat), ('app64', universal(True)),
                           ('stripped', stripped()), ('x/libdep.so', b'foo'), ('a/libA.dylib', b'a'),
                           ('b/libA.dylib', b'b'), ('win/kernel32.DLL', b'bar'), ('text', b'plain')]:
            z.writestr(name, blob)
        bad_fw = firmware_files(z)
        for name, blob in invalid.items():
            z.writestr(name, blob)
        z.writestr('win/', b'')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            z.writestr('b/', b'')
            z.writestr('b/', b'')
        oversized = obj + bytes(16 * 65537)
        struct.pack_into('<Q', oversized, 64 + 3 * 64 + 32, 16 * 65537)
        z.writestr('large-table', oversized)
        dense, first_needed = dense_dependencies()
        z.writestr('dense', dense)
        z.writestr('bad-last', change(dense, first_needed + 499 * 16 + 8, 0xfffffffe))
        for i in range(10):
            z.writestr('dep%d/' % i + 'z' * 970 + '.so', b'file')
    opened(path)
    inventory = call('list_documents', limit=100, detail='complete', **session)['normalized_result']['result']
    ids = {r['document']: r['document_id'] for r in inventory['items']}
    tree = {r['document']: r for r in inventory['items']}
    assert tree['win/kernel32.DLL']['parent_id'] == ids['win/']
    assert tree['win/']['kind'] == 'directory' and tree['win/']['parent_status'] == 'root'
    assert tree['a/libA.dylib']['parent_status'] == 'implicit'
    assert tree['b/libA.dylib']['parent_status'] == 'ambiguous' and 'parent_id' not in tree['b/libA.dylib']
    call('query_document_layout', 'layout_budget_exceeded', document='large-table', **session)
    call('query_document_layout', 'document_unavailable', **session)
    call('query_document_layout', 'unsupported_document_format', document='text', **session)
    for name in invalid:
        call('query_document_layout', 'invalid_document_layout', document=name, **session)
    for i in range(bad_fw):
        call('query_document_layout', 'invalid_document_layout', document='bad-fw%d' % i, limit=1, **session)
    call('query_document_layout', 'overlapping_firmware_segments', document='overlap', category='record', limit=1,
         **session)
    call('query_document_layout', 'layout_budget_exceeded', document='too-many', category='segment', **session)
    parsed = layout(document_id=ids['intel'], category='segment')
    assert parsed['format'] == 'ihex' and parsed['total'] == 2
    low, high = parsed['items']
    assert low['address'] == 0x1004 and low['memory_size'] == 3 and low['first_record'] == 4
    assert high['address'] == 0x8000010 and high['memory_size'] == 6 and high['record_count'] == 2
    assert high['size'] == len(ihex(0, 16, b'abcd') + ihex(0, 20, b'ef').rstrip())
    records = rows('intel', category='record')
    assert records[-2]['role'] == 'entry' and records[-2]['address'] == 0x1004
    assert records[1]['offset'] == high['offset'] and records[1]['payload_size'] == 4
    assert layout(document='intel', category='dependency')['status'] == 'unsupported'
    for kind in (1, 2, 3):
        result = layout(document='motorola%d' % kind)
        assert result['format'] == 'srec'
        header, data, count, entry, run = result['items']
        assert [r['role'] for r in [header, data, count, entry]] == ['header', 'data', 'count', 'entry']
        assert count['data_record_count'] == 1 and 'address' not in count
        assert run['address'] == entry['address'] == (1 << (8 * (kind + 1))) - 4 and run['memory_size'] == 4
    spans = layout(document='spans', category='segment', limit=7)
    assert spans['total'] == 40 and spans['next_offset'] == 7
    assert rows('spans', category='segment', offset=7)[0]['address'] == 21
    record = call('query_document_layout', document='spans', category='segment', limit=40, token_budget=1024, **session)
    pieces = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        pieces.append(record['json_chunk'])
    assert [r['address'] for r in json.loads(''.join(pieces))['result']['items']] == list(range(0, 120, 3))
    for name in ('app', 'app64'):
        slices = rows(name, category='slice')
        assert [s['offset'] for s in slices] == [512, 1024]
        assert [s['cpu_type'] for s in slices] == [0x100000c, 0x1000007]
        assert [s['size'] for s in slices] == [512, 512]
        commands = rows(name, category='command')
        assert len(commands) == 6 and commands[3]['offset'] == 1056
        assert commands[1]['entry_offset'] == 224
        deps = rows(name, category='dependency')
        assert [d['slice_index'] for d in deps] == [0, 1]
        assert [d['slice_offset'] for d in deps] == [512, 1024]
        assert all(d['slice_size'] == 512 and d['offset'] == d['slice_offset'] + 128 for d in deps)
        assert all(d['candidates'] == [ids['a/libA.dylib'], ids['b/libA.dylib']] for d in deps)
        assert all(d['status'] == 'ambiguous' and d['name'] == '@rpath/libA.dylib' for d in deps)
    cross = call('query_cross_document_references', reference_kind='dependency', document_id=ids['app64'], **session)
    assert cross['normalized_result']['result']['items'] == deps
    call('query_cross_document_references', 'document_unavailable', reference_kind='dependency',
         document_id=ids['app64'], method='foo', **session)
    assert rows('pe64', category='section')[0]['offset'] == 512
    note, = rows('be32', category='note')
    assert note['owner'] == 'GNU' and note['type'] == 3 and note['descriptor_hex'] == '12345678'
    unsupported = layout(document='demo.exe', category='note')
    assert unsupported['status'] == 'unsupported' and unsupported['reason'] == 'category_not_supported_for_format'
    resource, = rows('demo.exe', category='resource')
    assert resource['path'] == [10, '示例', 1033] and resource['code_page'] == 65001
    assert pe[resource['offset']:resource['offset'] + resource['size']] == b'hello world'
    debug, = rows('demo.exe', category='debug')
    assert debug['guid_bytes'] == bytes(range(16)).hex() and debug['age'] == 7 and debug['pdb'] == 'demo.pdb'
    dll, = rows('demo.exe', category='dependency')
    assert dll['name'] == 'KERNEL32.dll' and dll['candidates'] == [ids['win/kernel32.DLL']]
    for name in ('lib.so', 'stripped'):
        dep, = rows(name, category='dependency')
        assert dep['source'] == 'DT_NEEDED' and dep['name'] == 'libdep.so'
        assert dep['status'] == 'candidate' and dep['candidates'] == [ids['x/libdep.so']]
    reloc, = rows('lib.so', category='relocation')
    assert (reloc['symbol'], reloc['type'], reloc['addend']) == ('foo', 7, -4)
    note, = rows('lib.so', category='note')
    assert note['descriptor_hex'] == '61626364' and note['owner'] == 'GNU'
    versions = rows('lib.so', category='version')
    assert versions[1]['hidden'] and versions[1]['symbol'] == 'foo'
    assert versions[2]['version_index'] == versions[1]['version_index'] == 2
    assert versions[2]['library'] == 'libdep.so' and versions[2]['name'] == 'DEP_1'
    assert versions[3]['name'] == 'MYLIB' and versions[3]['source'] == 'verdef'
    whole = layout(document_id=ids['lib.so'])
    page = []
    while True:
        part = layout(document='lib.so', offset=len(page), limit=3)
        page.extend(part['items'])
        if part['next_offset'] is None:
            break
        assert part['next_offset'] == len(page)
    assert page == whole['items'] and len(page) == whole['total']
    record = call('query_document_layout', document='lib.so', token_budget=1024, **session)
    pieces = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        pieces.append(record['json_chunk'])
    assert json.loads(''.join(pieces))['result'] == whole
    assert layout(document='lib.so', offset=2**32 + 1)['items'] == []
    assert whole['layout_steps'] >= whole['total'] > 0
    call('query_document_layout', 'invalid_document_layout', document='bad-last', category='dependency',
         limit=500, **session)
    positions = []
    while len(positions) < 500:
        rec = call('query_cross_document_references', document='dense', reference_kind='dependency',
                   limit=500, offset=len(positions), detail='complete', **session)
        normalized = rec['normalized_result']
        current = normalized['result']
        assert normalized['document_size'] == len(dense) and normalized['document_count'] == len(inventory['items'])
        assert rec['result_bytes'] <= 512 * 1024 and current['total'] == 500 and current['items']
        assert positions or current['page_reason'] == 'page_byte_limit'
        assert current['status'] == 'ok' and not normalized['partial']
        for row in current['items']:
            assert row['candidate_count'] == 10 and row['truncated'] and len(row['candidates']) == 8
            positions.append(row['offset'])
        assert current['next_offset'] == (len(positions) if len(positions) < 500 else None)
    assert positions == list(range(first_needed, first_needed + 8000, 16)) and 'page_reason' not in current
    report = call('query_document_layout', document='dense', category='dependency', offset=499, **session)
    call('close_target')
    view = call('inspect_analysis_view', evidence_id=report['evidence_id'], view='findings', token_budget=1024)
    claims, chunks = {}, []
    split = False
    while True:
        assert view['offset'] == len(claims)
        if 'item_chunk' in view:
            assert view['item_offset'] == len(''.join(chunks).encode())
            assert len(json.dumps(view['item_chunk'], ensure_ascii=False).encode()) <= 1024
            chunks.append(view['item_chunk'])
            if view['item_complete']:
                assert len(chunks) > 1 and view['item_bytes'] == len(''.join(chunks).encode())
                items = [json.loads(''.join(chunks))]
                split, chunks = True, []
            else:
                items = []
        else:
            assert not chunks
            items = view['items']
        for finding in items:
            assert finding['path'] not in claims
            claims[finding['path']] = finding
        if view['delivery']['complete']:
            break
        more = view['delivery']['next']
        view = call(more['tool'], **more['arguments'])
    assert len(claims) == 12 and view['offset'] > 0 and split and not chunks
    bundled = call('get_evidence_bundle', evidence_ids=[report['evidence_id']])
    assert list(claims.values()) == bundled['findings']
    origin = claims['.result.items[0]']
    assert origin['dependency_name'] == 'z' * 970 + '.so' and origin['declaration_kind'] == 'DT_NEEDED'
    assert origin['document_id'] == ids['dense'] and origin['offset'] == positions[-1]
    assert origin['match_index'] == 499 and origin['space'] == 'document_offset' and origin['basis'] == 'observed'
    status = claims['.result.items[0].status']
    assert status['candidate_count'] == 10 and status['truncated'] and status['status'] == 'ambiguous'
    for i, doc in enumerate(current['items'][-1]['candidates']):
        candidate = claims['.result.items[0].candidates[%d]' % i]
        assert candidate['document_id'] == doc and candidate['basis'] == 'heuristic'
        assert candidate['source_document_id'] == ids['dense']
    other = root / 'images.asar'
    files = {'addon.node': dict(size=len(obj), offset='0'), 'libdep.so': dict(size=3, offset=str(len(obj)))}
    other.write_bytes(archive(json.dumps(dict(files=files)), obj + b'dep'))
    opened(other)
    call('query_document_layout', 'document_unavailable', document_id=ids['lib.so'], **session)
    assert rows('addon.node', category='dependency')[0]['status'] == 'candidate'
    standalone = root / 'universal'
    standalone.write_bytes(fat)
    opened(standalone)
    assert len(layout(category='slice')['items']) == 2
    dep, _ = layout(category='dependency')['items']
    assert dep['status'] == 'unresolved' and not dep['candidates']
    standalone = root / 'thin'
    standalone.write_bytes(mach())
    opened(standalone)
    assert layout(category='dependency')['status'] == 'no_match'
    assert layout(category='segment')['items'][0]['name'] == '__TEXT'
    if sys.platform == 'darwin':
        opened(Path('/bin/ls'))
        assert layout(category='dependency')['total'] > 0
    if shutil.which('clang'):
        source = root / 'sample.c'
        source.write_text('extern int sample(int); int demo(int i) {return sample(i);}')
        sample = root / 'sample.o'
        subprocess.run(['clang', '-target', 'x86_64-linux-gnu', '-c', str(source), '-o', str(sample)], check=True)
        opened(sample)
        assert any(item['symbol'] == 'sample' for item in layout(category='relocation')['items'])
    firmware = root / 'board.hex'
    firmware.write_bytes(ihex(0, 32, b'hello') + ihex(5, data=struct.pack('>I', 32)) + ihex(1))
    opened(firmware)
    assert layout(category='record')['items'][1]['address'] == 32
    objcopy = shutil.which('llvm-objcopy') or shutil.which('objcopy')
    if objcopy:
        firmware = root / 'generated.hex'
        binary = root / 'payload.bin'
        binary.write_bytes(bytes(range(256)))
        subprocess.run([objcopy, '-I', 'binary', '-O', 'ihex', str(binary), str(firmware)], check=True)
        opened(firmware)
        run, = layout(category='segment')['items']
        assert run['address'] == 0 and run['memory_size'] == 256
    verify_mcp_dotnet.verify(root, opened, layout, call, session)
    verify_mcp_flutter.verify(root, opened, layout, call, session)
    verify_mcp_wasm.verify(root, opened, layout, call, session)
    verify_mcp_go.verify(root, opened, layout, call, session)
    verify_mcp_rust.verify(root, opened, layout, call, session)
    print('Validated native layouts: {} requests'.format(serial))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as server:
            verify(server, Path(directory))
            server.stdin.close()
            assert server.wait(timeout=10) == 0
