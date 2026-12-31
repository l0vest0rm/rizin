# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Inert CLR metadata fixture and optional local .NET framework assembly checks."""
import json
from pathlib import Path
import struct
import sys
import zipfile

from verify_mcp_formats import pe64
from verify_mcp_native import pe


def image(wide=False, fault=None, count=3):
    data = pe64() if wide else pe()
    data[512:] = bytes(4096)
    dirs = 0x98 + (112 if wide else 96)
    struct.pack_into('<II', data, dirs + 14 * 8, 0x1000, 72)
    struct.pack_into('<III', data, dirs + 128 + 8, 4096, 4096, 4096)
    data[0x250:0x252] = b'\x06\x2a'
    struct.pack_into('<HHIIB', data, 0x260, 0x3003, 8, 1, 0, 0x2a)
    strings = b'\0<Module>\0Point\0Demo\0x\0Get\0'
    blobs = b'\0\x02\x06\x08\x03\x00\x00\x01'
    blobs += bytes([6, 0x30, 1, 2, 1, 8, 8])
    fmt = 'I' if wide else 'H'
    header = struct.pack('<IBBBBQQ5I', 0, 2, 0, 7 if wide else 0, 1, 0x57, 0, 1, 1, 2, 1, count)
    tables = header + bytes(18 if wide else 10) + struct.pack('<H' + fmt * 2, 4, 10, 16)
    for name, ns in [(1, 0), (10, 16)]:
        tables += struct.pack('<I' + fmt * 2 + 'HHH', 1, name, ns, 0, 1, 0 if fault == 'list' else 1)
    tables += struct.pack('<H' + fmt * 2, 6, 21, 1)
    for i in range(count):
        rva = [0x1050, 0x1060, 0][i % 3]
        if fault == 'body' and i == 1:
            rva = 0x2000
        tables += struct.pack('<IHH' + fmt * 2 + 'H', rva, 0, 6, 99 if fault == 'name' else 23,
                              7 if fault == 'blob' else (8 if i == 2 else 4), 1)
    streams = [(b'#-' if fault == 'legacy' else b'#~', tables), (b'#Strings', strings), (b'#Blob', blobs)]
    meta = bytearray(96)
    struct.pack_into('<4sHHII12sHH', meta, 0, b'BSJB', 1, 1, 0, 12, b'v4.0.30319', 0, len(streams))
    at = 32
    for name, payload in streams:
        size = (len(name) + 4) & ~3
        struct.pack_into('<II', meta, at, 96 if fault == 'overlap' else len(meta), len(payload))
        meta[at + 8:at + 8 + len(name)] = name
        meta += payload + bytes(-len(payload) % 4)
        at += size + 8
    if fault == 'rows':
        struct.pack_into('<I', meta, 96 + 40, 65536)
    struct.pack_into('<IHHIII', data, 512, 72, 2, 5, 0x1100, len(meta), 1)
    data[768:768 + len(meta)] = meta
    return data


def verify(root, opened, layout, call, session):
    path = root / 'clr.zip'
    invalid = ('overlap', 'name', 'blob', 'list', 'rows')
    with zipfile.ZipFile(str(path), 'w') as out:
        out.writestr('plain', pe())
        out.writestr('demo', image())
        out.writestr('wide', image(True))
        out.writestr('many', image(count=60))
        for fault in invalid + ('legacy', 'body'):
            out.writestr(fault, image(fault=fault))
        if '--dotnet' in sys.argv:
            out.writestr('framework', Path(sys.argv[sys.argv.index('--dotnet') + 1]).read_bytes())
    opened(path)

    def query(kind, doc='demo', **args):
        return layout(document=doc, category='dotnet_' + kind, **args)

    assert query('type', 'plain')['reason'] == 'clr_directory_absent'
    assert query('type', 'legacy')['status'] == 'unsupported'
    assert query('stream', 'legacy')['items'][0]['name'] == '#-'
    call('query_document_layout', 'invalid_layout_selector', document='demo', category='section',
         dotnet_name='Point', **session)
    for name in invalid:
        call('query_document_layout', 'invalid_document_layout', document=name, category='dotnet_method',
             limit=1, **session)
    for doc in ('demo', 'wide'):
        streams = query('stream', doc)['items']
        assert [s['name'] for s in streams] == ['#~', '#Strings', '#Blob']
        assert all(s['metadata_offset'] == 768 and s['runtime_version'] == 'v4.0.30319' for s in streams)
        ref, = query('reference', doc, dotnet_name='Point')['items']
        assert ref['scope_token'] == 1 and ref['token'] == 0x01000001
        point, = query('type', doc, dotnet_name='Point')['items']
        assert point['namespace'] == 'Demo' and point['token'] == 0x02000002
        assert (point['fields'], point['methods']) == (1, 3)
        field, = query('field', doc)['items']
        assert field['name'] == 'x' and field['declaring_token'] == point['token']
        assert field['signature_offset'] == streams[-1]['offset'] + 2 and field['signature_size'] == 2
        methods = query('method', doc, dotnet_name='Point')['items']
        assert [m['body'] for m in methods] == ['tiny_il', 'fat_il', 'absent']
        assert [m['il_offset'] for m in methods[:2]] == [0x251, 0x26c]
        assert all(not m['has_this'] and not m['parameters'] for m in methods[:2])
        assert methods[2]['has_this'] and methods[2]['parameters'] == 2 and methods[2]['generic_parameters'] == 1
        assert all(m['declaring_type'] == 'Point' for m in methods)
        assert [m['signature_size'] for m in methods] == [3, 3, 6]
        assert query('method', doc, dotnet_name='point')['status'] == 'no_match'
    partial = query('method', 'body')
    assert partial['status'] == 'partial' and partial['items'][1]['body'] == 'invalid'
    first = query('method', 'many', limit=19)
    rest = query('method', 'many', offset=first['next_offset'], limit=50)
    record = call('query_document_layout', document='many', category='dotnet_method',
                  limit=60, token_budget=1024, **session)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert first['items'] + rest['items'] == json.loads(''.join(chunks))['result']['items']
    if '--dotnet' in sys.argv:
        # Local System.Collections.dll; inspect its bytes, never load the framework.
        matches = query('type', 'framework', dotnet_name='SortedSet`1')
        assert any(t['namespace'] == 'System.Collections.Generic' for t in matches['items']), matches
        methods = query('method', 'framework', dotnet_name='SortedSet`1', limit=100)
        assert any(m['name'] == 'Add' and m.get('il_size') and m['has_this'] and m['parameters'] == 1 for m in methods['items']), methods['status']
        assert any(f['name'] == 'count' for f in query('field', 'framework', dotnet_name='SortedSet`1')['items'])
