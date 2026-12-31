#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise the public MCP protocol using a self-contained, synthetic two-DEX APK."""
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import warnings
import zipfile
import zlib


def dex(class_name):
    """One abstract class with one int field and one abstract method; no code."""
    names = ['I', 'Ldemo/' + class_name + ';', 'Ljava/lang/Object;', 'V', 'lookup', 'value']
    strings = bytearray()
    offsets = []
    data_offset = 112 + 24 + 16 + 12 + 8 + 8 + 32
    for name in names:
        offsets.append(data_offset + len(strings))
        strings += bytes([len(name)]) + name.encode() + b'\0'
    classes = data_offset + len(strings)
    data = strings + bytes([0, 1, 0, 1, 0, 1, 0, 0x81, 8, 0])
    data += bytes(-len(data) % 4)
    map_offset = data_offset + len(data)
    tables = [(1, 6, 112), (2, 4, 136), (3, 1, 152), (4, 1, 164), (5, 1, 172), (6, 1, 180)]
    entries = [(0, 1, 0)] + tables + [(0x2002, 6, data_offset), (0x2000, 1, classes),
                                     (0x1000, 1, map_offset)]
    data += struct.pack('<I', len(entries))
    for kind, count, offset in entries:
        data += struct.pack('<HHII', kind, 0, count, offset)
    header = [data_offset + len(data), 112, 0x12345678, 0, 0, map_offset]
    for _, count, offset in tables:
        header.extend([count, offset])
    header.extend([len(data), data_offset])
    body = struct.pack('<20I', *header) + struct.pack('<6I', *offsets)
    body += struct.pack('<4I3I', 0, 1, 2, 3, 3, 3, 0)
    body += struct.pack('<HHIHHI', 1, 0, 5, 1, 0, 4)
    body += struct.pack('<8I', 1, 0x401, 2, 0, 0xffffffff, 0, classes, 0) + data
    body = hashlib.sha1(body).digest() + body
    return b'dex\n035\0' + struct.pack('<I', zlib.adler32(body)) + body


def overloaded(native=False):
    """Two methods with the same name and distinct parameter lists."""
    names = ['I', 'Ldemo/Over;', 'Ljava/lang/Object;', 'V', 'VI', 'lookup']
    tables = [(1, 6, 112), (2, 4, 136), (3, 2, 152), (4, 0, 0), (5, 2, 176), (6, 1, 192)]
    data_offset = 224
    data = bytearray(struct.pack('<IHH', 1, 0, 0))
    offsets = []
    for name in names:
        offsets.append(data_offset + len(data))
        data += bytes([len(name)]) + name.encode() + b'\0'
    classes = data_offset + len(data)
    flag = 2 if native else 8
    data += bytes([0, 0, 0, 2, 0, 0x81, flag, 0, 1, 0x81, flag, 0])
    data += bytes(-len(data) % 4)
    map_offset = data_offset + len(data)
    entries = [(0, 1, 0)] + [t for t in tables if t[1]]
    entries += [(0x1001, 1, data_offset), (0x2002, 6, offsets[0]),
                (0x2000, 1, classes), (0x1000, 1, map_offset)]
    data += struct.pack('<I', len(entries))
    for entry in entries:
        data += struct.pack('<HHII', entry[0], 0, entry[1], entry[2])
    header = [data_offset + len(data), 112, 0x12345678, 0, 0, map_offset]
    for _, count, offset in tables:
        header.extend([count, offset])
    header.extend([len(data), data_offset])
    body = struct.pack('<20I', *header) + struct.pack('<6I', *offsets)
    body += struct.pack('<4I6I', 0, 1, 2, 3, 3, 3, 0, 4, 3, data_offset)
    body += struct.pack('<HHIHHI', 1, 0, 5, 1, 1, 5)
    body += struct.pack('<8I', 1, 1 if native else 0x401, 2, 0, 0xffffffff, 0, classes, 0) + data
    body = hashlib.sha1(body).digest() + body
    return b'dex\n035\0' + struct.pack('<I', zlib.adler32(body)) + body


def caller(code):
    """One code item with refs to two external classes and one missing method."""
    names = ['I', 'Ldemo/Caller;', 'Ldemo/Over;', 'Ldemo/Two;', 'Ljava/lang/Object;',
             'V', 'VI', 'caller', 'literal', 'lookup', 'missing', 'value']
    tables = [(1, 12, 112), (2, 6, 160), (3, 2, 184), (4, 1, 208), (5, 3, 216), (6, 1, 240)]
    data_offset = 272
    data = bytearray(struct.pack('<IHH', 1, 0, 0))
    offsets = []
    for name in names:
        offsets.append(data_offset + len(data))
        data += bytes([len(name)]) + name.encode() + b'\0'
    data += bytes(-len(data) % 4)
    code_offset = data_offset + len(data)
    data += struct.pack('<4H2I', 1, 0, 1, 0, 0, len(code) // 2) + code
    classes = data_offset + len(data)
    data += bytes([0, 0, 1, 0, 0, 9, (code_offset & 127) | 128, code_offset >> 7])
    data += bytes(-len(data) % 4)
    map_offset = data_offset + len(data)
    entries = [(0, 1, 0)] + tables + [(0x1001, 1, data_offset), (0x2002, 12, offsets[0]),
                                       (0x2001, 1, code_offset), (0x2000, 1, classes),
                                       (0x1000, 1, map_offset)]
    data += struct.pack('<I', len(entries))
    for kind, count, offset in entries:
        data += struct.pack('<HHII', kind, 0, count, offset)
    header = [data_offset + len(data), 112, 0x12345678, 0, 0, map_offset]
    for _, count, offset in tables:
        header.extend([count, offset])
    header.extend([len(data), data_offset])
    body = struct.pack('<20I', *header) + struct.pack('<12I', *offsets)
    body += struct.pack('<6I6I', 0, 1, 2, 3, 4, 5, 5, 5, 0, 6, 5, data_offset)
    body += struct.pack('<HHI', 3, 0, 11)
    body += struct.pack('<HHIHHIHHI', 1, 0, 7, 2, 1, 9, 3, 0, 10)
    body += struct.pack('<8I', 1, 1, 4, 0, 0xffffffff, 0, classes, 0) + data
    body = hashlib.sha1(body).digest() + body
    return b'dex\n035\0' + struct.pack('<I', zlib.adler32(body)) + body, code_offset + 16


def manifest(utf8):
    strings = bytearray()
    indices = []
    for value in ('manifest', 'package', 'demo.app'):
        indices.append(len(strings))
        if utf8:
            strings += bytes([len(value)] * 2) + value.encode() + b'\0'
        else:
            strings += struct.pack('<H', len(value)) + value.encode('utf-16le') + bytes(2)
    strings += bytes(-len(strings) % 4)
    chunks = struct.pack('<HHI5I', 1, 28, 40 + len(strings), 3, 0, 256 if utf8 else 0, 40, 0)
    chunks += struct.pack('<3I', *indices) + strings
    none = 0xffffffff
    chunks += struct.pack('<HHI4I6H', 0x102, 16, 56, 1, none, none, 0, 20, 20, 1, 0, 0, 0)
    chunks += struct.pack('<IIIHBBI', none, 1, 2, 8, 0, 3, 2)
    chunks += struct.pack('<HHI4I', 0x103, 16, 24, 1, none, none, 0)
    return struct.pack('<HHI', 3, 8, 8 + len(chunks)) + chunks


def shared_object(symbol):
    """Minimal little-endian ELF with defined dynamic symbols, never loaded."""
    data = bytearray(0x400 + 5 * 64)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 3, 62, 1, 0, 64, 0x400, 0, 64, 56, 1, 64, 5, 4)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, len(data), len(data), 4096)
    names = b'\0.text\0.dynstr\0.dynsym\0.shstrtab\0'
    strings = b'\0'
    for i, name in enumerate([symbol, 'lookup', 'Java_other_Over_lookup'], 1):
        struct.pack_into('<IBBHQQ', data, 0x240 + 24 * i, len(strings), 18, 0, 1, 0x100 + i * 4, 1)
        strings += name.encode() + b'\0'
    data[0x140:0x140 + len(strings)] = strings
    data[0x340:0x340 + len(names)] = names
    for i, section in enumerate([
            (1, 1, 6, 0x100, 0x100, 16, 0, 0, 4, 0),
            (7, 3, 2, 0x140, 0x140, len(strings), 0, 0, 1, 0),
            (15, 11, 2, 0x240, 0x240, 96, 2, 1, 8, 24),
            (23, 3, 0, 0, 0x340, len(names), 0, 0, 1, 0)], 1):
        struct.pack_into('<IIQQQQIIQQ', data, 0x400 + 64 * i, *section)
    return data


def compiled_apk(root, tools, platform):
    """Build an inert unsigned multidex APK. No device, signing key, network or sample execution."""
    root.mkdir()
    (root / 'Source.java').write_text("""
package demo.local;
public final class Source {
    public static int read(Model model) { return model.lookup(model.value); }
""" + ''.join('    public static native void probe%03d%s();\n' % (i, 'x' * 800) for i in range(500)) + """
}
""")
    (root / 'Model.java').write_text("""
package demo.local;
public final class Model {
    public int value;
    public String[] labels;
    public int lookup(int x) { return x + 1; }
    public int lookup() { return value; }
}
""")
    (root / 'AndroidManifest.xml').write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="demo.local">'
        '<application android:label="@string/title"/></manifest>')
    values = root / 'res' / 'values'
    values.mkdir(parents=True)
    (values / 'strings.xml').write_text('<resources><string name="title">Local fixture</string></resources>')
    assets = root / 'assets'
    assets.mkdir()
    (assets / 'note.txt').write_bytes(b'local fixture')
    aapt = str(tools / 'aapt2')
    subprocess.run([aapt, 'compile', '--dir', 'res', '-o', 'resources.zip'], cwd=str(root), check=True)
    subprocess.run([aapt, 'link', '-I', str(platform), '--manifest', 'AndroidManifest.xml', '--min-sdk-version',
                    '23', '-A', 'assets', '-o', 'sample.apk', 'resources.zip'], cwd=str(root), check=True)
    subprocess.run(['javac', '--release', '11', '-proc:none', '-d', '.', 'Source.java', 'Model.java'],
                   cwd=str(root), check=True)
    target = root / 'sample.apk'
    with zipfile.ZipFile(str(target), 'a', zipfile.ZIP_DEFLATED) as out:
        for name, member in [('Source', 'classes.dex'), ('Model', 'classes2.dex')]:
            (root / name).mkdir()
            subprocess.run([str(tools / 'd8'), '--lib', str(platform), '--min-api', '23', '--output', name,
                            'demo/local/' + name + '.class'], cwd=str(root), check=True)
            out.write(str(root / name / 'classes.dex'), member)
    return target


def exercise(proc, root):
    def rpc(method, params):
        req = {'jsonrpc': '2.0', 'method': method, 'id': 1, 'params': params}
        proc.stdin.write(json.dumps(req) + '\n')
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())['result']

    session = {}

    def call(name, fail=False, record=False, **args):
        reply = rpc('tools/call', {'name': name, 'arguments': dict(session, **args)})
        assert bool(reply.get('isError')) == fail, reply
        if not fail:
            result = json.loads(reply['content'][0]['text'])
            assert result == reply['structuredContent']
            if session:
                assert result['subject']['target_id'] == digest
                if record:
                    return result
                result = result['normalized_result']
                assert result['static_analysis'] and not result['source_bytes_modified']
                assert result['target_sha256'] == digest
                return result['result']
            return result

    def findings(record):
        assert not session
        view = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings', token_budget=1024)
        claims = {}
        while True:
            assert view['offset'] == len(claims)
            for row in view['items']:
                assert row['path'] not in claims
                claims[row['path']] = row
            if view['delivery']['complete']:
                return claims
            more = view['delivery']['next']
            view = call(more['tool'], **more['arguments'])

    schemas = {t['name']: t['inputSchema'] for t in rpc('tools/list', {})['tools']}
    assert 'class' in schemas['inspect_dex_class']['required']
    for tool in ['inspect_dex_class', 'list_documents', 'search_binary']:
        keys = schemas[tool]['properties']
        assert {'document', 'limit', 'offset', 'fields'} <= set(keys)
        assert keys['limit']['type'] == 'integer'
    target = root / 'sample.apk'
    with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_DEFLATED) as out:
        out.writestr('classes.dex', dex('One'))
        out.writestr('classes2.dex', dex('Two'))
        out.writestr('over.dex', overloaded())
        with warnings.catch_warnings():
            warnings.filterwarnings('ignore', message='Duplicate name:.*')
            out.writestr('same', b'first')
            out.writestr('same', b'second')
        out.writestr('bad.dex', b'dex\n035\0')
        broken = bytearray(dex('Broken'))
        struct.pack_into('<I', broken, 96, 0xffffffff)
        out.writestr('partial.dex', broken)
        for name, offset, value in [('wrong-owner', 164, 2), ('bad-type', 166, 99), ('wrong-method', 172, 2)]:
            damaged = bytearray(dex('Broken'))
            struct.pack_into('<H', damaged, offset, value)
            damaged[12:32] = hashlib.sha1(damaged[32:]).digest()
            struct.pack_into('<I', damaged, 8, zlib.adler32(damaged[12:]))
            out.writestr(name + '.dex', damaged)
        out.writestr('res/data', '委托'.encode() + b'\0' + '委托'.encode('utf-16le'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    page = call('list_documents', document='classes', limit=1, fields=['document'])
    assert page['items'] == [{'document': 'classes.dex'}] and page['next_offset'] == 1
    page = call('list_documents', document='classes', offset=1)
    assert page['total'] == 2 and page['next_offset'] is None
    assert page['items'][0]['document'] == 'classes2.dex'
    second_id = page['items'][0]['document_id']
    call('inspect_dex_class', fail=True, document_id=second_id.replace(':document:', ':address:'),
         **{'class': '*'})
    call('resolve_address', fail=True, address=second_id)
    assert call('inspect_dex_class', document_id=second_id, method='lookup',
                prototype='()V', **{'class': 'demo.Two'})['total'] == 1
    args = {'class': 'demo.Over', 'method': 'lookup', 'document': 'over.dex'}
    overloads = call('inspect_dex_class', **args)['items']
    assert [r['prototype'] for r in overloads] == ['()V', '(I)V']
    assert call('inspect_dex_class', prototype='(I)V', **args)['items'] == overloads[1:]
    assert call('inspect_dex_class', prototype='(J)V', **args)['total'] == 0
    call('inspect_dex_class', fail=True, document_id=second_id, **args)
    call('search_binary', fail=True, kind='document', document='same', pattern='first')
    duplicates = call('list_documents', document='same')['items']
    assert len({r['document_id'] for r in duplicates}) == 2
    assert [call('search_binary', kind='document', document_id=r['document_id'],
                 pattern='first')['total'] for r in duplicates] == [1, 0]
    query = {'class': 'demo.Two'}
    assert call('inspect_dex_class', **query)['total'] == 0
    query['document'] = 'classes2.dex'
    page = call('inspect_dex_class', **query)
    assert page['items'] == [{'class': 'Ldemo/Two;', 'offset': 180, 'methods': 1, 'fields': 1}], page
    assert call('inspect_dex_class', method='lookup', **query)['total'] == 1
    declaration = call('inspect_dex_class', field='value', record=True, **query)
    payload = declaration['normalized_result']
    assert payload['document_id'] == second_id and payload['container'] == 'zip'
    assert payload['document_size'] == len(dex('Two')) and payload['document_count'] == 11
    assert payload['result']['total'] == 1
    field, = payload['result']['items']
    assert field['field_type'] == 'I' and field['access_flags'] == 1 and field['index'] == 0
    assert call('inspect_dex_class', field='value', fields=['field_type'], **query)['items'] == [{'field_type': 'I'}]
    for bad in ('wrong-owner.dex', 'bad-type.dex'):
        call('inspect_dex_class', fail=True, field='value', document=bad, **{'class': '*'})
    call('inspect_dex_class', fail=True, method='lookup', document='wrong-method.dex', **{'class': '*'})
    method, = call('inspect_dex_class', method='lookup', **query)['items']
    assert method['prototype'] == '()V' and method['access_flags'] == 0x401 and 'code_offset' not in method
    assert call('inspect_dex_class', method='value', **query)['total'] == 0
    call('inspect_dex_class', fail=True, field='value', method='lookup', **query)
    for bad in ['missing.dex', 'bad.dex', 'partial.dex', '../classes2.dex']:
        call('inspect_dex_class', fail=True, **{'class': '*', 'document': bad})
    hits = call('search_binary', kind='document', document='res/data', pattern='委托')
    assert hits['items'] == [{'offset': 0, 'encoding': 'utf8'}, {'offset': 7, 'encoding': 'utf16le'}]
    query = dict(kind='document', document='res/data', patterns=['委托', 'not found', '托'])
    batch = call('search_binary', **query, limit=1, context=1)['groups']
    assert [group['total'] for group in batch] == [2, 0, 2]
    assert [group['status'] for group in batch] == ['ok', 'no_match', 'ok']
    assert call('search_binary', kind='document', document='res/data', patterns=['nothing'])['status'] == 'no_match'
    assert batch[0]['next_offset'] == 1 and batch[1]['items'] == []
    hit = batch[0]['items'][0]
    assert hit['context_offset'] == 0 and hit['context_hex'] == '委托'.encode().hex() + '00'
    page = call('search_binary', **query, offset=1, fields=['offset'])['groups']
    assert page[0]['items'] == [{'offset': 7}] and page[0]['next_offset'] is None
    assert page[2]['items'] == [{'offset': 9}]
    call('search_binary', fail=True, kind='document', patterns=['委托'])
    for bad in ['', 'x' * 129]:
        call('search_binary', fail=True, kind='document', document='res/data', patterns=['ok', bad])
    assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
    target.rename(root / 'previous.apk')
    target.write_bytes(b'PK\x03\x04')
    call('list_documents', fail=True)
    call('search_binary', fail=True, **query)
    session.clear()
    call('close_target')
    claims = call('inspect_analysis_view', evidence_id=declaration['evidence_id'], view='findings')['items']
    assert claims[-1]['document_id'] == second_id and claims[-1]['basis'] == 'observed'
    assert claims[-1]['offset'] == field['offset'] and claims[-1]['space'] == 'document_offset'
    assert claims[-2]['basis'] == 'derived' and claims[-2]['total'] == 1

    # Directory byte cutoffs must preserve order even with long implicit parent names.
    target = root / 'long.zip'
    parent = 'z' * 900 + '/'
    names = [parent + str(n) for n in range(500)]
    with zipfile.ZipFile(str(target), 'w') as out:
        for name in names:
            out.writestr(name, b'')
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    key = session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    restored = []
    while True:
        record = call('list_documents', record=True, offset=len(restored), limit=500, detail='complete')
        payload = record['normalized_result']
        assert payload['container'] == 'zip' and payload['document_count'] == 500
        assert record['result_bytes'] <= 512 * 1024
        page = payload['result']
        assert page['total'] == 500 and page['status'] == 'ok'
        for row in page['items']:
            assert row['document_id'] == key + ':document:' + str(len(restored))
            assert row['parent_path'] == parent and row['parent_status'] == 'implicit'
            restored.append(row['document'])
        if page['next_offset'] is None:
            assert 'reason' not in page
            break
        assert page['reason'] == 'page_byte_limit' and page['next_offset'] == len(restored) > page['offset']
    assert restored == names and page['offset'] > 0
    saved = call('list_documents', record=True, limit=3, token_budget=1024, detail='complete')
    assert saved['omitted'] == ['normalized_result']
    projected = call('list_documents', fields=['size'], limit=500)
    assert projected['items'] == [{'size': 0}] * 500 and projected['next_offset'] is None
    assert call('list_documents', offset=500)['status'] == 'ok'
    assert call('list_documents', document='absent')['status'] == 'no_match'
    session.clear()
    call('close_target')
    chunks = []
    while not saved['delivery']['complete']:
        follow = saved['delivery']['next']
        assert follow['tool'] == 'inspect_analysis_view' and follow['arguments']['token_budget'] == 1024
        saved = call(follow['tool'], **follow['arguments'])
        chunks.append(saved['json_chunk'])
        assert len(json.dumps(chunks[-1]).encode()) <= 1024
    assert len(chunks) > 1
    assert [row['document'] for row in json.loads(''.join(chunks))['result']['items']] == names[:3]
    claims = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings', limit=3)['items']
    assert claims[-1]['document_id'] == page['items'][0]['document_id']
    assert claims[-1]['match_index'] == page['offset'] and claims[-1]['basis'] == 'observed'

    # Damaged stored bytes leave the directory readable but invalidate member-level evidence.
    target = root / 'bad-crc.zip'
    content = dex('Crc')
    with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_STORED) as out:
        out.writestr('classes.dex', content)
        out.writestr('empty', b'')
        out.writestr('compressed', b'page', compress_type=zipfile.ZIP_DEFLATED)
    image = target.read_bytes()
    assert image.count(content) == 1
    target.write_bytes(image.replace(content, content[:12] + bytes([content[12] ^ 1]) + content[13:]))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    members = call('list_documents')['items']
    call('search_binary', fail=True, kind='document', document_id=members[0]['document_id'], pattern='absent')
    call('inspect_dex_class', fail=True, **{'class': '*'})
    assert call('list_documents')['items'] == members
    assert call('search_binary', kind='document', document='empty', pattern='page')['status'] == 'no_match'
    assert call('search_binary', kind='document', document='compressed', pattern='page')['total'] == 1
    session.clear()
    call('close_target')

    target = root / 'single.dex'
    target.write_bytes(dex('One'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    call('inspect_dex_class', fail=True, document_id=second_id, **{'class': 'One'})
    assert call('inspect_dex_class', **{'class': 'One'})['total'] == 1
    session.clear()
    call('close_target')

    # The array payload contains invoke-shaped bytes; it must not produce an extra edge.
    source, site = caller(bytes.fromhex('1a000800 1c000200 60000000 711001000000 '
                                        '770002000000 0e00 0000 0003010006000000 711001000000'))
    target = root / 'refs.apk'
    with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_DEFLATED) as out:
        out.writestr('classes.dex', source)
        out.writestr('classes2.dex', overloaded())
        out.writestr('classes3.dex', dex('Two'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    docs = call('list_documents')['items']
    declared, = call('inspect_dex_class', document_id=docs[0]['document_id'], method='caller',
                     **{'class': 'demo.Caller'})['items']
    assert declared['code_offset'] == site and declared['prototype'] == '()V'
    ref = 'query_cross_document_references'
    query = dict(document_id=docs[0]['document_id'], method='caller', prototype='()V')
    report = call(ref, record=True, **query)
    result = report['normalized_result']['result']
    assert result['status'] == 'partial' and report['normalized_result']['partial']
    assert result['instruction_steps'] == 8 and result['declarations_checked'] >= 3
    assert result['dex_scanned'] == 3 and not result['dex_omitted'], result
    rows = result['items']
    assert [r['site'] - site for r in rows] == [0, 4, 8, 12, 18], rows
    assert [r['kind'] for r in rows] == ['string', 'type', 'field', 'method', 'method']
    assert rows[0]['symbol'] == 'literal' and rows[0]['status'] == 'literal'
    assert rows[1]['symbol'] == 'Ldemo/Over;'
    assert rows[2]['symbol'] == 'Ldemo/Two;->value I'
    assert rows[2]['matches'][0]['document_id'] == docs[2]['document_id']
    assert rows[3]['symbol'] == 'Ldemo/Over;->lookup(I)V'
    assert rows[3]['caller'] == 'Ldemo/Caller;->caller()V'
    assert rows[3]['pool_index'] == 1 and rows[3]['pool_offset'] == 224
    assert rows[3]['status'] == 'declared' and rows[3]['match_count'] == 1
    match, = rows[3]['matches']
    assert match['index'] == 1 and match['document_id'] == docs[1]['document_id']
    assert match['cross_document']
    assert rows[4]['status'] == 'unresolved' and not rows[4]['matches']
    absent = call(ref, **dict(query, prototype='(I)V'))
    assert absent['total'] == 0 and absent['status'] == 'no_match'
    assert call(ref, offset=2**32 + 1, **query)['items'] == []
    assert call(ref, **dict(query, **{'class': 'Ldemo/Caller;'}))['items'] == rows
    assert rows[3]['opcode_byte'] == 0x71 and match['document_size'] == docs[1]['size']
    first = call(ref, reference_kind='method', limit=1, **query)
    second = call(ref, reference_kind='method', offset=first['next_offset'], **query)
    assert first['items'] + second['items'] == rows[3:]
    assert first['status'] == 'ok' and second['status'] == 'partial'
    session.clear()
    call('close_target')
    claims = findings(report)
    src = claims['.result.items[3].site']
    assert src['offset'] == site + 12 and src['basis'] == 'observed' and src['document_id'] == docs[0]['document_id']
    assert claims['.result.items[3]']['offset'] == rows[3]['pool_offset']
    assert claims['.result.items[4]']['basis'] == 'unknown'
    dst = claims['.result.items[3].matches[0]']
    assert dst['source_document_id'] == src['document_id'] and dst['document_id'] == match['document_id']
    assert dst['space'] == 'document_offset' and dst['offset'] == match['declaration_offset']
    with zipfile.ZipFile(str(target), 'a') as out:
        out.writestr('duplicate.dex', overloaded())
        out.writestr('broken.dex', b'dex')
        out.writestr('truncated.dex', caller(bytes.fromhex('7100'))[0])
        out.writestr('invalid.dex', caller(bytes.fromhex('7100ffff0000'))[0])
        out.writestr('unsupported.dex', caller(bytes.fromhex('fc0000000000'))[0])
        out.writestr('steps.dex', caller(bytes(4000000) + bytes.fromhex('711001000000'))[0])
        bad_native = bytearray(overloaded(native=True))
        struct.pack_into('<H', bad_native, 176, 2)
        out.writestr('bad-native.bin', bad_native)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    call(ref, fail=True, **query)
    batch = call(ref, document='classes.dex', reference_kind='method')
    assert batch['dex_omitted'] == 1
    ambiguous = batch['items'][0]
    assert ambiguous['status'] == 'ambiguous' and ambiguous['match_count'] == 2
    assert len({m['document_id'] for m in ambiguous['matches']}) == 2
    truncated = call(ref, document='truncated.dex')
    assert truncated['invalid'] == 1 and truncated['status'] == 'partial' and not truncated['items']
    invalid = call(ref, document='invalid.dex')
    assert invalid['status'] == 'partial' and invalid['items'][0]['status'] == 'invalid_pool_entry'
    unsupported = call(ref, document='unsupported.dex')
    assert unsupported['unsupported'] == 1 and unsupported['status'] == 'partial'
    exhausted = call(ref, document='steps.dex', reference_kind='method', limit=1)
    assert exhausted['instruction_steps'] == 2000000 and exhausted['truncated']
    assert exhausted['status'] == 'partial' and not exhausted['items']
    assert exhausted['scan_stop'] == 'instruction_limit' and exhausted['next_offset'] is None
    broken = call(ref, document='bad-native.bin', reference_kind='jni', prototype='()V')
    assert broken['status'] == 'partial' and broken['invalid'] == 1 and not broken['items']
    session.clear()
    call('close_target')

    # Short byte-limited pages retain exact ordinals even with more matches than the display cap.
    target = root / 'repeated.apk'
    source, site = caller(bytes.fromhex('711001000000') * 500 + bytes.fromhex('0e00'))
    with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_DEFLATED) as out:
        out.writestr('classes.dex', source)
        for i in range(9):
            out.writestr('copy%d.dex' % i, overloaded())
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    sites = []
    while len(sites) < 500:
        record = call(ref, document='classes.dex', reference_kind='method', offset=len(sites),
                      limit=500, detail='complete', record=True)
        page = record['normalized_result']['result']
        assert page['status'] == 'partial' and page['instruction_steps'] == 501
        assert record['result_bytes'] <= 512 * 1024 and page['total'] == 500 and page['items']
        assert sites or page['reason'] == 'page_byte_limit'
        for row in page['items']:
            assert row['matches_truncated'] and row['match_count'] == 9 and len(row['matches']) == 8
            sites.append(row['site'])
        assert page['next_offset'] == (len(sites) if len(sites) < 500 else None)
    assert sites == list(range(site, site + 3000, 6)) and 'reason' not in page
    session.clear()
    call('close_target')


    # A package is an observation about a unique, readable root, even on non-manifest pages.
    xml = manifest(True)
    bad_length = bytearray(xml)
    bad_length[xml.index(b'demo.app') - 2] += 1
    wrong_end = xml[:-4] + struct.pack('<I', 1)
    unclosed = bytearray(xml[:-24])
    struct.pack_into('<I', unclosed, 4, len(unclosed))
    duplicate = bytearray(xml[:-24] + xml[-44:])
    struct.pack_into('<I', duplicate, 4, len(duplicate))
    struct.pack_into('<I', duplicate, len(xml) - 80 + 4, 76)
    struct.pack_into('<H', duplicate, len(xml) - 80 + 28, 2)
    for i, manifests in enumerate(([xml], [xml, manifest(False)], [bad_length], [wrong_end], [unclosed],
                                   [duplicate], [bytes(2 * 1024 * 1024 + 1)], [])):
        target = root / ('manifest-%d.apk' % i)
        with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_DEFLATED) as out:
            out.writestr('assets/', b'')
            out.writestr('assets/note.txt', b'example')
            with warnings.catch_warnings():
                warnings.filterwarnings('ignore', message='Duplicate name:.*')
                for blob in manifests:
                    out.writestr('AndroidManifest.xml', blob)
            out.writestr('classes.dex', dex('One'))
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        key = session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
        if not manifests:
            call('inspect_android_app', fail=True)
        else:
            first = call('inspect_android_app', record=True, limit=1)
            result = first['normalized_result']['result']
            assert result['total'] == len(manifests) + 2 and result['manifest_count'] == len(manifests)
            assert result['items'][0]['role'] == 'asset' and result['next_offset'] == 1
            assert result['status'] == first['status'] == ('ok' if not i else 'partial')
            root_info = result['manifest']
            page = call('inspect_android_app', offset=result['next_offset'])
            assert page['manifest'] == root_info and page['next_offset'] is None
            assert page['items'][-1]['role'] == 'dex'
            past = call('inspect_android_app', offset=2**32 + 1)
            assert past['manifest'] == root_info and past['items'] == [] and past['offset'] == 2**32 + 1
            if not i:
                assert root_info['package'] == 'demo.app' and root_info['attribute_offset'] == len(xml) - 44
                assert root_info['document_id'] == key + ':document:2'
            else:
                reason = ('duplicate_manifest' if len(manifests) > 1 else 'manifest_too_large'
                          if len(manifests[0]) > 2 * 1024 * 1024 else 'binary_manifest_package_unavailable')
                assert root_info['reason'] == reason and 'package' not in root_info
                assert all(row['reason'] == reason and 'package' not in row for row in page['items'][:-1])
                if len(manifests) > 1:
                    assert root_info == dict(status='ambiguous', reason=reason)
        session.clear()
        call('close_target')
        if manifests:
            view = call('inspect_analysis_view', evidence_id=first['evidence_id'], view='findings')
            claim, = [v for v in view['items'] if v['path'].startswith('.result.manifest')]
            if not i:
                assert claim['basis'] == 'observed' and claim['space'] == 'document_offset'
                assert claim['offset'] == len(xml) - 44 and claim['document_id'] == root_info['document_id']
            else:
                assert claim['basis'] == 'unknown' and claim['reason'] == reason
                assert claim['status'] == root_info['status'] and 'offset' not in claim

    target = root / 'manifest-crc.apk'
    with zipfile.ZipFile(str(target), 'w', zipfile.ZIP_STORED) as out:
        out.writestr('AndroidManifest.xml', xml)
        out.writestr('classes.dex', dex('One'))
    image = target.read_bytes()
    assert image.count(b'demo.app') == 1
    target.write_bytes(image.replace(b'demo.app', b'other.id'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    summary = call('inspect_android_app', offset=1)
    assert summary['status'] == 'partial' and summary['manifest']['reason'] == 'manifest_read_failed'
    assert 'package' not in summary['manifest'] and summary['items'][0]['role'] == 'dex'
    session.clear()
    call('close_target')

    target = root / 'many-assets.apk'
    assets = ['assets/' + 'x' * 1000 + str(i) for i in range(500)]
    with zipfile.ZipFile(str(target), 'w') as out:
        for name in assets:
            out.writestr(name, b'')
        out.writestr('AndroidManifest.xml', xml)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    key = session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    observed = []
    while True:
        record = call('inspect_android_app', record=True, offset=len(observed), limit=500, detail='complete')
        data = record['normalized_result']['result']
        assert record['result_bytes'] <= 512 * 1024 and data['total'] == 501
        assert data['manifest']['document_id'] == key + ':document:500'
        observed.extend(row['document'] for row in data['items'])
        if data['next_offset'] is None:
            break
        assert data['reason'] == 'page_byte_limit' and data['next_offset'] == len(observed) > data['offset']
    assert observed == assets + ['AndroidManifest.xml'] and 0 < data['offset'] < 500
    short = call('inspect_android_app', record=True, limit=3, detail='complete', token_budget=1024)
    assert short['omitted'] == ['normalized_result']
    session.clear()
    call('close_target')
    chunks = []
    while not short['delivery']['complete']:
        follow = short['delivery']['next']
        assert follow['tool'] == 'inspect_analysis_view' and follow['arguments']['token_budget'] == 1024
        short = call(follow['tool'], **follow['arguments'])
        assert short['offset'] == len(''.join(chunks).encode())
        chunks.append(short['json_chunk'])
        assert len(json.dumps(chunks[-1]).encode()) <= 1024
    recovered = json.loads(''.join(chunks))['result']
    assert recovered['manifest'] == data['manifest'] and recovered['next_offset'] == 3
    assert [row['document'] for row in recovered['items']] == assets[:3]

    for long_form in (True, False):
        target = root / 'native.apk'
        symbol = 'Java_demo_Over_lookup' + ('__I' if long_form else '')
        with zipfile.ZipFile(str(target), 'w') as out:
            out.writestr('AndroidManifest.xml', manifest(long_form))
            out.writestr('classes.dex', overloaded(native=True))
            out.writestr('lib/x86_64/libdemo.so', shared_object(symbol))
            out.writestr('lib/broken.so', b'bad')
            out.writestr('resources.arsc', bytes(8))
            out.writestr('res/layout/main.xml', bytes(4))
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
        app = call('inspect_android_app')
        docs = {row['document']: row for row in app['items']}
        assert len(docs) == 6 and docs['AndroidManifest.xml']['package'] == 'demo.app', app
        query = dict(document_id=docs['classes.dex']['document_id'], reference_kind='jni')
        report = call(ref, record=True, **query)
        result = report['normalized_result']['result']
        assert result['status'] == 'partial' and report['normalized_result']['partial']
        assert call(ref, offset=2**32, **query)['items'] == []
        assert result['libraries_scanned'] == result['libraries_skipped'] == 1, result
        entries = {row['prototype']: row for row in result['items']}
        assert entries['()V']['status'] == ('unresolved' if long_form else 'ambiguous'), result
        item = entries['(I)V']
        assert item['status'] == ('candidate' if long_form else 'ambiguous'), result
        assert item['candidate_count'] == 1 and item['candidates'][0]['symbol'] == symbol
        assert item['candidates'][0]['document_id'] == docs['lib/x86_64/libdemo.so']['document_id']
        assert call(ref, prototype='(I)V', **query)['items'] == [item]
        session.clear()
        call('close_target')
        claims = findings(report)
        index = result['items'].index(item)
        observed = claims['.result.items[%d].declaration_offset' % index]
        assert observed['offset'] == item['declaration_offset'] and observed['basis'] == 'observed'
        link = claims['.result.items[%d].candidates[0]' % index]
        assert link['basis'] == 'heuristic' and link['document_id'] == item['candidates'][0]['document_id']
        assert link['rule'] == ('jni_parameter_descriptor' if long_form else 'jni_short')
        assert link['elf_address'] == item['candidates'][0]['elf_address']


    assert ('--android-build-tools' in sys.argv) == ('--android-jar' in sys.argv)
    if '--android-build-tools' in sys.argv:
        tools = pathlib.Path(sys.argv[sys.argv.index('--android-build-tools') + 1]).resolve()
        platform = pathlib.Path(sys.argv[sys.argv.index('--android-jar') + 1]).resolve()
        target = compiled_apk(root / 'android', tools, platform)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
        members = {r['document']: r for r in call('list_documents')['items']}
        assert {'classes.dex', 'classes2.dex', 'assets/note.txt', 'AndroidManifest.xml', 'resources.arsc'} <= set(members)
        app = call('inspect_android_app')
        manifest_row, = [row for row in app['items'] if row['document'] == 'AndroidManifest.xml']
        assert manifest_row['package'] == app['manifest']['package'] == 'demo.local'
        assert manifest_row['document_id'] == app['manifest']['document_id']
        asset, = [row for row in app['items'] if row['role'] == 'asset']
        assert asset['document_id'] == members['assets/note.txt']['document_id']
        note = call('search_binary', kind='document', document_id=members['assets/note.txt']['document_id'],
                    pattern='fixture', context=6)
        assert note['items'] == [dict(offset=6, encoding='utf8', context_offset=0, context_hex=b'local fixture'.hex())]
        model = members['classes2.dex']['document_id']
        args = {'document_id': model, 'class': 'demo.local.Model'}
        for label, expected in [('value', 'I'), ('labels', '[Ljava/lang/String;')]:
            row, = call('inspect_dex_class', field=label, **args)['items']
            assert row['field_type'] == expected and row['access_flags'] == 1
        methods = call('inspect_dex_class', method='lookup', **args)
        assert {r['prototype'] for r in methods['items']} == {'(I)I', '()I'}
        selected, = call('inspect_dex_class', method='lookup', prototype='(I)I', **args)['items']
        assert selected['code_offset'] < members['classes2.dex']['size']
        result = call(ref, document_id=members['classes.dex']['document_id'], method='read',
                      prototype='(Ldemo/local/Model;)I')
        assert result['dex_scanned'] == 2 and not result['dex_omitted']
        for symbol in ('Ldemo/local/Model;->value I', 'Ldemo/local/Model;->lookup(I)I'):
            edge, = [r for r in result['items'] if r.get('symbol') == symbol]
            match, = edge['matches']
            assert edge['status'] == 'declared' and match['cross_document'] and match['document_id'] == model
        names = []
        while len(names) < 500:
            report = call(ref, document='classes.dex', reference_kind='jni', offset=len(names),
                          limit=500, detail='complete', record=True)
            page = report['normalized_result']['result']
            assert report['result_bytes'] <= 512 * 1024 and page['total'] == 500 and page['items']
            assert names or page['reason'] == 'page_byte_limit'
            assert page['status'] == 'partial' and all(r['status'] == 'unresolved' for r in page['items'])
            names.extend(r['method'] for r in page['items'])
            assert page['next_offset'] == (len(names) if len(names) < 500 else None)
        assert sorted(names) == ['probe%03d%s' % (i, 'x' * 800) for i in range(500)]
        assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
        session.clear()
        call('close_target')
        print('Validated unsigned AAPT2/D8 multidex APK')


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else 'rz-mcp'
    with tempfile.TemporaryDirectory() as folder:
        with subprocess.Popen([binary], env=dict(os.environ, RZ_MCP_CATALOG='full'), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as worker:
            exercise(worker, pathlib.Path(folder))
            worker.stdin.close()
            assert worker.wait(timeout=30) == 0
    print('rz-mcp document regression passed')
