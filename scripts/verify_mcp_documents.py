#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise the public MCP protocol using a self-contained, synthetic two-DEX APK."""
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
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


def exercise(proc, root):
    def rpc(method, params):
        req = {'jsonrpc': '2.0', 'method': method, 'id': 1, 'params': params}
        proc.stdin.write(json.dumps(req) + '\n')
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())['result']

    session = {}

    def call(name, fail=False, **args):
        reply = rpc('tools/call', {'name': name, 'arguments': dict(session, **args)})
        assert bool(reply.get('isError')) == fail, reply
        if not fail:
            result = json.loads(reply['content'][0]['text'])
            if session:
                assert result['static_analysis'] and not result['source_bytes_modified']
                assert result['target_sha256'] == digest
                return result['result']
            return result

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
        out.writestr('bad.dex', b'dex\n035\0')
        broken = bytearray(dex('Broken'))
        struct.pack_into('<I', broken, 96, 0xffffffff)
        out.writestr('partial.dex', broken)
        out.writestr('res/data', '委托'.encode() + b'\0' + '委托'.encode('utf-16le'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    page = call('list_documents', document='classes', limit=1, fields=['document'])
    assert page['items'] == [{'document': 'classes.dex'}] and page['next_offset'] == 1
    page = call('list_documents', document='classes', offset=1)
    assert page['total'] == 2 and page['next_offset'] is None
    assert page['items'][0]['document'] == 'classes2.dex'
    query = {'class': 'demo.Two'}
    assert call('inspect_dex_class', **query)['total'] == 0
    query['document'] = 'classes2.dex'
    page = call('inspect_dex_class', **query)
    assert page['items'] == [{'class': 'Ldemo/Two;', 'offset': 180, 'methods': 1, 'fields': 1}], page
    assert call('inspect_dex_class', method='lookup', **query)['total'] == 1
    assert call('inspect_dex_class', field='value', **query)['total'] == 1
    assert call('inspect_dex_class', method='value', **query)['total'] == 0
    call('inspect_dex_class', fail=True, field='value', method='lookup', **query)
    for bad in ['missing.dex', 'bad.dex', 'partial.dex', '../classes2.dex']:
        call('inspect_dex_class', fail=True, **{'class': '*', 'document': bad})
    hits = call('search_binary', kind='document', document='res/data', pattern='委托')
    assert hits['items'] == [{'offset': 0, 'encoding': 'utf8'}, {'offset': 7, 'encoding': 'utf16le'}]
    query = dict(kind='document', document='res/data', patterns=['委托', 'not found', '托'])
    batch = call('search_binary', **query, limit=1, context=1)['groups']
    assert [group['total'] for group in batch] == [2, 0, 2]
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
    target = root / 'single.dex'
    target.write_bytes(dex('One'))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    session['analysis_id'] = call('open_target', path=str(target))['analysis_id']
    assert call('inspect_dex_class', **{'class': 'One'})['total'] == 1
    session.clear()
    call('close_target')


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else 'rz-mcp'
    with tempfile.TemporaryDirectory() as folder:
        with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as worker:
            exercise(worker, pathlib.Path(folder))
            worker.stdin.close()
            assert worker.wait(timeout=30) == 0
    print('rz-mcp document regression passed')
