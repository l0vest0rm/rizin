# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Flutter manifest metadata only; no asset extraction or Dart execution."""
import base64
import json
from pathlib import Path
import struct
import sys
import warnings
import zipfile

from verify_mcp_asar import archive


def binary(rows):
    data = bytearray()

    def size(tag, n):
        data.append(tag)
        if n < 254:
            data.append(n)
        else:
            data.extend(struct.pack('<BH', 254, n))

    def label(s):
        raw = s.encode()
        size(7, len(raw))
        data.extend(raw)

    size(13, len(rows))
    for key, variants in rows:
        label(key)
        size(12, len(variants))
        for name, ratio in variants:
            size(13, 1 if ratio is None else 2)
            label('asset')
            label(name)
            if ratio is not None:
                label('dpr')
                data.append(6)
                data.extend(bytes(-len(data) % 8))
                data.extend(struct.pack('<d', ratio))
    return data


def verify(root, opened, layout, call, session):
    folder = 'assets/flutter_assets/'
    key = 'images/图.png'
    high = 'images/2.0x/图.png'
    data = binary([(key, [(key, None), (high, 2.0)]), ('other', [('missing', None)])])
    manifest = folder + 'AssetManifest.bin'
    path = root / 'flutter.zip'
    many = ['assets/%03d' % i for i in range(260)]
    invalid = [data[:-1], data + b'x', binary([('k', [('x', float('nan'))])]),
               binary([('k', [('x', -1)])]), b'\x0d\xff\xff', b'{"k":["\\u0000"]}',
               b'{"k":["x",null]}', b'{"k":[]}', b'{"k":["a"]}[]']
    with zipfile.ZipFile(str(path), 'w') as out:
        out.writestr(manifest, data)
        out.writestr(folder + 'AssetManifest.bin.json', json.dumps(base64.b64encode(data).decode()))
        out.writestr('unrecognized', b'plain text')
        long_assets = ['image/%03d' % i + 'a' * 960 for i in range(500)]
        out.writestr('long.json', json.dumps({'images': long_assets}))
        out.writestr('whitespace', b'\r\n {"k":["a"]}')
        out.writestr('AssetManifest.bin.json', b'"??=="')
        out.writestr(folder + 'AssetManifest.json', json.dumps({key: [key, high, '../up', '/abs']}))
        out.writestr(folder + key, b'one')
        out.writestr(folder + high, b'two')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            out.writestr(folder + high, b'duplicate')
        out.writestr('unrelated/' + key, b'other')
        out.writestr('many', binary([('group', [(name, None) for name in many])]))
        for i, blob in enumerate(invalid):
            out.writestr('broken%d' % i, blob)
        out.writestr('AssetManifest.depth', b'[' * 65 + b']' * 65)
    opened(path)

    def query(**args):
        return layout(category='flutter_asset', **args)

    inventory = call('list_documents', detail='complete', limit=50, **session)['normalized_result']['result']
    ids = {row['document']: row['document_id'] for row in inventory['items']}
    result = query(document_id=ids[manifest])
    assert result['status'] == 'ok' and result['format'] == 'flutter_asset_manifest'
    main, variant, missing = result['items']
    assert main['asset_document_id'] == ids[folder + key] and main['same_path']
    assert variant['link'] == 'ambiguous' and 'asset_document_id' not in variant and variant['dpr'] == 2
    assert missing['link'] == 'missing' and missing['entry_index'] == 1
    for row in result['items']:
        assert data[row['offset']] == 13 and row['size'] > 2
    assert query(document=manifest, flutter_key=key)['items'] == [main, variant]
    assert query(document=manifest, flutter_key='unknown')['status'] == 'no_match'
    for suffix, space in [('.json', 'manifest_index'), ('.bin', 'document'), ('.bin.json', 'decoded_offset')]:
        empty = query(document=folder + 'AssetManifest' + suffix, flutter_key='absent')
        assert empty['status'] == 'no_match' and empty['offset_space'] == space
    assert query(document='whitespace')['items'][0]['asset'] == 'a'
    call('query_document_layout', 'invalid_document_layout', document='AssetManifest.bin.json',
         category='flutter_asset', **session)
    assert query(document='unrecognized')['status'] == 'unsupported'
    web = query(document=folder + 'AssetManifest.bin.json')['items']
    assert len(web) == 3
    for raw, wrapped in zip(result['items'], web):
        assert raw['asset'] == wrapped['asset'] and raw['link'] == wrapped['link']
        assert 'offset' not in wrapped and wrapped['decoded_offset'] == raw['offset']
    collected = []
    while len(collected) < 500:
        part = query(document='long.json', limit=500, offset=len(collected))
        assert part['items'] and part['layout_steps'] == part['total'] == 500
        assert collected or part['page_reason'] == 'page_byte_limit'
        collected.extend(r['asset'] for r in part['items'])
        assert part['next_offset'] == (len(collected) if len(collected) < 500 else None)
    assert collected == long_assets
    for suffix, space in [('.json', 'manifest_index'), ('.bin', 'document_offset'), ('.bin.json', 'decoded_offset')]:
        record = call('query_document_layout', document=folder + 'AssetManifest' + suffix,
                      category='flutter_asset', limit=1, **session)
        page = record['normalized_result']['result']
        assert page['offset_space'] == ('document' if suffix == '.bin' else space)
        assert page.get('decoded_bytes') == (len(data) if suffix == '.bin.json' else None)
        view = call('inspect_analysis_view', view='findings', evidence_id=record['evidence_id'])
        claims = {v['path']: v for v in view['items']}
        assert claims['.result.items[0]']['space'] == space
        link = claims['.result.items[0].link']
        assert link['status'] == 'indexed' and link['document_id'] == ids[folder + key]
    old = query(document=folder + 'AssetManifest.json')['items']
    assert [r['link'] for r in old] == ['indexed', 'ambiguous', 'not_resolved', 'not_resolved']
    assert all('offset' not in r and 'dpr' not in r for r in old)
    for i in range(len(invalid)):
        call('query_document_layout', 'invalid_document_layout', document='broken%d' % i,
             category='flutter_asset', limit=1, **session)
    call('query_document_layout', 'layout_budget_exceeded', document='AssetManifest.depth', category='flutter_asset', **session)
    call('query_document_layout', 'invalid_layout_selector', document=manifest, flutter_key=key, **session)
    first = query(document='many', limit=40)
    assert first['total'] == 260 and first['next_offset'] == 40
    rest = query(document='many', limit=220, offset=first['next_offset'])
    assert [r['asset'] for r in first['items'] + rest['items']] == many
    record = call('query_document_layout', category='flutter_asset', document='many',
                  limit=40, token_budget=1024, **session)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert json.loads(''.join(chunks))['result'] == first
    standalone = root / 'AssetManifest.bin'
    standalone.write_bytes(data)
    opened(standalone)
    assert all(row['link'] == 'standalone' for row in query()['items'])
    embedded = root / 'flutter.asar'
    text = b'{"x":["a"]}'
    files = {'AssetManifest.json': dict(size=len(text), offset='0'), 'a': dict(size=1, offset=str(len(text)))}
    embedded.write_bytes(archive(json.dumps(dict(files=files)), text + b'1'))
    opened(embedded)
    assert query(document='AssetManifest.json')['items'][0]['link'] == 'indexed'
    if '--flutter-json' in sys.argv:
        source = Path(sys.argv[sys.argv.index('--flutter-json') + 1])
        expected = [(k, v) for k, variants in json.loads(source.read_bytes()).items() for v in variants]
        opened(source)
        actual = query(limit=500)
        assert actual['total'] == len(expected) > 0
        assert [(r['key'], r['asset']) for r in actual['items']] == expected[:500]
