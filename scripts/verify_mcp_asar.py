#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise ASAR identities, package relationships and read limits without Node or Electron."""
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import zipfile


def archive(header, payload):
    raw = header.encode()
    aligned = raw + bytes(-len(raw) % 4)
    return struct.pack('<4I', 4, 8 + len(aligned), 4 + len(aligned), len(raw)) + aligned + payload


def application():
    body = bytearray()

    def file(data):
        entry = dict(size=len(data), offset=str(len(body)))
        body.extend(data)
        return entry

    manifest = dict(main='./lib/start', dependencies={'@demo/tools': '^1', 'missing': '2.0'})
    files = {
        'package.json': file(json.dumps(manifest).encode()),
        'lib': dict(files={'start.js': file(b'// sample entry'),
                           'internal.node': file(b'\x01\x02')}),
        'node_modules': dict(files={'@demo': dict(files={'tools': dict(files={
            'package.json': file(b'{"name":"@demo/tools"}')})})}),
        'external.node': dict(unpacked=True, size=42),
        'alias.js': dict(link='lib/start.js'),
        'a.txt': file(b'first'),
        'b.txt': file(b'second')
    }
    return archive(json.dumps(dict(files=files)).replace('b.txt', 'a.txt'), body)


def with_manifest(data, native=()):
    files = {'package.json': dict(size=len(data), offset='0'),
             'index.js': dict(size=0, offset=str(len(data)))}
    for name in native:
        files[name] = dict(size=0, offset=str(len(data)))
    return archive(json.dumps(dict(files=files)), data)


def verify(proc, folder):
    active = {}
    serial = 0

    def call(name, fail=False, record=False, **args):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call',
                      params=dict(name=name, arguments=dict(active, **args)))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        result = reply['result']
        assert result['isError'] == fail, (name, result)
        if fail:
            assert json.loads(result['content'][0]['text'])['error']['code'] == 'document_unavailable'
            return
        obj = result['structuredContent']
        assert obj == json.loads(result['content'][0]['text'])
        if name == 'open_target':
            active['analysis_id'] = obj['analysis_id']
            return
        if name in ('close_target', 'inspect_analysis_view'):
            return obj
        assert obj['subject']['analysis_id'] == active['analysis_id']
        return obj if record else obj['normalized_result']

    def open_file(path):
        active.clear()
        call('open_target', path=str(path))

    path = folder / 'app.asar'
    path.write_bytes(application())
    before = hashlib.sha256(path.read_bytes()).digest()
    open_file(path)
    page = call('list_documents', limit=3)['result']
    assert page['next_offset'] == 3
    rows = page['items'] + call('list_documents', offset=3)['result']['items']
    assert len({r['document_id'] for r in rows}) == len(rows) == page['total']
    by_name = {r['document']: r for r in rows}
    entry = by_name['lib/start.js']
    assert entry['parent_id'] == by_name['lib']['document_id']
    assert path.read_bytes()[entry['file_offset']:][:entry['size']] == b'// sample entry'
    report = call('inspect_electron_app', limit=1)
    assert report['partial'] and report['static_analysis']
    app = report['result']
    assert app['entry']['document_id'] == entry['document_id']
    assert app['manifest']['document_id'] == by_name['package.json']['document_id']
    assert app['dependencies'][0]['document'] == 'node_modules/@demo/tools/package.json'
    assert app['dependencies'][1]['status'] == 'missing'
    assert not app['dependencies_complete'] and app['total'] == 2
    assert app['native_modules'][0]['document'] == 'lib/internal.node'
    second = call('inspect_electron_app', offset=app['next_offset'])['result']
    assert second['native_modules'][0]['status'] == 'unpacked'
    assert app['native_status'] == second['native_status'] == 'partial'
    assert app['unavailable'] == second['unavailable'] == 1
    assert app['dependency_page']['unavailable'] == 1 and app['dependency_page']['total'] == 2
    assert app['entry']['source'] == 'declared' and app['entry']['file_offset'] == entry['file_offset']
    part = call('inspect_electron_app', dependency_limit=1, limit=1)['result']
    assert part['dependencies'] == app['dependencies'][:1] and not part['dependencies_complete']
    assert part['dependency_page']['next_offset'] == 1
    record = call('inspect_electron_app', dependency_offset=1, dependency_limit=1, record=True)
    assert record['normalized_result']['result']['dependencies'] == app['dependencies'][1:]
    for name in ['alias.js', 'external.node', 'lib', 'a.txt', '../secret']:
        call('search_binary', fail=True, kind='document', document=name, pattern='first')
    dup = [r for r in rows if r['document'] == 'a.txt']
    assert [call('search_binary', kind='document', document_id=r['document_id'],
                 pattern='first')['result']['total'] for r in dup] == [1, 0]
    assert call('search_binary', kind='document', document_id=entry['document_id'],
                pattern='entry')['result']['items'][0]['offset'] == 10
    assert hashlib.sha256(path.read_bytes()).digest() == before
    active.clear()
    call('close_target')
    page = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings', token_budget=1024)
    findings = []
    while True:
        assert page['offset'] == len(findings)
        findings.extend(page['items'])
        if page['delivery']['complete']:
            break
        more = page['delivery']['next']
        page = call(more['tool'], **more['arguments'])
    claims = {row['path']: row for row in findings}
    assert len(claims) == len(findings) and page['offset'] > 0
    declaration = claims['.result.dependencies[0].requested']
    assert declaration['document_id'] == by_name['package.json']['document_id']
    assert declaration['basis'] == 'observed' and declaration['match_index'] == 1
    assert claims['.result.dependencies[0]']['basis'] == 'unknown'
    assert claims['.result.dependencies[0]']['status'] == 'missing'
    assert claims['.result.entry']['basis'] == 'derived'
    assert claims['.result.entry']['file_offset'] == entry['file_offset']
    assert claims['.result.native_modules[0]']['basis'] == 'observed'
    assert 'file_offset' not in claims['.result.native_modules[1]']
    open_file(path)
    call('search_binary', fail=True, kind='document', document_id=entry['document_id'], pattern='entry')
    duplicate = folder / 'duplicate.asar'
    duplicate.write_bytes(archive('{"files":{"package.json":{"offset":"0","size":2},'
                                  '"package.json":{"offset":"2","size":2}}}', b'{}{}'))
    open_file(duplicate)
    app = call('inspect_electron_app')['result']
    assert app['manifest']['status'] == 'ambiguous' and 'entry' not in app
    for i, damaged in enumerate([
            application()[:-1], application()[:18], struct.pack('<4I', 4, 99999999, 0, 0),
            archive('{"files":{"..":{"files":{}}}}', b''),
            archive('{"files":{"test":{"offset":"18446744073709551616","size":1}}}', b'x'),
            archive('{"files":{"test":{"offset":"0","size":-1}}}', b'x')]):
        bad = folder / 'damaged{}.asar'.format(i)
        bad.write_bytes(damaged)
        open_file(bad)
        call('inspect_electron_app', fail=True)
        call('list_documents', fail=True)

    for i, (data, expected) in enumerate([
            (b'{"main":"a","main":"b"}', 'ambiguous_manifest'),
            (b'{"dependencies":{},"dependencies":{}}', 'ambiguous_manifest'),
            (b'{' + b' ' * (1024 * 1024) + b'}', 'manifest_too_large'),
            (b'{"other":' + b'[' * 70 + b']' * 70 + b'}', 'manifest_budget_exceeded'),
            (b'{', 'invalid_manifest')]):
        bad = folder / ('manifest-%d.asar' % i)
        bad.write_bytes(with_manifest(data))
        open_file(bad)
        app = call('inspect_electron_app')['result']
        assert app['status'] == 'partial' and app['manifest']['reason'] == expected, app
        assert 'entry' not in app and 'dependencies' not in app and app['native_status'] == 'no_match'

    path = folder / 'paging.asar'
    path.write_bytes(with_manifest(b'{}'))
    open_file(path)
    app = call('inspect_electron_app')['result']
    assert app['entry']['source'] == 'default' and app['entry']['document'] == 'index.js'
    assert app['status'] == 'ok' and app['native_status'] == app['dependency_page']['status'] == 'no_match'
    path.write_bytes(with_manifest(b'{"main":false,"dependencies":{"broken":4},"optionalDependencies":false}'))
    open_file(path)
    app = call('inspect_electron_app')['result']
    assert app['status'] == 'partial' and app['entry']['status'] == 'invalid_main'
    assert app['dependencies'][0]['status'] == 'invalid_declaration'
    assert app['dependency_page']['invalid_groups'] == app['dependency_page']['unavailable'] == 1

    # The same physical entry can appear both as main and in the native module list.
    path.write_bytes(with_manifest(b'{"main":"module.node"}', ['module.node']))
    open_file(path)
    app = call('inspect_electron_app')['result']
    assert app['entry']['document_id'] == app['native_modules'][0]['document_id']
    assert app['status'] == 'ok'
    path.write_bytes(with_manifest(b'{"dependencies":{"pkg":"1","pkg":"2"},"optionalDependencies":{"pkg":"3"}}'))
    open_file(path)
    app = call('inspect_electron_app')['result']
    assert [row['requested'] for row in app['dependencies']] == ['1', '2', '3']
    assert app['dependency_page']['unavailable'] == 3

    # Both tables must progress on independent byte cutoffs; the old 512-row cap lost declarations.
    names = ['package-%04d' % i for i in range(650)]
    modules = ['n' * 800 + ('%04d.node' % i) for i in range(520)]
    manifest = dict(dependencies={name: '1' * 700 for name in names[:600]},
                    optionalDependencies={name: '2' * 700 for name in names[600:]})
    path.write_bytes(with_manifest(json.dumps(manifest).encode(), modules))
    open_file(path)
    deps, native = [], []
    while True:
        report = call('inspect_electron_app', detail='complete', limit=500, dependency_limit=500,
                      offset=len(native), dependency_offset=len(deps), record=True)
        assert report['result_bytes'] <= 512 * 1024
        app = report['normalized_result']['result']
        page = app['dependency_page']
        assert page['total'] == page['unavailable'] == len(names)
        assert app['total'] == len(modules) and app['native_status'] == 'ok'
        if not deps:
            assert page['reason'] == app['reason'] == 'page_byte_limit'
        deps.extend(row['name'] for row in app['dependencies'])
        native.extend(row['document'] for row in app['native_modules'])
        if app['next_offset'] is None and page['next_offset'] is None:
            break
        assert (app['next_offset'] or len(modules)) == len(native)
        assert (page['next_offset'] or len(names)) == len(deps)
        assert len(deps) > page['offset'] or len(native) > app['offset']
    assert deps == names and native == modules
    end = call('inspect_electron_app', offset=2**32 + 1, dependency_offset=2**32 + 2)['result']
    assert not end['native_modules'] and not end['dependencies'] and end['status'] == 'partial'
    assert end['offset'] == 2**32 + 1 and end['dependency_page']['offset'] == 2**32 + 2
    piece = call('inspect_electron_app', limit=2, dependency_limit=3, detail='complete',
                 token_budget=1024, record=True)
    active.clear()
    call('close_target')
    chunks = []
    while not piece['delivery']['complete']:
        follow = piece['delivery']['next']
        assert follow['arguments']['token_budget'] == 1024
        piece = call(follow['tool'], **follow['arguments'])
        assert piece['offset'] == len(''.join(chunks).encode())
        chunks.append(piece['json_chunk'])
        assert len(json.dumps(chunks[-1]).encode()) <= 1024
    recovered = json.loads(''.join(chunks))['result']
    assert [v['name'] for v in recovered['dependencies']] == names[:3]
    assert [v['document'] for v in recovered['native_modules']] == modules[:2]

    if '--asar' in sys.argv:
        # A real packager, inert local source files, no dependency installation or execution.
        packager = sys.argv[sys.argv.index('--asar') + 1]
        root = folder / 'source'
        (root / 'lib').mkdir(parents=True)
        (root / 'node_modules' / 'fixture').mkdir(parents=True)
        (root / 'package.json').write_text('{"main":"./lib/","dependencies":{"fixture":"1"}}')
        (root / 'lib' / 'index.js').write_bytes(b'// entry')
        (root / 'lib' / 'fixture.node').write_bytes(b'not a native library')
        (root / 'node_modules' / 'fixture' / 'package.json').write_text('{"name":"fixture"}')
        path = folder / 'packed.asar'
        subprocess.run([packager, 'pack', str(root), str(path)], check=True)
        open_file(path)
        report = call('inspect_electron_app')
        app = report['result']
        assert report['container_size'] == path.stat().st_size and not report['partial']
        assert app['entry']['document'] == 'lib/index.js'
        assert app['dependencies'][0]['document'] == 'node_modules/fixture/package.json'
        assert app['native_modules'][0]['document'] == 'lib/fixture.node'
        for row in [app['manifest'], app['entry'], app['dependencies'][0], app['native_modules'][0]]:
            start = row['file_offset']
            assert path.read_bytes()[start:start + row['size']] == (root / row['document']).read_bytes()
        print('Validated locally packed Electron ASAR')

    # ASAR has no compression. Exercise the shared document limit on compressed ZIP input.
    large = folder / 'large.zip'
    with zipfile.ZipFile(str(large), 'w', zipfile.ZIP_DEFLATED) as out:
        with out.open('large.js', 'w') as member:
            for _ in range(65):
                member.write(bytes(1024 * 1024))
    open_file(large)
    assert call('list_documents')['result']['items'][0]['size'] == 65 * 1024 * 1024
    call('search_binary', fail=True, kind='document', document='large.js', pattern='entry')
    print('rz-mcp ASAR passed: {} requests'.format(serial))


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as directory:
        process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   universal_newlines=True)
        try:
            verify(process, pathlib.Path(directory))
        finally:
            process.stdin.close()
            assert process.wait(timeout=30) == 0
