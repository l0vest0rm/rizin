# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Go fixtures for verify_mcp_layout; optional offline cross-builds never execute the images."""
import os
import struct
import subprocess
import sys
import zipfile


def sample():
    # Big-endian 32-bit ELF with named inline build info and a Go 1.18 PC table.
    image = bytearray(1024)
    image[:7] = b'\x7fELF\x01\x02\x01'
    struct.pack_into('>HHIIIIIHHHHHH', image, 16, 2, 20, 1, 0, 0, 52, 0, 52, 32, 0, 40, 4, 1)
    strings = b'\0.shstrtab\0.go.buildinfo\0.gopclntab\0'

    def section(index, name, kind, start, payload):
        struct.pack_into('>10I', image, 52 + 40 * index, strings.index(name), kind, 0, 0, start, len(payload),
                         0, 0, 4, 0)
        image[start:start + len(payload)] = payload

    section(1, b'.shstrtab', 3, 224, strings)
    text = bytes.fromhex('3077af0c9274080241e1c107e6d618e6') + (
        b'path\tdemo\nmod\tdemo\tv1\ndep\tpkg\tv2\n=>\t./lib\t(devel)\t\n\nbuild\t-X=do-not-print\n'
    ) + bytes.fromhex('f932433186182072008242104116d8f2')
    header = b'\xff Go buildinf:\x04\x03' + bytes(16)
    section(2, b'.go.buildinfo', 1, 288, header + b'\x06go1.18' + bytes([len(text)]) + text)
    table = bytearray(200)
    struct.pack_into('>I4B8I', table, 0, 0xfffffff0, 0, 0, 4, 4, 2, 1, 0, 40, 64, 68, 72, 80)
    table[40:54] = b'main.main\0foo\0'
    struct.pack_into('>5I', table, 80, 0, 24, 24, 72, 48)
    struct.pack_into('>2I', table, 104, 0, 0)
    struct.pack_into('>2I', table, 152, 24, 10)
    section(3, b'.gopclntab', 1, 512, table)
    return image


def verify(root, opened, layout, call, session):
    image = sample()
    path = root / 'go.zip'
    bad = {'index': (512 + 156, 0xffffffff), 'pc': (512 + 152, 26), 'table': (512 + 36, 199),
           'name': (512 + 20, 62), 'count': (512 + 8, 262145)}
    with zipfile.ZipFile(str(path), 'w') as z:
        z.writestr('ppc', image)
        for name, (pos, value) in bad.items():
            data = image.copy()
            struct.pack_into('>I', data, pos, value)
            z.writestr(name, data)
        data = image.copy()
        data[303] = 1
        data[515] = 0xfa
        z.writestr('old', data)
        data = image.copy()
        data[328] = 0
        z.writestr('bad-module', data)
        data = image.copy()
        data[320:325] = b'\xff' * 5
        z.writestr('bad-length', data)
    opened(path)
    build = layout(document='ppc', category='go_build')
    assert 'do-not-print' not in str(build)
    tool, package, main, dep, replacement = build['items']
    assert tool['version'] == 'go1.18' and tool['endian'] == 'big' and tool['pointer_size'] == 4
    assert main['path'] == package['path'] == 'demo' and main['version'] == 'v1'
    assert dep['role'] == 'dependency' and replacement['replaces_offset'] == dep['offset']
    assert image[dep['offset']:dep['offset'] + dep['size']] == b'dep\tpkg\tv2'
    a, b = layout(document='ppc', category='go_function')['items']
    assert a['name'] == 'main.main' and b['name'] == 'foo'
    assert b['name_offset'] == 562 and b['text_offset'] == a['next_text_offset'] == 24
    assert layout(document='ppc', category='go_function', offset=1, limit=1)['items'] == [b]
    assert layout(document='ppc', go_name='main.')['items'] == [a]
    assert layout(document='ppc', go_name='Foo')['status'] == 'no_match'
    call('query_document_layout', 'invalid_layout_selector', document='ppc', category='go_build', go_name='x', **session)
    assert layout(document='old', category='go_build')['reason'] == 'unsupported_go_build_encoding'
    assert layout(document='old', category='go_function')['reason'] == 'unsupported_go_pclntab_version'
    for name in bad:
        code = 'layout_budget_exceeded' if name == 'count' else 'invalid_document_layout'
        call('query_document_layout', code, category='go_function', document=name, limit=1, **session)
    for name in ('bad-module', 'bad-length'):
        call('query_document_layout', 'invalid_document_layout', category='go_build', document=name, **session)
    if '--cross-go' not in sys.argv:
        return
    directory = root / 'go'
    directory.mkdir()
    (directory / 'go.mod').write_text('module example.invalid/demo\ngo 1.18\nrequire example.invalid/lib v1.0.0\n'
                                      'replace example.invalid/lib => ./lib\n')
    (directory / 'main.go').write_text('package main\nimport "example.invalid/lib"\nfunc main(){lib.Demo()}\n')
    lib = directory / 'lib'
    lib.mkdir()
    (lib / 'go.mod').write_text('module example.invalid/lib\ngo 1.18\n')
    (lib / 'demo.go').write_text('package lib\n//go:noinline\nfunc Demo(){println(1)}\n')
    with zipfile.ZipFile(str(directory / 'targets.zip'), 'w') as z:
        for target, arch in [('darwin', 'arm64'), ('linux', 'amd64'), ('windows', 'amd64')]:
            env = dict(os.environ, GOOS=target, GOARCH=arch, GOPROXY='off', GOWORK='off', GOTOOLCHAIN='local',
                       CGO_ENABLED='0', GOFLAGS='', GOENV='off')
            subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w', '-o', target, '.'],
                           cwd=str(directory), check=True, env=env)
            z.write(str(directory / target), target)
    opened(directory / 'targets.zip')
    for target in ('darwin', 'linux', 'windows'):
        info = layout(document=target, category='go_build')
        assert info['status'] == 'ok', info
        assert [i['role'] for i in info['items']] == ['toolchain', 'package', 'main', 'dependency', 'replacement']
        assert info['items'][3]['path'] == 'example.invalid/lib'
        page = layout(document=target, category='go_function', limit=1)
        assert page['total'] > 2, page
        demo, = layout(document=target, go_name='example.invalid/lib.Demo')['items']
        assert demo['text_offset'] < demo['next_text_offset']
        names = set()
        offset = page['total']
        while offset and not {'main.main', 'example.invalid/lib.Demo'} <= names:
            limit = min(offset, 64)
            offset -= limit
            page = layout(document=target, category='go_function', offset=offset, limit=limit)
            names.update(item['name'] for item in page['items'])
        assert {'main.main', 'example.invalid/lib.Demo'} <= names
        record = call('query_document_layout', document=target, category='go_function', limit=64,
                      token_budget=1024, **session)
        assert not record['delivery']['complete'] and record['delivery']['next']
