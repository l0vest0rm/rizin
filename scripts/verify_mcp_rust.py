# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Rust literal provenance tests. Only inspect the compiler output as data."""
import struct
import subprocess
import sys
import zipfile

from verify_mcp_go import sample


def image(payload):
    data = sample()
    data[235:248] = b'.rodata'.ljust(13, b'\0')
    struct.pack_into('>I', data, 52 + 2 * 40 + 20, len(payload))
    data[288:] = payload + bytes(1024)
    return data


def verify(root, opened, layout, call, session):
    path = root / 'rust.zip'
    standard = b'/rustc/' + b'ab' * 20 + b'/library/core/src/cell/once.rs'
    dep = b'/.cargo/registry/src/index.crates.io-0123456789abcdef/my-tool-1.2.3/src/lib.rs'
    prefix = b'C:/Users/private'
    data = image(standard + prefix + dep.replace(b'/', b'\\'))
    with zipfile.ZipFile(str(path), 'w') as z:
        z.writestr('rust', data)
        z.writestr('missing', sample())
        z.writestr('invalid', image(b'\0'.join([dep.replace(b'/src/', b'/src/../'), dep.replace(b'1.2', b'1..2'),
                                               standard.replace(b'ab', b'zz'), standard[:-1]])))
        z.writestr('many', image(standard * 64))
        z.writestr('budget', image(standard + b'/rustc!' * 262145))
    opened(path)
    args = {'category': 'rust_source'}
    result = layout(document='rust', **args)
    assert 'private' not in str(result)
    a, b = result['items']
    assert a['marker'] == 'rustc' and a['compiler_commit'] == 'ab' * 20 and a['crate'] == 'core'
    assert b['marker'] == 'registry' and b['version'] == '1.2.3' and b['crate'] == 'my-tool'
    assert b['basis'] == 'heuristic' and b['source_path'] == 'src/lib.rs'
    for item, expected in [(a, standard), (b, dep)]:
        off = item['offset']
        assert data[off:off + item['size']].replace(b'\\', b'/') == expected
    assert layout(document='rust', offset=1, limit=1, **args)['items'] == [b]
    assert layout(document='missing', **args)['reason'] == 'rust_literal_sections_absent'
    assert layout(document='invalid', **args)['status'] == 'no_match'
    call('query_document_layout', 'layout_budget_exceeded', document='budget', limit=1, **args, **session)
    page = call('query_document_layout', document='many', limit=64, token_budget=1024, **args, **session)
    assert not page['delivery']['complete'] and page['delivery']['next']
    if '--rustc' not in sys.argv:
        return
    version = subprocess.check_output(['rustc', '-Vv']).decode()
    commit = version.split('commit-hash: ')[1].splitlines()[0]
    source = root / 'source.rs'
    source.write_text('fn main() { let s=std::env::args().nth(1).unwrap(); println!("{}",s); }')
    target = root / 'stripped'
    subprocess.run(['rustc', '-C', 'strip=symbols', '-O', str(source), '-o', str(target)], check=True)
    opened(target)
    rows = layout(limit=64, **args)['items']
    assert any(row.get('compiler_commit') == commit for row in rows)
    data = target.read_bytes()
    for row in rows:
        start = row['offset']
        assert data[start:start + row['size']].endswith(row['source_path'].encode())
