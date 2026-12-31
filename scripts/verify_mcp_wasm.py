# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Static module declarations, including an optional Clang/LLD linked sample."""
import subprocess
import sys
import zipfile

from verify_mcp_formats import imported_wasm, wasm


def leb(n):
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + leb(n >> 7)


def section(kind, payload):
    return bytes([kind]) + leb(len(payload)) + payload


def verify(root, opened, layout, call, session):
    header = wasm()[:8]
    types = section(1, bytes.fromhex('0160027f7e027d7c'))
    declaration = section(3, b'\1\0')
    body = section(10, bytes.fromhex('010501027f000b'))
    sample = header + types + declaration + body
    many = header + section(1, b'\x40' + b'\x60\0\0' * 64)
    table = section(4, bytes.fromhex('01700004'))
    elements = section(9, bytes.fromhex('030041020b01000100010003000100'))
    base = header + types + declaration + table
    bad = [
        header + declaration + types + body,
        sample[:-1], header + types + types, header + declaration + body,
        header + types + declaration + section(10, bytes.fromhex('010301020b')),
        header + types + declaration + section(8, b'\0') + body,
        base + section(9, bytes.fromhex('010041000b0101')) + body,
        base + section(9, bytes.fromhex('0100417f0b020000')) + body,
        header + section(7, bytes.fromhex('0101610001')),
        header + section(1, bytes.fromhex('0160027f')),
        header + section(2, bytes.fromhex('010161016202010201')),
    ]
    path = root / 'modules.zip'
    with zipfile.ZipFile(str(path), 'w') as z:
        z.writestr('imports', imported_wasm(bytes.fromhex('1000')))
        z.writestr('main', wasm())
        z.writestr('multi', sample)
        z.writestr('table', base + elements + body)
        z.writestr('expr', base + section(9, bytes.fromhex('010441000b01d2000b')) + body)
        z.writestr('many', many)
        z.writestr('gc', header + section(1, bytes.fromhex('025f005f00')))
        z.writestr('over', header + section(1, b'\1\x60' + leb(129) + b'\x7f' * 129 + b'\0'))
        for i, data in enumerate(bad):
            z.writestr('bad%d' % i, data)
    opened(path)
    assert layout(document='multi')['format'] == 'wasm'
    unsupported = call('query_document_layout', document='multi', category='dependency', **session)
    assert unsupported['normalized_result']['result']['status'] == 'unsupported'
    report = call('inspect_analysis_view', view='findings', evidence_id=unsupported['evidence_id'])
    status, = [v for v in report['items'] if v['path'] == '.result']
    assert status['status'] == 'unsupported' and status['basis'] == 'unknown'
    assert layout(document='multi', category='wasm_export')['status'] == 'no_match'
    assert layout(document='gc', category='wasm_type')['status'] == 'unsupported'
    slots = layout(document='table', category='wasm_element')['items']
    assert [e['mode'] for e in slots] == ['active', 'passive', 'declarative']
    assert slots[0]['slot'] == 2 and slots[0]['function_index'] == 0 and 'slot' not in slots[1]
    assert layout(document='expr', category='wasm_element')['reason'] == 'unsupported_wasm_element_expression'
    sig, = layout(document='multi', category='wasm_type')['items']
    assert sig['parameters'] == ['i32', 'i64'] and sig['results'] == ['f32', 'f64']
    fun, = layout(document='multi', category='wasm_function')['items']
    assert fun['local_count'] == 2 and sample[fun['instruction_offset']:] == b'\0\x0b'
    assert fun['type_offset'] == sig['offset'] and fun['parameters'] == sig['parameters']
    functions = layout(document='imports', category='wasm_function')['items']
    assert [f['function_index'] for f in functions] == [0, 1, 2]
    assert [f['start'] for f in functions] == [False, False, True]
    assert functions[0]['module'] == 'm' and functions[0]['import'] == 'f'
    assert [f['imported'] for f in functions] == [True, False, False]
    assert layout(document='main', category='wasm_export')['items'][0]['name'] == 'main'
    page = layout(document='many', category='wasm_type', limit=1)
    assert page['next_offset'] == 1 and page['total'] == 64
    assert layout(document='many', category='wasm_type', offset=63)['items'][0]['type_index'] == 63
    record = call('query_document_layout', document='many', category='wasm_type', limit=64,
                  token_budget=1024, **session)
    assert not record['delivery']['complete'] and record['delivery']['next']
    for i, error in enumerate(['invalid_wasm_section'] * 3 + ['invalid_document_layout'] * 8):
        call('query_document_layout', error, document='bad%d' % i, category='wasm_element', **session)
    call('query_document_layout', 'layout_budget_exceeded', document='over', category='wasm_type', **session)
    if '--wasm-tools' not in sys.argv:
        return
    idx = sys.argv.index('--wasm-tools')
    clang, lld = sys.argv[idx + 1:idx + 3]
    source = root / 'module.c'
    source.write_text('extern double convert(int); double (*volatile fp)(int) = convert;\ndouble scale(int a, long long b) { return fp(a) * b; }\n')
    obj = root / 'module.o'
    module = root / 'module.wasm'
    subprocess.run([clang, '--target=wasm32-unknown-unknown', '-O2', '-c', str(source), '-o', str(obj)], check=True)
    subprocess.run([lld, '-flavor', 'wasm', '--no-entry', '--allow-undefined', '--export=scale',
                    str(obj), '-o', str(module)], check=True)
    opened(module)
    items = layout(category='wasm_export')['items']
    scale, = [row for row in items if row['name'] == 'scale']
    assert scale['export_kind'] == 'function' and scale['index'] == 1
    ext, defined = layout(category='wasm_function')['items']
    assert ext['module'] == 'env' and ext['import'] == 'convert' and ext['parameters'] == ['i32']
    assert defined['function_index'] == scale['index'] and defined['parameters'] == ['i32', 'i64']
    assert ext['results'] == defined['results'] == ['f64']
    element, = layout(category='wasm_element')['items']
    assert element['slot'] == 1 and element['function_index'] == ext['function_index']
    data = module.read_bytes()
    assert data[defined['instruction_offset']] in (0x20, 0x41)
    assert data[defined['offset'] + defined['size'] - 1] == 11
