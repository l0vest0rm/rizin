#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Cross-format stdio checks on inert byte fixtures. No compiler, downloads or execution."""
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_documents import caller
from verify_mcp_graph import image, imported
from verify_mcp_native import macho
from verify_mcp_pool import request


def code(data, offset, arch):
    """Entry calls a leaf exactly 16 bytes ahead; both return."""
    arm = arch == 'arm'
    entry = bytes.fromhex('04000094 c0035fd6' if arm else 'e80b000000 c3')
    leaf = bytes.fromhex('c0035fd6' if arm else 'c3')
    data[offset:offset + len(entry)] = entry
    data[offset + 16:offset + 16 + len(leaf)] = leaf
    return data


def elf(arch):
    data = bytearray(512)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, 183 if arch == 'arm' else 62, 1,
                     0x400100, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0x400000, 0x400000, 512, 512, 4096)
    return code(data, 256, arch)


def mach():
    data = code(macho(), 224, 'arm')
    struct.pack_into('<II', data, 16, 2, 96)
    struct.pack_into('<IIQQ', data, 104, 0x80000028, 24, 224, 0)
    return data


def pe64():
    data = image([])
    struct.pack_into('<H', data, 0x84, 0x8664)
    struct.pack_into('<H', data, 0x98, 0x20b)
    struct.pack_into('<Q', data, 0x98 + 24, 0x140000000)
    # PE32+ has a larger optional header. Move the section table accordingly.
    struct.pack_into('<H', data, 0x94, 240)
    data[0x98 + 240:0x98 + 280] = data[0x98 + 224:0x98 + 264]
    data[0x98 + 92:0x98 + 240] = bytes(148)
    struct.pack_into('<I', data, 0x98 + 108, 16)
    return code(data, 512, 'x86')


def wasm():
    # Two () -> () functions, exported main calls function 1.
    return bytes.fromhex('0061736d01000000 010401600000 0303020000 '
                         '070801046d61696e0000 0a0902040010010b02000b')


def imported_wasm(code):
    # Memory and function imports, table, start at function 2, local functions 1 and 2.
    prefix = bytes.fromhex('0061736d01000000 010401600000 020e02016d016d020001016d01660000 '
                           '0303020000 040401700001 080102')
    body = bytes.fromhex('0202000b') + bytes([len(code) + 2, 0]) + code + bytes([11])
    return prefix + bytes([10, len(body)]) + body


def uleb(n):
    return bytes([n]) if n < 128 else bytes([128 + n % 128]) + uleb(n >> 7)


def repeated_imports(count):
    """An inert module where one static name expands across many distinct sites."""
    def section(tag, data):
        return bytes([tag]) + uleb(len(data)) + data

    name = b'f' * 2000
    imports = bytes.fromhex('01016d') + uleb(len(name)) + name + bytes(2)
    body = bytes(1) + bytes.fromhex('1000') * count + bytes([11])
    return (bytes.fromhex('0061736d01000000 010401600000') + section(2, imports) +
            bytes.fromhex('03020100 080101') + section(10, bytes([1]) + uleb(len(body)) + body))


def samples():
    yield 'pe64', 'x86', pe64(), 0x1000, 0x1010, {}
    yield 'mach064', 'arm', mach(), 224, 240, {}
    for arch in ('arm', 'x86'):
        yield 'elf64', arch, elf(arch), 256, 272, {}
        raw = dict(language=arch, bits=64, base=4096, entry_offsets=[8])
        yield 'any', arch, code(bytearray(64), 8, arch), 4104, 4120, dict(raw=raw)
    yield 'wasm', 'wasm', wasm(), 34, 39, {}
    dex, site = caller(bytes.fromhex('770002000000 0e00'))
    # Dalvik method index 2 points to the second synthetic relocation, not native code.
    yield 'dex', 'dalvik', dex, 0x100000000 + site, 0x8000000002, {}


def verify_inventory(call, root):
    """Compare independent CLI lists and one-row MCP pages on an inert PE with two exports."""
    data = imported()
    struct.pack_into('<II', data, 0x98 + 96, 0x1130, 0x30)
    struct.pack_into('<IIHHIIIIIII', data, 0x330, 0, 0, 0, 0, 0x1170, 1, 2, 2, 0x1190, 0x11b0, 0x11d8)
    data[0x370:0x379] = b'demo.dll\0'
    struct.pack_into('<II', data, 0x390, 0x1000, 0x1020)
    struct.pack_into('<II', data, 0x3b0, 0x11e0, 0x11f0)
    struct.pack_into('<HH', data, 0x3d8, 0, 1)
    data[0x3e0:0x3e7] = b'Export\0'
    data[0x3f0:0x3f6] = b'Other\0'
    path = root / 'inventory.exe'
    path.write_bytes(data)
    key = call('open_target', path=str(path))['analysis_id']
    refs = {}
    for kind, command, expected in [('sections', 'iSj', 1), ('imports', 'iij', 1),
                                    ('exports', 'iEj', 2), ('functions', 'aa;aflj', 3)]:
        if kind == 'functions':
            key = call('run_analysis', analysis_id=key, profile='fast')['analysis_id']
        items = []
        for index in range(expected):
            rec = call('query_inventory', kind=kind, analysis_id=key, limit=1, offset=index, detail='complete')
            page = rec['normalized_result']['result']
            assert page['total'] == expected and page['offset'] == index and len(page['items']) == 1
            assert page['next_offset'] == (index + 1 if index + 1 < expected else None)
            items.extend(page['items'])
            if not index:
                refs[kind] = rec['evidence_id']
        if len(sys.argv) > 2:
            output = subprocess.check_output([sys.argv[2], '-N', '-q', '-B', '0', '-c', command, str(path)], timeout=20)
            assert items == json.loads(output), (kind, items, output[:512])
        if kind == 'exports':
            assert [r['name'] for r in items] == ['Export', 'Other']
        elif kind == 'functions':
            assert [r['offset'] for r in items] == [4096, 4128, 4160]
    assert call('server_status')['slots'][0]['cache_bytes'] == 0
    status = call('analysis_status', analysis_id=key)['normalized_result']
    counts = {row['kind']: row.get('count') for row in status['indexes']}
    assert [counts[k] for k in refs] == [1, 1, 2, 3]
    call('close_target')
    for kind, source in [('imports', 'iij'), ('exports', 'iEj'), ('sections', 'iSj'), ('functions', 'aflj')]:
        claims = call('inspect_analysis_view', view='findings', evidence_id=refs[kind])['items']
        fact, = [r for r in claims if r['path'] == '.result.items[0]']
        assert fact['source'] == source and fact['match_index'] == 0
        if kind == 'imports':
            assert fact['ordinal'] == 1 and fact['plt'] == 4512
        elif kind == 'functions':
            assert fact['space'] == 'analysis' and fact['offset'] == 4096
        else:
            assert (fact['paddr'], fact['vaddr']) == (512, 4096)


def verify(proc, root):
    serial = 0

    def invoke(name, **args):
        nonlocal serial
        serial += 1
        packet = request(serial, name, **args)
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        return reply['result']

    def call(name, **args):
        reply = invoke(name, **args)
        assert not reply['isError'], (name, str(reply)[:300])
        obj = reply['structuredContent']
        assert obj == json.loads(reply['content'][0]['text'])
        return obj

    verify_inventory(call, root)
    for loader, arch, content, entry, destination, options in samples():
        path = root / (loader + '-' + arch)
        path.write_bytes(content)
        opened = call('open_target', path=str(path), **options)
        config = opened['analysis_config']
        assert config['loader'] == loader and config['architecture'] == arch, config
        assert config['bits'] == (32 if loader in ('wasm', 'dex') else 64)
        assert opened['sha256'] == hashlib.sha256(content).hexdigest()
        session = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')
        key = session['analysis_id']
        args = dict(analysis_id=key, function=hex(entry))
        graph = call('call_graph', **args)['normalized_result']
        assert graph['function'] == entry and graph['call_sites'] == 1, (loader, graph)
        assert [(e['site'], e['target']) for e in graph['callees']] == [(entry, destination)]
        if loader == 'any':
            assert config['raw'] == options['raw']
            coverage = call('analysis_coverage', analysis_id=key)['normalized_result']
            assert coverage['executable_bytes'] == len(content)
            assert coverage['covered_bytes'] == (12 if arch == 'arm' else 7)
        summary = call('analyze_function', include=['instructions', 'calls', 'cfg'],
                       token_budget=1024, detail='complete', **args)
        assert summary['omitted'] == ['normalized_result']
        pieces = []
        page = summary
        while not page['delivery']['complete']:
            link = page['delivery']['next']
            assert link['arguments']['token_budget'] == 1024
            page = call(link['tool'], **link['arguments'])
            assert page['offset'] == len(''.join(pieces).encode())
            pieces.append(page['json_chunk'])
        result = json.loads(''.join(pieces))
        assert result['address'] == entry and result['calls']['value'] == graph
        assert result['cfg']['value'][0]['address'] == entry
        assert result['instructions']['value']['ops'][0]['offset'] == entry
        if os.name == 'posix':
            os.kill(int(session['session_id'].split(':')[1]), signal.SIGSTOP)
            stalled = request('deadline', 'target_session')
            stalled['params']['_meta'] = dict(timeout_ms=50)
            proc.stdin.write(json.dumps(stalled) + '\n')
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline())
            assert reply['id'] == 'deadline' and reply['error']['code'] == -32003
            assert reply['error']['data']['session_state'] == 'discarded'
            retained = call('inspect_analysis_view', evidence_id=summary['evidence_id'], view='complete')
            assert retained['normalized_result'] == result
        assert path.read_bytes() == content

    # Two independent entry points; neither caller is reachable from the other.
    profiles = [('x86', 'msvc', 'ms', 'rcx'), ('x86', 'gcc', 'amd64', 'rdi'),
                ('x86', 'clang', 'amd64', 'rdi'), ('arm', 'clang', 'arm64', 'x0')]
    identities = set()
    for arch, compiler, convention, first_arg in profiles:
        path = root / ('two-entries-' + arch)
        content = code(code(bytearray(128), 8, arch), 72, arch)
        path.write_bytes(content)
        opts = dict(language=arch, bits=64, base=4096, compiler=compiler, entry_offsets=[72, 8])
        initial = call('open_target', path=str(path), raw=opts)
        canonical = dict(opts, entry_offsets=[8, 72])
        same = call('open_target', path=str(path), raw=canonical)
        assert same['analysis_profile_hash'] == initial['analysis_profile_hash']
        identities.add(same['analysis_profile_hash'])
        config = same['analysis_config']
        assert config['raw'] == canonical and config['entry_addresses'] == [4104, 4168]
        assert config['calling_convention'] == convention and config['skip_leading_nops'] is False
        assert config['cpp_abi'] == ('msvc' if compiler == 'msvc' else 'itanium')
        active = call('run_analysis', analysis_id=same['analysis_id'], profile='standard')
        assert active['analysis_config'] == dict(config, profile='standard')
        for address in (4104, 4168):
            record = call('inspect_call_arguments', analysis_id=active['analysis_id'],
                          function=hex(address), address=hex(address))
            abi = record['normalized_result']
            assert abi['site'] == address and abi['target'] == address + 16
            assert abi['calling_convention'] == convention and abi['candidates'][0]['variable'] == first_arg
            assert record['subject']['analysis_config'] == active['analysis_config']
        coverage = call('analysis_coverage', analysis_id=active['analysis_id'])['normalized_result']
        assert coverage['executable_bytes'] == len(content)
        assert coverage['covered_bytes'] == (24 if arch == 'arm' else 14)
        assert path.read_bytes() == content
    assert len(identities) == len(profiles)

    # Do not let the default analysis.nopskip move an explicit entry off its first byte.
    path = root / 'many-entries'
    path.write_bytes(bytes.fromhex('90c3cccccccccccc') * 32)
    opts = dict(language='x86', bits=64, base=8192, entry_offsets=list(range(248, -1, -8)))
    opened = call('open_target', path=str(path), raw=opts)
    active = call('run_analysis', analysis_id=opened['analysis_id'], profile='fast')
    inventory = call('query_inventory', analysis_id=active['analysis_id'], kind='functions', limit=32)['normalized_result']['result']
    assert sorted(row['offset'] for row in inventory['items']) == list(range(8192, 8448, 8)), inventory
    coverage = call('analysis_coverage', analysis_id=active['analysis_id'])['normalized_result']
    assert coverage['covered_bytes'] == 64 and coverage['executable_bytes'] == 256

    # The module name is not a capability. The only matching field is beyond 512 bytes.
    path = root / 'named-imports.wasm'
    def named_module(names):
        imports = uleb(len(names)) + b''.join(b'\x06socket' + uleb(len(v)) + v + b'\0\0' for v in names)
        return bytes.fromhex('0061736d01000000 010401600000 02') + uleb(len(imports)) + imports

    names = [b'other'] * 10 + [b'FOpen']
    path.write_bytes(named_module(names))
    key = call('open_target', path=str(path))['analysis_id']
    imports_page = call('query_inventory', analysis_id=key, kind='imports')['normalized_result']['result']
    assert imports_page['items'][10]['name'] == 'FOpen'
    record = call('detect_capabilities', analysis_id=key)
    data = record['normalized_result']
    assert data['imports_scanned'] == len(names) and data['status'] == 'ok', data
    hit, = [row for row in data['capabilities'] if row['status'] == 'ok']
    assert hit == dict(name='file_io', basis='heuristic', status='ok', import_index=10,
                       import_name='FOpen', matched_term='open')
    findings = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')['items']
    found, observed, derived = [row for row in findings if row['path'] and row['status'] == 'ok']
    assert observed['path'] == found['source_path'] == derived['source_path'] == '.capabilities[1].import_name'
    assert observed['basis'] == 'observed' and observed['source'] == 'iij'
    assert observed['import_index'] == derived['import_index'] == 10
    assert derived['basis'] == 'derived' and derived['path'] == '.capabilities[1].matched_term'
    assert (derived['match_offset'], derived['match_size'], derived['match_scope']) == (1, 4, 'substring')
    assert found['basis'] == 'heuristic' and found['import_index'] == 10

    # One name can substantiate two rules. Offsets are bytes, not Unicode character counts.
    path.write_bytes(named_module(['éSocketFOpen'.encode(), b'SOCKET', b'Spawn']))
    key = call('open_target', path=str(path))['analysis_id']
    record = call('detect_capabilities', analysis_id=key)
    hits = record['normalized_result']['capabilities'][:3]
    assert [h['import_index'] for h in hits] == [0, 0, 2]
    assert [h['matched_term'] for h in hits] == ['socket', 'open', 'spawn']
    call('close_target')
    before = call('server_status')['provider_dispatches']
    ref = record['evidence_id']
    page = call('inspect_analysis_view', evidence_id=ref, view='findings', token_budget=1024)
    facts = []
    while True:
        assert page['offset'] == len(facts) and page['items']
        facts.extend(page['items'])
        if page['delivery']['complete']:
            break
        link = page['delivery']['next']
        assert link['arguments']['token_budget'] == 1024 and link['arguments']['evidence_id'] == ref
        page = call(link['tool'], **link['arguments'])
    assert len(facts) == 13 and facts == call('get_evidence_bundle', evidence_ids=[ref])['findings']
    spans = [(r['match_offset'], r['match_size'], r['match_scope']) for r in facts if 'match_offset' in r]
    assert spans == [(2, 6, 'substring'), (9, 4, 'substring'), (0, 5, 'whole_name')]
    assert call('server_status')['provider_dispatches'] == before

    # The longest allowed name stays in the record, not in the per-claim reply.
    path.write_bytes(named_module([b'x' * 4092 + b'Open']))
    key = call('open_target', path=str(path))['analysis_id']
    limited = call('detect_capabilities', analysis_id=key, token_budget=1024, detail='complete')
    assert limited['omitted'] == ['normalized_result'] and limited['reason'] == 'token_budget'
    ref = limited['evidence_id']
    text = []
    while not limited['delivery']['complete']:
        link = limited['delivery']['next']
        assert link['arguments']['token_budget'] == 1024 and link['arguments']['evidence_id'] == ref
        limited = call(link['tool'], **link['arguments'])
        text.append(limited['json_chunk'])
    assert json.loads(''.join(text))['capabilities'][1]['import_name'] == 'x' * 4092 + 'Open'
    facts = call('inspect_analysis_view', evidence_id=ref, view='findings')['items']
    span, = [r for r in facts if 'match_offset' in r]
    assert span['match_offset'] == 4092 and span['match_size'] == 4 and 'x' * 128 not in json.dumps(facts)

    # Never publish an early positive or a negative if a later name cannot be classified.
    for width, expected in [(0, 'missing_import_name'), (4097, 'import_name_too_large')]:
        malformed = root / ('invalid-import-{}.wasm'.format(width))
        malformed.write_bytes(named_module([b'Open', b'x' * width]))
        key = call('open_target', path=str(malformed))['analysis_id']
        reply = invoke('detect_capabilities', analysis_id=key)
        assert reply['isError'] and 'structuredContent' not in reply
        failure = json.loads(reply['content'][0]['text'])
        assert failure['error']['code'] == expected and 'evidence_id' not in failure
        more = failure['recovery']['next']
        assert more == dict(tool='query_inventory', arguments=dict(analysis_id=key, kind='imports'))
        assert call(more['tool'], **more['arguments'])['normalized_result']['result']['total'] == 2

    # The unselected final row still consumes its escaped size before projection.
    for width in ((1 << 21) - 256, 1 << 21):
        path.write_bytes(named_module([b'Open', b'"' * width]))
        key = call('open_target', path=str(path))['analysis_id']
        args = dict(analysis_id=key, kind='imports', fields=['ordinal'], limit=1)
        if width < 1 << 21:
            page = call('query_inventory', **args)['normalized_result']['result']
            assert page['total'] == 2 and page['next_offset'] == 1
            assert page['items'] == [dict(ordinal=0)]
            assert call('query_inventory', offset=1, **args)['normalized_result']['result']['items'] == [dict(ordinal=1)]
        else:
            before = call('server_status')['records']
            for tool, options in [('query_inventory', args), ('search_binary', dict(args, pattern='Open')),
                                  ('detect_capabilities', dict(analysis_id=key))]:
                reply = invoke(tool, **options)
                assert reply['isError'] and 'structuredContent' not in reply
                failed = json.loads(reply['content'][0]['text'])
                assert failed['error']['code'] == 'inventory_budget_exceeded' and 'evidence_id' not in failed
                assert failed['recovery']['next'] == dict(tool='analysis_status', arguments=dict(analysis_id=key))
            assert call('server_status')['records'] == before
            status = call('analysis_status', analysis_id=key)['normalized_result']
            row, = [item for item in status['indexes'] if item['kind'] == 'imports']
            assert row['status'] == 'failed' and row['reason'] == 'inventory_budget_exceeded' and 'count' not in row
        call('close_target')

    for opcode in ['1001', '1000', '4100110000']:
        path = root / ('wasm-' + opcode)
        path.write_bytes(imported_wasm(bytes.fromhex(opcode)))
        opened = call('open_target', path=str(path))
        session = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')
        args = dict(analysis_id=session['analysis_id'], function='entry0')
        graph = call('call_graph', **args)['normalized_result']
        assert graph == call('call_graph', **args)['normalized_result']
        assert graph['function'] == 52 and graph['call_sites'] == 1
        edge, = graph['callees']
        if opcode == '1001':
            assert edge['function_index'] == 1 and edge['target'] == 49
        elif opcode == '1000':
            assert edge['function_index'] == 0 and edge['target'] is None
            assert edge['reason'] == 'external_function' and (edge['module'], edge['import']) == ('m', 'f')
            facet = call('analyze_function', include=['imports'], **args)['normalized_result']['imports']
            assert facet['value'] == [dict(site=52, name='f', kind='call', module='m', function_index=0)]
        else:
            assert edge['site'] == 54 and edge['target'] is None
            assert edge['reason'] == 'indirect_operand' and 'function_index' not in edge
            assert 'import' not in edge and graph['unresolved'] == 1
        combined = call('analyze_function', include=['calls', 'imports'], **args)
        projected = combined['normalized_result']['imports']
        if opcode == '1000':
            assert projected == facet and projected['scan_status'] == 'partial'
            page = call('inspect_analysis_view', view='findings', evidence_id=combined['evidence_id'])
            fact, = [v for v in page['items'] if v['path'] == '.imports.value[0]']
            assert fact['function_index'] == 0 and fact['edge_path'] == '.calls.value.callees[0]'
            assert 'target_address' not in fact and 'slot' not in fact
        else:
            assert projected['value'] == []
            assert projected['scan_status'] == ('no_match' if opcode == '1001' else 'partial')
    path = root / 'repeated.wasm'
    path.write_bytes(repeated_imports(2200))
    opened = call('open_target', path=str(path))
    key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
    result = call('analyze_function', function='entry0', analysis_id=key, include=['imports', 'cfg'])['normalized_result']
    assert result['partial'] and result['cfg']['status'] == 'ok'
    assert result['imports'] == dict(status='unavailable', basis='derived', reason='facet_budget_exceeded')
    graph = call('call_graph', analysis_id=key, function='entry0', detail='complete')['normalized_result']
    assert graph['truncated'] and graph['partial'] and 0 < graph['call_sites'] < 2200
    assert len(graph['callees']) == graph['call_sites'] == graph['unresolved']
    assert all(edge['site'] == graph['function'] + 2 * i for i, edge in enumerate(graph['callees']))
    # A single full-width register definition is enough. A different register,
    # an intervening partial write, or an unaligned ARM destination is not.
    for label, data, offset, reg, setup, transfer, reason in [
            ('arm-elf', elf('arm'), 256, 'x0', '80000010', '00003fd6', None),
            ('arm-mach', mach(), 224, 'x0', '80000010', '00001fd6', None),
            ('arm-mismatch', elf('arm'), 256, 'x0', '81000010', '00003fd6', 'indirect_operand'),
            ('arm-unaligned', elf('arm'), 256, 'x0', '80000030', '00003fd6', 'unaligned_target'),
            ('pe32', image([]), 512, 'eax', 'b810104000', 'ffd0', None),
            ('pe64', pe64(), 512, 'rax', '48b81010004001000000', 'ffd0', None),
            ('pe-partial', image([]), 512, 'eax', 'b810104000 b001', 'ffd0', 'indirect_operand')]:
        arm = label.startswith('arm')
        ret = 'c0035fd6' if arm else 'c3'
        entry = offset if arm else 0x1000
        code_bytes = bytes.fromhex(setup + transfer + ret)
        data[offset:offset + len(code_bytes)] = code_bytes
        if not arm:
            data[offset + 16] = 0xc3
        path = root / ('register-' + label)
        path.write_bytes(data)
        opened = call('open_target', path=str(path))
        live = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')
        args = dict(analysis_id=live['analysis_id'], function='entry0')
        graph = call('call_graph', **args)['normalized_result']
        edge, = graph['jumps' if label == 'arm-mach' else 'callees']
        assert edge['site'] == entry + len(bytes.fromhex(setup))
        if reason:
            assert edge['target'] is None and edge['reason'] == reason and graph['partial'], edge
        else:
            assert edge['target'] == entry + 16 and edge['confidence'] == 'derived', edge
            assert edge['register'] == reg and edge['definition_site'] == entry
            assert edge['source'] == 'rzil_constant'
            if graph['call_sites']:
                abi = call('inspect_call_arguments', address=hex(edge['site']), **args)['normalized_result']
                assert abi['target'] == edge['target']
    # Only immutable file-backed slots can establish a static target. Register
    # displacements, writable pointers, zero-fill and unbacked values must not.
    for bits in (32, 64):
        base = 0x400000 if bits == 32 else 0x140000000
        for form, reason in [('call', None), ('jump', None), ('writable', 'slot_not_readonly'),
                             ('zero', 'null_pointer'), ('padding', 'not_file_backed'),
                             ('truncated', 'truncated_slot'), ('register', 'indirect_operand'),
                             ('data', 'non_executable_target')]:
            data = image([]) if bits == 32 else pe64()
            slot = 0x11fe if form == 'truncated' else 0x1080
            operand = base + slot if bits == 32 else slot - 0x1006
            data[512:519] = struct.pack('<BBIB', 0xff, 0x25 if form == 'jump' else 0x15, operand, 0xc3)
            if form == 'register':
                data[513] = 0x90
            data[544] = 0xc3
            if form == 'writable':
                struct.pack_into('<I', data, 0x98 + (224 if bits == 32 else 240) + 36, 0xe0000020)
            if form == 'data':
                section = 0x98 + (224 if bits == 32 else 240)
                struct.pack_into('<H', data, 0x86, 2)
                struct.pack_into('<I', data, 0x98 + 56, 0x3000)
                struct.pack_into('<8sIIIIIIHHI', data, section + 40, b'.rdata', 512, 0x2000, 512,
                                 1024, 0, 0, 0, 0, 0x40000040)
                data += bytes(512)
            pointer = 0 if form == 'zero' else base + {'padding': 0x1200, 'data': 0x2000}.get(form, 0x1020)
            struct.pack_into('<I' if bits == 32 else '<Q', data, 640, pointer)
            path = root / ('slot-{}-{}'.format(bits, form))
            path.write_bytes(data)
            opened = call('open_target', path=str(path))
            live = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')
            args = dict(analysis_id=live['analysis_id'], function='entry0')
            graph = call('call_graph', **args)['normalized_result']
            jump = form == 'jump'
            edge, = graph['jumps' if jump else 'callees']
            assert edge['site'] == 0x1000 and graph['call_sites'] == int(not jump)
            chain = call('resolve_thunks', **args)['normalized_result']
            step, = chain['path']
            if reason:
                assert graph['partial'] and graph['unresolved'] == 1
                assert edge['target'] is None and edge['confidence'] == 'unknown', edge
                assert edge['reason'] == step['reason'] == chain['stop'] == reason, (form, edge)
                if form == 'register':
                    assert 'slot' not in edge and 'slot' not in step
                continue
            assert not graph['partial'] and not chain['partial']
            assert chain['last_address'] == 0x1020 and graph['unique_targets'] == int(not jump)
            for item in (edge, step):
                assert item['source'] == 'static_pointer' and item['confidence'] == 'derived'
                assert item['slot'] == slot and item['slot_file_offset'] == 640
                assert item['pointer_width'] == bits // 8 and item['pointer_va'] == pointer
                assert item['target'] == 0x1020 and 'reason' not in item
            if not jump:
                targets = call('resolve_call_targets', **args)['normalized_result']
                assert targets['targets'] == [{k: v for k, v in edge.items() if k != 'forwarding'}]
    opened = call('open_target', path=str(root / 'elf64-x86'))
    bad = root / 'malformed'
    for content, reason, options in [
            (elf('arm')[:30], 'invalid_elf_header', {}),
            (elf('x86')[:-1], 'invalid_target_mapping', {}),
            (mach()[:70], 'invalid_mach_commands', {}),
            (pe64()[:-16], 'invalid_target_mapping', {}),
            (caller(bytes.fromhex('0e00'))[0][:-1], 'invalid_dex_header', {}),
            (wasm()[:5], 'invalid_wasm_header', {}),
            (wasm()[:4] + bytes(4), 'unsupported_wasm_version', {}),
            (wasm()[:-1], 'invalid_wasm_section', {}),
            (wasm()[:-1] + b'\0', 'invalid_wasm_body', {}),
            (wasm()[:29], 'invalid_wasm_function_count', {}),
            (wasm()[:8] + bytes.fromhex('018080808010'), 'invalid_wasm_section', {}),
            (b'\x90\xc3', 'invalid_raw_entry', dict(raw=dict(language='x86', entry_offsets=[2]))),
            (bytes(16), 'invalid_raw_entry', dict(raw=dict(language='x86', entry_offsets=[0, 16]))),
            (bytes(16), 'invalid_raw_entry', dict(raw=dict(language='arm', bits=64, entry_offsets=[1]))),
            (bytes(14), 'invalid_raw_entry', dict(raw=dict(language='arm', bits=64, entry_offsets=[12]))),
            (bytes(16), 'unsupported_raw_config', dict(raw=dict(language='arm', bits=64, compiler='msvc'))),
            (bytes(16), 'unsupported_raw_config', dict(raw=dict(language='x86', bits=32, compiler='gcc')))]:
        bad.write_bytes(content)
        reply = invoke('open_target', path=str(bad), **options)
        assert reply['isError'], (reason, str(reply)[:300])
        error = json.loads(reply['content'][0]['text'])['error']
        assert error == dict(code=reason, session_valid=True), (reason, error)
        assert call('target_session') == opened
    print('Validated eight format/architecture combinations, {} calls'.format(serial))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as process:
            verify(process, Path(directory))
            process.stdin.close()
            assert process.wait(timeout=15) == 0
