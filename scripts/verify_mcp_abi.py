# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Inspect compiler-generated call sites on two ABIs, without running the images."""
import json
import subprocess
import sys


def verify_raw(root, opened, call, linker):
    """Link two independent callers at known offsets without a container or symbols."""
    (root / 'raw.c').write_text("""
__attribute__((section(".leaf"), noinline)) long leaf(long x) { return x + 1; }
__attribute__((section(".one"))) long one(long x) { return leaf(x) + 1; }
__attribute__((section(".two"))) long two(long x) { return leaf(x) + 2; }
""")
    (root / 'raw.ld').write_text("""
SECTIONS {
    .one 0x1000 : { *(.one) }
    .two 0x1040 : { *(.two) }
    .leaf 0x1080 : { *(.leaf) }
    /DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) }
}
""")
    subprocess.run(['clang', '--target=x86_64-linux-gnu', '-c', '-O0', '-fno-pic',
                    '-fno-asynchronous-unwind-tables', 'raw.c', '-o', 'raw.o'], cwd=str(root), check=True)
    subprocess.run([linker, '-flavor', 'gnu', '--oformat=binary', '-T', 'raw.ld', 'raw.o', '-o', 'raw.bin'],
                   cwd=str(root), check=True)
    raw = dict(language='x86', bits=64, compiler='clang', base=4096, entry_offsets=[64, 0])
    key = opened(root / 'raw.bin', raw=raw)
    key = call('run_analysis', analysis_id=key, profile='standard')['analysis_id']
    for entry in ('0x1000', '0x1040'):
        args = dict(analysis_id=key, function=entry, detail='complete')
        edge, = call('call_graph', **args)['normalized_result']['callees']
        assert edge['target'] == 0x1080, edge
        abi = call('inspect_call_arguments', address=hex(edge['site']), **args)['normalized_result']
        assert abi['calling_convention'] == 'amd64' and abi['candidates'][0]['variable'] == 'rdi'


def verify(root, opened, call):
    if '--rust-lld' not in sys.argv:
        return
    linker = sys.argv[sys.argv.index('--rust-lld') + 1]
    verify_raw(root, opened, call, linker)
    for windows in [False, True]:
        target = 'x86_64-pc-windows-msvc' if windows else 'x86_64-linux-gnu'
        flags = (['link', '/entry:main', '/subsystem:console', '/nodefaultlib', '/debug:dwarf', '/out:abi.exe']
                 if windows else ['gnu', '-o', 'abi.exe', '-e', 'main'])

        def inspect(source, optimize=False, dwarf5=False):
            (root / 'abi.c').write_text('typedef long long I;\n' + source)
            subprocess.run(['clang', '--target=' + target, '-gdwarf-5' if dwarf5 else '-gdwarf-4', '-O2' if optimize else '-O0',
                            '-fno-pic', '-c', 'abi.c', '-o', 'abi.obj'], check=True, cwd=str(root))
            subprocess.run([linker, '-flavor'] + flags + ['abi.obj'], check=True, cwd=str(root))
            key = opened(root / 'abi.exe')
            key = call('run_analysis', analysis_id=key, profile='standard')['analysis_id']
            rows = call('query_debug_types', analysis_id=key, declaration_kind='function',
                        detail='complete')['normalized_result']['declarations']
            defs = {row['name']: row for row in rows if row['address'] is not None}
            args = dict(analysis_id=key, function=hex(defs['main']['address']))
            edge, = call('call_graph', detail='complete', **args)['normalized_result']['callees']
            assert edge['target'] == defs['apply']['address'], edge
            args['address'] = hex(edge['site'])
            record = call('inspect_call_arguments', detail='complete', **args)
            abi = record['normalized_result']
            assert abi['signature']['die_offset'] == defs['apply']['die_offset'], abi
            assert abi['runtime_argument_count'] is None and abi['partial']
            assert abi['calling_convention'] == ('ms' if windows else 'amd64')
            return abi, defs, args, record['evidence_id']

        abi, defs, args, key = inspect(
            'I apply(I a,I b,I c,I d,I e,I f,I g,I h) {return a+b+c+d+e+f+g+h;}\n'
            'int main(void) {return apply(1,2,3,4,5,6,7,8);}\n')
        assert not abi['actual_arguments'] and abi['argument_evidence'] == 'call_site_unavailable'
        assert abi['signature']['fixed_parameters'] == 8 and not abi['signature']['variadic']
        regs, stack = abi['candidates'], abi['stack_candidates']
        assert [r['variable'] for r in regs] == (['rcx', 'rdx', 'r8', 'r9'] if windows else
                                                  ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'])
        assert set(abi['clobbered_gprs']) == {r['variable'] for r in regs} | {'rax', 'r10', 'r11'}
        assert [r['caller_rsp_offset'] for r in stack] == ([32, 40, 48, 56] if windows else [0, 8])
        assert all(r['callee_rsp_offset'] == r['caller_rsp_offset'] + 8 for r in stack)
        for i, row in enumerate(regs + stack):
            assert row['index'] == i and row['classification'] == 'declared_parameter', row
            assert row['parameter_name'] == 'abcdefgh'[i] and row['parameter_type'] == 'I'
            assert row['die_offset'] == defs['apply']['variables'][i]['die_offset']
            assert row['constant_bits'] == i + 1 and row['source']['kind'] == 'instruction'
        findings = call('inspect_analysis_view', view='findings', evidence_id=key)['items']
        claims = {r['path']: r for r in findings}
        assert claims['.signature']['basis'] == 'observed'
        assert claims['.signature']['die_offset'] == defs['apply']['die_offset']
        assert claims['.stack_candidates[0]']['basis'] == 'derived'
        assert claims['.stack_candidates[0]']['die_offset'] == stack[0]['die_offset']
        assert claims['.stack_candidates[0]']['caller_rsp_offset'] == stack[0]['caller_rsp_offset']
        assert claims['.stack_candidates[0]']['callee_rsp_offset'] == stack[0]['callee_rsp_offset']
        page = call('inspect_call_arguments', token_budget=1024, **args)
        chunks = []
        while not page['delivery']['complete']:
            link = page['delivery']['next']
            page = call(link['tool'], **link['arguments'])
            chunks.append(page['json_chunk'])
        assert json.loads(''.join(chunks)) == abi

        abi, defs, args, key = inspect(
            'typedef I (*Callback)(void); I inc(void) {return 9;}\n'
            '__attribute__((noinline)) I apply(Callback cb) {return cb();}\n'
            'int main(void) {return 1 + apply(inc);}\n', optimize=True)
        cb = abi['candidates'][0]
        assert cb['parameter_kind'] == 'function_pointer' and cb['parameter_type'] == 'Callback'
        assert cb['callback_address'] == defs['inc']['address']
        jump = cb['contextual_transfer']
        assert jump['kind'] == 'jump' and jump['target'] == cb['callback_address']
        claims = call('inspect_analysis_view', view='findings', evidence_id=key, limit=64)['items']
        transfer, = [v for v in claims if v['path'] == '.candidates[0].contextual_transfer']
        assert transfer['site'] == abi['site'] and transfer['callee_site'] == jump['site']
        assert transfer['target'] == cb['callback_address'] and transfer['basis'] == 'derived'
        # This caller's callback is not an unconditional property of apply().
        inner = call('call_graph', analysis_id=args['analysis_id'], function=hex(defs['apply']['address']),
                     detail='complete')['normalized_result']
        assert inner['jumps'][0]['site'] == jump['site'] and inner['jumps'][0]['target'] is None

        abi, _, _, _ = inspect('int _fltused; I apply(double d, I i) {return i;}\nint main(void) {return apply(1.0, 2);}\n')
        assert abi['signature']['reason'] == 'unsupported_parameter_class', abi
        assert all('parameter_name' not in r for r in abi['candidates'])

        abi, _, _, _ = inspect('I apply(I first, ...) {return first;}\nint main(void) {return apply(1, 2);}\n')
        assert abi['signature']['variadic'] and abi['signature']['fixed_parameters'] == 1
        assert abi['candidates'][0]['classification'] == 'declared_parameter'
        assert abi['candidates'][1]['classification'] != 'declared_parameter'


        abi, _, args, key = inspect(
            '__attribute__((noinline)) int apply(int x,int y,...) {return x+y;}\n'
            'int main(void) {return apply(41,3,20)+1;}\n', optimize=True, dwarf5=True)
        assert abi['signature']['fixed_parameters'] == 2 and abi['signature']['variadic']
        assert abi['argument_evidence'] == 'call_site_parameters'
        actual = sorted(abi['actual_arguments'], key=lambda r: r['register_slot'])
        assert [v['constant_bits'] for v in actual] == [41, 3, 20], abi
        assert len({v['call_site_die_offset'] for v in actual}) == 1
        assert abi['call_site_die_offset'] == actual[0]['call_site_die_offset'] and not abi['argument_scan_truncated']
        for i, arg in enumerate(actual):
            assert abi['candidates'][i]['variable'] == arg['variable']
            assert arg['basis'] == 'declared' and arg['source'] == 'DWARF'
        claims = call('inspect_analysis_view', view='findings', evidence_id=key)['items']
        described = [r for r in claims if r['path'].startswith('.actual_arguments[')]
        assert {r['die_offset'] for r in described} == {v['die_offset'] for v in actual}
        assert all(r['basis'] == 'observed' and r['source'] == 'DWARF' for r in described)

        # Keep the parameter DIE and location, but replace its one-byte literal by a truncated constu.
        data = (root / 'abi.exe').read_bytes()
        pattern = bytes([1, 0x58 if windows else 0x51, 1, 0x44])
        assert data.count(pattern) == 1
        damaged = root / 'bad-argument.exe'
        damaged.write_bytes(data.replace(pattern, pattern[:-1] + bytes([0x10])))
        new = opened(damaged)
        args['analysis_id'] = call('run_analysis', analysis_id=new, profile='standard')['analysis_id']
        broken = call('inspect_call_arguments', detail='complete', **args)
        result = broken['normalized_result']
        assert result['argument_evidence'] == 'partial'
        bad, = [v for v in result['actual_arguments'] if v['register_slot'] == 2]
        assert 'constant_bits' not in bad and bad['value_reason'] == 'nonliteral_or_unavailable'
        facts = call('inspect_analysis_view', view='findings', evidence_id=broken['evidence_id'], limit=64)['items']
        fact, = [r for r in facts if r.get('die_offset') == bad['die_offset']]
        assert fact['status'] == 'partial' and fact['reason'] == bad['value_reason']
        assert not any(row['status'] == 'conflict' for row in facts)

        # Only the DWARF literal differs. Neither side proves what ran.
        mismatch = root / 'different-literal.exe'
        mismatch.write_bytes(data.replace(pattern, pattern[:-1] + bytes([0x43])))
        new = opened(mismatch)
        args['analysis_id'] = call('run_analysis', analysis_id=new, profile='standard')['analysis_id']
        conflict = call('inspect_call_arguments', detail='complete', **args)
        view = conflict['normalized_result']
        index, = [i for i, r in enumerate(view['actual_arguments']) if r['register_slot'] == 2]
        assert view['actual_arguments'][index]['constant_bits'] == 19 and view['candidates'][2]['constant_bits'] == 20
        facts = call('inspect_analysis_view', view='findings', evidence_id=conflict['evidence_id'], limit=64)['items']
        fact, = [row for row in facts if row['status'] == 'conflict']
        assert fact['reason'] == 'constant_bits_differ' and fact['site'] == view['site']
        assert fact['left_path'] == '.actual_arguments[{}].constant_bits'.format(index)
        assert fact['right_path'] == '.candidates[2].constant_bits'
        assert fact['left_source'] == 'DWARF' and fact['right_source'] == 'SSA'
