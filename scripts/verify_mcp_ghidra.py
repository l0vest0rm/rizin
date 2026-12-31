#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Opt-in integration with a trusted rz-ghidra plugin and local x86/AArch64 Sleigh specs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(proc, root, digest, empty):
    serial = 0

    def call(name, **args):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, str(reply)[:400]
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        assert not result['isError'] and obj == result['structuredContent'], str(obj)[:400]
        return obj

    initial = call('capability_status')
    assert not initial['target_active']
    provider = initial['decompiler']
    assert provider['name'] == 'ghidra' and provider['loaded'], provider
    assert provider['plugin_file_sha256'] == digest
    assert provider['plugin_version_status'] == ('reported' if provider.get('plugin_version') else 'not_reported')
    assert (provider['sleigh_language_count'] == 0) == empty, provider
    for arch, expected in [('x86_64', 'x86:LE:64:'), ('aarch64', 'AARCH64:LE:64:')]:
        target = root / (arch + '.o')
        before = target.read_bytes()
        first = call('open_target', path=str(target))
        live = call('run_analysis', analysis_id=first['analysis_id'], profile='standard')
        assert live['analysis_config']['plugin_file_sha256'] == digest
        support = call('capability_status')['decompiler']
        assert support['target_sleigh_id'].startswith(expected), support
        assert support['target_support'] == ('no_sleigh_languages' if empty else 'language_matched'), support
        args = dict(analysis_id=live['analysis_id'], include=['pseudocode'])
        record = call('analyze_function', function='sym.demo', detail='complete', **args)
        result = record['normalized_result']
        pc = result['pseudocode']
        status = call('capability_status')['decompiler']
        if empty:
            assert result['partial'] and pc['reason'] == 'decompiler_error', pc
            assert pc['diagnostic'] and 'value' not in pc
            assert status['target_support'] == 'observed_failure'
            assert result['instructions']['value']['ops'] and result['cfg']['value']
            blocks = result['cfg']['value']
            span = max(b['address'] + b['size'] for b in blocks) - min(b['address'] for b in blocks)
            assert result['summary']['size'] == span
        else:
            assert status['target_support'] == 'observed_success'
            assert pc['status'] == 'ok' and pc['mapping_status'] == 'ok', str(pc)[:300]
            assert pc['provider_return_type'] and pc['return_type']
            code = pc['value']['code'].encode()
            assert b'return' in code
            variables = pc['variables']
            assert len([v for v in variables if v['kind'] == 'function_parameter' and v.get('type')]) == 2
            assert any(v['kind'] == 'local_variable' and v.get('type') for v in variables)
            assert all(code[v['start']:v['end']] == v['name'].encode() for v in variables)
            forward = {(r['line'], a) for r in pc['line_to_addresses'] for a in r['addresses']}
            reverse = {(n, r['address']) for r in pc['address_to_lines'] for n in r['lines']}
            assert forward == reverse and len(forward) > 2
            assert all(1 <= n <= len(code.splitlines()) for n, _ in forward)
            assert any(a == result['address'] for _, a in forward)
            large = call('analyze_function', function='sym.large', token_budget=4096, **args)
            page = large
            chunks = []
            while not page['delivery']['complete']:
                link = page['delivery']['next']
                page = call(link['tool'], **link['arguments'])
                chunks.append(page['json_chunk'])
            assert len(chunks) > 2
            big = json.loads(''.join(chunks))['pseudocode']
            assert big['status'] == 'ok' and len(big['value']['code'].splitlines()) > 40
            lines = call('inspect_analysis_view', evidence_id=large['evidence_id'], view='lines',
                         path='.pseudocode.value.code', limit=7, token_budget=1024)
            rebuilt = []
            while True:
                assert len(json.dumps(lines['items'], separators=(',', ':')).encode()) <= 1024
                rebuilt.extend(lines['items'])
                if lines['delivery']['complete']:
                    break
                link = lines['delivery']['next']
                lines = call(link['tool'], **link['arguments'])
            assert [r['line'] for r in rebuilt] == list(range(1, len(rebuilt) + 1))
            assert ''.join(r['text'] for r in rebuilt) == big['value']['code']
            batch = call('analyze_functions', functions=['sym.demo', 'sym.demo'], detail='complete', **args)
            assert all(x['result']['pseudocode']['status'] == 'ok' for x in batch['normalized_result']['items'])
        if not empty and '--deadline-ms' in sys.argv:
            serial += 1
            deadline = int(sys.argv[sys.argv.index('--deadline-ms') + 1])
            packet = dict(jsonrpc='2.0', id=serial, method='tools/call',
                          params=dict(name='analyze_function', arguments=dict(args, function='sym.large'),
                                      _meta=dict(timeout_ms=deadline)))
            proc.stdin.write(json.dumps(packet) + '\n')
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline())
            assert reply['id'] == serial and reply.get('error', {}).get('code') == -32003, str(reply)[:300]
            data = reply['error']['data']
            assert data['session_state'] == 'discarded' and 'partial_evidence_id' in data, data
            assert not call('target_session')['active']
            link = data['next']
            partial = call(link['tool'], **link['arguments'])
            staged = partial['normalized_result']
            assert staged['pseudocode']['reason'] == 'deadline_exceeded'
            assert staged['instructions']['value']['ops'] and 'value' not in staged['pseudocode']
        else:
            call('close_target')
        assert before == target.read_bytes()
        if not empty:
            search = call('search_pseudocode', evidence_id=record['evidence_id'], pattern='return')
            assert search['items'] and search['items'][0]['line'] >= 1
    if sys.platform == 'darwin' and not empty:
        first = call('open_target', path='/bin/ls')
        live = call('run_analysis', analysis_id=first['analysis_id'], profile='fast')
        record = call('analyze_function', analysis_id=live['analysis_id'], function='entry0',
                      include=['pseudocode'], detail='complete')
        facet = record['normalized_result']['pseudocode']
        assert facet['status'] == 'ok' and facet['mapping_status'] == 'ok'
        assert facet['value']['code'] and facet['address_to_lines'] and facet['line_to_addresses']
        call('close_target')
    return serial


def main(binary, plugin, home):
    assert plugin.is_file() and home.is_dir()
    digest = hashlib.sha256(plugin.read_bytes()).hexdigest()
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        blank = root / 'no-specs'
        blank.mkdir()
        source = root / 'fixture.c'
        source.write_text('int demo(int x, int y) { volatile int z=x+y; if(z>10) return z*2; return z+3; }\n'
                          'int large(volatile int *p) {\n' +
                          ''.join('p[{0}] = p[{0}] + {0};\n'.format(i) for i in range(80)) +
                          'return p[0]; }\n')
        for arch in ('x86_64', 'aarch64'):
            subprocess.run(['clang', '-target', arch + '-linux-gnu', '-gdwarf-4', '-O0', '-c', str(source),
                            '-o', str(root / (arch + '.o'))], check=True)
        for specs in (home, blank):
            env = dict(os.environ, RZ_MCP_GHIDRA_PLUGIN=str(plugin), SLEIGHHOME=str(specs))
            with subprocess.Popen([binary], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  universal_newlines=True) as proc:
                total += check(proc, root, digest, specs == blank)
                proc.stdin.close()
                assert proc.wait(timeout=15) == 0
    print('Validated native rz-ghidra on x86-64 and AArch64: {} requests'.format(total))


if __name__ == '__main__':
    main(sys.argv[1], Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve())
