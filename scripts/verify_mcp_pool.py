#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Isolate worker failures, deadlines and queues using local synthetic targets."""
import hashlib
import json
import os
import pathlib
import signal
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from verify_mcp_graph import image


def request(key, tool, **args):
    return dict(jsonrpc='2.0', id=key, method='tools/call', params=dict(name=tool, arguments=args))


def verify_frames(binary):
    def ping(data):
        return b'{"jsonrpc":"2.0","id":1,"method":"ping","params":' + data + b'}\n'

    # The envelope itself contributes one container, three commas and one nesting level.
    wire = b''.join(ping(data) for data in (b'"\xff"', b'[' * 63 + b']' * 63, b'[' * 64 + b']' * 64,
                                             b'[0' + b',0' * (32768 - 5) + b']',
                                             b'[0' + b',0' * (32768 - 4) + b']', b'{}'))
    replies = subprocess.check_output([binary], input=wire, timeout=15)
    codes = [json.loads(line).get('error', {}).get('code') for line in replies.splitlines()]
    assert codes == [-32700, None, -32700, None, -32700, None], codes

    payload = json.dumps(request(5, 'target_session')).encode()
    for case in ('ok', 'wrong_worker', 'wrong_type', 'wrong_length', 'two_values', 'short'):
        worker = subprocess.Popen([binary, '--worker'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        body = payload + (b'{}' if case == 'two_values' else b'')
        kind = 'R' if case == 'wrong_type' else 'Q'
        header = 'RZM1 {} {:08x} {:08x}:'.format(
            kind, worker.pid + (case == 'wrong_worker'), len(body) + (case == 'wrong_length'))
        output, _ = worker.communicate(header.encode() + body + (b'' if case == 'short' else b'\n'),
                                       timeout=15)
        if case == 'ok':
            prefix, message = output.rstrip(b'\n').split(b':', 1)
            assert prefix == 'RZM1 R {:08x} {:08x}'.format(worker.pid, len(message)).encode()
            reply = json.loads(message)
            assert reply['id'] == 5 and not reply['failed']
            assert not json.loads(reply['payload'])['active']
        else:
            assert not output, case


def inherited_marker(pid, marker):
    """Check kernel object identity, not just a numerical handle that may be reused."""
    import _winapi
    import ctypes
    compare = ctypes.windll.kernelbase.CompareObjectHandles
    compare.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    owner = _winapi.OpenProcess(0x0040, False, pid)  # PROCESS_DUP_HANDLE
    try:
        try:
            copy = _winapi.DuplicateHandle(owner, marker, _winapi.GetCurrentProcess(), 0, False,
                                           _winapi.DUPLICATE_SAME_ACCESS)
        except OSError as error:
            if error.winerror == 6:  # ERROR_INVALID_HANDLE
                return False
            raise
        try:
            return bool(compare(marker, copy))
        finally:
            _winapi.CloseHandle(copy)
    finally:
        _winapi.CloseHandle(owner)


def verify_windows_handles(binary, directory):
    """Only the supervisor may receive the deliberately inherited test file."""
    import _winapi
    import msvcrt
    target = directory / 'isolation.exe'
    target.write_bytes(image([(0, 'c3')]))
    with tempfile.TemporaryFile(dir=str(directory)) as file:
        marker = msvcrt.get_osfhandle(file.fileno())
        os.set_handle_inheritable(marker, True)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {'handle_list': [marker]}
        with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              startupinfo=startup, close_fds=True, universal_newlines=True) as proc:
            os.set_handle_inheritable(marker, False)
            proc.stdin.write(json.dumps(request(1, 'open_target', path=str(target))) + '\n')
            proc.stdin.flush()
            session = json.loads(proc.stdout.readline())['result']['structuredContent']
            pid = int(session['session_id'].split(':')[1])
            child = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            try:
                assert inherited_marker(proc.pid, marker)
                assert not inherited_marker(pid, marker)
                stdout, stderr = proc.communicate(timeout=10)
                assert proc.returncode == 0 and not stdout, (stdout, stderr)
                assert _winapi.WaitForSingleObject(child, 0) == _winapi.WAIT_OBJECT_0
            finally:
                _winapi.CloseHandle(child)


def verify_running_image(binary, directory):
    """The launcher cannot redirect worker selection by changing argv[0]."""
    digest = hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest()
    decoy = str(directory / 'not-the-executable')
    packets = [request(1, 'server_status'), request(2, 'target_session')]
    run = subprocess.run([decoy], executable=binary, check=True, timeout=10,
                         input=''.join(json.dumps(msg) + '\n' for msg in packets),
                         stdout=subprocess.PIPE, universal_newlines=True)
    state, worker = [json.loads(line)['result']['structuredContent'] for line in run.stdout.splitlines()]
    assert state['build_id'] == digest and not worker['active']
    doctor = subprocess.check_output([decoy, '--doctor'], executable=binary, timeout=10)
    assert json.loads(doctor)['build_id'] == digest


def verify_posix_isolation(binary, driver, directory):
    import fcntl

    # An absent stderr must not let descriptor 2 alias a worker protocol pipe.
    run = subprocess.run([sys.executable, '-c', 'import os,sys;os.close(2);os.execvp(sys.argv[1],sys.argv[1:])',
                          binary], input=json.dumps(request(3, 'target_session')) + '\n', timeout=10,
                         stdout=subprocess.PIPE, universal_newlines=True, check=True)
    assert not json.loads(run.stdout)['result']['structuredContent']['active']

    # Pass a high, non-CLOEXEC file descriptor into the supervisor. A control
    # launch proves the test interpreter itself does not discard this marker.
    peer = directory / 'descriptor-peer'
    peer.write_text("""#!/usr/bin/env python3
import os, sys
fd = int(os.environ['MARKER_FD'])
try:
    inherited = os.path.samestat(os.fstat(fd), os.stat(os.environ['MARKER_PATH']))
except OSError:
    inherited = False
if sys.argv[1:] == ['--worker']:
    packet = sys.stdin.buffer.readline()
    assert packet.startswith(b'RZM1 Q ')
print('marker-inherited' if inherited else 'marker-absent', file=sys.stderr, flush=True)
""")
    peer.chmod(0o700)
    marker = directory / 'descriptor-marker'
    with marker.open('wb') as stream:
        fd = fcntl.fcntl(stream.fileno(), fcntl.F_DUPFD, 128)
        try:
            env = dict(os.environ, MARKER_FD=str(fd), MARKER_PATH=str(marker))
            opts = dict(pass_fds=(fd,), env=env, timeout=10, stderr=subprocess.PIPE,
                        universal_newlines=True, check=True, stdout=subprocess.PIPE)
            control = subprocess.run([str(peer)], **opts)
            assert control.stderr.strip() == 'marker-inherited', control.stderr
            child = subprocess.run([str(driver), str(peer)], input=json.dumps(request(4, 'target_session')) + '\n',
                                   **opts)
            assert child.stderr.strip() == 'marker-absent', child.stderr
            assert json.loads(child.stdout)['error']['code'] == -32004
        finally:
            os.close(fd)


def verify_native_faults(driver, target):
    """Use the same executable for supervisor and worker, including on Windows."""
    for mode in ('truncate', 'stall', 'hang', 'fail'):
        with subprocess.Popen([str(driver), str(driver)], env=dict(os.environ, RZ_MCP_FIXTURE_FAULT=mode),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True) as proc:
            def exchange(*packets):
                proc.stdin.write(''.join(json.dumps(packet) + '\n' for packet in packets))
                proc.stdin.flush()
                replies = [json.loads(proc.stdout.readline()) for _ in packets]
                assert [r['id'] for r in replies] == [p['id'] for p in packets], replies
                return replies

            opening = request(1, 'open_target', path=str(target))
            if mode == 'stall':
                opening['params']['_meta'] = dict(timeout_ms=500)
                opened, queued = exchange(opening, request(2, 'target_session'))
                assert opened['error']['code'] == -32003 and queued['error']['code'] == -32001
            elif mode == 'truncate':
                opened, = exchange(opening)
                assert opened['error']['code'] == -32004
                retry, = exchange(request(2, 'open_target', path=str(target)))
                assert retry['error']['code'] == -32004
            else:
                opened, = exchange(opening)
                session = opened['result']['structuredContent']
                pid = int(session['session_id'].split(':')[1])
                if os.name == 'nt':
                    import _winapi
                    child = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
                try:
                    closed, queued = exchange(request(2, 'close_target'), request(3, 'open_target', path=str(target)))
                    assert not closed['result']['structuredContent']['active']
                    if mode == 'fail':
                        retry, = exchange(request(4, 'open_target', path=str(target)))
                        for reply in (queued, retry):
                            assert reply['error']['code'] == -32008
                            assert reply['error']['data']['action'] == 'restart_supervisor'
                    else:
                        fresh = queued['result']['structuredContent']
                        assert fresh['active'] and fresh['analysis_id'] != session['analysis_id']
                    if os.name == 'nt':
                        assert _winapi.WaitForSingleObject(child, 0) == _winapi.WAIT_OBJECT_0
                    else:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            pass
                        else:
                            raise AssertionError('worker survived close_target')
                finally:
                    if os.name == 'nt':
                        _winapi.CloseHandle(child)
            status, = exchange(request(5, 'server_status'))
            slot = status['result']['structuredContent']['slots'][0]
            assert slot['pending_bytes'] == slot['queued'] == 0
            assert slot['quarantined'] == (mode == 'fail') and slot['cleanup_failures'] == int(mode == 'fail')
            assert slot['starts'] == (1 if mode in ('fail', 'stall') else 2) and slot['running'] == (mode == 'hang')
            stdout, stderr = proc.communicate(timeout=10)
            assert proc.returncode == int(mode == 'fail') and not stdout, (mode, stdout, stderr)
            assert stderr.count('cleanup unconfirmed') == int(mode == 'fail'), stderr
            assert stderr.count('cleanup timed out') == (2 if mode == 'hang' else 0), stderr


def verify_shutdown(binary, directory, driver):
    """An idle worker must be reaped even when it cannot process EOF."""
    target = directory / 'shutdown.exe'
    target.write_bytes(image([(0, 'c3')]))
    for stalled in ([False, True] if os.name == 'posix' else [False]):
        with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True) as proc:
            proc.stdin.write(json.dumps(request(1, 'open_target', path=str(target))) + '\n')
            proc.stdin.flush()
            session = json.loads(proc.stdout.readline())['result']['structuredContent']
            pid = int(session['session_id'].split(':')[1])
            if stalled:
                os.kill(pid, signal.SIGSTOP)
            stdout, stderr = proc.communicate(timeout=10)
            assert proc.returncode == 0 and not stdout, (stdout, stderr)
            assert ('cleanup timed out' in stderr) == stalled, stderr
            assert 'cleanup unconfirmed' not in stderr
            if os.name == 'posix':
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    continue
                raise AssertionError('worker still alive after EOF')

    if driver:
        verify_native_faults(driver, target)
    if os.name == 'posix':
        verify_supervisor_replies(driver, directory, target, session)


def verify_memory(binary, directory):
    """Discard exactly the active worker and its queue, including on restart."""
    if sys.platform not in ('linux', 'darwin', 'win32'):
        return
    for invalid in ('0', '-1', '128MB', str((1 << 30) + 1)):
        pool_invalid = str((2 << 30) + 1) if invalid.isdigit() and int(invalid) else invalid
        run = subprocess.run([binary], env=dict(os.environ, RZ_MCP_WORKER_RSS_BYTES=invalid,
                                                RZ_MCP_POOL_RSS_BYTES=pool_invalid),
                             input=json.dumps(request(1, 'server_status')) + '\n',
                             stdout=subprocess.PIPE, universal_newlines=True, timeout=10, check=True)
        memory = json.loads(run.stdout)['result']['structuredContent']['worker_memory']
        assert memory['limit_bytes'] == 1 << 30 and memory['pool_limit_bytes'] == 2 << 30, memory
        assert memory['pool_peak_bytes'] == memory['pool_discards'] == memory['pool_bytes'] == 0
    for per_worker in (True, False):
        check_memory_restart(binary, directory, per_worker)


def check_memory_restart(binary, directory, per_worker):
    # When both limits trip, the single-worker breach takes precedence.
    env = dict(os.environ, RZ_MCP_WORKER_RSS_BYTES='1' if per_worker else str(1 << 30),
               RZ_MCP_POOL_RSS_BYTES='1')
    with subprocess.Popen([binary], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True) as proc:
        for attempt in (1, 2):
            packets = [request(1, 'open_target', path=str(directory / 'shutdown.exe')),
                       request(2, 'target_session')]
            proc.stdin.write(''.join(json.dumps(packet) + '\n' for packet in packets))
            proc.stdin.flush()
            active, queued = [json.loads(proc.stdout.readline()) for _ in packets]
            assert active['id'] == 1 and active['error']['code'] == -32007, active
            data = active['error']['data']
            assert data['action'] == 'reduce_worker_memory' and not data['retryable']
            assert data['session_state'] == 'discarded' and data['next']['tool'] == 'server_status'
            assert queued['id'] == 2 and queued['error']['code'] == -32001, queued
            proc.stdin.write(json.dumps(request(3, 'server_status')) + '\n')
            proc.stdin.flush()
            state = json.loads(proc.stdout.readline())['result']['structuredContent']
            memory = state['worker_memory']
            assert memory['limit_bytes'] == (1 if per_worker else 1 << 30)
            assert memory['pool_limit_bytes'] == 1 and memory['pool_bytes'] == 0
            slot = state['slots'][0]
            assert memory['pool_discards'] == slot['pool_discards'] == (0 if per_worker else attempt)
            assert memory['pool_peak_bytes'] == slot['rss_peak_bytes']
            assert slot['starts'] == slot['failures'] == slot['rss_discards'] == attempt, slot
            assert not slot['busy'] and not slot['running'] and 'rss_bytes' not in slot
            assert slot['rss_peak_bytes'] > 1 and slot['queued'] == slot['pending_bytes'] == 0
        stdout, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 0 and not stdout, (stdout, stderr)


def verify_supervisor_replies(driver, directory, target, session):
    """Only the non-installed driver accepts an explicit test peer."""
    peer = directory / 'test-peer'
    peer.write_text("""#!/usr/bin/env python3
import json, os, sys
assert sys.argv[1:] == ['--worker']
packet = json.loads(sys.stdin.buffer.readline()[25:])
case = packet['id']
state = json.loads(open(sys.argv[0] + '.json', encoding='utf-8').read())
pid = os.getpid()
parts = state['session_id'].split(':')
parts[1] = str(pid + (case == 'wrong_session'))
state['session_id'] = ':'.join(parts)
state['analysis_id'] = state['session_id'] + ':' + str(state['revision'])
reply = dict(id=case, failed=False)
if case == 'pool_neighbor':
    pressure = bytearray(b'x') * (76 << 20)
elif case == 'pool_pressure':
    pressure = bytearray(b'x') * (64 << 20)
elif case == 'wrong_revision':
    state['revision'] += 1
elif case == 'wrong_target_size':
    state['target_size'] = -1
elif case == 'wrong_digest':
    state['target_id'] = '0' * 64
elif case in ('wrong_entries', 'wrong_abi'):
    state['analysis_config'].update(raw=packet['params']['arguments']['raw'], architecture='x86',
                                    bits=64, loader='any', base=4096, big_endian=False,
                                    entry_addresses=[4096, 4105 if case == 'wrong_entries' else 4104],
                                    skip_leading_nops=False, cpp_abi='msvc',
                                    calling_convention='amd64' if case == 'wrong_abi' else 'ms')
elif case == 'invalid_reports':
    state['analysis_config'].update(loader='mach064', architecture='x86', bits=64)
elif case == 'missing_config':
    del state['analysis_config']
elif case == 'wrong_id':
    reply['id'] = 42
elif case == 'mixed_frame':
    reply['step'] = 1
elif case == 'wrong_type':
    reply['failed'] = 0
elif case == 'bad_cache':
    reply['cache_bytes'] = 1
elif case == 'bad_validity':
    reply['failed'] = True
    state = dict(error=dict(code='provider_failed', session_valid='false'))
reply['payload'] = json.dumps(state)
if case == 'duplicate_state':
    reply['payload'] = reply['payload'].replace('"analysis_config": {', '"analysis_config": {"profile": "none", ')
elif case == 'nul_state':
    state['session_id'] += chr(0) + 'tail'
    reply['payload'] = json.dumps(state)
elif case == 'oversized_tree':
    reply['payload'] = reply['payload'][:-1] + ', "extra": [' + '0,' * 524288 + '0]}'
body = json.dumps(reply)
if case == 'duplicate_envelope':
    body = body[:-1] + ', "failed": true}'
if case.startswith('fragment_'):
    import time
    frame = 'RZM1 R {:08x} {:08x}:'.format(pid, len(body))
    if case == 'fragment_limit':
        frame = 'RZM1 R {:08x} 01000001:'.format(pid)
    elif case == 'fragment_zero':
        frame = 'RZM1 R {:08x} 00000000:'.format(pid)
    elif case == 'fragment_wrong_pid':
        frame = 'RZM1 R {:08x} 00000010:'.format(pid + 1)
    elif case == 'fragment_wrong_type':
        frame = 'RZM1 Q {:08x} 00000010:'.format(pid)
    elif case == 'fragment_bad_hex':
        frame = 'RZM1 R {:08x} 0000000z:'.format(pid)
    elif case == 'fragment_nul':
        frame += chr(0)
    elif case == 'fragment_overrun':
        frame += body + 'x'
    sys.stdout.write(frame)
    sys.stdout.flush()
    # No newline and no EOF: invalid headers must fail before the request deadline.
    time.sleep(5)
elif case == 'split_maximum':
    import time
    frame = 'RZM1 R {:08x} 01000000:'.format(pid)
    for fragment in (frame[:3], frame[3:24], frame[24:], ' ' * ((1 << 24) - len(body)), body, chr(10)):
        sys.stdout.write(fragment)
        sys.stdout.flush()
        time.sleep(0.01)
else:
    print('RZM1 R {:08x} {:08x}:{}'.format(pid, len(body), body), flush=True)
def disassembly():
    block = dict(address=4096, size=1, instruction_count=1)
    op = dict(offset=4096, size=1, opcode='ret', type='ret', bytes='c3')
    value = dict(addr=4096, name='entry0', size=1, blocks=[block], ops=[op])
    return dict(status='ok', basis='derived', value=value)


if case == 'reference_pages':
    def respond(command, value):
        data = json.dumps(dict(id=command['id'], failed=False, payload=json.dumps(value)))
        print('RZM1 R {:08x} {:08x}:{}'.format(pid, len(data), data), flush=True)

    command = json.loads(sys.stdin.buffer.readline()[25:])
    assert command['params']['name'] == 'run_analysis'
    state['revision'] += 1
    key = state['session_id'] + ':' + str(state['revision'])
    state.update(analysis_id=key, analysis_profile='standard', requested_profile='standard')
    state['analysis_config']['profile'] = 'standard'
    respond(command, state)
    for line in sys.stdin.buffer:
        command = json.loads(line[25:])
        test = command['id']
        if test.startswith('walk_'):
            nodes = [dict(address=4096 + n, depth=n) for n in range(3)]
            first = dict(caller=4096, callee=4097, site=4096, target=4097,
                         source='call_xref', confidence='derived')
            second = dict(first, caller=4097, callee=4098, site=4097, target=4098)
            edges = [first, second]
            walk = dict(status='ok', root=4096, nodes=nodes, edges=edges, partial=False,
                        truncated=False, unresolved_refs=0, index_steps=6, max_index_steps=131072,
                        index_exhausted=False, limitations='indexed calls only')
            if command['params']['name'] == 'find_call_paths':
                walk.update(destination=4098, found=True, paths=[[first, second]])
            if test == 'walk_unknown':
                walk.update(status='no_match', found=False, paths=[])
            elif test == 'walk_wrong_site':
                walk['paths'] = [[dict(first, site=4066), second]]
            elif test == 'walk_shortcut':
                walk['paths'] = [[dict(first, callee=4098)]]
            elif test == 'walk_missing':
                edges.insert(1, dict(first, site=4100))
            elif test == 'walk_repeat':
                walk['paths'] *= 2
            elif test in ('walk_limit', 'walk_limited'):
                edges.insert(1, dict(first, site=4100))
                if test == 'walk_limited':
                    walk.update(partial=True, truncated=True, status='partial')
            elif test == 'walk_duplicate':
                nodes.append(dict(nodes[1]))
            elif test == 'walk_orphan':
                nodes.append(dict(address=4100, depth=2))
            elif test == 'walk_depth':
                nodes[1]['depth'] = 2
            elif test == 'walk_name':
                nodes[1]['name'] = 7
            elif test == 'walk_endpoint':
                first['callee'] = 4100
            elif test == 'walk_negative':
                second['site'] = -1
            elif test == 'walk_forged':
                first.update(source='retained_call', evidence_id='not-an-input', path='.edges[0]')
            elif test == 'walk_order':
                edges.reverse()
            elif test == 'walk_duplicate_site':
                edges.insert(1, dict(first))
            elif test == 'walk_false_cut':
                walk.update(partial=True, truncated=True, status='partial')
            elif test == 'walk_undercharge':
                walk.update(index_steps=1)
            elif test == 'walk_reverse':
                for edge in edges:
                    edge['caller'], edge['callee'] = edge['callee'], edge['caller']
            respond(command, walk)
            continue
        rows = [dict(site=4200+i, target=4096, kind='CALL', source='analysis', basis='derived') for i in range(64)]
        args = dict(analysis_id=key, procedure='0x1000', offset=64, limit=64, token_budget=65536)
        action = dict(tool='procedure_references', arguments=args)
        page = dict(address=4096, status='ok', total=65, offset=0, limit=64, next_offset=64,
                    items=rows, limitations='test', next=action)
        if test == 'address':
            page['address'] = 4097
            args['procedure'] = '0x1001'
            for row in rows:
                row['target'] = 4097
        elif test == 'duplicate':
            rows[1] = rows[0]
        elif test == 'bad_target':
            rows[0]['target'] = 8192
        elif test == 'negative_site':
            rows[0]['site'] = -2
        elif test == 'bad_kind':
            rows[0]['kind'] = 'imagined'
        elif test == 'bad_source':
            rows[0]['source'] = 'runtime'
        elif test == 'no_match':
            page['status'] = 'no_match'
        elif test == 'missing_next':
            del page['next']
        elif test == 'bad_tool':
            action['tool'] = 'analyze_function'
        elif test == 'bad_version':
            args['analysis_id'] = 'old'
        elif test == 'bad_budget':
            args['token_budget'] = 1024
        elif test == 'bad_selector':
            args['procedure'] = '0x1001'
        elif test == 'skip':
            args['offset'] = 65
        elif test == 'repeat':
            args['offset'] = 0
        elif test == 'bad_limit':
            args['limit'] = 100
        elif test == 'extra_handle':
            args['handle'] = 'stale'
        if command['params']['name'] == 'analyze_function':
            facet = dict(status='partial', basis='derived', value=page, reason='reference_limit')
            if test == 'false_complete':
                facet = dict(status='ok', basis='derived', value=page)
            elif test == 'old_shape':
                facet = dict(status='ok', basis='derived', value=[])
            page = dict(function_handle=key + ':function:0', address=4096, name='entry0', xrefs=facet,
                        summary=dict(status='ok', size=1, basic_blocks=1, cyclomatic_complexity=1),
                        partial=facet['status'] != 'ok')
            if 'types' in command['params']['arguments']['include']:
                del page['xrefs']
                common = dict(name='shadow', type='int', source='analysis', basis='inferred')
                declared = dict(common, source='DWARF', basis='declared', die_offset=27)
                stack = dict(declared, arg=False, variable_index=0, storage=dict(type='stack', stack=-8))
                reg = dict(common, arg=True, variable_index=1, storage=dict(type='reg', reg='eax'))
                page['variables'] = dict(status='ok', basis='inferred', stack=[stack], registers=[reg])
                decl = dict(basis='declared', source='DWARF', die_offset=15, return_type='int', variables=[
                    dict(name='shadow', parameter=True, type='float', die_offset=23),
                    dict(name='shadow', parameter=False, type='int', die_offset=27)])
                line = dict(sample_index=3, address=4096, debug_address=128, line=10, column=2,
                            source='binary_line_table', file='sample.c')
                types = dict(status='partial', basis='inferred', function_kind='fcn', limitations='test',
                             declaration=decl, source_location=line, variables=[
                                 dict(declared, parameter=False), dict(common, parameter=True)])
                page['types'] = types
                strings = dict(status='partial', basis='derived', value=[dict(string='ok', site=4096, address=4200)],
                               limitations='exact', index_steps=2, max_index_steps=131072,
                               index_exhausted=False, truncated=False)
                page['strings'] = strings
                if test == 'die_mismatch':
                    stack['die_offset'] = 23
                elif test == 'inferred_die':
                    reg['die_offset'] = 27
                    types['variables'][1]['die_offset'] = 27
                elif test == 'duplicate_die':
                    decl['variables'][0]['die_offset'] = 27
                elif test == 'invalid_decl':
                    decl['source'] = 'PDB'
                elif test == 'bad_return':
                    decl['return_type'] = 0
                elif test == 'bad_parameter':
                    decl['variables'][0]['parameter'] = 1
                elif test == 'missing_kind':
                    del types['function_kind']
                elif test == 'bad_sample':
                    line['sample_index'] = -1
                elif test == 'later_sample':
                    line['address'] += 1
                elif test == 'missing_column':
                    del line['column']
                elif test == 'misplaced_section':
                    line.update(address=4095, section_offset=3)
                elif test == 'too_many_variables':
                    types['variables'].extend([dict(common, parameter=False)] * 4095)
                elif test == 'type_byte_budget':
                    decl['return_type'] = chr(34) * 524288
                elif test == 'storage_byte_budget':
                    reg['storage']['reg'] = chr(34) * 524288
                elif test == 'partial_types':
                    page['types'] = dict(status='unavailable', basis='unknown', reason='facet_budget_exceeded')
                elif test == 'bad_arg':
                    reg['arg'] = False
                elif test == 'bad_type':
                    reg['type'] = 'float'
                elif test == 'wrong_location':
                    stack['storage'] = reg['storage']
                elif test == 'missing_index':
                    del stack['variable_index']
                elif test == 'out_of_range':
                    reg['variable_index'] = 2
                elif test == 'same_index':
                    reg.update(stack, storage=reg['storage'])
                elif test == 'false_basis':
                    stack['basis'] = 'inferred'
                elif test == 'bad_steps':
                    strings['index_steps'] = 131073
                elif test == 'false_exhaustion':
                    strings.update(index_exhausted=True, truncated=True, reason='index_step_limit')
                elif test == 'missing_site':
                    del strings['value'][0]['site']
                elif test == 'missing_reason':
                    strings['truncated'] = True
                elif test == 'too_many_strings':
                    strings['value'] *= 4097
                    strings['index_steps'] = 8194
                elif test == 'escaped_limit':
                    strings['value'][0]['string'] = chr(34) * 524288
            if 'imports' in command['params']['arguments']['include']:
                del page['xrefs']
                name = 'local_fixture'
                item = dict(site=4096, name=name, address=8192, kind='call')
                projected = dict(status='partial', basis='derived', limitations='static', value=[item], scan_status='ok')
                page.update(partial=True, imports=projected)
                if 'calls' in command['params']['arguments']['include']:
                    path = dict(entry=8192, last_address=8192, path=[], stop='import', partial=False,
                                limitations='static', **{'import': name})
                    edge = dict(site=4096, target=8192, conditional=False, source='decoded_operand',
                                confidence='derived', forwarding=path, **{'import': name})
                    graph = dict(function=4096, name='entry0', analysis_id=key, status='ok', partial=False,
                                 callees=[edge], callers=[], jumps=[], data_references=[], call_sites=1, unique_targets=1,
                                 unresolved=0, decode_failures=0, truncated=False, limitations='static',
                                 index_steps=1, max_index_steps=131072, index_exhausted=False)
                    page['calls'] = dict(status='ok', basis='derived', value=graph)
                if test == 'missing_import':
                    projected.update(scan_status='no_match', value=[])
                elif test == 'wrong_symbol':
                    item['name'] = 'unrelated'
                elif test == 'wrong_forward':
                    path['import'] = 'unrelated'
                elif test == 'wrong_address':
                    item['address'] += 1
                elif test == 'wrong_site':
                    item['site'] += 1
                elif test == 'wrong_group':
                    item['kind'] = 'jump'
                elif test == 'extra_symbol':
                    projected['value'].append(dict(item, site=4098))
                elif test == 'scan_mismatch':
                    projected['scan_status'] = 'partial'
                elif test == 'duplicate_site':
                    projected['value'].append(dict(item))
                elif test == 'bad_module':
                    item['module'] = 'native'
                elif test == 'empty_name':
                    item['name'] = ''
                elif test == 'mixed_locator':
                    item['function_index'] = 7
                elif test == 'missing_limits':
                    del projected['limitations']
                elif test == 'wrong_scan':
                    projected['scan_status'] = 'no_match'
                elif test == 'oversized_name':
                    item['name'] = chr(34) * 524288
            if 'instructions' in command['params']['arguments']['include']:
                del page['xrefs']
                page.update(partial=False, instructions=disassembly())
                value = page['instructions']['value']
                block, op = value['blocks'][0], value['ops'][0]
                page['cfg'] = dict(status='ok', value=[dict(block, successors=[])])
                if test == 'bad_offset':
                    op['offset'] += 1
                elif test == 'bad_size':
                    op['size'] = -1
                elif test == 'bad_hex':
                    op['bytes'] = 'xy'
                elif test == 'bad_width':
                    op['bytes'] = 'c300'
                elif test == 'missing_type':
                    del op['type']
                elif test == 'invalid_decode':
                    op['opcode'] = 'invalid'
                elif test == 'bad_name':
                    value['name'] = 'other'
                elif test == 'extra_op':
                    value['ops'].append(dict(op))
                elif test == 'missing_op':
                    block['instruction_count'] = 2
                    page['cfg']['value'][0]['instruction_count'] = 2
                elif test == 'bad_coverage':
                    value['size'] += 1
                elif test == 'cfg_mismatch':
                    page['cfg']['value'][0]['address'] += 1
                elif test == 'missing_entry':
                    page['cfg']['value'][0]['address'] += 1
                    block['address'] += 1
                    op['offset'] += 1
        if command['params']['name'] == 'query_inventory':
            kind = command['params']['arguments']['kind']
            source = dict(functions='aflj', imports='iij', exports='iEj', sections='iSj')[kind]
            if kind == 'functions':
                item = dict(offset=4096, size=8, type='fcn', noreturn=False, nbbs=1, minbound=4096,
                            maxbound=4104, realsz=8, indegree=0, outdegree=1, **{'is-pure': False})
                item['callrefs'] = [dict(type='CALL', **{'from': 4096, 'to': 8192})]
                if test == 'data_in_call':
                    item['callrefs'][0]['type'] = 'DATA'
                elif test == 'bad_degree':
                    item['outdegree'] = 0
                elif test == 'bad_site':
                    item['callrefs'][0]['from'] = -1
            elif kind == 'imports':
                item = dict(name='Tick', ordinal=2, plt=4096, libname='demo')
                if test == 'bad_plt':
                    item['plt'] = -1
                elif test == 'bad_lib':
                    item['libname'] = 3
            elif kind == 'exports':
                item = dict(name='Tick', flagname='sym.Tick', realname='Tick', size=0, is_imported=False,
                            ordinal=1, bind='GLOBAL', type='FUNC', lib='demo')
                if test == 'imported_export':
                    item['is_imported'] = True
                elif test == 'private_export':
                    item['bind'] = 'LOCAL'
            else:
                item = dict(name='.text', size=8, vsize=8, paddr=512, vaddr=4096, perm='-r-x')
                if test == 'bad_flags':
                    item['flags'] = [False]
                elif test == 'bad_perm':
                    item['perm'] = '-rxw'
            entries = [item, dict(item, offset=4080)] if test == 'unsorted' else [item]
            result = dict(status='ok', total=len(entries), offset=0, limit=20, next_offset=None, items=entries)
            page = dict(provider='rizin', operation=source, generation=state['generation'], target_sha256=state['target_id'],
                        static_analysis=True, source_bytes_modified=False, partial=False, result=result)
        if command['params']['name'] == 'query_debug_lines':
            pdb = 'pdb_path' in command['params']['arguments']
            sample = dict(sample_index=0, source='PDB' if pdb else 'binary_line_table',
                          address=4096, debug_address=512, file='line.c', line=3, column=4,
                          functions=[4096, 4080], function_status='ok')
            page = dict(status='ok', partial=False, source=sample['source'], offset=0, limit=100,
                        has_more=False, mapped=True, lines=[sample], limitations='test')
            if pdb:
                sample.update(module_stream=4, line_offset=36, section_index=1, section_offset=0, basis='declared')
                page.update(pdb_sha256='0' * 64, guid_age='test', debug_address_space='rva')
            if test == 'owner_duplicate':
                sample['functions'][1] = 4096
            elif test == 'negative_owner':
                sample['functions'][1] = -2
            elif test == 'negative_column':
                sample['column'] = -1
            elif test == 'wrong_shift':
                page['lines'].append(dict(sample, sample_index=1, address=4097))
            elif test == 'missing_debug':
                del sample['debug_address']
            elif test == 'false_unmapped':
                sample['mapping_reason'] = 'dwarf_pc_unresolved'
            elif test == 'wrong_space':
                page['debug_address_space'] = 'file_offset'
            elif test == 'line_bytes':
                sample['file'] = chr(34) * 1048576
            elif test == 'incomplete_owner':
                sample['function_status'] = 'partial'
            elif test == 'wrong_omap':
                sample.update(omap_status='unmapped', original_rva=1024)
            elif test == 'unknown_omap':
                sample.update(omap_status='bad', original_rva=1024)
            elif test == 'false_original':
                sample.update(original_rva=1024)
            elif test == 'missing_original':
                sample['omap_status'] = 'translated'
            elif test == 'negative_module':
                sample['module_stream'] = -1
            elif test == 'bad_line_offset':
                sample['line_offset'] = 2**32
            elif test == 'missing_file':
                del sample['file']
            elif test == 'line_basis':
                sample['basis'] = 'inferred'
            elif test == 'skip_sample':
                sample['sample_index'] = 1
        if command['params']['name'] == 'query_debug_types':
            detail = dict(type_index=116, kind='primitive', leaf=0, name='int', size_bytes=4)
            field = dict(name='v', type_index=116, offset_bytes=0, type='int', type_detail=detail)
            decl = dict(name='Box', kind='struct', basis='declared', source='PDB', type_index=4097,
                        members=[field], size_bits=32, incomplete=False)
            page = dict(status='ok', partial=False, scope='PDB', declarations=[decl], indexed=1,
                        offset=0, limit=100, has_more=False, pdb_sha256='0' * 64, guid_age='test', limitations='test')
            if command['params']['arguments'].get('declaration_kind') == 'function':
                page['debug_address_space'] = 'rva'
                loc = dict(module_stream=7, source='PDB', basis='declared', address=4096, debug_address=4096,
                           section_index=1, section_offset=0, incomplete=False)
                var = dict(name='x', storage='local', parameter=False, symbol_offset=84, module_stream=7,
                           scope_offset=60, type_index=116, type='int', type_detail=detail)
                block = dict(loc, kind='block', code_size=8, name='body', symbol_offset=60, scope_offset=4,
                             end_offset=100, variables=[var], scopes=[])
                sig = dict(type_index=4097, kind='procedure', parameters=[], parameter_count=0,
                           variadic=False, returns=detail)
                decl = dict(loc, kind='function', name='f', symbol_offset=4, end_offset=128, type_index=4097,
                            signature='fn() -> int', signature_detail=sig, return_type_index=116, return_type='int',
                            return_type_detail=detail, variables=[], scopes=[block])
                page['declarations'] = [decl]
                if test == 'wrong_signature':
                    sig['type_index'] += 1
                elif test == 'wrong_return':
                    sig['returns'] = dict(detail, type_index=117)
                elif test == 'wrong_arity':
                    sig['parameter_count'] = 2
                elif test == 'wrong_owner':
                    var['scope_offset'] = 4
                elif test == 'foreign_module':
                    block['module_stream'] = 8
                elif test == 'escaped_scope':
                    block['end_offset'] = 128
                elif test == 'overlap':
                    decl['variables'] = [dict(var, scope_offset=4, symbol_offset=88)]
                elif test == 'bad_storage':
                    var['storage'] = 'register'
                elif test == 'wrong_local_type':
                    var['type_index'] = 117
                elif test == 'hidden_partial':
                    block['incomplete'] = True
                elif test == 'false_ipi':
                    decl['ipi_index'] = 4097
                elif test == 'missing_end':
                    del decl['end_offset']
            elif test == 'wrong_member_index':
                detail['type_index'] += 1
            elif test == 'missing_member_detail':
                del field['type_detail']
            elif test == 'negative_member':
                field['offset_bytes'] = -1
            elif test == 'bad_record_size':
                decl['size_bits'] = 33
            elif test == 'bad_record_kind':
                decl['kind'] = 'atomic'
            elif test == 'false_record_complete':
                field['type'] = None
                detail['reason'] = 'cyclic_type_reference'
            elif test == 'false_page_complete':
                decl['incomplete'] = True
            elif test == 'unordered_tpi':
                page['declarations'].append(dict(decl, type_index=4096))
                page['indexed'] = 2
        respond(command, page)
if case == 'bad_teardown':
    command = json.loads(sys.stdin.buffer.readline()[25:])
    assert command['params']['name'] == 'close_target'
    closed = dict(provider='rizin', generation=state['generation'], active=False, source_bytes_modified=False)
    response = json.dumps(dict(id=command['id'], failed=False, payload=json.dumps(closed)))
    print('RZM1 R {:08x} {:08x}:{}'.format(pid, len(response), response), flush=True)
    assert not sys.stdin.buffer.read()
    sys.exit(9)
if case.startswith('batch_'):
    command = json.loads(sys.stdin.buffer.readline()[25:])
    result = dict(function_handle=state['analysis_id'] + ':function:0', address=4096, name='entry0',
                  summary=dict(status='ok', size=1, basic_blocks=1, cyclomatic_complexity=1), partial=False)
    if case == 'batch_stale':
        result['function_handle'] = 'wrong:function:0'
    if case == 'batch_missing':
        result['summary'] = {}
    item = dict(selector='entry0', result=result)
    if case == 'batch_error':
        item = dict(selector='entry0', error=dict(code='ok'))
    encoded = json.dumps(item)
    if case == 'batch_duplicate':
        encoded = encoded.replace('"summary": {', '"summary": {"status": "ok", ')
    response = json.dumps(dict(id=command['id'], index=0, item=encoded))
    if case == 'batch_split':
        # The 4096-byte buffer ends inside the following header.
        response = response.rjust(4058)
    progress = 'RZM1 P {:08x} {:08x}:{}'.format(pid, len(response), response)
    if case == 'batch_bad_tail':
        print(progress + chr(10) + chr(0), flush=True)
    elif case == 'batch_split':
        done = json.dumps(dict(id=command['id'], completed=1))
        print(progress + chr(10) + 'RZM1 R {:08x} {:08x}:{}'.format(pid, len(done), done), flush=True)
    else:
        print(progress, flush=True)
    if case == 'batch_valid':
        response = json.dumps(dict(id=command['id'], completed=1))
        print('RZM1 R {:08x} {:08x}:{}'.format(pid, len(response), response), flush=True)
if case == 'invalid_reports':
    side = dict(address=4096, name='entry0', instructions=disassembly())
    broken = dict(side, instructions=disassembly())
    broken['instructions']['value']['ops'][0]['bytes'] = ''
    failure = dict(side, instructions=dict(status='failed', basis='unknown', reason='unexpected', retryable=False))
    fp = dict(blocks=1, edges=0, bytes='0' * 64, normalized='1' * 64, cfg='2' * 64, operations='3' * 64)
    envelope = dict(provider='rizin', target_sha256=state['target_id'], static_analysis=True,
                    source_bytes_modified=False, generation=state['generation'])
    inventory = dict(envelope, operation='iSj', partial=False)
    section = dict(name='.text', size=8, vsize=8, paddr=512, vaddr=4096, perm='-r-x')
    page = dict(status='ok', total=1, offset=0, limit=20, next_offset=None, items=[section])
    document = dict(envelope, operation='search_binary', document='note', document_size=3,
                    document_id=state['analysis_id'] + ':document:0')
    hit = dict(offset=0, encoding='utf8', context_offset=0, context_hex='616263')
    listing = dict(envelope, operation='list_documents', document_count=1, container='zip', limitations=['static'])
    member = dict(document_id=document['document_id'], document='classes.dex', encrypted=False,
                  size=512, kind='file', parent_status='root')
    dex = dict(listing, operation='inspect_dex_class', document_id=member['document_id'],
               document=member['document'], document_size=512)
    method = dict(method='get', prototype='()V', index=0, access_flags=1, offset=212, **{'class': 'Ldemo/One;'})
    android = dict(listing, operation='inspect_android_app', partial=False)
    manifest = dict(status='ok', document_id=member['document_id'], size=256, encrypted=False,
                    package='demo.app', attribute_offset=140)
    root = dict(document_id=member['document_id'], document='AndroidManifest.xml', size=256, encrypted=False,
                role='manifest', package='demo.app')
    apk = dict(page, scope='APK', manifest_count=1, manifest=manifest, items=[root])
    refs = dict(dex, operation='query_cross_document_references', partial=False, document_count=2)
    decl = dict(document_id=state['analysis_id'] + ':document:1', document_size=500, index=0,
                declaration_offset=352, cross_document=True)
    ref = dict(document_id=member['document_id'], caller='Ldemo/One;->get()V', method_index=1, site=300,
               opcode='invoke-static', opcode_byte=113, kind='method', pool_index=0, pool_offset=200,
               symbol='Ldemo/Two;->get()V', status='declared', match_count=1, matches=[decl], matches_truncated=False)
    pool = dict(page, scope='DEX pool references and exact declarations, not runtime dispatch', items=[ref],
                instruction_steps=3, declarations_checked=3, dex_scanned=2, dex_omitted=0, invalid=0,
                unsupported=0, truncated=False)
    candidate = dict(document_id=decl['document_id'], document_size=500, basis='jni_short', symbol='Java_demo_One_get',
                     elf_address=1024, file_offset=284)
    jni = dict(document_id=member['document_id'], method_index=0, method='get', prototype='()V', declaration_offset=240,
               overloaded=False, candidate_count=1, candidates=[candidate], candidates_truncated=False, status='candidate',
               **{'class': 'Ldemo/One;'})
    bindings = dict(page, scope='JNI naming candidates only; no runtime loading or dynamic registration',
                    libraries_scanned=1, libraries_skipped=0, symbol_limit=False, invalid=0, items=[jni])
    layout = dict(refs, operation='query_document_layout', document='demo.bin')
    needed = dict(kind='dependency', offset=128, size=16, source='DT_NEEDED', name='demo.so', candidate_count=1,
                  candidates=[decl['document_id']], truncated=False, status='candidate')
    image = dict(page, items=[needed], format='elf', layout_steps=2, offset_space='document', limitations='static')
    linked = dict(layout, operation='query_cross_document_references')
    command = dict(kind='command', offset=200, size=32, index=0, type=1, slice_index=0, slice_offset=128, slice_size=128)
    mach = dict(image, format='mach-o')
    module = dict(kind='js_module', offset=40, size=200, name='app', wrapper='esbuild_commonjs', binding='require_b',
                  basis='heuristic', body_offset=80, body_size=80, references_truncated=False,
                  references=[dict(binding='require_a', offset=88, target_offset=300)])
    js = dict(image, format='javascript')
    asset = dict(kind='flutter_asset', key='x', asset='x', same_path=True, link='indexed',
                 asset_document_id=decl['document_id'], encoding='json_base64_codec_le', entry_index=0,
                 variant_index=0, decoded_offset=16, decoded_size=32)
    web = dict(image, format='flutter_asset_manifest', items=[asset], offset_space='decoded_offset', decoded_bytes=64)
    mapping = dict(listing, operation='query_source_map', document_id=member['document_id'],
                   document='demo.map', document_size=256, partial=False)
    point = dict(generated_line=1, generated_column=2, mapped=True, original_line=3, original_column=4,
                 source_index=0, source='demo.ts')
    flat = dict(page, input_kind='map', version=3, map_view='segments', source_count=1, mapping_steps=1, items=[point])
    electron = dict(listing, operation='inspect_electron_app', container='asar', container_size=300,
                    document_count=4, partial=False)
    package = dict(document_id=member['document_id'], document='package.json', file_offset=120,
                   status='embedded', size=60)
    entry = dict(package, document_id=state['analysis_id'] + ':document:1', requested='main.node',
                 source='declared', document='main.node', file_offset=180, size=10)
    native = {k: v for k, v in entry.items() if k not in ('requested', 'source')}
    dep = dict(package, document_id=state['analysis_id'] + ':document:3', document='node_modules/pkg/package.json',
               group='dependencies', name='pkg', requested='1', file_offset=200, size=5)
    deps = dict(offset=0, limit=20, total=1, unavailable=0, invalid_groups=0, next_offset=None, status='ok')
    app = dict(scope='ASAR', manifest=package, entry=entry, dependencies=[dep], dependency_page=deps,
               dependencies_complete=True, native_modules=[native], native_status='ok', status='ok',
               total=1, unavailable=0, offset=0, limit=20, next_offset=None)
    symbols = dict(envelope, partial=False)
    va = int(state['image_base'], 16) + 16
    address = int(state['analysis_base'], 16) + 16
    location = dict(mapped=True, va=hex(va), rva='0x10', analysis_address=hex(address), file_offset='0x10',
                    address_id=state['analysis_id'] + ':address:0')
    symbol = dict(location, symbol_index=0, raw='_ZTV4Demo', display='vtable for Demo', language='cpp',
                  encoding='itanium', role='vtable', status='decoded', imported=False)
    names = dict(page, source='loader_symbols', limitations='test', items=[symbol], unresolved=0, skipped=0)
    method = dict(location, class_index=0, method_index=1, imp_va=va, dispatch='instance', basis='derived',
                  selector='value:', **{'class': 'Demo'})
    methods = dict(page, source='mach_o_objc_method_lists', limitations='test', indexed_classes=1,
                   incomplete_classes=0, skipped=0, unmapped_on_page=0, items=[method])
    cpp = dict(symbols, operation='query_cpp_classes', space='analysis', default_space='analysis',
               image_base=state['image_base'], analysis_base=state['analysis_base'])
    meta = dict(page, source='itanium_symbols_and_bytes', limitations='test', abi='itanium', pointer_bytes=8,
                index_steps=4, candidate_symbols=1, scan_bytes=64, unresolved=0)
    record = dict(candidate_index=0, ordinal=0, record_va=va + 64, record_offset=80, basis='heuristic',
                  **{'class': 'Demo'})
    info = dict(record, kind='type_info', layout='class', base_count=0, name_va=va + 128, symbol='_ZTI4Demo')
    parent = dict(record, kind='base', index=0, virtual=False, public=True, layout='si', object_offset=0,
                  type_info_va=va + 48, base_type_info_va=va + 128, base_class='Base')
    table = dict(record, kind='vtable', symbol='_ZTV4Demo', table_index=0, offset_to_top=0,
                 type_info_va=va + 48, address_point_va=va + 80)
    slot = dict(record, kind='slot', slot_index=0, table_index=0, address_point_va=va + 64, target_va=va,
                **location)

    def cpp_page(item, **extra):
        return dict(cpp, result=dict(meta, items=[item], **extra))

    read = dict(cpp, operation='read_bytes', location=location, bytes_hex='0001')
    op = dict(location, addr=address, size=1, opcode='nop', bytes='90', decoder='rizin')
    single = dict(cpp, operation='inspect_address', result=[op], decoder_request='rizin', mapping_provider='rizin')
    decode = dict(status='ok', size=1, opcode='nop', bytes='90')
    pair = dict(rizin=decode, llvm=decode)
    both = dict(op, comparison='same_text', decodings=pair)
    compare = dict(single, decoder_request='compare', mapping_provider='rizin', provider='rizin+llvm', result=[both])
    item = dict(op, input=hex(address))
    batch = dict(single, operation='inspect_addresses', result=dict(items=[item], errors=0))
    seq = dict(single, operation='disassemble_range')
    entry = dict(location, index=0, entry='0x0', entry_file_offset='0x10', source='relative_table',
                 confidence='derived', target=hex(address))
    entries = dict(cpp, operation='resolve_jump_table', location=location, result=[entry], errors=0)
    missing = dict(status='unavailable', reason='analysis_required')
    absent = dict(status='no_match', reason='no_exact_entry')
    labels = dict(location=location, symbol=absent, string=absent, containing=missing, previous=missing,
                  next_function=missing, incoming=missing, outgoing=missing, **{'import': absent})
    nav = dict(status='partial', basis='derived', limitations='test', value=labels)
    resolved = dict(cpp, operation='resolve_address', partial=True, result=dict(location, symbol=None, function=None, navigation=nav))
    cfg = state['analysis_config']
    core = dict(size=state['target_size'], format=cfg['loader'], iorw=False, architecture=cfg['architecture'],
                bits=cfg['bits'], big_endian=cfg['big_endian'], image_base=state['image_base'],
                analysis_base=state['analysis_base'], default_space='analysis')
    binary = dict(baddr=int(state['analysis_base'], 16), binsz=state['target_size'], laddr=0,
                  endian='LE', stripped=False, havecode=True, va=True, static=True, linenum=False,
                  lsyms=False, canary=False, pie=False, relrocs=False, nx=False, cpu='test')
    metadata = dict(core=core, bin=binary, status='ok', omitted=[])
    notes = ['Loader declarations and static estimates only. Missing flags are not negative findings. '
             'Analysis settings are not evidence of a binary header.']
    overview = dict(symbols, operation='binary_overview', limitations=notes, result=metadata)
    gaps = dict(metadata, status='partial', reason='metadata_fields_omitted', omitted=['intrp'])
    def header(**changes):
        return dict(overview, result=dict(metadata, **changes))

    annotation = dict(type='offset', start=0, end=1, offset=4096)
    pseudo = dict(status='ok', basis='inferred', value=dict(code='x', annotations=[annotation]), variables=[],
                  return_type=None, return_type_source='unknown', mapping_status='ok', invalid_annotations=0,
                  line_to_addresses=[dict(line=1, addresses=[4096])], address_to_lines=[dict(address=4096, lines=[1])])
    dossier = dict(function_handle=state['analysis_id'] + ':function:0', address=4096, name='entry0',
                   summary=dict(status='ok', size=1, basic_blocks=1, cyclomatic_complexity=1), partial=False, pseudocode=pseudo)
    block = dict(address=4096, size=1, instruction_count=1, successors=[])
    def cfg(blocks):
        return dict(dossier, cfg=dict(status='ok', value=blocks))

    jump = dict(entry=4096, site=4096, kind='jump', source='decoded_operand', confidence='derived', target=4100)
    chain = dict(entry=4096, path=[jump], last_address=4100, stop='not_forwarder', partial=False, limitations='test')
    edge = dict(site=4096, target=4100, source='decoded_operand', confidence='derived', conditional=False)
    calls = dict(function=4096, name='entry0', analysis_id=state['analysis_id'], status='ok', partial=False,
                 targets=[edge, dict(edge, site=4101)], call_sites=2, unique_targets=1, unresolved=0,
                 decode_failures=0, truncated=False, limitations='test')
    gap = dict(start=address, end=address + 4, size=4)
    resume = dict(tool='analysis_coverage', arguments=dict(analysis_id=state['analysis_id'], offset=1, limit=1))
    coverage = dict(coverage_status='not_analyzed', partial=True, coverage=None, reason='analysis_required',
                    source_bytes=state['target_size'], space='analysis', executable_bytes=8, covered_bytes=0,
                    uncovered_bytes=8, uncovered=[gap], offset=0, limit=1, total=2, has_more=True,
                    uncovered_bytes_before=0, uncovered_bytes_after=4, next_offset=1, next=resume)
    indexes = [dict(kind='functions', source='aflj', status='not_analyzed', basis='unknown', reason='analysis_required')]
    for kind, source in [('imports', 'iij'), ('exports', 'iEj'), ('strings', 'izj'), ('sections', 'iSj')]:
        indexes.append(dict(kind=kind, source=source, status='no_match', count=0, basis='derived'))
    snapshot = dict(analysis_profile='none', profile_completed=False, indexes=indexes, partial=True,
                    coverage_status='not_analyzed', coverage=None, reason='analysis_required', space='analysis',
                    source_bytes=state['target_size'], executable_bytes=8, covered_bytes=0, uncovered_bytes=8,
                    limitations='test')

    def index_status(at, status, reason):
        rows = list(indexes)
        rows[at] = dict(kind=rows[at]['kind'], source=rows[at]['source'], status=status, reason=reason, basis='unknown')
        return dict(snapshot, indexes=rows)

    producer = dict(id=1, kind='instruction', address=4096, block=4096, defines=['eax'], lifted=True)
    consumer = dict(id=2, kind='instruction', address=4098, block=4096, defines=[], lifted=True)
    dependency = {'from': 1, 'to': 2, 'variable': 'eax'}
    flow = dict(analysis_id=state['analysis_id'], entry=4096, graph_nodes=2, graph_edges=1, lifted=2, unlifted=0,
                incomplete_effects=False, truncated=False, partial=False, limitations='test', status='ok',
                nodes=[producer, consumer], edges=[dependency])
    slice_page = dict(flow, root_id=2, site=4098)
    ir = dict(flow, nodes=[dict(x, rzil=dict(opcode='nop')) for x in flow['nodes']])

    origin = dict(id=1, kind='instruction', address=4096, block=4096)
    signature = dict(source='DWARF', mapped=True, fixed_parameters=1, variadic=False, die_offset=8)
    actual = dict(die_offset=32, call_site_die_offset=28, variable='rcx', register_slot=0, constant_bits=7,
                  basis='declared', source='DWARF')
    first_reg = dict(index=0, variable='rcx', source=origin, constant_bits=7, classification='declared_parameter',
                     basis='derived', parameter_source='DWARF', parameter_type='int', die_offset=12)
    other_regs = [dict(index=i+1, variable=reg, classification='candidate') for i, reg in enumerate(['rdx', 'r8', 'r9'])]
    spill = dict(index=4, caller_rsp_offset=32, callee_rsp_offset=40, source=origin,
                 classification='inferred_argument', callee_read=4113)
    arguments = dict(analysis_id=state['analysis_id'], site=4098, entry=4096, return_pc=4103, target=4112,
                     target_source='decoded_operand', runtime_argument_count=None, partial=True, limitations='test', calling_convention='ms',
                     clobbered_gprs=['rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'], signature=signature,
                     argument_evidence='call_site_parameters', argument_scan_truncated=False, call_site_die_offset=28,
                     actual_arguments=[actual], candidates=[first_reg] + other_regs, stack_candidates=[spill],
                     return_variable='rax', return_uses=[dict(origin, address=4103, id=3)])
    def with_reg(**change):
        return dict(arguments, candidates=[dict(first_reg, **change)] + other_regs)
    def with_actual(**change):
        return dict(arguments, actual_arguments=[dict(actual, **change)])

    def altered(**changes):
        return dict(dossier, pseudocode=dict(pseudo, **changes))

    length = state['target_size']
    def diff_page(pos, **changes):
        row = dict(kind='changed', offset=pos, size=1)
        page = dict(left_sha256=state['target_id'], right_sha256='0' * 64, left_size=length, right_size=length,
                    status='ok', total=3, offset=1, limit=1, next_offset=2, differing_bytes=3,
                    same_size=True, same_bytes=False, ranges=[row], limitations='test')
        page.update(changes)
        return page

    rule_names = ['network', 'file_io', 'process_creation', 'crypto', 'anti_debug', 'persistence']
    no_hits = [dict(name=n, basis='heuristic', status='no_match') for n in rule_names]
    def classification(*hits):
        return dict(status='ok', partial=False, limitations='test', imports_scanned=3,
                    capabilities=list(hits) + no_hits[len(hits):])
    net = dict(no_hits[0], status='ok', import_index=0, import_name='SocketFOpen', matched_term='socket')
    io = dict(no_hits[1], status='ok', import_index=0, import_name='SocketFOpen', matched_term='open')
    unsupported = dict(status='unsupported', partial=True, limitations='test', reason='loader_callback_absent',
                       capabilities=[dict(name=n, basis='unknown', status='unsupported', reason='loader_callback_absent')
                                     for n in rule_names])

    for report in (
            dict(dossier, function_handle=state['analysis_id'] + ':function:00'),
            dict(dossier, function_handle=state['analysis_id'] + ':function:4096'),
            dict(dossier, function_handle='stale:function:0'),
            dict(dossier, summary=dict(status='partial')),
            dict(dossier, summary=dict(status='ok')),
            dict(dossier, summary=dict(status='ok', size=1)),
            dict(dossier, summary=dict(dossier['summary'], basic_blocks=-1)),
            dict(dossier, summary=dict(dossier['summary'], cyclomatic_complexity=True)),
            dict(dossier, summary=dict(dossier['summary'], extra=[])),
            dict(dossier, partial=True),
            dict(dossier, cfg=dict(status='ok', value=[])),
            dict(dossier, pseudocode=dict(status='failed', reason='decompiler_error', basis='unknown', retryable=False), partial=True),
            altered(address_to_lines=[]),
            altered(line_to_addresses=[dict(line=2, addresses=[4096])]),
            altered(variables=[dict(name='fake')]),
            altered(return_type='int', return_type_source='provider_annotation'),
            altered(return_type_spelling_differs=True),
            altered(invalid_annotations=1),
            altered(value=dict(code='x', annotations=[dict(annotation, offset=-2)])),
            altered(value=dict(code='x', annotations={})),
            altered(mapping_status='truncated'),
            cfg([block] * 8193),
            cfg([dict(block, successors=[4100] * 65537)]),
            cfg([dict(block, successors=[-1])]),
            cfg([dict(block, size=0)]),
            cfg([dict(block, address=(1 << 64) - 1)]),
            cfg([dict(block, size=2)]),
            cfg([dict(block, untyped=True)]),
            cfg([block, dict(block, address=4097)]),
            dict(cfg([block, block]), summary=dict(dossier['summary'], basic_blocks=2)),
            dict(dossier, cfg=dict(status='unavailable', reason='basic_blocks_unavailable'), partial=True),
            dict(chain, last_address=4096),
            dict(chain, path=[dict(jump, entry=4097)]),
            dict(chain, partial=True, stop='cycle'),
            dict(chain, partial=True, stop='depth_limit'),
            dict(calls, unique_targets=2),
            dict(calls, targets=[edge, edge]),
            dict(calls, analysis_id='stale'),
            dict(calls, targets=[edge, dict(edge, site=4101, target=None, confidence='unknown')]),
            dict(coverage, uncovered_bytes=7),
            dict(coverage, coverage=0.0),
            dict(coverage, coverage_status='ok', partial=False),
            dict(coverage, uncovered=[dict(gap, size=5)]),
            dict(coverage, uncovered=[dict(gap, end=address)]),
            dict(coverage, uncovered_bytes_after=3),
            dict(coverage, total=1),
            dict(coverage, space='file_offset'),
            dict(coverage, source_bytes=state['target_size'] + 1),
            dict(coverage, offset=1),
            dict(coverage, has_more=False),
            dict(coverage, next_offset=0),
            dict(coverage, next=dict(resume, arguments=dict(resume['arguments'], analysis_id='other'))),
            dict(coverage, next=dict(resume, arguments=dict(resume['arguments'], limit=2))),
            index_status(0, 'not_analyzed', 'provider_failed'),
            index_status(1, 'unsupported', 'invalid_inventory'),
            index_status(2, 'failed', 'loader_callback_absent'),
            index_status(3, 'unsupported', 'loader_callback_absent'),
            index_status(4, 'failed', 'other'),
            dict(snapshot, reason='no_file_backed_executable_maps'),
            dict(snapshot, uncovered_bytes=-1),
            dict(snapshot, coverage_status='ok', coverage=0.0),
            dict(snapshot, analysis_profile='standard', profile_completed=True,
                 indexes=[dict(kind='functions', source='aflj', status='no_match', count=0, basis='derived')] + indexes[1:]),
            dict(flow, analysis_id='stale'),
            dict(flow, partial=True),
            dict(flow, unlifted=1),
            dict(flow, nodes=[producer, producer]),
            dict(flow, graph_edges=2),
            dict(flow, graph_nodes=3),
            dict(flow, nodes=[dict(producer, defines=['eax', 'eax']), consumer]),
            dict(flow, nodes=[dict(producer, lifted=False), consumer]),
            dict(flow, nodes=[dict(producer, unknown_effects=True), consumer]),
            dict(flow, edges=[dict(dependency, to=3)]),
            dict(flow, edges=[dict(dependency, predecessor=4096)]),
            dict(flow, edges=[dict(dependency, variable='ecx')]),
            ir,
            flow,
            dict(ir, nodes=[dict(producer, rzil={}), ir['nodes'][1]]),
            dict(slice_page, root_id=1),
            dict(slice_page, site=4099),
            dict(slice_page, edges=[]),
            dict(slice_page, truncated=True, partial=True, status='partial'),
            dict(slice_page, edges=[dict(dependency, **{'from': 1, 'to': 1})]),
            dict(arguments, target_source='unresolved'),
            dict(arguments, analysis_id='other'),
            dict(arguments, site=4099),
            dict(arguments, return_pc=4098),
            dict(arguments, return_pc=4198),
            dict(arguments, runtime_argument_count=4),
            dict(arguments, partial=False),
            dict(arguments, clobbered_gprs=['rax']),
            dict(arguments, calling_convention='amd64'),
            dict(arguments, candidates=[first_reg]),
            dict(arguments, signature=dict(signature, fixed_parameters=2)),
            dict(arguments, signature=dict(signature, mapped=False)),
            dict(arguments, argument_scan_truncated=True),
            dict(arguments, argument_evidence='not_described'),
            dict(arguments, actual_arguments=[actual, actual]),
            dict(arguments, return_variable='rdx'),
            dict(arguments, return_uses=[dict(id=7, kind='input')]),
            dict(arguments, stack_candidates=[dict(spill, index=5)]),
            dict(arguments, stack_candidates=[dict(spill, callee_rsp_offset=32)]),
            dict(arguments, stack_candidates=[dict(spill, classification='candidate')]),
            dict(arguments, stack_candidates=[dict(spill, source=dict(origin, address=4112))]),
            dict(arguments, definition_sites=[4096]),
            dict(arguments, target_source='ssa_constant', constant_va=va, definition_sites=[]),
            dict(arguments, target_source='ssa_constant', constant_va=va+1, target=address, definition_sites=[4096]),
            with_reg(variable='rdx'),
            with_reg(index=1),
            with_reg(source_status='call_clobber'),
            with_reg(source=dict(id=1, kind='input')),
            with_reg(classification='inferred_argument'),
            with_reg(callback_address=address),
            with_reg(parameter_kind='function_pointer', callback_address=address, constant_bits=va+1),
            with_reg(parameter_kind='function_pointer', callback_address=address, constant_bits=va,
                     contextual_transfer=dict(basis='derived', site=4112, kind='jump', target=address+1)),
            with_reg(confidence='observed'),
            with_actual(register_slot=2),
            with_actual(variable='r11'),
            with_actual(call_site_die_offset=27),
            with_actual(value_reason='nonliteral_or_unavailable'),
            with_actual(source='analysis'),
            dict(overview, operation='ij'),
            dict(overview, generation=state['generation'] + 1),
            dict(overview, source_bytes_modified=True),
            dict(overview, result=dict(status='ok', core=core)),
            header(core=dict(core, size=core['size'] + 1)),
            header(core=dict(core, architecture='other')),
            header(core=dict(core, fd=3)),
            header(core=dict(core, iorw=True)),
            header(bin=dict(binary, baddr=binary['baddr'] + 1)),
            header(bin=dict(binary, ptr_auth=False)),
            header(bin=dict(binary, cpu='x' * 1025)),
            header(bin=dict(binary, sanitizer_flags=4, sanitizers=['ubsan'])),
            header(bin=dict(binary, arch=[])),
            header(bin=dict(binary, unknown='value')),
            header(status='unsupported'),
            dict(overview, result=gaps),
            dict(overview, result=dict(gaps, omitted=['intrp', 'intrp']), partial=True),
            dict(overview, result=dict(gaps, omitted=['cpu']), partial=True),
            dict(overview, result=dict(gaps, omitted=['arch', 'fields']), partial=True),
            dict(inventory, result=dict(page, status='no_match')),
            dict(inventory, result=dict(page, offset=1)),
            dict(inventory, result=dict(page, total=30, reason='page_byte_limit', next_offset=2)),
            dict(inventory, result=dict(page, items=[])),
            dict(inventory, result=page, target_sha256='0' * 64),
            dict(inventory, result=dict(page, items=[dict(section, size='8')])),
            dict(inventory, result=dict(page, items=[dict(name='.text')])),
            dict(inventory, result=page),
            dict(inventory, partial=True, result=dict(page, status='unsupported', reason='loader_callback_absent')),
            *[dict(envelope, operation='izzj', partial=False,
                   result=dict(status='ok', groups=[dict(page, pattern=word, items=[dict(
                       dict(string='b', length=1, size=1, vaddr=4096, paddr=512, section='', type='utf8', encoding='utf8'), **changes)])]))
              for word, changes in [('b', {}), ('z', {}), ('z', dict(string='z', paddr=-1)),
                                    ('z', dict(string='z', blocks=[12])), ('z', dict(string='z', section=1)),
                                    ('z', dict(string='z', encoding='ascii')), ('z', dict(unexpected='z'))]],
            dict(document, result=dict(page, items=[dict(hit, offset=3)])),
            dict(document, result=dict(page, items=[dict(hit, context_hex='78797a')])),
            dict(document, result=dict(page, items=[hit]), document_id='old:document:0'),
            dict(document, result=dict(page, items=[hit, hit], total=2)),
            dict(listing, result=dict(page, items=[dict(member, document_id=state['analysis_id'] + ':document:1')])),
            dict(listing, result=dict(page, items=[dict(member, parent_id=member['document_id'])])),
            dict(listing, result=dict(page, items=[dict(member, encrypted='false')])),
            dict(listing, result=dict(page, items=[member], next_offset=0)),
            dict(listing, result=dict(page, items=[member], status='no_match')),
            dict(listing, result=dict(page, items=[member], groups=[])),
            dict(listing, document_count=2, result=dict(page, items=[member], total=2, next_offset=1,
                                                       reason='page_byte_limit')),
            dict(dex, result=dict(page, items=[dict(method, offset=512)])),
            dict(dex, result=dict(page, items=[dict(method, prototype='(I)V')])),
            dict(dex, result=dict(page, items=[dict(method, **{'class': 'Ldemo/Other;'})])),
            dict(dex, result=dict(page, items=[dict(method, access_flags='1')])),
            dict(dex, result=dict(page, items=[method]), document='other.dex'),
            dict(android, result=dict(apk, items=[dict(root, package='other.app')])),
            dict(android, result=dict(apk, items=[dict(root, role='resource')])),
            dict(android, result=dict(apk, manifest=dict(manifest, attribute_offset=255))),
            dict(android, result=dict(apk, manifest=dict(manifest, document_id='old:document:0'))),
            dict(android, result=dict(apk, manifest_count=0)),
            dict(android, result=dict(apk, status='partial'), partial=True),
            dict(android, result=dict(apk, manifest_count=2, items=[root, root], total=2), document_count=2),
            dict(electron, result=dict(app, manifest=dict(package, document='other.json'))),
            dict(electron, result=dict(app, entry=dict(entry, requested='other.node'))),
            dict(electron, result=dict(app, entry=dict(entry, source='default'))),
            dict(electron, result=dict(app, dependencies=[dict(dep, name='other')])),
            dict(electron, result=dict(app, dependencies=[dict(dep, document_id='old:document:3')])),
            dict(electron, result=dict(app, dependency_page=dict(deps, next_offset=0))),
            dict(electron, result=dict(app, dependency_page=dict(deps, offset=3))),
            dict(electron, result=dict(app, dependencies_complete=False)),
            dict(electron, result=dict(app, native_modules=[dict(native, file_offset=181)])),
            dict(electron, result=dict(app, native_modules=[dict(native, file_offset=299)])),
            dict(electron, result=dict(app, native_status='no_match')),
            dict(electron, result=dict(app, status='partial'), partial=True),
            dict(mapping, result=dict(flat, items=[dict(point, generated_column=3)])),
            dict(mapping, result=dict(flat, items=[dict(point, source_index=1)])),
            dict(mapping, result=dict(flat, items=[dict(point, mapped=False)])),
            dict(mapping, result=dict(flat, mapping_steps=0)),
            dict(mapping, result=flat, map_document_id=member['document_id']),
            dict(mapping, result=dict(flat, items=[dict(point, section_index=0)])),
            dict(mapping, result=flat, partial=True),
            dict(refs, result=dict(pool, items=[dict(ref, site=508)])),
            dict(refs, result=dict(pool, items=[dict(ref, opcode_byte=26)])),
            dict(refs, result=dict(pool, items=[dict(ref, caller='Ldemo/One;->other()V')])),
            dict(refs, result=dict(pool, items=[dict(ref, matches=[dict(decl, document_id='old:document:1')])])),
            dict(refs, result=dict(pool, items=[dict(ref, matches=[dict(decl, cross_document=False)])])),
            dict(refs, result=dict(pool, items=[dict(ref, matches=[dict(decl, declaration_offset=500)])])),
            dict(refs, result=dict(pool, items=[dict(ref, match_count=2)])),
            dict(refs, result=dict(pool, instruction_steps=0)),
            dict(refs, result=dict(pool, dex_scanned=1, dex_omitted=1)),
            dict(refs, result=dict(pool, dex_scanned=1)),
            dict(refs, result=dict(bindings, items=[dict(jni, overloaded=True)])),
            dict(refs, result=dict(bindings, items=[dict(jni, candidates=[dict(candidate, symbol='Java_demo_Two_get')])])),
            dict(refs, result=dict(bindings, items=[dict(jni, candidates=[dict(candidate, file_offset=500)])])),
            dict(refs, result=dict(bindings, items=[dict(jni, candidates_truncated=True)])),
            dict(refs, result=dict(bindings, libraries_scanned=0)),
            dict(layout, result=dict(image, items=[dict(needed, offset=500)])),
            dict(layout, result=dict(image, layout_steps=0)),
            dict(layout, result=dict(image, format='pe')),
            dict(layout, result=dict(image, page_reason='page_byte_limit')),
            dict(layout, result=dict(image, status='no_match')),
            dict(layout, result=dict(image, status='partial', reason='unsupported_wasm_version'), partial=True),
            dict(layout, result=dict(image, items=[dict(needed, candidates=[member['document_id']])])),
            dict(linked, result=dict(image, items=[dict(needed, candidates=['old:document:1'])])),
            dict(linked, result=dict(image, items=[dict(needed, candidate_count=0)])),
            dict(linked, result=dict(image, items=[dict(needed, status='declared')])),
            dict(linked, result=dict(image, items=[dict(needed, truncated=True)])),
            dict(layout, result=dict(mach, items=[dict(command, slice_size=100)])),
            dict(layout, result=dict(mach, items=[dict(command, entry_offset=128)])),
            dict(layout, result=dict(mach, items=[dict(command, slice_index=128)])),
            dict(layout, result=dict(js, items=[dict(module, body_size=200)])),
            dict(layout, result=dict(js, items=[dict(module, references_truncated=True)])),
            dict(layout, result=dict(js, items=[dict(module, references=[dict(module['references'][0], offset=160)])])),
            dict(layout, result=dict(js, items=[dict(module, references=[dict(module['references'][0], target_offset=512)])])),
            dict(layout, result=dict(web, offset_space='document')),
            dict(layout, result=dict(web, decoded_bytes=47)),
            dict(layout, result=dict(web, decoded_bytes=512)),
            dict(layout, result=dict(web, items=[dict(asset, asset_document_id=member['document_id'])])),
            dict(symbols, result=names, target_sha256='0' * 64),
            dict(symbols, result=dict(names, items=[dict(symbol, role='type_info')])),
            dict(symbols, result=dict(names, items=[dict(symbol, imported=True)])),
            dict(symbols, result=dict(names, items=[dict(symbol, address_id='stale:address:0')])),
            dict(symbols, result=dict(names, items=[dict(symbol, status='unresolved')])),
            dict(symbols, result=dict(names, items=[symbol, symbol], total=2)),
            dict(symbols, result=dict(names, unresolved=1)),
            dict(symbols, result=dict(names, total=2, next_offset=1, page_reason='byte_budget')),
            dict(symbols, result=names),
            dict(symbols, result=methods, source_bytes_modified=True),
            dict(symbols, result=dict(methods, unmapped_on_page=1)),
            dict(symbols, result=dict(methods, items=[dict(method, class_index=1)])),
            dict(symbols, result=dict(methods, items=[dict(method, imp_va=va + 1)])),
            dict(symbols, result=dict(methods, items=[dict(method, dispatch='other')])),
            dict(symbols, result=dict(methods, items=[dict(method, selector=1)])),
            dict(symbols, result=dict(methods, items=[dict(method, mapped=False)])),
            dict(symbols, result=dict(methods, incomplete_classes=1)),
            dict(symbols, result=methods),
            cpp_page(dict(info, base_count=1)),
            cpp_page(dict(info, symbol='_ZTV4Demo')),
            cpp_page(dict(info, record_offset=state['target_size'] - 8)),
            cpp_page(dict(parent, virtual=True)),
            cpp_page(dict(parent, object_offset=8)),
            cpp_page(dict(parent, index=1)),
            cpp_page(dict(table, offset_to_top=-8)),
            cpp_page(dict(table, address_point_va=va + 79)),
            cpp_page(dict(slot, slot_index=1)),
            cpp_page(dict(slot, target_va=va + 1)),
            cpp_page(dict(slot, file_offset=hex(state['target_size']))),
            cpp_page(dict(slot, analysis_address=hex(address + 1))),
            cpp_page(dict(slot, ordinal=1)),
            cpp_page(dict(slot, candidate_index=1)),
            cpp_page(slot, scan_bytes=8388609),
            cpp_page(slot, index_steps=1),
            cpp_page(slot, pointer_bytes=16),
            cpp_page(slot, unresolved=1),
            dict(cpp_page(slot), generation=state['generation'] + 1),
            dict(cpp, result=dict(meta, items=[slot, dict(slot, ordinal=1)], total=2)),
            cpp_page(slot),
            cpp_page(info),
            dict(read, source_bytes_modified=True),
            dict(read, location=dict(location, file_offset=hex(state['target_size'] - 1))),
            dict(read, location=dict(location, rva='0x11')),
            dict(read, target_sha256='0' * 64),
            dict(read, space='file_offset'),
            dict(read, result=[0, 256]),
            dict(read, result=[0, 1]),
            dict(cpp, operation='read_bytes', location=location, result=[0, 1]),
            dict(read, bytes_hex='00'),
            dict(read, bytes_hex='000'),
            dict(read, bytes_hex='00FA'),
            dict(read, bytes_hex='00g0'),
            dict(read, bytes_hex=[0, 1]),
            dict(read, padding=[0] * 300),
            dict(read, padding='a' * 16384),
            dict(cpp, operation='inspect_address', result=[op]),
            dict(single, decoder_request='llvm'),
            dict(single, mapping_provider='llvm'),
            dict(single, result=[dict(op, size=2)]),
            dict(single, result=[dict(op, bytes='zz')]),
            dict(single, result=[dict(op, addr=address + 1)]),
            dict(single, result=[dict(op, decoder='llvm')]),
            dict(compare, result=[dict(both, comparison='size_conflict')]),
            dict(compare, result=[dict(both, decodings=dict(pair, llvm=dict(decode, bytes='91')))]),
            dict(compare, result=[dict(both, bytes='91')]),
            dict(batch, result=dict(items=[dict(item, input='0x0')], errors=0)),
            dict(batch, result=dict(items=[item], errors=1)),
            dict(seq, result=[op, op]),
            dict(seq, result=[op]),
            dict(entries, result=[dict(entry, target=hex(address + 1))]),
            dict(entries, result=[dict(entry, entry_file_offset='0x11')]),
            dict(entries, result=[dict(entry, index=1)]),
            dict(entries, result=[dict(entry, entry='0x100')]),
            dict(resolved, partial=False),
            dict(resolved, result=dict(resolved['result'], navigation=dict(nav, value=dict(labels, symbol=dict(status='ok'))))),
            dict(resolved, result=dict(resolved['result'], navigation=dict(nav, value=dict(labels, incoming=dict(missing, next={}))))),
            dict(address=4096, status='ok', total=1, offset=0, limit=100, next_offset=None,
                 items=[dict(site=8192, target=4097, kind='CALL', source='analysis', basis='derived')], limitations='test'),
            dict(status='no_match', function=4096, targets=[], call_sites=1, unique_targets=0,
                 unresolved=0, partial=False, truncated=False, decode_failures=0, limitations='test'),
            dict(status='no_match', root=4096, nodes=[dict(address=4096, depth=0)], edges=[],
                 partial=False, truncated=False, unresolved_refs=0, index_steps=2,
                 max_index_steps=131072, index_exhausted=False, limitations='test'),
            dict(status='ok', root=4096, nodes=[dict(address=4096, depth=0)], edges=[], paths=[[]],
                 found=True, destination=4097, partial=False, truncated=False, unresolved_refs=0,
                 index_steps=1, max_index_steps=131072, index_exhausted=False, limitations='test'),
            dict(scope='type_database', status='ok', indexed=1, partial=False, limitations='test'),
            *[dict(scope='type_database', status='ok', indexed=1, partial=False, limitations='test', definition=item)
              for item in [dict(name='float', kind='atomic', basis='type_database'),
                           dict(name='int', kind='struct', basis='type_database', members=[dict(name='x', offset_bytes=-1, type='int')]),
                           dict(name='int', kind='enum', basis='type_database', cases=[dict(name='x', value=None)]),
                           dict(name='int', kind='atomic', basis='type_database', source='DWARF')]],
            *[dict(scope='DWARF', status='ok', partial=False, limitations='test', offset=0, limit=100,
                   has_more=False, declarations=items, indexed=len(items)) for items in [
                       [dict(source='DWARF', basis='declared', name='x', kind='struct', die_offset=5, members=[{}])],
                       [dict(source='DWARF', basis='declared', name='x', kind='atomic', die_offset=i) for i in (3, 2)],
                       [dict(source='DWARF', basis='declared', name='x', kind='union', die_offset=1, members=[]) for _ in range(2)]]],
            dict(scope='DWARF', status='ok', partial=False, limitations='test', offset=0, limit=100,
                 has_more=False, declarations=[], indexed=1),
            dict(source='binary_line_table', status='ok', partial=False, limitations='test', offset=0, limit=100,
                 has_more=False, mapped=True, lines=[dict(source='binary_line_table', sample_index=0,
                 address=4096, line=1, column=1, functions=[4096], function_status='ok')]),
            dict(source='PDB', status='ok', partial=False, limitations='test', offset=1, limit=100,
                 has_more=False, lines=[], mapped=False, guid_age='test', pdb_sha256='1' * 64),
            dict(analysis_profile='none', profile_completed=False, indexes=[], coverage_status='not_analyzed',
                 partial=True, limitations='test'),
            dict(status='ok', partial=False, limitations='test', imports_scanned=0,
                 capabilities=[dict(name='network', basis='heuristic', status='ok',
                                    import_index=0, import_name='socket', matched_term='socket')] * 6),
            classification(net),
            classification(net, dict(io, import_name='FOpen')),
            classification(net, dict(io, import_index=1)),
            classification(net, dict(io, matched_term='fopen')),
            classification(net, io, dict(no_hits[2], import_name=123)),
            classification(net, dict(io, reason='loader_callback_absent')),
            dict(classification(net, io), reason='loader_callback_absent'),
            dict(unsupported, reason='other'),
            diff_page(length - 1, ranges=[dict(kind='changed', offset=length - 1, size=2)]),
            diff_page(1), diff_page(length - 2),
            diff_page(2, differing_bytes=length - 1),
            diff_page(2, differing_bytes=length - 2, ranges=[dict(kind='changed', offset=2, size=2)],
                      total=2, next_offset=None),
            diff_page(2, same_size=False, right_size=length + 1,
                      ranges=[dict(kind='right_only', offset=length, size=1)]),
            diff_page(2, same_size=False, right_size=length + 2),
            diff_page(2, same_size=False, right_size=length + 1, total=2, next_offset=None),
            dict(provider='rizin', target_sha256=state['target_id'], left=side, right=side,
                 fingerprints=dict(version=1, left=fp, right=fp), comparison=dict(status='modified'),
                 partial=False, limitations='test'),
            *[dict(provider='rizin', target_sha256=state['target_id'], left=side, right=other,
                   fingerprints=dict(version=1, left=None, right=None),
                   comparison=dict(status='uncertain', reason='missing_fingerprint'),
                   partial=True, limitations='test') for other in (broken, failure)],
            dict(symbols, result=names), dict(symbols, result=methods),
            cpp_page(info), cpp_page(parent), cpp_page(table), cpp_page(slot),
            read, single, compare, batch, seq, entries, resolved,
            classification(net, io), unsupported,
            diff_page(2), diff_page(length - 3, differing_bytes=length - 2),
            diff_page(2, same_size=False, right_size=length + 1,
                      ranges=[dict(kind='right_only', offset=length, size=1)], total=2, next_offset=None),
            overview, dict(overview, result=gaps, partial=True), dossier, cfg([block]), cfg([dict(block, successors=[4096, 4100])]), chain, calls, coverage, snapshot,
            index_status(1, 'unsupported', 'loader_callback_absent'),
            index_status(2, 'failed', 'inventory_budget_exceeded'),
            index_status(3, 'failed', 'provider_failed'),
            index_status(4, 'failed', 'invalid_inventory'),
            flow, ir, slice_page, arguments,
            dict(cfg([dict(block, address=4096 + i, successors=[4096] * 8) for i in range(8192)]),
                 summary=dict(dossier['summary'], size=8192, basic_blocks=8192))):
        next_packet = json.loads(sys.stdin.buffer.readline()[25:])
        response = json.dumps(dict(id=next_packet['id'], failed=False, payload=json.dumps(report)))
        print('RZM1 R {:08x} {:08x}:{}'.format(pid, len(response), response), flush=True)
if case in ('idle', 'idle_pool'):
    import time
    while not os.path.exists(sys.argv[0] + '.' + case):
        time.sleep(0.01)
    pressure = bytearray(b'x') * (64 << 20)
assert not sys.stdin.buffer.read()
sys.exit(9 if case == 'cleanup_failure' else 0)
""")
    peer.chmod(0o700)
    peer.with_suffix('.json').write_text(json.dumps(session))
    with subprocess.Popen([str(driver), str(peer)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, universal_newlines=True) as proc:
        def invoke(test, tool, **options):
            proc.stdin.write(json.dumps(request(test, tool, **options)) + '\n')
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())['result']

        opened = invoke('reference_pages', 'open_target', path=str(target))['structuredContent']
        live = invoke('run', 'run_analysis', analysis_id=opened['analysis_id'], profile='standard')['structuredContent']
        invalid = ['address', 'duplicate', 'bad_target', 'negative_site', 'bad_kind', 'bad_source', 'no_match',
                   'missing_next', 'bad_tool', 'bad_version', 'bad_budget', 'bad_selector', 'skip', 'repeat',
                   'bad_limit', 'extra_handle']
        for tool, options, cases in [('procedure_references', dict(procedure='0x1000', limit=64), invalid),
                                     ('analyze_function', dict(function='entry0', include=['xrefs']),
                                      invalid + ['old_shape', 'false_complete']),
                                     ('analyze_function', dict(function='entry0', include=['instructions', 'cfg']),
                                      ['bad_offset', 'bad_size', 'bad_hex', 'bad_width', 'missing_type', 'invalid_decode',
                                       'bad_name', 'extra_op', 'missing_op', 'bad_coverage', 'cfg_mismatch', 'missing_entry']),
                                     ('analyze_function', dict(function='entry0', include=['imports', 'calls']),
                                      ['missing_import', 'wrong_symbol', 'wrong_forward', 'wrong_address', 'wrong_site',
                                       'wrong_group', 'extra_symbol', 'scan_mismatch']),
                                     ('analyze_function', dict(function='entry0', include=['imports']),
                                      ['duplicate_site', 'bad_module', 'empty_name', 'mixed_locator', 'missing_limits',
                                       'wrong_scan', 'oversized_name']),
                                     ('query_inventory', dict(kind='functions'),
                                      ['bad_degree', 'bad_site', 'data_in_call', 'unsorted']),
                                     ('query_inventory', dict(kind='imports'), ['bad_plt', 'bad_lib']),
                                     ('query_inventory', dict(kind='exports'), ['imported_export', 'private_export']),
                                     ('query_inventory', dict(kind='sections'), ['bad_flags', 'bad_perm']),
                                     ('query_debug_types', dict(pdb_path=str(target), declaration_kind='function'),
                                      ['wrong_signature', 'wrong_return', 'wrong_arity', 'wrong_owner', 'foreign_module',
                                       'escaped_scope', 'overlap', 'bad_storage', 'wrong_local_type', 'hidden_partial',
                                       'false_ipi', 'missing_end']),
                                     ('query_debug_types', dict(pdb_path=str(target)),
                                      ['wrong_member_index', 'missing_member_detail', 'negative_member', 'bad_record_size',
                                       'bad_record_kind', 'false_record_complete', 'false_page_complete', 'unordered_tpi']),
                                     ('query_debug_lines', {},
                                      ['owner_duplicate', 'negative_owner', 'negative_column', 'wrong_shift',
                                       'missing_debug', 'false_unmapped', 'wrong_space', 'line_bytes', 'incomplete_owner']),
                                     ('query_debug_lines', dict(pdb_path=str(target)),
                                      ['wrong_omap', 'unknown_omap', 'false_original', 'missing_original',
                                       'negative_module', 'bad_line_offset', 'missing_file', 'line_basis', 'skip_sample']),
                                     ('analyze_function', dict(function='entry0', include=['variables', 'types', 'strings']),
                                      ['bad_arg', 'bad_type', 'wrong_location', 'missing_index', 'out_of_range',
                                       'same_index', 'false_basis', 'bad_steps', 'false_exhaustion', 'missing_site',
                                       'missing_reason', 'too_many_strings', 'escaped_limit', 'die_mismatch',
                                       'inferred_die', 'duplicate_die', 'invalid_decl', 'bad_return', 'bad_parameter',
                                       'missing_kind', 'bad_sample', 'later_sample', 'missing_column', 'misplaced_section',
                                       'too_many_variables', 'type_byte_budget', 'storage_byte_budget'])]:
            options.update(analysis_id=live['analysis_id'], token_budget=65536)
            for test in cases:
                result = invoke(test, tool, **options)
                assert result['isError'] and 'structuredContent' not in result, (tool, test)
                assert json.loads(result['content'][0]['text'])['error']['code'] == 'invalid_provider_result'
            assert not invoke('valid', tool, **options)['isError']
        assert invoke('check', 'server_status')['structuredContent']['records'] == 14
        root = dict(analysis_id=live['analysis_id'], function='0x1000')
        target_args = dict(root, destination='0x1002')
        bad_walks = [('trace_callees', root, ['duplicate', 'orphan', 'depth', 'name', 'endpoint', 'negative',
                                              'forged', 'order', 'duplicate_site', 'false_cut', 'undercharge']),
                     ('trace_callers', root, ['direction']),
                     ('find_call_paths', target_args, ['wrong_site', 'shortcut', 'missing', 'repeat', 'unknown']),
                     ('find_call_paths', dict(target_args, max_paths=1), ['limit']),
                     ('trace_callees', dict(root, max_nodes=2), ['nodes']),
                     ('trace_callees', dict(root, max_depth=1), ['depth_cap']),
                     ('trace_callees', dict(root, max_edges=1), ['edges'])]
        for tool, kwargs, cases in bad_walks:
            for case in cases:
                reply = invoke('walk_' + case, tool, **kwargs)
                assert reply['isError'] and 'structuredContent' not in reply, case
                assert json.loads(reply['content'][0]['text'])['error']['code'] == 'invalid_provider_result', case
        assert invoke('unchanged', 'server_status')['structuredContent']['records'] == 14
        for test, tool, kwargs in [('valid', 'trace_callees', root), ('reverse', 'trace_callers', root),
                                   ('valid', 'find_call_paths', target_args),
                                   ('limited', 'find_call_paths', dict(target_args, max_paths=1))]:
            result = invoke('walk_' + test, tool, **kwargs)
            assert not result['isError'], (test, result)
            assert result['structuredContent']['normalized_result']['truncated'] == (test == 'limited')
        line_record = invoke('shared', 'query_debug_lines', analysis_id=live['analysis_id'])['structuredContent']
        facts = invoke('owners', 'inspect_analysis_view', evidence_id=line_record['evidence_id'], view='findings')
        claims = {v['path']: v for v in facts['structuredContent']['items']}
        assert claims['.lines[0].functions']['owner_count'] == 2
        for index, address in enumerate([4096, 4080]):
            owner = claims['.lines[0].functions[{}]'.format(index)]
            assert owner['basis'] == 'derived' and owner['function_address'] == address
            assert owner['sample_address'] == 4096 and owner['sample_path'] == '.lines[0]'
        stored = invoke('vars', 'analyze_function', **options)['structuredContent']
        facts = invoke('facts', 'inspect_analysis_view', evidence_id=stored['evidence_id'], view='findings')
        claims = {item['path']: item for item in facts['structuredContent']['items']}
        stack, reg = claims['.variables.stack[0]'], claims['.variables.registers[0]']
        assert stack['stack_offset'] == -8 and stack['basis'] == 'observed' and not stack['parameter']
        assert reg['register'] == 'eax' and reg['basis'] == 'inferred' and reg['parameter']
        assert claims[stack['type_path']]['source'] == 'DWARF' and claims[reg['type_path']]['source'] == 'analysis'
        typed = claims[stack['type_path']]
        assert typed['die_offset'] == stack['die_offset'] == 27
        assert typed['declaration_path'] == '.types.declaration.variables[1]'
        assert claims[typed['declaration_path']]['declaration_die_offset'] == 15
        assert 'declaration_path' not in claims[reg['type_path']]
        line = claims['.types.source_location']
        assert (line['sample_index'], line['line'], line['column']) == (3, 10, 2)
        assert line['sample_address'] == 4096 and line['debug_address'] == 128
        partial = invoke('partial_types', 'analyze_function', **options)['structuredContent']
        facts = invoke('limited', 'inspect_analysis_view', evidence_id=partial['evidence_id'], view='findings')
        claims = {item['path']: item for item in facts['structuredContent']['items']}
        assert claims['.types']['reason'] == 'facet_budget_exceeded'
        assert 'type_path' not in claims['.variables.stack[0]']
        stdout, _ = proc.communicate(timeout=10)
        assert not stdout and proc.returncode == 0
    with subprocess.Popen([str(driver), str(peer)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, universal_newlines=True) as proc:
        proc.stdin.write(json.dumps(request('invalid_reports', 'open_target', path=str(target))) + '\n')
        proc.stdin.flush()
        key = json.loads(proc.stdout.readline())['result']['structuredContent']['analysis_id']
        literal = dict(kind='document', document='note', pattern='ab', context=1)
        dossier_args = dict(function='entry0', include=['pseudocode'])
        inventory = [('analyze_function', dossier_args)] * 21
        more = [('analyze_function', dict(function='entry0', include=['pseudocode', 'cfg'])),
                ('resolve_thunks', dict(function='entry0')), ('resolve_call_targets', dict(function='entry0'))]
        inventory += [more[0]] * 10 + [more[1]] * 4 + [more[2]] * 4
        more += [('analysis_coverage', dict(limit=1)), ('analysis_status', {})]
        inventory += [more[3]] * 14 + [more[4]] * 9
        more += [('dataflow', dict(function='entry0')), ('get_function_ir', dict(function='entry0')),
                 ('backward_slice', dict(function='entry0', address='1002', max_nodes=2))]
        inventory += [more[5]] * 13 + [more[6]] * 2 + [more[7]] * 5
        more.append(('inspect_call_arguments', dict(function='entry0', address='1002')))
        inventory += [more[-1]] * 38
        inventory += [('binary_overview', {})] * 19
        inventory += [('query_inventory', dict(kind='sections'))] * 7
        inventory += [('query_inventory', dict(kind='sections', fields=['size'])),
                      ('query_inventory', dict(kind='sections')),
                      ('search_binary', dict(kind='strings', patterns=['a']))]
        inventory += [('search_binary', dict(kind='strings', patterns=['z']))] * 6
        inventory += [('search_binary', literal)] * 4
        inventory += [('list_documents', {})] * 7
        inventory += [('inspect_dex_class', dict(method='get', prototype='()V', **{'class': 'demo.One'}))] * 5
        inventory += [('inspect_android_app', {})] * 7
        inventory += [('inspect_electron_app', {})] * 12
        inventory += [('query_source_map', dict(input_kind='map', document='demo.map',
                                                generated_line=1, generated_column=2))] * 7
        for kind, count in [('method', 10), ('jni', 5)]:
            inventory += [('query_cross_document_references', dict(document='classes.dex', method='get',
                                                                    reference_kind=kind))] * count
        inventory += [('query_document_layout', dict(document='demo.bin', category='dependency'))] * 7
        inventory += [('query_cross_document_references', dict(document='demo.bin', reference_kind='dependency'))] * 4
        inventory += [('query_document_layout', dict(document='demo.bin', category='command'))] * 3
        inventory += [('query_document_layout', dict(document='demo.bin', category='js_module'))] * 4
        inventory += [('query_document_layout', dict(document='demo.bin', category='flutter_asset'))] * 4
        inventory += [('query_language_symbols', {})] * 8 + [('query_language_symbols', dict(pattern='absent'))]
        inventory += [('query_objc_methods', {})] * 8 + [('query_objc_methods', dict(dispatch='class'))]
        inventory += [('query_cpp_classes', {})] * 20
        inventory += [('query_cpp_classes', dict(cpp_kind='base')), ('query_cpp_classes', {'class': 'Other'})]
        address = hex(int(session['analysis_base'], 16) + 16)
        checks = [('read_bytes', dict(address=address, length=2)),
                  ('inspect_address', dict(address=address)),
                  ('inspect_address', dict(address=address, decoder='compare')),
                  ('inspect_addresses', dict(addresses=[address])),
                  ('disassemble_range', dict(address=address, count=1)),
                  ('resolve_jump_table', dict(address=address, count=1, width=1, base=address)),
                  ('resolve_address', dict(address=address))]
        inventory += [checks[0]] * 15 + [checks[1]] * 7 + [checks[2]] * 3 + [checks[3]] * 2
        inventory += [('disassemble_range', dict(address=address, count=2))] * 2
        inventory += [checks[5]] * 4 + [checks[6]] * 3
        diff = ('compare_targets', dict(right=str(target), sha256='0' * 64, offset=1, limit=1))
        for tool, args in inventory + [
                           ('procedure_references', dict(procedure='0x1000')),
                           ('resolve_call_targets', dict(function='entry0')),
                           ('trace_callers', dict(function='entry0', max_index_steps=1)),
                           ('find_call_paths', dict(function='entry0', destination='0x1001')),
                           *([('inspect_native_data_type', dict(type='int'))] * 5),
                           *([('query_debug_types', {})] * 4),
                           ('query_debug_lines', {}),
                           ('query_debug_lines', dict(pdb_path=str(target), offset=1, pdb_sha256='0' * 64)),
                           ('analysis_status', {}), *([('detect_capabilities', {})] * 9),
                           *([diff] * 8),
                           *([('compare_functions', dict(left='entry0', right='entry0'))] * 3)]:
            proc.stdin.write(json.dumps(request(tool, tool, analysis_id=key, **args)) + '\n')
            proc.stdin.flush()
            result = json.loads(proc.stdout.readline())['result']
            assert result['isError'] and 'structuredContent' not in result
            assert json.loads(result['content'][0]['text'])['error']['code'] == 'invalid_provider_result'
        proc.stdin.write(json.dumps(request(3, 'server_status')) + '\n')
        proc.stdin.flush()
        assert json.loads(proc.stdout.readline())['result']['structuredContent']['records'] == 0
        # Positive controls ensure the negative replies were not all rejected for a common envelope error.
        for tool in ['query_language_symbols', 'query_objc_methods'] + ['query_cpp_classes'] * 4:
            proc.stdin.write(json.dumps(request(tool, tool, analysis_id=key)) + '\n')
            proc.stdin.flush()
            result = json.loads(proc.stdout.readline())['result']
            assert not result['isError'] and result['structuredContent']['normalized_result']['result']['total'] == 1
        for tool, args in checks + [('detect_capabilities', {})] * 2 + [diff] * 3:
            proc.stdin.write(json.dumps(request(tool, tool, analysis_id=key, **args)) + '\n')
            proc.stdin.flush()
            result = json.loads(proc.stdout.readline())['result']
            assert not result['isError'] and 'structuredContent' in result, tool
            if tool == 'read_bytes':
                normalized = result['structuredContent']['normalized_result']
                assert normalized['result'] == [0, 1] and 'bytes_hex' not in normalized
        for expected in ['ok', 'partial']:
            proc.stdin.write(json.dumps(request(5, 'binary_overview', analysis_id=key)) + '\n')
            proc.stdin.flush()
            result = json.loads(proc.stdout.readline())['result']
            assert not result['isError'] and result['structuredContent']['status'] == expected
        proc.stdin.write(json.dumps(request(6, 'analyze_function', analysis_id=key, **dossier_args)) + '\n')
        proc.stdin.flush()
        result = json.loads(proc.stdout.readline())['result']
        assert not result['isError'] and result['structuredContent']['normalized_result']['name'] == 'entry0'
        for tool, args in [more[0]] + more[:5] + [more[4]] * 4 + more[5:]:
            proc.stdin.write(json.dumps(request(tool, tool, analysis_id=key, **args)) + '\n')
            proc.stdin.flush()
            result = json.loads(proc.stdout.readline())['result']
            assert not result['isError'] and 'structuredContent' in result, tool
            if tool == 'analyze_function':
                ref = result['structuredContent']['evidence_id']
                proc.stdin.write(json.dumps(request(7, 'inspect_analysis_view', evidence_id=ref, view='findings',
                                                    limit=500)) + '\n')
                proc.stdin.flush()
                facts = json.loads(proc.stdout.readline())['result']['structuredContent']['items']
                edges = [f for f in facts if '.successors[' in f['path']]
                if result['structuredContent']['normalized_result']['cfg']['value'][0]['successors']:
                    loop, missing = edges
                    assert loop['target_path'] == '.cfg.value[0]' and loop['status'] == 'ok'
                    assert missing['status'] == 'partial' and missing['target_address'] == 4100
                    assert missing['reason'] == 'target_not_in_snapshot' and 'target_path' not in missing
                else:
                    assert not edges
        # Exactly at both CFG limits. Preserve the ordinal of every repeated edge.
        proc.stdin.write(json.dumps(request(8, 'analyze_function', analysis_id=key, detail='summary',
                                            **more[0][1])) + '\n')
        proc.stdin.flush()
        large = json.loads(proc.stdout.readline())['result']['structuredContent']
        assert large['reason'] == 'summary_requested'
        args = dict(view='findings', evidence_id=large['evidence_id'], limit=500, token_budget=1048576)
        offset = seen = 0
        while True:
            proc.stdin.write(json.dumps(request(9, 'inspect_analysis_view', **args)) + '\n')
            proc.stdin.flush()
            page = json.loads(proc.stdout.readline())['result']['structuredContent']
            assert page['offset'] == offset and page['items']
            offset += len(page['items'])
            for item in page['items']:
                if not item['path'].startswith('.cfg.value['):
                    continue
                index, ordinal = divmod(seen, 9)
                path = '.cfg.value[{}]'.format(index)
                assert item['block_address'] == 4096 + index
                if ordinal:
                    path += '.successors[{}]'.format(ordinal - 1)
                    assert item['target_path'] == '.cfg.value[0]' and item['target_address'] == 4096
                assert item['path'] == path
                seen += 1
            if page['delivery']['complete']:
                break
            args = page['delivery']['next']['arguments']
        assert offset == page['total'] and seen == 8192 + 65536
        stdout, _ = proc.communicate(timeout=10)
        assert not stdout and proc.returncode == 0
    for case in ('batch_valid', 'batch_split', 'batch_bad_tail', 'batch_stale', 'batch_missing', 'batch_error', 'batch_duplicate'):
        with subprocess.Popen([str(driver), str(peer)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, universal_newlines=True) as proc:
            proc.stdin.write(json.dumps(request(case, 'open_target', path=str(target))) + '\n')
            proc.stdin.flush()
            key = json.loads(proc.stdout.readline())['result']['structuredContent']['analysis_id']
            proc.stdin.write(json.dumps(request(2, 'analyze_functions', analysis_id=key, functions=['entry0'])) + '\n')
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline())
            if case in ('batch_valid', 'batch_split'):
                assert reply['result']['structuredContent']['normalized_result']['completed'] == 1
            elif case == 'batch_bad_tail':
                assert reply['error']['code'] == -32004
                ref = reply['error']['data']['partial_evidence_id']
                proc.stdin.write(json.dumps(request(4, 'inspect_analysis_view', evidence_id=ref, view='complete')) + '\n')
                proc.stdin.flush()
                record = json.loads(proc.stdout.readline())['result']['structuredContent']
                assert record['status'] == 'partial' and record['normalized_result']['completed'] == 1
            else:
                assert reply['error']['code'] == -32004 and 'partial_evidence_id' not in reply['error']['data']
            proc.stdin.write(json.dumps(request(3, 'server_status')) + '\n')
            proc.stdin.flush()
            state = json.loads(proc.stdout.readline())['result']['structuredContent']
            assert state['records'] == int(case in ('batch_valid', 'batch_split', 'batch_bad_tail'))
            assert state['slots'][0]['reply_buffer_bytes'] == 0
            stdout, _ = proc.communicate(timeout=10)
            assert not stdout and proc.returncode == 0
    # A terminal close commits before worker exit. Never send a second close reply,
    # retry queued work, or reuse a slot whose child exited abnormally on EOF.
    with subprocess.Popen([str(driver), str(peer)], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdout=subprocess.PIPE, universal_newlines=True) as proc:
        def exchange(*packets):
            proc.stdin.write(''.join(json.dumps(packet) + '\n' for packet in packets))
            proc.stdin.flush()
            replies = [json.loads(proc.stdout.readline()) for _ in packets]
            assert [r['id'] for r in replies] == [p['id'] for p in packets], replies
            return replies

        opened, = exchange(request('bad_teardown', 'open_target', path=str(target)))
        assert opened['result']['structuredContent']['active']
        closed, queued = exchange(request(2, 'close_target'), request(3, 'open_target', path=str(target)))
        assert not closed['result']['structuredContent']['active']
        retry, = exchange(request(4, 'target_session'))
        for reply in (queued, retry):
            error = reply['error']
            assert error['code'] == -32008
            assert error['data'] == dict(action='restart_supervisor', session_state='discarded',
                                         retryable=False, next=dict(tool='server_status', arguments={}))
        neighbor, = exchange(request('ok', 'open_target', slot=1, path=str(target)))
        assert neighbor['result']['structuredContent']['active']
        status, = exchange(request(5, 'server_status'))
        slots = status['result']['structuredContent']['slots']
        assert slots[0]['quarantined'] and slots[0]['cleanup_failures'] == slots[0]['starts'] == 1
        assert not slots[0]['running'] and slots[0]['pending_bytes'] == slots[0]['queued'] == 0
        assert not slots[1]['quarantined'] and slots[1]['running']
        stdout, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 1 and not stdout and stderr.count('cleanup unconfirmed') == 1
    if sys.platform in ('linux', 'darwin'):
        # A smaller expanding request must not evict a larger idle neighbor.
        env = dict(os.environ, RZ_MCP_WORKER_RSS_BYTES=str(192 << 20), RZ_MCP_POOL_RSS_BYTES=str(136 << 20))
        with subprocess.Popen([str(driver), str(peer)], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, universal_newlines=True) as proc:
            opened, = exchange(request('pool_neighbor', 'open_target', slot=1, path=str(target)))
            neighbor_id = opened['result']['structuredContent']['analysis_id']
            query = request('queued', 'target_session', slot=0)
            query['params']['_meta'] = dict(timeout_ms=3000)
            failed, queued = exchange(request('pool_pressure', 'open_target', slot=0, path=str(target)), query)
            assert failed['error']['code'] == -32007 and queued['error']['code'] == -32001
            assert failed['error']['data']['action'] == 'reduce_worker_memory'
            status, = exchange(request('after', 'server_status'))
            state = status['result']['structuredContent']
            lost, kept = state['slots'][:2]
            memory = state['worker_memory']
            assert memory['pool_limit_bytes'] == 136 << 20 and memory['pool_discards'] == 1
            assert memory['pool_peak_bytes'] > memory['pool_limit_bytes'] >= memory['pool_bytes'] == kept['rss_bytes']
            assert memory['pool_sample_complete'] and kept['analysis_id'] == neighbor_id
            assert lost['pool_discards'] == lost['rss_discards'] == 1 and not lost['running']
            assert not kept['rss_discards'] and lost['rss_peak_bytes'] < kept['rss_peak_bytes'] < memory['limit_bytes']
            reopened, = exchange(request('ok', 'open_target', slot=0, path=str(target)))
            assert reopened['result']['structuredContent']['active']
            stdout, _ = proc.communicate(timeout=10)
            assert not stdout and proc.returncode == 0

        for case in ('idle', 'idle_pool'):
            pooled = case == 'idle_pool'
            env = dict(os.environ, RZ_MCP_WORKER_RSS_BYTES=str((192 if pooled else 48) << 20),
                       RZ_MCP_POOL_RSS_BYTES=str((48 if pooled else 192) << 20))
            with subprocess.Popen([str(driver), str(peer)], env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, universal_newlines=True) as proc:
                opened, = exchange(request(case, 'open_target', path=str(target)))
                assert opened['result']['structuredContent']['active']
                peer.with_suffix('.' + case).touch()
                deadline = time.monotonic() + 5
                while True:
                    status, = exchange(request(1, 'server_status'))
                    state = status['result']['structuredContent']
                    slot = state['slots'][0]
                    if not slot['running']:
                        assert slot['rss_discards'] == 1 and 'analysis_id' not in slot, slot
                        assert slot['pool_discards'] == int(pooled) == state['worker_memory']['pool_discards']
                        assert state['worker_memory']['pool_bytes'] == 0
                        break
                    assert time.monotonic() < deadline, slot
                    time.sleep(0.05)
                stdout, _ = proc.communicate(timeout=10)
                assert not stdout and proc.returncode == 0

    with subprocess.Popen([str(driver), str(peer)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, universal_newlines=True) as proc:
        for suffix in ('limit', 'zero', 'wrong_pid', 'wrong_type', 'bad_hex', 'nul', 'overrun'):
            packet = request('fragment_' + suffix, 'open_target', path=str(target))
            packet['params']['_meta'] = dict(timeout_ms=1500)
            rejected, = exchange(packet)
            assert rejected['error']['code'] == -32004, (suffix, rejected)
        status, = exchange(request(11, 'server_status'))
        slot = status['result']['structuredContent']['slots'][0]
        assert slot['reply_buffer_bytes'] == 0 and slot['reply_buffer_peak_bytes'] == 4096
        opened, = exchange(request('split_maximum', 'open_target', path=str(target)))
        assert opened['result']['structuredContent']['active']
        status, = exchange(request(12, 'server_status'))
        slot = status['result']['structuredContent']['slots'][0]
        assert slot['reply_buffer_bytes'] == 0 and slot['reply_buffer_peak_bytes'] == (1 << 24) + 26
        assert slot['running'] and not slot['busy']
        stdout, _ = proc.communicate(timeout=10)
        assert not stdout and proc.returncode == 0

    for case in ('ok', 'cleanup_failure', 'wrong_session', 'wrong_revision', 'wrong_digest', 'wrong_target_size', 'missing_config',
                 'wrong_id', 'mixed_frame', 'wrong_type', 'bad_cache', 'bad_validity', 'wrong_entries', 'wrong_abi',
                 'duplicate_state', 'duplicate_envelope', 'nul_state', 'oversized_tree'):
        options = {}
        if case in ('wrong_entries', 'wrong_abi'):
            options['raw'] = dict(language='x86', bits=64, base=4096, entry_offsets=[0, 8], compiler='msvc')
        # Only this Python peer executes. The PE fixture remains inert.
        run = subprocess.run([str(driver), str(peer)], timeout=10,
                             input=json.dumps(request(case, 'open_target', path=str(target), **options)) + '\n',
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        assert run.returncode == int(case == 'cleanup_failure'), (case, run.stderr)
        assert ('cleanup unconfirmed' in run.stderr) == (case == 'cleanup_failure'), case
        reply = json.loads(run.stdout)
        assert reply['id'] == case
        if case in ('ok', 'cleanup_failure'):
            assert reply['result']['structuredContent']['active']
        else:
            assert reply['error']['code'] == -32004, (case, reply)
            assert reply['error']['data']['session_state'] == 'discarded'


def verify(proc, directory):
    def send(*packets):
        proc.stdin.write(''.join(json.dumps(packet) + '\n' for packet in packets))
        proc.stdin.flush()

    def read():
        return json.loads(proc.stdout.readline())

    def success(reply):
        result = reply['result']
        assert not result['isError'], reply
        assert json.loads(result['content'][0]['text']) == result['structuredContent']
        return result['structuredContent']

    def call(name, **args):
        send(request('sync', name, **args))
        reply = read()
        assert reply['id'] == 'sync', reply
        return success(reply)

    def status():
        return call('server_status')['slots']

    for suffix in ['{}', '\0', ' junk']:
        proc.stdin.write(json.dumps(request(0, 'target_session')) + suffix + '\n')
        proc.stdin.flush()
        assert read()['error']['code'] == -32700
    # Parsing must not give the scheduler and a last-key-wins client different requests.
    prefix = '{"jsonrpc":"2.0","id":1,"method":"ping"'
    wide = ','.join('"field{}":1'.format(n) for n in range(30))
    for line, code in [
            ('{"id":1,"method":"ping"}', -32600),
            ('{"jsonrpc":"1.0","id":1,"method":"ping"}', -32600),
            (prefix + ',"id":2}', -32600),
            (prefix + r',"m\u0065thod":"tools/list"}', -32600),
            (prefix + ',"params":{"_meta":{"timeout_ms":10,"timeout_ms":11}}}', -32600),
            (prefix + ',"params":[{' + wide + ',"field0":2}]}', -32600),
            (prefix + r',"params":{"value":"truncated\u0000tail"}}', -32700),
            (prefix + ',"params":' + '[' * 64 + ']' * 64 + '}', -32700),
            (prefix + ',"params":[' + '0,' * 32768 + '0]}', -32700)]:
        proc.stdin.write(line + '\n')
        proc.stdin.flush()
        rejected = read()
        assert rejected['id'] is None and rejected['error']['code'] == code, rejected
    send(dict(jsonrpc='2.0', id=r'literal\u0000', method='ping', params=['same', 'same']))
    assert read() == dict(jsonrpc='2.0', id=r'literal\u0000', result={})
    initial = call('server_status')
    assert initial['slot_limit'] == 4 and initial['queue_limit_per_slot'] == 32
    assert not any(s['running'] for s in initial['slots'])
    send(request(0, 'target_session', slot=4))
    assert read()['error']['code'] == -32602
    paths = []
    for i in range(4):
        path = directory / 'target{}.exe'.format(i)
        path.write_bytes(image([(0, 'b8{:02x}000000 c3'.format(i))]))
        paths.append(str(path))
    send(*(request(i, 'open_target', slot=i, path=path) for i, path in enumerate(paths)))
    sessions = {}
    for _ in paths:
        reply = read()
        sessions[reply['id']] = success(reply)
    assert len({s['target_id'] for s in sessions.values()}) == 4
    for i, session in sessions.items():
        assert session == call('target_session', slot=i)
        assert session['path'] == paths[i]
    ids = [sessions[i]['analysis_id'] for i in range(4)]
    slots = status()
    assert [s['analysis_id'] for s in slots] == ids
    memory = initial['worker_memory']
    if sys.platform in ('darwin', 'linux', 'win32'):
        assert memory['mode'] == 'sampled_rss'
        for slot in slots:
            assert slot['rss_status'] == 'sampled', slot
            assert 0 < slot['rss_bytes'] <= slot['rss_peak_bytes'] <= memory['limit_bytes']
    else:
        assert memory['mode'] == 'unsupported'
    send(*(request(i, 'read_bytes', analysis_id=key, address='0x1000', length=2)
           for i, key in enumerate(ids)))
    records = {}
    refs = {}
    for _ in paths:
        reply = read()
        i = reply['id']
        record = success(reply)
        assert record['subject'] == sessions[i]
        records[i] = record['evidence_id']
        refs[i] = record['normalized_result']['location']['address_id']
    assert len(set(records.values())) == len(set(refs.values())) == 4

    def stale_address(key, addr):
        send(request('stale', 'resolve_address', analysis_id=key, address=addr))
        response = read()['result']
        assert response['isError']
        assert json.loads(response['content'][0]['text'])['error']['code'] == 'stale_address_id'

    stale_address(ids[0], refs[1])

    for _ in range(2):
        call('binary_overview', analysis_id=ids[1])
    assert call('target_session', slot=1) == sessions[1]
    cached = status()
    assert cached[1]['cache_hits'] == 1
    assert 0 < cached[1]['cache_bytes'] <= initial['command_cache_limit_per_slot']
    assert all(cached[i]['cache_bytes'] == 0 for i in (0, 2, 3))

    # The second request is valid on admission, stale when the first one commits.
    send(request(11, 'run_analysis', analysis_id=ids[1], profile='fast'),
         request(12, 'analysis_status', analysis_id=ids[1]))
    committed = success(read())
    ids[1] = committed['analysis_id']
    assert committed['analysis_config']['profile'] == committed['analysis_profile'] == 'fast'
    assert committed['requested_profile'] == 'standard'
    assert committed['analysis_profile_hash'] != sessions[1]['analysis_profile_hash']
    stale = read()
    assert stale['id'] == 12 and stale['error']['code'] == -32001
    assert status()[1]['analysis_id'] == ids[1]
    assert status()[1]['cache_bytes'] == status()[1]['cache_hits'] == 0

    stale_address(ids[1], refs[1])
    assert status()[1]['committed_profile'] == 'fast' and 'executing' not in status()[1]
    for tool, kwargs in [('rename_symbol', dict(name='updated')),
                         ('annotate_function', dict(comment='user note'))]:
        key = ids[1]
        item = call('resolve_address', analysis_id=key, address='1000')['normalized_result']['result']
        for _ in range(2):
            call('binary_overview', analysis_id=key)
        assert status()[1]['cache_hits'] == 1
        send(request('edit', tool, analysis_id=key, function='0x1000', **kwargs))
        updated = success(read())
        assert updated['analysis_profile_hash'] == committed['analysis_profile_hash']
        assert updated['revision'] == committed['revision'] + 1
        ids[1] = updated['analysis_id']
        committed = updated
        stale_address(ids[1], item['address_id'])
        assert status()[1]['cache_bytes'] == 0
        call('binary_overview', analysis_id=ids[1])
        assert status()[1]['cache_hits'] == 0
        # Streaming inventory evicts the overview but never caches the entire index.
        call('query_inventory', analysis_id=ids[1], kind='sections')
        assert status()[1]['cache_bytes'] == 0

    if os.name == 'posix':
        # Stop a worker owned by this process to make deadline and saturation deterministic.
        pid = int(sessions[0]['session_id'].split(':')[1])
        os.kill(pid, signal.SIGSTOP)
        stalled = request(100, 'run_analysis', analysis_id=ids[0], profile='deep')
        stalled['params']['_meta'] = dict(timeout_ms=1000)
        send(stalled, *(request(i, 'target_session') for i in range(101, 134)),
             request(134, 'server_status'), request(135, 'analysis_status', analysis_id=ids[1]))
        overflow = read()
        assert overflow['id'] == 133 and overflow['error']['code'] == -32002
        assert overflow['error']['data'] == dict(
            session_state='unchanged', retryable=True, action='wait_for_capacity',
            next=dict(tool='server_status', arguments={}))
        stats = success(read())
        assert stats['slots'][0]['queued'] == 32 and stats['slots'][0]['busy']
        active = stats['slots'][0]
        assert active['executing'] == 'run_analysis' and active['executing_profile'] == 'deep'
        assert active['requested_profile'] == 'standard' and active['committed_profile'] == 'none'
        assert active['analysis_id'] == ids[0]
        assert success(read())['subject']['analysis_id'] == ids[1]
        replies = [read() for _ in range(33)]
        assert [r['id'] for r in replies] == list(range(100, 133))
        assert [r['error']['code'] for r in replies] == [-32003] + [-32001] * 32
        for reply in replies:
            recovery = reply['error']['data']
            assert recovery['session_state'] == 'discarded' and not recovery['retryable']
            assert recovery['action'] == 'reopen_target'
        assert not status()[0]['running']
        fresh = call('open_target', path=paths[0])
        assert fresh['analysis_id'] != ids[0]
        assert status()[0]['starts'] == 2
        assert 'executing_profile' not in status()[0]
        stale_address(fresh['analysis_id'], refs[0])

        pid = int(sessions[2]['session_id'].split(':')[1])
        os.kill(pid, signal.SIGSTOP)
        send(request(201, 'target_session', slot=2), request(202, 'server_status'))
        assert success(read())['slots'][2]['busy']
        os.kill(pid, signal.SIGKILL)
        crash = read()
        assert crash['id'] == 201 and crash['error']['code'] == -32004
        assert crash['error']['data'] == replies[0]['error']['data']
        assert not status()[2]['running']
        assert status()[2]['failures'] == 1
        assert status()[2]['pending_bytes'] == 0
        send(request(203, 'analysis_status', analysis_id=ids[2]))
        assert read()['error']['code'] == -32001
        assert not call('target_session', slot=2)['active']
        assert call('target_session', slot=3) == sessions[3]
        assert call('target_session', slot=1)['analysis_id'] == ids[1]

        # The byte limit is independent of the item limit. Cancelling a queued item
        # releases its exact allocation without affecting another slot's request.
        os.kill(int(fresh['session_id'].split(':')[1]), signal.SIGSTOP)
        large = [request(i, 'target_session') for i in range(300, 305)]
        for packet in large:
            packet['params']['_meta'] = dict(pad='a' * 880000)
        send(*large)
        overflow = read()
        assert overflow['id'] == 304 and overflow['error']['code'] == -32002
        before = status()[0]
        assert before['queued'] == 3 and before['pending_bytes'] < initial['pending_byte_limit_per_slot']
        send(dict(jsonrpc='2.0', method='notifications/cancelled', params=dict(requestId=301)))
        cancelled = read()['error']
        assert cancelled['code'] == -32800
        assert cancelled['data']['session_state'] == 'unchanged' and not cancelled['data']['retryable']
        after = status()[0]
        assert after['queued'] == 2
        assert before['pending_bytes'] - after['pending_bytes'] == len(json.dumps(large[1])) + 1
        send(dict(jsonrpc='2.0', method='notifications/cancelled', params=dict(requestId=300)))
        assert [read()['error']['code'] for _ in range(3)] == [-32800, -32001, -32001]
        assert status()[0]['pending_bytes'] == 0
        assert call('target_session', slot=3) == sessions[3]

    # A crash without an in-flight request must not produce an unsolicited reply.
    pid = int(sessions[3]['session_id'].split(':')[1])
    if os.name == 'nt':
        import _winapi
        child = _winapi.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
        try:
            _winapi.TerminateProcess(child, 17)
        finally:
            _winapi.CloseHandle(child)
    else:
        os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 5
    while True:
        slot = status()[3]
        if not slot['running']:
            break
        assert time.monotonic() < deadline, slot
        time.sleep(0.01)
    assert slot['failures'] == 1 and not slot['cleanup_failures']
    assert call('target_session', slot=1)['analysis_id'] == ids[1]
    replacement = call('open_target', slot=3, path=paths[3])
    assert replacement['analysis_id'] != ids[3] and status()[3]['starts'] == 2
    stale_address(replacement['analysis_id'], refs[3])

    for i in range(4):
        assert not call('close_target', slot=i)['active']
    assert not any(s['running'] for s in status())
    bundle = call('get_evidence_bundle', evidence_ids=list(records.values()))
    assert {r['subject']['analysis_id'] for r in bundle['records']} == {
        s['analysis_id'] for s in sessions.values()}
    print('rz-mcp pool passed: four independent sessions, retained evidence')


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    binary = str(pathlib.Path(shutil.which(binary)).resolve())
    verify_frames(binary)
    with tempfile.TemporaryDirectory() as folder:
        if sys.platform in ('darwin', 'linux', 'freebsd', 'dragonfly', 'win32'):
            verify_running_image(binary, pathlib.Path(folder))
        driver = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
        if os.name == 'nt':
            verify_windows_handles(binary, pathlib.Path(folder))
        else:
            driver = driver or pathlib.Path(binary).with_name('mcp-supervisor-fixture')
            verify_posix_isolation(binary, driver, pathlib.Path(folder))
        verify_shutdown(binary, pathlib.Path(folder), driver)
        verify_memory(binary, pathlib.Path(folder))
        process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   universal_newlines=True)
        try:
            verify(process, pathlib.Path(folder))
        finally:
            process.stdin.close()
            assert process.wait(timeout=30) == 0
