#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Validate batch progress, queue deadlines and retained prefixes over public stdio."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_mcp_graph import image
from verify_mcp_pool import request


def verify(proc, target):
    def send(packet):
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()

    def read():
        return json.loads(proc.stdout.readline())

    def call(name, **args):
        send(request(100, name, **args))
        reply = read()
        assert reply.get('id') == 100 and not reply['result']['isError'], str(reply)[:300]
        return reply['result']['structuredContent']

    def start():
        opened = call('open_target', path=str(target))
        return call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')

    def batch(session, functions, **meta):
        packet = request('batch', 'analyze_functions', functions=functions,
                         analysis_id=session['analysis_id'], include=['instructions'])
        packet['params']['_meta'] = meta
        send(packet)

    def update(reply, token, previous):
        assert reply['method'] == 'notifications/progress'
        progress = reply['params']
        assert progress['progressToken'] == token and 'total' not in progress
        assert progress['progress'] == previous + 1
        assert ' ms)' in progress['message']
        return progress['message']

    def milestone(name, expected, **args):
        packet = request(101, name, **args)
        packet['params']['_meta'] = dict(progressToken=name)
        send(packet)
        messages = []
        while True:
            reply = read()
            if 'id' in reply:
                assert reply['id'] == 101 and not reply['result']['isError']
                assert 'dispatching' in messages[0] and 'provider replied' in messages[-1]
                assert any(expected in message for message in messages)
                return reply['result']['structuredContent']
            messages.append(update(reply, name, len(messages)))

    opened = milestone('open_target', 'digest verified', path=str(target))
    session = milestone('run_analysis', 'target verified', analysis_id=opened['analysis_id'], profile='standard')
    assert call('analyze_function', function='0x1020',
                analysis_id=session['analysis_id'])['normalized_result']['summary']['size'] == 395
    selectors = ['entry0', 'missing', 'entry0']
    quiet = call('analyze_functions', functions=selectors, analysis_id=session['analysis_id'],
                 include=['instructions'])['normalized_result']
    assert quiet['completed'] == quiet['requested'] == 3 and quiet['errors'] == 1
    large = call('analyze_functions', functions=['0x1020'] * 3, detail='complete',
                 analysis_id=session['analysis_id'], include=['instructions'])['normalized_result']
    assert large['completed'] == len(large['items']) == 3 and not large['errors']
    assert all(len(i['result']['instructions']['value']['ops']) == 134 for i in large['items'])
    batch(session, selectors, progressToken='batch-token')
    messages = []
    while True:
        reply = read()
        if 'id' in reply:
            assert reply['id'] == 'batch'
            assert reply['result']['structuredContent']['normalized_result'] == quiet
            break
        messages.append(update(reply, 'batch-token', len(messages)))
    assert 'dispatching' in messages[0] and '1 completed' in messages[1]
    assert 'provider replied' in messages[-1] and '3 completed, 1 errors' in messages[-1]
    assert call('target_session') == session
    batch(session, ['missing'], queue_timeout_ms=0)
    assert read()['error']['code'] == -32602
    batch(session, ['missing'])
    failure = read()['result']
    assert failure['isError']
    assert json.loads(failure['content'][0]['text'])['error']['code'] == 'no_function_results'
    if os.name != 'posix':
        return

    # Stop our worker after a validated first row. Later rows are deliberately larger.
    for reason in (-32800, -32003, -32004):
        pid = int(session['session_id'].split(':')[1])
        requested = ['entry0'] + ['0x1020'] * 31
        batch(session, requested, progressToken=0, timeout_ms=1800 if reason == -32003 else 30000)
        seen = 0
        while True:
            message = update(read(), 0, seen)
            seen += 1
            if 'batch items confirmed' in message:
                os.kill(pid, signal.SIGSTOP)
                break
        if reason == -32800:
            waiting = request('queued', 'target_session')
            waiting['params']['_meta'] = dict(queue_timeout_ms=50, timeout_ms=20000, progressToken='queued')
            send(waiting)
            queued = read()
            assert queued['id'] == 'queued' and queued['error']['code'] == -32006
            assert queued['error']['data']['session_state'] == 'unchanged'
            state = call('server_status')['slots'][0]
            assert state['busy'] and state['queued'] == 0 and state['analysis_id'] == session['analysis_id']
            send(dict(jsonrpc='2.0', method='notifications/cancelled', params=dict(requestId='batch')))
        elif reason == -32004:
            os.kill(pid, signal.SIGKILL)
        while True:
            reply = read()
            if 'id' in reply:
                break
            update(reply, 0, seen)
            seen += 1
        assert reply['id'] == 'batch' and reply['error']['code'] == reason, str(reply)[:300]
        if reason == -32003:
            assert 3 <= seen <= 5, seen
        data = reply['error']['data']
        assert data['session_state'] == 'discarded'
        link = data['next']
        assert link['tool'] == 'inspect_analysis_view'
        record = call(link['tool'], **link['arguments'])
        assert record['evidence_id'] == data['partial_evidence_id']
        assert record['subject'] == session and record['status'] == 'partial'
        assert record['parameters']['functions'] == requested
        assert record['delivery']['complete']
        result = record['normalized_result']
        assert result['interrupted'] == reason and result['requested'] == len(requested)
        assert 1 <= result['completed'] == len(result['items']) < len(requested)
        assert [v['selector'] for v in result['items']] == requested[:result['completed']]
        assert result['items'][0]['result']['address'] == 0x1000
        scope = call('search_pseudocode', evidence_id=record['evidence_id'], pattern='test')['scope']
        assert scope['unfinished'] == len(requested) - result['completed']
        assert scope['not_requested'] == result['completed']
        assert not call('target_session')['active']
        session = start()
        assert call(link['tool'], **link['arguments']) == record


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as root:
        target = Path(root) / 'batch.exe'
        target.write_bytes(image([(0, 'e81b000000 c3'), (32, '5589e5' + '83c00183e902' * 65 + '5dc3')]))
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as process:
            verify(process, target)
            process.stdin.close()
            assert process.wait(timeout=15) == 0
