#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Exercise project permissions, immutable snapshots and cross-process replay."""
import contextlib
import hashlib
import json
import os
import pathlib
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from verify_mcp_graph import image


@contextlib.contextmanager
def client(binary, db=None, write=False):
    env = os.environ.copy()
    env.pop('RZ_MCP_PROJECT', None)
    env.pop('RZ_MCP_PROJECT_WRITE', None)
    if db:
        env['RZ_MCP_PROJECT'] = str(db)
    if write:
        env['RZ_MCP_PROJECT_WRITE'] = '1'
    proc = subprocess.Popen([binary], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            universal_newlines=True)

    def call(tool, error=None, **args):
        packet = dict(jsonrpc='2.0', id='test', method='tools/call',
                      params=dict(name=tool, arguments=args))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == 'test' and 'result' in reply, (tool, reply)
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, (tool, obj)
        else:
            assert not result['isError'] and obj == result['structuredContent'], (tool, obj)
        return obj

    try:
        yield call
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=30) == 0


def verify(binary, directory):
    db = directory / 'archive.rzmcp'
    path = directory / 'example.exe'
    path.write_bytes(image([(0, 'b807000000 c3')]))
    original = hashlib.sha256(path.read_bytes()).hexdigest()

    def start(call):
        initial = call('open_target', path=str(path))
        return call('run_analysis', analysis_id=initial['analysis_id'], profile='fast')['analysis_id']

    with client(binary) as call:
        assert not call('server_status')['project_enabled']
        call('save_checkpoint', 'project_disabled', analysis_id=start(call))
    with client(binary, db) as call:
        key = start(call)
        preview = call('save_checkpoint', analysis_id=key)
        assert not preview['write_enabled'] and not db.exists()
        call('save_checkpoint', 'project_read_only', analysis_id=key, preview_id=preview['preview_id'])
        assert not db.exists()
    with client(binary, db, True) as call:
        key = start(call)
        key = call('rename_symbol', analysis_id=key, function='entry0', name='example',
                   origin='ai')['analysis_id']
        key = call('annotate_function', analysis_id=key, function='example', comment='first note',
                   origin='human')['analysis_id']
        record = call('analyze_function', analysis_id=key, function='example', include=['calls', 'types'])
        fn = record['normalized_result']
        assert fn['comment'] == 'first note'
        scope = dict(analysis_id=key, questions=['What is the return type?'],
                     evidence_ids=[record['evidence_id']])
        preview = call('save_checkpoint', **scope)
        assert preview['destination'] == str(db) and not preview['committed'] and not db.exists()
        token = preview['preview_id']
        call('save_checkpoint', 'preview_mismatch', preview_id=token, analysis_id=key)
        assert not db.exists()
        saved = call('save_checkpoint', preview_id=token, **scope)
        assert saved['committed']
        call('save_checkpoint', 'preview_mismatch', preview_id=token, **scope)
        checkpoint = saved['checkpoint_id']
        resume = dict(checkpoint_id=checkpoint, path=str(path))
        call('resume_analysis', 'slot_occupied', **resume)
        assert call('target_session')['analysis_id'] == key
        call('open_target', 'reserved_project_path', path=str(db))
        ids = scope['evidence_ids']
        preview = call('export_evidence', evidence_ids=ids)
        exported = call('export_evidence', evidence_ids=ids, preview_id=preview['preview_id'])
        archive = exported['checkpoint_id']
        assert archive != checkpoint
        assert call('inspect_checkpoint', checkpoint_id=archive)['evidence'] == [record]
        # Force a write failure after the preview. A failed commit must not publish an ID.
        with contextlib.closing(sqlite3.connect(str(db))) as lock:
            # A shared reader permits INSERT but excludes COMMIT, exercising rollback.
            lock.execute('BEGIN')
            assert lock.execute('SELECT COUNT(*) FROM archive').fetchone()[0] == 2
            token = call('save_checkpoint', **scope)['preview_id']
            call('save_checkpoint', 'project_write_failed', preview_id=token, **scope)
            lock.rollback()
            assert lock.execute('SELECT COUNT(*) FROM archive').fetchone()[0] == 2
        call('close_target')
        call('resume_analysis', 'not_an_analysis_checkpoint', path=str(path), checkpoint_id=archive)
        restored = call('resume_analysis', **resume)
        assert restored['analysis_id'] != key
        if os.name == 'posix':
            os.kill(int(restored['session_id'].split(':')[1]), signal.SIGKILL)
            for _ in range(100):
                if not call('server_status')['slots'][0]['running']:
                    break
                time.sleep(0.01)
            assert not call('server_status')['slots'][0]['running']
            again = call('resume_analysis', **resume)
            assert again['session_id'] != restored['session_id']
            state = call('analyze_function', analysis_id=again['analysis_id'], function='example')
            assert state['normalized_result']['comment'] == 'first note'
    # A separate writer disappears before committing. No prepared row may become visible.
    subprocess.check_call([sys.executable, '-c',
                           "import os, sqlite3, sys; c=sqlite3.connect(sys.argv[1]); "
                           "c.execute('INSERT INTO archive(summary,document) VALUES(?,?)',"
                           "('{}','{}')); os._exit(0)", str(db)])
    with client(binary, db) as call:
        history = call('list_checkpoints', limit=1)
        assert history['items'][0]['checkpoint_id'] == archive
        older = call('list_checkpoints', offset=history['next_offset'])
        assert older['items'][0]['checkpoint_id'] == checkpoint
        summary = older['items'][0]['summary']
        filters = {k: summary[k] for k in ('target_id', 'engine_version', 'analysis_profile_hash')}
        assert call('list_checkpoints', **filters)['items'] == older['items']
        for field in filters:
            assert not call('list_checkpoints', **dict(filters, **{field: 'other'}))['items']
        document = call('inspect_checkpoint', checkpoint_id=checkpoint)
        assert not document['snapshot']['index_truncated']
        assert any(f['name'] == 'example' and f['comment'] == 'first note'
                   for f in document['snapshot']['functions'])
        assert document['questions'] == scope['questions'] and document['evidence'] == [record]
        assert [a.get('origin') for a in document['snapshot']['actions']] == [None, 'ai', 'human']
        other = directory / 'other.exe'
        other.write_bytes(image([(0, '90c3')]))
        call('resume_analysis', 'target_identity_mismatch', path=str(other), checkpoint_id=checkpoint)
        assert not call('target_session')['active']
        restored = call('resume_analysis', slot=2, **resume)
        assert restored['analysis_id'] != key and restored['target_id'] == original
        assert restored['analysis_profile'] == 'fast'
        new = call('analyze_function', analysis_id=restored['analysis_id'], function='example')
        assert new['normalized_result']['comment'] == 'first note'
        assert new['normalized_result']['function_handle'] != fn['function_handle']
        assert call('server_status')['records'] == 1
    def check_invalid(code, change):
        damaged = directory / (code + '.rzmcp')
        shutil.copyfile(str(db), str(damaged))
        with contextlib.closing(sqlite3.connect(str(damaged))) as conn:
            text, = conn.execute('SELECT document FROM archive WHERE id=?', (checkpoint,)).fetchone()
            doc = json.loads(text)
            change(doc)
            conn.execute('UPDATE archive SET document=? WHERE id=?', (json.dumps(doc), checkpoint))
            conn.commit()
        with client(binary, damaged) as call:
            call('resume_analysis', code, **resume)
            assert not call('target_session')['active']

    check_invalid('checkpoint_version_mismatch', lambda d: d['subject'].update(engine_version='old'))
    check_invalid('checkpoint_config_mismatch', lambda d: d['subject'].update(analysis_profile_hash='x'))
    check_invalid('checkpoint_config_mismatch',
                  lambda d: d['subject']['analysis_config'].update(architecture='other'))
    check_invalid('checkpoint_conflict',
                  lambda d: d['snapshot']['actions'][-1].update(before='another note'))
    check_invalid('invalid_profile', lambda d: d['snapshot']['actions'][0].update(profile='unknown'))

    with client(binary, db, True) as call:
        raw = call('open_target', path=str(path), raw=dict(language='x86', base=8192))
        args = dict(analysis_id=raw['analysis_id'])
        preview = call('save_checkpoint', **args)
        saved = call('save_checkpoint', preview_id=preview['preview_id'], **args)
        restored = call('resume_analysis', path=str(path), slot=1, checkpoint_id=saved['checkpoint_id'])
        assert restored['analysis_profile_hash'] == raw['analysis_profile_hash']
        assert restored['analysis_profile'] == 'none' and restored['session_id'] != raw['session_id']
    with client(binary, db, True) as call:
        key = call('open_target', path=str(path))['analysis_id']
        call('run_analysis', 'invalid_focus_address', analysis_id=key, profile='focused')
        call('run_analysis', 'invalid_profile', analysis_id=key, profile='fast', focus_address='1000')
        call('run_analysis', 'unmapped_address', analysis_id=key, profile='focused', focus_address='fffffff0')
        live = call('run_analysis', analysis_id=key, profile='focused', focus_address='0x1000')
        assert live['analysis_config']['focus_entries'] == [4096]
        args = dict(analysis_id=live['analysis_id'])
        preview = call('save_checkpoint', **args)
        saved = call('save_checkpoint', preview_id=preview['preview_id'], **args)
    with client(binary, db) as call:
        restored = call('resume_analysis', path=str(path), checkpoint_id=saved['checkpoint_id'])
        assert restored['analysis_profile_hash'] == live['analysis_profile_hash']
        assert restored['analysis_profile'] == 'focused'
        fn = call('analyze_function', analysis_id=restored['analysis_id'], function='0x1000')
        assert fn['normalized_result']['address'] == 4096
    flat = directory / 'entries.bin'
    flat.write_bytes(bytes.fromhex('90c3cccccccccccc b807000000c3cccc'))
    config = dict(language='x86', bits=64, compiler='msvc', base=8192, entry_offsets=[8, 0])
    with client(binary, db, True) as call:
        initial = call('open_target', path=str(flat), raw=config)
        live = call('run_analysis', analysis_id=initial['analysis_id'], profile='standard')
        args = dict(analysis_id=live['analysis_id'])
        preview = call('save_checkpoint', **args)
        saved = call('save_checkpoint', preview_id=preview['preview_id'], **args)
    with client(binary, db) as call:
        restored = call('resume_analysis', path=str(flat), checkpoint_id=saved['checkpoint_id'])
        assert restored['analysis_profile_hash'] == live['analysis_profile_hash']
        assert restored['analysis_config'] == live['analysis_config']
        assert restored['analysis_config']['raw'] == dict(config, entry_offsets=[0, 8])
        assert restored['analysis_config']['calling_convention'] == 'ms'
        for addr in (8192, 8200):
            result = call('analyze_function', function=hex(addr), include=['instructions'],
                          analysis_id=restored['analysis_id'])['normalized_result']
            assert result['instructions']['value']['ops'][0]['offset'] == addr
    with contextlib.closing(sqlite3.connect(str(db))) as conn:
        conn.execute('PRAGMA user_version=2')
    with client(binary, db) as call:
        call('resume_analysis', 'project_schema_mismatch', **resume)
    foreign = directory / 'foreign.rzmcp'
    foreign.write_bytes(b'not a project')
    with client(binary, foreign, True) as call:
        key = start(call)
        token = call('save_checkpoint', analysis_id=key)['preview_id']
        call('save_checkpoint', 'not_a_project', analysis_id=key, preview_id=token)
    assert foreign.read_bytes() == b'not a project'
    assert hashlib.sha256(path.read_bytes()).hexdigest() == original
    print('rz-mcp project passed')


def verify_diff(binary, directory):
    db = directory / 'versions.rzmcp'
    tool = 'compare_checkpoints'

    def save(name, blocks, rename=False, note=None):
        path = directory / (name + '.exe')
        path.write_bytes(image(blocks))
        with client(binary, db, True) as call:
            key = call('open_target', path=str(path))['analysis_id']
            args = dict(analysis_id=call('run_analysis', analysis_id=key, profile='standard')['analysis_id'])
            if rename:
                args['analysis_id'] = call('rename_symbol', function='0x1020', name='answer',
                                           origin='human', **args)['analysis_id']
            if note:
                args['analysis_id'] = call('annotate_function', function='answer' if rename else '0x1040',
                                           comment=note, origin='ai', **args)['analysis_id']
            preview = call('save_checkpoint', **args)
            saved = call('save_checkpoint', preview_id=preview['preview_id'], **args)
            return saved['checkpoint_id']

    leaf = 'b807000000 c3'
    base = save('base', [(0, 'e81b000000 c3'), (32, leaf)])
    moved = save('moved', [(0, 'e83b000000 c3'), (64, leaf)])
    edited = save('edited', [(0, 'e83b000000 c3'), (64, 'b808000000 c3')])
    constant_a = save('constant-a', [(0, 'b878563412 c3')])
    constant_b = save('constant-b', [(0, 'b879563412 c3')])
    branch = save('branch', [(0, '85c0 7406 b807000000 c3 31c0 c3')])
    extra = save('extra', [(0, 'e81b000000 e836000000 c3'), (32, leaf), (64, '31c0 c3')])
    duplicate = save('duplicate', [(0, 'e81b000000 e836000000 c3'), (32, leaf), (64, leaf)])
    with client(binary, db) as call:
        args = dict(left_checkpoint=base, right_checkpoint=moved)
        diff = call(tool, **args)
        assert diff['left']['target_id'] != diff['right']['target_id']
        assert diff['left']['checkpoint_id'] == base and diff['right']['checkpoint_id'] == moved
        assert not diff['partial'] and diff['total'] == 2
        rows = {r['left']['name']: r for r in diff['items']}
        root = rows['entry0']
        assert root['status'] == 'normalized_match' and root['same_cfg'] and not root['same_bytes']
        assert root['left']['masked_bytes'] == 4 and root['same_normalized_body']
        leaf_row, = [r for r in rows.values() if r['moved']]
        assert leaf_row['status'] == 'unchanged' and leaf_row['basis'] == 'normalized_body_and_cfg'
        assert leaf_row['left']['address'] == 0x1020 and leaf_row['right']['address'] == 0x1040
        page = call(tool, limit=1, **args)
        rest = call(tool, offset=page['next_offset'], **args)
        assert page['items'] + rest['items'] == diff['items'] and rest['next_offset'] is None
        rows = call(tool, left_checkpoint=base, right_checkpoint=edited)['items']
        change, = [r for r in rows if r['status'] == 'modified']
        assert not change['same_normalized_body'] and change['confidence'] == 'heuristic'
        assert change['basis'] == 'operations_and_cfg' and change['cfg_count_similarity'] == 1
        change, = call(tool, left_checkpoint=constant_a, right_checkpoint=constant_b)['items']
        assert change['status'] == 'modified' and not change['same_normalized_body']
        rows = call(tool, left_checkpoint=base, right_checkpoint=branch)['items']
        changed_cfg = next(r for r in rows if r['left']['name'] == 'entry0')
        assert changed_cfg['status'] == 'modified' and not changed_cfg['same_cfg']
        assert 0 < changed_cfg['cfg_count_similarity'] < 1 and changed_cfg['basis'] == 'unique_name'
        rows = call(tool, left_checkpoint=base, right_checkpoint=extra)['items']
        assert sorted(r['status'] for r in rows) == ['added', 'modified', 'unchanged'], rows
        rows = call(tool, left_checkpoint=extra, right_checkpoint=base)['items']
        assert sorted(r['status'] for r in rows) == ['modified', 'removed', 'unchanged']
        rows = call(tool, left_checkpoint=base, right_checkpoint=duplicate)['items']
        ambiguous = [r for r in rows if r['status'] == 'uncertain']
        assert len(ambiguous) == 3 and all(r['basis'] == 'multiple_candidates' for r in ambiguous)
        call(tool, 'checkpoint_unavailable', left_checkpoint=base, right_checkpoint=999)
    source = save('labeled', [(0, 'e81b000000 c3'), (32, leaf)], True, 'reviewed')
    conflict = save('conflict', [(0, 'e83b000000 c3'), (64, leaf)], note='existing')
    migrate = 'migrate_checkpoint_metadata'
    target = directory / 'moved.exe'
    original = target.read_bytes()
    scope = dict(left_checkpoint=source, right_checkpoint=moved, left_address=0x1020,
                 right_address=0x1040, path=str(target), slot=1)
    with client(binary, db) as call:
        before = call('inspect_checkpoint', checkpoint_id=moved)
        assert not any(f.get('comment') == 'reviewed' or f['name'] == 'answer'
                       for f in before['snapshot']['functions'])
        call(migrate, 'unconfirmed_correspondence', **dict(scope, right_address=0x1000))
        call(migrate, 'unconfirmed_correspondence', **dict(scope, right_checkpoint=duplicate))
        conflict_plan = call(migrate, **dict(scope, right_checkpoint=conflict))
        assert 'preview_id' not in conflict_plan
        assert conflict_plan['migration']['changes'][1]['conflict'] == 'destination_edited'
        assert not conflict_plan['migration']['applicable']
        plan = call(migrate, **scope)
        changes = plan['migration']['changes']
        assert [(r['field'], r['value'], r['origin']) for r in changes] == [
            ('name', 'answer', 'human'), ('comment', 'reviewed', 'ai')]
        assert not call('target_session', slot=1)['active']
        token = plan['preview_id']
        call(migrate, 'preview_mismatch', preview_id=token, **dict(scope, slot=2))
        call(migrate, 'preview_mismatch', preview_id=token, **dict(scope, path=str(directory / 'base.exe')))
        live = call(migrate, preview_id=token, **scope)
        call(migrate, 'slot_occupied', **scope)
        fn = call('analyze_function', analysis_id=live['analysis_id'], function='answer')
        assert fn['normalized_result']['comment'] == 'reviewed'
        call('close_target', slot=1)
        call(migrate, 'preview_mismatch', preview_id=token, **scope)
        wrong = dict(scope, path=str(directory / 'base.exe'))
        token = call(migrate, **wrong)['preview_id']
        call(migrate, 'target_identity_mismatch', preview_id=token, **wrong)
        assert not call('target_session', slot=1)['active']
        assert target.read_bytes() == original
        destination = call('inspect_checkpoint', checkpoint_id=moved)
        assert destination == before
    with client(binary, db, True) as call:
        live = call(migrate, preview_id=call(migrate, **scope)['preview_id'], **scope)
        save_args = dict(analysis_id=live['analysis_id'])
        token = call('save_checkpoint', **save_args)['preview_id']
        new = call('save_checkpoint', preview_id=token, **save_args)['checkpoint_id']
        actions = call('inspect_checkpoint', checkpoint_id=new)['snapshot']['actions']
        assert actions[-2:] == changes
        restored = call('resume_analysis', checkpoint_id=new, path=str(target))
        fn = call('analyze_function', analysis_id=restored['analysis_id'], function='answer')
        assert fn['normalized_result']['comment'] == 'reviewed'
    # Invalid stored fingerprints must not activate the candidate, even with a fresh preview.
    with sqlite3.connect(str(db)) as conn:
        dest = next(f for f in before['snapshot']['functions'] if f['address'] == 0x1040)
        dest['fingerprint']['bytes'] = '0' * 64
        conn.execute('UPDATE archive SET document=? WHERE id=?', (json.dumps(before), moved))
    with client(binary, db) as call:
        token = call(migrate, **scope)['preview_id']
        call(migrate, 'checkpoint_conflict', preview_id=token, **scope)
        assert not call('target_session', slot=1)['active']
    with sqlite3.connect(str(db)) as conn:
        del dest['fingerprint']
        conn.execute('UPDATE archive SET document=? WHERE id=?', (json.dumps(before), moved))
    with client(binary, db) as call:
        partial = call(tool, **args)
        assert partial['partial'] and partial['right']['incomplete']
        assert {r['basis'] for r in partial['items'] if r['status'] == 'uncertain'} == {
            'incomplete_index', 'missing_fingerprint'}
        call(migrate, 'unconfirmed_correspondence', **scope)
    with sqlite3.connect(str(db)) as conn:
        before['subject']['analysis_config']['bits'] = 16
        conn.execute('UPDATE archive SET document=? WHERE id=?', (json.dumps(before), moved))
    with client(binary, db) as call:
        call(tool, 'incompatible_checkpoints', **args)
    print('rz-mcp checkpoint function comparison passed')


def verify_relocation(binary, directory):
    obj = directory / 'pointer.o'
    source = (b'.text\n.globl main\n.type main, @function\nmain:\n'
              b'movabs $external,%rax\nret\n.size main, .-main\n')
    subprocess.run(['clang', '--target=x86_64-unknown-linux-gnu', '-x', 'assembler',
                    '-c', '-', '-o', str(obj)], input=source, check=True)
    with client(binary, directory / 'pointer.rzmcp', True) as call:
        key = call('open_target', path=str(obj))['analysis_id']
        args = dict(analysis_id=call('run_analysis', analysis_id=key, profile='standard')['analysis_id'])
        preview = call('save_checkpoint', **args)
        saved = call('save_checkpoint', preview_id=preview['preview_id'], **args)
        snapshot = call('inspect_checkpoint', checkpoint_id=saved['checkpoint_id'])['snapshot']
        fp = next(f['fingerprint'] for f in snapshot['functions'] if f['name'] == 'sym.main')
        assert fp['relocations'] == 1 and fp['masked_bytes'] >= 8, fp
        live = call('compare_functions', left='sym.main', right='sym.main', **args)['normalized_result']
        assert live['fingerprints']['left'] == live['fingerprints']['right'] == fp
        assert live['comparison']['status'] == 'unchanged'
        other = directory / 'other.o'
        subprocess.run(['clang', '--target=x86_64-unknown-linux-gnu', '-x', 'assembler',
                        '-c', '-', '-o', str(other)], input=source.replace(b'external', b'variable'), check=True)
        a, b = obj.read_bytes(), other.read_bytes()
        assert a != b
        expected = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        expected.extend(range(min(len(a), len(b)), max(len(a), len(b))))
        diff = call('compare_targets', right=str(other), limit=500, detail='complete', **args)['normalized_result']
        assert diff['differing_bytes'] == len(expected) and diff['next_offset'] is None
        assert [i for r in diff['ranges'] for i in range(r['offset'], r['offset'] + r['size'])] == expected


def verify_split_debug(binary, directory):
    """Two independent line sequences plus a nonzero addend within the first."""
    src = directory / 'split.c'
    src.write_text('__attribute__((section(".text.shared"))) int aux(void) {return 2;}\n'
                   '__attribute__((section(".text.shared"))) int pick(int a) {\n return a+3;\n}\n'
                   'int main(void) {\n return pick(9);\n}\n')

    def inspect(path, malformed=False):
        with client(binary) as call:
            slot = call('open_target', path=str(path))
            key = call('run_analysis', analysis_id=slot['analysis_id'], profile='standard')['analysis_id']

            def query(name, **args):
                return call(name, analysis_id=key, detail='complete', **args)['normalized_result']

            table = query('query_debug_lines')
            rows = table['lines']
            assert table['debug_address_space'] == 'object_va'
            if malformed:
                assert table['partial'] and not table['mapped'], table
                assert any(r.get('section') == '.text.main' for r in rows), rows
                for row in rows:
                    if row['line'] < 5:
                        assert row['address'] is None and not row['functions'], row
                        assert row['function_status'] == 'unavailable'
                        assert row['mapping_reason'] == 'dwarf_pc_unresolved'
                assert any(r['line'] == 1 for r in rows)
                return
            assert table['mapped'] and not table['partial'], table
            page = call('query_debug_lines', analysis_id=key, token_budget=1024)
            chunks = []
            while not page['delivery']['complete']:
                link = page['delivery']['next']
                page = call(link['tool'], **link['arguments'])
                chunks.append(page['json_chunk'])
            assert json.loads(''.join(chunks)) == table
            first = query('query_debug_lines', limit=2)
            more = query('query_debug_lines', offset=first['next_offset'])
            assert first['lines'] + more['lines'] == rows
            funcs = query('query_debug_types', declaration_kind='function')
            assert not funcs['partial'], funcs
            defs = {d['name']: d for d in funcs['declarations']}
            assert len(set(d['address'] for d in defs.values())) == 3, defs
            for name, line in [('aux', 1), ('pick', 2), ('main', 5)]:
                d = defs[name]
                section = '.text.main' if name == 'main' else '.text.shared'
                assert d['section'] == section and (d['section_offset'] > 0) == (name == 'pick')
                entry = next(r for r in rows if r['line'] == line)
                assert entry['section'] == section and entry['section_offset'] == d['section_offset']
                assert entry['address'] == d['address'] and entry['functions'] == [d['address']], entry
                report = query('analyze_function', function=hex(d['address']), include=['types'])['types']
                assert report['declaration']['die_offset'] == d['die_offset']
                assert report['source_location']['line'] == line and report['source_location']['section'] == section

    for target, version in [('x86_64', 4), ('i386', 4), ('x86_64', 5), ('aarch64', 5)]:
        path = directory / (target + str(version) + '.o')
        subprocess.check_call(['clang', '--target=' + target + '-linux-gnu', '-gdwarf-' + str(version),
                               '-ffunction-sections', '-c', str(src), '-o', str(path)])
        inspect(path)
        if (target, version) != ('x86_64', 4):
            continue
        data = bytearray(path.read_bytes())
        table, = struct.unpack_from('<Q', data, 40)
        stride, count, names = struct.unpack_from('<HHH', data, 58)
        strings, = struct.unpack_from('<Q', data, table + names * stride + 24)
        sections = {}
        for i in range(count):
            offset = table + stride * i
            start = strings + struct.unpack_from('<I', data, offset)[0]
            sections[bytes(data[start:data.index(0, start)])] = struct.unpack_from('<QQ', data, offset + 24)
        pos, length = sections[b'.rela.debug_line']
        assert length >= 48 and struct.unpack_from('<I', data, pos + 8)[0] == 1
        for field, value in [(8, 2), (16, sections[b'.text.main'][0] - sections[b'.text.shared'][0])]:
            # A PC-relative relocation or an addend crossing into the next section is not a valid PC.
            broken = data.copy()
            struct.pack_into('<I', broken, pos + field, value)
            damaged = directory / ('bad-line-%d.o' % field)
            damaged.write_bytes(broken)
            inspect(damaged, True)
        # A missing address relocation must not fall back to an offset in .text.shared.
        struct.pack_into('<Q', data, pos, 0)
        damaged = directory / 'missing-line.o'
        damaged.write_bytes(data)
        inspect(damaged, True)


def verify_debug(binary, directory):
    # Only compile relocatable objects; no generated code is run.
    source = directory / 'sample.c'
    source.write_text('struct Pair { int first; long second; };\n'
                      'long pick(struct Pair *p) {\nreturn p->second;\n}\n'
                      'int main(void) {struct Pair t = {2,3}; return pick(&t); }\n')
    db = directory / 'debug.rzmcp'
    for target in ('x86_64-unknown-linux-gnu', 'arm64-apple-macos'):
        path = directory / (target + '.o')
        subprocess.check_call(['clang', '--target=' + target, '-gdwarf-4', '-O0', '-c',
                               str(source), '-o', str(path)])
        with client(binary, db, True) as call:
            session = call('open_target', path=str(path))
            assert not session['analysis_config']['external_debug']
            live = call('run_analysis', analysis_id=session['analysis_id'], profile='standard')
            args = dict(analysis_id=live['analysis_id'])

            def query(tool, **kw):
                return call(tool, **dict(args, **kw))['normalized_result']

            pair, = query('query_debug_types', type='Pair')['declarations']
            assert pair['basis'] == 'declared' and pair['source'] == 'DWARF'
            assert pair['size_bits'] == 128 and pair['kind'] == 'struct'
            layout = [('first', 0, 'int'), ('second', 8, 'long')]
            assert [(m['name'], m['offset_bytes'], m['type']) for m in pair['members']] == layout
            definition = query('inspect_native_data_type', type='Pair')['definition']
            assert definition['basis'] == 'type_database' and definition['members'] == pair['members']
            absent = query('inspect_native_data_type', type='Absent')
            assert absent['reason'] == 'type_unavailable' and absent['status'] == 'no_match'
            assert query('query_debug_types', type='Absent')['status'] == 'no_match'
            assert query('query_debug_types', declaration_kind='function', type='Absent')['status'] == 'no_match'
            record = call('query_debug_types', type='Pair', **args)
            facts = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')['items']
            member = next(row for row in facts if row['path'] == '.declarations[0].members[0]')
            assert member['source'] == 'DWARF' and member['declaration_die_offset'] == pair['die_offset']
            types = query('query_debug_types')
            first = query('query_debug_types', limit=1)
            assert first['status'] == 'ok' and not first['partial'] and first['has_more']
            rest = query('query_debug_types', offset=first['next_offset'])
            past = query('query_debug_types', offset=2**63 - 1)
            assert past['status'] == 'ok' and not past['declarations'] and past['indexed'] == types['indexed']
            assert first['declarations'] + rest['declarations'] == types['declarations']
            rows = query('query_debug_lines')['lines']
            assert all(r['functions'] and r['file'].endswith('sample.c') for r in rows)
            assert all(r['function_status'] == 'ok' for r in rows)
            recorded = call('query_debug_lines', limit=1, **args)
            details = call('inspect_analysis_view', evidence_id=recorded['evidence_id'], view='findings')['items']
            by_path = {row['path']: row for row in details}
            assert by_path['.lines[0]']['basis'] == 'observed'
            assert by_path['.lines[0].functions']['basis'] == 'derived'
            assert by_path['.lines[0].functions']['sample_index'] == rows[0]['sample_index']
            assert by_path['.lines[0]']['debug_address'] == rows[0]['debug_address']
            assert by_path['.lines[0].address']['sample_address'] == rows[0]['address']
            assert by_path['.lines[0].functions']['owner_count'] == len(rows[0]['functions'])
            for index, addr in enumerate(rows[0]['functions']):
                owner = by_path['.lines[0].functions[{}]'.format(index)]
                assert owner['function_address'] == addr and owner['sample_address'] == rows[0]['address']
            first = query('query_debug_lines', limit=2)
            rest = query('query_debug_lines', offset=first['next_offset'])
            assert first['lines'] + rest['lines'] == rows
            assert first['has_more'] and not first['partial'] and not rest['has_more']
            assert first['next_offset'] == rest['lines'][0]['sample_index']
            assert [row['sample_index'] for row in rows] == sorted({row['sample_index'] for row in rows})
            entry = next(r['functions'][0] for r in rows if r['line'] == 5)
            if target.startswith('x86'):
                assert rows[0]['address'] != rows[0]['debug_address']
            dossier = call('analyze_function', function=hex(entry), include=['types', 'variables'], **args)
            report = dossier['normalized_result']['types']
            assert report['source_location']['line'] == 5
            page = call('inspect_analysis_view', evidence_id=dossier['evidence_id'], view='findings', token_budget=1024)
            claims = {}
            while True:
                claims.update((v['path'], v) for v in page['items'])
                if page['delivery']['complete']:
                    break
                step = page['delivery']['next']
                page = call(step['tool'], **step['arguments'])
            line = claims['.types.source_location']
            assert line['sample_index'] == report['source_location']['sample_index']
            sample, = [r for r in rows if r['sample_index'] == line['sample_index']]
            assert line['line'] == sample['line'] and line['column'] == sample['column']
            assert line['sample_address'] == sample['address'] == entry
            assert line['debug_address'] == sample['debug_address']
            for index, var in enumerate(report['variables']):
                claim = claims['.types.variables[{}]'.format(index)]
                if var['source'] == 'DWARF':
                    original = claims[claim['declaration_path']]
                    assert original['die_offset'] == claim['die_offset'] == var['die_offset']
                    assert original['declaration_die_offset'] == report['declaration']['die_offset']
                else:
                    assert 'die_offset' not in claim and 'declaration_path' not in claim
            declared = report['declaration']
            main, = query('query_debug_types', declaration_kind='function', type='main')['declarations']
            assert main['address'] == entry and main['kind'] == 'function', main
            assert all(main[k] == v for k, v in declared.items())
            pick, = query('query_debug_types', declaration_kind='function', type='pick')['declarations']
            assert any(v['parameter'] and v['name'] == 'p' for v in pick['variables']), pick
            assert declared['return_type'] == 'int'
            assert any(v['type'] == 'struct Pair' for v in declared['variables'])
            token = call('save_checkpoint', **args)['preview_id']
            key = call('save_checkpoint', preview_id=token, **args)['checkpoint_id']
            snapshot = call('inspect_checkpoint', checkpoint_id=key)['snapshot']
            assert pair in snapshot['declarations']
            if target.startswith('x86'):
                assert any(f['calls'] for f in snapshot['functions'])
            restored = call('resume_analysis', slot=1, path=str(path), checkpoint_id=key)
            args['analysis_id'] = restored['analysis_id']
            assert pair in query('query_debug_types')['declarations']
    print('rz-mcp embedded DWARF passed: ELF and Mach-O')



def verify_line_limits(binary, directory):
    """Long source labels exercise the serialized line-page cap without opening those paths."""
    source = directory / 'line-budget.c'
    path = source.with_suffix('.o')
    for width, count in [(5120, 505), (2 * 1024 * 1024 + 1, 1)]:
        source.write_text('#line 1 "' + 'n' * width + '.c"\nint main(void) {volatile int x=0;\n' +
                          'x++;\n' * count + 'return x;}\n')
        subprocess.check_call(['clang', '--target=x86_64-linux-gnu', '-gdwarf-4', '-O0', '-c',
                               str(source), '-o', str(path)])
        with client(binary) as call:
            opened = call('open_target', path=str(path))
            key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
            args = dict(analysis_id=key, limit=500, detail='complete')
            data = call('query_debug_lines', **args)['normalized_result']
            if count == 1:
                assert data['partial'] and data['reason'] == 'line_page_budget' and not data['lines']
                assert not data['has_more'] and not data['mapped'] and 'next_offset' not in data
                continue
            assert data['has_more'] and 0 < len(data['lines']) < 500
            rows = []
            while True:
                assert data['status'] == 'ok' and data['mapped']
                assert len(json.dumps(data['lines'], separators=(',', ':')).encode()) <= 2 * 1024 * 1024
                rows.extend(data['lines'])
                if not data['has_more']:
                    break
                assert data['next_offset'] > rows[-1]['sample_index']
                data = call('query_debug_lines', offset=data['next_offset'], **args)['normalized_result']
            assert [v['sample_index'] for v in rows] == sorted({v['sample_index'] for v in rows})
            assert set(range(2, count + 2)).issubset({v['line'] for v in rows})
            assert all(len(v['file']) >= width for v in rows)


def verify_variable_limits(binary, directory):
    """Generate DWARF without executing the fixture; independently trip count and byte limits."""
    src = directory / 'many.c'
    path = src.with_suffix('.o')
    for count, width in [(4096, 1), (4097, 1), (1024, 1100), (1024, 2100)]:
        src.write_text('int aux(void) {return 1;}\nint main(void) {\n' +
                       ''.join('int {}{} = {};\n'.format('x' * width, i, i) for i in range(count)) +
                       'return 0;}\n')
        subprocess.check_call(['clang', '--target=x86_64-unknown-linux-gnu', '-gdwarf-4', '-O1', '-c',
                               str(src), '-o', str(path)])
        with client(binary, directory / 'many.rzmcp', True) as call:
            opened = call('open_target', path=str(path))
            key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
            lines = call('query_debug_lines', analysis_id=key)['normalized_result']['lines']
            entry = lines[-1]['functions'][0]
            record = call('analyze_function', analysis_id=key, function=hex(entry), include=['types', 'variables'])
            query = dict(analysis_id=key, declaration_kind='function', type='main', detail='complete')
            direct = call('query_debug_types', **query)['normalized_result']
            if width == 2100:
                assert direct['status'] == 'partial' and direct['reason'] == 'dwarf_page_budget'
                assert direct['indexed'] == 1 and direct['declarations'] == [] and not direct['has_more']
            else:
                assert direct['status'] == 'ok' and len(direct['declarations'][0]['variables']) == count
            token = call('save_checkpoint', analysis_id=key)['preview_id']
            saved = call('save_checkpoint', preview_id=token, analysis_id=key)
            snapshot = call('inspect_checkpoint', checkpoint_id=saved['checkpoint_id'])['snapshot']
            call('close_target')
            if count != 4096:
                body = record['normalized_result']
                assert body['partial'] and body['variables']['status'] == 'ok'
                assert body['types'] == dict(status='unavailable', basis='unknown', reason='facet_budget_exceeded')
                assert snapshot['index_truncated'] and all(f['address'] != entry for f in snapshot['functions'])
                continue
            assert not snapshot['index_truncated']
            saved_main, = [f for f in snapshot['functions'] if f['address'] == entry]
            page = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='page',
                        path='.types.declaration.variables', limit=500, token_budget=65536)
            items = list(page['items'])
            while not page['delivery']['complete']:
                more = page['delivery']['next']
                page = call(more['tool'], **more['arguments'])
                items.extend(page['items'])
            assert len(items) == count and items == saved_main['declaration']['variables']
            assert len(set(v['die_offset'] for v in items)) == count
            assert {v['name'] for v in items} == {'x{}'.format(i) for i in range(count)}
    # A full page must stop before the next declaration, never inside a member list.
    for counts in [(8192, 8193), (16385,)]:
        names = ['Record{}'.format(i) for i in range(len(counts))]
        src.write_text(''.join('struct ' + name + ' {\n' +
                               ''.join('int x{};\n'.format(k) for k in range(count)) +
                               '}; struct ' + name + ' value' + name + ';\n'
                               for name, count in zip(names, counts)) + 'int main(void) {return 0;}\n')
        subprocess.check_call(['clang', '--target=x86_64-unknown-linux-gnu', '-gdwarf-4', '-O1', '-c',
                               str(src), '-o', str(path)])
        with client(binary) as call:
            opened = call('open_target', path=str(path))
            key = call('run_analysis', analysis_id=opened['analysis_id'], profile='standard')['analysis_id']
            if len(counts) == 1:
                for tool, reason in [('query_debug_types', 'dwarf_page_budget'),
                                     ('inspect_native_data_type', 'type_budget_exceeded')]:
                    body = call(tool, analysis_id=key, type=names[0])['normalized_result']
                    assert body['partial'] and body['status'] == 'partial' and body['reason'] == reason
                    assert 'definition' not in body and not body.get('declarations')
                continue
            offset, seen = 0, {}
            while True:
                body = call('query_debug_types', analysis_id=key, detail='complete', offset=offset)['normalized_result']
                assert body['status'] == 'ok' and not body['partial']
                for row in body['declarations']:
                    if row['name'] in names:
                        assert row['name'] not in seen
                        seen[row['name']] = len(row['members'])
                if not body['has_more']:
                    break
                assert body['next_offset'] == offset + len(body['declarations']) > offset
                offset = body['next_offset']
            assert offset and seen == dict(zip(names, counts))
    print('rz-mcp DWARF variable limits passed: 4096 / 4097 and oversized names')


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('RZ_MCP', 'rz-mcp')
    with tempfile.TemporaryDirectory() as folder:
        verify(binary, pathlib.Path(folder))
        verify_diff(binary, pathlib.Path(folder))
        if sys.platform == 'darwin' and shutil.which('clang'):
            verify_debug(binary, pathlib.Path(folder))
            verify_variable_limits(binary, pathlib.Path(folder))
            verify_line_limits(binary, pathlib.Path(folder))
            verify_split_debug(binary, pathlib.Path(folder))
            verify_relocation(binary, pathlib.Path(folder))
