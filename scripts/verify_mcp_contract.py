#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Check the compiled registry against real stdio replies and its generated reference."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
from verify_mcp_asar import application
from verify_mcp_documents import dex, manifest
from verify_mcp_dotnet import image as clr_image
from verify_mcp_formats import wasm
from verify_mcp_graph import image
from verify_mcp_go import sample as go_image
from verify_mcp_rust import image as rust_image
from verify_mcp_language import image as symbol_image
from verify_mcp_cpp import image as cpp_image
from verify_mcp_objc import image as objc_image
from verify_mcp_swift import image as swift_image

REFERENCE = Path(__file__).resolve().parents[1] / 'docs' / 'mcp-tools.md'
TYPES = dict(object=dict, string=str, array=list, integer=int, boolean=bool, null=type(None))


def matches(schema, value):
    """Dependency-free validator for the output vocabulary emitted by mcp_tools.c."""
    assert not set(schema) - {'type', 'properties', 'required', 'oneOf'}, schema
    if 'type' in schema and type(value) is not TYPES[schema['type']]:
        return False
    if 'required' in schema and not set(schema['required']) <= value.keys():
        return False
    if 'oneOf' in schema and sum(matches(s, value) for s in schema['oneOf']) != 1:
        return False
    return all(k not in value or matches(child, value[k])
               for k, child in schema.get('properties', {}).items())


def names(keys):
    return ', '.join('`' + k + '`' for k in keys)


def reference(tools, families):
    lines = ['# rz-mcp 工具契约', '',
             '由 `scripts/verify_mcp_contract.py <rz-mcp> --write` 从完整目录生成。请修改注册表后重新生成。',
             '', '每行列出必填参数和可选参数；斜线分隔的参数必须且只能选择一个。等号后标注固定默认值。'
             '证据工具另接受 `detail`、`token_budget` 和 `max_result_bytes`。所有证据含查询结论 `outcome`。输出列列出成功时必需的字段；'
             '证据工具列出完整交付时 `normalized_result` 内的字段。详细类型和范围以 `tools/list` 为准。',
             '', '所有工具均为封闭环境。标注依次为只读、破坏性、幂等（是或否）。'
             '样本内容不可信。见[会话和交付说明](mcp-rizin.md)。']
    for family in sorted({v['family'] for v in families.values()}):
        lines += ['', '## ' + family, '',
                  '| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |',
                  '| --- | --- | --- | --- | --- |']
        for key in sorted(k for k in tools if families[k]['family'] == family):
            tool = tools[key]
            received = tool['inputSchema']
            mandatory = received.get('required', [])
            variants = [v['required'] for v in received.get('oneOf', [])]
            alternate = [key for variant in variants for key in variant]
            required = names(mandatory)
            if alternate:
                required += (', ' if mandatory else '') + ' / '.join(names(v) for v in variants)
            optional = [k + ('=' + json.dumps(field['default'], separators=(',', ':')) if 'default' in field else '')
                        for k, field in received['properties'].items()
                        if k not in mandatory + alternate and not
                        (families[key]['retained'] and k in ('detail', 'token_budget', 'max_result_bytes'))]
            result = tool['outputSchema']
            if families[key]['retained']:
                result = result['oneOf'][0]['properties']['normalized_result']
                output = '证据：' + names(result['required'])
            elif 'oneOf' in result:
                output = names(result.get('required', []))
                variants = ' / '.join(names(v['required']) for v in result['oneOf'])
                output += (' + ' if output else '') + '(' + variants + ')'
            else:
                output = names(result['required'])
            attrs = tool['annotations']
            assert attrs['openWorldHint'] is False
            flags = ' / '.join('是' if attrs[k + 'Hint'] else '否'
                               for k in ('readOnly', 'destructive', 'idempotent'))
            lines.append('| `{}` | {} | {} | {} | {} |'.format(
                key, required or '—', names(optional) or '—', output, flags))
    return '\n'.join(lines) + '\n'


def verify_claim(tool, record, claim):
    key = record['evidence_id']
    assert claim['evidence_id'] == key, tool
    assert claim.get('target_id') == record['subject'].get('target_id'), (tool, claim)
    assert claim.get('analysis_id') == record['subject'].get('analysis_id'), (tool, claim)
    assert claim.get('sources') == record['subject'].get('sources'), (tool, claim)
    assert claim.get('right_target_id') == record.get('comparison_targets', {}).get('right'), (tool, claim)
    assert claim['basis'] in ('observed', 'derived', 'inferred', 'heuristic', 'unknown'), (tool, claim)
    assert isinstance(claim['status'], str) and claim['status'], (tool, claim)
    if claim['status'] in ('failed', 'unavailable', 'unsupported', 'unresolved', 'not_analyzed'):
        assert claim['basis'] == 'unknown', (tool, claim)
    # comparison_path selects a value on the parents, not on the comparison itself.
    for field, path in claim.items():
        if field == 'parent_path':
            assert claim['parent_evidence_id'] in record['parent_ids'] and path.startswith('.'), tool
            continue
        if field == 'comparison_path':
            assert path == record['parameters']['path'], tool
            continue
        if field != 'path' and not field.endswith('_path'):
            continue
        value = record['normalized_result']
        pos = 0
        for part in re.finditer(r'\.([a-zA-Z_][a-zA-Z_0-9]*)|\[([0-9]+)\]', path):
            assert part.start() == pos, (tool, field, path)
            name, index = part.groups()
            if name is not None:
                assert isinstance(value, dict) and name in value, (tool, field, path, name)
                value = value[name]
            else:
                assert isinstance(value, list) and int(index) < len(value), (tool, field, path, index)
                value = value[int(index)]
            pos = part.end()
        assert pos == len(path), (tool, field, path)


def verify(proc, binary, root, options):
    serial = 0

    def rpc(method, expected_error=None, **params):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method=method, params=params)
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial
        if expected_error is not None:
            assert 'result' not in reply and reply['error']['code'] == expected_error, params['name']
            if expected_error == -32001:
                assert reply['error']['data']['action'] == 'refresh_analysis_id'
            return
        assert 'result' in reply, (method, reply)
        return reply['result']

    init = rpc('initialize', protocolVersion='2025-06-18')
    assert init['protocolVersion'] == '2025-06-18'
    assert 'untrusted' in init['instructions']
    assert init['serverInfo']['build_id'] == hashlib.sha256(binary.read_bytes()).hexdigest()
    rows = rpc('tools/list')['tools']
    tools = {row['name']: row for row in rows}
    assert len(rows) == len(tools)
    covered = set()
    accepted = {}
    replayed = set()
    checked_records = set()
    bounded = set()
    mutated = set()
    mutations = 0
    outcomes = set()
    checked_claims = 0
    explicit_defaults = set()
    boundary_checks = 0
    invalid_fields = 0
    if options.jsonschema:
        from jsonschema import Draft202012Validator as Validator
        for row in rows:
            for key in ('inputSchema', 'outputSchema'):
                Validator.check_schema(row[key])

    def check_output(tool, schema, obj):
        """Remove and corrupt each mandatory field of a real success reply, including nested variants."""
        nonlocal mutations
        def corrupt(shape, value):
            for key in shape.get('required', []):
                missing = dict(value)
                del missing[key]
                yield missing
                kind = shape.get('properties', {}).get(key, {}).get('type')
                if kind:
                    yield dict(value, **{key: False if kind == 'null' else None})
            for key, child in shape.get('properties', {}).items():
                if key in value and isinstance(value[key], dict):
                    for bad in corrupt(child, value[key]):
                        yield dict(value, **{key: bad})
            for variant in shape.get('oneOf', []):
                if matches(variant, value):
                    yield from corrupt(variant, value)

        validator = Validator(schema) if options.jsonschema else None
        for bad in corrupt(schema, obj):
            assert not matches(schema, bad), tool
            if validator:
                assert not validator.is_valid(bad), tool
            mutations += 1

    def call(tool, **args):
        spec = tools[tool]
        if options.jsonschema:
            Validator(spec['inputSchema']).validate(args)
        reply = rpc('tools/call', name=tool, arguments=args)
        assert not reply['isError'], (tool, str(reply)[:400])
        assert reply['_meta']['provenance']['untrusted_content'] is True
        obj = reply['structuredContent']
        assert obj == json.loads(reply['content'][0]['text']), tool
        schema = spec['outputSchema']
        assert not matches(schema, {}), tool
        assert matches(schema, obj), (tool, list(obj))
        if tool not in mutated:
            check_output(tool, schema, obj)
            mutated.add(tool)
        if tool == 'inspect_call_arguments' and 'normalized_result' in obj:
            result = obj['normalized_result']
            assert result['runtime_argument_count'] is None
            forged = dict(obj, normalized_result=dict(result, runtime_argument_count=len(result['candidates'])))
            assert not matches(schema, forged)
            if options.jsonschema:
                assert not Validator(schema).is_valid(forged)
        if options.jsonschema:
            Validator(schema).validate(obj)
        if 'untrusted_content' in obj:
            assert obj['untrusted_content'] is True
        covered.add(tool)
        accepted.setdefault(tool, args)
        if 'detail' in spec['inputSchema']['properties'] and 'normalized_result' in obj:
            assert obj['evidence_id'] not in checked_records, tool
            checked_records.add(obj['evidence_id'])
            replayed.add(tool)
            verify_replay(tool, obj)
            if tool not in bounded and (tool != 'compare_evidence' or obj['status'] == 'partial'):
                verify_result_limit(tool, args, obj)
                bounded.add(tool)
        if 'detail' in spec['inputSchema']['properties']:
            params = obj['parameters']
            expected = {}
            for name, field in spec['inputSchema']['properties'].items():
                if name in ('detail', 'token_budget', 'max_result_bytes'):
                    continue
                if name in args:
                    expected[name] = args[name]
                elif 'default' in field:
                    expected[name] = field['default']
                elif name == 'endian':
                    expected[name] = 'big' if obj['subject']['analysis_config']['big_endian'] else 'little'
                elif name == 'context' and args['kind'] == 'document':
                    expected[name] = 0
            if 'include' in expected:
                facets = spec['inputSchema']['properties']['include']['items']['enum']
                expected['include'] = [k for k in facets if k in expected['include']]
            assert params == expected and list(params) == list(expected), (tool, params, expected)
            if 'decoder' in params and 'normalized_result' in obj:
                data = obj['normalized_result']
                assert data['mapping_provider'] == 'rizin' and data['decoder_request'] == params['decoder'], tool
                for field in ('mapping_provider', 'decoder_request'):
                    missing = dict(data)
                    del missing[field]
                    forged = dict(obj, normalized_result=missing)
                    assert not matches(schema, forged), tool
                    if options.jsonschema:
                        assert not Validator(schema).is_valid(forged), tool
            # Resubmit with all effective defaults explicit, in reverse key order.
            if set(params) - set(args) and tool not in explicit_defaults and 'normalized_result' in obj:
                explicit_defaults.add(tool)
                other = call(tool, detail='complete', **dict(reversed(list(params.items()))))
                assert other['parameters'] == params and other['subject'] == obj['subject'], tool
                assert other['normalized_result'] == obj['normalized_result'], tool
                assert other['evidence_id'] != obj['evidence_id'], tool
        return obj

    def failure(tool, code, action, **args):
        reply = rpc('tools/call', name=tool, arguments=args)
        assert reply['isError'] and 'structuredContent' not in reply, tool
        error = json.loads(reply['content'][0]['text'])
        assert error['error']['code'] == code, error
        assert 'delivery' not in error and 'evidence_id' not in error
        recovery = error['recovery']
        assert recovery['action'] == action and not recovery['retryable'], recovery
        if 'next' in recovery:
            next_call = recovery['next']
            assert next_call['tool'] != tool
            call(next_call['tool'], **next_call['arguments'])
        return recovery

    def verify_result_limit(tool, args, record):
        """Run the same provider at the publication boundary; rejection must be atomic."""
        size = record['result_bytes']
        assert size > 1
        before = call('server_status')
        failure(tool, 'result_budget_exceeded', 'narrow_query', **dict(args, max_result_bytes=size - 1))
        after = call('server_status')
        assert after['rejected_records'] == before['rejected_records'] + 1, tool
        for field in ('records', 'bytes', 'evicted_records', 'span_index_bytes'):
            assert after[field] == before[field], (tool, field)
        # The original record must still be readable after a rejected replacement.
        assert call('inspect_analysis_view', evidence_id=record['evidence_id'], view='complete') == record
        exact = dict(args, max_result_bytes=size, detail='complete', token_budget=max(1024, size))
        reply = rpc('tools/call', name=tool, arguments=exact, _meta=dict(timeout_ms=120000, queue_timeout_ms=120000))
        assert not reply['isError'], (tool, str(reply)[:240])
        result = reply['structuredContent']
        assert matches(tools[tool]['outputSchema'], result)
        assert result['evidence_id'] != record['evidence_id']
        for field in ('result_bytes', 'parameters', 'normalized_result', 'subject', 'parent_ids', 'status', 'outcome'):
            assert result[field] == record[field], (tool, field)

    def verify_bundle(tool, record):
        key = record['evidence_id']
        bundle = call('get_evidence_bundle', evidence_ids=[key])
        assert bundle['records'] == [record], tool
        pieces = []
        args = dict(evidence_ids=[key], token_budget=1024)
        while True:
            assert args['evidence_ids'] == [key] and args['token_budget'] == 1024, tool
            part = call('get_evidence_bundle', **args)
            assert part['record_index'] == 0 and part['section'] in ('records', 'findings'), tool
            chunk = part['json_chunk']
            assert chunk and len(json.dumps(chunk, ensure_ascii=False).encode()) <= 1024, tool
            pieces.append(chunk)
            if part['delivery']['complete']:
                assert 'next' not in part['delivery'], tool
                break
            step = part['delivery']['next']
            assert step['tool'] == 'get_evidence_bundle' and step['arguments']['cursor'] != args.get('cursor'), tool
            args = step['arguments']
        assert json.loads(''.join(pieces)) == bundle, tool
        return bundle['findings']

    def verify_findings(tool, record):
        nonlocal checked_claims
        key = record['evidence_id']
        expected = verify_bundle(tool, record)
        assert expected and expected[0]['path'] == '', tool
        first = call('inspect_analysis_view', evidence_id=key, view='findings', limit=1, token_budget=1024)
        assert first['evidence_id'] == key and first['items'] == expected[:1], tool
        checked_claims += len(expected)
        for field in ('status', 'basis', 'outcome'):
            assert expected[0][field] == record[field], tool
        assert expected[0].get('limitations_path') == record.get('limitations_path'), tool
        assert expected[0].get('parent_ids', []) == record['parent_ids'], tool
        for claim in expected:
            verify_claim(tool, record, claim)

        scope = dict(evidence_id=key, view='findings', limit=3, token_budget=1024)
        args = scope
        offset = 0
        fragment = bytearray()
        while True:
            assert all(args[k] == v for k, v in scope.items()), tool
            page = call('inspect_analysis_view', **args)
            assert page['evidence_id'] == key and page['offset'] == offset and page['total'] == len(expected), tool
            if 'item_chunk' in page:
                chunk = page['item_chunk']
                assert chunk and len(json.dumps(chunk, ensure_ascii=False).encode()) <= 1024, tool
                assert page['item_offset'] == len(fragment), tool
                fragment.extend(chunk.encode())
                assert len(fragment) <= page['item_bytes'] and page['item_complete'] == (len(fragment) == page['item_bytes'])
                if page['item_complete']:
                    assert json.loads(fragment) == expected[offset], tool
                    fragment.clear()
                    offset += 1
            else:
                items = page['items']
                assert not fragment and 0 < len(items) <= scope['limit'], tool
                assert len(json.dumps(items, ensure_ascii=False, separators=(',', ':')).encode()) <= 1024, tool
                assert items == expected[offset:offset + len(items)], (tool, offset)
                offset += len(items)
            delivery = page['delivery']
            assert delivery['complete'] == (offset == len(expected)), tool
            if delivery['complete']:
                assert 'next' not in delivery and not fragment, tool
                break
            assert delivery['next']['tool'] == 'inspect_analysis_view', tool
            args = delivery['next']['arguments']

    def verify_replay(tool, record):
        nonlocal boundary_checks
        payload = record['normalized_result']
        inner = payload.get('result')
        inner = inner if isinstance(inner, dict) else {}
        status = payload.get('status', inner.get('status'))
        if tool == 'analysis_coverage':
            status = payload['coverage_status']
        if tool == 'analysis_status' and payload['analysis_profile'] == 'none':
            status = 'not_analyzed'
        if status not in ('unsupported', 'unavailable', 'failed', 'not_analyzed'):
            if record['status'] == 'partial':
                status = 'partial'
            else:
                assert status in (None, 'ok', 'no_match'), (tool, status)
                status = status or 'ok'
        assert record['outcome'] == status, (tool, record['outcome'], status)
        outcomes.add(status)
        expected_path = '.limitations' if 'limitations' in payload else (
            '.result.limitations' if 'limitations' in inner else None)
        assert record.get('limitations_path') == expected_path
        if 'analysis_id' in record['subject']:
            subject = record['subject']
            assert subject['analysis_config'] and len(subject['target_id']) == 64
        else:
            assert tool == 'compare_evidence' and record['subject']['sources']
        before = call('server_status')
        key = record['evidence_id']
        # No provider access is needed to test exact-fit and omitted-result boundaries.
        size = record['result_bytes']
        assert 0 < size <= 1048576, tool
        exact = call('inspect_analysis_view', evidence_id=key, view='complete', token_budget=max(1024, size))
        assert exact == record, tool
        if size > 1024:
            limited = call('inspect_analysis_view', evidence_id=key, view='complete', token_budget=size - 1)
            assert limited['reason'] == 'token_budget' and limited['omitted'] == ['normalized_result'], tool
            assert 'normalized_result' not in limited and not limited['delivery']['complete'], tool
            assert limited['delivery']['next']['arguments'] == dict(view='json', evidence_id=key, token_budget=size - 1)
            boundary_checks += 1
        preview = call('inspect_analysis_view', evidence_id=key, view='summary', token_budget=1024)
        assert preview['outcome'] == record['outcome'] and preview['status'] == record['status']
        assert preview['reason'] == 'summary_requested' and preview['omitted'] == ['normalized_result'], tool
        assert 'normalized_result' not in preview and not preview['delivery']['complete'], tool
        assert preview['delivery']['next']['tool'] == 'inspect_analysis_view'
        args = preview['delivery']['next']['arguments']
        chunks = []
        offset = 0
        while True:
            assert args['view'] == 'json' and args['evidence_id'] == key and args['token_budget'] == 1024
            page = call('inspect_analysis_view', **args)
            assert page['evidence_id'] == key and page['offset'] == offset, tool
            chunk = page['json_chunk']
            assert chunk and len(json.dumps(chunk, ensure_ascii=False).encode()) <= 1024, tool
            chunks.append(chunk)
            offset += len(chunk.encode())
            if page['delivery']['complete']:
                assert offset == page['total'], tool
                break
            step = page['delivery']['next']
            assert step['tool'] == 'inspect_analysis_view' and offset < page['total'], tool
            args = step['arguments']
        assert offset == size and json.loads(''.join(chunks)) == record['normalized_result'], tool
        verify_findings(tool, record)
        after = call('server_status')
        for field in ('records', 'provider_dispatches'):
            assert before[field] == after[field], tool

    status = call('server_status')
    assert all(status[k] == v for k, v in init['serverInfo'].items())
    matches_list = call('discover_tools')['matches']
    families = {r['name']: r for r in matches_list}
    assert len(matches_list) == len(tools) and families.keys() == tools.keys()
    for key, row in families.items():
        assert row['loaded'] and row['description'] == tools[key]['description']
        props = tools[key]['inputSchema']['properties']
        assert row['retained'] == ('detail' in props and 'token_budget' in props)
    document = reference(tools, families)
    assert call('capability_status')['loader_callbacks']['sections'] == 'unknown'
    call('target_session')
    path = root / 'contract.exe'
    target = image([(0, '48c7c107000000 e814000000 4889c3 c3'), (32, '4889c8 c3')])
    struct.pack_into('<H', target, 0x84, 0x8664)
    struct.pack_into('<H', target, 0x98, 0x20b)
    struct.pack_into('<Q', target, 0x98 + 24, 0x140000000)
    path.write_bytes(target)
    key = call('open_target', path=str(path))['analysis_id']
    call('target_session')
    assert call('capability_status')['loader_callbacks']['sections'] == 'registered'
    for tool, args in [('query_inventory', {}), ('search_binary', {'pattern': 'entry'})]:
        recovery = failure(tool, 'analysis_required', 'analyze_target', analysis_id=key, kind='functions', **args)
        assert recovery['next']['arguments'] == {'analysis_id': key}
    pending = call('analysis_status', analysis_id=key)
    assert pending['status'] == 'partial'
    snapshot = pending['normalized_result']
    indexes = {row['kind']: row for row in snapshot['indexes']}
    assert indexes['functions']['status'] == 'not_analyzed' and 'count' not in indexes['functions']
    assert indexes['imports']['status'] == 'no_match' and indexes['imports']['count'] == 0
    assert snapshot['coverage_status'] == 'not_analyzed' and snapshot['coverage'] is None
    claims = call('inspect_analysis_view', evidence_id=pending['evidence_id'], view='findings')['items']
    claim, = [row for row in claims if row['path'] == '.indexes[0]']
    assert claim['basis'] == 'unknown' and claim['reason'] == 'analysis_required'
    for i, index in enumerate(snapshot['indexes']):
        fact, = [row for row in claims if row['path'] == '.indexes[{}]'.format(i)]
        for field in ('kind', 'source', 'basis', 'status', 'reason', 'count'):
            assert (field in fact) == (field in index) and fact.get(field) == index.get(field), field
    recovery = failure('analyze_function', 'analysis_required', 'analyze_target',
                       analysis_id=key, function='absent')
    assert recovery['session_valid'] and recovery['next']['arguments'] == {'analysis_id': key}
    key = call('run_analysis', analysis_id=key, profile='standard')['analysis_id']
    recovery = failure('analyze_function', 'stale_handle', 'select_current_function',
                       analysis_id=key, handle='different:function:entry0')
    assert recovery['next']['arguments'] == dict(kind='functions', analysis_id=key)
    failure('compare_functions', 'function_unavailable', 'select_current_function',
            analysis_id=key, left='entry0', right='does_not_exist')
    failure('inspect_analysis_view', 'evidence_unavailable', 'inspect_retained_records',
            evidence_id='unknown')

    def query(tool, **args):
        obj = call(tool, analysis_id=key, **args)
        assert obj['operation'] == tool and obj['subject']['analysis_id'] == key
        assert obj['untrusted_content'] and 'normalized_result' in obj
        return obj

    for name in ('binary_overview', 'analysis_status', 'analysis_coverage', 'detect_capabilities',
                 'query_debug_types', 'query_debug_lines', 'list_documents'):
        record = query(name)
        data = record['normalized_result']
        if name == 'binary_overview':
            assert data['operation'] == name and not data['partial']
            overview = data['result']
            assert overview['status'] == 'ok' and not overview['omitted']
            assert overview['core']['size'] == record['subject']['target_size']
            assert overview['core']['format'] == record['subject']['analysis_config']['loader']
            assert 'fd' not in overview['core'] and 'file' not in overview['core']
            assert overview['bin']['baddr'] == int(overview['core']['analysis_base'], 16)
        elif name == 'analysis_status':
            assert record['status'] == 'ok' and data['profile_completed']
            assert data['coverage_status'] == 'ok' and not data['partial']
            assert len(data['indexes']) == 5
            for row in data['indexes']:
                inventory = query('query_inventory', kind=row['kind'])['normalized_result']['result']
                assert row['count'] == inventory['total']
                assert row['status'] == inventory['status'] and row['basis'] == 'derived'
        elif name == 'detect_capabilities':
            assert data['status'] == 'no_match' and data['imports_scanned'] == 0
            assert len(data['capabilities']) == 6 and not data['partial']
            assert all(row['status'] == 'no_match' for row in data['capabilities'])
        elif name in ('query_debug_types', 'query_debug_lines'):
            expected = 'dwarf_unavailable' if name == 'query_debug_types' else 'line_table_unavailable'
            assert record['status'] == 'partial' and data['status'] == 'unavailable'
            assert data['partial'] and not data['has_more'] and data['reason'] == expected
            facts = call('inspect_analysis_view', evidence_id=record['evidence_id'], view='findings')['items']
            fact, = [item for item in facts if item['path'] == '.status']
            assert fact['basis'] == 'unknown' and fact['reason'] == expected and fact['status'] == 'unavailable'
    definition = query('inspect_native_data_type', type='int')['normalized_result']
    absent = query('inspect_native_data_type', type='__not_a_native_type__')['normalized_result']
    assert definition['indexed'] == absent['indexed'] and 'definition' not in absent
    if definition['indexed']:
        assert definition['status'] == 'ok' and definition['definition']['basis'] == 'type_database', definition
        assert absent['status'] == 'no_match' and not absent['partial']
    else:
        # A standalone build may have no installed SDB files and no embedded types.
        for result in (definition, absent):
            assert result['status'] == 'unavailable' and result['partial']
            assert result['reason'] == 'type_database_unavailable' and 'definition' not in result
    inventory = query('query_inventory', kind='sections')['normalized_result']['result']
    assert inventory['status'] == 'ok' and inventory['total'] > 0
    for tool in ('query_inventory', 'search_binary'):
        empty = query(tool, kind='functions', pattern='__missing__')['normalized_result']['result']
        assert empty['status'] == 'no_match' and empty['total'] == 0 and not empty['items']
        end = query(tool, kind='functions', pattern='entry', offset=999)['normalized_result']['result']
        assert end['status'] == 'ok' and end['total'] > 0 and not end['items']
    query('search_binary', kind='functions', pattern='entry')
    query('search_binary', kind='document', patterns=['MZ', 'PE', 'MZ'])
    query('analyze_function', function='entry0', include=['cfg', 'instructions', 'cfg'])
    equality = query('compare_targets', right=str(path))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert equality['comparison_targets'] == dict(left=digest, right=digest)
    data = equality['normalized_result']
    assert data['same_bytes'] and data['same_size'] and not data['differing_bytes']
    assert data['status'] == 'no_match' and data['total'] == 0 and data['ranges'] == []
    for code, args in [('comparison_digest_required', dict(offset=1)),
                       ('comparison_digest_mismatch', dict(sha256='0' * 64))]:
        recovery = failure('compare_targets', code, 'verify_comparison_sources',
                           analysis_id=key, right=str(path), **args)
        assert recovery['session_valid'] and recovery['next']['arguments'] == dict(operation='compare_targets')
    query('compare_functions', left='entry0', right='0x1020')
    query('analyze_functions', functions=['entry0', 'entry0'])
    batch = query('analyze_functions', functions=['entry0', 'absent'], include=['instructions'])
    assert batch['status'] == 'partial' and batch['delivery']['complete']
    page = call('inspect_analysis_view', evidence_id=batch['evidence_id'], view='page',
                path='.items', token_budget=1024)
    assert page['reason'] == 'item_exceeds_budget' and page['omitted'] == ['items']
    pieces = []
    while not page['delivery']['complete']:
        link = page['delivery']['next']
        assert link['arguments']['view'] == 'json' and link['arguments']['token_budget'] == 1024
        page = call(link['tool'], **link['arguments'])
        assert page['offset'] == len(''.join(pieces).encode())
        pieces.append(page['json_chunk'])
    assert json.loads(''.join(pieces)) == batch['normalized_result']
    # A projection must never silently expand back to the unprojected record.
    projected = call('inspect_analysis_view', evidence_id=batch['evidence_id'], view='page',
                     path='.items', fields=['result'], token_budget=1024)
    pieces = []
    while True:
        assert projected['offset'] == 0 and projected['item_offset'] == len(''.join(pieces).encode())
        pieces.append(projected['item_chunk'])
        if projected['item_complete']:
            break
        link = projected['delivery']['next']
        assert link['arguments']['view'] == 'page' and link['arguments']['fields'] == ['result']
        projected = call(link['tool'], **link['arguments'])
    assert json.loads(''.join(pieces)) == {'result': batch['normalized_result']['items'][0]['result']}
    link = projected['delivery']['next']
    tail = call(link['tool'], **link['arguments'])
    assert tail['delivery']['complete'] and tail['offset'] == 1 and tail['items'] == [{}]
    text = call('inspect_analysis_view', evidence_id=batch['evidence_id'], view='lines',
                path='.items[0].result.name', token_budget=1024)
    assert text['items'][0]['text'] == batch['normalized_result']['items'][0]['result']['name']
    query('procedure_references', procedure='0x1020')
    for name in ('analyze_function', 'trace_callers', 'trace_callees', 'resolve_thunks',
                 'call_graph', 'resolve_call_targets', 'dataflow', 'get_function_ir'):
        query(name, function='entry0')
    query('get_def_use', function='entry0', variable='rcx')
    live = query('find_call_paths', function='entry0', destination='0x1020')
    saved = call('find_call_paths', evidence_ids=[live['evidence_id']], function='entry0', destination='0x1020')
    assert saved['normalized_result']['found'] and saved['parent_ids'] == [live['evidence_id']]
    assert saved['subject'] == live['subject']
    for name in ('forward_slice', 'backward_slice', 'inspect_call_arguments'):
        query(name, function='entry0', address='1007')
    query('trace_value', function='entry0', variable='rcx', address='1007')
    query('resolve_address', address='1000')
    query('inspect_address', address='1000')
    decoded = query('inspect_address', address='1000', decoder='compare')['normalized_result']
    op, = decoded['result']
    assert op['decodings']['rizin']['size'] == 7 and op['decoder'] == 'rizin'
    assert op['decodings']['llvm']['status'] in ('unavailable', 'ok')
    query('inspect_addresses', addresses=['1000', '1007'])
    query('disassemble_range', address='1000', count=2)
    query('resolve_jump_table', address='1008', width=4, count=1, base='100c')
    sample = query('read_bytes', address='1000', length=2)
    summary = call('read_bytes', analysis_id=key, address='1000', length=2, detail='summary')
    assert summary['omitted'] == ['normalized_result']
    assert summary['reason'] == 'summary_requested'
    ref = sample['evidence_id']
    indexed = call('query_evidence', evidence_id=ref)
    assert indexed['delivery']['complete'] and indexed['offset'] == 0
    piece = call('query_evidence', evidence_id=ref, token_budget=1024)
    assert piece['item_chunk'] and 'items' not in piece
    mixed = dict(piece, items=[])
    listing_schema = tools['query_evidence']['outputSchema']
    assert not matches(listing_schema, mixed)
    if options.jsonschema:
        assert not Validator(listing_schema).is_valid(mixed)
    bundle = call('get_evidence_bundle', evidence_ids=[ref])
    assert bundle['findings'][0]['basis'] == 'observed'
    span = bundle['findings'][1]
    assert span['size'] == 2 and span['path'] == '.result' and span['address'] == '0x1000'
    sections = []
    page = call('get_evidence_bundle', evidence_ids=[ref], token_budget=1024)
    while True:
        assert page['record_index'] == 0 and page['section'] in ('records', 'findings')
        assert len(json.dumps(page['json_chunk'], ensure_ascii=False).encode()) <= 1024
        sections.append(page['json_chunk'])
        if page['delivery']['complete']:
            break
        next_page = page['delivery']['next']
        assert next_page['tool'] == 'get_evidence_bundle'
        page = call(next_page['tool'], **next_page['arguments'])
    assert json.loads(''.join(sections)) == bundle
    assert call('inspect_analysis_view', evidence_id=ref, view='findings')['items'] == bundle['findings']
    scope = call('search_pseudocode', pattern='sample')
    assert scope['status'] == 'not_indexed' and not scope['items']
    assert scope['scope']['indexed'] == 0 and scope['scope']['not_requested'] > 0
    comparison = call('compare_evidence', left=ref, right=ref)
    assert comparison['normalized_result']['equal'] and comparison['parent_ids'] == [ref, ref]
    assert call('query_evidence', parent_id=ref)['total'] == 1
    origin, = comparison['subject']['sources']
    assert origin['left'] and origin['right']
    lookup = call('query_evidence', parent_id=ref, source_target_id=origin['target_id'])
    assert lookup['total'] == 1 and lookup['items'][0]['subject'] == comparison['subject']
    partial = call('compare_evidence', left=ref, right=batch['evidence_id'])
    assert partial['status'] == 'partial' and partial['delivery']['complete']
    for mode in ('complete', 'summary', 'json'):
        call('inspect_analysis_view', evidence_id=ref, view=mode)
    call('inspect_analysis_view', evidence_id=ref, view='page', path='.result', limit=1)

    def commit(tool, **args):
        preview = call(tool, **args)
        return call(tool, preview_id=preview['preview_id'], **args)

    if options.sqlite:
        assert status['project_writable']
        right = commit('save_checkpoint', analysis_id=key)['checkpoint_id']
        commit('export_evidence', evidence_ids=[ref])
        call('list_checkpoints')
        call('inspect_checkpoint', checkpoint_id=right)
    key = call('rename_symbol', function='0x1020', name='sample', analysis_id=key)['analysis_id']
    key = call('annotate_function', function='sample', comment='example', analysis_id=key)['analysis_id']
    revised = query('read_bytes', address='1000', length=2)
    assert revised['subject']['target_id'] == origin['target_id'] and key != origin['analysis_id']
    unchanged = call('compare_evidence', left=ref, right=revised['evidence_id'], path='.result')
    assert unchanged['normalized_result']['equal'] is True
    assert unchanged['subject']['sources'] == [dict(origin, right=False), dict(origin, analysis_id=key, left=False)]
    historical = call('get_evidence_bundle', evidence_ids=[ref, revised['evidence_id']])
    assert historical['records'] == [sample, revised]
    for row in historical['findings']:
        assert row['analysis_id'] == (origin['analysis_id'] if row['evidence_id'] == ref else key)
    if options.sqlite:
        left = commit('save_checkpoint', analysis_id=key)['checkpoint_id']
        call('resume_analysis', checkpoint_id=right, path=str(path), slot=1)
        pair = dict(left_checkpoint=left, right_checkpoint=right)
        call('compare_checkpoints', **pair)
        commit('migrate_checkpoint_metadata', left_address=0x1020, right_address=0x1020,
               path=str(path), slot=2, **pair)
    call('close_target')
    symbols = root / 'symbols.elf'
    symbols.write_bytes(symbol_image())
    key = call('open_target', path=str(symbols))['analysis_id']
    lang = query('query_language_symbols', symbol_language='rust', pattern='work')
    assert {r['encoding'] for r in lang['normalized_result']['result']['items']} == {'legacy', 'v0'}
    cpp = root / 'classes.elf'
    cpp.write_bytes(cpp_image())
    key = call('open_target', path=str(cpp))['analysis_id']
    classes = query('query_cpp_classes', cpp_kind='base', **{'class': 'Both'})
    assert [r['base_class'] for r in classes['normalized_result']['result']['items']] == ['Base', 'Other']
    objc = root / 'metadata.dylib'
    objc.write_bytes(objc_image(compact=True, direct=True))
    key = call('open_target', path=str(objc))['analysis_id']
    methods = query('query_objc_methods', selector='value:', dispatch='instance')
    assert methods['normalized_result']['result']['total'] == 2
    apk = root / 'demo.apk'
    with zipfile.ZipFile(str(apk), 'w') as out:
        out.writestr('AndroidManifest.xml', manifest(True))
        out.writestr('classes.dex', dex('One'))
        out.writestr('rust.elf', rust_image(b'/rustc/' + b'ab' * 20 + b'/library/alloc/src/lib.rs'))
        out.writestr('test.js', b'var require_a = __commonJS({"a.cjs"(exports){ exports.answer = 42; }});')
        out.writestr('demo.elf', go_image())
        out.writestr('reflection.elf', swift_image())
        out.writestr('demo.dll', clr_image())
        out.writestr('demo.wasm', wasm())
        out.writestr('AssetManifest.json', json.dumps({'sample': ['sample.hex']}))
        out.writestr('sample.hex', ':0400100001020304E2\n:00000001FF\n')
        out.writestr('test.js.map', json.dumps(dict(version=3, sources=['test.ts'], mappings='AAAA')))
        out.writestr('lib/test.dll', image([]))
    key = call('open_target', path=str(apk))['analysis_id']
    unsupported = query('query_document_layout', document='lib/test.dll', category='note')
    assert unsupported['outcome'] == 'unsupported'
    apk_report = query('inspect_android_app')['normalized_result']
    assert apk_report['container'] == 'zip' and not apk_report['partial']
    apk_page = apk_report['result']
    assert apk_page['status'] == 'ok' and apk_page['next_offset'] is None
    assert apk_page['manifest']['package'] == 'demo.app'
    assert apk_page['manifest']['document_id'] == apk_page['items'][0]['document_id']
    mapping = query('query_source_map', document='test.js.map', input_kind='map')
    assert mapping['normalized_result']['result']['items'][0]['source'] == 'test.ts'
    sources = query('query_source_map', document='test.js.map', input_kind='map', map_view='sources')
    assert sources['normalized_result']['result']['items'][0]['segments'] == 1
    factory = query('query_document_layout', document='test.js', category='js_module')
    assert factory['normalized_result']['result']['items'][0]['binding'] == 'require_a'
    rust = query('query_document_layout', document='rust.elf', category='rust_source')
    assert rust['normalized_result']['result']['items'][0]['crate'] == 'alloc'
    go = query('query_document_layout', document='demo.elf', category='go_build')
    assert go['normalized_result']['result']['items'][0]['version'] == 'go1.18'
    go = query('query_document_layout', document='demo.elf', category='go_function', go_name='main.')
    assert go['normalized_result']['result']['items'][0]['name'] == 'main.main'
    swift = query('query_document_layout', document='reflection.elf', category='swift_type')
    assert swift['normalized_result']['result']['items'][0]['name'] == 'Point'
    field = query('query_document_layout', document='reflection.elf', category='swift_field', swift_name='Point')
    assert field['normalized_result']['result']['items'][0]['type_mangling'] == 'Si'
    method = query('query_document_layout', document='demo.dll', category='dotnet_method', dotnet_name='Point')
    assert method['normalized_result']['result']['items'][0]['il_offset'] == 0x251
    module = query('query_document_layout', document='demo.wasm', category='wasm_function')
    assert [f['instruction_offset'] for f in module['normalized_result']['result']['items']] == [34, 39]
    asset = query('query_document_layout', document='AssetManifest.json', category='flutter_asset', flutter_key='sample')
    assert asset['normalized_result']['result']['items'][0]['link'] == 'indexed'
    fw = query('query_document_layout', document='sample.hex', category='record')
    assert fw['normalized_result']['result']['items'][0]['address'] == 16
    layout = query('query_document_layout', document='lib/test.dll', category='section')
    assert layout['normalized_result']['result']['items'][0]['name'] == '.text'
    query('inspect_dex_class', **{'class': '*'})
    query('query_cross_document_references', document='classes.dex')
    asar = root / 'sample.asar'
    asar.write_bytes(application())
    key = call('open_target', path=str(asar))['analysis_id']
    electron = query('inspect_electron_app', dependency_offset=1, dependency_limit=1, limit=1)['normalized_result']
    assert electron['container_size'] == asar.stat().st_size and electron['partial']
    assert electron['result']['dependency_page']['offset'] == 1
    assert electron['result']['dependencies'][0]['status'] == 'missing'
    assert electron['result']['next_offset'] == 1 and electron['result']['dependency_page']['next_offset'] is None
    if sys.platform == 'darwin':
        # Independently check a real, locally built Mach-O; never execute the input.
        source = root / 'fixture.c'
        source.write_text('int twice(int n) { return n + n; }\nint main(void) { return twice(3); }\n')
        native = root / 'fixture'
        subprocess.run(['clang', '-O0', '-g', str(source), '-o', str(native)], check=True)
        original = native.read_bytes()
        opened = call('open_target', path=str(native))
        assert opened['target_id'] == hashlib.sha256(original).hexdigest()
        key = call('run_analysis', analysis_id=opened['analysis_id'], profile='fast')['analysis_id']
        entry = query('analyze_function', function='entry0', include=['instructions', 'cfg'], detail='complete')
        address = hex(entry['normalized_result']['address'])
        for name in ('analysis_status', 'analysis_coverage', 'binary_overview', 'detect_capabilities'):
            query(name, detail='complete')
        for name in ('call_graph', 'resolve_call_targets', 'trace_callers', 'trace_callees'):
            query(name, function='entry0', detail='complete')
        query('query_inventory', kind='functions', limit=2)
        query('analyze_functions', functions=['entry0'], include=['summary'])
        query('procedure_references', procedure='entry0')
        query('resolve_address', address=address)
        query('inspect_address', address=address)
        query('disassemble_range', address=address, count=1)
        sample = query('read_bytes', address=address, length=4)
        offset = int(sample['source_range']['file_offset'], 16)
        assert bytes(sample['normalized_result']['result']) == original[offset:offset + 4]
        assert query('compare_targets', right=str(native))['outcome'] == 'no_match'
        call('close_target')
        assert call('inspect_analysis_view', evidence_id=sample['evidence_id'], view='complete') == sample
        assert native.read_bytes() == original

    large = root / 'large.bin'
    large.write_bytes(bytes([255]) * 70000)
    key = call('open_target', path=str(large), raw={'language': 'x86'})['analysis_id']
    record = call('read_bytes', address='0', length=70000, analysis_id=key, detail='complete', token_budget=1024)
    assert record['omitted'] == ['normalized_result'] and record['status'] == 'ok'
    assert record['reason'] == 'token_budget'
    assert record['delivery']['next']['arguments']['token_budget'] == 1024
    failure('get_evidence_bundle', 'bundle_too_large', 'narrow_query',
            evidence_ids=[record['evidence_id']] * 16)
    large.write_bytes(b'changed')
    recovery = failure('binary_overview', 'target_changed_or_unavailable',
                       'verify_source_and_reopen', analysis_id=key)
    assert recovery['session_valid']
    assert mutated == covered and mutations > len(covered), mutated ^ covered
    print('Rejected {} malformed output variants'.format(mutations))
    assert bounded == replayed, bounded ^ replayed
    assert {'ok', 'partial', 'no_match', 'not_analyzed', 'unsupported', 'unavailable'} <= outcomes, outcomes
    missing = tools.keys() - covered
    if not options.sqlite:
        missing -= {k for k, v in families.items() if v['family'] == 'project'}
        missing -= {'compare_checkpoints', 'migrate_checkpoint_metadata'}
    assert not missing, sorted(missing)
    assert replayed == {k for k in covered if families[k]['retained']}
    defaulted = {k for k in replayed if any('default' in prop for prop in tools[k]['inputSchema']['properties'].values())}
    assert explicit_defaults == defaulted, defaulted ^ explicit_defaults
    assert {'analyze_function', 'inspect_address', 'resolve_jump_table', 'analysis_coverage',
            'query_inventory', 'trace_callees', 'trace_value', 'query_debug_types'} <= explicit_defaults
    before = call('server_status')
    for name, args in accepted.items():
        schema = tools[name]['inputSchema']
        assert schema['additionalProperties'] is False, name
        for budget in ('timeout_ms', 'queue_timeout_ms'):
            for limit in (0, 120001, True):
                rpc('tools/call', expected_error=-32602, name=name, arguments=args, _meta={budget: limit})
        invalid = [dict(args, __unexpected__=True)]
        if 'max_result_bytes' in schema['properties']:
            invalid.extend(dict(args, max_result_bytes=n) for n in (0, 33554433, '1024', False))
        # Exercise each accepted input field, not just the extra-key guard.
        for field in schema['properties']:
            invalid.append(dict(args, **{field: None}))
            invalid_fields += 1
        for field in schema.get('required', []):
            invalid.append({k: v for k, v in args.items() if k != field})
        if 'source_target_id' in schema['properties']:
            invalid.extend(dict(args, source_target_id=value) for value in ('a' * 63, 'A' * 64, 'z' * 64))
        if 'token_budget' in schema['properties']:
            invalid.extend(dict(args, token_budget=value) for value in (1023, 1048577, '1024'))
        for bad in invalid:
            if options.jsonschema:
                assert not Validator(schema).is_valid(bad), name
            missing_session = 'analysis_id' in schema.get('required', []) and bad.get('analysis_id') is None
            rpc('tools/call', expected_error=-32001 if missing_session else -32602, name=name, arguments=bad)
    after = call('server_status')
    for field in ('records', 'provider_dispatches'):
        assert before[field] == after[field]
    if options.write:
        REFERENCE.write_text(document, encoding='utf-8')
    assert REFERENCE.read_text(encoding='utf-8') == document, 'stale mcp-tools.md; regenerate with --write'
    print('Checked {} publication boundaries, {} deadline/queue rejections'.format(len(bounded), len(accepted) * 6))
    print('Checked {} null fields and {} byte-exact cutoff pairs'.format(invalid_fields, boundary_checks))
    print('Validated {} tools against real replies ({} retained tools, {} default checks, {} replays, {} findings, {} requests)'.format(
        len(covered), len(replayed), len(explicit_defaults), len(checked_records), checked_claims, serial))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--sqlite', action='store_true')
    parser.add_argument('--jsonschema', action='store_true')
    options = parser.parse_args()
    binary = options.binary.resolve()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        env = dict(os.environ, RZ_MCP_CATALOG='full', RZ_MCP_PROJECT=str(root / 'contract.rzmcp'),
                   RZ_MCP_PROJECT_WRITE='1')
        with subprocess.Popen([str(binary)], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as proc:
            verify(proc, binary, root, options)
            proc.stdin.close()
            assert proc.wait(timeout=30) == 0
