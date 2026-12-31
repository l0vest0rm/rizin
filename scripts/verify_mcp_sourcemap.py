#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Query JS source locations over stdio. Do not execute the generated JavaScript."""
import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
from verify_mcp_asar import archive


def verify(proc, root):
    serial = 0

    def call(name, error=None, **args):
        nonlocal serial
        serial += 1
        packet = dict(jsonrpc='2.0', id=serial, method='tools/call', params=dict(name=name, arguments=args))
        proc.stdin.write(json.dumps(packet) + '\n')
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply['id'] == serial and 'result' in reply, reply
        result = reply['result']
        obj = json.loads(result['content'][0]['text'])
        if error:
            assert result['isError'] and obj['error']['code'] == error, str(obj)[:500]
        else:
            assert not result['isError'] and obj == result['structuredContent'], str(obj)[:500]
        return obj

    def query(kind='map', error=None, **args):
        record = call('query_source_map', error, analysis_id=key, input_kind=kind, detail='complete', **args)
        if not error:
            return record['normalized_result']['result']

    def mapping(data):
        return json.dumps(dict(version=3, sources=['a.ts', '示例.ts'], names=['foo', 'bar'],
                               file='app.js', sourceRoot='../src', mappings=data,
                               sourcesContent=['never echo this', None])).encode()

    raw = mapping('AAAAA,KCEIC,C;;CDDFD')
    prefix = b'const a = 1;\n//# sourceMappingURL='
    inline = prefix + b'data:application/json;charset=utf-8;base64,' + base64.b64encode(raw)
    path = root / 'web.zip'
    bad = ['AAA', 'AAAA,', 'D', 'g', '///////A', 'AAAAAA', 'AEAA', 'AAAAE', 'AAAA,,C', 'AAAA,;']
    def part(line, column, child):
        return dict(offset=dict(line=line, column=column), map=child)

    def indexed(*parts):
        return dict(version=3, sections=list(parts))

    first_map = dict(version=3, mappings='AAAAA,K;CAAC', sources=['a.ts'], names=['first'],
                     sourceRoot='one', sourcesContent=['never echo this either'])
    second_map = dict(version=3, mappings='AAAAA;EACA', sources=['a.ts', 'unused.ts'], names=['second'],
                      sourceRoot='two', sourcesContent=[None, None])
    joined = indexed(part(2, 5, first_map), part(3, 3, indexed(part(0, 4, second_map))))
    invalid_sections = [
        dict(first_map, sourcesContent=[None, None]), dict(first_map, sourcesContent=[42]),
        indexed(part(2, 1, first_map), part(2, 1, second_map)),
        indexed(part(2, 1, first_map), part(1, 1, second_map)),
        indexed(part(2, 1, first_map), part(3, 1, second_map)),
        indexed(part(2, 1, first_map), part(-1, 5, second_map)),
        indexed(part(2, 1, first_map), part(5, False, second_map)),
        indexed(part(2, 1, first_map), part(5, 0, dict(second_map, mappings='AAAA,AAA'))),
        indexed(part(0xffffffff, 1, first_map)), indexed(part(1, 0xffffffff, first_map)),
        indexed(part(1, 2, indexed(part(0, 0xffffffff, first_map)))),
        indexed(dict(offset=dict(line=2, column=5), url='a.map', map=first_map)),
        dict(joined, sources=[]), indexed(dict(map=first_map)), indexed(part(0, 0, None))]
    wrapper = b'var require_a = __commonJS({"a.cjs"(exports){ exports.answer = 42; }});'
    tail = b'const init_b = __esm({"b.js"(){ /* require_a() */ require_a(); obj.require_a(); }});'
    script = b'// ' + wrapper + b"\n'" + wrapper + b"';\n" + wrapper + b'\n' + tail
    with zipfile.ZipFile(str(path), 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('app.js', prefix + b'app.js.map\r\n')
        z.writestr('app.js.map', raw)
        z.writestr('dist/app.js', prefix + b'./app.js.map')
        z.writestr('dist/app.js.map', mapping('AAAA'))
        z.writestr('dist/parent.js', prefix + b'../app.js.map')
        z.writestr('inline.js', inline)
        z.writestr('remote.js', prefix + b'https://example.invalid/map')
        z.writestr('plain.js', b'"//# sourceMappingURL=file";')
        z.writestr('broken.js', prefix + b'data:application/json;base64,!!!!')
        z.writestr('indexed', '{"version":3,"sections":[]}')
        z.writestr('joined', json.dumps(joined))
        z.writestr('joined.js', prefix + b'data:application/json;base64,' + base64.b64encode(json.dumps(joined).encode()))
        z.writestr('section-url', json.dumps(indexed(dict(offset=dict(line=0, column=0), url='https://example.invalid'))))
        z.writestr('too-many', json.dumps(indexed(*[part(i, 0, dict(version=3, sources=[], mappings='')) for i in range(4096)])))
        z.writestr('shared-budget', json.dumps(indexed(*[part(i, 0, dict(version=3, sources=[], mappings='A,' * 135000 + 'A')) for i in range(2)])))
        for i, invalid in enumerate(invalid_sections):
            z.writestr('invalid-section-%d' % i, json.dumps(invalid))
        z.writestr('factory.js', script)
        z.writestr('duplicate.js', wrapper + script)
        z.writestr('repeated.js', wrapper * 40)
        verbose = wrapper.replace(b'a.cjs', b'z' * 970).replace(b'exports.answer = 42;', b'require_a();' * 65)
        z.writestr('verbose.js', verbose * 500)
        z.writestr('refs.js', wrapper + tail.replace(b' require_a();', b' require_a();' * 65))
        z.writestr('regex.js', b'var pattern = /a/;')
        z.writestr('template.js', b'const v = `x${z}`;')
        z.writestr('cut.js', script + b'/*')
        z.writestr('nested.js', b'(' * 257 + b')' * 257)
        z.writestr('tokens.js', b';' * 262145)
        z.writestr('badjson', raw + b'{}')
        z.writestr('duplicate', b'{"version":3,' + raw[1:])
        z.writestr('nul', mapping('AAAA' + chr(0) + 'A'))
        z.writestr('escaped', raw.replace(b'never echo this', b'code: ' + bytes([92, 92]) + b'u0000'))
        z.writestr('deep', b'[' * 70 + b']' * 70)
        z.writestr('huge', mapping('A,' * 262144 + 'A'))
        z.writestr('many', mapping('AAAA,' * 50 + 'AAAA'))
        z.writestr('long', json.dumps(dict(version=3, sources=['s' * 1000], names=['n' * 1000],
                                           mappings='AAAAA' + ',CAAAA' * 499)))
        for i, value in enumerate(bad):
            z.writestr(str(i), mapping(value))
    key = call('open_target', path=str(path))['analysis_id']
    query(error='document_unavailable')
    meta = query('bundle', document='app.js')
    assert meta['status'] == 'external' and meta['url_offset'] == len(prefix)
    result = query(document=meta['map_url'])

    def link(name):
        return call('query_source_map', analysis_id=key, input_kind='bundle', document=name)['normalized_result']

    sibling = link('dist/app.js')
    assert sibling['partial'] and query(document_id=sibling['map_document_id'])['total'] == 1
    assert 'map_document_id' not in link('dist/parent.js')
    assert 'map_document_id' not in link('remote.js')
    assert result['status'] == 'ok' and result['total'] == 4 and 'never echo' not in str(result)
    rows = result['items']
    assert result['mapping_steps'] == 6
    assert query(document='app.js.map', generated_line=0, generated_column=6)['items'] == rows[2:3]
    assert query(document='app.js.map', generated_line=0, generated_column=4)['status'] == 'no_match'
    assert query(document='app.js.map', original_line=2, original_column=4)['items'] == rows[1:2]
    assert query(document='app.js.map', original_line=2, original_column=0)['status'] == 'no_match'
    assert query(document='app.js.map', offset=2**32 + 1)['items'] == []
    assert rows[0]['name'] == 'foo' and rows[1]['source'] == '示例.ts' and rows[1]['generated_column'] == 5
    assert rows[2] == dict(generated_line=0, generated_column=6, mapped=False)
    assert rows[3] == dict(generated_line=2, generated_column=1, mapped=True, source='a.ts',
                           original_line=1, original_column=2, source_index=0, name='foo')
    assert query('bundle', document='inline.js')['items'] == rows
    assert query(document='app.js.map', source_index=0, original_line=1)['items'] == rows[-1:]
    assert query(document='app.js.map', generated_line=1)['status'] == 'no_match'
    first = query(document='app.js.map', limit=2)
    assert first['items'] + query(document='app.js.map', offset=first['next_offset'])['items'] == rows
    assert query('bundle', document='remote.js')['status'] == 'external'
    assert query('bundle', document='plain.js')['reason'] == 'no_terminal_map_directive'
    assert query(document='indexed')['reason'] == 'indexed_map'
    merged = query(document='joined')
    assert merged['source_count'] == 3 and merged['section_count'] == 2
    assert merged['items'] == query('bundle', document='joined.js')['items']
    assert [(r['generated_line'], r['generated_column']) for r in merged['items']] == [
        (2, 5), (2, 10), (3, 1), (3, 7), (4, 2)]
    assert merged['items'][3]['name'] == 'second' and merged['items'][3]['section_source_index'] == 0
    assert merged['items'][3]['source_index'] == 1 and merged['items'][3]['sourceRoot'] == 'two'
    assert query(document='joined', generated_line=3)['items'] == merged['items'][2:4]
    assert query(document='joined', source_index=1, original_line=1)['items'] == merged['items'][4:]
    assert query(document='joined', generated_line=3, generated_column=7, original_line=0,
                 original_column=0)['items'] == merged['items'][3:4]
    exact, = query(document='joined', map_view='sources', generated_line=3, generated_column=7)['items']
    assert exact['source_index'] == 1 and exact['segments'] == 1
    page = query(document='joined', limit=3)
    assert page['items'] + query(document='joined', offset=page['next_offset'])['items'] == merged['items']
    sources = query(document='joined', map_view='sources')
    assert 'never echo' not in str(sources) and sources['total'] == 3
    a, b, unused = sources['items']
    assert a['embedded'] and a['segments'] == 2 and a['last_generated_column'] == 1
    assert not b['embedded'] and b['segments'] == 2 and b['first_generated_column'] == 7
    assert unused['segments'] == 0 and 'first_generated_line' not in unused
    assert query(document='joined', map_view='sources', generated_line=3)['total'] == 2
    assert query(document='section-url')['reason'] == 'external_section'
    for name in ('too-many', 'shared-budget'):
        query(error='source_map_budget_exceeded', document=name, limit=1)
    for i in range(len(invalid_sections)):
        query(error='invalid_source_map', document='invalid-section-%d' % i, limit=1)

    def modules(document=None, error=None, **args):
        if document is not None:
            args['document'] = document
        record = call('query_document_layout', error, category='js_module', analysis_id=key, detail='complete', **args)
        if not error:
            return record['normalized_result']['result']

    result = modules('factory.js')
    assert result['status'] == 'ok' and result['format'] == 'javascript', result
    one, two = result['items']
    assert one['offset'] == script.rindex(wrapper) and one['name'] == 'a.cjs'
    assert script[one['body_offset']:one['body_offset'] + one['body_size']] == b' exports.answer = 42; '
    ref, = two['references']
    assert ref['target_offset'] == one['offset'] and ref['binding'] == 'require_a'
    assert two['wrapper'] == 'esbuild_esm' and two['basis'] == 'heuristic'
    assert modules('factory.js', offset=1)['items'] == [two]
    ambiguous, = modules('duplicate.js')['items'][-1]['references']
    assert 'target_offset' not in ambiguous and ambiguous['reason'] == 'ambiguous_binding'
    limited = modules('refs.js')
    assert limited['status'] == 'partial' and limited['items'][1]['references_truncated']
    starts = []
    while len(starts) < 500:
        part = modules('verbose.js', offset=len(starts), limit=500)
        assert part['status'] == 'partial' and part['reason'] == 'js_reference_limit'
        assert part['items'] and part['total'] == part['layout_steps'] == 500
        assert starts or part['page_reason'] == 'page_byte_limit'
        starts.extend(row['offset'] for row in part['items'])
        assert part['next_offset'] == (len(starts) if len(starts) < 500 else None)
    assert starts == list(range(0, 500 * len(verbose), len(verbose)))
    assert modules('plain.js')['reason'] == 'no_named_js_factories'
    assert modules('regex.js')['reason'] == 'ambiguous_js_slash'
    assert modules('template.js')['reason'] == 'js_template_expression'
    modules('cut.js', 'invalid_document_layout', limit=1)
    for name in ['nested.js', 'tokens.js']:
        modules(name, 'layout_budget_exceeded')
    page = call('query_document_layout', category='js_module', document='repeated.js',
                analysis_id=key, limit=40, token_budget=1024)
    chunks = []
    while not page['delivery']['complete']:
        link = page['delivery']['next']
        page = call(link['tool'], **link['arguments'])
        chunks.append(page['json_chunk'])
    assert json.loads(''.join(chunks))['result'] == modules('repeated.js', limit=40)
    query('bundle', 'invalid_source_map', document='broken.js')
    for name in ['badjson', 'duplicate', 'nul']:
        query(error='invalid_source_map', document=name)
    assert query(document='escaped')['items'] == rows
    query(error='source_map_budget_exceeded', document='deep')
    query(error='source_map_budget_exceeded', document='huge')
    for i in range(len(bad)):
        query(error='invalid_source_map', document=str(i), limit=1)
    record = call('query_source_map', input_kind='map', document='many', analysis_id=key, limit=51, token_budget=1024)
    chunks = []
    while not record['delivery']['complete']:
        link = record['delivery']['next']
        record = call(link['tool'], **link['arguments'])
        chunks.append(record['json_chunk'])
    assert len(json.loads(''.join(chunks))['result']['items']) == 51
    columns = []
    while len(columns) < 500:
        record = call('query_source_map', input_kind='map', document='long', analysis_id=key, detail='complete',
                      offset=len(columns), limit=500)
        page = record['normalized_result']['result']
        assert record['result_bytes'] <= 512 * 1024 and page['mapping_steps'] == page['total'] == 500
        assert page['items'] and (columns or page['reason'] == 'page_byte_limit')
        columns.extend(item['generated_column'] for item in page['items'])
        assert page['next_offset'] == (len(columns) if len(columns) < 500 else None)
    assert columns == list(range(500)) and 'reason' not in page

    def report(document, kind='map', **kw):
        return call('query_source_map', input_kind=kind, document=document, analysis_id=key, **kw)

    def findings(record):
        view = call('inspect_analysis_view', view='findings', evidence_id=record['evidence_id'], token_budget=1024)
        claims = {}
        while True:
            assert view['offset'] == len(claims)
            for item in view['items']:
                assert item['path'] not in claims
                claims[item['path']] = item
            if view['delivery']['complete']:
                return claims
            more = view['delivery']['next']
            view = call(more['tool'], **more['arguments'])

    factories = call('query_document_layout', document='factory.js', category='js_module', analysis_id=key)
    external = report('dist/app.js', 'bundle')
    segments = report('joined', offset=1)
    summary = report('joined', map_view='sources')
    call('close_target')
    lexical = findings(factories)['.result.items[1].references[0]']
    assert lexical['basis'] == 'heuristic' and lexical['offset'] == ref['offset']
    assert lexical['target_offset'] == one['offset'] and lexical['space'] == 'document_offset'
    evidence = findings(external)
    assert evidence['.result.url_offset']['offset'] == len(prefix)
    assert evidence['.result.url_offset']['basis'] == 'observed'
    assert evidence['.map_document_id']['document_id'] == sibling['map_document_id']
    assert evidence['.map_document_id']['status'] == 'candidate'
    evidence = findings(segments)
    assert len(evidence) == 6 and evidence['.result.items[0]']['status'] == 'unmapped'
    point = evidence['.result.items[2]']
    assert point['match_index'] == 3 and point['section_index'] == 1 and point['section_source_index'] == 0
    assert point['space'] == 'source_map' and point['generated_column'] == 7 and point['original_column'] == 0
    assert point['document_id'] == segments['normalized_result']['document_id']
    files = findings(summary)
    assert files['.result.items[0]']['embedded'] and files['.result.items[0]']['last_generated_column'] == 1
    assert files['.result.items[2]']['segments'] == 0 and 'never echo' not in str(files)
    asar = root / 'web.asar'
    asar.write_bytes(archive(json.dumps(dict(files={'main.js': dict(size=len(inline), offset='0')})), inline))
    key = call('open_target', path=str(asar))['analysis_id']
    doc = call('list_documents', analysis_id=key)['normalized_result']['result']['items'][0]
    assert query('bundle', document_id=doc['document_id'])['items'] == rows
    if shutil.which('tsc'):
        source = root / 'fixture.ts'
        source.write_text('const answer: number = 42;\nconst result = answer + 1;\n')
        subprocess.run(['tsc', '--sourceMap', '--skipLibCheck', str(source)], cwd=str(root), check=True)
        js = root / 'fixture.js'
        key = call('open_target', path=str(js))['analysis_id']
        assert query('bundle')['map_url'] == 'fixture.js.map'
        key = call('open_target', path=str(root / 'fixture.js.map'))['analysis_id']
        real = query(original_line=1)['items']
        assert real[0] in query(original_line=1, original_column=real[0]['original_column'])['items']
        line, = [i for i, code in enumerate(js.read_text().splitlines()) if 'result =' in code]
        assert real and all(row['source'] == 'fixture.ts' and row['generated_line'] == line for row in real)
    if '--esbuild' in sys.argv:
        binary = sys.argv[sys.argv.index('--esbuild') + 1]
        (root / 'a.cjs').write_text('exports.answer = 42;')
        (root / 'b.cjs').write_text('module.exports = require("./a.cjs").answer + 1;')
        subprocess.run([binary, 'b.cjs', '--bundle', '--sourcemap', '--outfile=demo.js', '--log-level=error'],
                       cwd=str(root), check=True)
        key = call('open_target', path=str(root / 'demo.js'))['analysis_id']
        a, b = modules()['items']
        assert a['name'] == 'a.cjs' and b['name'] == 'b.cjs'
        assert b['references'][0]['target_offset'] == a['offset']
        assert query('bundle')['map_url'] == 'demo.js.map'
        key = call('open_target', path=str(root / 'demo.js.map'))['analysis_id']
        sources = query(map_view='sources')['items']
        assert [s['source'] for s in sources] == [a['name'], b['name']]
        for item in sources:
            rows = query(source_index=item['source_index'])['items']
            assert item['embedded'] and item['segments'] == len(rows) > 0
            assert rows[0] in query(generated_line=rows[0]['generated_line'],
                                    generated_column=rows[0]['generated_column'])['items']
            assert item['first_generated_line'] == rows[0]['generated_line']
    print('Validated source maps: {} requests'.format(serial))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              universal_newlines=True) as server:
            verify(server, Path(directory))
            server.stdin.close()
            assert server.wait(timeout=10) == 0
