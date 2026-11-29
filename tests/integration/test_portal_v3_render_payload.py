"""C4b-3b: actual verified V3 Store -> complete private V7 render buffers.

Use the original bounded synthetic fixtures and actual official validator.
No publication, browser, remote host or new producer.
"""
from collections import Counter
from copy import deepcopy
from html.parser import HTMLParser
import builtins
import io
import json
import os
from pathlib import Path
import posixpath
import socket
import subprocess
from urllib.parse import urlsplit
import urllib.request

import pytest

import test_portal_v3_payload as a
import test_cbom_v3_generation as f
import test_cbom_ssh_keys as keys
import test_portal_v3_projections as fixtures
import test_run_store_v3_native as native
import test_portal_search as old_search
from tools import (assessment, cbom_generation as g, cbom_ssh_keys as sk,
                   cbom_validation as validator, export_summary as summary,
                   portal_asset_indexes as assets, portal_generation_c as ca,
                   portal_indexes as crypto, portal_search as search,
                   render_portal as render, run_store as store,
                   run_store_v3 as v3, scan_collectors as bridge)


@pytest.fixture
def root(tmp_path):
    p = tmp_path / 'reports'; p.mkdir(mode=0o700); return p


@pytest.fixture
def actual(root, monkeypatch):
    return fixtures.publish(root, a.combined(), monkeypatch)


class Downloads(HTMLParser):
    """Extract actual displayed table values (not a replacement render)."""
    def __init__(self, raw):
        super().__init__(); self.tables = {}; self.table = self.row = self.cell = None
        self.feed(raw.decode('utf-8'))

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == 'table':
            self.table = attr.get('id')
            if self.table in ('batch-downloads', 'host-downloads'):
                self.tables[self.table] = []
        if self.table in self.tables:
            if tag == 'tr': self.row = []
            if tag in ('td', 'th') and self.row is not None: self.cell = ''

    def handle_data(self, data):
        if self.cell is not None: self.cell += data

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append(self.cell.strip()); self.cell = None
        if tag == 'tr' and self.row is not None:
            self.tables[self.table].append(self.row); self.row = None
        if tag == 'table': self.table = None


def _download_row(name, payload, owner=None):
    raw = payload.files[name]
    return [name, payload.run_id, owner or 'Batch-wide', str(len(raw)), f.digest(raw)]


def _check_render(pub, payload, original):
    m = pub.manifest; ids = m['expected_host_ids']; rid = m['run_id']
    assert payload.run_id == rid
    old_names = set(original.files)
    extra = {'hosts.html', 'algorithms.html', 'libraries.html', 'crypto_indexes.json', 'search.html'}
    extra.update(hid + '.html' for hid in ids)
    assert old_names.isdisjoint(extra) and set(payload.files) == old_names | extra
    assert len(payload.files) == 14 + 3*len(ids) and list(payload.files) == sorted(payload.files)
    assert all(payload.files[n] == raw for n, raw in original.files.items())
    bundle = {'index.html': payload.index, 'portal.css': payload.css,
              **{'portal-v7/'+n: b for n,b in payload.files.items()}}
    assert len(bundle) == 16 + 3*len(ids)
    assert all(type(raw) is bytes and raw for raw in bundle.values())
    assert payload.entries == tuple(dict(name=n, size=len(b), sha256=f.digest(b)) for n,b in sorted(bundle.items()))
    assert not payload.index.startswith(render._V7_MARKER)
    assert not any('receipt' in name for name in bundle)
    marker = len(render._V7_MARKER)
    assert len(payload.index) + marker <= ca._MAX_HTML
    assert sum(len(b) for n,b in bundle.items() if n.endswith('.html')) + marker <= ca._MAX_HTML_TOTAL
    assert sum(map(len,bundle.values())) + marker <= ca._MAX_BUNDLE
    parsed = {n: old_search.HTML(b) for n,b in bundle.items() if n.endswith('.html')}
    core = set(pub.artifacts)
    owners = {r['path']: r['host_id'] for r in m['artifacts']}
    missing = {r['path'] for r in m['missing_artifacts']}
    host_pages = {'portal-v7/'+hid+'.html': hid for hid in ids}
    expected_refs = {hid: {hid} for hid in ids}
    for kind, key in (('assets','asset_id'), ('evidence','evidence_id'), ('collections','collection_id'),
                      ('claims','claim_id'), ('findings','finding_id')):
        for row in (pub.assessed or pub.document)[kind]:
            hid = row['subject']['host_id'] if kind in ('claims','findings') else row['host_id']
            expected_refs[hid].add(row[key])
    for path, page in parsed.items():
        hrefs = page.links + [attr['href'] for tag,attr in page.tags if tag == 'link' and 'href' in attr]
        history = '../index.html' if path == 'index.html' else '../../index.html'
        assert history in hrefs
        assert not any(tag in ('iframe','object','embed','base','form','img') for tag,_ in page.tags)
        assert all(not any(k.startswith('on') or k in ('src','srcset','action','formaction') for k in attr)
                   for _,attr in page.tags)
        assert [attr['href'] for tag,attr in page.tags if tag=='link'] == [
            'portal.css' if path == 'index.html' else '../portal.css']
        for href in hrefs:
            assert '%' not in href and '\\' not in href
            u = urlsplit(href)
            assert not (u.scheme or u.netloc or u.query or u.path.startswith('/')), (path,href)
            if href == history: continue
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path),u.path)) if u.path else path
            assert target in bundle or target in core, (path,href,target)
            assert target not in missing
            if u.fragment:
                assert target in parsed and u.fragment in parsed[target].ids, (path,href)
            if path in host_pages and target in core:
                assert owners[target] in (None,host_pages[path]), (path,href)
            if target in host_pages and u.fragment and u.fragment.startswith(('a-','e-','c-','cl-','f-','h-')):
                assert u.fragment in expected_refs[host_pages[target]], (path,href)
        if path in host_pages:
            hid = host_pages[path]
            assert expected_refs[hid] <= page.ids
            assert not any(page.ids & (refs - {other}) for other,refs in expected_refs.items() if other != hid)
            links = set(page.links)
            assert {'../'+name for name, owner in owners.items() if owner in (None,hid)} <= links
            assert not any('../'+name in links for name in missing)
        if path != 'portal-v7/search.html': assert all(tag != 'script' for tag,_ in page.tags)
    root_html = parsed['index.html']
    assert set(root_html.links) >= core | {'portal-v7/search.html','portal-v7/hosts.html'}
    assert not any(name in root_html.links for name in missing)
    assert not any(href.startswith(('portal-v5/','portal-v6/')) for href in root_html.links)
    assert b'Producer rules version' in payload.index and m['producer_rules_version'].encode() in payload.index
    assert m['producer_rules_sha256'].encode() in payload.index and b'Producer rules SHA-256' in payload.index
    assert b'publication verified separately' in payload.index
    for row in m['missing_artifacts']:
        assert row['path'].encode() in payload.index and row['reason_code'].encode() in payload.index
    batch = sorted((*ca._DOWNLOADS,'crypto_indexes.json'))
    for path, hid in [('index.html', None), *host_pages.items()]:
        tables = Downloads(bundle[path]).tables
        assert tables['batch-downloads'][1:] == [_download_row(n,payload) for n in batch]
        assert tables['host-downloads'][1:] == [_download_row(h+s,payload,h) for h in (ids if hid is None else [hid])
            for s in ('.cbom.json','.cbom.provenance.json')]
    for hid in ids:
        bom = payload.files[hid+'.cbom.json']; prov = json.loads(payload.files[hid+'.cbom.provenance.json'])
        assert prov['host_id'] == hid and prov['run_id'] == rid and prov['bom_sha256'] == f.digest(bom)
        refs = expected_refs[hid]
        defs = json.loads(bom)
        assert set(prov['nodes']) == {hid} | {item['bom-ref'] for k in ('components','services') for item in defs[k]}
        assert set(prov['observations']) | set(prov['claims']) <= refs
        for node in prov['nodes'].values():
            assert node['host_id'] == hid
            assert all(set(node[field]) <= refs for field in ('asset_ids','evidence_ids','collection_ids','claim_ids'))
            gid = node['portal_group_id']
            if gid is not None:
                page = {'alg':'algorithms','lib':'libraries','cert':'certificates'}[gid.split('-')[0]]
                assert gid in parsed['portal-v7/'+page+'.html'].ids
    search_page = parsed['portal-v7/search.html']
    pp = tuple(json.loads(payload.files[n]) for n in ('crypto_indexes.json','asset_indexes.json','scan_summary.json'))
    expected = old_search.expected(pub, pp)
    assert set(expected) == set(search._CATEGORIES)
    for category, refs in expected.items():
        rows = search_page.rows[category]
        assert [r['data-key'] for r in rows] == sorted(refs)
        for row in rows:
            assert row['data-host'] in ids
            assert all(basis in ('observation','claim') and level in ('L1','L2','L3','L4','L5')
                       for basis,level,state in json.loads(row['data-pairs']))
    raw = payload.files['search.html']
    assert b'Inventory group: not recorded' in raw and b"normalize('NFKC')" in raw
    assert (b'id="not-assessed"' in raw) == (pub.assessed is None)
    assert sum(tag=='script' for tag,_ in search_page.tags) == 1
    assert any(tag=='noscript' for tag,_ in search_page.tags)
    assert b'fetch(' not in raw and b'innerHTML' not in raw
    for oid, occurrence in pp[1]['occurrences'].items():
        assert oid in parsed['portal-v7/certificates.html'].ids
        if occurrence['detail_state'] == 'VERIFIED_COMPANION':
            assert ('certificates.html#'+oid) in search_page.links
            assert set(occurrence['role_evidence_ids'].values()) <= expected_refs[occurrence['host_id']]
    return parsed, pp


def test_v7_actual_same_call(root, actual, monkeypatch):
    pub = actual; before, snapshot = f.disk(root), deepcopy(pub)
    original = ca._assemble_v3_payload(pub)
    counts = Counter(); captured = {}
    def deny(*args, **kwargs): pytest.fail('unexpected I/O or re-evaluation')
    def instrument(mod, name, *, snap=False, retain=False):
        fn = getattr(mod,name)
        def call(*args, **kwargs):
            counts[name] += 1
            if snap: assert args[0] is pub
            if name == '_render_v5_core':
                ctx = kwargs['v3_context']; captured['context'] = ctx
                assert ctx.state is captured['_assemble_v3_buffers']
                assert kwargs['downloads'] is ctx.state.downloads
                assert args[1] is ctx.crypto and kwargs['reverse_inputs'][0] is ctx.assets and kwargs['reverse_inputs'][1] is ctx.summary
            if name == '_render_search_page':
                ctx = kwargs['v3_context']; assert ctx is captured['context']
                assert args[1] is ctx.crypto and args[2] is ctx.assets and args[3] is ctx.summary
            result = fn(*args,**kwargs)
            if retain: captured[name] = result
            return result
        return call
    with monkeypatch.context() as mp:
        for mod,name,snap,retain in (
            (crypto,'_project_crypto_indexes',True,False), (crypto,'_project_v3_crypto_indexes',True,True),
            (assets,'_project_v3_asset_indexes',True,True), (summary,'_project_v3_scan_summary',True,True),
            (g,'_prepare_v3_cbom_batch',True,True), (g,'_verified_taxonomy',True,False),
            (sk,'_project_verified_v3_keys',True,False), (g,'_build_v3_cbom_projection_bytes',True,False),
            (validator,'validate_cbom_bytes',False,False), (validator,'_reference_integrity',False,False),
            (validator,'_pinned_documents',False,False), (ca,'_assemble_v3_buffers',True,True),
            (render,'_render_v5_core',True,False), (crypto,'_reverse_pivot_context',True,False),
            (crypto,'_render_crypto_projection',False,False), (search,'_render_search_page',True,False)):
            mp.setattr(mod,name,instrument(mod,name,snap=snap,retain=retain))
        for mod,name in ((store.RunStore,'open'), (store.RunStore,'open_v3'), (store.RunStore,'_open_v3'),
            (store.RunStore,'recover_v3'), (assessment,'evaluate_document'), (assessment,'_evaluate_v3_raw'),
            (assessment,'_evaluate_v3_assessed'), (crypto,'project_crypto_indexes'), (assets,'project_asset_indexes'),
            (socket,'socket'),(subprocess,'Popen'),(urllib.request,'urlopen'),(Path,'write_bytes'),(Path,'write_text')):
            mp.setattr(mod,name,deny)
        old_open = os.open
        def readonly(path,flags,*args,**kwargs):
            assert not flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)
            return old_open(path,flags,*args,**kwargs)
        mp.setattr(os,'open',readonly)
        for mod in (builtins,io):
            fn = mod.open
            def no_write(*args,_fn=fn,**kwargs):
                mode = args[1] if len(args)>1 else kwargs.get('mode','r')
                assert not any(c in mode for c in 'wax+')
                return _fn(*args,**kwargs)
            mp.setattr(mod,'open',no_write)
        payload = ca._assemble_v3_render_payload(pub)
    h = len(pub.manifest['expected_host_ids'])
    assert counts == {'_project_crypto_indexes':2,'_project_v3_crypto_indexes':1,'_project_v3_asset_indexes':1,
        '_project_v3_scan_summary':1,'_prepare_v3_cbom_batch':1,'_verified_taxonomy':1,
        '_project_verified_v3_keys':h,'_build_v3_cbom_projection_bytes':h,'validate_cbom_bytes':h,
        '_reference_integrity':h,'_pinned_documents':h,'_assemble_v3_buffers':1,'_render_v5_core':1,
        '_reverse_pivot_context':1,'_render_crypto_projection':1,'_render_search_page':1}
    ctx = captured['context']; state = ctx.state
    assert state.published is pub and state.batch is captured['_prepare_v3_cbom_batch']
    assert ctx.crypto is captured['_project_v3_crypto_indexes'] and ctx.assets is captured['_project_v3_asset_indexes']
    assert ctx.summary is captured['_project_v3_scan_summary']
    assert all(ctx.entries[(row['kind'],row['host_id'],row['slot'])] is row for row in pub.manifest['artifacts'])
    assert all(payload.files[n] is state.buffers.files[n] for n in original.files)
    parsed, pp = _check_render(pub,payload,original)
    fixtures.assert_refs(pub,pp)
    a.check_pairs(root,pub,original)
    certs = [g for g in pp[1]['certificates']['groups'] if len(g['host_ids']) == 2]
    assert certs and all(g['verified_occurrence_ids'] for g in certs)
    assert any(g['id']+':'+hid in {r['data-key'] for r in parsed['portal-v7/search.html'].rows['certificates']}
               for g in certs for hid in g['host_ids'])
    assert pub == snapshot and f.disk(root) == before
    print('V7 normal',h,len(payload.entries),sum(r['size'] for r in payload.entries))


def _noncomplete(root, monkeypatch, kind):
    if kind == 'mixed':
        flags,row,doc,ds,projection = deepcopy(keys.item(0))
        row.update(host_state='ERROR',reason_code='CONTROLLER_CLEANUP_UNCONFIRMED')
        bad = flags,row,native.fragment(row,projection.document),ds,projection
        items = [bad,native.blank(1,'disabled'),keys._blank_keys(2,'connection'),keys._blank_keys(3,'worker'),
                 keys.item(4,unavailable=True,policy=True),keys.item(5,[])]
        return fixtures.publish(root,items,monkeypatch)
    if kind == 'disabled': return fixtures.publish(root,[native.blank(i,'disabled') for i in range(2)],monkeypatch)
    items = [keys.item(i) for i in range(3)]
    with store.RunStore(root) as s:
        with native.start(s,items,monkeypatch) as w:
            for item in items[:2]: w.dispatch_intent(keys.hid(item))
            monkeypatch.setattr(v3,'_clock',lambda:native.f.FIN)
            _,row,doc,ds,_ = items[0]
            w.record_host(doc,attempted=True,terminal=row,details=ds)
        monkeypatch.setattr(v3,'_clock',lambda:native.RECOVER)
        pub = s.recover_v3(native.RID)
        assert pub == s.open_v3(native.RID) and pub.assessed is None
    return pub


@pytest.mark.parametrize('kind',['mixed','disabled','recovery'])
def test_v7_actual_noncomplete(root,monkeypatch,kind):
    pub = _noncomplete(root,monkeypatch,kind); before,snapshot = f.disk(root),deepcopy(pub)
    original = ca._assemble_v3_payload(pub); payload = ca._assemble_v3_render_payload(pub)
    _,pp = _check_render(pub,payload,original)
    assert pp[2]['missing_artifacts'] == pub.manifest['missing_artifacts']
    if kind == 'recovery':
        assert sorted(h['attempt_status'] for h in pub.manifest['hosts']) == ['ATTEMPTED','NOT_ATTEMPTED','UNKNOWN']
        assert pp[2]['claims'] is pp[2]['findings'] is None
        assert 'producer_rules.json' in pub.artifacts and 'assessment_rules.json' not in pub.artifacts
    assert pub == snapshot and f.disk(root) == before
    print('V7',kind,len(pub.manifest['hosts']),len(payload.entries),sum(r['size'] for r in payload.entries))


def test_v7_actual_escaped_certificate(root,monkeypatch):
    # Original producer's safe DN grammar is printable ASCII only. Exercise
    # real permitted HTML delimiters without loosening that grammar.
    item = a.combined()[0]
    snaps = {r['producer_id']:r['snapshot'] for r in bridge.read_wire(item[3][v3.HANDOFF])['records']}
    for scope in snaps[bridge.CERT]['roots'].values():
        for source in scope['sources']:
            for block in source['blocks']:
                block['certificate']['subject'] = 'CN=Fixture <tag> & "quoted"'
    pub = fixtures.publish(root,[native.replay((0,snaps,item[0]))],monkeypatch)
    before = f.disk(root); payload = ca._assemble_v3_render_payload(pub)
    _check_render(pub,payload,ca._assemble_v3_payload(pub))
    for n in ('certificates.html','search.html'):
        assert b'CN=Fixture &lt;tag&gt; &amp; &#34;quoted&#34;' in payload.files[n]
        assert b'<tag>' not in payload.files[n]
    assert f.disk(root)==before


@pytest.mark.parametrize('fault',['mode','source','capacity','owner','path','version','digest','missing','extra','duplicate','required'])
def test_v7_reject_snapshot_fault(root,actual,fault):
    pub = deepcopy(actual); m = pub.manifest; entry = next(r for r in m['artifacts'] if r['kind']=='detail')
    if fault=='mode': m['manifest_version']='1.0.0'
    elif fault=='source': m['source']['producer_id']='foreign'
    elif fault=='capacity': m['capacity_profile']='foreign'
    elif fault=='owner': entry['host_id']='h-'+'f'*64
    elif fault=='path': entry['path']='../outside'
    elif fault=='version': entry['format_version']='2.0.0'
    elif fault=='digest': entry['sha256']='f'*64
    elif fault=='missing': pub.artifacts.pop(entry['path'])
    elif fault=='extra': pub.artifacts['index.html']=b'forged'
    elif fault=='duplicate': m['artifacts'].append(deepcopy(entry))
    else: entry['required']=False
    before=f.disk(root)
    with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_INVALID$'): ca._assemble_v3_render_payload(pub)
    assert f.disk(root)==before


@pytest.mark.parametrize('fault',['foreign-state','slot-name','slot-owner','slot-extra','crypto-ref','unsafe-href',
                                   'cert-digest','cert-date','cert-role','summary-owner','projection-version','buffer-name'])
def test_v7_reject_after_actual_assembly(root,actual,monkeypatch,fault):
    fn=ca._assemble_v3_buffers; before,snapshot=f.disk(root),deepcopy(actual)
    def inject(published):
        # Faults are injected only after the genuine completed 3a admission.
        # Use a copy of the snapshot for metadata mutation (never disk).
        state=fn(published); cp,ap=state.batch.crypto_projection,state.batch.asset_projection
        if fault=='foreign-state': return state._replace(published=deepcopy(published))
        if fault.startswith('slot-'):
            row=next(r for r in published.manifest['artifacts'] if r['kind']=='detail')
            if fault=='slot-name': row['path']='foreign.json'
            elif fault=='slot-owner': row['host_id']='h-'+'f'*64
            else: published.artifacts['extra.json']=b'x'
        elif fault=='crypto-ref': cp['algorithms']['groups'][0]['evidence_ids']=['e-'+'f'*64]
        elif fault=='unsafe-href': cp['algorithms']['groups'][0]['backlink']='https://example.invalid/foreign'
        elif fault=='cert-digest': next(iter(ap['occurrences'].values()))['detail_sha256']='f'*64
        elif fault=='cert-date': next(iter(ap['occurrences'].values()))['certificate_metadata']['not_after']='2030-01-01T00:00:00Z'
        elif fault=='cert-role': next(iter(ap['occurrences'].values()))['role_evidence_ids']['certificate']='e-'+'f'*64
        elif fault=='summary-owner': next(iter(state.summary['assets'].values()))['host_id']='h-'+'f'*64
        elif fault=='projection-version': ap['projection_version']=True
        else: state.buffers.files['unknown.html']=state.buffers.files.pop('coverage.html')
        return state
    monkeypatch.setattr(ca,'_assemble_v3_buffers',inject)
    pub=deepcopy(actual)
    with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_INVALID$'): ca._assemble_v3_render_payload(pub)
    assert actual==snapshot and f.disk(root)==before


def test_v7_explicit_context_and_template(root,actual,monkeypatch,tmp_path):
    state=ca._assemble_v3_buffers(actual); ctx=render._V3RenderContext(actual,state)
    opts=dict(page_limit=ca._MAX_HTML,html_limit=ca._MAX_HTML_TOTAL,bundle_limit=ca._MAX_BUNDLE,
              json_limit=ca._MAX_JSON,downloads=state.downloads,reverse_inputs=(ctx.assets,ctx.summary))
    for mode in ({}, {'v3_context':{}}, {'v3_context':ctx,'portal_v6':True}):
        with pytest.raises(store.StoreError): render._render_v5_core(actual,ctx.crypto,**opts,**mode)
    for mode in ({}, {'v3_context':{}}, {'v3_context':ctx}):
        with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_INVALID$'):
            search._render_search_page(actual,deepcopy(ctx.crypto),ctx.assets,ctx.summary,
                page_limit=ca._MAX_HTML,html_limit=ca._MAX_HTML_TOTAL,bundle_limit=ca._MAX_BUNDLE,**mode)
    before=f.disk(root)
    missing=tmp_path/'invalid-templates'; missing.mkdir()
    (missing/'portal.css').write_bytes(b'body{}')
    monkeypatch.setattr(render,'_TEMPLATES',missing)
    with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_INVALID$'): ca._assemble_v3_render_payload(actual)
    assert f.disk(root)==before


@pytest.fixture
def disabled(root,monkeypatch):
    return _noncomplete(root,monkeypatch,'disabled')


@pytest.mark.parametrize('cap',['bundle','html','json','css','pair','csv'])
def test_v7_actual_remaining_exact(root,disabled,monkeypatch,cap):
    pub=disabled; before=f.disk(root); payload=ca._assemble_v3_render_payload(pub)
    marker=len(render._V7_MARKER)
    if cap=='bundle': mod,name,n=ca,'_MAX_BUNDLE',sum(r['size'] for r in payload.entries)+marker
    elif cap=='html': mod,name,n=ca,'_MAX_HTML_TOTAL',len(payload.index)+marker+sum(len(b) for p,b in payload.files.items() if p.endswith('.html'))
    elif cap=='json': mod,name,n=ca,'_MAX_JSON',max(len(payload.files[p]) for p in (*ca._JSON,'crypto_indexes.json'))
    elif cap=='css': mod,name,n=render,'_MAX_CSS',len(payload.css)
    elif cap=='pair': mod,name,n=ca,'_MAX_CBOM_PAIR',max(sum(len(payload.files[h+s]) for s in ('.cbom.json','.cbom.provenance.json')) for h in pub.manifest['expected_host_ids'])
    else: mod,name,n=ca,'_MAX_CSV_TOTAL',sum(len(payload.files[p]) for p in ca._CSV)
    monkeypatch.setattr(mod,name,n)
    assert ca._assemble_v3_render_payload(pub)==payload
    monkeypatch.setattr(mod,name,n-1)
    with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_SIZE_LIMIT$'): ca._assemble_v3_render_payload(pub)
    assert f.disk(root)==before


def test_v7_actual_root_marker_and_search_remaining(root,disabled,monkeypatch):
    pub=disabled; payload=ca._assemble_v3_render_payload(pub); state=ca._assemble_v3_buffers(pub)
    ctx=render._V3RenderContext(pub,state); marker=len(render._V7_MARKER); n=len(payload.index)+marker
    opts=dict(html_limit=ca._MAX_HTML_TOTAL,bundle_limit=ca._MAX_BUNDLE,json_limit=ca._MAX_JSON,
        downloads=state.downloads,reverse_inputs=(ctx.assets,ctx.summary),v3_context=ctx)
    assert render._render_v5_core(pub,ctx.crypto,page_limit=n,**opts)[0]==payload.index
    with pytest.raises(store.StoreError,match='^PORTAL_SIZE_LIMIT$'): render._render_v5_core(pub,ctx.crypto,page_limit=n-1,**opts)
    raw=payload.files['search.html']; limit=len(raw)
    assert search._render_search_page(pub,ctx.crypto,ctx.assets,ctx.summary,page_limit=ca._MAX_HTML,
        html_limit=limit,bundle_limit=limit,v3_context=ctx)==raw
    with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        search._render_search_page(pub,ctx.crypto,ctx.assets,ctx.summary,page_limit=ca._MAX_HTML,
            html_limit=limit-1,bundle_limit=limit,v3_context=ctx)
    fn=search._render_search_page
    def remaining(*args,**kwargs):
        assert kwargs['html_limit']==kwargs['bundle_limit']==limit
        return fn(*args,**kwargs)
    monkeypatch.setattr(ca,'_MAX_HTML_TOTAL',sum(len(b) for n,b in payload.files.items() if n.endswith('.html'))+len(payload.index)+marker)
    monkeypatch.setattr(ca,'_MAX_BUNDLE',sum(r['size'] for r in payload.entries)+marker)
    monkeypatch.setattr(search,'_render_search_page',remaining)
    assert ca._assemble_v3_render_payload(pub)==payload


def test_v7_actual_row_and_membership_limits(root,disabled,monkeypatch):
    pub=disabled; before=f.disk(root); payload=ca._assemble_v3_render_payload(pub)
    count=sum(map(len,old_search.HTML(payload.files['search.html']).rows.values()))
    with monkeypatch.context() as mp:
        mp.setattr(search,'_MAX_ROWS',count)
        assert ca._assemble_v3_render_payload(pub)==payload
        mp.setattr(search,'_MAX_ROWS',count-1)
        with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_SIZE_LIMIT$'): ca._assemble_v3_render_payload(pub)
    for budget,mod,name in ((search._Budget,search,'_MAX_MEMBERSHIPS'),(crypto._PivotBudget,crypto,'_MAX_PIVOT_MEMBERSHIPS')):
        used=[]; original=budget.charge
        def charge(self,count=1): original(self,count); used.append(self.used)
        with monkeypatch.context() as mp:
            mp.setattr(budget,'charge',charge)
            assert ca._assemble_v3_render_payload(pub)==payload
            assert used
        with monkeypatch.context() as mp:
            mp.setattr(mod,name,max(used)); assert ca._assemble_v3_render_payload(pub)==payload
            mp.setattr(mod,name,max(used)-1)
            with pytest.raises(store.StoreError,match='^PORTAL_PAYLOAD_SIZE_LIMIT$'): ca._assemble_v3_render_payload(pub)
    assert f.disk(root)==before


def test_v7_existing_html_cap_before_core(root, disabled, monkeypatch):
    pub = disabled; before = f.disk(root); old = ca._assemble_v3_payload(pub)
    limit = max(len(old.files[n]) for n in ca._HTML) - 1
    monkeypatch.setattr(render, '_MAX_HTML', limit)
    def deny(*args, **kwargs): pytest.fail('new core serializer called before cap admission')
    monkeypatch.setattr(render, '_render_v5_core', deny)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        ca._assemble_v3_render_payload(pub)
    assert f.disk(root) == before
