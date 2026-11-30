"""C4b-4 actual synthetic Store -> pinned V7 publication -> mixed history.

Fault injection exercises named local failure boundaries; no remote hosts,
new producer, browser certification or altered original assertions.
"""
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import json
import os
from pathlib import Path
import shutil
from types import MappingProxyType

import pytest

import test_portal_v3_render_payload as old
import test_portal_v3_payload as a
import test_portal_v3_projections as fixtures
import test_cbom_v3_generation as f
import test_run_store_v3_native as native
import test_portal_generation_c as legacy
import test_portal_search as old_search
from test_run_catalog import catalog_state
from tools import (cbom_generation as cbom, cbom_validation as validation,
                   portal_generation_c as assembler, render_portal as portal,
                   run_catalog as catalog, run_store as store, run_store_v3 as v3,
                   run_store_v2 as v2)


@pytest.fixture
def root(tmp_path):
    root = tmp_path / 'reports'; root.mkdir(mode=0o700); return root


@pytest.fixture
def small(root, monkeypatch):
    pub = old._noncomplete(root, monkeypatch, 'disabled')
    rid = pub.manifest['run_id']
    catalog.build_catalog(root, with_v3=True)
    return pub, rid, root / rid


def row(root, rid):
    return legacy._cc_row(root, rid)


def snapshot(root):
    return catalog_state(root)


def write(path, raw):
    path.write_bytes(raw); path.chmod(0o600)


def inode_replace(path, elsewhere):
    raw = path.read_bytes(); path.rename(elsewhere); write(path, raw)


def verify_receipt(run, pub):
    index, css = (run/'index.html').read_bytes(), (run/'portal.css').read_bytes()
    assert index.startswith(portal._V7_MARKER) and index.count(portal._V7_MARKER) == 1
    gen = run/portal._V7_GENERATION
    pages = {p.name:p.read_bytes() for p in sorted(gen.iterdir()) if p.name != portal._RECEIPT}
    raw = (gen/portal._RECEIPT).read_bytes(); receipt = json.loads(raw)
    assert receipt == {'format':7, 'run_id':pub.manifest['run_id'],
        'manifest_sha256':f.digest((run/'run_manifest.json').read_bytes()),
        'index_sha256':f.digest(index),'css_sha256':f.digest(css),
        'pages':[dict(name=n,size=len(b),sha256=f.digest(b)) for n,b in sorted(pages.items())]}
    assert raw == store._json_bytes(receipt)
    assert len(pages) + 3 == 17 + 3*len(pub.manifest['expected_host_ids'])
    actual = dict(pages, **{'index.html':index,'portal.css':css,portal._RECEIPT:raw})
    portal._v5_check_sizes(portal._v7_layout(pub.manifest['expected_host_ids']),{n:len(b) for n,b in actual.items()})
    for p in [gen,*gen.iterdir(),run/'index.html',run/'portal.css']:
        assert p.stat().st_mode & 0o777 == (0o700 if p.is_dir() else 0o600)
    # Test the bytes actually downloaded/rendered, not a simulated publication.
    buffers = assembler._RenderPayload(pub.manifest['run_id'], index[len(portal._V7_MARKER):],css,pages,
        assembler._entries({'index.html':index[len(portal._V7_MARKER):],'portal.css':css,
                           **{'portal-v7/'+n:b for n,b in pages.items()}}))
    old._check_render(pub,buffers,assembler._assemble_v3_payload(pub))
    return pages


def test_v7_public_actual_end_to_end(root, tmp_path, monkeypatch, capsys):
    pub = fixtures.publish(root,a.combined(),monkeypatch); rid = pub.manifest['run_id']; run = root/rid
    # Mixed old history uses real original Store fixtures, not modified version labels.
    old_runs = [legacy._cb2a_publication(root,tmp_path,k) for k in ('legacy','native-v1','c1-assessed')]
    before = f.disk(run)
    catalog.build_catalog(root)
    assert row(root,rid)['publication_status'] == 'INVALID'
    catalog.build_catalog(root,with_v3=True)
    assert row(root,rid)['portal_status'] == 'NOT_GENERATED' and f.disk(run)==before
    first = snapshot(root)
    with pytest.raises(store.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'): catalog.build_catalog(root)
    assert snapshot(root)==first
    for original in old_runs:
        old_rid=original.manifest['run_id']
        portal.render_run(root,old_rid,with_portal_search=True)
    catalog.build_catalog(root,with_v3=True)
    old_disk={p.manifest['run_id']:f.disk(root/p.manifest['run_id']) for p in old_runs}
    counts=Counter(); trusted=[]
    def wrap(mod,name):
        fn=getattr(mod,name)
        def call(*args,**kw):
            counts[name]+=1
            if name=='_assemble_v3_render_payload': assert args[0] is trusted[-1]
            result=fn(*args,**kw)
            if name=='_read_bound': trusted.append(result[0])
            return result
        return call
    with monkeypatch.context() as mp:
        for mod,name in ((v3,'_read_bound'),(v3.Writer,'_replay'),(assembler,'_assemble_v3_render_payload'),
                         (validation,'validate_cbom_bytes'),(validation,'_reference_integrity')):
            mp.setattr(mod,name,wrap(mod,name))
        def denied(*args,**kw): pytest.fail('unexpected public open/recover')
        for name in ('open_v3','recover_v3','_open_v3','_recover_v3'):
            mp.setattr(store.RunStore,name,denied)
        assert portal.main(['--report-root',str(root),'--run-id',rid,'--with-portal-v7','--with-portal-search'])==0
        assert capsys.readouterr().out=='PORTAL_RENDERED\n'
        h=len(pub.manifest['expected_host_ids'])
        assert counts=={'_read_bound':1,'_replay':1,'_assemble_v3_render_payload':1,
                        'validate_cbom_bytes':h,'_reference_integrity':h}
        counts.clear(); trusted.clear()
        # Isolate the V3 call counts while still building the actual mixed catalog.
        original=portal._render_v7
        assert catalog.main(['--report-root',str(root),'--with-v3'])==0
        assert capsys.readouterr().out=='CATALOG_PUBLISHED\n'
        assert counts['_read_bound']==counts['_replay']==counts['_assemble_v3_render_payload']==1
        assert counts['validate_cbom_bytes']>=h and counts['_reference_integrity']>=h
    assert row(root,rid)['portal_generation']=='portal-v7' and row(root,rid)['href']==rid+'/index.html'
    for p in old_runs:
        old_rid=p.manifest['run_id']; assert row(root,old_rid)['portal_status']=='AVAILABLE'
        assert f.disk(root/old_rid)==old_disk[old_rid]
    assert catalog.main(['--report-root',str(root),'--check'])==0
    assert capsys.readouterr().out=='CATALOG_CONSISTENT\n'
    assert rid+'/index.html' in old_search.HTML((root/'index.html').read_bytes()).links
    pages=verify_receipt(run,pub)
    assert all(f.disk(run)[k]==value for k,value in before.items())
    with store.RunStore(root) as s:
        assert s.open_v3(rid)==pub
        with pytest.raises(store.StoreError):s.open(rid)
        with pytest.raises(store.StoreError,match='ALREADY_PUBLISHED'):s.recover_v3(rid)
        for hid in pub.manifest['expected_host_ids']:
            bom,prov=cbom.build_cbom_v3_bytes(s,rid,hid)
            assert (bom,prov)==(pages[hid+'.cbom.json'],pages[hid+'.cbom.provenance.json'])
            assert validation.validate_cbom_bytes(bom)==validation.ValidationResult()
    after=f.disk(run); first=snapshot(root)
    for kw in ({},{'with_portal_search':True},{'with_portal_v5':True}):
        with pytest.raises(store.StoreError):portal.render_run(root,rid,**kw)
    with pytest.raises(store.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):catalog.build_catalog(root)
    assert f.disk(run)==after and snapshot(root)==first
    # An explicit exact no-op is independent of catalog consistency/lock.
    with (root/catalog.LOCK).open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        portal.render_run(root,rid,with_portal_v7=True,refresh_portal=True,with_history=True)
    assert f.disk(run)==after


@pytest.mark.parametrize('kind',['mixed','disabled','recovery'])
def test_v7_public_actual_noncomplete(root,monkeypatch,kind):
    pub=old._noncomplete(root,monkeypatch,kind);rid=pub.manifest['run_id'];run=root/rid;before=f.disk(run)
    catalog.build_catalog(root,with_v3=True);portal.render_run(root,rid,with_portal_v7=True)
    after=f.disk(run);catalog.build_catalog(root,with_v3=True);assert f.disk(run)==after
    assert row(root,rid)['portal_status']=='AVAILABLE' and row(root,rid)['run_state']==pub.manifest['run_state']
    assert row(root,rid)['missing_artifact_count']==len(pub.manifest['missing_artifacts'])
    verify_receipt(run,pub)
    assert all(after[k]==v for k,v in before.items())
    with store.RunStore(root) as s: assert s.open_v3(rid)==pub
    if kind=='recovery':
        assert pub.assessed is None
        assert sorted(h['attempt_status'] for h in pub.manifest['hosts'])==['ATTEMPTED','NOT_ATTEMPTED','UNKNOWN']


def test_v7_opt_in_version_and_flags(root,tmp_path,monkeypatch,small):
    pub,rid,run=small; before=f.disk(run);cat=snapshot(root)
    with pytest.raises(store.StoreError,match='INVALID_PORTAL_V7_FLAG'):portal.render_run(root,rid,with_portal_v7=1)
    with pytest.raises(store.StoreError,match='INVALID_V3_FLAG'):catalog.build_catalog(root,with_v3=1)
    p=legacy._cb2a_publication(root,tmp_path,'legacy');old_rid=p.manifest['run_id']
    other=f.disk(root/old_rid)
    with pytest.raises(store.StoreError):portal.render_run(root,old_rid,with_portal_v7=True)
    assert f.disk(root/old_rid)==other and f.disk(run)==before and snapshot(root)==cat
    with store.RunStore(root) as s,s._locked_run(rid,shared=False):
        with pytest.raises(store.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):catalog.build_catalog(root)
        with pytest.raises(store.StoreError,match='RUN_BUSY'):portal.render_run(root,rid,with_portal_v7=True)
    assert snapshot(root)==cat


@pytest.mark.parametrize('boundary',['page','receipt','stable','after-switch'])
def test_v7_fault_exact_retry(root,small,monkeypatch,boundary):
    pub,rid,run=small;before=f.disk(run);cat=snapshot(root);hit=[]
    put,sync=store._write,store._sync
    with monkeypatch.context() as mp:
        def fail(fd,name,raw,device,**kw):
            if (boundary=='page' and name=='search.html' or boundary=='receipt' and name==portal._RECEIPT
                    or boundary=='stable' and name=='index.html'):
                hit.append(name);raise store.StoreError('STORE_IO')
            return put(fd,name,raw,device,**kw)
        def durable(fd):
            if boundary=='after-switch' and portal._identity(fd)==(run.stat().st_dev,run.stat().st_ino) and (run/'index.html').exists():
                hit.append('sync');raise store.StoreError('DURABILITY_UNCONFIRMED')
            return sync(fd)
        mp.setattr(store,'_write',fail);mp.setattr(store,'_sync',durable)
        with pytest.raises(store.StoreError,match='DURABILITY_UNCONFIRMED' if boundary=='after-switch' else 'STORE_IO'):
            portal.render_run(root,rid,with_portal_v7=True)
    assert hit and (run/'index.html').exists()==(boundary=='after-switch') and snapshot(root)==cat
    partial=f.disk(run);assert all(partial[k]==v for k,v in before.items())
    with store.RunStore(root) as s:assert s.open_v3(rid)==pub
    portal.render_run(root,rid,with_portal_v7=True)
    assert all(f.disk(run)[k]==v for k,v in partial.items())
    verify_receipt(run,pub);catalog.build_catalog(root,with_v3=True);assert row(root,rid)['portal_status']=='AVAILABLE'


@pytest.mark.parametrize('fault',['root','run','lock','core','plan','frozen','checkpoint','catalog-slot','target'])
def test_v7_shared_binding_drift(root,small,tmp_path,monkeypatch,fault):
    pub,rid,run=small;actual=portal._render_v7
    if fault=='target':
        _,css,pages,_=actual(pub,(run/'run_manifest.json').read_bytes())
        write(run/'portal.css',css);(run/portal._V7_GENERATION).mkdir(mode=0o700)
        write(run/portal._V7_GENERATION/'search.html',pages['search.html'])
    moved=tmp_path/'displaced';hit=[]
    def drift(*args):
        value=actual(*args);hit.append(fault)
        if fault in ('root','run','target'):
            p={'root':root,'run':run,'target':run/portal._V7_GENERATION}[fault]
            p.rename(moved);shutil.copytree(moved,p)
        else:
            p={'lock':run/'.writer.lock','core':run/'evidence.json','plan':run/'prepared.json',
               'frozen':run/v2.FROZEN_FILE,'checkpoint':next((run/'checkpoints').glob('*.json')),
               'catalog-slot':root/catalog.JSON}[fault]
            inode_replace(p,moved)
        return value
    monkeypatch.setattr(portal,'_render_v7',drift)
    with pytest.raises(store.StoreError):portal.render_run(root,rid,with_portal_v7=True)
    assert hit==[fault] and not (run/'index.html').exists()
    assert not (moved/'index.html').exists() if fault in ('run','target') else True


@pytest.mark.parametrize('fault',['page','css','generation','core','plan','checkpoint'])
def test_v7_switch_binding_drift(root,small,tmp_path,monkeypatch,fault):
    pub,rid,run=small;put=store._write;hit=[]
    def drift(fd,name,raw,device,**kw):
        if name=='index.html':
            hit.append(fault);dest=tmp_path/'detached'
            if fault=='generation':
                path=run/portal._V7_GENERATION;path.rename(dest);shutil.copytree(dest,path)
            else:
                p={'page':run/portal._V7_GENERATION/'search.html','css':run/'portal.css',
                   'core':run/'evidence.json','plan':run/'prepared.json',
                   'checkpoint':next((run/'checkpoints').glob('*.json'))}[fault]
                inode_replace(p,dest)
        return put(fd,name,raw,device,**kw)
    monkeypatch.setattr(store,'_write',drift)
    with pytest.raises(store.StoreError):portal.render_run(root,rid,with_portal_v7=True)
    assert hit==[fault] and not (run/'index.html').exists()


def test_v7_noreplace_and_lock_order(root,small,monkeypatch):
    pub,rid,run=small;history,render,rename=catalog._history_root,portal._render_v7,store._rename_noreplace
    observed=[]
    def probe(path,held):
        with path.open('rb') as fd:
            if held:
                with pytest.raises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            else:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    @contextmanager
    def catalog_first(path):
        probe(run/'.writer.lock',False);observed.append('probe-released')
        with history(path) as value:yield value
    def assembly(*args):
        probe(root/catalog.LOCK,True);observed.append('catalog-held');return render(*args)
    def collide(srcfd,src,dstfd,dst):
        if dst=='index.html':
            probe(root/catalog.LOCK,True);probe(run/'.writer.lock',True);observed.append('switch-held')
            write(run/'index.html',b'foreign stable index')
        return rename(srcfd,src,dstfd,dst)
    with monkeypatch.context() as mp:
        mp.setattr(catalog,'_history_root',catalog_first);mp.setattr(portal,'_render_v7',assembly)
        mp.setattr(store,'_rename_noreplace',collide)
        with pytest.raises(store.StoreError,match='ALREADY_EXISTS'):portal.render_run(root,rid,with_portal_v7=True)
    assert observed==['probe-released','catalog-held','switch-held']
    assert (run/'index.html').read_bytes()==b'foreign stable index';before=f.disk(run)
    with pytest.raises(store.StoreError):portal.render_run(root,rid,with_portal_v7=True,refresh_portal=True)
    assert f.disk(run)==before
    catalog.build_catalog(root,with_v3=True);assert row(root,rid)['portal_status']=='INVALID'


@pytest.mark.parametrize('fault',['page','receipt','marker','partial','symlink','hardlink','mode','foreign','empty','core'])
def test_v7_catalog_invalid_vs_unverified(root,small,tmp_path,fault):
    pub,rid,run=small
    if fault=='partial':
        write(run/'portal.css',portal._render_css())
    else:
        portal.render_run(root,rid,with_portal_v7=True);gen=run/portal._V7_GENERATION;page=gen/'search.html'
        if fault=='page':page.write_bytes(page.read_bytes()+b' ')
        elif fault=='receipt':(gen/portal._RECEIPT).write_bytes(b'{}')
        elif fault=='marker':(run/'index.html').write_bytes(b'wrong marker')
        elif fault=='symlink':page.unlink();page.symlink_to(tmp_path/'no-read')
        elif fault=='hardlink':(tmp_path/'hardlink').hardlink_to(page)
        elif fault=='mode':page.chmod(0o644)
        elif fault=='foreign':write(gen/'foreign.html',b'foreign')
        elif fault=='empty':page.write_bytes(b'')
        elif fault=='core':(run/'evidence.json').write_bytes(b'{}')
    # lstat-based tree metadata/bytes without following an unsafe symlink.
    def disk():
        return {str(p.relative_to(run)):(p.lstat().st_ino,p.lstat().st_mode,
                os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None) for p in run.rglob('*')}
    before=disk();catalog.build_catalog(root,with_v3=True);assert disk()==before
    actual=row(root,rid)
    if fault in ('page','receipt','marker','partial'):
        assert actual['publication_status']=='PUBLISHED' and actual['portal_status']=='INVALID'
        with store.RunStore(root) as s:assert s.open_v3(rid)==pub
    else: assert actual['publication_status']=='INVALID' and actual['portal_status']=='NOT_VERIFIED'
    assert actual['href'] is None
    if fault=='partial':
        portal.render_run(root,rid,with_portal_v7=True)
        assert all(disk()[k]==v for k,v in before.items())
        catalog.build_catalog(root,with_v3=True);assert row(root,rid)['portal_status']=='AVAILABLE'
    else:
        with pytest.raises(store.StoreError):portal.render_run(root,rid,with_portal_v7=True)
        assert disk()==before


@pytest.mark.parametrize('cap',['receipt','bundle'])
def test_v7_publication_exact_caps(root,small,monkeypatch,cap):
    pub,rid,run=small;index,css,pages,receipt=portal._render_v7(pub,(run/'run_manifest.json').read_bytes())
    limit=len(receipt) if cap=='receipt' else sum(map(len,(index,css,receipt,*pages.values())))
    mod,name=(portal,'_MAX_V5_RECEIPT') if cap=='receipt' else (assembler,'_MAX_BUNDLE')
    before=f.disk(run);cat=snapshot(root)
    with monkeypatch.context() as mp:
        mp.setattr(mod,name,limit-1)
        with pytest.raises(store.StoreError,match='PORTAL_PAYLOAD_SIZE_LIMIT'):portal.render_run(root,rid,with_portal_v7=True)
        assert f.disk(run)==before and snapshot(root)==cat
        mp.setattr(mod,name,limit);portal.render_run(root,rid,with_portal_v7=True)
        catalog.build_catalog(root,with_v3=True);assert row(root,rid)['portal_status']=='AVAILABLE'


def test_v7_catalog_exact_budget(root,small,monkeypatch):
    pub,rid,run=small;portal.render_run(root,rid,with_portal_v7=True);catalog.build_catalog(root,with_v3=True)
    # The closed source + replay + active V7 bytes, not the unindexed stage.
    fixed=['run_manifest.json','journal.json','prepared.json',v2.FROZEN_FILE,'index.html','portal.css']
    total=sum((run/n).stat().st_size for n in fixed)+sum(len(b) for b in pub.artifacts.values())
    total+=sum(p.stat().st_size for p in (run/'checkpoints').glob('*.json'))
    total+=sum(p.stat().st_size for p in (run/portal._V7_GENERATION).iterdir())
    before=snapshot(root);data=f.disk(run)
    with monkeypatch.context() as mp:
        mp.setattr(catalog,'MAX_ADMITTED',total);catalog.build_catalog(root,with_v3=True)
        assert snapshot(root)==before and f.disk(run)==data
        mp.setattr(catalog,'MAX_ADMITTED',total-1)
        def denied(*args,**kw):pytest.fail('replayed after admission overflow')
        mp.setattr(v3.Writer,'_replay',denied)
        with pytest.raises(store.StoreError,match='CATALOG_CAPACITY'):catalog.build_catalog(root,with_v3=True)
        assert snapshot(root)==before and f.disk(run)==data


@pytest.mark.parametrize('cap',['checkpoint','checkpoint-total','core','source','derived','manifest','plan','frozen'])
def test_v7_catalog_safe_capacity_before_replay(root,small,monkeypatch,cap):
    pub,rid,run=small
    if cap=='derived':portal.render_run(root,rid,with_portal_v7=True);catalog.build_catalog(root,with_v3=True)
    before=snapshot(root);data=f.disk(run)
    cps=sorted((run/'checkpoints').glob('*.json'))
    if cap=='checkpoint':mod,name,n=v3,'CHECKPOINT_BYTES',max(p.stat().st_size for p in cps)
    elif cap=='checkpoint-total':mod,name,n=v3,'CHECKPOINT_TOTAL',sum(p.stat().st_size for p in cps)
    elif cap=='core':mod,name,n=v3,'CORE_BYTES',sum(len(b) for b in pub.artifacts.values())
    elif cap=='source':mod,name,n=v3,'FILES',len(pub.artifacts['evidence.json'])
    elif cap=='derived':mod,name,n=portal,'_MAX_CSS',(run/'portal.css').stat().st_size
    elif cap in ('manifest','plan'):mod,name,n=v3,'MANIFEST_BYTES',max((run/p).stat().st_size for p in ('prepared.json','journal.json','run_manifest.json'))
    else:
        mod,name,n=v2,'MAX_RULES',(run/v2.FROZEN_FILE).stat().st_size
    def value(k):
        return MappingProxyType({**v3.FILES,'evidence':('evidence.json',k)}) if cap=='source' else k
    with monkeypatch.context() as mp:
        mp.setattr(mod,name,value(n));catalog.build_catalog(root,with_v3=True)
        assert row(root,rid)['publication_status']=='PUBLISHED'
        mp.setattr(mod,name,value(n-1))
        mp.setattr(v3.Writer,'_replay',lambda *a,**kw:pytest.fail('replay after capacity overflow'))
        with pytest.raises(store.StoreError,match='CATALOG_CAPACITY'):catalog.build_catalog(root,with_v3=True)
        assert snapshot(root)==before and f.disk(run)==data


@pytest.mark.parametrize('unsafe',[False,True])
def test_v7_catalog_safe_vs_unsafe_checkpoint_size(root,small,monkeypatch,unsafe):
    _,rid,run=small;cp=next((run/'checkpoints').glob('*.json'));limit=cp.stat().st_size
    with cp.open('r+b') as stream:stream.truncate(limit+1)
    if unsafe:cp.chmod(0o644)
    before=snapshot(root)
    with monkeypatch.context() as mp:
        mp.setattr(v3,'CHECKPOINT_BYTES',limit)
        mp.setattr(v3.Writer,'_replay',lambda *a,**kw:pytest.fail('unadmitted checkpoint replay'))
        if unsafe:
            catalog.build_catalog(root,with_v3=True);assert row(root,rid)['publication_status']=='INVALID'
        else:
            with pytest.raises(store.StoreError,match='CATALOG_CAPACITY'):catalog.build_catalog(root,with_v3=True)
            assert snapshot(root)==before


def test_v7_catalog_required_and_unpublished_namespace(root, monkeypatch):
    with store.RunStore(root) as s:
        with native.start(s,[native.blank(0,'disabled')],monkeypatch): pass
        run=root/native.RID
        write(run/'portal.css',portal._render_css());before=f.disk(run)
        with pytest.raises(store.StoreError):s.recover_v3(native.RID)
        assert f.disk(run)==before
        with pytest.raises(store.StoreError):s.open_v3(native.RID)
        (run/'portal.css').unlink()
        pub=s.recover_v3(native.RID)
    before=f.disk(run)
    with pytest.raises(store.StoreError):portal.render_run(root,native.RID,with_portal_v7=True)
    assert f.disk(run)==before and not (root/catalog.HTML).exists()
    catalog.build_catalog(root,with_v3=True)
    portal.render_run(root,native.RID,with_portal_v7=True)
    catalog.build_catalog(root,with_v3=True)
    assert row(root,native.RID)['portal_status']=='AVAILABLE'
    with store.RunStore(root) as s:assert s.open_v3(native.RID)==pub


@pytest.mark.parametrize('wrong_metadata',[False,True])
def test_v7_catalog_declared_overflow_requires_typed_metadata(root,small,monkeypatch,wrong_metadata):
    pub,rid,run=small;before=snapshot(root)
    marker=deepcopy(pub.manifest)
    entry=next(e for e in marker['artifacts'] if e['kind']=='evidence')
    cap=entry['size'];entry['size']=cap+1
    if wrong_metadata:entry['required']=False
    plan=store._unseal((run/'prepared.json').read_bytes(),v3.MANIFEST_BYTES)
    plan['manifest']=marker
    write(run/'run_manifest.json',store._json_bytes(marker,v3.MANIFEST_BYTES))
    write(run/'prepared.json',store._seal(plan,v3.MANIFEST_BYTES))
    data=f.disk(run)
    with monkeypatch.context() as mp:
        mp.setattr(v3,'FILES',MappingProxyType({**v3.FILES,'evidence':('evidence.json',cap)}))
        mp.setattr(v3.Writer,'_replay',lambda *a,**kw:pytest.fail('unadmitted declared slot replay'))
        if wrong_metadata:
            catalog.build_catalog(root,with_v3=True)
            assert row(root,rid)['publication_status']=='INVALID'
        else:
            with pytest.raises(store.StoreError,match='CATALOG_CAPACITY'):catalog.build_catalog(root,with_v3=True)
            assert snapshot(root)==before
    assert f.disk(run)==data


def test_v7_actual_lock_transfer_drift(root,small,tmp_path,monkeypatch):
    _,rid,run=small;actual=store.RunStore._locked_v3_run;hit=[];cat=snapshot(root)
    @contextmanager
    def lease(self,run_id,*,shared):
        if not shared:
            hit.append(run_id)
            inode_replace(run/'prepared.json',tmp_path/'old-plan')
        with actual(self,run_id,shared=shared) as result:yield result
    monkeypatch.setattr(store.RunStore,'_locked_v3_run',lease)
    with pytest.raises(store.StoreError,match='ARTIFACT_CHANGED'):portal.render_run(root,rid,with_portal_v7=True)
    assert hit==[rid] and not (run/'index.html').exists() and snapshot(root)==cat


def test_v7_catalog_derived_drift_after_admission(root,small,tmp_path,monkeypatch):
    _,rid,run=small;portal.render_run(root,rid,with_portal_v7=True);catalog.build_catalog(root,with_v3=True)
    replay=v3.Writer._replay;hit=[]
    def drift(*args,**kw):
        hit.append(rid)
        inode_replace(run/portal._V7_GENERATION/'search.html',tmp_path/'old-page')
        return replay(*args,**kw)
    monkeypatch.setattr(v3.Writer,'_replay',drift)
    catalog.build_catalog(root,with_v3=True)
    assert hit==[rid] and row(root,rid)['publication_status']=='INVALID' and row(root,rid)['href'] is None


def test_v7_catalog_explicit_recovery_preserves_v7_opt_in(root,small):
    _,rid,run=small;portal.render_run(root,rid,with_portal_v7=True);catalog.build_catalog(root,with_v3=True)
    original=f.disk(run);(root/catalog.JSON).unlink()
    html=(root/catalog.HTML).read_bytes()
    with pytest.raises(store.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):catalog.build_catalog(root,recover=True)
    assert not (root/catalog.JSON).exists() and (root/catalog.HTML).read_bytes()==html
    catalog.build_catalog(root,recover=True,with_v3=True)
    assert catalog.check_catalog(root) and row(root,rid)['portal_status']=='AVAILABLE' and f.disk(run)==original


@pytest.fixture
def admitted_pre_v7(root, monkeypatch):
    with store.RunStore(root) as s:
        with native.start(s, [native.blank(0, 'disabled')], monkeypatch):
            pass
        pub = s.recover_v3(native.RID)
        assert s.open_v3(native.RID) == pub
    rid = pub.manifest['run_id']
    run = root / rid
    catalog.build_catalog(root, with_v3=True)
    admitted = row(root, rid)
    assert admitted['publication_status'] == 'PUBLISHED'
    assert admitted['portal_status'] == 'NOT_GENERATED'
    assert admitted['portal_generation'] is admitted['href'] is None
    assert admitted['manifest_sha256'] == f.digest((run / 'run_manifest.json').read_bytes())
    assert not (run / portal._V7_GENERATION).exists()
    return pub, rid, run


def _catalog_files(root):
    # Also works with exactly one stable slot missing during pair recovery.
    from test_run_catalog import stable, tree_bytes
    return stable(root), tree_bytes(root / catalog.GENERATIONS), sorted(
        p.name for p in (root / catalog.GENERATIONS).iterdir())


@pytest.mark.parametrize('fault', ['missing', 'invalid', 'busy-missing'])
def test_v7_catalog_prepublication_opt_in_original_counterexamples(root, admitted_pre_v7, fault, capsys):
    _, rid, run = admitted_pre_v7
    before = _catalog_files(root)
    if fault == 'invalid':
        write(run / 'run_manifest.json', b'{}')
    else:
        (run / 'run_manifest.json').unlink()
    from contextlib import ExitStack
    with ExitStack() as stack:
        if fault == 'busy-missing':
            s = stack.enter_context(store.RunStore(root))
            stack.enter_context(s._locked_run(rid, shared=False))
        damaged = f.disk(run)
        with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
            catalog.build_catalog(root)
        assert catalog.main(['--report-root', str(root)]) == 1
        out = capsys.readouterr()
        assert out.out == '' and out.err == 'CATALOG_V3_OPT_IN_REQUIRED\n'
        assert _catalog_files(root) == before and f.disk(run) == damaged
        assert catalog.check_catalog(root)
        catalog.build_catalog(root, with_v3=True)
        actual = row(root, rid)
        expected = {'missing': 'UNPUBLISHED_OR_INCOMPLETE', 'invalid': 'INVALID', 'busy-missing': 'BUSY'}[fault]
        assert actual['publication_status'] == expected
        assert actual['portal_status'] == 'NOT_VERIFIED' and actual['href'] is None
        assert actual['manifest_sha256'] is None and f.disk(run) == damaged
        assert catalog.check_catalog(root)


@pytest.mark.parametrize('slot', [catalog.JSON, catalog.HTML])
@pytest.mark.parametrize('fault', ['missing', 'invalid'])
def test_v7_catalog_prepublication_opt_in_half_pair(root, admitted_pre_v7, slot, fault, capsys):
    _, rid, run = admitted_pre_v7
    (root / slot).unlink()
    if fault == 'missing':
        (run / 'run_manifest.json').unlink()
    else:
        write(run / 'run_manifest.json', b'{}')
    before, damaged = _catalog_files(root), f.disk(run)
    with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
        catalog.build_catalog(root, recover=True)
    assert catalog.main(['--report-root', str(root), '--recover']) == 1
    assert capsys.readouterr().err == 'CATALOG_V3_OPT_IN_REQUIRED\n'
    assert _catalog_files(root) == before and not (root / slot).exists()
    assert f.disk(run) == damaged
    catalog.build_catalog(root, recover=True, with_v3=True)
    assert catalog.check_catalog(root)
    current = row(root, rid)
    assert current['publication_status'] == ('INVALID' if fault == 'invalid' else 'UNPUBLISHED_OR_INCOMPLETE')
    assert current['portal_status'] == 'NOT_VERIFIED' and current['href'] is None
    assert current['manifest_sha256'] is None and f.disk(run) == damaged


def test_v7_catalog_prepublication_opt_in_mixed_pair(root, admitted_pre_v7, monkeypatch):
    _, rid, run = admitted_pre_v7
    (run / 'run_manifest.json').unlink()
    replace = catalog._replace_slot
    with monkeypatch.context() as mp:
        def interrupt(fd, device, name, old, raw):
            if name == catalog.HTML:
                raise store.StoreError('STORE_IO')
            return replace(fd, device, name, old, raw)
        mp.setattr(catalog, '_replace_slot', interrupt)
        with pytest.raises(store.StoreError, match='STORE_IO'):
            catalog.build_catalog(root, with_v3=True)
    assert row(root, rid)['publication_status'] == 'UNPUBLISHED_OR_INCOMPLETE'
    with pytest.raises(store.StoreError, match='CATALOG_RECOVERY_REQUIRED'):
        catalog.check_catalog(root)
    before, damaged = _catalog_files(root), f.disk(run)
    with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
        catalog.build_catalog(root, recover=True)
    assert _catalog_files(root) == before and f.disk(run) == damaged
    catalog.build_catalog(root, recover=True, with_v3=True)
    assert catalog.check_catalog(root) and row(root, rid)['href'] is None
    assert f.disk(run) == damaged


@pytest.mark.parametrize('fault', ['missing', 'invalid', 'busy-missing'])
def test_v7_catalog_prepublication_opt_in_legacy_history_not_v3(root, monkeypatch, fault):
    from test_run_catalog import publish
    rid = 'prior-old-synthetic'
    pub = publish(root, monkeypatch, rid)
    assert pub.manifest['manifest_version'] == '1.0.0' and pub.manifest['run_kind'] == 'SYNTHETIC'
    catalog.build_catalog(root)
    assert row(root, rid)['publication_status'] == 'PUBLISHED' and row(root, rid)['portal_generation'] is None
    run = root / rid
    if fault == 'invalid':
        write(run / 'run_manifest.json', b'{}')
    else:
        (run / 'run_manifest.json').unlink()
    from contextlib import ExitStack
    with ExitStack() as stack:
        if fault == 'busy-missing':
            s = stack.enter_context(store.RunStore(root))
            stack.enter_context(s._locked_run(rid, shared=False))
        damaged = f.disk(run)
        catalog.build_catalog(root)
        assert catalog.check_catalog(root) and f.disk(run) == damaged
    result = row(root, rid)
    assert result['publication_status'] == {'missing':'UNPUBLISHED_OR_INCOMPLETE', 'invalid':'INVALID', 'busy-missing':'BUSY'}[fault]
    assert result['portal_status'] == 'NOT_VERIFIED' and result['href'] is None


@pytest.mark.parametrize('fault', ['wrong-hash', 'wrong-rid', 'wrong-version', 'unsafe-plan'])
def test_v7_catalog_prepublication_opt_in_unrelated_plan_is_not_history(root, tmp_path, monkeypatch, fault):
    # A real old admitted row plus a different real synthetic V3 plan, not a
    # fabricated trusted row. Even a correctly sealed different manifest
    # cannot authenticate that prior row's V3 identity.
    from test_run_catalog import publish
    prior = publish(root, monkeypatch, native.RID)
    assert prior.manifest['run_kind'] == 'SYNTHETIC' and prior.manifest['manifest_version'] == '1.0.0'
    catalog.build_catalog(root)
    assert row(root, native.RID)['manifest_sha256'] == f.digest(store._json_bytes(prior.manifest))
    other = tmp_path / 'other'; other.mkdir(mode=0o700)
    vpub = old._noncomplete(other, monkeypatch, 'disabled')
    source = other / vpub.manifest['run_id']; run = root / native.RID
    assert vpub.manifest['run_id'] == native.RID
    (run / 'run_manifest.json').unlink()
    journal = (source / 'journal.json').read_bytes()
    plan = store._unseal((source / 'prepared.json').read_bytes(), v3.MANIFEST_BYTES)
    if fault == 'wrong-rid':
        plan['manifest']['run_id'] = 'foreign-rid'
    elif fault == 'wrong-version':
        plan['manifest']['manifest_version'] = '1.0.0'
    write(run / 'journal.json', journal)
    write(run / 'prepared.json', store._seal(plan, v3.MANIFEST_BYTES))
    if fault == 'unsafe-plan':
        (run / 'prepared.json').chmod(0o644)
    before, damaged = _catalog_files(root), f.disk(run)
    # Option A: unrelated/unsafe metadata is unresolved, not proof of V3
    # or proof of the old digest. Only explicit revalidation may replace it.
    with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
        catalog.build_catalog(root)
    assert _catalog_files(root) == before and f.disk(run) == damaged
    assert catalog.check_catalog(root)
    catalog.build_catalog(root, with_v3=True)
    assert catalog.check_catalog(root) and f.disk(run) == damaged
    assert row(root, native.RID)['publication_status'] == 'UNPUBLISHED_OR_INCOMPLETE'
    assert row(root, native.RID)['href'] is None


def test_v7_catalog_prepublication_opt_in_protection_budget(root, admitted_pre_v7, monkeypatch):
    _, _, run = admitted_pre_v7
    write(run / 'run_manifest.json', b'{}')
    total = sum((run / n).stat().st_size for n in ('run_manifest.json', 'journal.json', 'prepared.json'))
    before, damaged = _catalog_files(root), f.disk(run)
    monkeypatch.setattr(v3.Writer, '_replay', lambda *a, **kw: pytest.fail('protection replayed core'))
    monkeypatch.setattr(catalog, 'MAX_ADMITTED', total)
    with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
        catalog.build_catalog(root)
    assert _catalog_files(root) == before and f.disk(run) == damaged
    monkeypatch.setattr(catalog, 'MAX_ADMITTED', total - 1)
    read = store._read
    def no_plan_read(parent, name, *a, **kw):
        if name == 'prepared.json':
            pytest.fail('protection read beyond aggregate admission budget')
        return read(parent, name, *a, **kw)
    monkeypatch.setattr(store, '_read', no_plan_read)
    with pytest.raises(store.StoreError, match='^CATALOG_CAPACITY$'):
        catalog.build_catalog(root)
    assert _catalog_files(root) == before and f.disk(run) == damaged


def test_v7_catalog_prepublication_opt_in_protection_drift(root, admitted_pre_v7, monkeypatch, tmp_path):
    _, _, run = admitted_pre_v7
    (run / 'run_manifest.json').unlink()
    before = _catalog_files(root)
    actual = store._read; hit = []
    def drift(parent, name, *a, **kw):
        raw = actual(parent, name, *a, **kw)
        if name == 'prepared.json':
            hit.append(name)
            inode_replace(run / name, tmp_path / 'detached-plan')
        return raw
    monkeypatch.setattr(store, '_read', drift)
    with pytest.raises(store.StoreError, match='^ARTIFACT_CHANGED$'):
        catalog.build_catalog(root)
    assert hit == ['prepared.json'] and _catalog_files(root) == before


def _matched_history(root, monkeypatch, kind):
    # Same real V1/V3 disabled-recovery fixture as the information-boundary
    # witness. The catalog has no version field; only the digest differs.
    import test_portal_overview as fixture
    import test_run_store_v2_certificate as v2f
    rid = v2f.RID
    with monkeypatch.context() as mp, store.RunStore(root) as s:
        if kind == 'V1':
            args = fixture.options(('NOT_ATTEMPTED',), native=True, required=True)
            args.update(run_id=rid, started_at=native.f.TIME, recorded_at=native.f.TIME)
            args['requested_flags'] = {t: dict.fromkeys(flags, False)
                                       for t, flags in args['requested_flags'].items()}
            with s.begin(**args):
                pass
            pub = s.recover(rid)
            assert s.open(rid) == pub
        else:
            mp.setattr(native, 'RID', rid)
            with native.start(s, [native.blank(0, 'disabled')], mp):
                pass
            pub = s.recover_v3(rid)
            assert s.open_v3(rid) == pub
    catalog.build_catalog(root, with_v3=(kind == 'V3'))
    admitted = row(root, rid)
    assert admitted['publication_status'] == 'PUBLISHED'
    assert admitted['run_kind'] == 'SYNTHETIC' and admitted['portal_status'] == 'NOT_GENERATED'
    assert admitted['portal_generation'] is admitted['href'] is None
    assert admitted['manifest_sha256'] == f.digest(store._json_bytes(pub.manifest))
    assert pub.manifest['manifest_version'] == ('1.0.0' if kind == 'V1' else '1.1.0')
    return rid, root / rid, admitted


def _lose_history_witness(run):
    for name in ('run_manifest.json', 'journal.json', 'prepared.json'):
        (run / name).unlink()


@pytest.mark.parametrize('missing_slot', [None, catalog.JSON, catalog.HTML])
def test_v7_catalog_prepublication_opt_in_option_a_matched_loss(root, tmp_path, monkeypatch, missing_slot, capsys):
    prior = []
    for kind in ('V1', 'V3'):
        reports = root if kind == 'V1' else tmp_path / 'v3-reports'
        if kind == 'V3':
            reports.mkdir(mode=0o700)
        rid, run, admitted = _matched_history(reports, monkeypatch, kind)
        prior.append(admitted)
        _lose_history_witness(run)
        if missing_slot:
            (reports / missing_slot).unlink()
        before, damaged = _catalog_files(reports), f.disk(run)
        recover = missing_slot is not None
        with monkeypatch.context() as mp:
            mp.setattr(store.RunStore, 'open', lambda *a, **kw: pytest.fail('history guard opened core'))
            mp.setattr(v3.Writer, '_replay', lambda *a, **kw: pytest.fail('history guard replayed core'))
            with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
                catalog.build_catalog(reports, recover=recover)
            args = ['--report-root', str(reports)] + (['--recover'] if recover else [])
            assert catalog.main(args) == 1
            assert capsys.readouterr().err == 'CATALOG_V3_OPT_IN_REQUIRED\n'
        assert _catalog_files(reports) == before and f.disk(run) == damaged
        if missing_slot:
            assert not (reports / missing_slot).exists()
        else:
            assert catalog.check_catalog(reports)
        catalog.build_catalog(reports, recover=recover, with_v3=True)
        assert catalog.check_catalog(reports) and f.disk(run) == damaged
        now = row(reports, rid)
        assert now['publication_status'] == 'UNPUBLISHED_OR_INCOMPLETE'
        assert now['portal_status'] == 'NOT_VERIFIED' and now['href'] is None
        assert now['manifest_sha256'] is None
        # Explicit revalidation may retire a prior row; no permanent marker.
        catalog.build_catalog(reports)
        assert catalog.check_catalog(reports)
    assert {k for k in prior[0] if prior[0][k] != prior[1][k]} == {'manifest_sha256'}


@pytest.mark.parametrize('fault', ['missing-run', 'unsafe-run', 'collision', 'busy-loss'])
def test_v7_catalog_prepublication_opt_in_option_a_short_circuit(root, tmp_path, admitted_pre_v7, fault):
    from contextlib import ExitStack
    _, rid, run = admitted_pre_v7
    detached = tmp_path / 'detached-run'
    with ExitStack() as stack:
        if fault in ('missing-run', 'unsafe-run'):
            run.rename(detached)
            if fault == 'unsafe-run':
                run.symlink_to(detached, target_is_directory=True)
        elif fault == 'collision':
            (root / rid.upper()).mkdir(mode=0o700)
        else:
            _lose_history_witness(run)
            s = stack.enter_context(store.RunStore(root))
            stack.enter_context(s._locked_run(rid, shared=False))
        before = _catalog_files(root)
        actual_run = detached if fault in ('missing-run', 'unsafe-run') else run
        damaged = f.disk(actual_run)
        for recover in (False, True):
            with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
                catalog.build_catalog(root, recover=recover)
            assert _catalog_files(root) == before and f.disk(actual_run) == damaged
        assert catalog.check_catalog(root)
        catalog.build_catalog(root, with_v3=True)
        assert catalog.check_catalog(root) and f.disk(actual_run) == damaged
        if fault == 'missing-run':
            assert not json.loads((root / catalog.JSON).read_bytes())['rows']
        else:
            now = row(root, rid)
            assert now['publication_status'] == ('BUSY' if fault == 'busy-loss' else 'INVALID')
            assert now['portal_status'] == 'NOT_VERIFIED' and now['href'] is None


def test_v7_catalog_prepublication_opt_in_option_a_two_digests(root, tmp_path, admitted_pre_v7, monkeypatch):
    from test_run_catalog import publish
    _, rid, run = admitted_pre_v7
    prior = row(root, rid)
    run.rename(tmp_path / 'detached-prior')
    old_pub = publish(root, monkeypatch, rid)
    assert old_pub.manifest['manifest_version'] == '1.0.0'
    replace = catalog._replace_slot
    with monkeypatch.context() as mp:
        def interrupt(fd, device, name, old, raw):
            if name == catalog.HTML:
                raise store.StoreError('STORE_IO')
            return replace(fd, device, name, old, raw)
        mp.setattr(catalog, '_replace_slot', interrupt)
        with pytest.raises(store.StoreError, match='STORE_IO'):
            catalog.build_catalog(root, with_v3=True)
    current = row(root, rid)
    assert current['publication_status'] == 'PUBLISHED' and current['manifest_sha256'] != prior['manifest_sha256']
    assert current['manifest_sha256'] == f.digest((run / 'run_manifest.json').read_bytes())
    assert current['portal_generation'] is current['href'] is None
    before, damaged = _catalog_files(root), f.disk(run)
    with monkeypatch.context() as mp:
        mp.setattr(store.RunStore, 'open', lambda *a, **kw: pytest.fail('unresolved prior digest opened core'))
        with pytest.raises(store.StoreError, match='^CATALOG_V3_OPT_IN_REQUIRED$'):
            catalog.build_catalog(root, recover=True)
    assert _catalog_files(root) == before and f.disk(run) == damaged
    catalog.build_catalog(root, recover=True, with_v3=True)
    assert catalog.check_catalog(root) and row(root, rid) == current
    catalog.build_catalog(root)
    assert catalog.check_catalog(root) and f.disk(run) == damaged


@pytest.mark.parametrize('missing_slot', [catalog.JSON, catalog.HTML])
def test_v7_catalog_prepublication_opt_in_option_a_proven_old_half_pair(root, monkeypatch, missing_slot):
    _, run, _ = _matched_history(root, monkeypatch, 'V1')
    (run / 'run_manifest.json').unlink()
    (root / missing_slot).unlink()
    damaged = f.disk(run)
    catalog.build_catalog(root, recover=True)
    assert catalog.check_catalog(root) and f.disk(run) == damaged
    now = row(root, run.name)
    assert now['publication_status'] == 'UNPUBLISHED_OR_INCOMPLETE'
    assert now['portal_status'] == 'NOT_VERIFIED' and now['href'] is None


def test_v7_catalog_prepublication_opt_in_option_a_proven_old_marker(root, monkeypatch):
    rid, run, _ = _matched_history(root, monkeypatch, 'V1')
    # Exact old marker proves historical type, not current core validity.
    (run / 'journal.json').unlink()
    (run / 'prepared.json').unlink()
    damaged = f.disk(run)
    catalog.build_catalog(root)
    assert catalog.check_catalog(root) and f.disk(run) == damaged
    now = row(root, rid)
    assert now['publication_status'] == 'INVALID' and now['href'] is None
