"""I1a R2: actual native synthetic worker and existing producer APIs.

Only fixed, private, synthetic inputs and trusted test-injected adapters.
No real transport, inventory, credentials or acquisition commands.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools import scan_collectors as bridge, evidence, assessment, openssl_runtime as ssl
from tools import platform, crypto_policy as policy, ssh_posture as ssh, cert_assets as cert
from test_batch import (batch, fixture, helper, cmd, selected_flags, _observe_native_queue, _signal_state,
                        transport_t2c_isolated, _t2c_local_receipt, _t2c_fresh_rejected)

RULES = assessment.load_rules((ROOT / 'config/assessment_rules.yml').read_bytes())
RUN = 'i1a-fixture'
HOST = 'host.example.invalid'
TIME = '2026-01-01T00:00:00Z'
ALL = selected_flags(bridge.PACKAGES, bridge.SSL, bridge.POLICY_FLAG, bridge.SSHD, bridge.KEYS, bridge.CERT_FLAG)


def platform_snapshot(distribution='OracleLinux'):
    return dict(facts_state='OK', facts=dict(distribution=distribution, os_family='RedHat',
        distribution_version='9.9', distribution_major_version='9', architecture='x86_64'),
        tools={k: [dict(state='OK', exists=True, isreg=True, islnk=False, executable=True) for _ in range(n)]
               for k, n in platform.TOOL_SLOTS.items()},
        rpms={k: dict(state='COLLECTED', reason='OK', rows=[[k, '9.9', '1', 'x86_64']]) for k in platform.PACKAGES}
        if distribution == 'OracleLinux' else {})


def ssl_snapshot(p, flags=ALL, partial=False):
    values = {'rpm-openssl': [['openssl', '3.5.5', '1', 'x86_64']],
              'rpm-openssl-libs': [['openssl-libs', '3.5.5', '1', 'x86_64']],
              'version': [['3.5.5', '3.5.5']],
              'providers': [[f'fixture-{i:03}', '3.5.5', 'active'] for i in range(p)],
              'kem': [['fixture-000', ['ML-KEM-768']]],
              'signature': [['fixture-000', ['ML-DSA-44']]],
              'tls-groups': [[None, ['X25519MLKEM768']]]}
    if partial and p:
        values['providers'][0][1] = None
    slots = {}
    for s, rows in values.items():
        enabled = flags[bridge.PACKAGES if s in ssl.PACKAGES else bridge.SSL]
        if not enabled:
            slots[s] = dict(state='NOT_SCANNED', reason='DISABLED_BY_USER', rc=None, rows=[])
        elif not rows:
            slots[s] = dict(state='UNKNOWN', reason='NO_OUTPUT', rc=0, rows=[])
        else:
            gap = s == 'providers' and partial
            slots[s] = dict(state='PARTIAL' if gap else 'COLLECTED', reason='FORMAT_GAP' if gap else 'OK', rc=0, rows=rows)
    return dict(flags={f: flags[f] for f in ssl.FLAGS}, platform_status='UNVERIFIED', slots=slots)


def policy_snapshot():
    rows = {s: policy.result('UNKNOWN', 'SOURCE_ABSENT') for s in policy.SCOPES}
    rows['profile-config'] = policy.result('COLLECTED', 'OK', [['profile', 'DEFAULT']])
    rows['profile-show'] = policy.result('COLLECTED', 'OK', [['profile', 'DEFAULT']], rc=0)
    rows['kernel-fips'] = policy.result('COLLECTED', 'OK', [['fips-enabled', False]])
    rows['local-overrides'] = policy.result('COLLECTED', 'OK', [['entry-count', 0]])
    return rows


def ssh_snapshot(flags=ALL, contexts=2):
    result = dict(flags={f: flags[f] for f in ssh.FLAGS}, platform_status='UNVERIFIED',
                  context_refs=['global-default', ssh.digest('ctx', ['fixture-second'])][:contexts], slots={})
    for s in ssh.slots(result):
        enabled = flags[bridge.KEYS if s == 'keys' else bridge.SSHD]
        state, reason = ('NOT_SCANNED', 'DISABLED_BY_USER') if not enabled else (
            ('UNKNOWN', 'KEY_FLAG_REQUIRED') if s.startswith('native-') and not flags[bridge.KEYS] else
            ('UNKNOWN', 'NATIVE_SAFETY_UNPROVEN') if s in ssh.CLIENTS or s.startswith('native-') else ('UNKNOWN', 'TOOL_UNAVAILABLE'))
        result['slots'][s] = dict(state=state, reason=reason, rc=None, rows=[], gaps=[])
    if flags[bridge.KEYS]:
        result['slots']['keys'] = dict(state='COLLECTED', reason='OK', rc=None, gaps=[], rows=[dict(
            source_ref='key-'+'a'*64, key_type='ssh-ed25519', bits=256, fingerprint_sha256='b'*64, grammar='KNOWN')])
    return result


def cert_snapshot(with_cert=True):
    roots = {s: dict(attempted=True, rc=0, entries=0, directories=0, skipped=0,
        root_target_id='src-'+hashlib.sha256(cert.ROOT_PATHS[s].encode()).hexdigest(), gaps=[], sources=[]) for s in cert.ROOTS}
    if with_cert:
        c = dict(fingerprint='c'*64, public_key_algorithm='rsaEncryption', public_key_bits=2048,
                 signature_inner='sha256WithRSAEncryption', signature_outer='sha256WithRSAEncryption',
                 issuer='CN=fixture-ca', subject='CN=fixture-cert', not_before=TIME,
                 not_after='2027-01-01T00:00:00Z', gaps=[])
        root = roots[cert.ROOTS[0]]
        root.update(entries=1, sources=[dict(source_id='src-'+'d'*64, target_id='src-'+'e'*64,
                      format='DER', gaps=[], blocks=[dict(rc=0, reason='OK', certificate=c)])])
    return dict(system_python_available=True, roots=roots)


def snapshots(p=2, flags=ALL, partial=False):
    return {bridge.PLATFORM: platform_snapshot(), bridge.OPENSSL: ssl_snapshot(p, flags, partial),
            bridge.POLICY: policy_snapshot(), bridge.SSH: ssh_snapshot(flags), bridge.CERT: cert_snapshot()}


def envelope(p=2, flags=ALL, target=HOST, partial=False):
    data = snapshots(p, flags, partial)
    rows = [dict(producer_id=prod, observed_at=TIME, reason_code='COMMAND_OK', rc=0,
                 cleanup_confirmed=True, snapshot=data[prod]) for prod in bridge.requested(flags)]
    return dict(handoff_version=1, run_id=RUN, target_id=target, connection='CONNECTED', records=rows)


def project(p=2, flags=ALL, target=HOST, partial=False):
    raw = bridge.wire_bytes(envelope(p, flags, target, partial))
    return bridge.normalize_handoff(bridge.read_wire(raw), RUN, target, flags, TIME, RULES)


@pytest.mark.parametrize('p', [0, 1, 2, 256])
def test_actual_projection_and_exact_scope(p):
    projection = project(p)
    assert projection.provider_count == p
    doc = projection.document
    evidence.validate_document(doc)
    assert evidence.parse_evidence_bytes(evidence.canonical_bytes(doc)) == evidence.parse_evidence_bytes(evidence.canonical_bytes(copy.deepcopy(doc)))
    assessed = assessment.evaluate_document(doc, RULES)
    assert evidence.canonical_bytes(assessed)
    out = projection.outcomes
    expected = {bridge.PLATFORM: 10, bridge.PACKAGES: 2, bridge.SSL: 5+p, bridge.POLICY_FLAG: 9,
                bridge.SSHD: 8, bridge.KEYS: 1, bridge.CERT_FLAG: 3, bridge.NGINX: 0, bridge.TLS: 0}
    assert {k: len(v['collection_ids']) for k,v in out.items()} == expected
    refs = {i for v in out.values() for i in v['collection_ids']}
    assert len(refs) == len(doc['collections']) == 38+p
    scopes = {ssl.key('openssl-provider', f'fixture-{i:03}') for i in range(p)}
    hid = doc['hosts'][0]['host_id']
    assert {evidence.collection_id(RUN, hid, bridge.OPENSSL, s) for s in scopes} <= set(out[bridge.SSL]['collection_ids'])
    assert all(c['source']['source_kind'] == 'SYNTHETIC' for c in doc['collections'])
    assert all(c['level'] not in ('L3','L4','L5') or c['assessment_state'] != 'PASS' for c in assessed['claims'])
    assert ssh.validate_details(doc, projection.companions[bridge.SSH], RULES) is None
    assert cert.validate_cert_details(doc, projection.companions[bridge.CERT], RULES) is None
    assert len(doc['assets']) == 2


def test_partial_provider_metadata_is_not_dropped():
    p = project(2, partial=True)
    assert len(p.outcomes[bridge.SSL]['collection_ids']) == 7
    cid = evidence.collection_id(RUN, p.document['hosts'][0]['host_id'], bridge.OPENSSL, ssl.key('openssl-provider','fixture-000'))
    assert next(c for c in p.document['collections'] if c['collection_id']==cid)['collection_state'] == 'PARTIAL'


@pytest.mark.parametrize('fault', ['257', 'duplicate', 'malformed', 'wrong-flags', 'claimed-p', 'wrong-order', 'foreign', 'extra-record', 'partial-record'])
def test_actual_bridge_rejects_invalid_typed_snapshots(fault):
    data = envelope()
    s = data['records'][1]['snapshot']
    if fault == '257':
        s['slots']['providers']['rows'] = ssl_snapshot(257)['slots']['providers']['rows']
    elif fault == 'duplicate':
        s['slots']['providers']['rows'].append(s['slots']['providers']['rows'][0].copy())
    elif fault == 'malformed':
        s['slots']['providers']['rows'][0][0] = 'bad name'
    elif fault == 'wrong-flags':
        s['flags'][bridge.SSL] = False
    elif fault == 'claimed-p':
        data['provider_count'] = 256
    elif fault == 'wrong-order':
        data['records'][0], data['records'][1] = data['records'][1], data['records'][0]
    elif fault == 'foreign':
        data['target_id'] = 'foreign.example.invalid'
    elif fault == 'extra-record':
        data['records'].append(copy.deepcopy(data['records'][-1]))
    else:
        data['records'].pop()
    with pytest.raises((bridge.BridgeError, evidence.EvidenceError, ValueError)):
        bridge.normalize_handoff(bridge.read_wire(bridge.wire_bytes(data)), RUN, HOST, ALL, TIME, RULES)


@pytest.mark.parametrize('fault', ['hash','partial','duplicate','foreign','wrong-run','receipt-extra','mode','symlink','hardlink','overflow','malformed','extra-slot'])
def test_private_handoff_receipt_and_files(tmp_path, monkeypatch, fault):
    monkeypatch.setattr(bridge.tempfile, 'tempdir', str(tmp_path))
    handoff = bridge.Handoff(RUN, [HOST])
    name,fd,_ = handoff.slots[HOST]
    path=Path(handoff.path)
    assert stat.S_IMODE(path.stat().st_mode)==0o700
    assert stat.S_IMODE(os.fstat(fd).st_mode)==0o600
    receipt=handoff.write(HOST, envelope())
    slot=path/name
    external=tmp_path/'external'
    external.write_bytes(b'unchanged')
    try:
        if fault=='hash':
            os.pwrite(fd,b'X',0)
        elif fault=='partial':
            os.ftruncate(fd, receipt['byte_count']-1)
        elif fault=='duplicate':
            assert handoff.read(HOST,receipt)==envelope()
        elif fault=='foreign':
            receipt['target_id']='foreign.example.invalid'
        elif fault=='wrong-run':
            receipt['run_id']='other-run'
        elif fault=='receipt-extra':
            receipt['path']=str(external)
        elif fault=='mode':
            os.fchmod(fd,0o644)
        elif fault=='symlink':
            slot.rename(path/'saved'); slot.symlink_to(external)
        elif fault=='hardlink':
            os.link(slot,tmp_path/'link')
        elif fault=='overflow':
            os.ftruncate(fd, bridge.MAX_WIRE+1)
        elif fault=='malformed':
            bad=b'{"x":1,"x":2}'
            os.ftruncate(fd,0); os.pwrite(fd,bad,0)
            receipt.update(byte_count=len(bad),sha256=hashlib.sha256(bad).hexdigest())
        elif fault=='extra-slot':
            with pytest.raises(bridge.BridgeError):
                handoff.write('foreign.example.invalid', envelope(target='foreign.example.invalid'))
            return
        with pytest.raises((bridge.BridgeError,OSError)):
            handoff.read(HOST,receipt)
    finally:
        assert external.read_bytes()==b'unchanged'
        # Explicitly undo test-only interference before closing. A separate
        # test below proves cleanup refuses a replaced file.
        if fault=='symlink':
            slot.unlink(); (path/'saved').rename(slot)
        if fault=='hardlink': (tmp_path/'link').unlink()
        if fault=='mode': os.fchmod(fd,0o600)
        assert handoff.close()
        assert not path.exists()


def test_cleanup_never_unlinks_replacement(tmp_path, monkeypatch):
    monkeypatch.setattr(bridge.tempfile, 'tempdir', str(tmp_path))
    h=bridge.Handoff(RUN,[HOST]); path=Path(h.path); slot=path/h.slots[HOST][0]
    external=tmp_path/'external'; external.write_bytes(b'unchanged')
    slot.rename(path/'saved'); slot.symlink_to(external)
    assert not h.close()
    assert slot.is_symlink() and external.read_bytes()==b'unchanged'
    slot.unlink(); (path/'saved').unlink(); path.rmdir()


@pytest.mark.parametrize('kind', ['directory', 'slot'])
def test_partial_handoff_initialization_closes_owned_fds(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(bridge.tempfile, 'tempdir', str(tmp_path))
    original_fstat = os.fstat
    opened = []
    failed = []

    def fail_once(fd):
        current = original_fstat(fd)
        if not failed and (stat.S_ISDIR(current.st_mode) if kind == 'directory' else
                           stat.S_ISREG(current.st_mode)):
            failed.append(fd)
            raise OSError('synthetic initial fstat failure')
        return current

    original_open = os.open

    def track_open(*args, **kwargs):
        fd = original_open(*args, **kwargs)
        opened.append(fd)
        return fd

    monkeypatch.setattr(os, 'open', track_open)
    monkeypatch.setattr(os, 'fstat', fail_once)
    with pytest.raises(OSError, match='synthetic initial fstat failure'):
        bridge.Handoff(RUN, [HOST])
    assert failed and opened
    for fd in opened:
        with pytest.raises(OSError):
            original_fstat(fd)
    assert not list(tmp_path.iterdir())


def test_wire_capacity_and_secret_rejection():
    for data in ({'x':'x'*bridge.MAX_WIRE}, {'private':'-----BEGIN PRIVATE KEY-----'}, {'x':'{{sentinel}}'}, {'x':float('nan')}):
        with pytest.raises(bridge.BridgeError): bridge.wire_bytes(data)
    assert bridge.read_wire(bridge.wire_bytes({'x':'a'*100}))=={'x':'a'*100}


def register(monkeypatch, trace, p=2, modes=None, delay=0, slots=bridge.PRODUCERS):
    """Actual bounded local producer surrogate, never an acquisition adapter."""
    modes=modes or {}
    def acquire(prod, name, flags, platform_data):
        mode=modes.get((name,prod),'ok')
        if mode=='worker-loss': os._exit(17)
        if mode=='cleanup':
            return dict(reason_code='REMOTE_CLEANUP_UNCONFIRMED',rc=None,cleanup_confirmed=False,snapshot=None)
        payload=snapshots(p[name] if isinstance(p,dict) else p,flags)[prod]
        if mode=='bad': payload['raw_private_key']='DUMMY_PRIVATE_SENTINEL'
        if mode=='out-of-scope': payload=platform_snapshot('Debian')
        if mode=='uncertain-snapshot':
            payload['slots']['providers'] = dict(state='ERROR',reason='CLEANUP_UNCONFIRMED',rc=None,rows=[])
        path=trace.parent/(name+'.'+prod+'.json')
        source=trace.parent/(name+'.'+prod+'.fixture')
        fd=os.open(source,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w',encoding='ascii') as f:
            json.dump(payload,f,separators=(',',':'))
        code=f'''import json,os,pathlib,time
start=time.monotonic_ns()
time.sleep({(1.0 if mode=='timeout' else delay)!r})
pathlib.Path({str(path)!r}).write_text(json.dumps([start,time.monotonic_ns(),os.getpid(),os.getppid()]))
print(pathlib.Path({str(source)!r}).read_text())
raise SystemExit({7 if mode=='error' else 0})
'''
        def value(r):
            return dict(reason_code=r.reason_code,rc=r.rc,cleanup_confirmed=r.cleanup_confirmed,
                        snapshot=json.loads(r.stdout) if r.reason_code=='COMMAND_OK' else None)
        if batch._ACTIVE_OPERATION.get() is not None:
            return _t2c_local_receipt(batch,trace.parent,name+'-'+prod,code,value,
                                      timeout=.5 if mode=='timeout' else 3.)
        return value(helper.run_bounded(cmd(code),timeout_s=.5 if mode=='timeout' else 3))
    monkeypatch.setattr(bridge,'_producer_adapters',lambda:{prod:(lambda n,f,d,prod=prod:acquire(prod,n,f,d)) for prod in slots})
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda n:'CONNECTED'))


def checked(ctx):
    rc, manifest, bundle=batch.execute_producer_batch(ctx,RULES)
    assert batch.validate_producer_manifest(manifest,rc) is None
    evidence.validate_document(bundle['document'])
    evidence.validate_document(bundle['assessed'])
    with pytest.raises(batch.Denied): batch.validate_terminal_manifest(manifest,rc)
    return rc,manifest,bundle


def test_native_256_provider_handoff(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL)
    register(monkeypatch,trace,p=256)
    rc,m,bundle=checked(ctx)
    n=names[0]; row=m['hosts'][0]; d=bundle['document']; metrics=bundle['handoff_metrics'][n]
    assert rc==5 and row['host_state']=='PARTIAL', (rc,m,bundle['handoff_metrics'])  # policy/SSH gaps retained
    assert len(row['platform']['collection_ids'])==10
    by={x['collector_id']:x for x in row['collectors']}
    assert len(by[bridge.SSL]['collection_ids'])==261
    assert sum(len(x['collection_ids']) for x in [row['platform'],*row['collectors']])==len(d['collections'])==294
    assert 0<metrics['typed_bytes']<=bridge.MAX_WIRE and 0<metrics['ipc_bytes']<=3500
    intervals=[json.loads((trace.parent/(n+'.'+prod+'.json')).read_text()) for prod in bridge.PRODUCERS]
    assert len({x[3] for x in intervals})==1 and intervals[0][3]!=os.getpid()
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all(not Path('/proc',str(x[2])).exists() for x in intervals)
    assert not Path('/proc',str(intervals[0][3])).exists()
    assert trace.read_text().splitlines()==['["--list"]'] and not trap.exists()
    print('I1A_256',json.dumps(dict(**metrics,normalized_bytes=len(evidence.canonical_bytes(d)),
              assessed_bytes=len(evidence.canonical_bytes(bundle['assessed'])),collections=len(d['collections']),
              companion_bytes=len(json.dumps(bundle['companions'],separators=(',',':')).encode()),
              max_surrogate_output_bytes=max((trace.parent/(n+'.'+prod+'.fixture')).stat().st_size+1 for prod in bridge.PRODUCERS),
              worker=intervals[0][3])))


@pytest.mark.parametrize('fault',['missing','nginx','tls','disabled'])
def test_v2_before_connect_no_dispatch(fixture, monkeypatch, fault):
    make,_,trace,trap,_=fixture
    flags=selected_flags() if fault=='disabled' else selected_flags(bridge.SSL if fault=='missing' else bridge.NGINX if fault=='nginx' else bridge.TLS)
    if fault=='tls':
        with pytest.raises(batch.Denied): make(count=1,flags=flags)
        return
    ctx,_=make(count=2,flags=flags,profile='extended' if fault=='nginx' else 'baseline')
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda n:pytest.fail('connected')))
    if fault=='disabled':
        rc,m,b=checked(ctx); assert rc==6 and all(not r['attempted'] for r in m['hosts']) and not b['document']['collections']
    else:
        with pytest.raises(batch.Denied): batch.execute_producer_batch(ctx,RULES)
    assert not trap.exists() and not list(trace.parent.glob('*.json'))


@pytest.mark.parametrize('fault',['missing','extra','wrong-diagnostic','wrong-source'])
def test_actual_normalizer_partition_negative(monkeypatch, fault):
    original=ssl.normalize_openssl
    def corrupt(*args):
        doc,diagnostics=original(*args)
        diag=next(d for d in diagnostics if d.get('provider')=='fixture-001')
        cid=diag['collection_id']; c=next(c for c in doc['collections'] if c['collection_id']==cid)
        if fault=='missing':
            doc['collections'].remove(c)
            doc['evidence']=[e for e in doc['evidence'] if e['collection_id']!=cid]
            diagnostics.remove(diag)
        elif fault=='extra':
            extra={**c,'scope_key':ssl.key('openssl-provider','unobserved'), 'evidence_ids':[],
                   'collection_state':'UNKNOWN','reason_code':'NO_DATA'}
            extra['collection_id']=evidence.collection_id(doc['run']['run_id'],c['host_id'],c['collector_id'],extra['scope_key'])
            doc['collections'].append(extra)
            diagnostics.append({**diag,'collection_id':extra['collection_id'],'provider':'unobserved','state':'UNKNOWN','reason':'NO_DATA'})
        elif fault=='wrong-diagnostic':
            diag['provider']='fixture-000'
        else:
            c['source']['input_sha256']='f'*64
            for e in doc['evidence']:
                if e['collection_id']==cid: e['source']['input_sha256']='f'*64
        evidence.validate_document(doc)
        return doc,diagnostics
    monkeypatch.setattr(ssl,'normalize_openssl',corrupt)
    with pytest.raises(bridge.BridgeError,match='PRODUCER_(SCOPE|DETAIL|SOURCE)_MISMATCH'):
        project(2)


def test_native_exact_binding_and_per_host_cap(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,flags=ALL)
    register(monkeypatch,trace,p={names[0]:0,names[1]:2})
    captured={}; original=batch._ProducerSession.finish
    def finish(self,ctx,ledger,interrupted):
        captured.update(ledger.projections)
        return original(self,ctx,ledger,interrupted)
    monkeypatch.setattr(batch._ProducerSession,'finish',finish)
    rc,m,bundle=checked(ctx)
    doc,details=bundle['document'],bundle['companions']
    assert bridge.validate_bindings(m,doc,details,captured) is None
    def ssl_refs(row): return next(c for c in row['collectors'] if c['collector_id']==bridge.SSL)['collection_ids']
    a,b=map(ssl_refs,m['hosts'])
    assert len(a)==5 and len(b)==7
    foreign=next(c['collection_id'] for c in doc['collections'] if c['collector_id']==bridge.OPENSSL and c['host_id']==captured[names[1]].document['hosts'][0]['host_id'] and c['scope_key']==ssl.key('openssl-provider','fixture-001'))
    for fault in ('missing','duplicate','extra','wrong-host','wrong-scope','borrow-cap','wrong-outcome','companion','document'):
        altered=copy.deepcopy(m); d=copy.deepcopy(doc); c=copy.deepcopy(details)
        x,y=map(ssl_refs,altered['hosts'])
        if fault=='missing': x.pop()
        elif fault=='duplicate': y.append(y[0]); y.sort()
        elif fault=='extra': x.append('c-'+'f'*64); x.sort()
        elif fault=='wrong-host': x[0],y[0]=y[0],x[0]; x.sort(); y.sort()
        elif fault=='wrong-scope': x[0]='c-'+'0'*64; x.sort()
        elif fault=='borrow-cap': y.remove(foreign); x.append(foreign); x.sort()
        elif fault=='wrong-outcome':
            out=next(z for z in altered['hosts'][0]['collectors'] if z['collector_id']==bridge.SSL)
            out.update(state='UNKNOWN',reason_code='UNKNOWN_RESULT',rc=None)
        elif fault=='companion': c[names[1]][bridge.OPENSSL][-1]['provider']='bad-provider'
        else:
            d['collections']=[z for z in d['collections'] if z['collection_id']!=foreign]
            d['evidence']=[z for z in d['evidence'] if z['collection_id']!=foreign]
            evidence.validate_document(d)
        if fault in ('missing','extra','wrong-host','wrong-scope','borrow-cap'):
            assert batch.validate_producer_manifest(altered,rc) is None
        with pytest.raises(bridge.BridgeError): bridge.validate_bindings(altered,d,c,captured)
    assert not trap.exists()


def test_v2_disabled_refs_and_v1_caps(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.PACKAGES))
    register(monkeypatch,trace)
    rc,m,bundle=checked(ctx)
    row=m['hosts'][0]; by={r['collector_id']:r for r in row['collectors']}
    assert rc==0 and len(by[bridge.SSL]['collection_ids'])==5 and by[bridge.SSL]['state']=='NOT_SCANNED'
    assert len(bundle['document']['collections'])==17
    legacy=copy.deepcopy(m); legacy['batch_manifest_version']=1
    legacy['hosts']=[batch._v2_base_row(row)]
    assert batch.validate_terminal_manifest(legacy,rc) is None
    bad=copy.deepcopy(legacy)
    pkg=next(r for r in bad['hosts'][0]['collectors'] if r['collector_id']==bridge.PACKAGES)
    pkg['collection_ids']=[f'c-{i:064x}' for i in range(9)]
    with pytest.raises(batch.Denied): batch.validate_terminal_manifest(bad,rc)
    assert not trap.exists()


def test_v2_platform_gap_does_not_call_later_adapter(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL)
    register(monkeypatch,trace,modes={(names[0],bridge.PLATFORM):'out-of-scope'})
    rc,m,bundle=checked(ctx)
    assert len(list(trace.parent.glob('*.pqc-*.json')))==1
    assert m['hosts'][0]['platform']['state'] in ('PARTIAL','COLLECTED')
    assert all(c['collection_state'] in ('NOT_SCANNED','NOT_APPLICABLE') for c in bundle['document']['collections'] if c['collector_id']!=bridge.PLATFORM)
    assert not any(c['level'] in ('L2','L3','L4','L5') and c['assessment_state']=='PASS' for c in bundle['assessed']['claims'])
    assert not trap.exists()


@pytest.mark.parametrize('fault',['error','cleanup','bad','worker-loss','uncertain-snapshot'])
def test_v2_native_failure_and_stop(fixture,monkeypatch,fault):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=1,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    register(monkeypatch,trace,modes={(names[0],bridge.OPENSSL):fault})
    rc,m,b=checked(ctx)
    states=[r['host_state'] for r in m['hosts']]
    if fault=='error':
        assert rc==5 and states==['ERROR','COMPLETE','COMPLETE']
        assert len(m['hosts'][0]['platform']['collection_ids'])==10
    else:
        assert rc==6 and states==['ERROR','NOT_ATTEMPTED','NOT_ATTEMPTED']
        assert not list(trace.parent.glob(names[1]+'.*'))
    if fault=='uncertain-snapshot':
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED'
        assert len(b['document']['collections'])==17
    if fault=='worker-loss':
        assert not b['document']['collections']
    assert not trap.exists()


@pytest.mark.parametrize('mutation',['foreign','wrong-task','duplicate','hash','partial','path','crash-after'])
def test_native_receipt_fault_and_reap(fixture,monkeypatch,mutation):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=1,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    register(monkeypatch,trace)
    original=batch._make_queue
    def queue(validator=None):
        q=original(validator); put=q.put; send=q.send_task_result
        if mutation=='crash-after':
            def crash(result): send(result); os._exit(12)
            q.send_task_result=crash
        else:
            def corrupt(raw):
                value=json.loads(raw)
                if mutation=='duplicate': put(raw)
                elif mutation=='foreign': value['target_id']='excluded.example.invalid'
                elif mutation=='wrong-task': value['task_uuid']='foreign-task'
                elif mutation=='hash': value['row']['sha256']='0'*64
                elif mutation=='partial': value['row']['byte_count']-=1
                else: value['row']['path']='DUMMY_PRIVATE_SENTINEL'
                put(json.dumps(value,separators=(',',':')).encode())
            q.put=corrupt
        return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    launches=_observe_native_queue(monkeypatch)
    rc,m,b=checked(ctx)
    assert rc==6 and [r['host_state'] for r in m['hosts']]==['ERROR','NOT_ATTEMPTED','NOT_ATTEMPTED']
    assert m['reason_code']==('CONTROLLER_WORKER_FAILED' if mutation=='crash-after' else 'INVALID_NATIVE_RESULT')
    assert len(launches)==1 and not Path('/proc',str(launches[0][1])).exists()
    assert not trap.exists() and 'DUMMY_PRIVATE_SENTINEL' not in json.dumps(m)
    assert not list(trace.parent.glob(names[1]+'.*'))
    if mutation in ('duplicate','crash-after'): assert len(b['document']['collections'])==19
    else: assert not b['document']['collections']


def test_native_forks_two_real_overlap(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=4,forks=2,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    register(monkeypatch,trace,delay=.3)
    rc,m,b=checked(ctx)
    assert rc==0
    spans=[]
    for n in names:
        a=json.loads((trace.parent/(n+'.'+bridge.PLATFORM+'.json')).read_text())
        z=json.loads((trace.parent/(n+'.'+bridge.OPENSSL+'.json')).read_text())
        assert a[3]==z[3] and a[1]<=z[0] and not Path('/proc',str(a[3])).exists()
        spans.append((a[0],z[1],a[3]))
    assert len({x[2] for x in spans})==4
    assert max(spans[0][0],spans[1][0])<min(spans[0][1],spans[1][1])
    assert max(spans[0][1],spans[1][1])<=min(spans[2][0],spans[3][0])
    assert sum(v['typed_bytes'] for v in b['handoff_metrics'].values())<=10*bridge.MAX_WIRE
    assert not trap.exists()


@pytest.mark.parametrize('fault',['guard','partial-start','signal-after','late-signal'])
def test_v2_guard_lifecycle_and_interrupt(fixture,monkeypatch,fault):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=1,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    register(monkeypatch,trace)
    original_guard=batch._guard
    if fault=='guard':
        def guard(ctx,name):
            if name==names[1]: raise batch.Denied(4,'BATCH_GUARD_DENIED')
            original_guard(ctx,name)
        monkeypatch.setattr(batch,'_guard',guard)
    def after(tqm,name):
        if fault=='partial-start': raise RuntimeError('synthetic-start-fault')
        if fault=='signal-after': os.kill(os.getpid(),signal.SIGTERM)
    launches=_observe_native_queue(monkeypatch,after=after)
    if fault=='late-signal':
        evaluate=bridge.assessment.evaluate_document
        def interrupted(*a,**k):
            os.kill(os.getpid(),signal.SIGINT)
            return evaluate(*a,**k)
        monkeypatch.setattr(bridge.assessment,'evaluate_document',interrupted)
    before=_signal_state()
    rc,m,b=checked(ctx)
    assert rc==(7 if fault in ('signal-after','late-signal') else 5 if fault=='guard' else 6)
    assert m['reason_code']==('INTERRUPTED' if fault in ('signal-after','late-signal') else 'GUARD_REJECTED' if fault=='guard' else 'INVALID_NATIVE_RESULT')
    assert m['run_state']!='COMPLETE' and _signal_state()==before
    assert len(launches)==(3 if fault=='late-signal' else 1)
    assert all(not Path('/proc',str(pid)).exists() for _,pid in launches) and not trap.exists()


def test_cleanup_reports_hardlink_uncertain(tmp_path,monkeypatch):
    monkeypatch.setattr(bridge.tempfile,'tempdir',str(tmp_path))
    h=bridge.Handoff(RUN,[HOST]); path=Path(h.path); slot=path/h.slots[HOST][0]
    h.write(HOST,envelope())
    outside=tmp_path/'outside-link'; os.link(slot,outside)
    assert not h.close() and not path.exists() and outside.is_file()
    outside.unlink()


def test_handoff_capacity_exclusive_slots(tmp_path,monkeypatch):
    monkeypatch.setattr(bridge.tempfile,'tempdir',str(tmp_path))
    targets=[f'host-{i}.example.invalid' for i in range(10)]
    h=bridge.Handoff(RUN,targets)
    try:
        assert len(h.slots)==10
        assert len({s[2].st_ino for s in h.slots.values()})==10
        with pytest.raises(bridge.BridgeError): bridge.Handoff(RUN,targets+['overflow.example.invalid'])
        for n in targets:
            data=envelope(p=0,target=n); receipt=h.write(n,data)
            assert h.read(n,receipt)==data
            with pytest.raises(bridge.BridgeError): h.write(n,data)
        assert h.total<=10*bridge.MAX_WIRE
    finally: assert h.close()


@pytest.mark.parametrize('fault',['future','backward','old'])
def test_observation_time_bound(fault):
    data=envelope()
    if fault=='future': data['records'][1]['observed_at']='9999-01-01T00:00:00Z'
    elif fault=='old': data['records'][0]['observed_at']='2025-01-01T00:00:00Z'
    else:
        data['records'][0]['observed_at']='2026-01-01T00:00:01Z'
    with pytest.raises(bridge.BridgeError,match='PRODUCER_TIME_MISMATCH'):
        bridge.normalize_handoff(data,RUN,HOST,ALL,TIME,RULES)


def test_handoff_overflow_before_write(tmp_path,monkeypatch):
    monkeypatch.setattr(bridge.tempfile,'tempdir',str(tmp_path))
    h=bridge.Handoff(RUN,[HOST]); fd=h.slots[HOST][1]
    try:
        data=envelope(); data['invalid_test_field']='x'*bridge.MAX_WIRE
        with pytest.raises(bridge.BridgeError,match='HANDOFF_SIZE_LIMIT'):
            h.write(HOST,data)
        assert os.fstat(fd).st_size==0
    finally: assert h.close()


def test_v2_native_confirmed_timeout_continues(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    register(monkeypatch,trace,modes={(names[0],bridge.OPENSSL):'timeout'})
    rc,m,b=checked(ctx)
    assert rc==5 and [r['host_state'] for r in m['hosts']]==['ERROR','COMPLETE']
    assert any(c['reason_code']=='COMMAND_TIMEOUT' for c in m['hosts'][0]['collectors'])
    assert not trap.exists()


def test_v2_controller_deadline_reaps_actual_worker(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    register(monkeypatch,trace)
    monkeypatch.setattr(batch,'_GUARD_SECONDS',2)
    monkeypatch.setattr(batch,'_SSH_SECONDS',.5)
    monkeypatch.setattr(batch,'_COMMAND_SECONDS',.5)
    monkeypatch.setattr(batch,'_WORKER_GRACE',.5)
    marker=trace.parent/'hung-v2-worker'
    def hang(self,*a):
        marker.write_text(str(os.getpid()))
        time.sleep(60)
    monkeypatch.setattr(batch._ProducerSession,'collect',hang)
    begin=time.monotonic(); rc,m,b=checked(ctx); elapsed=time.monotonic()-begin
    assert elapsed<15 and rc==6 and m['reason_code']=='CONTROLLER_TIMEOUT'
    assert [r['host_state'] for r in m['hosts']]==['ERROR','NOT_ATTEMPTED']
    assert not Path('/proc',marker.read_text()).exists() and not trap.exists()
    assert not list(Path(os.environ['TMPDIR']).glob('pqc-i1a-*'))
    print('I1A_DEADLINE',round(elapsed,3))


def test_v2_native_cleanup_uncertainty(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    register(monkeypatch,trace)
    original=batch._stop_workers; pids=[]
    def stop(workers):
        owned=[w.pid for w in workers if w is not None and w.pid is not None]
        assert original(workers)
        if owned and not pids:
            pids.extend(owned)
            return False
        return True
    monkeypatch.setattr(batch,'_stop_workers',stop)
    rc,m,b=checked(ctx)
    assert rc==6 and m['reason_code']=='CONTROLLER_CLEANUP_UNCONFIRMED'
    assert [r['host_state'] for r in m['hosts']]==['ERROR','NOT_ATTEMPTED']
    assert len(b['document']['collections'])==17 and all(not Path('/proc',str(pid)).exists() for pid in pids)
    assert not trap.exists()


def test_v2_connection_failure_receipt_is_provisional(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    register(monkeypatch,trace)
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda n:'CONNECTION_FAILED'))
    original=batch._make_queue
    def queue(validator=None):
        q=original(validator); send=q.send_task_result
        def crash(result): send(result); os._exit(12)
        q.send_task_result=crash
        return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    rc,m,b=checked(ctx)
    row=m['hosts'][0]
    assert rc==6 and row['host_state']=='ERROR' and row['platform']['state']=='ERROR'
    assert all(c['state']=='ERROR' for c in row['collectors'] if c['requested'])
    assert not b['document']['collections'] and not trap.exists()


def test_v2_earliest_worker_deadline_interrupts_native_receipt_normalization(fixture, monkeypatch):
    """Both workers run; B's verified receipt must not buy A a fresh guard."""
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.PACKAGES))
    a,b,unstarted=names
    register(monkeypatch,trace)
    monkeypatch.setattr(batch,'_WORKER_GRACE',3)
    a_started=trace.parent/'a-started'
    b_verified=trace.parent/'b-verified'
    b_sent=trace.parent/'b-sent'
    marks={}; waves=[]; owned=[]; handoffs=[]

    def wait_for(path):
        end=time.monotonic()+10
        while not path.exists():
            if time.monotonic()>=end:
                raise RuntimeError('synthetic synchronization timeout')
            time.sleep(.01)

    collect=batch._ProducerSession.collect
    def collect_sync(self,name,flags,registry):
        if name==a:
            a_started.write_text(str(os.getpid()))
        receipt=collect(self,name,flags,registry)
        if name==a:
            wait_for(b_verified)
        return receipt
    monkeypatch.setattr(batch._ProducerSession,'collect',collect_sync)

    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator); send=q.send_task_result
        def send_sync(result):
            if result.as_wire_task_result().host_name==b:
                wait_for(a_started)
                b_sent.write_text(str(os.getpid()))
                send(result)
                # Keep this actual WorkerProcess alive after its synchronous
                # receipt. No helper is still running; bounded test-only wait.
                time.sleep(15)
            else:
                send(result)
        q.send_task_result=send_sync
        return q
    monkeypatch.setattr(batch,'_make_queue',queue)

    track=batch._WorkerWave.track
    def track_earlier(self,name,worker,task_uuid,end):
        now=time.monotonic()
        if name==b:
            end=min(end,now+8)
        track(self,name,worker,task_uuid,end)
        waves.append(self)
        owned.append((name,worker,worker.pid))
        marks[name]={'pid':worker.pid,'tracked':now,'end':end}
    monkeypatch.setattr(batch._WorkerWave,'track',track_earlier)

    accept=batch._ProducerLedger.accept
    def accept_sync(self,message):
        accept(self,message)
        if message['target_id']==b:
            assert b in self.projections and b in self.rows
            marks['b_verified']=time.monotonic()
            b_verified.write_text('verified')
    monkeypatch.setattr(batch._ProducerLedger,'accept',accept_sync)

    initialize=bridge.Handoff.__init__
    def record_handoff(self,*args,**kwargs):
        initialize(self,*args,**kwargs)
        handoffs.append((Path(self.path),[self.dirfd,*[slot[1] for slot in self.slots.values()]]))
    monkeypatch.setattr(bridge.Handoff,'__init__',record_handoff)

    normalize=bridge._normalize
    def slow_normalize(doc,host,producer,*args):
        result=normalize(doc,host,producer,*args)
        if producer==bridge.PLATFORM and host['host_id']==bridge.host_record(doc['run']['run_id'],a)['host_id']:
            wave=waves[-1]
            assert set(wave.workers)=={a,b} and b in wave.ledger.projections
            assert wave.workers[b].is_alive() and b not in wave.confirmed
            assert int(a_started.read_text())==wave.workers[a].pid
            assert int(b_sent.read_text())==wave.workers[b].pid
            earliest=wave.limit(); now=time.monotonic()
            assert earliest==min(wave.ends[b],wave.grace.get(b,wave.ends[b]))<wave.ends[a]
            assert .15<earliest-now<=8
            marks.update(normalize_entered=now,earliest=earliest,alarm=signal.getitimer(signal.ITIMER_REAL)[0])
            try:
                # A real platform normalization has run inside the actual
                # typed handoff normalization, but the host projection is not
                # yet validated/committed. Cross B's existing deadline.
                time.sleep(earliest-now+1.2)
            except batch._Deadline:
                marks['deadline_trigger']=time.monotonic()
                raise
            marks['slow_returned']=time.monotonic()
        return result
    monkeypatch.setattr(bridge,'_normalize',slow_normalize)

    stop=batch._stop_workers
    def observe_stop(workers):
        if any(w is not None and w.pid is not None for w in workers):
            marks.setdefault('stop_entered',time.monotonic())
        quiet=stop(workers)
        if 'stop_entered' in marks:
            marks.setdefault('stop_finished',time.monotonic())
        return quiet
    monkeypatch.setattr(batch,'_stop_workers',observe_stop)
    launches=_observe_native_queue(monkeypatch)
    signals=_signal_state()
    rc,m,bundle=checked(ctx)
    marks['batch_finished']=time.monotonic()
    print('I1A_EARLIEST_WORKER_DEADLINE',json.dumps(marks,sort_keys=True))
    assert 'normalize_entered' in marks and 'deadline_trigger' in marks and 'slow_returned' not in marks
    assert marks['b_verified']<=marks['normalize_entered']<marks['earliest']
    assert 0<marks['alarm']<=marks['earliest']-marks['normalize_entered']+.1
    assert marks['earliest']-.1<=marks['deadline_trigger']<=marks['earliest']+.7
    assert marks['deadline_trigger']<=marks['stop_entered']<=marks['earliest']+.9
    assert marks['stop_finished']-marks['stop_entered']<=batch._WORKER_GRACE+.7
    assert rc==6 and m['reason_code']=='CONTROLLER_TIMEOUT'
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert [r['reason_code'] for r in m['hosts'][:2]]==['CONTROLLER_TIMEOUT']*2
    assert [n for n,_ in launches]==[a,b] and [(n,pid) for n,_,pid in owned]==launches
    assert not list(trace.parent.glob(unstarted+'.*')) and not trap.exists()
    assert set(bundle['handoff_metrics'])==set(bundle['companions'])=={b}
    refs=[cid for row in [m['hosts'][1]['platform'],*m['hosts'][1]['collectors']]
          for cid in row['collection_ids']]
    assert len(refs)==17 and set(refs)=={c['collection_id'] for c in bundle['document']['collections']}
    assert not any(c['collection_ids'] or c['state']=='COLLECTED'
                   for c in [m['hosts'][0]['platform'],*m['hosts'][0]['collectors']])
    assert all(worker._closed and not Path('/proc',str(pid)).exists() and not batch._scope.group_exists(pid)
               for _,worker,pid in owned)
    assert len(handoffs)==1
    for path,fds in handoffs:
        assert not path.exists()
        for fd in fds:
            with pytest.raises(OSError):
                os.fstat(fd)
    assert _signal_state()==signals


# I1b P2: the product orchestrates, the trusted test driver only packages and
# executes the single stage named by its actual native worker binding. No
# prepared receipt replay, public transport, real RPM, or network access.
class _P2Driver:
    def __init__(self, tmp, ctx, *, ol=True, versions=None, modes=None, stage_seconds=30, fault=None, tool_rows=None):
        self.tmp, self.ctx = tmp, ctx
        self.ol, self.versions, self.modes = ol, versions or {}, modes or {}
        self.tool_rows = tool_rows or {}
        self.stage_seconds, self.fault = stage_seconds, fault
        self.p1 = ROOT / 'ansible_collections/security/compliance_pqc_readiness/plugins/modules/pqc_platform_acquire.py'
        self.python = os.path.abspath(sys._base_executable)
        self.original = self.p1.read_text()
        self.validator = None

    def markers(self, name, suffix='launch'):
        return sorted(self.tmp.glob(f'{name}-*-{suffix}.json'))

    def prepare(self, binding):
        import subprocess
        import selectors
        from ansible import constants as C
        from ansible.plugins.loader import module_loader, module_utils_loader
        from ansible.executor.module_common import modify_module
        from ansible.parsing.dataloader import DataLoader
        from ansible.template import Templar
        name, stage, ordinal = binding.target_id, binding.stage, binding.ordinal
        assert binding.run_id and name in self.ctx._targets and os.getpid() != self.parent_pid
        assert binding.task_uuid and stage == bridge._PLATFORM_STAGES[ordinal]
        stem = f'{name}-{ordinal}'
        private = self.tmp / stem
        private.mkdir(mode=0o700)
        mode = self.modes.get((name, ordinal), 'ok')
        source = self.p1
        module_name = 'security.compliance_pqc_readiness.pqc_platform_acquire'
        group = self.tmp / (stem + '-group.json')
        if self.ol:
            # Only private fact/stat input, fixed RPM literal and (when
            # required) shortened test-only deadline are changed.
            data = platform_snapshot()
            data['facts'].update(self.versions.get(name, {}))
            tools = data['tools']
            tools.update(copy.deepcopy(self.tool_rows.get(name, {})))
            if mode == 'missing-rpm':
                tools['rpm'][0] = dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)
            rpm = private / 'rpm-fixture'
            script = f'''#!{self.python} -I
import json,os,sys,time,signal
assert os.geteuid()=={os.geteuid()} and os.environ['LC_ALL']=='C'
assert sys.argv[1:4]==['-q','--queryformat','%{{NAME}}\\t%{{VERSION}}\\t%{{RELEASE}}\\t%{{ARCH}}\\n']
assert len(sys.argv)==5 and sys.argv[4] in {platform.PACKAGES!r}
assert os.read(0,1)==b''
mode={mode!r}
pids=[os.getpid()]
if mode in ('hang','consumer-loss'):
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    child=os.fork()
    if child==0:
        time.sleep(60);os._exit(0)
    pids.append(child)
with open({str(group)!r},'x') as f:json.dump(dict(pids=pids,pgid=os.getpgrp(),parent=os.getppid(),package=sys.argv[4]),f)
if mode in ('hang','consumer-loss'): time.sleep(60)
if mode=='overflow': os.write(1,b'x'*16385)
if sys.argv[4].endswith('el9'):
    print('package '+sys.argv[4]+' is not installed',file=sys.stderr);sys.exit(1)
print(sys.argv[4]+'\\t9.10\\t0.1\\tx86_64')
'''
            rpm.write_text(script); rpm.chmod(0o700)
            raw = self.original
            fact_body = ("raise ValueError('FIXTURE_METADATA_FAILURE')" if mode == 'metadata-failure' else
                         "return 'OK', " + repr(data['facts']))
            # _stat uses the real fixed path map; return only typed fixture
            # observations for those paths, never a target-selected path.
            source_paths = {'/usr/bin/rpm': tools['rpm'][0], '/usr/bin/openssl': tools['openssl'][0],
                '/usr/bin/ssh': tools['ssh'][0], '/usr/sbin/sshd': tools['sshd'][0],
                '/usr/bin/ssh-keygen': tools['ssh-keygen'][0],
                '/usr/bin/update-crypto-policies': tools['update-crypto-policies'][0],
                '/usr/sbin/update-crypto-policies': tools['update-crypto-policies'][1],
                '/usr/bin/timeout': tools['timeout'][0]}
            changes = {"RPM_EXECUTABLE = '/usr/bin/rpm'": 'RPM_EXECUTABLE = ' + repr(str(rpm)),
                       'STAGE_SECONDS = 30': 'STAGE_SECONDS = ' + str(self.stage_seconds),
                       'def _facts(archive):': 'def _facts(archive):\n    ' + fact_body,
                       'def _stat(path):': 'def _stat(path):\n    return ' + repr(source_paths) + '[path]'}
            for old, new in changes.items():
                assert raw.count(old) == 1
                raw = raw.replace(old, new)
            source = private / self.p1.name
            source.write_text(raw)
            module_name = 'pqc_platform_acquire'
            # The test-only copy is the actual native short-name source.
            # These private loader paths are not used by the product.
            module_loader._extra_dirs = [str(private)]
            module_loader._clear_caches()
            module_utils_loader.add_directory(str(ROOT / 'plugins/module_utils'))
        resolved = module_loader.find_plugin_with_context(module_name, '.py')
        assert resolved.resolved and Path(resolved.plugin_resolved_path).resolve() == source.resolve()
        # No stale AnsiballZ cache across stage/host/fixture copies.
        prior_tmp = C.DEFAULT_LOCAL_TMP
        try:
            C.DEFAULT_LOCAL_TMP = str(private)
            bits = modify_module(module_name=module_name, module_path=str(source),
                module_args={'stage': stage, '_ansible_no_log': True}, templar=Templar(loader=DataLoader()),
                task_vars={'ansible_python_interpreter': self.python, 'ansible_playbook_python': sys.executable},
                remote_is_local=False)
        finally:
            C.DEFAULT_LOCAL_TMP = prior_tmp
        assert bits.module_style == 'new'
        wrapper = private / 'wrapper.py'
        wrapper.write_bytes(bits.b_module_data); wrapper.chmod(0o600)
        if self.fault is not None:
            self.fault('prepare', binding, None)

        def launch(begin):
            end = begin()
            operation = batch._ACTIVE_OPERATION.get()
            if operation is not None:
                assert operation.stage is binding and operation.kind == 3 and operation.begun
                assert operation.host.lease.strict_pending(name)
            def envelope(completion):
                return (completion if operation is None else
                        batch._StageOperationCompletion(operation, completion))
            try:
                proc = subprocess.Popen([self.python, '-I', '-B', str(wrapper)], cwd=private,
                    env={'PATH': '/usr/bin:/bin', 'HOME': str(private), 'TMPDIR': str(private), 'LC_ALL': 'C.UTF-8'},
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True)
            except OSError:
                return envelope(bridge._StageCompletion(binding, b'', b'', None, False, True))
            (self.tmp / (stem + '-launch.json')).write_text(json.dumps(dict(
                stage=stage, ordinal=ordinal, task=binding.task_uuid, run=binding.run_id,
                worker=os.getpid(), supervisor=proc.pid, began=time.monotonic(), end=end)))
            buffers = [bytearray(), bytearray()]
            try:
                with selectors.DefaultSelector() as sel:
                    for i, stream in enumerate((proc.stdout, proc.stderr)):
                        sel.register(stream, selectors.EVENT_READ, i)
                    while sel.get_map() or proc.poll() is None:
                        if mode == 'consumer-loss' and group.exists():
                            os._exit(17)
                        left = end - time.monotonic()
                        assert left > 0
                        if not sel.get_map():
                            time.sleep(min(.01, left)); continue
                        for key, _ in sel.select(min(.02, left)):
                            room = bridge._STAGE_FRAME_BYTES - sum(map(len, buffers))
                            data = os.read(key.fd, min(4096, room + 1))
                            assert len(data) <= room
                            if data: buffers[key.data].extend(data)
                            else: sel.unregister(key.fileobj)
                proc.wait(timeout=max(.01, end-time.monotonic()))
            finally:
                proc.stdout.close(); proc.stderr.close()
                # Never terminate the sole P1 cleanup supervisor. An abandoned
                # worker's separate session remains bounded by P1 itself; the
                # parent test reaps it independently, not as worker proof.
                if proc.poll() is None:
                    proc.wait(timeout=self.stage_seconds + 1)
            assert proc.returncode == 0 and not buffers[1]
            assert not batch._scope.group_exists(proc.pid)
            if group.exists():
                witness = json.loads(group.read_bytes())
                assert witness['pgid'] != proc.pid
                assert not batch._scope.group_exists(witness['pgid'])
                assert all(not Path('/proc',str(pid)).exists() for pid in witness['pids'])
            # Independently witness actual P1 success/cleanup before any test
            # mutation. The product must still parse, bind and validate the
            # returned frame itself with the original canonical validator.
            raw = bytes(buffers[0]); receipt = json.loads(raw)['receipt']
            self.validator(receipt, stage)
            assert receipt['cleanup_confirmed'] is True
            (self.tmp / (stem + '-done.json')).write_text(json.dumps(dict(
                reason=receipt['reason_code'], rc=receipt['rc'], rpm_rc=receipt['rpm_rc'],
                state=receipt['payload'].get('state') if receipt['payload'] else None,
                cleanup=True, ended=time.monotonic())))
            completion = bridge._StageCompletion(binding, raw, bytes(buffers[1]), proc.returncode, True, True)
            completion = self.fault('completion', binding, completion) if self.fault is not None else completion
            return envelope(completion)
        return launch


def _p2_register(monkeypatch, ctx, trace, **kwargs):
    register(monkeypatch, trace, p=0)
    registry = bridge._producer_adapters()
    driver = _P2Driver(trace.parent, ctx, **kwargs)
    driver.parent_pid = os.getpid()
    # Loader already initialized by the real native InventoryManager.
    driver.validator = bridge._bound_stage_validator()
    registry[bridge.PLATFORM] = bridge._PlatformStageAdapter(driver.prepare)
    monkeypatch.setattr(bridge, '_producer_adapters', lambda: registry)
    return driver


def _p2_rows(driver, name, suffix='launch'):
    return [json.loads(p.read_bytes()) for p in driver.markers(name, suffix)]


def test_p2_platform_fixed_budgets():
    session = batch._ProducerSession(RULES)
    assert batch._platform_budget() == 258
    assert session.budget(bridge.PRODUCERS) == 155
    session.staged = True
    assert session.budget(bridge.PRODUCERS) == 382
    host = batch._GUARD_SECONDS + batch._SSH_SECONDS + session.budget(bridge.PRODUCERS) + batch._WORKER_GRACE + 5
    assert host == 434 and 2*batch._GUARD_SECONDS + 10*(2*batch._GUARD_SECONDS+host)+5 == 5005
    assert not bridge._producer_adapters() and not batch._passive_adapters()
    with pytest.raises(batch.Denied, match='LIVE_NOT_AVAILABLE'):
        batch._restricted_connection(HOST)


@pytest.mark.parametrize('ol', [False, True], ids=['debian-fqcn', 'ol-three-stages-short'])
def test_p2_platform_actual_native_worker(fixture, monkeypatch, ol):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.PACKAGES))
    driver=_p2_register(monkeypatch,ctx,trace,ol=ol)
    launches=_observe_native_queue(monkeypatch)
    rc,m,bundle=checked(ctx)
    n=names[0]; stages=_p2_rows(driver,n); done=_p2_rows(driver,n,'done')
    assert [r['stage'] for r in stages] == list(bridge._PLATFORM_STAGES if ol else ('metadata',)), (m,stages,done)
    assert len(done)==len(stages) and all(r['cleanup'] for r in done)
    assert len({r['worker'] for r in stages})==len({r['task'] for r in stages})==len({r['run'] for r in stages})==1
    assert launches==[(n, stages[0]['worker'])] and stages[0]['worker']!=os.getpid()
    assert all(not Path('/proc',str(r['supervisor'])).exists() for r in stages)
    assert all(a['ended'] <= b['began'] for a,b in zip(done,stages[1:]))
    d=bundle['document']; row=m['hosts'][0]
    assert len(row['platform']['collection_ids'])==10 and len(d['collections'])==17
    scopes={c['scope_key']:c for c in d['collections'] if c['collector_id']==bridge.PLATFORM}
    assert all(c['source']['source_kind']=='SYNTHETIC' for c in scopes.values())
    if ol:
        assert rc==0 and [r['rpm_rc'] for r in done]==[None,0,1]
        assert [r['state'] for r in done[1:]]==['COLLECTED','ABSENT']
        assert all(scopes[s]['collection_state']=='COLLECTED' for s in bridge._PLATFORM_STAGES[1:])
        assert (trace.parent/(n+'.'+bridge.OPENSSL+'.json')).exists()
    else:
        assert all(scopes[s]['collection_state']=='NOT_SCANNED' and scopes[s]['reason_code']=='NOT_ATTEMPTED' for s in bridge._PLATFORM_STAGES[1:])
        assert not (trace.parent/(n+'.'+bridge.OPENSSL+'.json')).exists()
    assert not trap.exists() and trace.read_text().splitlines()==['["--list"]']
    print('P2_NATIVE_STAGES',json.dumps(dict(ol=ol,stages=stages,done=done,rc=rc,collections=len(d['collections']))))


@pytest.mark.parametrize('version,major,family,expected', [
    ('9.7','9','RedHat',True), ('9.8','9','RedHat',True), ('9.9','9','RedHat',True),
    ('9.10','9',None,True), ('8.9','8','RedHat',False), ('9.9','8','RedHat',False),
    ('9','9','RedHat',False), ('9.10','9','Debian',False), (None,'9','RedHat',False),
])
def test_p2_platform_numeric_gate(version, major, family, expected):
    value=platform_snapshot(); value['rpms']={}
    value['facts'].update(distribution_version=version,distribution_major_version=major,os_family=family)
    assert bridge._rpm_eligible(value) is expected
    for tool in ('rpm','timeout'):
        copy_value=copy.deepcopy(value); copy_value['tools'][tool]=[dict(state='UNKNOWN')]
        assert bridge._rpm_eligible(copy_value) is False
    value.update(facts={},facts_state='PERMISSION_DENIED')
    assert bridge._rpm_eligible(value) is False


@pytest.mark.parametrize('fault', ['foreign-target','foreign-run','foreign-task','wrong-order','replayed',
    'missing','untrusted-cleanup','duplicate-json','nan','frame-overflow','receipt-overflow','bad-rc',
    'bad-stage','extra-frame','bad-rpm-rc','not-started'], ids=str)
def test_p2_platform_closed_receipt(fixture, fault):
    make,_,_,_,_=fixture; make(count=1)
    stage=bridge._PLATFORM_STAGES[1] if fault=='bad-rpm-rc' else 'metadata'
    binding=bridge._StageBinding(RUN,HOST,'task-001',stage,1 if stage!='metadata' else 0)
    payload=platform_snapshot(); payload.pop('rpms')
    if stage!='metadata':
        payload=dict(state='ABSENT',reason='PACKAGE_ABSENT',rows=[])
    receipt=dict(format=1,stage=stage,reason_code='COMMAND_OK',rc=0,cleanup_confirmed=True,
                 payload=payload,rpm_rc=1 if stage!='metadata' else None)
    frame=dict(changed=False,invocation={'module_args':{'stage':stage}},receipt=receipt)
    raw=json.dumps(frame).encode('ascii'); complete=bridge._StageCompletion(binding,raw,b'',0,True,True)
    assert bridge._stage_receipt(complete,binding)==receipt
    expected='INVALID_ADAPTER_RESULT'; clean=True
    if fault in ('foreign-target','foreign-run','foreign-task','wrong-order','replayed'):
        field,value={'foreign-target':('target_id','other.example.invalid'),'foreign-run':('run_id','other-run'),
                     'foreign-task':('task_uuid','task-002'),'wrong-order':('ordinal',2),'replayed':('ordinal',binding.ordinal)}[fault]
        complete=complete._replace(binding=binding._replace(**{field:value}))
        expected='REMOTE_CLEANUP_UNCONFIRMED'; clean=False
    elif fault in ('missing','untrusted-cleanup'):
        complete=None if fault=='missing' else complete._replace(clean=False)
        expected='REMOTE_CLEANUP_UNCONFIRMED'; clean=False
    elif fault=='not-started':
        complete=bridge._StageCompletion(binding,b'',b'',None,False,True)
        expected='COMMAND_START_FAILED'
    else:
        if fault=='duplicate-json': raw=raw.replace(b'"changed": false',b'"changed": false, "changed": false')
        elif fault=='nan': raw=raw.replace(b'"rc": 0',b'"rc": NaN')
        elif fault=='frame-overflow': raw=b'x'*(bridge._STAGE_FRAME_BYTES+1)
        elif fault=='receipt-overflow': frame['receipt']['raw']='x'*(bridge._STAGE_RECEIPT_BYTES+1);raw=json.dumps(frame).encode()
        elif fault=='bad-rc': frame['receipt']['rc']=True;raw=json.dumps(frame).encode()
        elif fault=='bad-stage': frame['receipt']['stage']='release-rpm-oraclelinux-release-el9';raw=json.dumps(frame).encode()
        elif fault=='extra-frame': frame['extra']='DUMMY_PRIVATE_SENTINEL';raw=json.dumps(frame).encode()
        elif fault=='bad-rpm-rc': frame['receipt']['rpm_rc']=0;raw=json.dumps(frame).encode()
        complete=complete._replace(stdout=raw)
    with pytest.raises(bridge._StageFailure) as exc:
        bridge._stage_receipt(complete,binding)
    assert exc.value.reason==expected and exc.value.clean is clean
    assert exc.value.value()['snapshot'] is None and 'DUMMY_PRIVATE_SENTINEL' not in str(exc.value)


@pytest.mark.parametrize('mode', ['metadata-failure','missing-rpm','overflow','hang'])
def test_p2_platform_confirmed_failure_and_gate(fixture,monkeypatch,mode):
    make,_,trace,trap,_=fixture
    count=2 if mode=='metadata-failure' else 1
    ctx,names=make(count=count,forks=1,flags=selected_flags(bridge.PACKAGES))
    n=names[0]; ordinal=0 if mode in ('metadata-failure','missing-rpm') else 1
    driver=_p2_register(monkeypatch,ctx,trace,modes={(n,ordinal):mode},stage_seconds=4 if mode=='hang' else 30)
    rc,m,bundle=checked(ctx)
    got=_p2_rows(driver,n); done=_p2_rows(driver,n,'done')
    assert len(got)==len(done)==(1 if ordinal==0 else 3), (m,got,done)
    assert all(r['cleanup'] for r in done)
    scopes={c['scope_key']:c for c in bundle['document']['collections']
            if c['collector_id']==bridge.PLATFORM and c['host_id']==bridge.host_record(got[0]['run'],n)['host_id']}
    if mode=='metadata-failure':
        assert rc==5 and m['hosts'][0]['host_state']=='ERROR' and m['hosts'][1]['host_state']=='COMPLETE'
        assert m['hosts'][0]['platform']['reason_code']=='COMMAND_FAILED' and done[0]['rc']!=0
        assert not scopes and not (trace.parent/(n+'.'+bridge.OPENSSL+'.json')).exists()
        assert len(_p2_rows(driver,names[1]))==3
    elif mode=='missing-rpm':
        assert len(scopes)==10 and all(scopes[s]['collection_state']=='NOT_SCANNED' for s in bridge._PLATFORM_STAGES[1:])
        # Missing release-RPM tool is not a blanket ban on later producers.
        assert (trace.parent/(n+'.'+bridge.OPENSSL+'.json')).exists()
    else:
        first,second=bridge._PLATFORM_STAGES[1:]
        assert scopes[first]['collection_state']=='ERROR' and scopes[first]['reason_code']==('TIMEOUT' if mode=='hang' else 'OUTPUT_LIMIT')
        assert scopes[second]['collection_state']=='COLLECTED' and done[2]['rpm_rc']==1
        assert (trace.parent/(n+'.'+bridge.OPENSSL+'.json')).exists()
        if mode=='hang':
            assert done[1]['reason']=='COMMAND_TIMEOUT' and done[1]['rc']!=0 and done[1]['rpm_rc'] is None
        else:
            assert done[1]['reason']=='COMMAND_OK' and done[1]['state']=='ERROR'
    assert not trap.exists()


@pytest.mark.parametrize('fault', ['late-drift','invalid-frame','untrusted-cleanup','foreign-binding','interrupted'])
def test_p2_platform_fatal_stage_stops_dispatch(fixture,monkeypatch,fault):
    make,_,trace,trap,cfg=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    def corrupt(when,binding,completion):
        if binding.ordinal!=1:return completion
        if fault=='late-drift' and when=='prepare':
            with cfg.open('a') as f:f.write('\n# synthetic late source drift\n')
        elif when=='completion':
            if fault=='invalid-frame':return completion._replace(stdout=b'{"duplicate":1,"duplicate":2}')
            if fault=='untrusted-cleanup':return completion._replace(clean=False)
            if fault=='foreign-binding':return completion._replace(binding=binding._replace(target_id=names[1]))
            if fault=='interrupted':
                frame=json.loads(completion.stdout)
                frame['receipt'].update(reason_code='INTERRUPTED',rc=-15,payload=None,rpm_rc=None)
                return completion._replace(stdout=json.dumps(frame).encode('ascii'))
        return completion
    driver=_p2_register(monkeypatch,ctx,trace,fault=corrupt)
    before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    rc,m,bundle=checked(ctx)
    expected={'late-drift':'GUARD_REJECTED','invalid-frame':'INVALID_ADAPTER_RESULT',
              'untrusted-cleanup':'REMOTE_CLEANUP_UNCONFIRMED','foreign-binding':'REMOTE_CLEANUP_UNCONFIRMED',
              'interrupted':'INTERRUPTED'}[fault]
    assert rc==(7 if fault=='interrupted' else 6) and m['reason_code']==expected, m
    assert m['hosts'][0]['platform']['reason_code']==expected and not bundle['document']['collections']
    assert m['hosts'][1]['host_state']=='NOT_ATTEMPTED' and [n for n,_ in launches]==names[:1]
    assert [r['ordinal'] for r in _p2_rows(driver,names[0])]==([0] if fault=='late-drift' else [0,1])
    assert not _p2_rows(driver,names[1]) and not trap.exists() and _signal_state()==before


# Independently reap adopted test-owned supervisors. A worker's normal exit or
# absence of its own group is NOT proof that the P1 target group has gone.
# The local test parent is already trusted; these witnesses never enter the
# product queue, registry, handoff or evidence, and are not transport proofs.
from contextlib import contextmanager


@contextmanager
def _p2_owned_supervisors(driver):
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True); old=ctypes.c_int()
    assert libc.prctl(37,ctypes.byref(old),0,0,0)==0 and libc.prctl(36,1,0,0,0)==0
    reaped={}
    try:
        yield reaped
    finally:
        try:
            launches=[json.loads(p.read_bytes()) for p in driver.tmp.glob('*-launch.json')]
            groups=[json.loads(p.read_bytes()) for p in driver.tmp.glob('*-group.json')]
            end=max([time.monotonic()+.5]+[x['began']+driver.stage_seconds+3 for x in launches])
            for entry in launches:
                pid=entry['supervisor']
                while Path('/proc',str(pid)).exists() and time.monotonic()<end:
                    try:
                        got,status=os.waitpid(pid,os.WNOHANG)
                        if got:reaped[pid]=os.waitstatus_to_exitcode(status);break
                    except ChildProcessError:
                        pass
                    time.sleep(.02)
                assert not Path('/proc',str(pid)).exists() and not batch._scope.group_exists(pid), 'P1 supervisor still present'
            for entry in groups:
                assert not batch._scope.group_exists(entry['pgid']), 'P1 target group still present'
                assert all(not Path('/proc',str(pid)).exists() for pid in entry['pids']), 'P1 descendant still present'
            print('P2_OWNED_CLEANUP',json.dumps(dict(supervisors=len(launches),groups=len(groups),adopted_reaped=reaped)))
        finally:
            assert libc.prctl(36,old.value,0,0,0)==0


def _p2_wait(path,seconds=8):
    end=time.monotonic()+seconds
    while not path.exists():
        if time.monotonic()>=end:raise AssertionError('fixture synchronization timed out')
        time.sleep(.01)


@pytest.mark.parametrize('mode',['consumer-loss','signal'])
def test_p2_platform_worker_loss_and_signal_cleanup(fixture,monkeypatch,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    n=names[0]; driver=_p2_register(monkeypatch,ctx,trace,
        modes={(n,1):'consumer-loss' if mode=='consumer-loss' else 'hang'},stage_seconds=4)
    sent=[]; before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    if mode=='signal':
        poll=batch._ProducerWorkerWave.poll
        def interrupt(self):
            if not sent and (trace.parent/f'{n}-1-group.json').exists():
                sent.append(time.monotonic());os.kill(os.getpid(),signal.SIGINT)
            return poll(self)
        monkeypatch.setattr(batch._ProducerWorkerWave,'poll',interrupt)
    with _p2_owned_supervisors(driver) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==(7 if mode=='signal' else 6) and m['reason_code']==('INTERRUPTED' if mode=='signal' else 'REMOTE_CLEANUP_UNCONFIRMED'),m
    assert (mode!='signal' or sent) and m['hosts'][0]['host_state']=='ERROR' and m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    assert [n for n,_ in launches]==names[:1] and len(_p2_rows(driver,n))==2 and len(_p2_rows(driver,n,'done'))==1
    assert _p2_rows(driver,n)[1]['supervisor'] in reaped
    assert not bundle['document']['collections'] and not trap.exists() and _signal_state()==before


def test_p2_platform_peer_fatal_stop_cleans_independent_group(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.PACKAGES))
    a,b,_=names
    def corrupt(when,binding,completion):
        if when=='completion' and binding.target_id==a and binding.ordinal==1:
            group=trace.parent/f'{b}-1-group.json'; _p2_wait(group)
            assert batch._scope.group_exists(json.loads(group.read_bytes())['pgid'])
            return completion._replace(stdout=b'{"bad":true}')
        return completion
    driver=_p2_register(monkeypatch,ctx,trace,modes={(b,1):'hang'},stage_seconds=6,fault=corrupt)
    before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(driver) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED', m
    assert m['hosts'][0]['platform']['reason_code']=='INVALID_ADAPTER_RESULT'
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert [n for n,_ in launches]==names[:2] and all(len(_p2_rows(driver,n))==2 for n in names[:2])
    assert _p2_rows(driver,b)[1]['supervisor'] in reaped and len(_p2_rows(driver,b,'done'))==1
    assert not bundle['document']['collections'] and not trap.exists() and _signal_state()==before


@pytest.mark.parametrize('in_flight',[False,True],ids=['no-new-stage','active-stage'])
def test_p2_platform_dual_worker_earliest_lease(fixture,monkeypatch,in_flight):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.PACKAGES))
    a,b,_=names; ready=trace.parent/'a-ready'; verified=trace.parent/'b-verified'
    marks={}; waves=[]
    def synchronize(when,binding,completion):
        if not in_flight and when=='prepare' and binding.target_id==a and binding.ordinal==1:
            ready.write_text('ready'); _p2_wait(verified)
            worker=batch._PLATFORM_WORKER.get(); end=worker.lease.limit(a)
            (trace.parent/'child-lease.json').write_text(json.dumps(dict(end=end,now=time.monotonic())))
        return completion
    driver=_p2_register(monkeypatch,ctx,trace,versions={b:{'distribution':'Debian','os_family':'Debian'}},
        modes={(a,1):'hang'} if in_flight else {},stage_seconds=6 if in_flight else 30,fault=synchronize)
    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator); send=q.send_task_result
        def hold(result):
            if result.as_wire_task_result().host_name==b:
                _p2_wait(trace.parent/f'{a}-1-group.json' if in_flight else ready)
                send(result);time.sleep(15)
            else:send(result)
        q.send_task_result=hold;return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    accepted=batch._ProducerWorkerWave._receipt_accepted
    def observe(self):
        result=accepted(self)
        if b in self.ledger.projections and not verified.exists():
            assert b not in self.confirmed and self.workers[b].is_alive()
            end=self.limit(); assert end==min(self.ends[b],self.grace[b])<self.ends[a]
            assert self.lease.limit(a)==end
            marks.update(earliest=end,verified=time.monotonic());waves.append(self)
            verified.write_text('verified')
        return result
    monkeypatch.setattr(batch._ProducerWorkerWave,'_receipt_accepted',observe)
    before=_signal_state();launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(driver) as reaped:
        rc,m,bundle=checked(ctx);marks['finished']=time.monotonic()
    assert waves and marks['verified']<marks['earliest'] and [n for n,_ in launches]==names[:2],m
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    # A refused launch can return its own validated, empty failure envelope.
    # An already active stage cannot turn a late receipt into observations.
    assert rc==6 and set(bundle['handoff_metrics'])==set(bundle['companions'])
    assert b in bundle['companions'] and set(bundle['companions']) <= {a,b}
    assert not bundle['companions'].get(a)
    assert all(not r['collection_ids'] for r in [m['hosts'][0]['platform'], *m['hosts'][0]['collectors']])
    assert len(bundle['document']['collections'])==17 and not trap.exists() and _signal_state()==before
    if in_flight:
        assert set(bundle['companions'])=={b}
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED'
        assert len(_p2_rows(driver,a))==2 and len(_p2_rows(driver,a,'done'))==1
        assert _p2_rows(driver,a)[1]['supervisor'] in reaped
        assert marks['earliest']-.15<=marks['finished']<=marks['earliest']+batch._WORKER_GRACE+2
    else:
        child=json.loads((trace.parent/'child-lease.json').read_bytes())
        assert child['end']==marks['earliest'] and 0<child['end']-child['now']<=batch._WORKER_GRACE
        assert len(_p2_rows(driver,a))==1 and m['reason_code']=='CONTROLLER_TIMEOUT'
        assert set(bundle['companions'])=={a,b} and m['hosts'][0]['platform']['reason_code']=='CONTROLLER_TIMEOUT'
    assert all(not _p2_rows(driver,n) for n in names[2:])
    print('P2_EARLIEST_LEASE',json.dumps(dict(in_flight=in_flight,**marks)))


# O2 native fixture: only the stage selected by the actual worker is packaged.
# Reuse the P2 bounded driver pattern, with independent O1 supervisor evidence.
class _O2Driver(_P2Driver):
    def __init__(self, tmp, ctx, *, real=False, modes=None, stage_seconds=30, fault=None):
        super().__init__(tmp, ctx, modes=modes, stage_seconds=stage_seconds, fault=fault)
        self.real = real
        self.o1 = self.p1.with_name('pqc_openssl_acquire.py')
        self.validator = bridge._bound_openssl_stage_validator()
        self.parent_pid = os.getpid()

    def prepare(self, binding):
        import subprocess
        import selectors
        from ansible import constants as C
        from ansible.plugins.loader import module_loader, module_utils_loader
        from ansible.executor.module_common import modify_module
        from ansible.parsing.dataloader import DataLoader
        from ansible.template import Templar
        name, stage, ordinal = binding.target_id, binding.stage, binding.ordinal
        assert type(binding) is bridge._OpenSSLStageBinding
        assert binding.producer_id == bridge.OPENSSL and binding.task_uuid and binding.run_id
        assert name in self.ctx._targets and os.getpid() != self.parent_pid
        assert stage == bridge._OPENSSL_STAGES[ordinal]
        stem = f'{name}-{ordinal}'
        private = self.tmp / stem
        private.mkdir(mode=0o700)
        mode = self.modes.get((name, ordinal), 'ok')
        source = self.o1
        module_name = 'security.compliance_pqc_readiness.pqc_openssl_acquire'
        group = self.tmp / (stem + '-group.json')
        if not self.real:
            commands = {
                'rpm-openssl': ['-q', '--queryformat', '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n', 'openssl'],
                'rpm-openssl-libs': ['-q', '--queryformat', '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n', 'openssl-libs'],
                'version': ['version'], 'providers': ['list', '-providers'],
                'kem': ['list', '-kem-algorithms'], 'signature': ['list', '-signature-algorithms'],
                'tls-groups': ['list', '-tls-groups', '-tls1_3'],
            }
            replies = {
                'rpm-openssl': (b'openssl\t3.5.5\t1.el9\tx86_64\n', b'', 0),
                'rpm-openssl-libs': (b'', b'package openssl-libs is not installed\n', 1),
                'version': (b'OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)\n', b'', 0),
                'providers': (b'Providers:\n  default\n    version: 3.5.5\n    status: active\n', b'', 0),
                'kem': (b'{ ML-KEM-768, bad alias } @ default\nML-KEM-512 @ default\n', b'', 0),
                'signature': (b'', b'list: Unknown option: -signature-algorithms\n', 1),
                'tls-groups': (b'x25519:X25519MLKEM768\n', b'', 0),
            }
            exe = private / 'fixed-fixture'
            out, err, rc = replies[stage]
            if mode == 'inner-failure':
                out, err, rc = b'', b'fixture failure\n', 7
            script = f'''#!{self.python} -I
import json,os,sys,time,signal
assert sys.argv[1:]=={commands[stage]!r}
assert os.geteuid()=={os.geteuid()} and os.read(0,1)==b''
mode={mode!r}
pids=[os.getpid()]
if mode in ('outer-timeout','consumer-loss'):
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    child=os.fork()
    if child==0:
        time.sleep(60);os._exit(0)
    pids.append(child)
with open({str(group)!r},'x') as f:json.dump(dict(pids=pids,pgid=os.getpgrp()),f)
if mode in ('outer-timeout','inner-timeout','consumer-loss'):time.sleep(60)
os.write(1,{out!r});os.write(2,{err!r});sys.exit({rc})
'''
            exe.write_text(script); exe.chmod(0o700)
            raw = self.o1.read_text()
            changes = {"RPM_EXECUTABLE = '/usr/bin/rpm'": 'RPM_EXECUTABLE = ' + repr(str(exe)),
                       "OPENSSL_EXECUTABLE = '/usr/bin/openssl'": 'OPENSSL_EXECUTABLE = ' + repr(str(exe)),
                       'STAGE_SECONDS = 30': 'STAGE_SECONDS = ' + str(self.stage_seconds)}
            if mode == 'inner-timeout':
                changes['INNER_SECONDS = 27'] = 'INNER_SECONDS = 2'
            for before, after in changes.items():
                assert raw.count(before) == 1
                raw = raw.replace(before, after)
            source = private / self.o1.name
            source.write_text(raw)
            module_name = 'pqc_openssl_acquire'
            module_loader._extra_dirs = [str(private)]
            module_loader._clear_caches()
            module_utils_loader.add_directory(str(ROOT / 'plugins/module_utils'))
        else:
            assert stage not in ssl.PACKAGES and Path('/usr/bin/openssl').is_file()
        resolved = module_loader.find_plugin_with_context(module_name, '.py')
        assert resolved.resolved and Path(resolved.plugin_resolved_path).resolve() == source.resolve()
        prior_tmp = C.DEFAULT_LOCAL_TMP
        try:
            C.DEFAULT_LOCAL_TMP = str(private)
            bits = modify_module(module_name=module_name, module_path=str(source),
                module_args={'stage': stage, '_ansible_no_log': True}, templar=Templar(loader=DataLoader()),
                task_vars={'ansible_python_interpreter': self.python, 'ansible_playbook_python': sys.executable},
                remote_is_local=False)
        finally:
            C.DEFAULT_LOCAL_TMP = prior_tmp
        assert bits.module_style == 'new'
        wrapper = private / 'wrapper.py'
        wrapper.write_bytes(bits.b_module_data); wrapper.chmod(0o600)
        if self.fault is not None:
            self.fault('prepare', binding, None)

        def launch(begin):
            end = begin()
            try:
                proc = subprocess.Popen([self.python, '-I', '-B', str(wrapper)], cwd=private,
                    env={'PATH': '/usr/bin:/bin', 'HOME': str(private), 'TMPDIR': str(private), 'LC_ALL': 'C.UTF-8'},
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True)
            except OSError:
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            (self.tmp / (stem + '-launch.json')).write_text(json.dumps(dict(
                stage=stage, ordinal=ordinal, task=binding.task_uuid, run=binding.run_id,
                worker=os.getpid(), supervisor=proc.pid, began=time.monotonic(), end=end)))
            buffers = [bytearray(), bytearray()]
            try:
                with selectors.DefaultSelector() as sel:
                    for i, stream in enumerate((proc.stdout, proc.stderr)):
                        sel.register(stream, selectors.EVENT_READ, i)
                    while sel.get_map() or proc.poll() is None:
                        if mode == 'consumer-loss' and group.exists():
                            os._exit(17)
                        left = end - time.monotonic()
                        assert left > 0
                        if not sel.get_map():
                            time.sleep(min(.01, left)); continue
                        for key, _ in sel.select(min(.02, left)):
                            room = bridge._STAGE_FRAME_BYTES - sum(map(len, buffers))
                            data = os.read(key.fd, min(4096, room + 1))
                            assert len(data) <= room
                            if data: buffers[key.data].extend(data)
                            else: sel.unregister(key.fileobj)
                proc.wait(timeout=max(.01, end-time.monotonic()))
            finally:
                proc.stdout.close(); proc.stderr.close()
                # Never terminate the sole O1 cleanup supervisor. An abandoned
                # worker's separate session remains bounded by O1 itself; the
                # parent test reaps it independently, not as worker proof.
                if proc.poll() is None:
                    proc.wait(timeout=self.stage_seconds + 1)
            assert proc.returncode == 0 and not buffers[1]
            assert not batch._scope.group_exists(proc.pid)
            if group.exists():
                witness = json.loads(group.read_bytes())
                assert witness['pgid'] != proc.pid
                assert not batch._scope.group_exists(witness['pgid'])
                assert all(not Path('/proc',str(pid)).exists() for pid in witness['pids'])
            # Independently witness actual O1 success/cleanup before any test
            # mutation. The product must still parse, bind and validate the
            # returned frame itself with the original canonical validator.
            raw = bytes(buffers[0]); receipt = json.loads(raw)['receipt']
            self.validator(receipt, stage)
            assert receipt['cleanup_confirmed'] is True
            (self.tmp / (stem + '-done.json')).write_text(json.dumps(dict(
                reason=receipt['reason_code'], wrapper_rc=proc.returncode, outer_rc=receipt['rc'],
                payload=receipt['payload'],
                cleanup=True, ended=time.monotonic())))
            completion = bridge._StageCompletion(binding, raw, bytes(buffers[1]), proc.returncode, True, True)
            return self.fault('completion', binding, completion) if self.fault is not None else completion
        return launch


def _o2_register(monkeypatch, ctx, trace, *, platform_kwargs=None, **kwargs):
    p2 = _p2_register(monkeypatch, ctx, trace, **(platform_kwargs or {}))
    directory = trace.parent / 'o2'
    directory.mkdir(mode=0o700)
    o2 = _O2Driver(directory, ctx, **kwargs)
    registry = bridge._producer_adapters()
    registry[bridge.OPENSSL] = bridge._OpenSSLStageAdapter(o2.prepare)
    monkeypatch.setattr(bridge, '_producer_adapters', lambda: registry)
    return p2, o2


def test_o2_fixed_budgets_and_flag_ordinals():
    session = batch._ProducerSession(RULES)
    assert session.budget(bridge.PRODUCERS) == 155
    session.staged = True
    assert session.budget(bridge.PRODUCERS) == 382
    session.openssl_staged = True
    assert batch._platform_budget() == 258 and batch._openssl_budget() == 562
    assert session.budget((bridge.PLATFORM, bridge.OPENSSL)) == 820
    host = batch._GUARD_SECONDS + batch._SSH_SECONDS + session.budget(bridge.PRODUCERS) + batch._WORKER_GRACE + 5
    assert host == 965 and 2*batch._GUARD_SECONDS + 10*(2*batch._GUARD_SECONDS+host)+5 == 10315
    for flags, indices in [(selected_flags(), []), (selected_flags(bridge.PACKAGES), [0,1]),
                           (selected_flags(bridge.SSL), [2,3,4,5,6]),
                           (ALL, list(range(7)))]:
        assert bridge._openssl_plan(flags) == tuple((i, ssl.SLOTS[i]) for i in indices)
    assert bridge._producer_adapters() == batch._passive_adapters() == {}


@pytest.mark.parametrize('families,indices', [
    ((bridge.PACKAGES,bridge.SSL),list(range(7))),
    ((bridge.PACKAGES,),[0,1]), ((bridge.SSL,),[2,3,4,5,6]),
    ((),[]),
])
def test_o2_actual_native_flags(fixture, monkeypatch, families, indices):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=1,flags=selected_flags(*families))
    p2,o2 = _o2_register(monkeypatch,ctx,trace)
    rc,m,bundle = checked(ctx)
    n = names[0]; stages = _p2_rows(o2,n); done = _p2_rows(o2,n,'done')
    assert [x['ordinal'] for x in stages] == indices
    assert [x['stage'] for x in stages] == [ssl.SLOTS[i] for i in indices]
    assert len(stages) == len(done)
    if indices:
        platform_stages = _p2_rows(p2,n)
        assert len(platform_stages)==3 and len({x['task'] for x in platform_stages+stages})==1
        assert len({x['worker'] for x in platform_stages+stages})==1
        assert _p2_rows(p2,n,'done')[-1]['ended']<=stages[0]['began']
        assert all(x['cleanup'] and x['wrapper_rc']==x['outer_rc']==0 for x in done)
        assert all(a['ended']<=b['began'] for a,b in zip(done,stages[1:]))
        by = dict(zip(indices,[x['payload'] for x in done]))
        if 1 in by:
            assert (by[1]['reason'],by[1]['rc'])==('PACKAGE_ABSENT',1)
        if 4 in by:
            assert by[4]['reason']=='FORMAT_GAP' and by[4]['rows']==[['default',['ML-KEM-512']]]
            assert (by[5]['reason'],by[5]['rc'])==('UNSUPPORTED_FLAG',1)
        assert len(bundle['document']['collections'])==17+(3 in indices)
        detail=bundle['companions'][n][bridge.OPENSSL]
        assert len(detail)==7+(3 in indices)
        assert not any(c['level'] in ('L3','L4','L5') and c['assessment_state']=='PASS'
                       for c in bundle['assessed']['claims'])
    else:
        assert not _p2_rows(p2,n)
    assert not trap.exists()


@pytest.mark.parametrize('versions', [
    {'distribution':'Debian','os_family':'Debian'},
    {'distribution_version':'unknown','distribution_major_version':None},
])
def test_o2_actual_platform_gap(fixture, monkeypatch, versions):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=1,flags=selected_flags(bridge.PACKAGES,bridge.SSL))
    p2,o2 = _o2_register(monkeypatch,ctx,trace,platform_kwargs={'versions':{names[0]:versions}})
    rc,m,bundle=checked(ctx)
    assert len(_p2_rows(p2,names[0]))==1 and not _p2_rows(o2,names[0])
    detail=bundle['companions'][names[0]][bridge.OPENSSL]
    assert len(detail)==7
    assert all(x['reason'] in ('PLATFORM_OUT_OF_SCOPE','PLATFORM_UNRESOLVED') and x['rc'] is None for x in detail)
    assert not trap.exists()


def test_o2_mixed_platform_refused_before_connect(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.SSL))
    register(monkeypatch,trace)
    registry=bridge._producer_adapters()
    def forbidden(*args):
        raise AssertionError('stage prepare must not be reached')
    registry[bridge.OPENSSL]=bridge._OpenSSLStageAdapter(forbidden)
    monkeypatch.setattr(bridge,'_producer_adapters',lambda:registry)
    launches=_observe_native_queue(monkeypatch)
    with pytest.raises(batch.Denied,match='INVALID_ADAPTER_REGISTRY'):
        checked(ctx)
    assert not launches and not trap.exists()


@pytest.mark.parametrize('mode,reason,inner', [
    ('outer-timeout','TIMEOUT',None),('inner-timeout','TIMEOUT',-9),
    ('inner-failure','COMMAND_FAILED',7),
])
def test_o2_actual_failure_rc_layers(fixture, monkeypatch, mode, reason, inner):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.PACKAGES))
    n=names[0]
    _,o2=_o2_register(monkeypatch,ctx,trace,modes={(n,0):mode},stage_seconds=6)
    rc,m,bundle=checked(ctx)
    done=_p2_rows(o2,n,'done'); assert len(done)==2 and all(x['cleanup'] for x in done)
    assert done[0]['wrapper_rc']==0
    if inner is None:
        assert done[0]['reason']=='COMMAND_TIMEOUT' and done[0]['outer_rc']!=0 and done[0]['payload'] is None
    else:
        assert done[0]['outer_rc']==0 and done[0]['payload']['rc']==inner
    detail={x['slot']:x for x in bundle['companions'][n][bridge.OPENSSL]}
    assert (detail['rpm-openssl']['reason'],detail['rpm-openssl']['rc'])==(reason,inner)
    assert (detail['rpm-openssl-libs']['reason'],detail['rpm-openssl-libs']['rc'])==('PACKAGE_ABSENT',1)
    assert not trap.exists()


@pytest.mark.parametrize('fault',['guard','foreign','producer','ordinal','replay','frame','cleanup','interrupted'])
def test_o2_native_fatal_retains_platform(fixture,monkeypatch,fault):
    make,_,trace,trap,cfg=fixture
    ctx,names=make(count=2,forks=1,flags=ALL)
    n=names[0]
    def corrupt(when,binding,completion):
        if binding.ordinal!=1:return completion
        if fault=='guard' and when=='prepare':
            with cfg.open('a') as f:f.write('\n# anonymous O2 guard drift\n')
        if when!='completion':return completion
        if fault=='foreign':return completion._replace(binding=binding._replace(target_id=names[1]))
        if fault=='producer':return completion._replace(binding=binding._replace(producer_id=bridge.PLATFORM))
        if fault=='ordinal':return completion._replace(binding=binding._replace(ordinal=0))
        if fault=='replay':return completion._replace(binding=binding._replace(ordinal=binding.ordinal))
        if fault=='frame':return completion._replace(stdout=b'{"duplicate":1,"duplicate":2}')
        if fault=='cleanup':return completion._replace(clean=False)
        if fault=='interrupted':
            frame=json.loads(completion.stdout)
            frame['receipt'].update(reason_code='INTERRUPTED',rc=-15,payload=None)
            return completion._replace(stdout=json.dumps(frame).encode('ascii'))
        return completion
    p2,o2=_o2_register(monkeypatch,ctx,trace,fault=corrupt)
    rc,m,bundle=checked(ctx)
    rows=m['hosts']; by={c['collector_id']:c for c in rows[0]['collectors']}
    expected = {'guard':'GUARD_REJECTED','foreign':'REMOTE_CLEANUP_UNCONFIRMED',
                'producer':'REMOTE_CLEANUP_UNCONFIRMED','ordinal':'REMOTE_CLEANUP_UNCONFIRMED',
                'replay':'REMOTE_CLEANUP_UNCONFIRMED','frame':'INVALID_ADAPTER_RESULT',
                'cleanup':'REMOTE_CLEANUP_UNCONFIRMED','interrupted':'INTERRUPTED'}[fault]
    assert rc==(7 if fault=='interrupted' else 6) and m['reason_code']==expected
    assert all(by[f]['reason_code']==expected for f in (bridge.PACKAGES,bridge.SSL))
    assert rows[0]['host_state']=='ERROR' and rows[1]['host_state']=='NOT_ATTEMPTED'
    assert len(_p2_rows(p2,n))==3 and len(_p2_rows(o2,n))==(1 if fault=='guard' else 2)
    assert set(bundle['companions'][n])=={bridge.PLATFORM}
    assert len(bundle['document']['collections'])==10
    assert all(by[f]['state']=='ERROR' and not by[f]['collection_ids'] for f in (bridge.PACKAGES,bridge.SSL))
    assert all(by[f]['state']=='NOT_SCANNED' for f in (bridge.POLICY_FLAG,bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG))
    assert not trap.exists()


def test_o2_actual_consumer_loss(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    n=names[0]
    p2,o2=_o2_register(monkeypatch,ctx,trace,modes={(n,0):'consumer-loss'},stage_seconds=4)
    with _p2_owned_supervisors(o2) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED'
    assert len(_p2_rows(p2,n))==3 and len(_p2_rows(o2,n))==1
    assert _p2_rows(o2,n)[0]['supervisor'] in reaped
    assert m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    assert not bundle['document']['collections'] and not trap.exists()


@pytest.mark.skipif(not Path('/usr/bin/openssl').is_file(),reason='fixed local OpenSSL unavailable')
def test_o2_actual_fqcn_runtime(fixture, monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.SSL))
    _,o2=_o2_register(monkeypatch,ctx,trace,real=True)
    rc,m,bundle=checked(ctx)
    done=_p2_rows(o2,names[0],'done')
    assert len(done)==5 and all(x['cleanup'] and x['wrapper_rc']==0 for x in done)
    assert done[0]['payload']['state']=='COLLECTED'
    assert not trap.exists()


@pytest.mark.parametrize('fault',['wrong-stage','wrong-producer','wrong-run','wrong-task','wrong-host',
                                  'duplicate','nan','oversize','extra','wrapper','cleanup'])
def test_o2_closed_receipt(fixture,fault):
    make,_,_,_,_=fixture;make(count=1)
    binding=bridge._OpenSSLStageBinding(RUN,HOST,'task-001',bridge.OPENSSL,'rpm-openssl',0)
    payload=dict(state='COLLECTED',reason='PACKAGE_ABSENT',rc=1,rows=[['openssl',None,None,None]])
    receipt=dict(format=1,stage=binding.stage,reason_code='COMMAND_OK',rc=0,
                 cleanup_confirmed=True,payload=payload)
    frame=dict(changed=False,invocation={'module_args':{'stage':binding.stage}},receipt=receipt)
    raw=json.dumps(frame).encode('ascii')
    complete=bridge._StageCompletion(binding,raw,b'',0,True,True)
    assert bridge._stage_receipt(complete,binding)==receipt
    if fault in ('wrong-producer','wrong-run','wrong-task','wrong-host'):
        field,value={'wrong-producer':('producer_id',bridge.PLATFORM),'wrong-run':('run_id','foreign'),
                     'wrong-task':('task_uuid','foreign'),'wrong-host':('target_id','foreign.example.invalid')}[fault]
        complete=complete._replace(binding=binding._replace(**{field:value}))
    elif fault=='wrong-stage':
        frame['receipt']['stage']='rpm-openssl-libs';complete=complete._replace(stdout=json.dumps(frame).encode())
    elif fault=='duplicate':
        complete=complete._replace(stdout=raw.replace(b'"changed": false',b'"changed": false, "changed": false'))
    elif fault=='nan':
        complete=complete._replace(stdout=raw.replace(b'"rc": 0',b'"rc": NaN'))
    elif fault=='oversize':
        complete=complete._replace(stdout=b'x'*(bridge._STAGE_FRAME_BYTES+1))
    elif fault=='extra':
        frame['extra']='DUMMY_PRIVATE_SENTINEL';complete=complete._replace(stdout=json.dumps(frame).encode())
    elif fault=='wrapper':
        complete=complete._replace(wrapper_rc=1)
    else:
        complete=complete._replace(clean=False)
    with pytest.raises(bridge._StageFailure):
        bridge._stage_receipt(complete,binding)



@pytest.mark.parametrize('in_flight',[False,True],ids=['no-new-stage','active-stage'])
def test_o2_dual_worker_earliest_lease(fixture,monkeypatch,in_flight):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.PACKAGES))
    a,b,_=names; ready=trace.parent/'o2-a-ready'; verified=trace.parent/'o2-b-verified'
    marks={}
    def synchronize(when,binding,completion):
        if not in_flight and when=='prepare' and binding.target_id==a and binding.ordinal==0:
            ready.write_text('ready'); _p2_wait(verified)
            worker=batch._PLATFORM_WORKER.get()
            end=worker.lease.limit(a)
            (trace.parent/'o2-child-lease.json').write_text(json.dumps(dict(end=end,now=time.monotonic())))
        return completion
    p2,o2=_o2_register(monkeypatch,ctx,trace,
        platform_kwargs={'versions':{b:{'distribution':'Debian','os_family':'Debian'}}},
        modes={(a,0):'outer-timeout'} if in_flight else {},
        stage_seconds=6 if in_flight else 30,fault=synchronize)
    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator); send=q.send_task_result
        def hold(result):
            if result.as_wire_task_result().host_name==b:
                _p2_wait(o2.tmp/f'{a}-0-group.json' if in_flight else ready)
                send(result);time.sleep(15)
            else:send(result)
        q.send_task_result=hold;return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    accepted=batch._ProducerWorkerWave._receipt_accepted
    def observe(self):
        result=accepted(self)
        if b in self.ledger.projections and not verified.exists():
            assert b not in self.confirmed and self.workers[b].is_alive()
            end=self.limit()
            assert end==min(self.ends[b],self.grace[b])<self.ends[a]
            assert self.lease.limit(a)==end
            marks.update(earliest=end,verified=time.monotonic())
            verified.write_text('verified')
        return result
    monkeypatch.setattr(batch._ProducerWorkerWave,'_receipt_accepted',observe)
    before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(o2) as reaped:
        rc,m,bundle=checked(ctx)
    assert marks['verified']<marks['earliest'] and [n for n,_ in launches]==names[:2]
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert rc==6 and b in bundle['companions'] and not _p2_rows(o2,b)
    assert not any(_p2_rows(o2,n) or _p2_rows(p2,n) for n in names[2:])
    if in_flight:
        assert len(_p2_rows(o2,a))==1 and not _p2_rows(o2,a,'done')
        assert _p2_rows(o2,a)[0]['supervisor'] in reaped
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED'
        assert a not in bundle['companions']
    else:
        child=json.loads((trace.parent/'o2-child-lease.json').read_bytes())
        assert child['end']==marks['earliest'] and 0<child['end']-child['now']<=batch._WORKER_GRACE
        assert not _p2_rows(o2,a) and m['reason_code']=='CONTROLLER_TIMEOUT'
        assert set(bundle['companions'][a])=={bridge.PLATFORM}
        row=next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.PACKAGES)
        assert row['reason_code']=='CONTROLLER_TIMEOUT' and not row['collection_ids']
    assert not trap.exists() and _signal_state()==before


def test_o2_fatal_context_is_not_legacy_authority():
    flags=selected_flags(bridge.PACKAGES)
    data=envelope(flags=flags)
    data['records'][1].update(reason_code='GUARD_REJECTED',rc=None,cleanup_confirmed=True,snapshot=None)
    with pytest.raises(bridge.BridgeError):
        bridge.normalize_handoff(data,RUN,HOST,flags,TIME,RULES)
    result=bridge.normalize_handoff(data,RUN,HOST,flags,TIME,RULES,staged_openssl=True)
    assert set(result.companions)=={bridge.PLATFORM}
    assert result.outcomes[bridge.PACKAGES]['reason_code']=='GUARD_REJECTED'
    assert not result.outcomes[bridge.PACKAGES]['collection_ids']



# CP2 uses the existing CP1 private fixture and native packaging API. The
# canonical controller validator is never replaced by a fixture validator.
def _cp2_fixture_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        '_cp2_acquisition_fixture', ROOT / 'tests/unit/test_policy_acquisition.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _CP2Driver(_P2Driver):
    def __init__(self, tmp, ctx, *, fqcn=False, large=False, modes=None,
                 stage_seconds=30, fault=None):
        super().__init__(tmp, ctx, modes=modes, stage_seconds=stage_seconds, fault=fault)
        self.cp1 = _cp2_fixture_module()
        self.fqcn, self.large = fqcn, large
        self.parent_pid = os.getpid()
        self.validator = bridge._bound_policy_stage_validator()

    def prepare(self, binding):
        import selectors
        import subprocess
        assert type(binding) is bridge._PolicyStageBinding and binding.producer_id == bridge.POLICY
        name, stage, ordinal = binding.target_id, binding.stage, binding.ordinal
        assert binding.run_id and binding.task_uuid and name in self.ctx._targets
        assert os.getpid() != self.parent_pid and stage == bridge._POLICY_STAGES[ordinal]
        stem = f'{name}-{ordinal}'
        private = self.tmp / stem
        private.mkdir(mode=0o700)
        mode = self.modes.get((name, ordinal), 'ok')
        cp1 = self.cp1
        root = cp1._root(private)
        cp1._write(root, cp1.acq.PATHS['kernel-fips'], b'1\n')
        group = self.tmp / (stem + '-group.json')
        if self.large:
            # Each file and aggregate stay within the CP1 input bounds, but
            # the typed reader projection exceeds the original 16 KiB cap.
            values = ['A'+str(i)+'x'*89 for i in range(64)]
            cp1._write(root, cp1.acq.PATHS['current-policy'],
                       ('cipher = '+' '.join(values)+'\n').encode())
            for scope in ('backend-openssh', 'backend-opensshserver'):
                cp1._write(root, cp1.acq.PATHS[scope],
                           ('Ciphers '+','.join(values)+'\n').encode())
            suites = ['TLS_'+str(i)+'A'*88 for i in range(64)]
            for scope in ('backend-openssl', 'backend-opensslcnf'):
                cp1._write(root, cp1.acq.PATHS[scope],
                           ('Ciphersuites = '+':'.join(suites)+'\n').encode())
        if mode == 'total-limit':
            for scope in ('current-policy', 'backend-openssh', 'backend-opensshserver',
                          'backend-openssl', 'backend-opensslcnf'):
                cp1._write(root, cp1.acq.PATHS[scope], b'#'+b'x'*16383)
        if stage != 'reader':
            # The other fixed show path exists too; it must never be a retry.
            other = 'show-sbin' if stage == 'show-bin' else 'show-bin'
            cp1._script(root, other, 'raise AssertionError("unexpected fallback")')
            if mode != 'missing-show':
                cp1._reply(root, stage, b'FIPS\n' if stage == 'show-bin' else b'DEFAULT\n',
                           rc=7 if mode == 'show-failure' else 0)
        fixture = cp1._fixture(private, root, fqcn=self.fqcn, outer=self.stage_seconds)
        if mode in ('outer-timeout', 'consumer-loss'):
            # The private native acquisition child, not the outer supervisor,
            # hangs. The original bounded CP1 supervisor must reap its group.
            source = fixture[0]
            raw = source.read_text()
            anchor = 'def _acquire(stage):\n'
            assert raw.count(anchor) == 1
            raw = raw.replace(anchor, anchor +
                '    import json, time, signal, os\n'
                '    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                f'    with open({str(group)!r}, "x") as marker:\n'
                '        json.dump(dict(pids=[os.getpid()], pgid=os.getpgrp()), marker)\n'
                '    time.sleep(60)\n')
            source.write_text(raw)
        wrapper, env = cp1._package(private / 'native', stage, fixture)
        if self.fault is not None:
            self.fault('prepare', binding, None)

        def launch(begin):
            if mode == 'no-begin':
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            end = begin()
            if mode == 'no-start':
                (self.tmp / (stem + '-no-start.json')).write_text('{}')
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            if mode == 'untrusted-clean-failure':
                raise bridge._StageFailure('COMMAND_TIMEOUT', -9, True)
            proc = subprocess.Popen([self.python, '-I', '-B', str(wrapper)], cwd=wrapper.parent,
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)
            (self.tmp / (stem + '-launch.json')).write_text(json.dumps(dict(
                stage=stage, ordinal=ordinal, task=binding.task_uuid, run=binding.run_id,
                worker=os.getpid(), supervisor=proc.pid, began=time.monotonic(), end=end)))
            buffers = [bytearray(), bytearray()]
            try:
                with selectors.DefaultSelector() as sel:
                    for i, stream in enumerate((proc.stdout, proc.stderr)):
                        sel.register(stream, selectors.EVENT_READ, i)
                    while sel.get_map() or proc.poll() is None:
                        if mode == 'consumer-loss' and group.exists():
                            os._exit(17)
                        left = end-time.monotonic()
                        assert left > 0
                        if not sel.get_map():
                            time.sleep(min(.01, left))
                            continue
                        for key, _ in sel.select(min(.02, left)):
                            room = bridge._POLICY_FRAME_BYTES-sum(map(len, buffers))
                            data = os.read(key.fd, min(4096, room+1))
                            assert len(data) <= room
                            if data:
                                buffers[key.data].extend(data)
                            else:
                                sel.unregister(key.fileobj)
                proc.wait(timeout=max(.01, end-time.monotonic()))
            finally:
                proc.stdout.close()
                proc.stderr.close()
                if proc.poll() is None:
                    proc.wait(timeout=self.stage_seconds+1)
            assert proc.returncode == 0 and not buffers[1]
            assert not batch._scope.group_exists(proc.pid)
            if group.exists():
                witness = json.loads(group.read_bytes())
                assert witness['pgid'] != proc.pid
                assert not batch._scope.group_exists(witness['pgid'])
                assert all(not Path('/proc', str(pid)).exists() for pid in witness['pids'])
            raw = bytes(buffers[0])
            receipt = json.loads(raw)['receipt']
            self.validator(receipt, stage)
            assert receipt['cleanup_confirmed'] is True
            (self.tmp / (stem + '-done.json')).write_text(json.dumps(dict(
                reason=receipt['reason_code'], outer_rc=receipt['rc'], wrapper_rc=proc.returncode,
                payload=receipt['payload'], cleanup=True, ended=time.monotonic(), frame_bytes=len(raw))))
            completion = bridge._StageCompletion(binding, raw, bytes(buffers[1]), proc.returncode, True, True)
            return self.fault('completion', binding, completion) if self.fault is not None else completion
        return launch


def _cp2_register(monkeypatch, ctx, trace, *, platform_kwargs=None, o2_kwargs=None, **kwargs):
    if o2_kwargs is None:
        p2 = _p2_register(monkeypatch, ctx, trace, **(platform_kwargs or {}))
        o2 = None
    else:
        p2, o2 = _o2_register(monkeypatch, ctx, trace, platform_kwargs=platform_kwargs, **o2_kwargs)
    directory = trace.parent / 'cp2'
    directory.mkdir(mode=0o700)
    cp2 = _CP2Driver(directory, ctx, **kwargs)
    registry = bridge._producer_adapters()
    registry[bridge.POLICY] = bridge._PolicyStageAdapter(cp2.prepare)
    monkeypatch.setattr(bridge, '_producer_adapters', lambda: registry)
    return p2, o2, cp2


def _cp2_tool(state):
    if state == 'ok':
        return dict(state='OK', exists=True, isreg=True, islnk=False, executable=True)
    if state == 'link':
        return dict(state='OK', exists=True, isreg=False, islnk=True, executable=None)
    if state == 'unknown':
        return dict(state='UNKNOWN')
    assert state == 'absent'
    return dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)


def test_cp2_fixed_budgets_and_caps():
    session = batch._ProducerSession(RULES)
    assert session.budget(bridge.PRODUCERS) == 155
    session.staged = session.openssl_staged = True
    assert session.budget(bridge.PRODUCERS) == 913
    session.policy_staged = True
    assert batch._policy_budget() == 182 and session.budget(bridge.PRODUCERS) == 1064
    host = batch._GUARD_SECONDS+batch._SSH_SECONDS+session.budget(bridge.PRODUCERS)+batch._WORKER_GRACE+5
    assert host == 1116 and 2*batch._GUARD_SECONDS+10*(2*batch._GUARD_SECONDS+host)+5 == 11825
    assert (bridge._POLICY_FRAME_BYTES, bridge._POLICY_RECEIPT_BYTES,
            bridge._POLICY_PAYLOAD_BYTES) == (131072, 67584, 65536)
    assert (bridge._STAGE_FRAME_BYTES, bridge._STAGE_RECEIPT_BYTES,
            bridge.MAX_WIRE, bridge.MAX_REFS, bridge.MAX_HOSTS) == (32768, 16384, 1048576, 294, 10)
    assert not bridge._producer_adapters() and not batch._passive_adapters()
    with pytest.raises(batch.Denied, match='LIVE_NOT_AVAILABLE'):
        batch._restricted_connection(HOST)


@pytest.mark.parametrize('kind,paths,timeout,expected,fqcn', [
    ('eligible', ('ok','ok'), 'ok', [0,1], False),
    ('eligible', ('absent','ok'), 'ok', [0,2], True),
    ('eligible', ('link','ok'), 'ok', [0,2], False),
    ('eligible', ('unknown','absent'), 'ok', [0], False),
    ('eligible', ('ok','ok'), 'unknown', [], False),
    ('eligible', ('ok','ok'), 'absent', [], False),
    ('unknown', ('ok','ok'), 'ok', [], False),
    ('out-of-scope', ('ok','ok'), 'ok', [], False),
    ('disabled', ('ok','ok'), 'ok', [], False),
])
def test_cp2_actual_native_plans(fixture, monkeypatch, kind, paths, timeout, expected, fqcn):
    make,_,trace,trap,_ = fixture
    flags = selected_flags(bridge.POLICY_FLAG) if kind != 'disabled' else selected_flags()
    ctx,names = make(count=1, flags=flags)
    n = names[0]
    versions = ({'distribution_version':'unknown','distribution_major_version':None} if kind == 'unknown'
                else {'distribution':'Debian','os_family':'Debian'} if kind == 'out-of-scope' else {})
    tools = {'update-crypto-policies': [_cp2_tool(x) for x in paths], 'timeout': [_cp2_tool(timeout)]}
    p2,_,cp2 = _cp2_register(monkeypatch,ctx,trace,fqcn=fqcn,
                             platform_kwargs=dict(versions={n:versions},tool_rows={n:tools}))
    rc,m,bundle = checked(ctx)
    stages, done = _p2_rows(cp2,n), _p2_rows(cp2,n,'done')
    assert [x['ordinal'] for x in stages] == expected and len(done) == len(expected)
    assert all(x['cleanup'] and x['wrapper_rc'] == x['outer_rc'] == 0 for x in done)
    if expected:
        previous = _p2_rows(p2,n)
        assert len({x['task'] for x in previous+stages}) == 1
        assert len({x['worker'] for x in previous+stages}) == 1
        assert _p2_rows(p2,n,'done')[-1]['ended'] <= stages[0]['began']
        assert all(a['ended'] <= b['began'] for a,b in zip(done, stages[1:]))
    if kind == 'disabled':
        assert not _p2_rows(p2,n) and not bundle['companions']
    else:
        rows = [c for c in bundle['document']['collections'] if c['collector_id'] == bridge.POLICY]
        assert len(rows) == 9
        detail = bundle['companions'][n][bridge.POLICY]
        if not expected:
            assert all(x['state'] == 'NOT_SCANNED' for x in detail['diagnostics'])
        elif expected == [0]:
            assert any(x['scope'] == 'profile-show' and x['reason'] == 'SHOW_TOOL_UNAVAILABLE'
                       for x in detail['diagnostics'])
    assert not trap.exists()


def test_cp2_actual_o2_order_and_large_reader(fixture, monkeypatch):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=1,flags=selected_flags(bridge.PACKAGES,bridge.POLICY_FLAG))
    n = names[0]
    p2,o2,cp2 = _cp2_register(monkeypatch,ctx,trace,o2_kwargs={},large=True)
    rc,m,bundle = checked(ctx)
    a,b,c = [_p2_rows(d,n) for d in (p2,o2,cp2)]
    assert [x['ordinal'] for x in c] == [0,1]
    assert [x['ordinal'] for x in b] == [0,1]
    assert len({x['worker'] for x in a+b+c}) == len({x['task'] for x in a+b+c}) == 1
    assert _p2_rows(p2,n,'done')[-1]['ended'] <= b[0]['began']
    assert _p2_rows(o2,n,'done')[-1]['ended'] <= c[0]['began']
    done = _p2_rows(cp2,n,'done')
    assert 16384 < len(json.dumps(done[0]['payload']).encode('ascii')) <= bridge._POLICY_PAYLOAD_BYTES
    assert done[0]['frame_bytes'] <= bridge._POLICY_FRAME_BYTES
    snap = dict(done[0]['payload'], **done[1]['payload'])
    policy.normalize_snapshot(snap)
    doc = bundle['document']
    rows = [x for x in doc['collections'] if x['collector_id'] == bridge.POLICY]
    assert len(rows) == 9
    original = {**doc,'collections':[], 'assets':[], 'evidence':[], 'claims':[], 'findings':[]}
    expected = policy.build_crypto_policy_evidence(
        original, doc['hosts'][0]['host_id'], source=bridge._source(bridge.POLICY,snap),
        observed_at=rows[0]['observed_at'], snapshot=snap,rules=RULES,
        platform_snapshot=platform_snapshot(),requested=True)
    assert {x['collection_id']:x for x in rows} == {x['collection_id']:{**x, 'evidence_ids':sorted(x['evidence_ids'])} for x in expected['collections']}
    assert {x['evidence_id']:x for x in doc['evidence'] if x['collection_id'] in {r['collection_id'] for r in rows}} == {x['evidence_id']:x for x in expected['evidence']}
    assert bundle['companions'][n][bridge.POLICY] == {
        'metadata':expected['metadata'], 'diagnostics':expected['diagnostics']}
    assert not any(x['level'] in ('L3','L4','L5') and x['assessment_state'] == 'PASS'
                   for x in bundle['assessed']['claims'])
    assert expected['metadata']['kernel_fips_enabled'] is True
    assert expected['metadata']['profile_consistency'] == 'CONFLICT'
    assert not trap.exists()


@pytest.mark.parametrize('mode,ordinal,reason,inner', [
    ('outer-timeout',0,'TIMEOUT',None), ('total-limit',0,'TOTAL_LIMIT',None),
    ('no-start',0,'COMMAND_FAILED',None), ('show-failure',1,'COMMAND_FAILED',7),
    ('missing-show',1,'TOOL_UNAVAILABLE',None),
])
def test_cp2_actual_failure_layers(fixture,monkeypatch,mode,ordinal,reason,inner):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=1,flags=selected_flags(bridge.POLICY_FLAG))
    n = names[0]
    _,_,cp2 = _cp2_register(monkeypatch,ctx,trace,modes={(n,ordinal):mode},
                            stage_seconds=6 if mode == 'outer-timeout' else 30)
    rc,m,bundle = checked(ctx)
    done = _p2_rows(cp2,n,'done')
    assert len(done) == (1 if mode == 'no-start' else 2)
    if mode == 'no-start':
        assert cp2.markers(n,'no-start')
    if mode == 'outer-timeout':
        assert done[0]['reason'] == 'COMMAND_TIMEOUT' and done[0]['outer_rc'] != 0
    detail = bundle['companions'][n][bridge.POLICY]['diagnostics']
    selected = [x for x in detail if (x['scope'] == 'profile-show') == (ordinal == 1)]
    assert len(selected) == (1 if ordinal == 1 else 8)
    assert all(x['reason'] == reason and x['rc'] == inner for x in selected)
    assert not trap.exists()


@pytest.mark.parametrize('fault,reason', [
    ('guard','GUARD_REJECTED'),('connection','REMOTE_CLEANUP_UNCONFIRMED'),
    ('foreign','REMOTE_CLEANUP_UNCONFIRMED'),
    ('replay','REMOTE_CLEANUP_UNCONFIRMED'),('ordinal','REMOTE_CLEANUP_UNCONFIRMED'),
    ('cleanup','REMOTE_CLEANUP_UNCONFIRMED'),('duplicate','INVALID_ADAPTER_RESULT'),
    ('nan','INVALID_ADAPTER_RESULT'),('extra','INVALID_ADAPTER_RESULT'),
    ('wrong-stage','INVALID_ADAPTER_RESULT'),('no-begin','REMOTE_CLEANUP_UNCONFIRMED'),
    ('inner-cleanup','REMOTE_CLEANUP_UNCONFIRMED'),('interrupt','INTERRUPTED'),
    ('untrusted-clean-failure','REMOTE_CLEANUP_UNCONFIRMED'),
])
def test_cp2_fatal_no_following_stage_or_host(fixture,monkeypatch,fault,reason):
    make,_,trace,trap,cfg = fixture
    ctx,names = make(count=2,forks=1,flags=selected_flags(bridge.POLICY_FLAG,bridge.SSHD))
    n = names[0]
    def corrupt(when,binding,completion):
        if binding.ordinal != 0:
            return completion
        if fault == 'guard' and when == 'prepare':
            with cfg.open('a') as f:
                f.write('\n# anonymous CP2 guard drift\n')
        if fault == 'connection' and when == 'prepare':
            monkeypatch.setattr(batch, '_restricted_connection', batch._LegacySyntheticConnection(lambda name: 'CONNECTION_FAILED'))
        if when != 'completion':
            return completion
        if fault == 'foreign':
            return completion._replace(binding=binding._replace(target_id=names[1]))
        if fault == 'replay':
            return completion._replace(binding=binding._replace(ordinal=binding.ordinal))
        if fault == 'ordinal':
            return completion._replace(binding=binding._replace(ordinal=2))
        if fault == 'cleanup':
            return completion._replace(clean=False)
        if fault == 'duplicate':
            return completion._replace(stdout=b'{"duplicate":1,"duplicate":2}')
        frame = json.loads(completion.stdout)
        if fault == 'nan':
            frame['receipt']['rc'] = float('nan')
        elif fault == 'extra':
            frame['receipt']['payload']['extra'] = {}
        elif fault == 'wrong-stage':
            frame['invocation']['module_args']['stage'] = 'show-bin'
        elif fault == 'inner-cleanup':
            frame['receipt']['payload']['kernel-fips'] = policy.result('ERROR','CLEANUP_FAILED')
        elif fault == 'interrupt':
            frame['receipt'].update(reason_code='INTERRUPTED',rc=-15,payload=None)
        return completion._replace(stdout=json.dumps(frame).encode('ascii'))
    modes = {(n,0):fault} if fault in ('no-begin','untrusted-clean-failure') else {}
    p2,_,cp2 = _cp2_register(monkeypatch,ctx,trace,fault=corrupt,modes=modes)
    rc,m,bundle = checked(ctx)
    assert rc == (7 if fault == 'interrupt' else 6) and m['reason_code'] == reason
    assert m['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
    assert not _p2_rows(cp2,names[1]) and not _p2_rows(cp2,names[0])[1:]
    assert not any(x['collector_id'] == bridge.POLICY for x in bundle['document']['collections'])
    if fault in ('guard','connection'):
        assert not _p2_rows(cp2,n) and set(bundle['companions'][n]) == {bridge.PLATFORM}
    if fault == 'guard':
        # V2-only exception does not authorize invented references or a later stage.
        for case in ('policy-ref','platform-missing','later-collected'):
            bad = copy.deepcopy(m)
            row = bad['hosts'][0]
            by = {c['collector_id']:c for c in row['collectors']}
            if case == 'policy-ref':
                by[bridge.POLICY_FLAG]['collection_ids'] = ['c-'+'a'*64]
            elif case == 'platform-missing':
                row['platform']['collection_ids'] = []
            else:
                by[bridge.SSHD].update(state='COLLECTED',reason_code='COLLECTED',rc=0)
            with pytest.raises(batch.Denied):
                batch.validate_producer_manifest(bad,rc)
        legacy = {**m,'batch_manifest_version':1,'hosts':[batch._v2_base_row(row) for row in m['hosts']]}
        next(c for c in legacy['hosts'][0]['collectors'] if c['collector_id']==bridge.POLICY_FLAG)['reason_code'] = reason
        with pytest.raises(batch.Denied):
            batch.validate_terminal_manifest(legacy,rc)
    assert not trap.exists()


def _cp2_terminal_after_o2(families, reason, prior='complete'):
    flags = selected_flags(*families, bridge.POLICY_FLAG, bridge.SSHD)
    data = envelope(flags=flags, partial=prior == 'partial')
    data['records'] = data['records'][:-1]  # SSH was not dispatched.
    data['records'][-1].update(reason_code=reason, rc=None, snapshot=None)
    if families:
        o2 = data['records'][1]
        if prior in bridge._STAGE_RPM_FAILURES:
            o2.update(reason_code=prior, rc=7 if prior == 'COMMAND_FAILED' else None,
                      snapshot=None)
        elif prior in ('unknown', 'out-of-scope'):
            p = platform_snapshot('Debian' if prior == 'out-of-scope' else 'OracleLinux')
            if prior == 'unknown':
                p['facts_state'] = 'UNKNOWN'
                p['facts'] = {}
            p['rpms'] = {}
            data['records'][0]['snapshot'] = p
            o2.update(reason_code='PLATFORM_GAP', rc=None, snapshot=bridge._gap_snapshot(
                bridge.OPENSSL, flags, bridge._platform_status(p)))
        elif prior in ('typed-error', 'permission'):
            for slot in o2['snapshot']['slots'].values():
                if slot['state'] != 'NOT_SCANNED':
                    slot.update(state='ERROR' if prior == 'typed-error' else 'PERMISSION_DENIED',
                                reason='COMMAND_FAILED' if prior == 'typed-error' else 'PERMISSION_DENIED',
                                rc=7 if prior == 'typed-error' else None, rows=[])
    projection = bridge.normalize_handoff(data, RUN, HOST, flags, TIME, RULES,
                                           staged_openssl=True, staged_policy=True)
    rows = [projection.outcomes[f] for f in batch._COLLECTORS]
    row = {**batch._host(HOST, True, rows, reason), 'platform': projection.outcomes[bridge.PLATFORM]}
    state, run_reason, rc = batch._run_state([batch._v2_base_row(row)], reason)
    manifest = dict(batch_manifest_version=2, target_ids=[HOST], target_count=1,
                    limits=dict(max_hosts=10, forks=1, serial=2, ssh_timeout_s=15, command_timeout_s=30),
                    profile='baseline', run_state=state, reason_code=run_reason, hosts=[row])
    return manifest, rc


@pytest.mark.parametrize('families', [(bridge.PACKAGES,), (bridge.SSL,), (bridge.PACKAGES, bridge.SSL)],
                         ids=['packages', 'ssl', 'both'])
@pytest.mark.parametrize('reason', ['GUARD_REJECTED', 'CONTROLLER_TIMEOUT'])
@pytest.mark.parametrize('fault', ['prior-fatal', 'prior-stopped', 'not-dispatched', 'unreachable',
                                   'other-fatal', 'no-refs-success', 'ordinary-with-refs',
                                   'mixed-snapshot', 'mixed-ordinary', 'mixed-rc'])
def test_cp2_terminal_prior_o2_order(families, reason, fault):
    manifest, rc = _cp2_terminal_after_o2(families, reason)
    assert batch.validate_producer_manifest(manifest, rc) is None
    rows = {c['collector_id']: c for c in manifest['hosts'][0]['collectors']}
    row = rows[families[0]]
    if fault in ('prior-fatal', 'prior-stopped', 'not-dispatched', 'unreachable', 'other-fatal'):
        state, prior = {'prior-fatal': ('ERROR', reason), 'prior-stopped': ('NOT_SCANNED', 'STOPPED'),
                        'not-dispatched': ('NOT_SCANNED', 'NOT_DISPATCHED'),
                        'unreachable': ('UNREACHABLE', 'CONNECTION_FAILED'),
                        'other-fatal': ('ERROR', 'REMOTE_CLEANUP_UNCONFIRMED')}[fault]
        row.update(state=state, reason_code=prior, rc=None, collection_ids=[])
    elif fault == 'no-refs-success':
        row['collection_ids'] = []
    elif fault == 'ordinary-with-refs':
        row.update(state='ERROR', reason_code='COMMAND_FAILED', rc=7)
    else:
        if len(families) == 1:
            # A one-flag ordinary outcome still requires a valid original rc.
            row.update(state='ERROR', reason_code='COMMAND_FAILED', rc=0, collection_ids=[])
        else:
            row.update(state='ERROR', reason_code='COMMAND_FAILED', rc=7, collection_ids=[])
            if fault != 'mixed-snapshot':
                rows[families[1]].update(state='ERROR', reason_code='COMMAND_TIMEOUT' if fault == 'mixed-ordinary'
                                         else 'COMMAND_FAILED', rc=7 if fault == 'mixed-ordinary' else 8, collection_ids=[])
    with pytest.raises(batch.Denied, match='INVALID_TERMINAL_MANIFEST'):
        batch.validate_producer_manifest(manifest, rc)


@pytest.mark.parametrize('reason', ['GUARD_REJECTED', 'CONTROLLER_TIMEOUT'])
@pytest.mark.parametrize('families', [(), (bridge.PACKAGES,), (bridge.SSL,), (bridge.PACKAGES, bridge.SSL)],
                         ids=['unselected', 'packages', 'ssl', 'both'])
def test_cp2_terminal_prior_o2_positive(families, reason):
    cases = ('complete',) if not families else ('complete', 'partial', 'typed-error', 'permission',
             'unknown', 'out-of-scope', *bridge._STAGE_RPM_FAILURES)
    for prior in cases:
        manifest, rc = _cp2_terminal_after_o2(families, reason, prior)
        assert batch.validate_producer_manifest(manifest, rc) is None, prior


def test_cp2_native_o2_then_policy_fatal(fixture, monkeypatch):
    make, _, trace, trap, cfg = fixture
    ctx, names = make(count=2, forks=1, flags=selected_flags(bridge.PACKAGES, bridge.POLICY_FLAG,
                                                          bridge.SSHD, bridge.CERT_FLAG))
    n = names[0]

    def corrupt(when, binding, completion):
        if when == 'prepare' and binding.ordinal == 0:
            with cfg.open('a') as f:
                f.write('\n# anonymous CP2 guard drift after O2\n')
        return completion

    p2, o2, cp2 = _cp2_register(monkeypatch, ctx, trace, o2_kwargs={}, fault=corrupt)
    rc, manifest, bundle = checked(ctx)
    row = manifest['hosts'][0]
    by = {c['collector_id']: c for c in row['collectors']}
    assert rc == 6 and manifest['reason_code'] == 'GUARD_REJECTED'
    assert manifest['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
    assert len(_p2_rows(p2, n)) == 3 and len(_p2_rows(o2, n)) == 2
    assert all(c['cleanup'] for c in _p2_rows(o2, n, 'done'))
    assert len({c['worker'] for c in _p2_rows(p2, n) + _p2_rows(o2, n)}) == 1
    assert len(row['platform']['collection_ids']) == 10
    assert by[bridge.PACKAGES]['state'] == 'COLLECTED' and len(by[bridge.PACKAGES]['collection_ids']) == 2
    assert by[bridge.POLICY_FLAG]['reason_code'] == 'GUARD_REJECTED' and not by[bridge.POLICY_FLAG]['collection_ids']
    assert all(by[f]['state'] == 'NOT_SCANNED' and not by[f]['collection_ids'] for f in (bridge.SSHD, bridge.CERT_FLAG))
    assert set(bundle['companions'][n]) == {bridge.PLATFORM, bridge.OPENSSL}
    assert not _p2_rows(cp2, n) and not any(_p2_rows(d, names[1]) for d in (p2, o2, cp2))
    assert not any((trace.parent / (n + '.' + p + '.json')).exists() for p in (bridge.SSH, bridge.CERT))
    assert not trap.exists()


@pytest.mark.parametrize('mode',['consumer-loss','signal'])
def test_cp2_actual_consumer_loss(fixture,monkeypatch,mode):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=2,forks=1,flags=selected_flags(bridge.POLICY_FLAG))
    n = names[0]
    _,_,cp2 = _cp2_register(monkeypatch,ctx,trace,
        modes={(n,0):'consumer-loss' if mode=='consumer-loss' else 'outer-timeout'},stage_seconds=4)
    sent=[]; before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    if mode=='signal':
        poll=batch._ProducerWorkerWave.poll
        def interrupt(self):
            if not sent and (cp2.tmp/f'{n}-0-group.json').exists():
                sent.append(time.monotonic()); os.kill(os.getpid(),signal.SIGINT)
            return poll(self)
        monkeypatch.setattr(batch._ProducerWorkerWave,'poll',interrupt)
    with _p2_owned_supervisors(cp2) as reaped:
        rc,m,bundle = checked(ctx)
    assert rc==(7 if mode=='signal' else 6) and m['reason_code']==('INTERRUPTED' if mode=='signal' else 'REMOTE_CLEANUP_UNCONFIRMED')
    assert (mode!='signal' or sent) and [name for name,_ in launches]==names[:1]
    assert _signal_state()==before
    assert m['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
    stages = _p2_rows(cp2,n)
    assert len(stages) == 1 and stages[0]['supervisor'] in reaped
    assert not bundle['document']['collections'] and not trap.exists()


@pytest.mark.parametrize('mixed',['platform','openssl'])
def test_cp2_mixed_registry_refused_before_connect(fixture,monkeypatch,mixed):
    make,_,trace,trap,_ = fixture
    flags = selected_flags(bridge.POLICY_FLAG,bridge.PACKAGES) if mixed == 'openssl' else selected_flags(bridge.POLICY_FLAG)
    ctx,names = make(count=1,flags=flags)
    if mixed == 'platform':
        register(monkeypatch,trace)
    else:
        _p2_register(monkeypatch,ctx,trace)
    registry = bridge._producer_adapters()
    def forbidden(*args):
        raise AssertionError('stage prepare must not be reached')
    registry[bridge.POLICY] = bridge._PolicyStageAdapter(forbidden)
    monkeypatch.setattr(bridge,'_producer_adapters',lambda:registry)
    launches = _observe_native_queue(monkeypatch)
    with pytest.raises(batch.Denied,match='INVALID_ADAPTER_REGISTRY'):
        checked(ctx)
    assert not launches and not trap.exists()



def test_cp2_closed_receipt_frame_boundary_and_context(fixture):
    make,_,_,_,_ = fixture
    make(count=1)
    binding = bridge._PolicyStageBinding(RUN,HOST,'fixture-task',bridge.POLICY,'reader',0)
    snapshot = policy_snapshot()
    payload = {s:v for s,v in snapshot.items() if s != 'profile-show'}
    receipt = dict(format=1,stage='reader',reason_code='COMMAND_OK',rc=0,
                   cleanup_confirmed=True,payload=payload)
    frame = dict(changed=False,invocation={'module_args':{'stage':'reader'}},receipt=receipt)
    raw = json.dumps(frame).encode('ascii')
    completion = bridge._StageCompletion(binding,raw,b'',0,True,True)
    assert bridge._stage_receipt(completion,binding) == receipt
    padded = raw+b' '*(bridge._POLICY_FRAME_BYTES-len(raw))
    assert bridge._stage_receipt(completion._replace(stdout=padded),binding) == receipt
    for bad in (completion._replace(stdout=padded+b' '),
                completion._replace(stdout=padded,stderr=b'x'),
                completion._replace(wrapper_rc=True),
                completion._replace(started=False),
                completion._replace(stdout=raw.replace(b'"rc": 0',b'"rc": 0.0',1)),
                completion._replace(stdout=b'{"changed":false,"changed":false}'),
                completion._replace(binding=binding._replace(task_uuid='other-task')),
                completion._replace(binding=binding._replace(run_id='other-run')),
                completion._replace(binding=binding._replace(producer_id=bridge.OPENSSL))):
        with pytest.raises(bridge._StageFailure):
            bridge._stage_receipt(bad,binding)
    # The staged context is opt-in and does not change the legacy default.
    flags = selected_flags(bridge.POLICY_FLAG)
    value = envelope(flags=flags)
    a = bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES)
    b = bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES,staged_policy=True)
    assert a.document == b.document and a.companions == b.companions
    fatal = copy.deepcopy(value)
    fatal['records'][1].update(reason_code='GUARD_REJECTED',rc=None,cleanup_confirmed=True,snapshot=None)
    with pytest.raises(bridge.BridgeError):
        bridge.normalize_handoff(fatal,RUN,HOST,flags,TIME,RULES)
    result = bridge.normalize_handoff(fatal,RUN,HOST,flags,TIME,RULES,staged_policy=True)
    assert result.special == 'GUARD_REJECTED' and set(result.companions) == {bridge.PLATFORM}
    value['records'][0]['snapshot']['tools']['timeout'] = [_cp2_tool('unknown')]
    value['records'][0]['snapshot']['rpms'] = {}
    with pytest.raises(bridge.BridgeError):
        bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES,staged_policy=True)
    value['records'][1]['snapshot'] = bridge._policy_timeout_gap()
    result = bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES,staged_policy=True)
    assert all(x['state'] == 'NOT_SCANNED' for x in result.companions[bridge.POLICY]['diagnostics'])


@pytest.mark.parametrize('in_flight',[False,True],ids=['no-new-stage','active-stage'])
def test_cp2_dual_worker_earliest_lease(fixture,monkeypatch,in_flight):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.POLICY_FLAG))
    a,b,_=names; ready=trace.parent/'cp2-a-ready'; verified=trace.parent/'cp2-b-verified'
    marks={}
    def synchronize(when,binding,completion):
        if not in_flight and when=='prepare' and binding.target_id==a and binding.ordinal==0:
            ready.write_text('ready'); _p2_wait(verified)
            worker=batch._PLATFORM_WORKER.get()
            end=worker.lease.limit(a)
            (trace.parent/'cp2-child-lease.json').write_text(json.dumps(dict(end=end,now=time.monotonic())))
        return completion
    p2,_,cp2=_cp2_register(monkeypatch,ctx,trace,
        platform_kwargs={'versions':{b:{'distribution':'Debian','os_family':'Debian'}}},
        modes={(a,0):'outer-timeout'} if in_flight else {},
        stage_seconds=6 if in_flight else 30,fault=synchronize)
    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator); send=q.send_task_result
        def hold(result):
            if result.as_wire_task_result().host_name==b:
                _p2_wait(cp2.tmp/f'{a}-0-group.json' if in_flight else ready)
                send(result);time.sleep(15)
            else:send(result)
        q.send_task_result=hold;return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    accepted=batch._ProducerWorkerWave._receipt_accepted
    def observe(self):
        result=accepted(self)
        if b in self.ledger.projections and not verified.exists():
            assert b not in self.confirmed and self.workers[b].is_alive()
            end=self.limit()
            assert end==min(self.ends[b],self.grace[b])<self.ends[a]
            assert self.lease.limit(a)==end
            marks.update(earliest=end,verified=time.monotonic())
            verified.write_text('verified')
        return result
    monkeypatch.setattr(batch._ProducerWorkerWave,'_receipt_accepted',observe)
    before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(cp2) as reaped:
        rc,m,bundle=checked(ctx)
    assert marks['verified']<marks['earliest'] and [n for n,_ in launches]==names[:2]
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert rc==6 and b in bundle['companions'] and not _p2_rows(cp2,b)
    assert not any(_p2_rows(cp2,n) or _p2_rows(p2,n) for n in names[2:])
    if in_flight:
        assert len(_p2_rows(cp2,a))==1 and not _p2_rows(cp2,a,'done')
        assert _p2_rows(cp2,a)[0]['supervisor'] in reaped
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED'
        assert a not in bundle['companions']
    else:
        child=json.loads((trace.parent/'cp2-child-lease.json').read_bytes())
        assert child['end']==marks['earliest'] and 0<child['end']-child['now']<=batch._WORKER_GRACE
        assert not _p2_rows(cp2,a) and m['reason_code']=='CONTROLLER_TIMEOUT'
        assert set(bundle['companions'][a])=={bridge.PLATFORM}
        row=next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.POLICY_FLAG)
        assert row['reason_code']=='CONTROLLER_TIMEOUT' and not row['collection_ids']
    assert not trap.exists() and _signal_state()==before


# SSH S2 uses the original S1 synthetic packaging fixture, never a legal
# acquisition against the product's fixed root. Only the trusted fixture
# launcher supplies lifecycle evidence for the exact issued binding.
def _ssh_s2_fixture_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location('_ssh_s2_acquisition_fixture',
                                                 ROOT / 'tests/unit/test_ssh_acquire.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _SSH2Driver(_P2Driver):
    def __init__(self, tmp, ctx, *, fqcn=False, large=False, modes=None, fault=None,
                 stage_seconds=28):
        super().__init__(tmp, ctx, modes=modes, stage_seconds=stage_seconds, fault=fault)
        self.s1 = _ssh_s2_fixture_module()
        self.fqcn, self.large = fqcn, large
        self.parent_pid = os.getpid()
        self.validator = bridge._bound_ssh_stage_validator()

    def prepare(self, binding):
        import selectors
        import subprocess
        assert type(binding) is bridge._SSHStageBinding and binding.producer_id == bridge.SSH
        name, stage, ordinal = binding.target_id, binding.stage, binding.ordinal
        assert binding.run_id and binding.task_uuid and name in self.ctx._targets
        assert os.getpid() != self.parent_pid and stage == bridge._SSH_STAGES[ordinal]
        stem = f'{name}-{ordinal}'
        private = self.tmp / stem
        private.mkdir(mode=0o700)
        mode = self.modes.get((name, ordinal), 'ok')
        s1 = self.s1
        root = s1._root(private)
        group = self.tmp / (stem + '-group.json')
        if self.large and stage == 'config':
            # Real file acquisition: three bounded drop-ins, <64 KiB source
            # total, <512 projected rows, but >128 KiB actual wrapper.
            directory = root / 'etc/ssh/sshd_config.d'
            for file in directory.iterdir():
                file.unlink()
            s1.legacy.put(root / 'etc/ssh/sshd_config',
                          'Include /etc/ssh/sshd_config.d/*.conf\nHostKey /etc/ssh/ssh_host_ed25519_key\n')
            for i in range(3):
                s1.legacy.put(directory / f'{i}.conf', ('Ciphers a' + 'x'*91 + '\n')*150)
        def patch(source):
            if mode in ('outer-timeout', 'consumer-loss'):
                return s1._replace(source, 'def _acquire(stage):\n', 'def _acquire(stage):\n'
                    '    import json\n'
                    '    signal.signal(signal.SIGALRM, signal.SIG_IGN)\n'
                    '    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                    '    child = os.fork()\n'
                    '    if child == 0:\n        time.sleep(60)\n        os._exit(0)\n'
                    f'    with open({str(group)!r}, "x") as f:\n'
                    '        json.dump(dict(pids=[os.getpid(), child], pgid=os.getpgrp()), f)\n'
                    '    time.sleep(60)\n')
            if mode == 'inner-timeout':
                return s1._replace(source, 'def _acquire(stage):\n', 'def _acquire(stage):\n'
                    '    import json\n'
                    f'    with open({str(group)!r}, "x") as f:\n'
                    '        json.dump(dict(pids=[os.getpid()], pgid=os.getpgrp()), f)\n'
                    '    time.sleep(60)\n')
            if mode == 'exec-error':
                return s1._replace(source, 'def _acquire(stage):\n', 'def _acquire(stage):\n'
                    '    raise RuntimeError("ANONYMOUS_CHILD_FAILURE")\n')
            if mode == 'inner-exec-error':
                return s1._replace(source, 'def _acquire(stage):\n', 'def _acquire(stage):\n'
                    '    return result("ERROR", "EXECUTION_ERROR")\n')
            if mode in ('slot-max', 'slot-over'):
                row = s1._sized_slot(s1.acq.SLOT_BYTES + (mode == 'slot-over'))
                return s1._replace(source, 'def _acquire(stage):\n',
                                   'def _acquire(stage):\n    return ' + repr(row) + '\n')
            if mode == 'outer-overflow':
                return s1._replace(source, 'def _child(stage):\n', 'def _child(stage):\n'
                    '    sys.stdout.buffer.write(b"x" * (CHILD_BYTES+1))\n    return\n')
            return source
        fixture = s1._fixture(private / 'candidate', root, fqcn=self.fqcn,
                              inner=.5 if mode == 'inner-timeout' else 23,
                              outer=self.stage_seconds, patch=patch)
        wrapper, env = s1._package(private / 'native', stage, fixture)
        if self.fault is not None:
            self.fault('prepare', binding, None)

        def launch(begin):
            if mode == 'no-begin':
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            end = begin()
            if mode == 'false-clean':
                raise bridge._StageFailure('COMMAND_TIMEOUT', -9, True)
            if mode == 'no-start':
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            proc = subprocess.Popen([self.python, '-I', '-B', str(wrapper)], cwd=wrapper.parent,
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)
            (self.tmp / (stem + '-launch.json')).write_text(json.dumps(dict(
                stage=stage, ordinal=ordinal, task=binding.task_uuid, run=binding.run_id,
                worker=os.getpid(), supervisor=proc.pid, began=time.monotonic(), end=end)))
            buffers = [bytearray(), bytearray()]
            try:
                with selectors.DefaultSelector() as sel:
                    for i, stream in enumerate((proc.stdout, proc.stderr)):
                        sel.register(stream, selectors.EVENT_READ, i)
                    while sel.get_map() or proc.poll() is None:
                        if mode == 'consumer-loss' and group.exists():
                            os._exit(17)
                        left = end - time.monotonic()
                        assert left > 0
                        if not sel.get_map():
                            time.sleep(min(.01, left)); continue
                        for key, _ in sel.select(min(.02, left)):
                            room = bridge._SSH_FRAME_BYTES - sum(map(len, buffers))
                            data = os.read(key.fd, min(4096, room + 1))
                            assert len(data) <= room
                            if data:
                                buffers[key.data].extend(data)
                            else:
                                sel.unregister(key.fileobj)
                proc.wait(timeout=max(.01, end-time.monotonic()))
            finally:
                proc.stdout.close(); proc.stderr.close()
                if proc.poll() is None:
                    proc.wait(timeout=self.stage_seconds+1)
            assert proc.returncode == 0 and not buffers[1]
            assert not batch._scope.group_exists(proc.pid)
            assert not Path('/proc', str(proc.pid)).exists()
            if group.exists():
                witness = json.loads(group.read_bytes())
                assert witness['pgid'] != proc.pid and not batch._scope.group_exists(witness['pgid'])
                assert all(not Path('/proc', str(pid)).exists() for pid in witness['pids'])
            raw = bytes(buffers[0])
            receipt = self.validator(json.loads(raw)['receipt'], stage)
            assert receipt['cleanup_confirmed'] is True
            (self.tmp / (stem + '-done.json')).write_text(json.dumps(dict(
                reason=receipt['reason_code'], outer_rc=receipt['rc'], wrapper_rc=proc.returncode,
                payload=receipt['payload'], cleanup=True, ended=time.monotonic(), frame_bytes=len(raw))))
            completion = bridge._StageCompletion(binding, raw, bytes(buffers[1]), proc.returncode, True, True)
            return self.fault('completion', binding, completion) if self.fault is not None else completion
        return launch


def _ssh_s2_register(monkeypatch, ctx, trace, *, all_prior=False, platform_kwargs=None, o2_kwargs=None, **kwargs):
    if all_prior:
        p2, o2, cp2 = _cp2_register(monkeypatch, ctx, trace, platform_kwargs=platform_kwargs,
                                   o2_kwargs=o2_kwargs or {}, large=True)
    else:
        p2 = _p2_register(monkeypatch, ctx, trace, **(platform_kwargs or {}))
        o2 = cp2 = None
    directory = trace.parent / 'ssh-s2'
    directory.mkdir(mode=0o700)
    s2 = _SSH2Driver(directory, ctx, **kwargs)
    registry = bridge._producer_adapters()
    registry[bridge.SSH] = bridge._SSHStageAdapter(s2.prepare)
    monkeypatch.setattr(bridge, '_producer_adapters', lambda: registry)
    return p2, o2, cp2, s2


def _ssh_s2_detail(bundle, name):
    detail = bundle['companions'][name][bridge.SSH]
    ssh.validate_details(bundle['document'], detail, RULES)
    assert detail['context_refs'] == ['global-default'] and len(detail['records']) == 8
    return {r['slot']: r for r in detail['records']}


def test_ssh_s2_fixed_budgets_and_caps():
    session = batch._ProducerSession(RULES)
    assert session.budget(bridge.PRODUCERS) == 155
    session.staged = session.openssl_staged = session.policy_staged = True
    assert session.budget(bridge.PRODUCERS) == 1064
    session.ssh_staged = True
    assert batch._ssh_budget() == 182 and session.budget(bridge.PRODUCERS) == 1215
    for ps, producer, host, invocation in ((bridge.PRODUCERS,1215,1267,13335),
                                           (bridge.PRODUCERS[:-1],1184,1236,13025)):
        assert session.budget(ps) == producer
        assert batch._GUARD_SECONDS+batch._SSH_SECONDS+producer+batch._WORKER_GRACE+5 == host
        assert 2*batch._GUARD_SECONDS+10*(2*batch._GUARD_SECONDS+host)+5 == invocation
    assert (bridge._SSH_SLOT_BYTES, bridge._SSH_CHILD_BYTES, bridge._SSH_RECEIPT_BYTES,
            bridge._SSH_FRAME_BYTES, bridge._SSH_STAGED_PAYLOAD_BUDGET, bridge._SSH_STAGED_WIRE_BUDGET,
            bridge.MAX_WIRE, bridge.MAX_HOSTS, bridge.MAX_REFS, batch._QUEUE_BYTES) == (
                262144,262145,262243,524483,819200,835584,1048576,10,294,3500)
    assert not bridge._producer_adapters() and not batch._passive_adapters()
    with pytest.raises(batch.Denied, match='LIVE_NOT_AVAILABLE'):
        batch._restricted_connection(HOST)


@pytest.mark.parametrize('families,expected', [((), []), ((bridge.SSHD,),[0]),
    ((bridge.KEYS,),[1]), ((bridge.SSHD,bridge.KEYS),[0,1])], ids=['none','config','keys','both'])
def test_ssh_s2_actual_flags(fixture, monkeypatch, families, expected):
    make,_,trace,trap,_ = fixture
    flags = selected_flags(*families)
    ctx,names = make(count=1, flags=flags)
    n = names[0]
    p2,_,_,s2 = _ssh_s2_register(monkeypatch, ctx, trace)
    rc,m,bundle = checked(ctx)
    assert [x['ordinal'] for x in _p2_rows(s2,n)] == expected and not trap.exists()
    if not expected:
        assert not _p2_rows(p2,n) and not bundle['companions'] and rc == 6
        return
    detail = _ssh_s2_detail(bundle,n)
    for slot in ssh.CLIENTS:
        assert detail[slot]['reason'] == ('NATIVE_SAFETY_UNPROVEN' if flags[bridge.SSHD] else 'DISABLED_BY_USER')
        assert not detail[slot]['observations'] and detail[slot]['rc'] is None
    assert detail['native-0']['reason'] == ('DISABLED_BY_USER' if not flags[bridge.SSHD] else
                                            'NATIVE_SAFETY_UNPROVEN' if flags[bridge.KEYS] else 'KEY_FLAG_REQUIRED')
    assert not detail['native-0']['observations']
    for s,f in zip(bridge._SSH_STAGES,(bridge.SSHD,bridge.KEYS)):
        assert (detail[s]['state'] == 'NOT_SCANNED') is not flags[f]
    assert len({x['worker'] for x in _p2_rows(p2,n)+_p2_rows(s2,n)}) == 1
    assert len({x['task'] for x in _p2_rows(p2,n)+_p2_rows(s2,n)}) == 1


@pytest.mark.parametrize('kind', ['unknown','out-of-scope'])
def test_ssh_s2_actual_platform_gap(fixture, monkeypatch, kind):
    make,_,trace,trap,_ = fixture
    ctx,names = make(count=1,flags=ALL)
    n=names[0]
    # Use the existing typed P1 fact fixture, not a guessed host platform.
    versions={n: {'distribution_version':'invalid','distribution_major_version':'invalid'} if kind=='unknown'
                 else {'distribution':'Debian','os_family':'Debian'}}
    p2,o2,cp2,s2 = _ssh_s2_register(monkeypatch, ctx, trace, all_prior=True,
                                     platform_kwargs={'versions':versions})
    rc,m,bundle=checked(ctx)
    assert len(_p2_rows(p2,n))==1 and not any(_p2_rows(d,n) for d in (o2,cp2,s2))
    detail=_ssh_s2_detail(bundle,n)
    assert all(r['reason']==('PLATFORM_UNRESOLVED' if kind=='unknown' else 'PLATFORM_OUT_OF_SCOPE') for r in detail.values())
    assert not trap.exists()


@pytest.mark.parametrize('fqcn', [False,True], ids=['short','fqcn'])
def test_ssh_s2_actual_order_and_companion(fixture, monkeypatch, fqcn):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL)
    n=names[0]
    p2,o2,cp2,s2=_ssh_s2_register(monkeypatch,ctx,trace,all_prior=True,fqcn=fqcn,large=fqcn)
    # Capture the complete canonical envelope, not native frames, at the real
    # private write boundary. This remains anonymous fixture data only.
    write=bridge.Handoff.write
    def observe(self,target,value):
        raw=bridge.wire_bytes(value)
        (trace.parent/'ssh-s2-envelope.json').write_bytes(raw)
        return write(self,target,value)
    monkeypatch.setattr(bridge.Handoff,'write',observe)
    rc,m,bundle=checked(ctx)
    launches=[_p2_rows(d,n) for d in (p2,o2,cp2,s2)]
    assert [[x['ordinal'] for x in xs] for xs in launches] == [[0,1,2],list(range(7)),[0,1],[0,1]]
    assert len({x['worker'] for xs in launches for x in xs})==len({x['task'] for xs in launches for x in xs})==1
    for prior,next_stage in zip((p2,o2,cp2),launches[1:]):
        assert _p2_rows(prior,n,'done')[-1]['ended'] <= next_stage[0]['began']
    assert (trace.parent/(n+'.'+bridge.CERT+'.json')).exists()
    detail=_ssh_s2_detail(bundle,n)
    assert detail['config']['state'] in ('COLLECTED','PARTIAL') and detail['keys']['state']=='COLLECTED'
    assert any(x['config_evidence_ids'] for x in detail['keys']['observations'])
    assert len({x['asset_id'] for x in detail['keys']['observations']})==1
    assert all(not detail[s]['observations'] for s in (*ssh.CLIENTS,'native-0'))
    ssh_evidence={eid for r in detail.values() for eid in r['evidence_ids']}
    assert ssh_evidence
    assert not any(x['level'] in ('L2','L3','L4','L5') and x['assessment_state']=='PASS'
                   for x in bundle['assessed']['claims'] if ssh_evidence.intersection(x['evidence_ids']))
    if fqcn:
        assert 131072 < _p2_rows(s2,n,'done')[0]['frame_bytes'] <= bridge._SSH_FRAME_BYTES
    raw=(trace.parent/'ssh-s2-envelope.json').read_bytes(); data=bridge.read_wire(raw)
    assert data['records'][-1]['producer_id']==bridge.CERT
    prior=data['records'][:-1]; four={**data,'records':prior}
    p,o,c,h=[r['snapshot'] for r in prior]
    payloads=[{k:v for k,v in p.items() if k!='rpms'},*p['rpms'].values(),*o['slots'].values(),
              {k:v for k,v in c.items() if k!='profile-show'},c['profile-show'],
              h['slots']['config'],h['slots']['keys']]
    sizes=[len(bridge.wire_bytes(x)) for x in payloads]
    assert len(sizes)==14 and all(x<=16384 for x in sizes[:10])
    assert all(x<=65536 for x in sizes[10:12]) and all(x<=262144 for x in sizes[12:])
    overhead=len(bridge.wire_bytes(four))-sum(sizes)
    assert 0<=overhead<=bridge._SSH_STRUCTURE_RESERVE and len(bridge.wire_bytes(four))<=835584
    assert len(raw)<=1048576 and bundle['handoff_metrics'][n]['typed_bytes']==len(raw)
    assert bundle['handoff_metrics'][n]['ipc_bytes']<=3500
    print('SSH_S2_ACTUAL_WIRE',json.dumps(dict(four=len(bridge.wire_bytes(four)),with_cert=len(raw),
        payloads=sizes,overhead=overhead,frame=_p2_rows(s2,n,'done')[0]['frame_bytes'])))
    tampered=copy.deepcopy(bundle['companions'][n][bridge.SSH]); tampered['records'][-1]['context_ref']='ctx-'+'a'*64
    with pytest.raises(evidence.EvidenceError): ssh.validate_details(bundle['document'],tampered,RULES)
    assert not trap.exists()


@pytest.mark.parametrize('prior',['platform','openssl','policy'])
def test_ssh_s2_mixed_prior_denied(fixture,monkeypatch,prior):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL)
    register(monkeypatch,trace,p=0)
    generic=bridge._producer_adapters()
    p2,o2,cp2,s2=_ssh_s2_register(monkeypatch,ctx,trace,all_prior=True)
    registry=bridge._producer_adapters()
    key={'platform':bridge.PLATFORM,'openssl':bridge.OPENSSL,'policy':bridge.POLICY}[prior]
    registry[key]=generic[key]
    monkeypatch.setattr(bridge,'_producer_adapters',lambda:registry)
    calls=[]
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda n: calls.append(n) or 'CONNECTED'))
    with pytest.raises(batch.Denied,match='INVALID_ADAPTER_REGISTRY'):
        batch.execute_producer_batch(ctx,RULES)
    assert not calls and not trap.exists() and not any(_p2_rows(d,names[0]) for d in (p2,o2,cp2,s2))


@pytest.mark.parametrize('mode,reason,halt', [
    ('outer-timeout','TIMEOUT',True), ('inner-timeout','TIMEOUT',True),
    ('exec-error','EXECUTION_ERROR',True),('inner-exec-error','EXECUTION_ERROR',True),
    ('no-start','EXECUTION_ERROR',True),('outer-overflow','OUTPUT_LIMIT',False),
    ('slot-over','OUTPUT_LIMIT',False)])
def test_ssh_s2_actual_failure_layers(fixture,monkeypatch,mode,reason,halt):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG))
    n,other=names
    p2,_,_,s2=_ssh_s2_register(monkeypatch,ctx,trace,modes={(n,0):mode},
                               stage_seconds=4 if mode=='outer-timeout' else 28)
    rc,m,bundle=checked(ctx)
    assert rc in (0,5) and m['reason_code'] not in batch._FATAL
    d=_ssh_s2_detail(bundle,n)
    assert (d['config']['state'],d['config']['reason'],d['config']['rc'])==('ERROR',reason,None)
    assert not d['config']['observations'] and not d['config']['gaps']
    assert d['keys']['reason']==('ACQUISITION_STOPPED' if halt else 'OK')
    assert d['native-0']['reason']==('ACQUISITION_STOPPED' if halt else 'NATIVE_SAFETY_UNPROVEN')
    assert (trace.parent/(n+'.'+bridge.CERT+'.json')).exists() is not halt
    assert (bridge.CERT in bundle['companions'][n]) is not halt
    assert [x['ordinal'] for x in _p2_rows(s2,n)]==([] if mode=='no-start' else [0] if halt else [0,1])
    if halt:
        c=next(x for x in m['hosts'][0]['collectors'] if x['collector_id']==bridge.CERT_FLAG)
        assert c['reason_code']=='STOPPED' and not c['collection_ids']
    assert [x['ordinal'] for x in _p2_rows(s2,other)]==[0,1]
    assert (trace.parent/(other+'.'+bridge.CERT+'.json')).exists() and not trap.exists()


def test_ssh_s2_keys_timeout_retains_config(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG))
    n,other=names
    _,_,_,s2=_ssh_s2_register(monkeypatch,ctx,trace,modes={(n,1):'inner-timeout'})
    rc,m,bundle=checked(ctx)
    d=_ssh_s2_detail(bundle,n)
    assert rc==5 and d['config']['observations'] and d['keys']['reason']=='TIMEOUT'
    assert d['native-0']['reason']=='ACQUISITION_STOPPED' and bridge.CERT not in bundle['companions'][n]
    assert bridge.CERT in bundle['companions'][other] and not trap.exists()


@pytest.mark.parametrize('fault,reason', [('guard','GUARD_REJECTED'),('foreign','REMOTE_CLEANUP_UNCONFIRMED'),
    ('replay','REMOTE_CLEANUP_UNCONFIRMED'),('cleanup','REMOTE_CLEANUP_UNCONFIRMED'),
    ('inner-cleanup','REMOTE_CLEANUP_UNCONFIRMED'),('false-clean','REMOTE_CLEANUP_UNCONFIRMED'),('no-begin','REMOTE_CLEANUP_UNCONFIRMED'),
    ('duplicate','INVALID_ADAPTER_RESULT')])
def test_ssh_s2_fatal_stops_dispatch(fixture,monkeypatch,fault,reason):
    make,_,trace,trap,cfg=fixture
    ctx,names=make(count=2,forks=1,flags=ALL)
    n,other=names
    old=[]
    def mutate(when,binding,completion):
        if when=='prepare' and fault=='guard':
            with cfg.open('a') as f: f.write('\n# anonymous guard drift\n')
        if when!='completion': return completion
        if fault=='foreign': return completion._replace(binding=binding._replace(task_uuid='foreign'))
        if fault=='cleanup': return completion._replace(clean=False)
        if fault=='inner-cleanup':
            frame=json.loads(completion.stdout)
            frame['receipt'].update(reason_code='REMOTE_CLEANUP_UNCONFIRMED',rc=-9,
                                    cleanup_confirmed=False,payload=None)
            return completion._replace(stdout=json.dumps(frame).encode('ascii'))
        if fault=='duplicate': return completion._replace(stdout=b'{"changed":false,"changed":false}')
        if fault=='replay':
            if old: return old[0]
            old.append(completion)
        return completion
    p2,o2,cp2,s2=_ssh_s2_register(monkeypatch,ctx,trace,all_prior=True,fault=mutate,
        modes={(n,0):fault} if fault in ('false-clean','no-begin') else {})
    rc,m,bundle=checked(ctx)
    assert rc==6 and m['reason_code']==reason and m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    assert set(bundle['companions'][n])=={bridge.PLATFORM,bridge.OPENSSL,bridge.POLICY}
    rows={x['collector_id']:x for x in m['hosts'][0]['collectors']}
    assert all(rows[f]['reason_code']==reason and not rows[f]['collection_ids'] for f in (bridge.SSHD,bridge.KEYS))
    assert rows[bridge.CERT_FLAG]['state']=='NOT_SCANNED' and not rows[bridge.CERT_FLAG]['collection_ids']
    assert not any(_p2_rows(d,other) for d in (p2,o2,cp2,s2))
    assert not (trace.parent/(n+'.'+bridge.CERT+'.json')).exists() and not trap.exists()
    if fault=='guard':
        # New terminal grammar rejects incomplete selected prior producers
        # even though they can be legal outcomes elsewhere in V2.
        for family in (bridge.PACKAGES,bridge.POLICY_FLAG):
            forged=copy.deepcopy(m)
            c=next(c for c in forged['hosts'][0]['collectors'] if c['collector_id']==family)
            c.update(state='NOT_SCANNED',reason_code='STOPPED',rc=None,collection_ids=[])
            with pytest.raises(batch.Denied): batch.validate_producer_manifest(forged,rc)


@pytest.mark.parametrize('mode',['consumer-loss','signal'])
def test_ssh_s2_actual_consumer_loss(fixture,monkeypatch,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG))
    n=names[0]
    _,_,_,s2=_ssh_s2_register(monkeypatch,ctx,trace,
        modes={(n,0):'consumer-loss' if mode=='consumer-loss' else 'outer-timeout'},stage_seconds=4)
    sent=[]; before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    if mode=='signal':
        poll=batch._ProducerWorkerWave.poll
        def interrupt(self):
            if not sent and (s2.tmp/f'{n}-0-group.json').exists():
                sent.append(time.monotonic()); os.kill(os.getpid(),signal.SIGINT)
            return poll(self)
        monkeypatch.setattr(batch._ProducerWorkerWave,'poll',interrupt)
    with _p2_owned_supervisors(s2) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==(7 if mode=='signal' else 6) and m['reason_code']==('INTERRUPTED' if mode=='signal' else 'REMOTE_CLEANUP_UNCONFIRMED')
    assert (mode!='signal' or sent) and [name for name,_ in launches]==names[:1]
    assert _signal_state()==before and m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    stages=_p2_rows(s2,n)
    assert len(stages)==1 and stages[0]['supervisor'] in reaped
    assert not bundle['document']['collections'] and not trap.exists()


def _ssh_s2_typed_snapshot(flags, *, config=None, keys=None, status='UNVERIFIED'):
    if status!='UNVERIFIED':
        return bridge._gap_snapshot(bridge.SSH,flags,status)
    acquired={'config': config if config is not None else bridge._ssh_slot('UNKNOWN','SOURCE_MISSING'),
              'keys': keys if keys is not None else bridge._ssh_slot('COLLECTED','OK')}
    slots={}; halted=False
    for stage in (*ssh.BASE_SLOTS,'native-0'):
        gap=bridge._ssh_fixed_gap(flags,stage,halted)
        slots[stage]=gap if gap is not None else acquired[stage]
        if gap is None:
            halted=acquired[stage]['reason'] in ('TIMEOUT','EXECUTION_ERROR')
    return dict(flags={f:flags[f] for f in (bridge.SSHD,bridge.KEYS)},platform_status=status,
                context_refs=['global-default'],slots=slots)


def test_ssh_s2_frame_receipt_slot_boundary(fixture):
    make,_,_,_,_=fixture
    make(count=1)
    s1=_ssh_s2_fixture_module()
    slot=s1._sized_slot(262144)
    binding=bridge._SSHStageBinding(RUN,HOST,'task',bridge.SSH,'config',0)
    receipt=dict(format=1,stage='config',reason_code='COMMAND_OK',rc=0,cleanup_confirmed=True,payload=slot)
    # Both stages have fixed receipt shapes; keys has a shorter legal envelope
    # and a much smaller realizable payload. Config is the exact cap witness.
    assert len(s1.acq.canonical(slot))==262144 and len(s1.acq.canonical(receipt))==262243
    raw=json.dumps(dict(changed=False,invocation={'module_args':{'stage':'config'}},receipt=receipt)).encode('ascii')
    assert 131072<len(raw)<=524483
    completion=bridge._StageCompletion(binding,raw,b'',0,True,True)
    assert bridge._stage_receipt(completion,binding)==receipt
    exact=raw+b' '*(bridge._SSH_FRAME_BYTES-len(raw))
    assert bridge._stage_receipt(completion._replace(stdout=exact),binding)==receipt
    oversized=copy.deepcopy(receipt); oversized['payload']=s1._sized_slot(262145)
    def frame(r): return json.dumps(dict(changed=False,invocation={'module_args':{'stage':'config'}},receipt=r)).encode('ascii')
    for bad in (completion._replace(stdout=exact+b' '),completion._replace(stdout=exact,stderr=b'x'),
                completion._replace(stdout=frame(oversized)),completion._replace(stdout=frame({**receipt,'stage':'keys'})),
                completion._replace(stdout=frame({**receipt,'extra':None})),completion._replace(stdout=b'{"changed":false,"changed":false}'),
                completion._replace(stdout=raw.replace(b'"rc": 0',b'"rc": 0.0',1)),
                completion._replace(stdout=raw.replace(b'"rc": 0',b'"rc": NaN',1)),
                completion._replace(wrapper_rc=True),completion._replace(started=False),completion._replace(clean=False),
                completion._replace(binding=binding._replace()),completion._replace(binding=binding._replace(run_id='other')),
                completion._replace(binding=binding._replace(target_id='other.invalid')),
                completion._replace(binding=binding._replace(task_uuid='other')),
                completion._replace(binding=binding._replace(producer_id=bridge.POLICY)),
                completion._replace(binding=binding._replace(ordinal=1))):
        with pytest.raises(bridge._StageFailure): bridge._stage_receipt(bad,binding)
    # No widening of the older fixed binding types.
    for other in (bridge._StageBinding(RUN,HOST,'task','metadata',0),
                  bridge._PolicyStageBinding(RUN,HOST,'task',bridge.POLICY,'reader',0),
                  bridge._OpenSSLStageBinding(RUN,HOST,'task',bridge.OPENSSL,bridge._OPENSSL_STAGES[0],0)):
        with pytest.raises(bridge._StageFailure):
            bridge._stage_receipt(completion._replace(binding=other),other)
    print('SSH_S2_EXACT_CAPS',json.dumps(dict(slot=len(s1.acq.canonical(slot)),receipt=len(s1.acq.canonical(receipt)),
          frame=len(raw),padded_frame=len(exact))))


def test_ssh_s2_actual_max_slot(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.SSHD,bridge.KEYS))
    n=names[0]
    _,_,_,s2=_ssh_s2_register(monkeypatch,ctx,trace,modes={(n,0):'slot-max'},fqcn=True)
    rc,m,bundle=checked(ctx)
    done=_p2_rows(s2,n,'done')
    assert len(done)==2 and len(bridge.wire_bytes(done[0]['payload']))==262144
    assert 131072<done[0]['frame_bytes']<=524483
    detail=_ssh_s2_detail(bundle,n)
    assert detail['config']['state']=='COLLECTED' and detail['keys']['state']=='COLLECTED'
    assert len(ssh.canonical(bundle['companions'][n][bridge.SSH]))<2097152 and not trap.exists()


def test_ssh_s2_canonical_aggregate_and_handoff_bounds(fixture,tmp_path):
    make,_,_,_,_=fixture
    make(count=1)
    s1=_ssh_s2_fixture_module()
    # Full validator-legal typed envelope with maximum permitted identities,
    # full 256 KiB config, maximum key count, and real existing Cert shape.
    # The 32 key rows cannot realize a 256 KiB slot; do not invent rows.
    flags=ALL
    run_id='r'*64; host='h'*247+'.invalid'; at='2026-01-01T00:00:00.000000Z'
    assert len(host)==255
    value=envelope(p=256,flags=flags,target=host)
    value['run_id']=run_id
    for r in value['records']: r['observed_at']=at
    # 256 providers within an individual 16 KiB compact payload cap.
    keys=dict(state='PARTIAL',reason='KEY_GAP',rc=None,gaps=['KEY_TYPE_UNKNOWN'],rows=[dict(
        source_ref='key-'+f'{i:064x}',key_type='ssh-'+('x'*124),bits=None,
        fingerprint_sha256=f'{i:064x}',grammar='UNKNOWN_TYPE') for i in range(32)])
    value['records'][3]['snapshot']=_ssh_s2_typed_snapshot(flags,config=s1._sized_slot(262144),keys=keys)
    four={**value,'records':value['records'][:-1]}
    p,o,c,h=[r['snapshot'] for r in four['records']]
    payloads=[{k:v for k,v in p.items() if k!='rpms'},*p['rpms'].values(),*o['slots'].values(),
              {k:v for k,v in c.items() if k!='profile-show'},{'profile-show':c['profile-show']},
              h['slots']['config'],h['slots']['keys']]
    sizes=[len(bridge.wire_bytes(x)) for x in payloads]
    assert all(x<=16384 for x in sizes[:10]) and all(x<=65536 for x in sizes[10:12])
    assert all(x<=262144 for x in sizes[12:])
    total=len(bridge.wire_bytes(four)); overhead=total-sum(sizes)
    assert 0<=overhead<=16384 and total<=835584 and sum([16384]*10+[65536]*2+[262144]*2)==819200
    # The overhead depends only on the closed envelope keys, counts and
    # bounded scalar identities, not token content inside compact payloads.
    # Check all SSH flag plans and forced/halt/gap slots using the actual
    # serializer (gap slots included in the measured overhead, not payload).
    for ssh_flags in ((False,False),(True,False),(False,True),(True,True)):
        f={**flags,bridge.SSHD:ssh_flags[0],bridge.KEYS:ssh_flags[1]}
        for status in ('UNVERIFIED','UNKNOWN','OUT_OF_SCOPE'):
            for halt in (False,True):
                s=_ssh_s2_typed_snapshot(f,config=bridge._ssh_slot('ERROR','TIMEOUT') if halt else None,
                                         status=status)
                ssh.validate_snapshot(s)
                assert len(bridge.wire_bytes(s))<16384
    # Valid typed full envelope and actual mandatory companion projection.
    raw=bridge.wire_bytes(value)
    assert len(raw)<bridge.MAX_WIRE and bridge.read_wire(raw)==value
    projection=bridge.normalize_handoff(value,run_id,host,flags,TIME,RULES,
                                       staged_openssl=True,staged_policy=True,staged_ssh=True)
    ssh.validate_details(projection.document,projection.companions[bridge.SSH],RULES)
    print('SSH_S2_AGGREGATE',json.dumps(dict(four=total,payloads=sizes,structure=overhead,
          theoretical_payload=819200,allocated=835584,complete_with_cert=len(raw),refs=len(projection.document['collections']))))
    # Existing Cert surrogate with 128 unique sources and 256 legal blocks.
    # This is not authorization for a new native Certificate stage.
    expanded=copy.deepcopy(value)
    root=expanded['records'][-1]['snapshot']['roots'][cert.ROOTS[0]]
    example=root['sources'][0]['blocks'][0]
    root['entries']=128
    root['sources']=[]
    for i in range(128):
        blocks=[copy.deepcopy(example) for _ in range(2)]
        for j,block in enumerate(blocks):
            block['certificate']['fingerprint']=f'{2*i+j:064x}'
            block['certificate']['subject']='CN=fixture-'+str(2*i+j)
        root['sources'].append(dict(source_id='src-'+f'{i:064x}',target_id='src-'+f'{i+128:064x}',
                                    format='PEM',gaps=[],blocks=blocks))
    cert.validate_snapshot(expanded['records'][-1]['snapshot']['roots'])
    expanded_raw=bridge.wire_bytes(expanded)
    assert len(expanded_raw)<=bridge.MAX_WIRE and bridge.read_wire(expanded_raw)==expanded
    expanded_projection=bridge.normalize_handoff(expanded,run_id,host,flags,TIME,RULES,
                                 staged_openssl=True,staged_policy=True,staged_ssh=True)
    ssh.validate_details(expanded_projection.document,expanded_projection.companions[bridge.SSH],RULES)
    print('SSH_S2_EXISTING_CERT_WIRE',json.dumps(dict(sources=128,blocks=256,complete=len(expanded_raw))))
    # At the wire-only boundary, use the same complete envelope structure and
    # a deliberately oversized anonymous Cert DN, not a claimed valid Cert
    # snapshot. The product typed validator rejects it; this isolates the
    # original 1 MiB serializer/FD boundary without inventing a Cert budget.
    boundary=copy.deepcopy(value)
    field=boundary['records'][-1]['snapshot']['roots'][cert.ROOTS[0]]['sources'][0]['blocks'][0]['certificate']
    field['issuer']+='x'*(bridge.MAX_WIRE-len(raw))
    exact=bridge.wire_bytes(boundary); assert len(exact)==1048576
    with pytest.raises((bridge.BridgeError,evidence.EvidenceError)):
        bridge.normalize_handoff(boundary,run_id,host,flags,TIME,RULES,
                                  staged_openssl=True,staged_policy=True,staged_ssh=True)
    hnd=bridge.Handoff(run_id,[host])
    try:
        field['issuer']+='x'
        with pytest.raises(bridge.BridgeError,match='HANDOFF_SIZE_LIMIT'): hnd.write(host,boundary)
        assert os.fstat(hnd.slots[host][1]).st_size==0
        field['issuer']=field['issuer'][:-1]
        receipt=hnd.write(host,boundary)
        assert receipt['byte_count']==1048576 and hnd.read(host,receipt)==boundary
        with pytest.raises(bridge.BridgeError): hnd.read(host,receipt)
    finally: assert hnd.close()


def test_ssh_s2_private_context_and_tamper(fixture):
    make,_,_,_,_=fixture
    make(count=1)
    flags=selected_flags(bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG)
    value=envelope(flags=flags)
    # Keep the original config result after a confirmed keys execution error.
    value['records'][1]['snapshot']=_ssh_s2_typed_snapshot(flags,keys=bridge._ssh_slot('ERROR','EXECUTION_ERROR'))
    value['records'].pop()
    staged=bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES,staged_ssh=True)
    assert staged.special is None and staged.outcomes[bridge.CERT_FLAG]['reason_code']=='STOPPED'
    assert bridge.SSH in staged.companions
    legacy=bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES)
    assert legacy.special=='REMOTE_CLEANUP_UNCONFIRMED'
    with pytest.raises(bridge.BridgeError): bridge.normalize_handoff({**value,'staged_ssh':True},RUN,HOST,flags,TIME,RULES)
    after=copy.deepcopy(value); after['records'].append(envelope(flags=flags)['records'][-1])
    with pytest.raises(bridge.BridgeError,match='PRODUCER_ORDER_MISMATCH'):
        bridge.normalize_handoff(after,RUN,HOST,flags,TIME,RULES,staged_ssh=True)
    for fault in ('native-positive','second-context','wrong-flag','wrong-stop','wrong-platform','invalid-file-gap'):
        forged=copy.deepcopy(value); s=forged['records'][1]['snapshot']
        if fault=='native-positive': s['slots']['client-kex'].update(state='COLLECTED',reason='OK',rc=0,rows=['mlkem768x25519-sha256'])
        elif fault=='second-context': s['context_refs'].append('ctx-'+'a'*64); s['slots']['native-1']=copy.deepcopy(s['slots']['native-0'])
        elif fault=='wrong-flag': s['flags'][bridge.KEYS]=False
        elif fault=='wrong-stop': s['slots']['native-0']=bridge._ssh_slot('UNKNOWN','NATIVE_SAFETY_UNPROVEN')
        elif fault=='wrong-platform': s['platform_status']='OUT_OF_SCOPE'
        else: s['slots']['config']=bridge._ssh_slot('UNKNOWN','TOOL_UNAVAILABLE')
        with pytest.raises((bridge.BridgeError,ValueError)):
            bridge.normalize_handoff(forged,RUN,HOST,flags,TIME,RULES,staged_ssh=True)
    flags=ALL
    full=envelope(flags=flags)
    full['records'][3]['snapshot']=_ssh_s2_typed_snapshot(flags)
    for ctx in ({},{'staged_openssl':True},{'staged_policy':True}):
        with pytest.raises(bridge.BridgeError):
            bridge.normalize_handoff(full,RUN,HOST,flags,TIME,RULES,staged_ssh=True,**ctx)


@pytest.mark.parametrize('in_flight',[False,True],ids=['no-new-stage','active-stage'])
def test_ssh_s2_dual_worker_earliest_lease(fixture,monkeypatch,in_flight):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.SSHD,bridge.KEYS))
    a,b,_=names; ready=trace.parent/'ssh-s2-a-ready'; verified=trace.parent/'ssh-s2-b-verified'
    marks={}
    def synchronize(when,binding,completion):
        if not in_flight and when=='prepare' and binding.target_id==a and binding.ordinal==0:
            ready.write_text('ready'); _p2_wait(verified)
            worker=batch._PLATFORM_WORKER.get(); end=worker.lease.limit(a)
            (trace.parent/'ssh-s2-child-lease.json').write_text(json.dumps(dict(end=end,now=time.monotonic())))
        return completion
    p2,_,_,s2=_ssh_s2_register(monkeypatch,ctx,trace,
        platform_kwargs={'versions':{b:{'distribution':'Debian','os_family':'Debian'}}},
        modes={(a,0):'outer-timeout'} if in_flight else {},stage_seconds=6 if in_flight else 28,fault=synchronize)
    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator); send=q.send_task_result
        def hold(result):
            if result.as_wire_task_result().host_name==b:
                _p2_wait(s2.tmp/f'{a}-0-group.json' if in_flight else ready)
                send(result);time.sleep(15)
            else: send(result)
        q.send_task_result=hold;return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    accepted=batch._ProducerWorkerWave._receipt_accepted
    def observe(self):
        result=accepted(self)
        if b in self.ledger.projections and not verified.exists():
            assert b not in self.confirmed and self.workers[b].is_alive()
            end=self.limit(); assert end==min(self.ends[b],self.grace[b])<self.ends[a]
            assert self.lease.limit(a)==end
            marks.update(earliest=end,verified=time.monotonic());verified.write_text('verified')
        return result
    monkeypatch.setattr(batch._ProducerWorkerWave,'_receipt_accepted',observe)
    before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(s2) as reaped:
        rc,m,bundle=checked(ctx)
    assert marks['verified']<marks['earliest'] and [n for n,_ in launches]==names[:2]
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert rc==6 and b in bundle['companions'] and not _p2_rows(s2,b)
    assert not any(_p2_rows(s2,n) or _p2_rows(p2,n) for n in names[2:])
    if in_flight:
        assert len(_p2_rows(s2,a))==1 and not _p2_rows(s2,a,'done')
        assert _p2_rows(s2,a)[0]['supervisor'] in reaped
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED' and a not in bundle['companions']
    else:
        child=json.loads((trace.parent/'ssh-s2-child-lease.json').read_bytes())
        assert child['end']==marks['earliest'] and 0<child['end']-child['now']<=batch._WORKER_GRACE
        assert not _p2_rows(s2,a) and m['reason_code']=='CONTROLLER_TIMEOUT'
        assert set(bundle['companions'][a])=={bridge.PLATFORM}
        assert all(c['reason_code']=='CONTROLLER_TIMEOUT' and not c['collection_ids']
                   for c in m['hosts'][0]['collectors'] if c['collector_id'] in (bridge.SSHD,bridge.KEYS))
    assert not trap.exists() and _signal_state()==before



def test_ssh_s2_actual_prior_ordinary_and_empty_policy(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    flags=selected_flags(bridge.PACKAGES,bridge.POLICY_FLAG,bridge.SSHD,bridge.KEYS)
    ctx,names=make(count=1,flags=flags)
    n=names[0]
    p2,o2,cp2,s2=_ssh_s2_register(monkeypatch,ctx,trace,all_prior=True,
        platform_kwargs={'tool_rows':{n:{'timeout':[_cp2_tool('absent')]}}},
        o2_kwargs={'modes':{(n,0):'inner-failure'}})
    rc,m,bundle=checked(ctx)
    assert [x['ordinal'] for x in _p2_rows(o2,n)]==[0,1]
    assert _p2_rows(o2,n,'done')[0]['payload']['state']=='ERROR'
    assert all(x['cleanup'] for x in _p2_rows(o2,n,'done'))
    assert not _p2_rows(cp2,n) and [x['ordinal'] for x in _p2_rows(s2,n)]==[0,1]
    assert all(x['reason']=='TIMEOUT_TOOL_UNAVAILABLE' for x in bundle['companions'][n][bridge.POLICY]['diagnostics'])
    assert len({x['worker'] for d in (p2,o2,s2) for x in _p2_rows(d,n)})==1
    _ssh_s2_detail(bundle,n)
    # Original admitted clean whole-producer O2 error grammar (no snapshot).
    # Validate it using the real parent, not a new generic adapter path.
    value=envelope(flags=flags)
    value['records'][1].update(reason_code='COMMAND_FAILED',rc=7,snapshot=None)
    value['records'][3]['snapshot']=_ssh_s2_typed_snapshot(flags)
    projection=bridge.normalize_handoff(value,RUN,HOST,flags,TIME,RULES,
                                      staged_openssl=True,staged_policy=True,staged_ssh=True)
    assert projection.special is None and projection.outcomes[bridge.PACKAGES]['rc']==7
    assert bridge.SSH in projection.companions and bridge.OPENSSL not in projection.companions
    assert not trap.exists()


# Cert S2: use the fixed reviewed S1 module, not a generic Cert callable.
def _cert_s2_fixture_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location('cert_s1_fixture', ROOT / 'tests/unit/test_cert_acquire.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Cert2Driver(_P2Driver):
    def __init__(self, tmp, ctx, *, fqcn=False, certificates=None, modes=None, fault=None):
        super().__init__(tmp, ctx, modes=modes, fault=fault)
        self.s1 = _cert_s2_fixture_module()
        self.fqcn, self.certificates = fqcn, certificates or {}
        self.parent_pid = os.getpid()
        self.validator = bridge._bound_cert_stage_validator()

    def prepare(self, binding):
        import selectors
        import subprocess
        assert type(binding) is bridge._CertStageBinding and binding.producer_id == bridge.CERT
        name, stage, ordinal = binding.target_id, binding.stage, binding.ordinal
        assert binding.run_id and binding.task_uuid and name in self.ctx._targets
        assert os.getpid() != self.parent_pid and stage == 'system' and ordinal == 0
        stem = f'{name}-{ordinal}'
        private = self.tmp / stem
        private.mkdir(mode=0o700)
        s1 = self.s1
        root = s1._root(private)
        if self.certificates:
            (s1._loc(root) / 'a.pem').write_bytes(self.certificates['rsa'][0])
            (s1._loc(root) / 'b.der').write_bytes(self.certificates['ec'][1])
        mode = self.modes.get((name, 0), 'ok')
        group = self.tmp / (stem + '-group.json')
        def patch(source):
            if mode in ('python-missing', 'openssl-missing'):
                key, old = ('_SYSTEM_PYTHON', '/usr/bin/python3') if mode == 'python-missing' else ('_OPENSSL', '/usr/bin/openssl')
                return s1._replace(source, f'{key} = {old!r}', f"{key} = '/usr/bin/pqc-nonexistent-fixture-tool'")
            if mode in ('rc17', 'rc70'):
                return s1._replace(source, 'def _child(stage):\n', f'def _child(stage):\n    raise SystemExit({mode[2:]})\n')
            if mode in ('max', 'over'):
                data = s1._sized_payload(s1.acq.MAX_PROJECTION + (mode == 'over'))
                return s1._replace(source, 'def _acquire(deadline):\n', 'def _acquire(deadline):\n    return ' + repr(data['roots']) + '\n')
            if mode in ('consumer-loss', 'outer-timeout'):
                source = s1._replace(source, 'WORK_SECONDS, ALARM_SECONDS, STAGE_SECONDS = 23, 25, 29',
                                     'WORK_SECONDS, ALARM_SECONDS, STAGE_SECONDS = 23, 25, ' + str(self.stage_seconds))
                return s1._replace(source, 'def _acquire(deadline):\n', 'def _acquire(deadline):\n'
                    f'    with open({str(group)!r}, "x") as f: json.dump(dict(pids=[os.getpid()],pgid=os.getpgrp()),f)\n'
                    '    time.sleep(60)\n')
            return source
        pack = s1._package(private / 'native', s1._fixture(private / 'candidate', root, fqcn=self.fqcn, patch=patch))
        if self.fault is not None:
            self.fault('prepare', binding, None)
        def launch(begin):
            if mode == 'no-begin':
                return bridge._StageCompletion(binding, b'', b'', None, False, True)
            end = begin()
            if mode == 'false-clean':
                raise bridge._StageFailure('COMMAND_FAILED', 17, True)
            proc = subprocess.Popen([s1.BASE_PYTHON, '-I', '-B', str(pack[0])], cwd=pack[0].parent,
                env=pack[1], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)
            (self.tmp / (stem + '-launch.json')).write_text(json.dumps(dict(stage=stage, ordinal=ordinal,
                task=binding.task_uuid, run=binding.run_id, worker=os.getpid(), supervisor=proc.pid,
                began=time.monotonic(), end=end)))
            buffers = [bytearray(), bytearray()]
            try:
                with selectors.DefaultSelector() as sel:
                    for i, stream in enumerate((proc.stdout, proc.stderr)):
                        sel.register(stream, selectors.EVENT_READ, i)
                    while sel.get_map() or proc.poll() is None:
                        if mode == 'consumer-loss' and group.exists():
                            os._exit(17)
                        left = end - time.monotonic()
                        assert left > 0
                        if not sel.get_map():
                            time.sleep(min(.01, left)); continue
                        for key, _ in sel.select(min(.02, left)):
                            room = bridge._CERT_FRAME_BYTES - sum(map(len, buffers))
                            data = os.read(key.fd, min(4096, room + 1))
                            assert len(data) <= room
                            if data: buffers[key.data].extend(data)
                            else: sel.unregister(key.fileobj)
                proc.wait(timeout=max(.01, end-time.monotonic()))
            finally:
                proc.stdout.close(); proc.stderr.close()
                if proc.poll() is None:
                    proc.wait(timeout=30)
            assert proc.returncode == 0 and not buffers[1] and not batch._scope.group_exists(proc.pid)
            assert not Path('/proc', str(proc.pid)).exists()
            raw = bytes(buffers[0]); receipt = self.validator(json.loads(raw)['receipt'], stage)
            (self.tmp / (stem + '-done.json')).write_text(json.dumps(dict(reason=receipt['reason_code'],
                outer_rc=receipt['rc'], payload=receipt['payload'], cleanup=receipt['cleanup_confirmed'],
                ended=time.monotonic(), frame_bytes=len(raw))))
            completion = bridge._StageCompletion(binding, raw, bytes(buffers[1]), proc.returncode, True, True)
            return self.fault('completion', binding, completion) if self.fault is not None else completion
        return launch


def _cert_s2_register(monkeypatch, ctx, trace, *, all_prior=False, platform_kwargs=None, ssh_kwargs=None, **kwargs):
    if all_prior:
        prior = _ssh_s2_register(monkeypatch, ctx, trace, all_prior=True, platform_kwargs=platform_kwargs,
                                 fqcn=kwargs.get('fqcn', False), **(ssh_kwargs or {}))
    else:
        prior = (_p2_register(monkeypatch, ctx, trace, **(platform_kwargs or {})),)
    directory = trace.parent / 'cert-s2'
    directory.mkdir(mode=0o700)
    driver = _Cert2Driver(directory, ctx, **kwargs)
    registry = bridge._producer_adapters()
    registry[bridge.CERT] = bridge._CertStageAdapter(driver.prepare)
    monkeypatch.setattr(bridge, '_producer_adapters', lambda: registry)
    return (*prior, driver)


def test_cert_s2_budgets_and_caps():
    session = batch._ProducerSession(RULES)
    assert session.budget(bridge.PRODUCERS) == 155
    session.staged = session.openssl_staged = session.policy_staged = session.ssh_staged = session.cert_staged = True
    assert batch._cert_budget() == 106 and session.budget(bridge.PRODUCERS) == 1290
    assert session.budget(bridge.PRODUCERS[:-1]) == 1184
    host = batch._GUARD_SECONDS+batch._SSH_SECONDS+1290+batch._WORKER_GRACE+5
    assert host == 1342 and 2*batch._GUARD_SECONDS+10*(2*batch._GUARD_SECONDS+host)+5 == 14085
    assert (bridge._CERT_PAYLOAD_BYTES, bridge._CERT_CHILD_BYTES, bridge._CERT_RECEIPT_BYTES,
            bridge._CERT_FRAME_BYTES, bridge._CERT_STAGED_PAYLOAD_BUDGET, bridge._CERT_STRUCTURE_RESERVE,
            bridge._CERT_STAGED_WIRE_BUDGET, bridge.MAX_WIRE, bridge.MAX_HOSTS, bridge.MAX_REFS, batch._QUEUE_BYTES) == (
                196608,196609,196707,393411,1015808,32768,1048576,1048576,10,294,3500)
    assert not bridge._producer_adapters() and not batch._passive_adapters()


@pytest.mark.parametrize('fqcn',[False,True])
def test_cert_s2_actual_five(fixture,monkeypatch,tmp_path_factory,fqcn):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL); n=names[0]
    certs=_cert_s2_fixture_module().certs.__wrapped__(tmp_path_factory)
    drivers=_cert_s2_register(monkeypatch,ctx,trace,all_prior=True,fqcn=fqcn,certificates=certs)
    write=bridge.Handoff.write
    def observe(self,target,value):
        (trace.parent/'cert-s2-envelope.json').write_bytes(bridge.wire_bytes(value))
        return write(self,target,value)
    monkeypatch.setattr(bridge.Handoff,'write',observe)
    rc,m,bundle=checked(ctx)
    launches=[_p2_rows(d,n) for d in drivers]
    assert [[x['ordinal'] for x in xs] for xs in launches]==[[0,1,2],list(range(7)),[0,1],[0,1],[0]]
    assert len({x['worker'] for xs in launches for x in xs})==len({x['task'] for xs in launches for x in xs})==1
    for prior,next_stage in zip(drivers,launches[1:]):
        assert _p2_rows(prior,n,'done')[-1]['ended'] <= next_stage[0]['began']
    detail=bundle['companions'][n][bridge.CERT]
    cert.validate_cert_details(bundle['document'],detail,RULES)
    assert len(next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.CERT_FLAG)['collection_ids'])==3
    assert {c['fingerprint'] for c in drivers[-1].s1._observations(_p2_rows(drivers[-1],n,'done')[0]['payload']['roots'])}=={certs[k][2] for k in ('rsa','ec')}
    raw=(trace.parent/'cert-s2-envelope.json').read_bytes(); payload, overhead=bridge._cert_handoff_budget(bridge.read_wire(raw))
    assert len(raw)==payload+overhead==bundle['handoff_metrics'][n]['typed_bytes']<=1048576
    assert bundle['handoff_metrics'][n]['ipc_bytes']<=3500 and not trap.exists()
    print('CERT_S2_NATIVE',fqcn,rc,len(raw),payload,overhead,len(bundle['document']['collections']))


@pytest.mark.parametrize('mode,reason,inner', [('python-missing','TOOL_UNAVAILABLE',None),
    ('openssl-missing','COMMAND_START_FAILED',None),('rc17','COMMAND_FAILED',17),
    ('rc70','REMOTE_CLEANUP_UNCONFIRMED',70),('false-clean','REMOTE_CLEANUP_UNCONFIRMED',None),
    ('no-begin','REMOTE_CLEANUP_UNCONFIRMED',None)])
def test_cert_s2_native_failure(fixture,monkeypatch,mode,reason,inner):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.CERT_FLAG)); n=names[0]
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,modes={(n,0):mode})
    rc,m,bundle=checked(ctx)
    done=_p2_rows(d,n,'done')
    if done:
        assert done[0]['reason']==reason and done[0]['outer_rc']==inner
    row=next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.CERT_FLAG)
    if mode=='python-missing':
        assert len(row['collection_ids'])==3 and bridge.CERT in bundle['companions'][n]
    else:
        assert row['reason_code']==reason and not row['collection_ids']
        assert row['rc']==inner
    assert not trap.exists()


@pytest.mark.parametrize('kind',['disabled','platform','p1-tool'])
def test_cert_s2_zero_dispatch(fixture,monkeypatch,kind):
    make,_,trace,trap,_=fixture
    flags=selected_flags() if kind=='disabled' else selected_flags(bridge.CERT_FLAG)
    ctx,names=make(count=1,flags=flags); n=names[0]
    kw=({'versions':{n:{'distribution':'Debian','os_family':'Debian'}}} if kind=='platform' else
        {'tool_rows':{n:{'timeout':[dict(state='OK',exists=False,isreg=None,islnk=None,executable=None)]}}} if kind=='p1-tool' else {})
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,platform_kwargs=kw)
    rc,m,bundle=checked(ctx)
    assert not _p2_rows(d,n) and not trap.exists()
    if kind=='disabled':
        assert not _p2_rows(p2,n) and not bundle['companions']
    else:
        assert len(next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.CERT_FLAG)['collection_ids'])==3
        cert.validate_cert_details(bundle['document'],bundle['companions'][n][bridge.CERT],RULES)
        # The fixed P1 RPM plan also requires timeout; both cases run metadata only.
        assert [x['ordinal'] for x in _p2_rows(p2,n)]==[0]
        if kind=='p1-tool':
            assert bridge._cert_plan(flags, platform_snapshot())==((0,'system'),)
            assert bridge._cert_plan(flags, {**platform_snapshot(), 'tools':{**platform_snapshot()['tools'], **kw['tool_rows'][n]}})==()


@pytest.mark.parametrize('prior',[bridge.PLATFORM,bridge.OPENSSL,bridge.POLICY,bridge.SSH])
def test_cert_s2_mixed_prior(fixture,monkeypatch,prior):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=ALL)
    register(monkeypatch,trace,p=0); generic=bridge._producer_adapters()
    drivers=_cert_s2_register(monkeypatch,ctx,trace,all_prior=True)
    registry=bridge._producer_adapters(); registry[prior]=generic[prior]
    monkeypatch.setattr(bridge,'_producer_adapters',lambda:registry)
    calls=[]; monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda n:calls.append(n) or 'CONNECTED'))
    with pytest.raises(batch.Denied,match='INVALID_ADAPTER_REGISTRY'):
        batch.execute_producer_batch(ctx,RULES)
    assert not calls and not trap.exists() and not any(_p2_rows(d,names[0]) for d in drivers)


@pytest.mark.parametrize('mode,reason',[('guard','GUARD_REJECTED'),('foreign','REMOTE_CLEANUP_UNCONFIRMED'),
                                      ('duplicate','INVALID_ADAPTER_RESULT'),('cleanup','REMOTE_CLEANUP_UNCONFIRMED')])
def test_cert_s2_fatal_boundary(fixture,monkeypatch,mode,reason):
    make,_,trace,trap,cfg=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.CERT_FLAG)); n,other=names
    def mutate(when,binding,completion):
        if when=='prepare' and mode=='guard':
            with cfg.open('a') as f:f.write('\n# fixture guard drift\n')
        if when!='completion':return completion
        if mode=='foreign':return completion._replace(binding=binding._replace(task_uuid='foreign'))
        if mode=='cleanup':return completion._replace(clean=False)
        if mode=='duplicate':return completion._replace(stdout=b'{"changed":false,"changed":false}')
        return completion
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,fault=mutate)
    rc,m,bundle=checked(ctx)
    assert rc==6 and m['reason_code']==reason and m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    assert not _p2_rows(d,other) and not _p2_rows(p2,other) and not trap.exists()
    assert set(bundle['companions'][n])=={bridge.PLATFORM}


@pytest.mark.parametrize('mode',['max','over'])
def test_cert_s2_native_payload_boundary(fixture,monkeypatch,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,flags=selected_flags(bridge.CERT_FLAG)); n=names[0]
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,modes={(n,0):mode})
    rc,m,bundle=checked(ctx)
    result=_p2_rows(d,n,'done')[0]
    assert result['reason']=='COMMAND_OK' and result['outer_rc']==0 and result['cleanup'] is True
    if mode=='max':
        assert len(bridge.wire_bytes(result['payload']))==196608 and result['frame_bytes']<=393411
    else:
        assert result['payload']['roots']==d.s1.acq._error_roots('PROJECTION_LIMIT')
    cert.validate_cert_details(bundle['document'],bundle['companions'][n][bridge.CERT],RULES)
    assert not trap.exists()


def test_cert_s2_legal_full_capacity(fixture):
    make,_,_,_,_=fixture; make(count=1)
    value=envelope(p=256,flags=ALL,target='h'*247+'.invalid'); value['run_id']='r'*64
    for r in value['records']:r['observed_at']='2026-01-01T00:00:00.000000Z'
    value['records'][3]['snapshot']=_ssh_s2_typed_snapshot(ALL,
        config=_ssh_s2_fixture_module()._sized_slot(262144),keys=dict(state='PARTIAL',reason='KEY_GAP',rc=None,gaps=['KEY_TYPE_UNKNOWN'],rows=[dict(
        source_ref='key-'+f'{i:064x}',key_type='ssh-'+('x'*124),bits=None,fingerprint_sha256=f'{i:064x}',grammar='UNKNOWN_TYPE') for i in range(32)]))
    value['records'][4]['snapshot']=_cert_s2_fixture_module()._sized_payload(196608)
    kw=dict(staged_openssl=True,staged_policy=True,staged_ssh=True,staged_cert=True)
    payload,structure=bridge._cert_handoff_budget(value); raw=bridge.wire_bytes(value)
    assert 0<=structure<=32768 and len(raw)==payload+structure<=1048576
    projected=bridge.normalize_handoff(bridge.read_wire(raw),value['run_id'],value['target_id'],ALL,TIME,RULES,**kw)
    cert.validate_cert_details(projected.document,projected.companions[bridge.CERT],RULES)
    ssh.validate_details(projected.document,projected.companions[bridge.SSH],RULES)
    assert len(projected.document['collections'])<=294
    print('CERT_S2_FULL_CAPACITY',len(raw),payload,structure,len(projected.document['collections']))
    over=copy.deepcopy(value); over['records'][-1]['snapshot']=_cert_s2_fixture_module()._sized_payload(196609)
    with pytest.raises((ValueError,bridge.BridgeError)):bridge.normalize_handoff(over,value['run_id'],value['target_id'],ALL,TIME,RULES,**kw)
    for fault in ('gap','python','rc70','reorder','foreign','fake-context'):
        forged=copy.deepcopy(value); last=forged['records'][-1]
        if fault=='gap':last.update(reason_code='P1_TOOL_GAP',rc=None,snapshot=bridge._cert_tool_gap())
        elif fault=='python':last.update(reason_code='TOOL_UNAVAILABLE',rc=0,snapshot=bridge._cert_tool_gap())
        elif fault=='rc70':last.update(reason_code='COMMAND_FAILED',rc=70,snapshot=None)
        elif fault=='reorder':forged['records'][-1],forged['records'][-2]=forged['records'][-2],forged['records'][-1]
        elif fault=='foreign':forged['target_id']='foreign.invalid'
        else:forged['staged_cert']=True
        with pytest.raises((ValueError,bridge.BridgeError)):bridge.normalize_handoff(forged,value['run_id'],value['target_id'],ALL,TIME,RULES,**kw)
    for key in ('staged_openssl','staged_policy','staged_ssh'):
        with pytest.raises(bridge.BridgeError):bridge.normalize_handoff(value,value['run_id'],value['target_id'],ALL,TIME,RULES,**{**kw,key:False})


def test_cert_s2_ordinary_two_hosts(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.CERT_FLAG)); n,other=names
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,modes={(n,0):'rc17'})
    rc,m,bundle=checked(ctx)
    rows=[next(c for c in h['collectors'] if c['collector_id']==bridge.CERT_FLAG) for h in m['hosts']]
    assert rc==5 and rows[0]['reason_code']=='COMMAND_FAILED' and rows[0]['rc']==17 and not rows[0]['collection_ids']
    assert len(rows[1]['collection_ids'])==3 and not set(rows[1]['collection_ids'])&set(rows[0]['collection_ids'])
    assert bridge.CERT not in bundle['companions'][n] and bridge.CERT in bundle['companions'][other]
    assert [_p2_rows(d,h)[0]['stage'] for h in names]==['system','system'] and not trap.exists()


def test_cert_s2_prior_ssh_halt(fixture,monkeypatch):
    make,_,trace,trap,_=fixture
    flags=selected_flags(bridge.SSHD,bridge.KEYS,bridge.CERT_FLAG)
    ctx,names=make(count=2,forks=1,flags=flags); n,other=names
    drivers=_cert_s2_register(monkeypatch,ctx,trace,all_prior=True,ssh_kwargs={'modes':{(n,0):'inner-exec-error'}})
    rc,m,bundle=checked(ctx); d=drivers[-1]; s2=drivers[-2]
    assert rc==5 and [_p2_rows(s2,h)[0]['ordinal'] for h in names]==[0,0]
    assert not _p2_rows(d,n) and len(_p2_rows(d,other))==1
    first=next(c for c in m['hosts'][0]['collectors'] if c['collector_id']==bridge.CERT_FLAG)
    assert first['reason_code']=='STOPPED' and not first['collection_ids'] and bridge.CERT not in bundle['companions'][n]
    assert bridge.SSH in bundle['companions'][n] and bridge.CERT in bundle['companions'][other] and not trap.exists()


@pytest.mark.parametrize('mode',['consumer-loss','signal'])
def test_cert_s2_actual_consumer_loss(fixture,monkeypatch,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.CERT_FLAG)); n=names[0]
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,modes={(n,0):'consumer-loss' if mode=='consumer-loss' else 'outer-timeout'})
    d.stage_seconds=3
    sent=[]; before=_signal_state(); launches=_observe_native_queue(monkeypatch)
    if mode=='signal':
        poll=batch._ProducerWorkerWave.poll
        def interrupt(self):
            if not sent and (d.tmp/f'{n}-0-group.json').exists():
                sent.append(time.monotonic());os.kill(os.getpid(),signal.SIGINT)
            return poll(self)
        monkeypatch.setattr(batch._ProducerWorkerWave,'poll',interrupt)
    with _p2_owned_supervisors(d) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==(7 if mode=='signal' else 6) and m['reason_code']==('INTERRUPTED' if mode=='signal' else 'REMOTE_CLEANUP_UNCONFIRMED')
    assert (mode!='signal' or sent) and [h for h,_ in launches]==names[:1]
    assert _signal_state()==before and m['hosts'][1]['host_state']=='NOT_ATTEMPTED'
    assert _p2_rows(d,n)[0]['supervisor'] in reaped and not bundle['document']['collections'] and not trap.exists()


@pytest.mark.parametrize('in_flight',[False,True])
def test_cert_s2_dual_worker_earliest_lease(fixture,monkeypatch,in_flight):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.CERT_FLAG)); a,b,_=names
    ready=trace.parent/'cert-s2-a-ready'; verified=trace.parent/'cert-s2-b-verified'; marks={}
    def synchronize(when,binding,completion):
        if not in_flight and when=='prepare' and binding.target_id==a:
            ready.write_text('ready');_p2_wait(verified)
            worker=batch._PLATFORM_WORKER.get();end=worker.lease.limit(a)
            (trace.parent/'cert-s2-child-lease.json').write_text(json.dumps(dict(end=end,now=time.monotonic())))
        return completion
    p2,d=_cert_s2_register(monkeypatch,ctx,trace,platform_kwargs={'versions':{b:{'distribution':'Debian','os_family':'Debian'}}},
        modes={(a,0):'outer-timeout'} if in_flight else {},fault=synchronize)
    d.stage_seconds=6
    make_queue=batch._make_queue
    def queue(validator=None):
        q=make_queue(validator);send=q.send_task_result
        def hold(result):
            if result.as_wire_task_result().host_name==b:
                _p2_wait(d.tmp/f'{a}-0-group.json' if in_flight else ready)
                send(result);time.sleep(15)
            else:send(result)
        q.send_task_result=hold;return q
    monkeypatch.setattr(batch,'_make_queue',queue)
    accepted=batch._ProducerWorkerWave._receipt_accepted
    def observe(self):
        result=accepted(self)
        if b in self.ledger.projections and not verified.exists():
            assert b not in self.confirmed and self.workers[b].is_alive()
            end=self.limit();assert end==min(self.ends[b],self.grace[b])<self.ends[a]
            assert self.lease.limit(a)==end
            marks.update(earliest=end,verified=time.monotonic());verified.write_text('verified')
        return result
    monkeypatch.setattr(batch._ProducerWorkerWave,'_receipt_accepted',observe)
    before=_signal_state();launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(d) as reaped:rc,m,bundle=checked(ctx)
    assert marks['verified']<marks['earliest'] and [n for n,_ in launches]==names[:2]
    assert [r['host_state'] for r in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert rc==6 and b in bundle['companions'] and not _p2_rows(d,b)
    assert not any(_p2_rows(d,n) or _p2_rows(p2,n) for n in names[2:])
    if in_flight:
        assert len(_p2_rows(d,a))==1 and not _p2_rows(d,a,'done') and _p2_rows(d,a)[0]['supervisor'] in reaped
        assert m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED' and a not in bundle['companions']
    else:
        child=json.loads((trace.parent/'cert-s2-child-lease.json').read_bytes())
        assert child['end']==marks['earliest'] and 0<child['end']-child['now']<=batch._WORKER_GRACE
        assert not _p2_rows(d,a) and m['reason_code']=='CONTROLLER_TIMEOUT'
        assert set(bundle['companions'][a])=={bridge.PLATFORM}
    assert not trap.exists() and _signal_state()==before


def test_cert_s2_frame_receipt_boundary(fixture):
    make,_,_,_,_=fixture; make(count=1)
    s1=_cert_s2_fixture_module(); binding=bridge._CertStageBinding(RUN,HOST,'task',bridge.CERT,'system',0)
    payload=s1._sized_payload(196608)
    receipt=dict(format=1,stage='system',reason_code='COMMAND_OK',rc=0,cleanup_confirmed=True,payload=payload)
    assert len(s1.acq.canonical(payload))==196608 and len(s1.acq.canonical(receipt))==196707
    def frame(r):return json.dumps(dict(changed=False,invocation={'module_args':{'stage':'system'}},receipt=r)).encode('ascii')
    raw=frame(receipt); exact=raw+b' '*(393411-len(raw))
    assert len(exact)==393411
    completion=bridge._StageCompletion(binding,exact,b'',0,True,True)
    assert bridge._stage_receipt(completion,binding)==receipt
    over={**receipt,'payload':s1._sized_payload(196609)}
    for bad in (completion._replace(stdout=exact+b' '),completion._replace(stderr=b'x'),
                completion._replace(stdout=frame(over)),completion._replace(stdout=frame({**receipt,'extra':None})),
                completion._replace(stdout=raw.replace(b'"rc": 0',b'"rc": 0.0',1)),
                completion._replace(stdout=raw.replace(b'"rc": 0',b'"rc": NaN',1)),
                completion._replace(stdout=b'{"changed":false,"changed":false}'),completion._replace(stdout=b'\xff'),
                completion._replace(wrapper_rc=True),completion._replace(started=False),completion._replace(clean=False),
                *(completion._replace(binding=b) for b in (binding._replace(),binding._replace(run_id='other'),
                    binding._replace(target_id='other.invalid'),binding._replace(task_uuid='other'),
                    binding._replace(ordinal=1),binding._replace(stage='nginx'),binding._replace(producer_id=bridge.SSH)))):
        with pytest.raises(bridge._StageFailure):bridge._stage_receipt(bad,binding)
    for b in (binding._replace(ordinal=1),binding._replace(stage='nginx'),binding._replace(producer_id=bridge.SSH)):
        with pytest.raises(bridge._StageFailure):bridge._stage_receipt(completion._replace(binding=b),b)
    print('CERT_S2_EXACT_CAPS',196608,196707,len(raw),len(exact))


def test_cert_s2_wire_ipc_exact_limits(fixture):
    from types import SimpleNamespace
    make,_,_,_,_=fixture;make(count=1)
    targets=[f'host-{i:02d}.example.invalid' for i in range(10)]
    h=bridge.Handoff(RUN,targets)
    # Wire-only stress: deliberately invalid typed padding, not valid producer data.
    try:
        for n in targets:
            data=envelope(p=0,target=n); data['wire_test']=''
            data['wire_test']='x'*(1048576-len(bridge.wire_bytes(data)))
            assert len(bridge.wire_bytes(data))==1048576
            data['wire_test']+='x'
            with pytest.raises(bridge.BridgeError,match='HANDOFF_SIZE_LIMIT'):h.write(n,data)
            assert os.fstat(h.slots[n][1]).st_size==0
            data['wire_test']=data['wire_test'][:-1]
            receipt=h.write(n,data); assert receipt['byte_count']==1048576 and h.read(n,receipt)==data
            with pytest.raises(bridge.BridgeError):h.read(n,receipt)
        assert h.total==10485760
        with pytest.raises(bridge.BridgeError):bridge.Handoff(RUN,targets+['overflow.invalid'])
    finally:assert h.close()
    q=batch._make_queue(lambda row,name:True)
    # The validator seam isolates the unchanged actual ClosedQueue byte limit.
    # It does not assert that arbitrary padding is a legal typed receipt.
    row={'fixture':''};task='a'*36
    wrapper={'target_id':HOST,'task_uuid':task,'row':row}
    row['fixture']='x'*(3500-len(json.dumps(wrapper,separators=(',',':'),ensure_ascii=True).encode('ascii')))
    messages=[];q.put=messages.append
    def send():
        q.send_task_result(SimpleNamespace(as_wire_task_result=lambda:SimpleNamespace(host_name=HOST,task_uuid=task,
            return_data={'stdout':json.dumps(row,separators=(',',':')),'rc':0,'stderr':''})))
    send(); assert len(messages[-1])==3500 and json.loads(messages[-1])['row']==row
    row['fixture']+='x';send();assert len(messages[-1])<=3500 and json.loads(messages[-1])['row'] is None


@pytest.mark.parametrize('mode',['normal','ordinary','unknown'])
def test_transport_t2c_v2_legacy_lifecycle(fixture,monkeypatch,transport_t2c_isolated,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    a,b=names; root=trace.parent
    register(monkeypatch,trace,p=0,modes={(a,bridge.PLATFORM): 'error' if mode=='ordinary' else 'ok'})
    def connect(name):
        r=_t2c_local_receipt(batch,root,name+'-connect','pass')
        return None if mode=='unknown' and name==a else r
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    launches=_observe_native_queue(monkeypatch)
    rc,m,bundle=checked(ctx)
    if mode=='normal':
        assert rc==0 and [h['host_state'] for h in m['hosts']]==['COMPLETE']*2,m
        assert len(bundle['document']['collections'])>0
    elif mode=='ordinary':
        assert rc==5 and [h['host_state'] for h in m['hosts']]==['ERROR','COMPLETE'],m
        assert m['hosts'][0]['platform']['reason_code']=='COMMAND_FAILED'
        assert len(bundle['document']['collections'])>0
    else:
        assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',m
        assert [h['host_state'] for h in m['hosts']]==['ERROR','NOT_ATTEMPTED']
        assert not bundle['document']['collections']
        assert batch._remote_poisoned() and batch._REMOTE_LATCH.value==1
        _t2c_fresh_rejected(make,trace)
    assert [n for n,_ in launches]==(names[:1] if mode=='unknown' else names)
    assert not trap.exists()


@pytest.mark.parametrize('mode',['normal','ordinary','loss','missing','foreign','invalid','precommand'])
def test_transport_t2c_v2_staged_lifecycle(fixture,monkeypatch,transport_t2c_isolated,mode):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=2,forks=1,flags=selected_flags(bridge.PACKAGES))
    a,b=names; root=trace.parent
    def corrupt(when,binding,completion):
        if when=='completion' and binding.target_id==a and binding.ordinal==1:
            if mode=='missing': return None
            if mode=='foreign': return completion._replace(binding=binding._replace(task_uuid='foreign'))
            if mode=='invalid': return completion._replace(stdout=b'{"bad":true}')
        return completion
    driver=_p2_register(monkeypatch,ctx,trace,ol=True,stage_seconds=2.5,
                       modes={(a,1):'consumer-loss'} if mode=='loss' else {},fault=corrupt)
    def connect(name):
        op=batch._ACTIVE_OPERATION.get()
        stage=op.stage; tag='initial' if stage is None else str(stage.ordinal)
        r=_t2c_local_receipt(batch,root,name+'-connect-'+tag,
            'raise SystemExit(7)' if name==a and mode=='ordinary' and tag=='1' else 'pass')
        if name==a and mode=='precommand' and tag=='1': return None
        return r
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(driver) as reaped:
        rc,m,bundle=checked(ctx)
    if mode=='normal':
        assert rc==0 and [h['host_state'] for h in m['hosts']]==['COMPLETE']*2,m
        assert len(bundle['document']['collections'])==34
        for n in names:
            stages=_p2_rows(driver,n); done=_p2_rows(driver,n,'done')
            assert [r['stage'] for r in stages]==list(bridge._PLATFORM_STAGES)
            assert [r['rpm_rc'] for r in done]==[None,0,1]
            assert (root/(n+'.'+bridge.OPENSSL+'.json')).exists()
            connections=[json.loads((root/(n+'-connect-'+tag+'-supervisor.json')).read_text())
                         for tag in ('initial','0','1','2')]
            assert connections[0]['allowance']==15
            assert all(x['allowance']>y['allowance']>0 for x,y in zip(connections,connections[1:]))
            assert all(x['deadline']-x['start'] <= x['allowance'] for x in connections)
        assert not batch._remote_poisoned()
    elif mode=='ordinary':
        assert rc==5 and [h['host_state'] for h in m['hosts']]==['ERROR','COMPLETE'],m
        assert len(_p2_rows(driver,a,'done'))==1 and len(_p2_rows(driver,b,'done'))==3
        assert not (root/(a+'-connect-2-supervisor.json')).exists()
        assert not (root/(a+'.'+bridge.OPENSSL+'.json')).exists()
        assert m['hosts'][0]['platform']['collection_ids'] and not batch._remote_poisoned()
    else:
        assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',m
        assert [h['host_state'] for h in m['hosts']]==['ERROR','NOT_ATTEMPTED']
        assert len(_p2_rows(driver,a))==(1 if mode=='precommand' else 2)
        assert len(_p2_rows(driver,a,'done'))==(1 if mode in ('loss','precommand') else 2)
        assert not _p2_rows(driver,b) and not bundle['document']['collections']
        if mode=='loss': assert _p2_rows(driver,a)[1]['supervisor'] in reaped
        assert batch._remote_poisoned() and batch._REMOTE_LATCH.value==1
        _t2c_fresh_rejected(make,trace)
    assert [n for n,_ in launches]==(names if mode in ('normal','ordinary') else names[:1])
    assert not trap.exists()


def test_transport_t2c_downstream_staged_no_start(fixture,monkeypatch,transport_t2c_isolated):
    """Actual O2 shared invoke/typed no-start path, no extra source blobs."""
    import subprocess
    make,_,trace,trap,_=fixture
    ctx,names=make(count=1,forks=1,flags=selected_flags(bridge.PACKAGES))
    name=names[0]; root=trace.parent
    driver=_p2_register(monkeypatch,ctx,trace,ol=True,stage_seconds=2.5)
    registry=bridge._producer_adapters()
    def prepare(binding):
        assert type(binding) is bridge._OpenSSLStageBinding and binding.target_id==name
        def launch(begin):
            op=batch._ACTIVE_OPERATION.get()
            assert op.stage is binding and op.host.lease.strict_pending(name)
            begin()
            # The unchanged stage receipt grammar includes an independently
            # confirmed Popen no-start. No O1 module/command is launched.
            absent=root/'never-created-fixed-test-executable'
            assert not absent.exists()
            with pytest.raises(FileNotFoundError):
                subprocess.Popen([str(absent)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,start_new_session=True)
            (root/f'o2-no-start-{binding.ordinal}').write_text(str(os.getpid()))
            return batch._StageOperationCompletion(op,bridge._StageCompletion(binding,b'',b'',None,False,True))
        return launch
    registry[bridge.OPENSSL]=bridge._OpenSSLStageAdapter(prepare)
    def connect(n):
        stage=batch._ACTIVE_OPERATION.get().stage
        tag='initial' if stage is None else type(stage).__name__+'-'+str(stage.ordinal)
        return _t2c_local_receipt(batch,root,n+'-connect-'+tag,'pass')
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(driver):
        rc,m,bundle=checked(ctx)
    # Both requested package slots failed to start. The unchanged terminal
    # grammar is NO_VALID_RESULT even though earlier Platform data survives.
    assert rc==6 and m['reason_code']=='NO_VALID_RESULT' and m['hosts'][0]['host_state']=='ERROR',m
    assert m['hosts'][0]['platform']['state']=='COLLECTED'
    assert len(m['hosts'][0]['platform']['collection_ids'])==10
    requested=next(r for r in m['hosts'][0]['collectors'] if r['collector_id']==bridge.PACKAGES)
    assert requested['state']=='ERROR' and requested['reason_code']=='COLLECTION_ERROR'
    assert len(_p2_rows(driver,name,'done'))==3
    assert len(launches)==1 and sorted(p.name for p in root.glob('o2-no-start-*'))==['o2-no-start-0','o2-no-start-1']
    assert all(int(p.read_text())==launches[0][1] for p in root.glob('o2-no-start-*'))
    assert len(bundle['document']['collections'])==17 and not batch._remote_poisoned() and not trap.exists()


def test_transport_t2c_staged_peer_stop(fixture,monkeypatch,transport_t2c_isolated):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=2,flags=selected_flags(bridge.PACKAGES))
    a,b,c=names; root=trace.parent
    def corrupt(when,binding,completion):
        if when=='completion' and binding.target_id==a and binding.ordinal==1:
            group=root/f'{b}-1-group.json'; _p2_wait(group)
            assert batch._scope.group_exists(json.loads(group.read_bytes())['pgid'])
            return completion._replace(clean=False)
        return completion
    driver=_p2_register(monkeypatch,ctx,trace,ol=True,stage_seconds=4.,
                         modes={(b,1):'hang'},fault=corrupt)
    def connect(n):
        stage=batch._ACTIVE_OPERATION.get().stage
        tag='initial' if stage is None else str(stage.ordinal)
        return _t2c_local_receipt(batch,root,n+'-connect-'+tag,'pass')
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    launches=_observe_native_queue(monkeypatch)
    with _p2_owned_supervisors(driver) as reaped:
        rc,m,bundle=checked(ctx)
    assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',m
    assert [h['host_state'] for h in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert [n for n,_ in launches]==[a,b] and not _p2_rows(driver,c)
    assert len(_p2_rows(driver,b))==2 and len(_p2_rows(driver,b,'done'))==1
    assert _p2_rows(driver,b)[1]['supervisor'] in reaped
    assert batch._REMOTE_LATCH.value==1 and not bundle['document']['collections'] and not trap.exists()


def test_transport_t2c_preserve_earlier_handoff(fixture,monkeypatch,transport_t2c_isolated):
    make,_,trace,trap,_=fixture
    ctx,names=make(count=3,forks=1,flags=selected_flags(bridge.PACKAGES))
    a,b,c=names; root=trace.parent
    register(monkeypatch,trace,p=0)
    def connect(n):
        r=_t2c_local_receipt(batch,root,n+'-connect','pass')
        return None if n==b else r
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    launches=_observe_native_queue(monkeypatch)
    rc,m,bundle=checked(ctx)
    assert rc==5 and m['run_state']=='PARTIAL' and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',m
    assert [h['host_state'] for h in m['hosts']]==['COMPLETE','ERROR','NOT_ATTEMPTED']
    assert [n for n,_ in launches]==[a,b] and set(bundle['companions'])=={a}
    assert len(bundle['document']['collections'])==17 and batch._REMOTE_LATCH.value==1 and not trap.exists()


def test_transport_t2c_fix_staged_connection_value(fixture, monkeypatch, transport_t2c_isolated):
    from ansible.executor.process.worker import WorkerProcess
    make, _, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1, flags=selected_flags(bridge.PACKAGES))
    a,b = names; root = trace.parent; parent = os.getpid()
    driver = _p2_register(monkeypatch, ctx, trace, ol=True, stage_seconds=2.5)
    launches = _observe_native_queue(monkeypatch)
    track = batch._WorkerWave.track
    def tracked(self, name, worker, task_uuid, end):
        assert isinstance(worker, WorkerProcess) and worker.pid != parent
        return track(self, name, worker, task_uuid, end)
    monkeypatch.setattr(batch._WorkerWave, 'track', tracked)
    close = batch._TransportOperation.close
    def observed(op):
        if op.kind == 2 and op.stage is not None and op.stage.ordinal == 1:
            (root/'fix-stage-close').write_text(json.dumps([
                os.getpid(), op.completed, op.host.lease.strict_pending(op.host.name)]))
        close(op)
    monkeypatch.setattr(batch._TransportOperation, 'close', observed)
    def connect(name):
        stage = batch._ACTIVE_OPERATION.get().stage
        tag = 'initial' if stage is None else str(stage.ordinal)
        receipt = _t2c_local_receipt(batch, root, name+'-connect-'+tag, 'pass')
        if name == a and tag == '1':
            assert receipt.result.reason_code == 'COMMAND_OK' and receipt.result.cleanup_confirmed is True
            return receipt._replace(value={'unexpected': True})
        return receipt
    monkeypatch.setattr(batch, '_restricted_connection', connect)
    with _p2_owned_supervisors(driver):
        rc,m,bundle = checked(ctx)
    assert rc == 6 and m['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED',m
    assert [h['host_state'] for h in m['hosts']] == ['ERROR','NOT_ATTEMPTED']
    assert [n for n,_ in launches] == [a] and launches[0][1] != parent
    assert json.loads((root/'fix-stage-close').read_text()) == [launches[0][1], False, True]
    assert len(_p2_rows(driver,a)) == len(_p2_rows(driver,a,'done')) == 1
    assert not _p2_rows(driver,b) and not (root/(a+'-connect-2-supervisor.json')).exists()
    assert not bundle['document']['collections'] and not bundle['companions'] and not bundle['handoff_metrics']
    assert batch._REMOTE_LATCH.value == 1 and batch._remote_poisoned()
    monkeypatch.setattr(batch, '_effective_ssh_proof', lambda *a,**k: pytest.fail('fresh proof started'))
    _t2c_fresh_rejected(make,trace)
    assert len(launches)==1 and not trap.exists()


def test_transport_t2c_fix_same_wave_normalize_poison(fixture, monkeypatch, transport_t2c_isolated):
    """Actual two-worker race: B latches its bad receipt while A normalizes."""
    from ansible.executor.process.worker import WorkerProcess
    make, _, trace, trap, _ = fixture
    ctx,names = make(count=3, forks=2, flags=selected_flags(bridge.PACKAGES))
    a,b,c=names; root=trace.parent; parent=os.getpid()
    ready, normalizing, poisoned = (root/k for k in ('fix-b-ready','fix-a-normalizing','fix-b-poisoned'))
    register(monkeypatch,trace,p=0)
    launches=_observe_native_queue(monkeypatch)
    tracked={}; ledgers=[]; observed=[]
    track=batch._WorkerWave.track
    def tracked_worker(self,name,worker,task_uuid,end):
        assert isinstance(worker,WorkerProcess) and worker.pid != parent
        tracked[name]=worker.pid
        return track(self,name,worker,task_uuid,end)
    monkeypatch.setattr(batch._WorkerWave,'track',tracked_worker)
    init=batch._ProducerLedger.__init__
    def capture(self,*args,**kwargs):
        init(self,*args,**kwargs); ledgers.append(self)
    monkeypatch.setattr(batch._ProducerLedger,'__init__',capture)
    collect=batch._ProducerSession.collect
    def collect_sync(self,name,flags,registry):
        receipt=collect(self,name,flags,registry)
        if name==a:
            _p2_wait(ready,8)
        return receipt
    monkeypatch.setattr(batch._ProducerSession,'collect',collect_sync)
    def connect(name):
        assert os.getpid()!=parent
        receipt=_t2c_local_receipt(batch,root,name+'-connect','pass')
        if name==b:
            ready_tmp=ready.with_suffix('.tmp')
            ready_tmp.write_text(str(os.getpid()));ready_tmp.replace(ready)
            _p2_wait(normalizing,8)
            # Already invalid under H's generic grammar: isolate FIX-2 from
            # FIX-1's newly rejected connection-specific envelope.
            return receipt._replace(clean=False)
        return receipt
    monkeypatch.setattr(batch,'_restricted_connection',connect)
    close=batch._TransportOperation.close
    def close_sync(op):
        close(op)
        if op.kind==2 and op.host.name==b:
            # This marker comes only from the actual child after its own
            # strict close, not a parent-side latch injection.
            marker=poisoned.with_suffix('.tmp')
            marker.write_text(json.dumps([os.getpid(),op.completed,
                op.host.lease.strict_pending(b),batch._REMOTE_LATCH.value]))
            marker.replace(poisoned)
    monkeypatch.setattr(batch._TransportOperation,'close',close_sync)
    normalize=bridge.normalize_handoff
    def normalize_sync(envelope,run_id,name,*args,**kwargs):
        projection=normalize(envelope,run_id,name,*args,**kwargs)
        if name==a:
            assert os.getpid()==parent and set(tracked)=={a,b}
            assert int(ready.read_text())==tracked[b]
            assert projection.document['collections'] and projection.outcomes[bridge.PLATFORM]['collection_ids']
            assert not batch._remote_poisoned()
            normalizing.write_text(str(parent))
            _p2_wait(poisoned,8)
            assert json.loads(poisoned.read_text())==[tracked[b],False,True,1]
            assert batch._REMOTE_LATCH.value==1 and batch._remote_poisoned()
            observed.append(name)
        return projection
    monkeypatch.setattr(bridge,'normalize_handoff',normalize_sync)
    accept=batch._ProducerLedger.accept
    def acceptance(self,message):
        try:
            return accept(self,message)
        finally:
            if message['target_id']==a:
                assert a not in self.projections and a not in self.rows and a not in self.metrics
                assert not self.ids and not self.wires and self.wire_total==0
    monkeypatch.setattr(batch._ProducerLedger,'accept',acceptance)
    rc,m,bundle=checked(ctx)
    assert observed==[a] and len(ledgers)==1
    ledger=ledgers[0]
    assert not ledger.ids and not ledger.projections and not ledger.metrics and not ledger.wires and ledger.wire_total==0
    assert rc==6 and m['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',m
    assert [h['host_state'] for h in m['hosts']]==['ERROR','ERROR','NOT_ATTEMPTED']
    assert all(not o['collection_ids'] for h in m['hosts'] for o in [h['platform'],*h['collectors']])
    assert [n for n,_ in launches]==[a,b] and tracked==dict(launches)
    assert not bundle['document']['collections'] and not bundle['document']['evidence']
    assert not bundle['companions'] and not bundle['handoff_metrics']
    assert not (root/(b+'-'+bridge.PLATFORM+'-supervisor.json')).exists()
    assert not (root/(c+'-connect-supervisor.json')).exists() and not trap.exists()
    _t2c_fresh_rejected(make,trace)
    assert len(launches)==2


@pytest.mark.parametrize('fault',['remote','deadline','none'])
def test_transport_t2c_fix_retain_wire_rollback(monkeypatch, transport_t2c_isolated, fault):
    """Real Handoff and V2 ledger, retain_wire branch only, not Store I/O."""
    from types import SimpleNamespace
    a,b='first.example.invalid','second.example.invalid'
    flags=selected_flags(bridge.PACKAGES)
    ctx=SimpleNamespace(_targets=(a,b),_decisions={n:{'requested_flags':flags} for n in (a,b)})
    session=batch._ProducerSession(RULES)
    session.run_id,session.started_at,session.retain_wire=RUN,TIME,True
    session.handoff=bridge.Handoff(RUN,(a,b))
    monkeypatch.setattr(batch,'_SNAPSHOT_POISONED',False)
    monkeypatch.setattr(batch,'_SNAPSHOT_LATCH',None)
    batch._prepare_snapshot_latch();batch._prepare_remote_latch()
    injected=[]
    class Ledger(batch._ProducerLedger):
        def __setattr__(self,key,value):
            super().__setattr__(key,value)
            if key=='rows' and b in value and not injected:
                # All tentative containers (including wire_total) were
                # assigned. The final shared deny/deadline check must undo.
                assert b in self.projections and b in self.metrics and b in self.wires
                assert self.wire_total==sum(map(len,self.wires.values()))
                injected.append(True)
                if fault=='remote': batch._latch_remote_cleanup()
                elif fault=='deadline': self._accept_end=time.monotonic()-1
    ledger=Ledger(ctx,session,{n:bridge.requested(flags) for n in (a,b)})
    def incoming(n):
        task='task-'+n;ledger.start(n,task)
        value=envelope(p=0,flags=flags,target=n)
        return dict(target_id=n,task_uuid=task,row=session.handoff.write(n,value))
    attrs=('ids','projections','metrics','wires','wire_total','rows')
    try:
        with batch._deadline(8):
            ledger.accept(incoming(a))
            before={k:getattr(ledger,k) for k in attrs}
            assert set(ledger.projections)=={a} and ledger.wire_total==len(ledger.wires[a])>0
            msg=incoming(b)
            if fault=='none':
                ledger.accept(msg)
                assert set(ledger.projections)==set(ledger.metrics)==set(ledger.wires)==set(ledger.rows)=={a,b}
                assert ledger.wire_total==sum(map(len,ledger.wires.values())) and ledger.stop is None
            else:
                with pytest.raises(batch.Denied) as exc:
                    ledger.accept(msg)
                reason='REMOTE_CLEANUP_UNCONFIRMED' if fault=='remote' else 'CONTROLLER_TIMEOUT'
                assert exc.value.reason==ledger.stop==reason
                assert all(getattr(ledger,k) is before[k] for k in attrs)
                assert b not in ledger.projections and b not in ledger.metrics and b not in ledger.wires and b not in ledger.rows
                assert ledger.wire_total==len(ledger.wires[a])
                assert ledger.finish()[0]['host_state']=='COMPLETE' and ledger.finish()[1]['host_state']=='ERROR'
        assert injected==[True]
    finally:
        assert session.handoff.close()
