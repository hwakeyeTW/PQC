"""C4b-2: explicit verified V3 CBOM bytes, actual offline Store fixtures."""
from copy import deepcopy
from concurrent.futures import ProcessPoolExecutor
import multiprocessing
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import urllib.request

import pytest

import test_cbom_ssh_keys as keys
import test_portal_v3_projections as fixtures
import test_run_store_v3_native as native
import test_run_store_v2_certificate as c1
import test_cbom_generation as old
from tools import (cbom_generation as g, cbom_ssh_keys as sk, cbom_validation as validator,
                   portal_indexes as crypto, portal_asset_indexes as assets,
                   run_store as store, run_store_v3 as v3, scan_collectors as bridge)

SCOPE = 'V3_CERTIFICATE_STANDALONE_KEY'
BASIS = 'VERIFIED_SSH_STANDALONE_KEY'


@pytest.fixture
def root(tmp_path):
    p = tmp_path / 'reports'; p.mkdir(mode=0o700); return p


def raw(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def disk(root):
    result = {}
    for p in root.rglob('*'):
        s = p.stat()
        if p.is_file():
            with p.open('rb') as f:
                result[str(p.relative_to(root))] = (s.st_mode, s.st_uid, s.st_gid, s.st_ino,
                    s.st_size, s.st_mtime_ns, hashlib.file_digest(f, 'sha256').hexdigest())
        else:
            result[str(p.relative_to(root))] = (s.st_mode, s.st_uid, s.st_gid, s.st_ino)
    return result


def both(i, rows):
    k, c = keys.item(i, rows, partial=True, config=True), fixtures.cert_item(i)
    snaps = {}
    for item in (k, c):
        wire = bridge.read_wire(item[3][v3.HANDOFF])
        snaps.update({r['producer_id']: r['snapshot'] for r in wire['records']})
    flags = {f: k[0][f] or c[0][f] for f in bridge.FLAGS}
    return native.replay((i, snaps, flags))


def positive_pair(s, pub, hid):
    pair = g.build_cbom_v3_bytes(s, pub.manifest['run_id'], hid)
    b, p = map(json.loads, pair)
    assert (raw(b), raw(p)) == pair
    assert validator.validate_cbom_bytes(pair[0]) == validator.ValidationResult()
    assert p['bom_sha256'] == digest(pair[0]) and p['evidence_sha256'] == digest(pub.artifacts['evidence.json'])
    assert p['version'] == 1 and p['host_id'] == hid and p['run_id'] == pub.manifest['run_id']
    assert p['source_kind'] == pub.manifest['source']['source_kind'] == 'SYNTHETIC'
    assert p['coverage']['certificate_key_scope'] == SCOPE
    assert {'name': 'pqc:b1:scope', 'value': SCOPE} in b['metadata']['component']['properties']
    assert p['coverage']['cff_sha256'] == (digest(pub.artifacts['cff_projection.json'])
                                           if 'cff_projection.json' in pub.artifacts else None)
    assert p['coverage']['recovery'] is pub.manifest['recovery']
    rows = {r['evidence_id']: r for r in pub.document['evidence'] if r['host_id'] == hid}
    aa = {r['asset_id']: r for r in pub.document['assets'] if r['host_id'] == hid}
    cc = {r['collection_id']: r for r in pub.document['collections'] if r['host_id'] == hid}
    claims = {r['claim_id']: r for r in (pub.assessed or pub.document)['claims'] if r['subject']['host_id'] == hid}
    assert set(p['observations']) == set(rows) and set(p['claims']) == set(claims)
    for n in p['nodes'].values():
        assert n['host_id'] == hid
        assert set(n['evidence_ids']) <= rows.keys() and set(n['asset_ids']) <= aa.keys()
        assert set(n['collection_ids']) == {rows[e]['collection_id'] for e in n['evidence_ids']}
        assert set(n['claim_ids']) <= claims.keys()
    for edge in p['relationships']:
        assert edge['from'] in p['nodes'] and edge['to'] in p['nodes'] and edge['evidence_id'] in rows
    proof = sk._project_verified_v3_keys(pub, hid)
    assert p['coverage']['standalone_key_coverage'] == {
        'attempt_status': proof.attempt_status, 'collection_state': proof.collection_state,
        'projected_asset_ids': sorted(k.asset_id for k in proof.keys),
        'omissions': sorted([{'reason': o.reason, 'evidence_ids': list(o.evidence_ids),
                             'collection_ids': list(o.collection_ids), 'asset_ids': list(o.asset_ids)}
                            for o in proof.omissions], key=g._serial)}
    for o in proof.omissions:
        assert {'reason': 'STANDALONE_PUBLIC_KEY_' + o.reason, 'evidence_ids': list(o.evidence_ids),
                'asset_ids': list(o.asset_ids), 'portal_group_id': None} in p['omitted']
    by_ref = {c['bom-ref']: c for c in b['components']}
    standalone = {ref: n for ref, n in p['nodes'].items() if n.get('identity_basis') == BASIS}
    assert len(standalone) == len(proof.keys)
    for k in proof.keys:
        ref = g._id('cbom', [proof.run_id, hid, 'standalone-public-key', k.asset_id]); n = standalone[ref]
        assert n['kind'] == 'PUBLIC_KEY' and n['asset_ids'] == [k.asset_id]
        assert n['collection_ids'] == list(k.collection_ids) and n['evidence_ids'] == list(k.evidence_ids)
        assert n['key_type'] == k.key_type and n['key_fingerprint_sha256'] == k.fingerprint_sha256
        assert n['size_state'] == 'RECORDED' and n['algorithm_state'] == 'UNKNOWN' and n['algorithm_evidence_ids'] == []
        c = by_ref[ref]; assert c['name'] == ref and c['type'] == 'cryptographic-asset'
        assert c['cryptoProperties'] == {'assetType': 'related-crypto-material',
                                       'relatedCryptoMaterialProperties': {'type': 'public-key', 'size': k.bits}}
        assert {'name': 'pqc:b1:identity_basis', 'value': BASIS} in c['properties']
        assert not any(ref in (e['from'], e['to']) for e in p['relationships'])
        assert not any(ref == d['ref'] or ref in d['dependsOn'] for d in b['dependencies'])
        for cid in n['claim_ids']:
            assert claims[cid]['subject'].get('asset_id') == k.asset_id or (
                claims[cid]['subject'].get('asset_id') is None and set(claims[cid]['evidence_ids']) & set(k.evidence_ids))
        assert any(o['reason'] == 'STANDALONE_PUBLIC_KEY_ALGORITHM_UNKNOWN' and o['asset_ids'] == [k.asset_id]
                   for o in p['omitted'])
    text = b''.join(pair)
    for forbidden in (b'source_ref', b'config_evidence_ids', b'ssh-fixture-unknown', keys.FP_UNKNOWN.encode(),
                      b'fixture-00.example.invalid', b'CN=Fixture issuer', b'private_key'):
        assert forbidden not in text
    if proof.collection_state is not None:
        for r in keys.key_record(pub, hid)['observations']:
            assert r['row']['source_ref'].encode() not in text
    return pair, b, p, standalone


def test_v3_actual_multihost_keys_certificate_and_no_writes(root, monkeypatch):
    first = both(0, [keys.key(2), keys.key(1), keys.key(3, keys.FP2, 'ssh-rsa', 3072),
                     keys.key(4, keys.FP_UNKNOWN, 'ssh-fixture-unknown', None, 'UNKNOWN_TYPE')])
    second = keys.item(1)
    pub = fixtures.publish(root, [first, second], monkeypatch)
    before, saved = disk(root), deepcopy(pub)
    def deny(*args, **kwargs):
        pytest.fail('transport or subprocess attempted')
    with monkeypatch.context() as trap:
        trap.setattr(socket, 'socket', deny); trap.setattr(urllib.request, 'urlopen', deny)
        trap.setattr(subprocess, 'Popen', deny)
        with store.RunStore(root) as s:
            a, b, p, ka = positive_pair(s, pub, keys.hid(first))
            _, _, _, kb = positive_pair(s, pub, keys.hid(second))
            assert g.build_cbom_v3_bytes(s, native.RID, keys.hid(first)) == a
            with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
                g.build_cbom_bytes(s, native.RID, keys.hid(first), include_certificates=True)
    assert len(ka) == 2 and len(kb) == 1 and not set(ka) & set(kb)
    assert {n['key_fingerprint_sha256'] for n in ka.values()} == {keys.FP, keys.FP2}
    certs = {ref: n for ref, n in p['nodes'].items() if n['kind'] == 'CERTIFICATE'}
    bound = {ref: n for ref, n in p['nodes'].items() if n.get('identity_basis') == 'CERTIFICATE_BOUND_SUBJECT_KEY'}
    assert certs and bound and not set(bound) & set(ka)
    for ref, n in bound.items():
        assert n['certificate_ref'] in certs and n['key_fingerprint_sha256'] is None
        assert n['algorithm_state'] == 'VERIFIED_ALGORITHM'
        edges = [e for e in p['relationships'] if e['from'] == ref and e['kind'] == 'PUBLIC_KEY_ALGORITHM']
        assert edges and {e['evidence_id'] for e in edges} == set(n['algorithm_evidence_ids'])
        assert all(p['nodes'][e['to']]['primitive'] == 'PUBLIC_KEY' for e in edges)
    assert any(e['kind'] == 'CERTIFICATE_SIGNATURE_ALGORITHM' and p['nodes'][e['to']]['primitive'] == 'SIGNATURE'
               for e in p['relationships'])
    assert pub == saved and disk(root) == before


def test_v3_actual_run_isolation(root, monkeypatch):
    first = keys.item(); a = fixtures.publish(root, [first], monkeypatch)
    with store.RunStore(root) as s: _, _, _, ka = positive_pair(s, a, keys.hid(first))
    monkeypatch.setattr(native, 'RID', 'c4b2-other-synthetic-run')
    second = keys.item(); b = fixtures.publish(root, [second], monkeypatch)
    with store.RunStore(root) as s: _, _, _, kb = positive_pair(s, b, keys.hid(second))
    assert set(ka).isdisjoint(kb)
    assert next(iter(ka.values()))['asset_ids'] != next(iter(kb.values()))['asset_ids']


def test_v3_actual_disabled_unknown_cleanup_and_no_handoff(root, monkeypatch):
    flags, row, doc, details, projection = deepcopy(keys.item(0))
    row.update(host_state='ERROR', reason_code='CONTROLLER_CLEANUP_UNCONFIRMED')
    bad = (flags, row, native.fragment(row, projection.document), details, projection)
    items = [bad, native.blank(1, 'disabled'), keys._blank_keys(2, 'connection'),
             keys._blank_keys(3, 'worker'), keys.item(4, unavailable=True, policy=True), keys.item(5, [])]
    pub = fixtures.publish(root, items, monkeypatch)
    expected = ['HOST_NOT_USABLE', 'KEYS_DISABLED', 'HOST_NOT_USABLE', 'HOST_NOT_USABLE',
                'KEY_COLLECTION_UNAVAILABLE', 'NO_KEYS_OBSERVED']
    with store.RunStore(root) as s:
        for item, reason in zip(items, expected):
            _, _, p, k = positive_pair(s, pub, keys.hid(item)); assert not k
            assert reason in {o['reason'] for o in p['coverage']['standalone_key_coverage']['omissions']}


def test_v3_actual_recovery_committed_unknown_never(root, monkeypatch):
    items = [keys.item(i) for i in range(3)]
    with store.RunStore(root) as s:
        with native.start(s, items, monkeypatch) as w:
            for item in items[:2]: w.dispatch_intent(keys.hid(item))
            monkeypatch.setattr(v3, '_clock', lambda: native.f.FIN)
            _, row, doc, ds, _ = items[0]; w.record_host(doc, attempted=True, terminal=row, details=ds)
        cp = next((root / native.RID / 'checkpoints').glob('*.json')); saved = cp.read_bytes()
        monkeypatch.setattr(v3, '_clock', lambda: native.RECOVER)
        pub = s.recover_v3(native.RID)
        assert pub == s.open_v3(native.RID) and pub.assessed is None
        before = disk(root)
        outputs = [positive_pair(s, pub, keys.hid(i)) for i in items]
        assert len(outputs[0][3]) == 1 and not outputs[1][3] and not outputs[2][3]
        for out, state in zip(outputs, ['ATTEMPTED', 'UNKNOWN', 'NOT_ATTEMPTED']):
            cov = out[2]['coverage']; assert cov['standalone_key_coverage']['attempt_status'] == state
            assert cov['cff_state'] == 'NOT_AVAILABLE' and not cov['assessment_saved']
        assert cp.read_bytes() == saved and disk(root) == before


def test_v3_actual_pair_and_membership_limits(root, monkeypatch):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch); hid = keys.hid(item)
    with store.RunStore(root) as s:
        pair, _, _, _ = positive_pair(s, pub, hid)
    batch = g._prepare_v3_cbom_batch(pub); size = sum(map(len, pair)); before = deepcopy(pub)
    assert g._build_v3_cbom_projection_bytes(pub, hid, batch=batch, limit=size) == pair
    for limit in (size - 1, 0, g.MAX_BYTES + 1):
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SIZE_LIMIT$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch, limit=limit)
    with pytest.raises(g.CBOMGenerationError, match='^CBOM_INPUT_TYPE$'):
        g._build_v3_cbom_projection_bytes(pub, hid, batch=batch, limit=True)
    pr = g._V3Projection(pub, hid, include_certificates=True, batch=batch); pr.finish()
    with monkeypatch.context() as cap:
        cap.setattr(g, 'MAX_MEMBERSHIPS', pr.cost)
        assert g._build_v3_cbom_projection_bytes(pub, hid, batch=batch) == pair
        cap.setattr(g, 'MAX_MEMBERSHIPS', pr.cost - 1)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_MEMBERSHIP_LIMIT$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    with monkeypatch.context() as cap:
        cap.setattr(g, '_MAX_BATCH_MEMBERSHIPS', batch.cost - 1)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_MEMBERSHIP_LIMIT$'):
            g._prepare_v3_cbom_batch(pub)
    with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        g._build_v3_cbom_projection_bytes(deepcopy(pub), hid, batch=batch)
    assert pub == before


def test_v3_actual_foreign_inputs_and_tamper(root, monkeypatch):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch); hid = keys.hid(item)
    class FakeStore(store.RunStore):
        def open_v3(self, *args): pytest.fail('subclass used as trust witness')
    with store.RunStore(root) as s, FakeStore(root) as fake:
        for val in ('some-path', pub, pub._asdict(), fake):
            with pytest.raises(g.CBOMGenerationError, match='^CBOM_INPUT_TYPE$'):
                g.build_cbom_v3_bytes(val, native.RID, hid)
        for rid, h in (('../bad', hid), (native.RID, 'not-host')):
            with pytest.raises(g.CBOMGenerationError, match='^CBOM_INPUT_TYPE$'):
                g.build_cbom_v3_bytes(s, rid, h)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_HOST_NOT_FOUND$'):
            g.build_cbom_v3_bytes(s, native.RID, 'h-' + '0' * 64)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
            g.build_cbom_v3_bytes(s, 'missing-run', hid)
        path = f'details/{hid}/{keys.SLOT}.json'
        (root / native.RID / path).write_bytes(pub.artifacts[path] + b' ')
        with monkeypatch.context() as trap:
            def forbidden(*a, **kw): pytest.fail('invalid Store entered projection')
            trap.setattr(g, '_prepare_v3_cbom_batch', forbidden)
            with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
                g.build_cbom_v3_bytes(s, native.RID, hid)


def test_v3_actual_old_store_rejected(root):
    pub = c1._c2_open(root, ('complete',), assessed=True)
    hid = pub.manifest['expected_host_ids'][0]
    with store.RunStore(root) as s:
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
            g.build_cbom_v3_bytes(s, c1.RID, hid)
        assert g.build_cbom_bytes(s, c1.RID, hid, include_certificates=True)


def test_v3_actual_schema_missing_not_success(root, tmp_path, monkeypatch):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch)
    path = tmp_path / 'missing-schemas'; path.mkdir(mode=0o700)
    with store.RunStore(root) as s:
        positive_pair(s, pub, keys.hid(item))
        monkeypatch.setattr(validator, '_SCHEMA_DIR', path)
        with pytest.raises(g.CBOMGenerationError) as err:
            g.build_cbom_v3_bytes(s, native.RID, keys.hid(item))
        assert err.value.code == 'SCHEMA_UNAVAILABLE'


@pytest.mark.parametrize('projector,code', [(crypto, 'CRYPTO_INDEX_SIZE_LIMIT'),
                                           (assets, 'ASSET_INDEX_SIZE_LIMIT')])
def test_v3_actual_derived_limits_are_not_source_errors(root, monkeypatch, projector, code):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch)
    before = disk(root)
    # Actual derived serializers, not a simulated exception or an input cap.
    monkeypatch.setattr(projector, '_MAX_JSON', 64)
    with store.RunStore(root) as s, pytest.raises(g.CBOMGenerationError, match='^' + code + '$'):
        g.build_cbom_v3_bytes(s, native.RID, keys.hid(item))
    assert disk(root) == before


@pytest.mark.parametrize('defect', ['foreign-host', 'foreign-asset', 'missing-evidence', 'unknown-type'])
def test_v3_actual_inconsistent_key_proof_is_not_promoted(root, monkeypatch, defect):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch)
    hid = keys.hid(item); before = disk(root)
    original = sk._project_verified_v3_keys
    def inconsistent(published, host_id):
        proof = original(published, host_id); k = proof.keys[0]
        updates = {'foreign-host': {'host_id': 'h-' + '0' * 64},
                   'foreign-asset': {'asset_id': 'a-' + '0' * 64},
                   'missing-evidence': {'evidence_ids': ()},
                   'unknown-type': {'key_type': 'ssh-fixture-unknown'}}
        return proof._replace(keys=(k._replace(**updates[defect]),))
    monkeypatch.setattr(sk, '_project_verified_v3_keys', inconsistent)
    with store.RunStore(root) as s, pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        g.build_cbom_v3_bytes(s, native.RID, hid)
    assert disk(root) == before


def test_v3_actual_reference_validator_rejects_dangling_ref(root, monkeypatch):
    item = keys.item(); pub = fixtures.publish(root, [item], monkeypatch); hid = keys.hid(item)
    before = disk(root); original = g._V3Projection.finish
    # Negative-only injection after the actual projection; the original
    # pinned schema and reference validator must still execute and reject.
    def bad_finish(self):
        b, p = original(self)
        b['dependencies'].append({'ref': hid, 'dependsOn': ['missing-fixture-bom-ref']})
        return b, p
    monkeypatch.setattr(g._V3Projection, 'finish', bad_finish)
    with store.RunStore(root) as s, pytest.raises(g.CBOMGenerationError) as err:
        g.build_cbom_v3_bytes(s, native.RID, hid)
    assert err.value.code == 'REFERENCE_DANGLING'
    assert disk(root) == before


def test_v3_actual_raw_over_32(root, monkeypatch):
    # Test-only verified archive restoration path, never a product API.
    saved_root = os.environ.get('PQC_C4B2_ACTUAL_FIXTURE_ROOT')
    if saved_root:
        root = Path(saved_root)
        receipt = json.loads((root.parent / 'fixture_manifest.json').read_text())
        rid = receipt['run_id']
    else:
        # No supplied fixture: one bounded original expanded actual Store
        # construction, never a fabricated PublishedRun or reduced input cap.
        snap = native.expanded_snapshots()
        with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context('fork')) as pool:
            items = list(pool.map(native.replay, [(i, snap, native.f.ALL) for i in range(20, 30)]))
        with store.RunStore(root) as s, native.start(s, items, monkeypatch) as w:
            native.record(w, items, monkeypatch); native.publish(w, items)
        rid = native.RID
    run = root / rid
    before = disk(root); marker = (run / 'run_manifest.json').read_bytes()
    if saved_root:
        assert digest(marker) == receipt['manifest_sha256']
    manifest = json.loads(marker); hid = manifest['expected_host_ids'][0]
    entries = {e['path']: e for e in manifest['artifacts']}
    assert len(manifest['expected_host_ids']) == 10 and len(entries) == 66
    assert entries['evidence.json']['size'] > 32 * 1024 * 1024
    if saved_root:
        assert entries['evidence.json']['size'] == 34368447
        assert entries['assessed_evidence.json']['size'] == 55500145
        assert sum(e['size'] for e in entries.values()) == 186149282
        assert entries['evidence.json']['sha256'] == 'c7a2b5e46443b08235ea6cd8d7255a3271a42014afa60874e3e88e510fe19beb'
    calls = []; original_open = store.RunStore.open_v3; original_serial = crypto._bounded_bytes
    def open_actual(s, run_id):
        pub = original_open(s, run_id)
        assert pub.manifest == manifest and len(pub.artifacts) == 66
        assert all(len(pub.artifacts[p]) == e['size'] and digest(pub.artifacts[p]) == e['sha256'] for p, e in entries.items())
        calls.append('actual-open-v3'); return pub
    def serial_actual(value, *args, **kwargs):
        calls.append('crypto-derived-serializer'); return original_serial(value, *args, **kwargs)
    monkeypatch.setattr(store.RunStore, 'open_v3', open_actual)
    monkeypatch.setattr(crypto, '_bounded_bytes', serial_actual)
    with store.RunStore(root) as s:
        with pytest.raises(g.CBOMGenerationError, match='^CRYPTO_INDEX_SIZE_LIMIT$'):
            g.build_cbom_v3_bytes(s, rid, hid)
    assert calls == ['actual-open-v3', 'crypto-derived-serializer']
    assert disk(root) == before
    print('C4B2_LARGE_DERIVED_REJECTION', json.dumps(dict(hosts=10, artifacts=66,
        raw=entries['evidence.json']['size'], assessed=entries['assessed_evidence.json']['size'],
        cff=entries['cff_projection.json']['size'], core=sum(e['size'] for e in entries.values()),
        marker_sha256=digest(marker), stage=calls[-1], code='CRYPTO_INDEX_SIZE_LIMIT')), flush=True)
