"""C4b-1: actual private V3 Store -> read-only projections; no remote worker."""
import builtins
from copy import deepcopy
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess

import pytest

import test_run_store_v3_native as native
import test_run_store_v2_certificate as c1
from tools import (assessment, cert_assets, evidence, export_summary as summary,
                   portal_asset_indexes as asset, portal_indexes as crypto,
                   run_store as store, run_store_v3 as v3, scan_collectors as bridge)

f = native.f
PROJECTORS = (crypto._project_v3_crypto_indexes, asset._project_v3_asset_indexes,
              summary._project_v3_scan_summary)
SERIALIZERS = (crypto._bounded_bytes, asset._bounded_bytes, summary._json_bytes)
OLD_PROJECTORS = (crypto.project_crypto_indexes, asset.project_asset_indexes,
                  summary.project_scan_summary)
DERIVED_ERRORS = ('CRYPTO_INDEX_SIZE_LIMIT', 'ASSET_INDEX_SIZE_LIMIT', 'SUMMARY_SIZE_LIMIT')


def cert_item(i, partial=False, all_slots=False):
    flags = f.ALL if all_slots else {k: k == bridge.CERT_FLAG for k in bridge.FLAGS}
    snap = f._snapshots() if all_slots else {bridge.PLATFORM: f._platform_snapshot()}
    snap[bridge.CERT] = dict(system_python_available=True, roots=c1.cert_snapshot(partial))
    return native.replay((i, snap, flags))


@pytest.fixture
def root(tmp_path):
    p = tmp_path / 'reports'
    p.mkdir(mode=0o700)
    return p


def publish(root, items, monkeypatch):
    with store.RunStore(root) as s:
        with native.start(s, items, monkeypatch) as w:
            native.record(w, items, monkeypatch)
            result = native.publish(w, items)
        opened = s.open_v3(native.RID)
        assert opened == result
    return opened


def disk_snapshot(root):
    return {str(p.relative_to(root)): (p.stat().st_mode, p.stat().st_ino,
            p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in root.rglob('*') if p.is_file()}


def projections(pub):
    values = [fn(pub) for fn in PROJECTORS]
    for value in values:
        assert value['projection_version'] == 1
        assert value['assessed'] is (pub.assessed is not None)
    assert values[0]['run_id'] == values[1]['run_id'] == values[2]['run']['run_id'] == pub.manifest['run_id']
    return values


def assert_refs(pub, values):
    ci, ai, si = values
    raw = pub.document
    er = {r['evidence_id']: r for r in raw['evidence']}
    ar = {r['asset_id']: r for r in raw['assets']}
    cr = {r['collection_id']: r for r in raw['collections']}
    claims = {} if pub.assessed is None else {r['claim_id']: r for r in pub.assessed['claims']}
    ids = pub.manifest['expected_host_ids']
    assert si['expected_host_ids'] == ids and set(si['hosts']) == set(ids)
    assert set(si['collections']) == set(cr) and set(si['assets']) == set(ar) and set(si['evidence']) == set(er)
    assert (si['claims'] is None if pub.assessed is None else set(si['claims']) == set(claims))
    for result in values:
        for eid, row in result['evidence'].items():
            assert row['host_id'] == er[eid]['host_id'] and row['collection_id'] == er[eid]['collection_id']
            assert row['asset_id'] == er[eid]['asset_id']
        for aid, row in result['assets'].items():
            assert row['host_id'] == ar[aid]['host_id']
    for index in ('algorithms', 'libraries'):
        for group in ci[index]['groups']:
            assert group['counts'] == {k: len(group[k]) for k in ('host_ids', 'asset_ids', 'evidence_ids', 'claim_ids')}
            assert {er[eid]['host_id'] for eid in group['evidence_ids']} <= set(group['host_ids'])
            for data in group['levels'].values():
                for refs in data['observations'].values():
                    assert set(refs) <= set(group['evidence_ids'])
                for refs in data['claims'].values():
                    assert set(refs) <= set(group['claim_ids'])
    actual = {g['id']: g for g in ci['algorithms']['groups']}
    assert {g['id'] for g in si['algorithms']} == set(actual)
    for g in si['algorithms']:
        assert all(g[k] == actual[g['id']][k] for k in ('host_ids', 'asset_ids', 'evidence_ids', 'claim_ids'))
    for index in ('certificates', 'services'):
        for g in ai[index]['groups']:
            for link in g['algorithm_links']:
                assert set(link['evidence_ids']) == set(g['evidence_ids']) & set(actual[link['group_id']]['evidence_ids'])
    rows = {(r['kind'], r['host_id'], r['slot']): r for r in pub.manifest['artifacts']}
    assert len(si['artifacts']) == len(rows)
    for r in si['artifacts']:
        entry = rows[(r['kind'], r['host_id'], r['slot'])]
        assert all(r[k] == entry[k] for k in r)
    assert si['missing_artifacts'] == pub.manifest['missing_artifacts'] and si['unresolved_artifact_refs'] == []
    assert len(si['collector_rows']) == len(ids) * len(store.COLLECTORS)
    for r in si['collector_rows']:
        assert r['requested'] is pub.manifest['flags'][r['host_id']][r['collector_id']]
        if r['collection_ids'] is not None:
            assert all(cr[cid]['host_id'] == r['host_id'] for cid in r['collection_ids'])
    for r in ai['coverage']:
        assert r['requested'] is pub.manifest['flags'][r['host_id']][r['slot']]
        assert all(cr[cid]['host_id'] == r['host_id'] for cid in r['collection_ids'])


def assert_cert_roles(pub, ai):
    rows = {r['evidence_id']: r for r in pub.document['evidence']}
    assert ai['occurrences'] and len(ai['certificates']['verified_occurrence_ids']) == len(ai['occurrences'])
    for occurrence in ai['occurrences'].values():
        assert occurrence['detail_state'] == 'VERIFIED_COMPANION'
        refs = occurrence['role_evidence_ids']
        assert set(refs) == {'certificate', 'public-key', 'signature'}
        assert sorted(refs.values()) == occurrence['evidence_ids']
        for role, eid in refs.items():
            row = rows[eid]
            assert (row['host_id'], row['asset_id'], row['collection_id']) == (
                occurrence['host_id'], occurrence['asset_id'], occurrence['collection_id'])
            assert row['raw_sha256'] == occurrence['detail_sha256']
            assert row['observation_key'].endswith('-' + role)
        assert rows[refs['certificate']]['algorithm'] is None
        assert rows[refs['public-key']]['algorithm']['primitive'] == 'PUBLIC_KEY'
        assert rows[refs['signature']]['algorithm']['primitive'] == 'SIGNATURE'
    # Same certificate across two hosts is a verified group, never an
    # occurrence or a claim owned by the other host.
    for group in ai['certificates']['groups']:
        assert group['verified_occurrence_count'] == len(group['verified_occurrence_ids'])


def test_c4b1_actual_normal_multihost(root, monkeypatch):
    items = [cert_item(0, all_slots=True), cert_item(1, partial=True), native.blank(2, 'disabled'),
             native.blank(3, 'connection'), native.blank(4, 'worker')]
    pub = publish(root, items, monkeypatch)
    before, snapshot = disk_snapshot(root), deepcopy(pub)
    # All six typed slots are present on the first host, others remain
    # missing/disabled. No public V3 rendering or Store fallback.
    first = items[0][2]['hosts'][0]['host_id']
    assert {e['slot'] for e in pub.manifest['artifacts'] if e['host_id'] == first} == set(v3.SLOTS)
    for fn in OLD_PROJECTORS:
        with pytest.raises(store.StoreError):
            fn(pub)
    def forbidden(*args, **kwargs):
        raise AssertionError('projection performed I/O or replay')
    with monkeypatch.context() as mp:
        for module, name in ((builtins, 'open'), (os, 'open'), (Path, 'open'),
                             (socket, 'socket'), (subprocess, 'Popen'),
                             (store.RunStore, 'open_v3'), (assessment, '_evaluate_v3_raw'),
                             (bridge, 'normalize_handoff')):
            mp.setattr(module, name, forbidden)
        values = projections(pub)
    ci, ai, si = values
    assert_refs(pub, values)
    assert_cert_roles(pub, ai)
    assert any(len(g['host_ids']) == 2 for g in ai['certificates']['groups'])
    assert any(o['certificate_metadata']['not_after'] is None for o in ai['occurrences'].values())
    coverage = {(r['host_id'], r['slot']): r for r in ai['coverage']}
    assert coverage[first, 'sshd']['detail_slot_state'] == 'VERIFIED_COMPANION'
    for i, state in ((2, 'NOT_REQUIRED'), (3, 'REQUIRED_DETAIL_MISSING'), (4, 'REQUIRED_DETAIL_MISSING')):
        hid = items[i][2]['hosts'][0]['host_id']
        assert coverage[hid, 'system_certs']['detail_slot_state'] == state
    for fn, value in zip(SERIALIZERS, values):
        raw = fn(value)
        assert b'PRIVATE KEY' not in raw and b'"source_ref"' not in raw and b'"snapshot"' not in raw
    assert pub == snapshot and disk_snapshot(root) == before


def test_c4b1_actual_recovery(root, monkeypatch):
    items = [cert_item(0), native.blank(1, 'connection'), native.blank(2, 'connection')]
    with store.RunStore(root) as s:
        with native.start(s, items, monkeypatch) as w:
            for x in items[:2]:
                w.dispatch_intent(x[2]['hosts'][0]['host_id'])
            monkeypatch.setattr(v3, '_clock', lambda: f.FIN)
            _, row, doc, details, _ = items[0]
            w.record_host(doc, attempted=True, terminal=row, details=details)
        cp = next((root / native.RID / 'checkpoints').glob('*.json'))
        original = cp.read_bytes()
        monkeypatch.setattr(v3, '_clock', lambda: native.RECOVER)
        result = s.recover_v3(native.RID)
        pub = s.open_v3(native.RID)
        assert pub == result and cp.read_bytes() == original
    before, snapshot = disk_snapshot(root), deepcopy(pub)
    values = projections(pub)
    ci, ai, si = values
    assert_refs(pub, values)
    assert_cert_roles(pub, ai)
    assert not ci['assessed'] and si['claims'] is None and si['findings'] is None
    assert {x['attempt_status'] for x in si['hosts'].values()} == {'ATTEMPTED', 'UNKNOWN', 'NOT_ATTEMPTED'}
    assert {r['path'] for r in si['missing_artifacts']} >= {'assessed_evidence.json', 'assessment_rules.json',
                                                            'cff_projection.json', 'batch_manifest.json'}
    for h in pub.manifest['hosts']:
        if h['terminal'] is None:
            rr = [r for r in si['collector_rows'] if r['host_id'] == h['host_id']]
            assert all(not r['terminal_present'] and r['collection_ids'] is None for r in rr)
            assert all(r['detail_slot_state'] == 'REQUIRED_DETAIL_MISSING' for r in ai['coverage']
                       if r['host_id'] == h['host_id'] and r['slot'] == 'system_certs')
    assert pub == snapshot and disk_snapshot(root) == before


@pytest.fixture
def actual_cert(root, monkeypatch):
    return publish(root, [cert_item(0)], monkeypatch)


@pytest.mark.parametrize('defect', ['contract', 'capacity', 'source', 'foreign-host', 'slot', 'size', 'hash',
                                   'refs', 'missing', 'terminal', 'document', 'assessment'])
def test_c4b1_snapshot_consistency(actual_cert, defect):
    # Negative mutations are NOT positive authentication controls. They begin
    # at a real verified snapshot; a caller-built tuple is never trusted.
    pub = deepcopy(actual_cert)
    m = pub.manifest
    entry = next(e for e in m['artifacts'] if e['slot'] == 'certificate-assets-v1')
    if defect == 'contract': m['batch_contract'] = 'B04_PRODUCER_V2'
    elif defect == 'capacity': m['capacity_profile'] = 'unsupported'
    elif defect == 'source': m['source']['origin_ref'] = 'foreign'
    elif defect == 'foreign-host': entry['host_id'] = 'h-' + '0'*64
    elif defect == 'slot': entry['slot'] = 'certificate-inventory'
    elif defect == 'size': entry['size'] += 1
    elif defect == 'hash': entry['sha256'] = '0'*64
    elif defect == 'refs': entry['evidence_ids'] = []
    elif defect == 'missing': m['missing_artifacts'] = [{'path': entry['path'], 'reason_code': 'REQUIRED_DETAIL_MISSING'}]
    elif defect == 'terminal': m['hosts'][0]['terminal']['target_id'] = 'foreign.example.invalid'
    elif defect == 'document': pub.document['evidence'][0]['observation_key'] = 'foreign'
    else: pub.assessed['claims'][0]['reason_code'] = 'FOREIGN'
    for fn in PROJECTORS:
        with pytest.raises(store.StoreError, match='INVALID_V3_PROJECTION_PUBLICATION'):
            fn(pub)


def test_c4b1_typed_role_recheck(actual_cert):
    pub = deepcopy(actual_cert)
    entry = next(e for e in pub.manifest['artifacts'] if e['slot'] == 'certificate-assets-v1')
    value = json.loads(pub.artifacts[entry['path']])
    value['occurrences'][0]['evidence_ids'] = []
    raw = v3._detail_bytes(entry['slot'], value)
    pub.artifacts[entry['path']] = raw
    entry.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(store.StoreError, match='INVALID_ASSET_INDEX_COMPANION'):
        asset._project_v3_asset_indexes(pub)


def test_c4b1_disk_tamper_rejected_before_projection(root, actual_cert):
    entry = next(e for e in actual_cert.manifest['artifacts'] if e['slot'] == 'certificate-assets-v1')
    path = root / native.RID / entry['path']
    path.write_bytes(path.read_bytes() + b' ')
    with store.RunStore(root) as s:
        with pytest.raises(store.StoreError):
            s.open_v3(native.RID)


@pytest.mark.parametrize('index', range(3))
def test_c4b1_derived_json_exact_plus_one(actual_cert, monkeypatch, index):
    fn, serialize = PROJECTORS[index], SERIALIZERS[index]
    module = (crypto, asset, summary)[index]
    expected = serialize(fn(actual_cert))
    monkeypatch.setattr(module, '_MAX_JSON', len(expected))
    assert serialize(fn(actual_cert)) == expected
    monkeypatch.setattr(module, '_MAX_JSON', len(expected)-1)
    with pytest.raises(store.StoreError, match=DERIVED_ERRORS[index]):
        fn(actual_cert)
    # Original input bytes and actual Store remain valid; derived cap is
    # independent and never relaxes the old JSON output budget.
    assert crypto._v3_projection_context(actual_cert).published is actual_cert


def test_c4b1_membership_budget_exact_plus_one(actual_cert, monkeypatch):
    context = crypto._v3_projection_context(actual_cert)
    assert crypto._V3_MAX_MEMBERSHIPS == (256 * 1024 * 1024) // 66
    p = crypto._Projection(actual_cert, v3_context=context)
    p.charge(crypto._V3_MAX_MEMBERSHIPS)
    with pytest.raises(store.StoreError, match=DERIVED_ERRORS[0]): p.charge()
    for cls, error in ((asset._Budget, DERIVED_ERRORS[1]), (summary._Budget, DERIVED_ERRORS[2])):
        budget = cls(v3_mode=True)
        budget.charge(crypto._V3_MAX_MEMBERSHIPS)
        with pytest.raises(store.StoreError, match=error): budget.charge()
    # Actual private projection at its observed construction charge.
    p = crypto._Projection(actual_cert, v3_context=context)
    result = p.finish()
    monkeypatch.setattr(crypto, '_V3_MAX_MEMBERSHIPS', p.cost)
    assert crypto._project_v3_crypto_indexes(actual_cert) == result
    monkeypatch.setattr(crypto, '_V3_MAX_MEMBERSHIPS', p.cost-1)
    with pytest.raises(store.StoreError, match=DERIVED_ERRORS[0]):
        crypto._project_v3_crypto_indexes(actual_cert)


def test_c4b1_actual_raw_over_32(root, monkeypatch):
    # The original legal expanded R2-S ten-host fixture. No giant arbitrary
    # strings, fabricated PublishedRun, old cap override or mocked Store.
    snap = native.expanded_snapshots()
    with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context('fork')) as pool:
        items = list(pool.map(native.replay, [(i, snap, f.ALL) for i in range(20, 30)]))
    assert len({x[1]['target_id'] for x in items}) == 10
    with store.RunStore(root) as s:
        with native.start(s, items, monkeypatch) as w:
            native.record(w, items, monkeypatch)
            result = native.publish(w, items)
        assert 32*v3.MIB < len(result.artifacts['evidence.json']) <= v3.RAW_BYTES
        del result, items, snap
        pub = s.open_v3(native.RID)
        assert 32*v3.MIB < len(pub.artifacts['evidence.json']) <= v3.RAW_BYTES
        assert 0 < len(pub.artifacts['assessed_evidence.json']) <= v3.ASSESSED_BYTES
        print('C4B1_ACTUAL_INPUT', json.dumps(dict(raw=len(pub.artifacts['evidence.json']),
              assessed=len(pub.artifacts['assessed_evidence.json']), core=sum(map(len,pub.artifacts.values())),
              raw_sha256=hashlib.sha256(pub.artifacts['evidence.json']).hexdigest(),
              hosts=len(pub.manifest['expected_host_ids']))), flush=True)
        assert crypto._v3_projection_context(pub).published is pub
        before = hashlib.sha256((root/native.RID/'run_manifest.json').read_bytes()).hexdigest()
        # Source admission and output serialization are separate. A real
        # derived cap may be reached: prove the serializer/charge stage,
        # never accept a source validation or old input-size failure.
        for fn, serialize in zip(PROJECTORS, SERIALIZERS):
            phases = []
            with monkeypatch.context() as mp:
                for cls in (crypto._Projection, asset._Budget, summary._Budget):
                    actual = cls.charge
                    def tracked_charge(*args, _actual=actual, _cls=cls, **kwargs):
                        try:
                            return _actual(*args, **kwargs)
                        except store.StoreError:
                            phases.append(_cls.__module__ + ':derived-membership')
                            raise
                    mp.setattr(cls, 'charge', tracked_charge)
                for module, name in ((crypto, '_bounded_bytes'), (asset, '_bounded_bytes'), (summary, '_json_bytes')):
                    actual = getattr(module, name)
                    def tracked(*args, _actual=actual, _module=module, **kwargs):
                        phases.append(_module.__name__ + ':derived-json')
                        return _actual(*args, **kwargs)
                    mp.setattr(module, name, tracked)
                try:
                    value = fn(pub)
                except store.StoreError as exc:
                    assert exc.code in DERIVED_ERRORS and phases, (exc.code, phases)
                    print('C4B1_DERIVED_LIMIT', fn.__name__, exc.code, phases, flush=True)
                else:
                    raw = serialize(value)
                    assert 0 < len(raw) <= evidence.MAX_BYTES
                    print('C4B1_DERIVED_OK', fn.__name__, len(raw), hashlib.sha256(raw).hexdigest(), flush=True)
                    del value, raw
        assert hashlib.sha256((root/native.RID/'run_manifest.json').read_bytes()).hexdigest() == before
        # Store was successfully opened; public reader still refuses V3.
        with pytest.raises(store.StoreError): s.open(native.RID)
