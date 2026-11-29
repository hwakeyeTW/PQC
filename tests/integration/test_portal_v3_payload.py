"""Actual private V3 Store -> C4b-3a bounded payload, not a publication."""
from collections import Counter
from copy import deepcopy
import builtins
import csv
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import urllib.request

import pytest

import test_cbom_v3_generation as f
import test_cbom_ssh_keys as keys
import test_portal_v3_projections as fixtures
import test_run_store_v3_native as native
from tools import (assessment, cbom_generation as g, cbom_ssh_keys as sk, cbom_validation as validator,
                   export_summary as summary, portal_asset_indexes as assets, portal_generation_c as ca,
                   portal_indexes as crypto, run_store as store, run_store_v3 as v3)


@pytest.fixture
def root(tmp_path):
    p = tmp_path / 'reports'; p.mkdir(mode=0o700); return p


def combined():
    return [f.both(0, [keys.key(2), keys.key(1), keys.key(3, keys.FP2, 'ssh-rsa', 3072),
                      keys.key(4, keys.FP_UNKNOWN, 'ssh-fixture-unknown', None, 'UNKNOWN_TYPE')]),
            f.both(1, [keys.key(1)])]


@pytest.fixture
def actual(root, monkeypatch):
    return fixtures.publish(root, combined(), monkeypatch)


def check_shape(pub, payload):
    rid, ids = pub.manifest['run_id'], pub.manifest['expected_host_ids']
    expected = set(ca._HTML + ca._JSON + ca._CSV) | {hid + suffix for hid in ids
                    for suffix in ('.cbom.json', '.cbom.provenance.json')}
    assert payload.run_id == rid and list(payload.files) == sorted(expected)
    assert len(payload.files) == 9 + 2 * len(ids)
    assert all(type(raw) is bytes and raw for raw in payload.files.values())
    assert payload.entries == tuple(dict(name=n, size=len(raw), sha256=f.digest(raw))
                                    for n, raw in payload.files.items())
    for name in expected:
        if name.endswith('.json'):
            assert f.raw(json.loads(payload.files[name])) == payload.files[name]
        if name.endswith('.csv'):
            raw = payload.files[name]
            assert raw.startswith(b'\xef\xbb\xbf') and raw.endswith(b'\r\n') and b'\x00' not in raw
            records = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
            assert all(len(row) == len(records[0]) for row in records)
            columns = {'summary.csv': summary._SUMMARY_COLUMNS, 'algorithms.csv': summary._ALGORITHM_COLUMNS,
                       'certificates.csv': summary._CERTIFICATE_COLUMNS}
            assert tuple(records[0]) == columns[name] and all(row[0] == rid for row in records[1:])
    return ids


def check_pairs(root, pub, payload):
    ids = check_shape(pub, payload)
    with store.RunStore(root) as s:
        for hid in ids:
            pair = tuple(payload.files[hid + suffix] for suffix in ('.cbom.json', '.cbom.provenance.json'))
            # The original public single-host entry independently opens and
            # verifies the actual same Store and its official schema/ref graph.
            expected, bom, prov, standalone = f.positive_pair(s, pub, hid)
            assert pair == expected
            assert prov['coverage']['host_state'] == next(h['host_state'] for h in pub.manifest['hosts']
                                                          if h['host_id'] == hid)
    return ids


def test_v3_payload_actual_same_snapshot_and_reuse(root, actual, monkeypatch):
    pub = actual; before, saved = f.disk(root), deepcopy(pub)
    counts, captured = Counter(), {}
    def deny(*args, **kwargs):
        pytest.fail('assembly attempted a forbidden operation')
    def instrument(mod, name, *, snapshot=False, retain=False):
        orig = getattr(mod, name)
        def call(*args, **kwargs):
            counts[name] += 1
            if snapshot:
                assert args[0] is pub
            result = orig(*args, **kwargs)
            if retain:
                captured[name] = result
            return result
        return call
    with monkeypatch.context() as p:
        for mod, name, snapshot, retain in (
                (crypto, '_project_crypto_indexes', True, False),
                (crypto, '_project_v3_crypto_indexes', True, True),
                (assets, '_project_v3_asset_indexes', True, True),
                (summary, '_project_v3_scan_summary', True, True),
                (g, '_prepare_v3_cbom_batch', True, True),
                (g, '_verified_taxonomy', True, False),
                (sk, '_project_verified_v3_keys', True, False),
                (g, '_build_v3_cbom_projection_bytes', True, False),
                (validator, 'validate_cbom_bytes', False, False),
                (validator, '_reference_integrity', False, False),
                (validator, '_pinned_documents', False, False),
                (ca, '_assemble_v3_buffers', True, True)):
            p.setattr(mod, name, instrument(mod, name, snapshot=snapshot, retain=retain))
        for mod, name in ((store.RunStore, 'open'), (store.RunStore, 'open_v3'),
                          (store.RunStore, '_open_v3'), (store.RunStore, 'recover_v3'),
                          (assessment, 'evaluate_document'), (assessment, '_evaluate_v3_raw'),
                          (assessment, '_evaluate_v3_assessed'), (crypto, 'project_crypto_indexes'),
                          (assets, 'project_asset_indexes'), (socket, 'socket'),
                          (subprocess, 'Popen'), (urllib.request, 'urlopen'),
                          (Path, 'write_bytes'), (Path, 'write_text')):
            p.setattr(mod, name, deny)
        old_open = os.open
        def readonly(path, flags, *args, **kwargs):
            assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
            return old_open(path, flags, *args, **kwargs)
        p.setattr(os, 'open', readonly)
        for mod in (builtins, io):
            original = mod.open
            def no_write(*args, _orig=original, **kwargs):
                mode = args[1] if len(args) > 1 else kwargs.get('mode', 'r')
                assert not any(c in mode for c in 'wax+')
                return _orig(*args, **kwargs)
            p.setattr(mod, 'open', no_write)
        payload = ca._assemble_v3_payload(pub)
    ids = check_shape(pub, payload); h = len(ids)
    assert counts == {'_project_crypto_indexes': 2, '_project_v3_crypto_indexes': 1,
        '_project_v3_asset_indexes': 1, '_project_v3_scan_summary': 1, '_prepare_v3_cbom_batch': 1,
        '_verified_taxonomy': 1, '_project_verified_v3_keys': h, '_build_v3_cbom_projection_bytes': h,
        'validate_cbom_bytes': h, '_reference_integrity': h, '_pinned_documents': h, '_assemble_v3_buffers': 1}
    state = captured['_assemble_v3_buffers']; batch = captured['_prepare_v3_cbom_batch']
    assert state.published is batch.published is pub and state.batch is batch
    assert batch.crypto_projection is captured['_project_v3_crypto_indexes']
    assert batch.asset_projection is captured['_project_v3_asset_indexes']
    assert state.summary is captured['_project_v3_scan_summary']
    assert payload.files == state.buffers.files
    fixtures.assert_refs(pub, (batch.crypto_projection, batch.asset_projection, state.summary))
    assert pub == saved and f.disk(root) == before
    original = fixtures.projections(pub)
    assert (batch.crypto_projection, batch.asset_projection, state.summary) == tuple(original)
    assert json.loads(payload.files['asset_indexes.json']) == original[1]
    assert json.loads(payload.files['scan_summary.json']) == original[2]
    assert payload.files['certificates.csv'] == summary._render_certificate_projection(original[1], payload.run_id)
    for n, b in assets._render_asset_projection(original[1], portal_v5=True)[1].items():
        assert payload.files[n] == b
    _, pages, exports = summary._render_summary_projection(original[2], portal_v5=True)
    assert all(payload.files[n] == b for n, b in {**pages, **exports}.items())
    check_pairs(root, pub, payload)
    downloads, pairs = state.downloads
    assert tuple(d['name'] for d in downloads) == tuple(sorted(ca._DOWNLOADS))
    assert set(pairs) == set(ids)
    for d in (*downloads, *(x for pair in pairs.values() for x in pair)):
        assert set(d) == {'name', 'size', 'sha256', 'run_id', 'host_id'}
        assert d == ca._download_entry(d['name'], payload.files[d['name']], payload.run_id, d['host_id'])
    assert all(d['host_id'] is None for d in downloads)
    for hid, pair in pairs.items():
        assert [d['name'] for d in pair] == [hid + '.cbom.json', hid + '.cbom.provenance.json']
        assert all(d['host_id'] == hid for d in pair)
    by_host = {hid: json.loads(payload.files[hid + '.cbom.provenance.json']) for hid in ids}
    standalone = [{ref: n for ref, n in p['nodes'].items() if n.get('identity_basis') == f.BASIS}
                  for p in by_host.values()]
    assert sorted(map(len, standalone)) == [1, 2] and not set(standalone[0]) & set(standalone[1])
    certs = [{n['certificate_fingerprint_sha256'] for n in p['nodes'].values() if n['kind'] == 'CERTIFICATE'}
             for p in by_host.values()]
    assert certs[0] & certs[1]
    assert all('algorithmRef' not in material['relatedCryptoMaterialProperties']
        for hid in ids for c in json.loads(payload.files[hid + '.cbom.json'])['components']
        if c['bom-ref'] in set().union(*(set(x) for x in standalone))
        for material in (c['cryptoProperties'],))
    assert ca._assemble_v3_payload(pub) == payload and pub == saved and f.disk(root) == before
    print('actual V3 payload', h, len(payload.files), state.buffers.total, state.buffers.html,
          state.buffers.csv, state.buffers.cbom, f.digest(payload.files['scan_summary.json']))


@pytest.mark.parametrize('kind', ['mixed', 'disabled', 'recovery'])
def test_v3_payload_actual_noncomplete(root, monkeypatch, kind):
    if kind == 'mixed':
        flags, row, doc, ds, projection = deepcopy(keys.item(0))
        row.update(host_state='ERROR', reason_code='CONTROLLER_CLEANUP_UNCONFIRMED')
        bad = (flags, row, native.fragment(row, projection.document), ds, projection)
        items = [bad, native.blank(1, 'disabled'), keys._blank_keys(2, 'connection'),
                 keys._blank_keys(3, 'worker'), keys.item(4, unavailable=True, policy=True), keys.item(5, [])]
        expected = ['HOST_NOT_USABLE', 'KEYS_DISABLED', 'HOST_NOT_USABLE', 'HOST_NOT_USABLE',
                    'KEY_COLLECTION_UNAVAILABLE', 'NO_KEYS_OBSERVED']
        pub = fixtures.publish(root, items, monkeypatch)
    elif kind == 'disabled':
        items = [native.blank(i, 'disabled') for i in range(2)]
        expected = ['KEYS_DISABLED'] * 2
        pub = fixtures.publish(root, items, monkeypatch)
    else:
        items = [keys.item(i) for i in range(3)]
        with store.RunStore(root) as s:
            with native.start(s, items, monkeypatch) as writer:
                for item in items[:2]: writer.dispatch_intent(keys.hid(item))
                monkeypatch.setattr(v3, '_clock', lambda: native.f.FIN)
                _, row, doc, ds, _ = items[0]
                writer.record_host(doc, attempted=True, terminal=row, details=ds)
            monkeypatch.setattr(v3, '_clock', lambda: native.RECOVER)
            pub = s.recover_v3(native.RID)
            assert pub == s.open_v3(native.RID) and pub.assessed is None
        expected = [None, 'OUTCOME_UNKNOWN', 'NOT_ATTEMPTED']
    before, saved = f.disk(root), deepcopy(pub)
    payload = ca._assemble_v3_payload(pub)
    check_pairs(root, pub, payload)
    projected = json.loads(payload.files['scan_summary.json'])
    assert projected['expected_host_ids'] == pub.manifest['expected_host_ids']
    assert projected['missing_artifacts'] == pub.manifest['missing_artifacts']
    for item, reason in zip(items, expected):
        hid = keys.hid(item)
        p = json.loads(payload.files[hid + '.cbom.provenance.json'])
        cov = p['coverage']; key_cov = cov['standalone_key_coverage']
        if reason is not None:
            assert reason in {o['reason'] for o in key_cov['omissions']} and not key_cov['projected_asset_ids']
        else:
            assert len(key_cov['projected_asset_ids']) == 1
        assert cov['assessment_saved'] is (kind != 'recovery')
        assert cov['cff_state'] == ('NOT_AVAILABLE' if kind == 'recovery' else 'VERIFIED_SAVED_PAIR')
    if kind == 'recovery':
        assert projected['claims'] is projected['findings'] is None
        assert [projected['hosts'][keys.hid(i)]['attempt_status'] for i in items] == [
            'ATTEMPTED', 'UNKNOWN', 'NOT_ATTEMPTED']
    assert pub == saved and f.disk(root) == before
    print('actual noncomplete V3 payload', kind, len(pub.manifest['expected_host_ids']),
          len(payload.files), sum(map(len, payload.files.values())))


@pytest.mark.parametrize('fault', ['scope', 'cff', 'evidence', 'host', 'coverage', 'foreign-node',
                                   'algorithm-ref', 'noncanonical', 'duplicate-json', 'stale-bom', 'swapped'])
def test_v3_payload_reject_completed_pair(root, actual, monkeypatch, fault):
    pub = actual; before = f.disk(root); original = g._build_v3_cbom_projection_bytes
    ids = pub.manifest['expected_host_ids']
    def changed(published, hid, *, batch, limit):
        pair = original(published, hid, batch=batch, limit=limit)
        if hid != ids[0]: return pair
        bom, prov = map(json.loads, pair)
        if fault == 'scope':
            next(p for p in bom['metadata']['component']['properties'] if p['name'] == 'pqc:b1:scope')['value'] = 'B2_CERTIFICATE_KEY'
        elif fault == 'cff': prov['coverage']['cff_sha256'] = '0' * 64
        elif fault == 'evidence': prov['evidence_sha256'] = '0' * 64
        elif fault == 'host': prov['host_id'] = ids[1]
        elif fault == 'coverage': prov['coverage']['standalone_key_coverage']['attempt_status'] = 'UNKNOWN'
        elif fault == 'foreign-node':
            next(iter(prov['nodes'].values()))['asset_ids'] = [next(iter(batch.local[ids[1]]['assets']))]
        elif fault == 'algorithm-ref':
            ref = next(ref for ref, n in prov['nodes'].items() if n.get('identity_basis') == f.BASIS)
            next(c for c in bom['components'] if c['bom-ref'] == ref)['cryptoProperties']['relatedCryptoMaterialProperties']['algorithmRef'] = hid
        if fault == 'noncanonical':
            raw, side = pair[0], pair[1] + b'\n'
        elif fault == 'duplicate-json':
            raw, side = pair[0], b'{"version":1,' + pair[1][1:]
        elif fault == 'swapped':
            raw, side = pair[1], pair[0]
        else:
            raw = f.raw(bom)
            if fault != 'stale-bom': prov['bom_sha256'] = f.digest(raw)
            else: prov['bom_sha256'] = '0' * 64
            side = f.raw(prov)
        # Test-only defeat of the private exact-byte binding to exercise the
        # second semantic/canonical check, not a production trust mechanism.
        batch.completed_pairs[hid] = tuple((len(b), f.digest(b)) for b in (raw, side))
        return raw, side
    monkeypatch.setattr(g, '_build_v3_cbom_projection_bytes', changed)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
        ca._assemble_v3_payload(pub)
    assert f.disk(root) == before


@pytest.mark.parametrize('fault', ['missing', 'foreign-name', 'swapped-host', 'stale-sidecar'])
def test_v3_payload_reject_fixed_files_and_binding(root, actual, monkeypatch, fault):
    before = f.disk(root); original = ca._v3_download_metadata
    ids = actual.manifest['expected_host_ids']
    def changed(pub, files, batch):
        files = files.copy(); name = ids[0] + '.cbom.provenance.json'
        if fault == 'missing': del files[name]
        elif fault == 'foreign-name': files['foreign.cbom.json'] = files[name]
        elif fault == 'swapped-host':
            for suffix in ('.cbom.json', '.cbom.provenance.json'):
                a,b = ids[0]+suffix, ids[1]+suffix; files[a],files[b] = files[b],files[a]
        else: files[name] += b' '
        return original(pub, files, batch)
    monkeypatch.setattr(ca, '_v3_download_metadata', changed)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


def test_v3_payload_reject_source_and_unretained_batch(root, actual, monkeypatch):
    before = f.disk(root)
    batch = g._prepare_v3_cbom_batch(actual)
    assert not hasattr(batch, 'crypto_projection') and not hasattr(batch, 'asset_projection')
    with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        summary._project_v3_scan_summary(actual, batch=batch)
    with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        g._prepare_v3_cbom_batch(actual, retain_projections=1)
    retained = g._prepare_v3_cbom_batch(actual, retain_projections=True)
    with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        summary._project_v3_scan_summary(deepcopy(actual), batch=retained)
    for fault in ('scope', 'missing', 'foreign', 'wrong-source'):
        bad = deepcopy(actual)
        if fault == 'scope': bad.manifest['capacity_profile'] = 'UNKNOWN'
        elif fault == 'missing': del bad.artifacts['cff_projection.json']
        elif fault == 'foreign': bad.manifest['expected_host_ids'][0] = 'h-' + 'f' * 64
        else: bad.manifest['source']['source_kind'] = 'LEGACY_IMPORT'
        with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
            ca._assemble_v3_payload(bad)
    for bad in ({}, None, actual.manifest):
        with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
            ca._assemble_v3_payload(bad)
    assert f.disk(root) == before


def test_v3_payload_actual_missing_schema(root, actual, monkeypatch, tmp_path):
    before = f.disk(root)
    monkeypatch.setattr(validator, '_SCHEMA_DIR', tmp_path / 'missing-official-schemas')
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


@pytest.mark.parametrize('cap', ['_MAX_HTML', '_MAX_HTML_TOTAL', '_MAX_JSON', '_MAX_CSV',
                                 '_MAX_CSV_TOTAL', '_MAX_CBOM_PAIR', '_MAX_CBOM_TOTAL', '_MAX_BUNDLE'])
def test_v3_payload_exact_remaining_limits(root, actual, monkeypatch, cap):
    before = f.disk(root); expected = ca._assemble_v3_payload(actual); files = expected.files
    html = [len(files[n]) for n in ca._HTML]; js = [len(files[n]) for n in ca._JSON]
    csv_sizes = [len(files[n]) for n in ca._CSV]
    pairs = [sum(len(files[hid+s]) for s in ('.cbom.json', '.cbom.provenance.json'))
             for hid in actual.manifest['expected_host_ids']]
    exact = {'_MAX_HTML': max(html), '_MAX_HTML_TOTAL': sum(html), '_MAX_JSON': max(js),
             '_MAX_CSV': max(csv_sizes), '_MAX_CSV_TOTAL': sum(csv_sizes),
             '_MAX_CBOM_PAIR': max(pairs), '_MAX_CBOM_TOTAL': sum(pairs),
             '_MAX_BUNDLE': sum(map(len, files.values()))}[cap]
    # Actual serializers and fixed payload; smaller test-only caps are not
    # a claim to have materialized each production maximum.
    monkeypatch.setattr(ca, cap, exact)
    assert ca._assemble_v3_payload(actual) == expected
    monkeypatch.setattr(ca, cap, exact - 1)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


@pytest.mark.parametrize('module,code', [(crypto, 'CRYPTO_INDEX_SIZE_LIMIT'),
                                       (assets, 'ASSET_INDEX_SIZE_LIMIT'),
                                       (summary, 'SUMMARY_SIZE_LIMIT')])
def test_v3_payload_actual_derived_serializer_limit(root, actual, monkeypatch, module, code):
    before = f.disk(root); monkeypatch.setattr(module, '_MAX_JSON', 64)
    with pytest.raises((store.StoreError, g.CBOMGenerationError), match='^' + code + '$'):
        ca._assemble_v3_work(actual)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


def test_v3_payload_retained_batch_membership_limit(root, actual, monkeypatch):
    before = f.disk(root); state = ca._assemble_v3_buffers(actual)
    exact = state.batch.cost
    monkeypatch.setattr(g, '_MAX_BATCH_MEMBERSHIPS', exact)
    assert ca._assemble_v3_payload(actual).files == state.buffers.files
    monkeypatch.setattr(g, '_MAX_BATCH_MEMBERSHIPS', exact-1)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


def test_v3_payload_actual_reference_validator_failure(root, actual, monkeypatch):
    before = f.disk(root)
    original = g._V3Projection.finish
    def bad_finish(self):
        bom, provenance = original(self)
        bom['dependencies'].append({'ref': self.hid, 'dependsOn': ['missing-fixture-bom-ref']})
        return bom, provenance
    monkeypatch.setattr(g._V3Projection, 'finish', bad_finish)
    with pytest.raises(g.CBOMGenerationError, match='^REFERENCE_DANGLING$'):
        ca._assemble_v3_work(actual)
    with pytest.raises(store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
        ca._assemble_v3_payload(actual)
    assert f.disk(root) == before


def test_v3_bounded_csv_preserves_formula_and_unicode_safety():
    # Serializer boundary only: synthetic hostile text, not a forged Store.
    columns = ('run_id', 'state', 'count')
    rows = [{'state': v, 'count': i} for i, v in enumerate((
        '=1+1', '\ufeff\t=1+1', '\uff20example', '\u4e2d\u6587,"quoted"', '\nline'))]
    raw = summary._csv_bytes('synthetic-fixture', columns, rows)
    assert summary._csv_bytes('synthetic-fixture', columns, rows, limit=len(raw)) == raw
    parsed = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    assert parsed[1][1] == "'=1+1" and parsed[2][1] == "'\\ufeff\\u0009=1+1"
    assert parsed[3][1] == "'\uff20example" and parsed[4][1] == '\u4e2d\u6587,"quoted"'
    assert parsed[5][1] == "'\\u000aline"
    with pytest.raises(store.StoreError, match='^SUMMARY_SIZE_LIMIT$'):
        summary._csv_bytes('synthetic-fixture', columns, rows, limit=len(raw)-1)
