"""C-A internal payload assembler. No publication or new public trust boundary.

Call only within a trusted, pinned Store.open chain, with its unmodified
PublishedRun. A NamedTuple's type is not verification; this module does not
accept public paths, raw reports, fabricated authority or open overrides.
"""
import hashlib
import json
from typing import NamedTuple

from tools import cbom_generation, cbom_validation, export_summary, portal_asset_indexes
from tools import portal_indexes, render_portal, run_store

_MAX_HTML = 16 * 1024 * 1024
_MAX_HTML_TOTAL = 128 * 1024 * 1024
_MAX_JSON = 32 * 1024 * 1024
_MAX_CSV = 16 * 1024 * 1024
_MAX_CSV_TOTAL = 32 * 1024 * 1024
_MAX_CBOM_PAIR = 32 * 1024 * 1024
_MAX_CBOM_TOTAL = 256 * 1024 * 1024
_MAX_BUNDLE = 512 * 1024 * 1024
_HTML = ('certificates.html', 'coverage.html', 'findings.html', 'services.html')
_JSON = ('asset_indexes.json', 'scan_summary.json')
_CSV = ('algorithms.csv', 'certificates.csv', 'summary.csv')
_DOWNLOADS = _JSON + _CSV


def _download_entry(name, raw, rid, owner=None):
    _require(type(raw) is bytes and bool(raw))
    return dict(name=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                run_id=rid, host_id=owner)


def _download_metadata(published, files, evidence_sha256):
    # Only completed, bounded B1/B2 buffers from this assembler. Never take
    # hrefs, file paths or ownership claims from a caller or decoded BOM.
    m = published.manifest
    rid, ids = m['run_id'], m['expected_host_ids']
    expected = set(_HTML + _DOWNLOADS) | {
        hid + suffix for hid in ids for suffix in ('.cbom.json', '.cbom.provenance.json')}
    _require(set(files) == expected)
    hosts = {h['host_id']: h for h in m['hosts']}
    _require(set(hosts) == set(ids) and len(hosts) == len(m['hosts']))
    pairs = {}
    for hid in ids:
        name, side = hid + '.cbom.json', hid + '.cbom.provenance.json'
        bom, provenance = files[name], files[side]
        _require(type(bom) is bytes and type(provenance) is bytes)
        _require(len(bom) + len(provenance) <= _MAX_CBOM_PAIR, 'PORTAL_PAYLOAD_SIZE_LIMIT')
        entry = _download_entry(name, bom, rid, hid)
        # Decode one host at a time; the official schema/reference validation
        # already ran before the pair entered out.files.
        component = cbom_validation._parse_bytes(bom)['metadata']['component']
        _require(component['name'] == component['bom-ref'] == hid)
        del component
        prov = cbom_validation._parse_bytes(provenance)
        _require(set(prov) == {'version', 'run_id', 'host_id', 'evidence_schema_version',
                  'source_kind', 'evidence_sha256', 'coverage', 'nodes', 'observations', 'claims',
                  'relationships', 'omitted', 'bom_sha256'}
                 and type(prov['version']) is int and prov['version'] == cbom_generation.VERSION
                 and prov['evidence_schema_version'] == m['evidence_schema_version']
                 and prov['source_kind'] == m['source']['source_kind']
                 and all(type(prov[k]) is dict for k in ('coverage', 'nodes', 'observations', 'claims'))
                 and all(type(prov[k]) is list for k in ('relationships', 'omitted')))
        coverage = prov['coverage']
        _require(prov['run_id'] == rid and prov['host_id'] == hid
                 and prov['bom_sha256'] == entry['sha256']
                 and prov['evidence_sha256'] == evidence_sha256
                 and coverage['certificate_key_scope'] == 'B2_CERTIFICATE_KEY'
                 and coverage['host_state'] == hosts[hid]['host_state']
                 and coverage['attempted'] is hosts[hid]['attempted']
                 and coverage['run_state'] == m['run_state']
                 and coverage['recovery'] is m['recovery']
                 and coverage['assessment_saved'] is (published.assessed is not None)
                 and coverage['missing_artifact_count'] == len(m['missing_artifacts'])
                 and type(coverage['certificate_collections']) is list)
        del coverage, prov
        pairs[hid] = (entry, _download_entry(side, provenance, rid, hid))
    return tuple(_download_entry(name, files[name], rid) for name in sorted(_DOWNLOADS)), pairs


class _RenderPayload(NamedTuple):
    run_id: str
    index: bytes
    css: bytes
    files: dict
    entries: tuple


class _Payload(NamedTuple):
    run_id: str
    files: dict
    entries: tuple


def _require(ok, code='PORTAL_PAYLOAD_INVALID'):
    run_store.require(ok, code)


class _Buffers:
    def __init__(self):
        self.files = {}
        self.total = self.html = self.csv = self.cbom = 0

    def add(self, name, raw, cap):
        _require(name not in self.files and type(raw) is bytes and bool(raw))
        _require(len(raw) <= cap and len(raw) <= _MAX_BUNDLE - self.total,
                 'PORTAL_PAYLOAD_SIZE_LIMIT')
        self.files[name] = raw
        self.total += len(raw)

    def page(self, name, raw):
        _require(name in _HTML)
        self.add(name, raw, min(_MAX_HTML, _MAX_HTML_TOTAL - self.html))
        self.html += len(raw)

    def json(self, name, raw):
        _require(name in _JSON)
        self.add(name, raw, _MAX_JSON)

    def export(self, name, raw):
        _require(name in _CSV)
        self.add(name, raw, min(_MAX_CSV, _MAX_CSV_TOTAL - self.csv))
        self.csv += len(raw)

    def pair_limit(self):
        return min(_MAX_CBOM_PAIR, _MAX_CBOM_TOTAL - self.cbom, _MAX_BUNDLE - self.total)

    def pair(self, hid, bom, provenance):
        _require(type(bom) is bytes and type(provenance) is bytes)
        size = len(bom) + len(provenance)
        _require(size <= self.pair_limit(), 'PORTAL_PAYLOAD_SIZE_LIMIT')
        self.add(hid + '.cbom.json', bom, _MAX_CBOM_PAIR)
        self.add(hid + '.cbom.provenance.json', provenance, _MAX_CBOM_PAIR)
        self.cbom += size


def _assemble(published, *, portal_v5=False, complete=False, navigation=False, reverse_pivots=False,
              portal_v6=False):
    _require(type(portal_v6) is bool and (not portal_v6 or (portal_v5 and complete and
             navigation and reverse_pivots)) and type(reverse_pivots) is bool and (not reverse_pivots or navigation)
             and type(navigation) is bool and (not navigation or complete)
             and type(portal_v5) is bool and type(complete) is bool and (not complete or portal_v5)
             and type(published) is run_store.PublishedRun)
    m, doc, _, _ = published
    rid = run_store._rid(m['run_id'])
    ids = m['expected_host_ids']
    _require(m['publication_state'] == 'PUBLISHED' and rid == doc['run']['run_id']
             and type(ids) is list and 0 < len(ids) <= 1000)
    for hid in ids:
        run_store._id(hid)
    _require(ids == sorted(set(ids)) and ids == doc['run']['expected_host_ids'])
    expected = set(_HTML + _JSON + _CSV)
    for hid in ids:
        expected.update((hid + '.cbom.json', hid + '.cbom.provenance.json'))

    # C2 has its own #21 membership validation. Compute that projection once,
    # then share one additional #21 projection across A and all host BOMs.
    if portal_v5:
        assets, asset_pages = portal_asset_indexes._render_asset_indexes(
            published, portal_v5=True, page_limit=_MAX_HTML,
            total_limit=min(_MAX_HTML_TOTAL, _MAX_BUNDLE))
    else:
        assets, asset_pages = portal_asset_indexes.render_asset_indexes(published)
    crypto = portal_indexes.project_crypto_indexes(published)
    projected_summary = export_summary._project_scan_summary(published, crypto=crypto)
    out = _Buffers()
    if portal_v5:
        # Charge the two existing asset pages before streaming summary HTML.
        for name, raw in asset_pages.items():
            out.page(name, raw)
        summary, summary_pages, exports = export_summary._render_summary_projection(
            projected_summary, portal_v5=True, page_limit=_MAX_HTML,
            html_limit=_MAX_HTML_TOTAL - out.html, bundle_limit=_MAX_BUNDLE - out.total)
    else:
        summary, summary_pages, exports = export_summary._render_summary_projection(projected_summary)
    _require(assets['run_id'] == crypto['run_id'] == summary['run']['run_id'] == rid
             and set(assets['hosts']) == set(summary['expected_host_ids']) == set(ids)
             and assets['assessed'] == crypto['assessed'] == summary['assessed'])
    _require(set(asset_pages) == {'certificates.html', 'services.html'}
             and set(summary_pages) == {'findings.html', 'coverage.html'}
             and set(exports) == {'scan_summary.json', 'summary.csv', 'algorithms.csv'})
    if not portal_v5:
        for name, raw in asset_pages.items():
            out.page(name, raw)
    for name, raw in summary_pages.items():
        out.page(name, raw)
    out.json('asset_indexes.json', portal_asset_indexes._bounded_bytes(assets))
    out.json('scan_summary.json', exports['scan_summary.json'])
    for name in ('summary.csv', 'algorithms.csv'):
        out.export(name, exports[name])
    out.export('certificates.csv', export_summary._render_certificate_projection(
        assets, rid, limit=min(_MAX_CSV, _MAX_CSV_TOTAL - out.csv, _MAX_BUNDLE - out.total)))

    batch = cbom_generation._BatchInputs(published, crypto, assets)
    for hid in ids:
        # Bound each next pair by all remaining budgets before serializing it.
        _require(out.pair_limit() > 0, 'PORTAL_PAYLOAD_SIZE_LIMIT')
        bom, provenance = cbom_generation._build_cbom_projection_bytes(
            published, hid, include_certificates=True, batch=batch, limit=out.pair_limit())
        out.pair(hid, bom, provenance)
    _require(out.files.keys() == expected)
    if complete:
        downloads = (_download_metadata(published, out.files, batch.evidence_sha256)
                     if navigation else None)
        # Reserve the fixed root marker before rendering V6 buffers; V1-V5
        # retain their exact existing accounting and template context.
        marker_size = len(render_portal._V6_MARKER) if portal_v6 else 0
        mode = {'portal_v6': True} if portal_v6 else {}
        page_cap = min(_MAX_HTML, render_portal._MAX_HTML) if portal_v6 else _MAX_HTML
        html_cap = min(_MAX_HTML_TOTAL, render_portal._MAX_TOTAL_HTML) if portal_v6 else _MAX_HTML_TOTAL
        index, css, core = render_portal._render_v5_core(
            published, crypto, page_limit=page_cap, html_limit=html_cap - out.html - marker_size,
            bundle_limit=_MAX_BUNDLE - out.total - marker_size, json_limit=_MAX_JSON, downloads=downloads,
            reverse_inputs=(assets, summary) if reverse_pivots else None, **mode)
        core_html = {'hosts.html', 'algorithms.html', 'libraries.html'} | {hid + '.html' for hid in ids}
        _require(set(core) == core_html | {'crypto_indexes.json'} and not (set(core) & expected))
        out.add('portal.css', css, render_portal._MAX_CSS)
        out.add('crypto_indexes.json', core['crypto_indexes.json'], _MAX_JSON)
        for name, raw in [('index.html', index)] + [(name, core[name]) for name in sorted(core_html)]:
            out.add(name, raw, min(_MAX_HTML, _MAX_HTML_TOTAL - out.html))
            out.html += len(raw)
        if portal_v6:
            # The same verified publication and already computed projections.
            # Lazy fixed import avoids the assembler/search dependency cycle.
            # The renderer charges the exact final receipt before publication.
            from tools import portal_search
            remaining_html = html_cap - out.html - marker_size
            remaining_bundle = _MAX_BUNDLE - out.total - marker_size
            raw = portal_search._render_search_page(
                published, crypto, assets, summary, page_limit=page_cap,
                html_limit=remaining_html, bundle_limit=remaining_bundle)
            out.add('search.html', raw, min(page_cap, remaining_html, remaining_bundle))
            out.html += len(raw)
            expected.add('search.html')
        _require(set(out.files) == expected | set(core) | {'index.html', 'portal.css'})
        files = dict(sorted((name, raw) for name, raw in out.files.items()
                            if name not in ('index.html', 'portal.css')))
        _require(len(files) == (14 if portal_v6 else 13) + 3 * len(ids))
        prefix = 'portal-v6/' if portal_v6 else 'portal-v5/'
        entries = _entries({'index.html': index, 'portal.css': css,
                            **{prefix + name: raw for name, raw in files.items()}})
        return _RenderPayload(rid, index, css, files, entries)
    files = dict(sorted(out.files.items()))
    return _Payload(rid, files, _entries(files))


def _entries(files):
    return tuple(dict(name=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                 for name, raw in sorted(files.items()))


def _assemble_payload(published, *, portal_v5=False):
    """Return all fixed payload bytes and sorted metadata, or a fixed error.

    No partial result escapes on failure. Existing preview/public APIs and
    their error contracts are unchanged. C-B/C-C own navigation, receipt,
    publication and catalog admission; these buffers are not a generation.
    The private exact boolean selects only the four V5 asset and summary HTML pages.
    """
    return _checked_assemble(published, portal_v5=portal_v5)


def _assemble_v5_render_payload(published, *, navigation=False, reverse_pivots=False):
    """Internal complete render buffers for a pinned verified publication.

    No generation marker, receipt, catalog operation or file write.
    """
    return _checked_assemble(published, portal_v5=True, complete=True, navigation=navigation,
                             reverse_pivots=reverse_pivots)


def _assemble_v6_render_payload(published):
    """Fixed complete V6 buffers, only for the pinned publication path."""
    return _checked_assemble(published, portal_v5=True, complete=True, navigation=True,
                             reverse_pivots=True, portal_v6=True)


def _checked_assemble(published, *, portal_v5, complete=False, navigation=False, reverse_pivots=False,
                      portal_v6=False):
    try:
        return _assemble(published, portal_v5=portal_v5, complete=complete, navigation=navigation,
                         reverse_pivots=reverse_pivots, portal_v6=portal_v6)
    except (run_store.StoreError, cbom_generation.CBOMGenerationError) as exc:
        if exc.code in ('PORTAL_PAYLOAD_SIZE_LIMIT', 'SUMMARY_SIZE_LIMIT', 'ASSET_INDEX_SIZE_LIMIT',
                        'CRYPTO_INDEX_SIZE_LIMIT', 'CBOM_SIZE_LIMIT', 'CBOM_MEMBERSHIP_LIMIT', 'PORTAL_SIZE_LIMIT'):
            code = 'PORTAL_PAYLOAD_SIZE_LIMIT'
        else:
            code = 'PORTAL_PAYLOAD_INVALID'
    except (cbom_validation.CBOMValidationError, ImportError):
        code = 'PORTAL_PAYLOAD_INVALID'
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OSError, OverflowError, RecursionError):
        code = 'PORTAL_PAYLOAD_INVALID'
    raise run_store.StoreError(code) from None


class _V3Assembly(NamedTuple):
    """Completed private work state for a future same-call renderer.

    This is not a public input or a proof of Store verification. The batch
    owns the original full crypto and asset projections and pair bindings.
    """
    published: run_store.PublishedRun
    batch: cbom_generation._V3BatchInputs
    summary: dict
    buffers: _Buffers
    downloads: tuple


def _canonical_pair_document(raw):
    # Decode once, reject duplicates/depth via the existing bounded parser,
    # and compare the canonical encoder stream without a second full buffer.
    document = cbom_validation._parse_bytes(raw)
    pos = 0
    view = memoryview(raw)
    for chunk in json.JSONEncoder(ensure_ascii=True, sort_keys=True,
                                  separators=(',', ':'), allow_nan=False).iterencode(document):
        part = chunk.encode('ascii')
        end = pos + len(part)
        _require(end <= len(view) and view[pos:end] == part)
        pos = end
    _require(pos == len(view))
    return document


def _local_ids(values, registry):
    _require(type(values) is list and all(type(v) is str for v in values)
             and values == sorted(set(values)) and all(v in registry for v in values))
    return values


def _v3_pair_coverage(published, batch, hid, prov):
    m = published.manifest
    host, local = batch.hosts[hid], batch.local[hid]
    rows, assets, collections, claims = (local[k] for k in ('rows', 'assets', 'collections', 'claims'))
    coverage = prov['coverage']
    cert_fields = ('slot', 'requested', 'state', 'basis', 'slot_state', 'detail_slot_state', 'collection_ids')
    terminal = host['terminal']
    expected = dict(run_state=m['run_state'], host_state=host['host_state'], attempted=host['attempted'],
        recovery=m['recovery'], collections={cid: c['collection_state'] for cid, c in collections.items()},
        collector_outcomes=[] if terminal is None else [
            {k: c[k] for k in ('collector_id', 'state', 'requested')} for c in terminal['collectors']],
        missing_artifact_count=len(m['missing_artifacts']), missing_artifact_reasons=batch.missing_reasons,
        assessment_saved=published.assessed is not None,
        cff_state='VERIFIED_SAVED_PAIR' if batch.cff_sha256 is not None else 'NOT_AVAILABLE',
        cff_sha256=batch.cff_sha256, certificate_key_scope=cbom_generation._V3_SCOPE,
        deferred_asset_ids=[], evidence_count=len(rows),
        certificate_collections=[{k: c[k] for k in cert_fields} for c in batch.certificates[hid]['coverage']])
    _require(type(coverage) is dict and set(coverage) == set(expected) | {
        'projected_evidence_count', 'standalone_key_coverage'})
    for k, value in expected.items():
        _require(type(coverage[k]) is type(value) and coverage[k] == value)
    # The generated pair already passed SK-A and the actual schema/reference
    # validator. Check the saved coverage/backrefs, never re-project SK-A.
    key_scope = coverage['standalone_key_coverage']
    from tools import scan_collectors as bridge
    key_collections = {cid: c for cid, c in collections.items()
                       if c['collector_id'] == bridge.SSH and c['scope_key'] == 'ssh-keys'}
    _require(len(key_collections) <= 1 and type(key_scope) is dict and set(key_scope) == {
        'attempt_status', 'collection_state', 'projected_asset_ids', 'omissions'}
        and key_scope['attempt_status'] == host['attempt_status']
        and key_scope['collection_state'] == (next(iter(key_collections.values()))['collection_state']
                                              if key_collections else None))
    projected = _local_ids(key_scope['projected_asset_ids'], assets)
    _require(all(assets[aid]['asset_kind'] == 'public_key' for aid in projected)
             and type(key_scope['omissions']) is list and len(key_scope['omissions']) <= 34)
    for omission in key_scope['omissions']:
        _require(type(omission) is dict and set(omission) == {'reason', 'evidence_ids', 'collection_ids', 'asset_ids'}
                 and omission['reason'] in cbom_generation._V3Projection._OMISSION_REASONS)
        aids = _local_ids(omission['asset_ids'], assets)
        cids = _local_ids(omission['collection_ids'], key_collections)
        eids = _local_ids(omission['evidence_ids'], rows)
        _require(not set(projected).intersection(aids) and all(assets[aid]['asset_kind'] == 'public_key' for aid in aids)
                 and all(rows[eid]['collection_id'] in cids and rows[eid]['asset_id'] in (None, *aids)
                         for eid in eids))
    return projected


def _v3_pair_refs(batch, hid, bom, prov, projected):
    local = batch.local[hid]
    rows, assets, collections, claims = (local[k] for k in ('rows', 'assets', 'collections', 'claims'))
    nodes, observations, saved_claims = (prov[k] for k in ('nodes', 'observations', 'claims'))
    _require(all(type(v) is dict for v in (nodes, observations, saved_claims))
             and set(observations) == set(rows) and set(saved_claims) == set(claims))
    for eid, obs in observations.items():
        row = rows[eid]; c = collections[row['collection_id']]
        level, state = portal_indexes._observation(row, c)
        algorithm = row['algorithm']
        version = None if algorithm is None else cbom_generation._version(algorithm['taxonomy_version'])
        expected = dict(collection_id=row['collection_id'], asset_id=row['asset_id'],
            source_kind=row['source']['source_kind'], evidence_kind=row['evidence_kind'],
            collection_state=c['collection_state'], level=level, observation_state=state,
            observed_at=row['observed_at'], algorithm=None if algorithm is None else dict(
                family=algorithm['family'], primitive=algorithm['primitive'], taxonomy_version=version,
                taxonomy_version_state=cbom_generation._version_state(algorithm['taxonomy_version'], version),
                taxonomy_version_sha256=None if algorithm['taxonomy_version'] is None else
                    hashlib.sha256(algorithm['taxonomy_version'].encode('ascii')).hexdigest()))
        _require(obs == expected)
    for cid, claim in saved_claims.items():
        original = claims[cid]
        _require(claim == dict(level=original['level'], assessment_state=original['assessment_state'],
            evidence_ids=sorted(original['evidence_ids']), asset_id=original['subject'].get('asset_id')))
    # The full schema/reference pass belongs to the generator. Here match
    # exactly its top-level definitions and same-host sidecar backrefs.
    definitions = {hid: bom['metadata']['component']}
    for kind in ('components', 'services'):
        _require(type(bom[kind]) is list)
        for item in bom[kind]:
            ref = item['bom-ref']
            _require(type(ref) is str and ref not in definitions)
            definitions[ref] = item
    _require(set(definitions) == set(nodes) and nodes[hid]['kind'] == 'HOST')
    groups = {g['id'] for name in ('algorithms', 'libraries') for g in batch.crypto[hid][name]['groups']}
    groups.update(g['id'] for g in batch.certificates[hid]['certificates']['groups'])
    covered, standalone = set(), set()
    occurrences = batch.certificates[hid]['occurrences']
    for ref, node in nodes.items():
        _require(type(node) is dict and node['host_id'] == hid and (node['portal_group_id'] is None or node['portal_group_id'] in groups))
        eids = _local_ids(node['evidence_ids'], rows)
        aids = _local_ids(node['asset_ids'], assets)
        cids = _local_ids(node['collection_ids'], collections)
        _local_ids(node['claim_ids'], claims)
        aid_set = set(aids)
        _require(cids == sorted({rows[e]['collection_id'] for e in eids})
                 and all(rows[e]['asset_id'] is None or rows[e]['asset_id'] in aid_set for e in eids))
        covered.update(eids)
        for field in ('seed_evidence_ids', 'algorithm_evidence_ids', 'metadata_evidence_ids',
                      'name_evidence_ids', 'version_evidence_ids'):
            if field in node:
                _local_ids(node[field], rows)
        for field in ('recorded_occurrence_ids', 'verified_occurrence_ids', 'validity_occurrence_ids', 'size_occurrence_ids'):
            if field in node:
                _local_ids(node[field], occurrences)
        if node.get('identity_basis') == 'VERIFIED_SSH_STANDALONE_KEY':
            _require(node['kind'] == 'PUBLIC_KEY' and len(aids) == 1 and aids[0] not in standalone
                     and aids[0] in projected and ref == cbom_generation._id('cbom', [
                         batch.published.manifest['run_id'], hid, 'standalone-public-key', aids[0]]))
            standalone.add(aids[0])
            material = definitions[ref]['cryptoProperties']['relatedCryptoMaterialProperties']
            if node['algorithm_state'] == 'UNKNOWN':
                _require('algorithmRef' not in material and node['algorithm_evidence_ids'] == [])
    _require(standalone == set(projected) and type(prov['coverage']['projected_evidence_count']) is int
             and prov['coverage']['projected_evidence_count'] == len(covered))
    _require(type(prov['relationships']) is list and type(prov['omitted']) is list)
    for edge in prov['relationships']:
        _require(type(edge) is dict and set(edge) == {'from', 'to', 'kind', 'evidence_id'}
                 and edge['from'] in nodes and edge['to'] in nodes and edge['from'] != edge['to']
                 and edge['evidence_id'] in rows and type(edge['kind']) is str)
    for row in prov['omitted']:
        _require(type(row) is dict and set(row) == {'reason', 'evidence_ids', 'asset_ids', 'portal_group_id'}
                 and type(row['reason']) is str and (row['portal_group_id'] is None or row['portal_group_id'] in groups))
        _local_ids(row['evidence_ids'], rows); _local_ids(row['asset_ids'], assets)


def _v3_download_metadata(published, files, batch):
    # Explicit V3 only; no header-based dispatch into this or the old B2
    # path. The batch was produced by this very assembly, not by a caller.
    cbom_generation._retained_v3_projections(published, batch)
    m = published.manifest
    rid, ids = m['run_id'], m['expected_host_ids']
    expected = set(_HTML + _DOWNLOADS) | {hid + suffix for hid in ids
        for suffix in ('.cbom.json', '.cbom.provenance.json')}
    _require(type(files) is dict and set(files) == expected and set(batch.completed_pairs) == set(ids))
    pairs = {}
    for hid in ids:
        name, side = hid + '.cbom.json', hid + '.cbom.provenance.json'
        raw, provenance = files[name], files[side]
        entries = (_download_entry(name, raw, rid, hid), _download_entry(side, provenance, rid, hid))
        _require(len(raw) + len(provenance) <= _MAX_CBOM_PAIR, 'PORTAL_PAYLOAD_SIZE_LIMIT')
        # Bind exact immutable bytes returned by the actual validated builder.
        # The binding is not a public authenticator or a new receipt format.
        _require(tuple((e['size'], e['sha256']) for e in entries) == batch.completed_pairs[hid])
        bom, prov = _canonical_pair_document(raw), _canonical_pair_document(provenance)
        _require(set(bom) == {'$schema', 'bomFormat', 'specVersion', 'version', 'metadata',
                              'components', 'services', 'dependencies'}
                 and bom['$schema'] == cbom_validation.ROOT_URI and bom['bomFormat'] == 'CycloneDX'
                 and bom['specVersion'] == '1.6' and type(bom['version']) is int and bom['version'] == 1
                 and bom['metadata'] == dict(timestamp=m['recorded_at'], component=dict(type='device',
                    name=hid, **{'bom-ref': hid}, properties=cbom_generation._properties(
                        host_state=batch.hosts[hid]['host_state'], run_state=m['run_state'],
                        scope=cbom_generation._V3_SCOPE, source_kind=m['source']['source_kind']))))
        _require(set(prov) == {'version', 'run_id', 'host_id', 'evidence_schema_version', 'source_kind',
            'evidence_sha256', 'coverage', 'nodes', 'observations', 'claims', 'relationships', 'omitted', 'bom_sha256'}
            and type(prov['version']) is int and prov['version'] == cbom_generation.VERSION
            and prov['run_id'] == rid and prov['host_id'] == hid
            and prov['evidence_schema_version'] == m['evidence_schema_version']
            and prov['source_kind'] == m['source']['source_kind']
            and prov['evidence_sha256'] == batch.evidence_sha256 and prov['bom_sha256'] == entries[0]['sha256'])
        projected = _v3_pair_coverage(published, batch, hid, prov)
        _v3_pair_refs(batch, hid, bom, prov, projected)
        pairs[hid] = entries
    return tuple(_download_entry(name, files[name], rid) for name in sorted(_DOWNLOADS)), pairs


def _report_mode(report_only):
    # Internal V7 presentation only. Keep connected calls and context unchanged.
    _require(type(report_only) is bool)
    return {'report_only': True} if report_only else {}


def _assemble_v3_work(published, *, report_only=False):
    mode = _report_mode(report_only)
    _require(type(published) is run_store.PublishedRun)
    # C4b-1 typed admission runs in the named projectors, before retention
    # and partitioning. No historical 32 MiB input limit or Store reopening.
    batch = cbom_generation._prepare_v3_cbom_batch(published, retain_projections=True)
    crypto, assets = cbom_generation._retained_v3_projections(published, batch)
    m = published.manifest
    rid, ids = run_store._rid(m['run_id']), m['expected_host_ids']
    _require(type(ids) is list and 1 <= len(ids) <= 10 and ids == sorted(set(ids)))
    for hid in ids:
        run_store._id(hid)
    out = _Buffers()
    _, pages = portal_asset_indexes._render_asset_projection(assets, portal_v5=True,
        page_limit=_MAX_HTML, total_limit=min(_MAX_HTML_TOTAL, _MAX_BUNDLE), **mode)
    _require(set(pages) == {'certificates.html', 'services.html'})
    for name, raw in pages.items():
        out.page(name, raw)
    out.json('asset_indexes.json', portal_asset_indexes._bounded_bytes(assets,
        limit=min(_MAX_JSON, _MAX_BUNDLE - out.total)))
    summary = export_summary._project_v3_scan_summary(published, batch=batch,
        limit=min(_MAX_JSON, _MAX_BUNDLE - out.total))
    _, pages, exports = export_summary._render_summary_projection(summary, portal_v5=True,
        page_limit=_MAX_HTML, html_limit=_MAX_HTML_TOTAL - out.html,
        bundle_limit=_MAX_BUNDLE - out.total, bounded_exports=True,
        json_limit=_MAX_JSON, csv_limit=_MAX_CSV, csv_total_limit=_MAX_CSV_TOTAL - out.csv, **mode)
    _require(assets['run_id'] == crypto['run_id'] == summary['run']['run_id'] == rid
             and set(summary['expected_host_ids']) == set(ids) == set(summary['hosts'])
             and summary['assessed'] is assets['assessed'] is crypto['assessed']
             and set(pages) == {'findings.html', 'coverage.html'}
             and set(exports) == {'scan_summary.json', 'summary.csv', 'algorithms.csv'})
    out.json('scan_summary.json', exports['scan_summary.json'])
    for name in ('summary.csv', 'algorithms.csv'):
        out.export(name, exports[name])
    for name, raw in pages.items():
        out.page(name, raw)
    out.export('certificates.csv', export_summary._render_certificate_projection(assets, rid,
        limit=min(_MAX_CSV, _MAX_CSV_TOTAL - out.csv, _MAX_BUNDLE - out.total)))
    for hid in ids:
        cap = out.pair_limit()
        _require(cap > 0, 'PORTAL_PAYLOAD_SIZE_LIMIT')
        out.pair(hid, *cbom_generation._build_v3_cbom_projection_bytes(published, hid, batch=batch, limit=cap))
    downloads = _v3_download_metadata(published, out.files, batch)
    _require(len(out.files) == 9 + 2 * len(ids))
    return _V3Assembly(published, batch, summary, out, downloads)


def _assemble_v3_buffers(published, *, report_only=False):
    """Completed V3-only private assembly; no public reader or publication."""
    try:
        return _assemble_v3_work(published, **_report_mode(report_only))
    except (run_store.StoreError, cbom_generation.CBOMGenerationError) as exc:
        code = ('PORTAL_PAYLOAD_SIZE_LIMIT' if exc.code in (
            'PORTAL_PAYLOAD_SIZE_LIMIT', 'SUMMARY_SIZE_LIMIT', 'ASSET_INDEX_SIZE_LIMIT',
            'CRYPTO_INDEX_SIZE_LIMIT', 'CBOM_SIZE_LIMIT', 'CBOM_MEMBERSHIP_LIMIT', 'PORTAL_SIZE_LIMIT')
            else 'PORTAL_PAYLOAD_INVALID')
    except (cbom_validation.CBOMValidationError, ImportError, ValueError, TypeError, KeyError,
            AttributeError, IndexError, OSError, OverflowError, RecursionError):
        code = 'PORTAL_PAYLOAD_INVALID'
    raise run_store.StoreError(code) from None


def _assemble_v3_payload(published):
    """9+2h fixed immutable byte buffers of an unmodified actual open_v3 snapshot."""
    state = _assemble_v3_buffers(published)
    files = dict(sorted(state.buffers.files.items()))
    return _Payload(state.published.manifest['run_id'], files, _entries(files))



def _assemble_v3_render_work(published, *, report_only=False):
    # One trusted assembly. Preserve its original 9+2h files and metadata.
    # The completed state is local to this call, never a caller-supplied proof.
    from tools import portal_search
    mode = _report_mode(report_only)
    state = _assemble_v3_buffers(published, **mode)
    context = render_portal._V3RenderContext(published, state)
    m = published.manifest
    rid, ids = m['run_id'], m['expected_host_ids']
    out = state.buffers
    expected = set(_HTML + _DOWNLOADS) | {hid + suffix for hid in ids
                    for suffix in ('.cbom.json', '.cbom.provenance.json')}
    _require(type(out) is _Buffers and set(out.files) == expected)
    _require(out.total == sum(map(len, out.files.values()))
             and out.html == sum(len(out.files[n]) for n in _HTML))
    page_cap = min(_MAX_HTML, render_portal._MAX_HTML)
    html_cap = min(_MAX_HTML_TOTAL, render_portal._MAX_TOTAL_HTML)
    marker_size = len(render_portal._V7_MARKER)
    # Reserve exactly once in both aggregate budgets, separately in the root
    # page cap. No marker or receipt bytes are appended to these buffers.
    html = html_cap - out.html - marker_size
    remaining = _MAX_BUNDLE - out.total - marker_size
    _require(page_cap > marker_size and html > 0 and remaining > 0
             and all(len(out.files[n]) <= page_cap for n in _HTML),
             'PORTAL_PAYLOAD_SIZE_LIMIT')
    index, css, core = render_portal._render_v5_core(
        published, context.crypto, page_limit=page_cap, html_limit=html,
        bundle_limit=remaining, json_limit=_MAX_JSON, downloads=state.downloads,
        reverse_inputs=(context.assets, context.summary), v3_context=context, **mode)
    core_html = {'hosts.html', 'algorithms.html', 'libraries.html'} | {hid + '.html' for hid in ids}
    _require(type(core) is dict and set(core) == core_html | {'crypto_indexes.json'}
             and not (set(core) & expected))

    def add(name, raw, cap, *, is_html=False):
        # Independent exact admission of the returned buffers, using the same
        # bounded registry (no copy of the underlying byte strings).
        cap = min(cap, _MAX_BUNDLE - out.total - marker_size)
        if is_html:
            cap = min(cap, html_cap - out.html - marker_size)
        out.add(name, raw, cap)
        if is_html:
            out.html += len(raw)

    add('portal.css', css, render_portal._MAX_CSS)
    add('crypto_indexes.json', core['crypto_indexes.json'], min(_MAX_JSON, render_portal._MAX_CRYPTO_JSON))
    add('index.html', index, page_cap - marker_size, is_html=True)
    for name in sorted(core_html):
        add(name, core[name], page_cap, is_html=True)
    html = html_cap - out.html - marker_size
    remaining = _MAX_BUNDLE - out.total - marker_size
    _require(html > 0 and remaining > 0, 'PORTAL_PAYLOAD_SIZE_LIMIT')
    search = portal_search._render_search_page(published, context.crypto, context.assets, context.summary,
        page_limit=page_cap, html_limit=html, bundle_limit=remaining, v3_context=context, **mode)
    add('search.html', search, page_cap, is_html=True)
    _require(set(out.files) == expected | set(core) | {'index.html', 'portal.css', 'search.html'})
    _require(out.total + marker_size <= _MAX_BUNDLE and out.html + marker_size <= html_cap
             and len(index) + marker_size <= page_cap, 'PORTAL_PAYLOAD_SIZE_LIMIT')
    files = dict(sorted((name, raw) for name, raw in out.files.items()
                        if name not in ('index.html', 'portal.css')))
    _require(len(files) == 14 + 3 * len(ids))
    prefix = render_portal._V7_GENERATION + '/'
    entries = _entries({'index.html': index, 'portal.css': css,
                        **{prefix + name: raw for name, raw in files.items()}})
    return _RenderPayload(rid, index, css, files, entries)


def _assemble_v3_render_payload(published, *, report_only=False):
    """Private complete V7 buffers of one verified V3 snapshot, not publication."""
    try:
        return _assemble_v3_render_work(published, **_report_mode(report_only))
    except (run_store.StoreError, cbom_generation.CBOMGenerationError) as exc:
        code = ('PORTAL_PAYLOAD_SIZE_LIMIT' if exc.code in (
            'PORTAL_PAYLOAD_SIZE_LIMIT', 'SUMMARY_SIZE_LIMIT', 'ASSET_INDEX_SIZE_LIMIT',
            'CRYPTO_INDEX_SIZE_LIMIT', 'CBOM_SIZE_LIMIT', 'CBOM_MEMBERSHIP_LIMIT', 'PORTAL_SIZE_LIMIT')
            else 'PORTAL_PAYLOAD_INVALID')
    except (cbom_validation.CBOMValidationError, ImportError, ValueError, TypeError, KeyError,
            AttributeError, IndexError, OSError, OverflowError, RecursionError):
        code = 'PORTAL_PAYLOAD_INVALID'
    raise run_store.StoreError(code) from None
