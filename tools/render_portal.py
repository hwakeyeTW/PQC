"""Controller-only, versioned derived portal of an existing PublishedRun.

No inventory, managed dispatch, assessment engine, or untrusted template input.
The private Run Store remains the authority for publication and artifact links.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import hashlib
import os
import re
import secrets
from pathlib import Path
import sys

from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateError

from tools import evidence, run_store

_TEMPLATES = Path(__file__).resolve().parents[1] / 'templates' / 'portal'
_MAX_HTML = 16 * 1024 * 1024
_MAX_CSS = 256 * 1024
_MAX_TOTAL_HTML = 128 * 1024 * 1024
_MAX_RECEIPT = 256 * 1024
_GENERATION = "portal-v2"
_HISTORY_GENERATION = "portal-v3"
_HISTORY_MARKER = b"<!-- PQC portal-v3 -->\n"
_CRYPTO_GENERATION = "portal-v4"
_CRYPTO_MARKER = b"<!-- PQC portal-v4 -->\n"
_V5_GENERATION = "portal-v5"
_V5_MARKER = b"<!-- PQC portal-v5 -->\n"
_V6_GENERATION = "portal-v6"
_V6_MARKER = b"<!-- PQC portal-v6 -->\n"
_V7_GENERATION = "portal-v7"
_V7_MARKER = b"<!-- PQC portal-v7 -->\n"
_MAX_V5_RECEIPT = 1024 * 1024
_CRYPTO_JSON = "crypto_indexes.json"
_MAX_CRYPTO_JSON = evidence.MAX_BYTES
_CRYPTO_PAGES = ("algorithms.html", "libraries.html")
_RECEIPT = "portal_receipt.json"
_LEVELS = ('Installed', 'Supported (runtime)', 'Configured',
           'Negotiable (service)', 'Observed in use')
_LABELS = {'evidence': 'Evidence JSON', 'assessed': 'Assessed Evidence JSON',
           'rules': 'Assessment rules', 'batch': 'Batch manifest',
           'cff': 'CFF projection', 'legacy': 'Legacy provenance', 'detail': 'Detail JSON'}


def _counts(values, states):
    counts = Counter(values)
    return [(state, counts[state]) for state in states]


def _observations(document, kind, field, states):
    # These are recorded observation counts, not derived support or security
    # verdicts. Preserve the stored taxonomy, including missing algorithms.
    groups = defaultdict(Counter)
    for row in document['evidence']:
        if row['evidence_kind'] != kind:
            continue
        alg = row['algorithm']
        key = (alg['family'], alg['primitive']) if alg is not None else ('UNKNOWN', 'UNKNOWN')
        value = row['data'][field]
        if field == 'supported':
            value = 'SUPPORTED' if value is True else 'UNSUPPORTED' if value is False else 'UNKNOWN'
        groups[key][value] += 1
    return [{'family': family, 'primitive': primitive,
             'counts': [counts[state] for state in states], 'total': sum(counts.values())}
            for (family, primitive), counts in sorted(groups.items())]


def _v5_producer(published, portal_v5):
    run_store.require(type(portal_v5) is bool and type(published) is run_store.PublishedRun,
                      'INVALID_PUBLICATION')
    return portal_v5 and run_store._is_producer_v2(published.manifest)


class _V3RenderContext:
    """Private same-call view of the completed 3a state, not a trust token.

    C4b-1 already validated the canonical bytes and typed slot digests. Keep
    those actual entries and immutable buffers, not a second parsed Store or
    proof supplied by a caller. No source-file I/O or full rehash here.
    """
    def __init__(self, published, state):
        from tools import portal_generation_c as assembler, cbom_generation, portal_indexes
        from tools import run_store_v2 as v2, run_store_v3 as v3
        require = run_store.require
        error = 'PORTAL_PAYLOAD_INVALID'
        require(type(state) is assembler._V3Assembly and state.published is published
                and type(published) is run_store.PublishedRun, error)
        self.state = state
        self.published = published
        self.crypto, self.assets = cbom_generation._retained_v3_projections(published, state.batch)
        self.summary = state.summary
        m, doc, saved, artifacts = published
        ids = m['expected_host_ids']
        pair = (m['run_kind'], m['source'])
        require(pair in (('SYNTHETIC', v2.SOURCE),
                         ('NATIVE_SCAN', evidence._native_v3_source())), error)
        self.native = pair[0] == 'NATIVE_SCAN'
        native_context = state.batch._key_context
        if self.native:
            require(type(native_context) is portal_indexes._V3ProjectionContext
                    and native_context.published is published and native_context.native is True
                    and native_context.scope['run_id'] == m['run_id']
                    and native_context.scope['requirements'] == m['requirements'], error)
        else:
            require(native_context is None, error)
        require(m['manifest_version'] == v3.VERSION and m['batch_contract'] == v3.CONTRACT
                and m['capacity_profile'] == v3.CAPACITY_PROFILE
                and m['evidence_schema_version'] == doc['schema_version'] == '1.1.0'
                and m['publication_state'] == 'PUBLISHED' and type(m['recovery']) is bool
                and m['recovery'] is (saved is None) and type(ids) is list and 1 <= len(ids) <= 10
                and ids == sorted(set(ids)) == doc['run']['expected_host_ids']
                and m['source'] == doc['run']['source'] and m['run_id'] == doc['run']['run_id']
                and all(re.fullmatch(r'h-[0-9a-f]{64}', hid) for hid in ids), error)
        self.check(published, self.crypto, self.assets, self.summary)
        core = {'evidence', 'assessed', 'rules', 'batch', 'cff', v2.RULES_KIND}
        if self.native:
            core.add(v3.NATIVE_RUN_FACTS)
        required = {(kind, None, None) for kind in core}
        for row in m['requirements']['details']:
            require(type(row) is dict and set(row) == {'host_id', 'slot'}
                    and row['host_id'] in ids, error)
            key = ('detail', row['host_id'], row['slot'])
            v3._slot(*key, native=self.native)
            require(key not in required, error)
            required.add(key)
        detail_cap, artifact_cap, missing_cap = (70, 77, 75) if self.native else (60, 66, 64)
        require(len(required) - len(core) <= detail_cap and len(required) <= artifact_cap
                and type(m['artifacts']) is list and type(artifacts) is dict
                and 0 < len(m['artifacts']) == len(artifacts) <= artifact_cap
                and type(m['missing_artifacts']) is list and len(m['missing_artifacts']) <= missing_cap, error)
        self.entries = {}
        total = 0
        for row in m['artifacts']:
            run_store._keys(row, run_store.ENTRY_KEYS)
            key = (row['kind'], row['host_id'], row['slot'])
            require(key in required and key not in self.entries
                    and (not self.native or native_context.entries.get(key) is row), error)
            parts, cap = v3._slot(*key, native=self.native)
            path = '/'.join(parts)
            raw = artifacts[path]
            version = ('1.1.0' if key[0] in ('evidence', 'assessed') else
                       m['producer_rules_version'] if key[0] in ('rules', v2.RULES_KIND) else run_store.VERSION)
            require(row['path'] == path and row['required'] is True and row['format_version'] == version
                    and type(row['size']) is int and type(raw) is bytes and 0 < len(raw) == row['size'] <= cap
                    and type(row['sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', row['sha256']), error)
            total += len(raw)
            require(total <= v3.CORE_BYTES, 'PORTAL_PAYLOAD_SIZE_LIMIT')
            if key[0] == 'detail':
                local = state.batch.local[key[1]]
                for field, registry in (('collection_ids', 'collections'), ('asset_ids', 'assets'),
                                        ('evidence_ids', 'rows')):
                    refs = row[field]
                    require(type(refs) is list and refs == sorted(set(refs))
                            and all(ref in local[registry] for ref in refs), error)
                    if self.native and key[2] == v3.NATIVE_PREFIX:
                        require(refs == sorted(local[registry]), error)
                    elif self.native and key[2] == v3.NATIVE_HOST_FACTS:
                        require(not refs, error)
            else:
                require(all(row[k] == [] for k in ('collection_ids', 'asset_ids', 'evidence_ids')), error)
            self.entries[key] = row
        require(set(artifacts) == {row['path'] for row in self.entries.values()}
                and (not self.native or self.entries.keys() == native_context.entries.keys()), error)
        present_core = {key[0] for key in self.entries if key[0] != 'detail'}
        require(present_core == ({'evidence', v2.RULES_KIND} if m['recovery'] else core), error)
        missing = []
        for key in required - self.entries.keys():
            kind, hid, _ = key
            require(kind != 'detail' or state.batch.hosts[hid]['host_state'] != 'COMPLETE', error)
            missing.append(dict(path='/'.join(v3._slot(*key, native=self.native)[0]), reason_code=(
                'REQUIRED_DETAIL_MISSING' if kind == 'detail' else
                'BATCH_MANIFEST_UNAVAILABLE' if kind == 'batch' else 'REQUIRED_ARTIFACT_MISSING')))
        require(m['missing_artifacts'] == sorted(missing, key=lambda row: row['path'])
                and self.entries[(v2.RULES_KIND, None, None)]['sha256'] == m['producer_rules_sha256']
                and self.entries[('evidence', None, None)]['sha256'] == state.batch.evidence_sha256, error)
        if saved is not None:
            require(self.entries[('rules', None, None)]['sha256'] == m['rules_sha256'] == m['producer_rules_sha256']
                    and self.entries[('assessed', None, None)]['sha256'] == state.batch.assessed_sha256
                    and self.entries[('cff', None, None)]['sha256'] == state.batch.cff_sha256, error)

    def check(self, published, crypto, assets, summary):
        from tools import run_store_v2 as v2
        pair = (published.manifest['run_kind'], published.manifest['source'])
        run_store.require(pair == (('NATIVE_SCAN', evidence._native_v3_source()) if self.native
                                  else ('SYNTHETIC', v2.SOURCE))
                          and self.published is self.state.published is self.state.batch.published is published
                          and self.crypto is self.state.batch.crypto_projection is crypto
                          and self.assets is self.state.batch.asset_projection is assets
                          and self.summary is self.state.summary is summary,
                          'PORTAL_PAYLOAD_INVALID')

    def parts(self, published, row):
        from tools import run_store_v3 as v3
        key = (row['kind'], row['host_id'], row['slot'])
        run_store.require(published is self.published and self.entries.get(key) is row,
                          'PORTAL_PAYLOAD_INVALID')
        parts, cap = v3._slot(*key, native=self.native)
        path = '/'.join(parts)
        raw = published.artifacts[path]
        run_store.require(path == row['path'] and type(raw) is bytes and 0 < len(raw) == row['size'] <= cap,
                          'PORTAL_PAYLOAD_INVALID')
        return parts, cap


def _artifact_parts(published, item, *, portal_v5, producer_v2, v3_context=None):
    if v3_context is not None:
        run_store.require(type(v3_context) is _V3RenderContext and portal_v5 and not producer_v2,
                          'PORTAL_PAYLOAD_INVALID')
        return v3_context.parts(published, item)
    parts, cap = run_store._slot(item['kind'], item['host_id'], item['slot'], producer_v2=producer_v2)
    path = '/'.join(parts)
    run_store.require(path == item['path'] and path in published.artifacts, 'INVALID_ARTIFACT_LINK')
    if portal_v5:
        if item['kind'] == 'detail':
            run_store.require(item['host_id'] in published.manifest['expected_host_ids'],
                              'INVALID_ARTIFACT_LINK')
        run_store.require(type(published.artifacts[path]) is bytes and
                          len(published.artifacts[path]) == item['size'] <= cap,
                          'INVALID_ARTIFACT_LINK')
    return parts, cap


def _artifact_label(kind, producer_v2, *, v3_context=None):
    if v3_context is not None and v3_context.native and kind == 'native-run-facts':
        return 'Native run facts'
    return 'Producer rules' if (producer_v2 or v3_context is not None) and kind == 'producer-rules' else _LABELS[kind]


def _view(published, *, portal_v5=False, v3_context=None):
    """Project only a validated PublishedRun; callers cannot supply raw JSON."""
    producer_v2 = _v5_producer(published, portal_v5)
    m, doc, assessed, artifacts = published
    by_host = Counter(c['host_id'] for c in doc['collections'])
    hosts = []
    collectors = []
    for host in m['hosts']:
        hid = host['host_id']
        hosts.append({k: host[k] for k in ('host_id', 'target_id', 'host_state',
                      'reason_code', 'attempted', 'attempt_status', 'dispatch_intent')} |
                     {'scopes': by_host[hid]})
        if m['flags'] is not None:
            terminal = host['terminal']
            rows = {} if terminal is None else {
                run_store.NATIVE_COLLECTORS.get(c['collector_id'], c['collector_id']): c
                for c in terminal['collectors']}
            for collector, requested in sorted(m['flags'][hid].items()):
                row = rows.get(collector)
                collectors.append({'host_id': hid, 'target_id': host['target_id'],
                                   'collector': collector, 'requested': requested,
                                   'state': row['state'] if row is not None else None,
                                   'reason': row['reason_code'] if row is not None else None,
                                   'rc': row['rc'] if row is not None else None,
                                   'scopes': len(row['collection_ids']) if row is not None else None})
    links = []
    for item in m['artifacts']:
        # Only validated, present slots; construct the relative href from the
        # closed Store slot grammar, never an Evidence/metadata URL.
        parts, _ = _artifact_parts(published, item, portal_v5=portal_v5, producer_v2=producer_v2,
                                   v3_context=v3_context)
        path = '/'.join(parts)
        label = _artifact_label(item['kind'], producer_v2, v3_context=v3_context)
        links.append({'path': path, 'label': label, 'size': item['size'],
                      'version': item['format_version']})
    gaps = Counter((c['collection_state'], c['reason_code']) for c in doc['collections']
                   if c['collection_state'] != 'COLLECTED')
    algorithm_counts = Counter((row['algorithm']['family'], row['algorithm']['primitive'])
                               for row in doc['evidence'] if row['algorithm'] is not None)
    claims = [] if assessed is None else assessed['claims']
    claim_counts = Counter((c['level'], c['assessment_state']) for c in claims)
    result = {'run': {k: m[k] for k in ('run_id', 'run_kind', 'publication_state', 'run_state',
                    'reason_code', 'recovery', 'source', 'started_at', 'finished_at', 'recorded_at',
                    'profile', 'evidence_schema_version', 'rule_version', 'rules_sha256',
                    'batch_contract', 'batch_rc', 'batch_missing_reason')},
            'host_counts': [(s, m['counts'][s]) for s in evidence.HOST_STATES],
            'expected': len(m['expected_host_ids']), 'hosts': hosts,
            'collection_total': len(doc['collections']),
            'coverage': _counts((c['collection_state'] for c in doc['collections']), evidence.ACQUISITIONS),
            'gaps': [(state, reason, count) for (state, reason), count in sorted(gaps.items())],
            'flags_known': m['flags'] is not None, 'collectors': collectors,
            'assessed': assessed is not None, 'claim_total': len(claims),
            'levels': [{'level': level, 'label': label,
                        'counts': [claim_counts[level, s] for s in evidence.ASSESSMENTS],
                        'total': sum(claim_counts[level, s] for s in evidence.ASSESSMENTS)}
                       for level, label in zip(evidence.LEVELS, _LEVELS)],
            'assessment_states': evidence.ASSESSMENTS,
            'findings': _counts((f['assessment_state'] for f in assessed['findings'])
                                if assessed is not None else (), evidence.ASSESSMENTS),
            'finding_total': len(assessed['findings']) if assessed is not None else 0,
            'runtime': _observations(doc, 'RUNTIME_CAPABILITY', 'supported',
                                      ('SUPPORTED', 'UNSUPPORTED', 'UNKNOWN')),
            'negotiation': _observations(doc, 'AUTHORIZED_NEGOTIATION', 'outcome',
                                         ('NEGOTIATED', 'REJECTED', 'UNKNOWN', 'ERROR', 'TIMEOUT')),
            'algorithm_counts': [(family, primitive, count)
                                 for (family, primitive), count in sorted(algorithm_counts.items())],
            'links': links, 'missing': m['missing_artifacts'],
            'optional_missing': [_LABELS[k] for k, (name, _) in run_store.FILES.items()
                                 if k in ('assessed', 'rules', 'cff') and name not in artifacts
                                 and not any(x['path'] == name for x in m['missing_artifacts'])]}
    if portal_v5:
        result['producer_v2'] = producer_v2
        if producer_v2 or v3_context is not None:
            result['run'].update(producer_rules_sha256=m['producer_rules_sha256'],
                                 producer_rules_version=m['producer_rules_version'])
    return result


def _render(published):
    try:
        env = Environment(loader=FileSystemLoader(str(_TEMPLATES)), autoescape=True,
                          undefined=StrictUndefined, keep_trailing_newline=True)
        out = bytearray()
        for chunk in env.get_template('run_index.html.j2').generate(v=_view(published)):
            raw = chunk.encode('utf-8')
            run_store.require(len(raw) <= _MAX_HTML - len(out), 'PORTAL_SIZE_LIMIT')
            out.extend(raw)
        return bytes(out), _render_css()
    except (OSError, TemplateError, UnicodeError):
        raise run_store.StoreError('PORTAL_RENDER_ERROR') from None


def _render_css(*, limit=None):
    # CSS is common to all three versions, so v3 verification does not need
    # to render an unrelated legacy index (or apply its HTML limits).
    try:
        cap = _MAX_CSS if limit is None else min(_MAX_CSS, limit)
        run_store.require(cap > 0, 'PORTAL_SIZE_LIMIT')
        with (_TEMPLATES / 'portal.css').open('rb') as f:
            css = f.read(cap + 1)
        run_store.require(0 < len(css) <= cap, 'PORTAL_SIZE_LIMIT')
        css.decode('utf-8')
        return css
    except (OSError, UnicodeError):
        raise run_store.StoreError('PORTAL_RENDER_ERROR') from None


# Host pages use a closed vocabulary and explicit typed data fields. Neither
# legacy text nor an opaque source reference determines a link or a verdict.
_SECTIONS = (('platform', 'OS / platform / packages / tools'),
             ('runtime', 'OpenSSL / runtime capability'),
             ('policy', 'Crypto policy / FIPS'), ('ssh', 'SSH'),
             ('certificates', 'Certificates / public keys'),
             ('tls', 'TLS service observations'), ('other', 'Other / unknown evidence'))
_COLLECTOR_SECTIONS = {'pqc-platform': 'platform', 'pqc-openssl-runtime': 'runtime',
                       'pqc-crypto-policy': 'policy', 'pqc-ssh-posture': 'ssh',
                       'pqc-cert-assets': 'certificates', 'packages': 'platform',
                       'openssl': 'runtime', 'crypto_policy': 'policy', 'sshd': 'ssh',
                       'ssh_host_keys': 'ssh', 'system_certs': 'certificates',
                       'nginx_certs': 'certificates', 'tls_services': 'tls'}
_LEGACY_SECTIONS = {'platform': 'platform', 'packages': 'platform',
                    'openssl-version': 'runtime', 'tls-groups': 'runtime',
                    'system-certificates': 'certificates', 'nginx-certificates': 'certificates',
                    'ssh-host-keys': 'ssh', 'tls-services': 'tls',
                    'crypto-policy': 'policy', 'sshd-config': 'ssh'}
_FIELDS = {
    'PLATFORM_INFO': ('os_family', 'os_version', 'distribution', 'major', 'minor', 'patch',
                      'architecture', 'platform_status'),
    'PACKAGE_INVENTORY': ('name', 'version', 'present', 'release', 'architecture'),
    'TOOL_AVAILABILITY': ('tool_id', 'lookup_scope', 'available'),
    'RUNTIME_CAPABILITY': ('capability', 'supported'),
    'EFFECTIVE_CONFIGURATION': ('setting', 'effective_value', 'allowed'),
    'AUTHORIZED_NEGOTIATION': ('outcome',), 'OBSERVED_USAGE': ('outcome',),
    'ASSET_METADATA': ('name', 'version'),
    'COLLECTION_SUMMARY': ('scope', 'attempted', 'coverage', 'observation_count', 'applicable'),
    'LEGACY_OBSERVATION': ('field',),
}
_LEGACY_FIELDS = frozenset(('original-collected-at', 'os-distribution', 'release', 'architecture',
    'openssl-version-result', 'tls-group-result', 'tls-group', 'public-key-algorithm',
    'public-key-type', 'signature-algorithm', 'public-key-bits', 'algorithm', 'nginx-present',
    'legacy-tls-port', 'tls-protocol', 'key-exchange', 'cipher', 'peer-signature',
    'server-signature', 'crypto-policy-result', 'sshd-crypto-lines-count',
    'sshd-crypto-lines-commented-count'))
_LEGACY_PACKAGE_FIELDS = frozenset(('rpm-release', 'rpm-architecture', 'rpm-epoch'))


def _collection_section(row):
    if row['collector_id'] == 'legacy-import' and row['source']['source_kind'] == 'LEGACY_IMPORT':
        return _LEGACY_SECTIONS.get(row['scope_key'], 'other')
    return _COLLECTOR_SECTIONS.get(row['collector_id'], 'other')


def _section(row, collection, asset):
    kind = row['evidence_kind']
    if kind in ('PLATFORM_INFO', 'PACKAGE_INVENTORY', 'TOOL_AVAILABILITY'):
        return 'platform'
    if kind == 'AUTHORIZED_NEGOTIATION':
        return {'SSH': 'ssh', 'TLS': 'tls'}[row['data']['conditions']['protocol']]
    section = _collection_section(collection)
    if kind == 'RUNTIME_CAPABILITY':
        return 'ssh' if section == 'ssh' else 'runtime'
    if asset and asset['asset_kind'] in ('certificate', 'public-key', 'public_key'):
        return 'ssh' if section == 'ssh' and asset['asset_kind'] != 'certificate' else 'certificates'
    return section


def _facts(row, collection):
    kind, data = row['evidence_kind'], row['data']
    facts = [(key, data.get(key)) for key in _FIELDS.get(kind, ())]
    if kind == 'LEGACY_OBSERVATION':
        # Only the reviewed legacy field vocabulary has a display value.
        field = data['field']
        if (collection['collector_id'] == 'legacy-import' and
                row['source']['source_kind'] == 'LEGACY_IMPORT' and
                (field in _LEGACY_FIELDS or
                 (field in _LEGACY_PACKAGE_FIELDS and collection['scope_key'] == 'packages'))):
            facts.append(('value', data['value']))
        else:
            facts.append(('value', 'Not displayed (unclassified legacy field)'))
    if kind in ('AUTHORIZED_NEGOTIATION', 'OBSERVED_USAGE'):
        fields = ('protocol', 'endpoint_ref', 'context_ref', 'authorization_ref') if kind == 'AUTHORIZED_NEGOTIATION' else (
            'method', 'business_source_ref', 'started_at', 'finished_at')
        facts.extend((key, data['conditions'][key]) for key in fields)
    return facts


def _host_views(published, overview, *, portal_v5=False, v3_context=None):
    producer_v2 = _v5_producer(published, portal_v5)
    m, doc, assessed, artifacts = published
    ids = m['expected_host_ids']
    run_store.require(len(ids) <= 1000 and ids == sorted(set(ids)) and
                      all(re.fullmatch(r'h-[0-9a-f]{64}', hid) for hid in ids), 'PORTAL_HOST_IDS')
    by_host = {hid: {key: [] for key in ('collections', 'assets', 'evidence', 'claims', 'findings',
                                       'collectors', 'links', 'missing')} for hid in ids}
    for key in ('collections', 'assets', 'evidence'):
        for row in doc[key]:
            by_host[row['host_id']][key].append(row)
    if assessed is not None:
        for key in ('claims', 'findings'):
            for row in assessed[key]:
                by_host[row['subject']['host_id']][key].append(row)
    for row in overview['collectors']:
        by_host[row['host_id']]['collectors'].append(row)
    run_links, run_missing = [], []
    for item in m['artifacts']:
        parts, _ = _artifact_parts(published, item, portal_v5=portal_v5, producer_v2=producer_v2,
                                   v3_context=v3_context)
        path = '/'.join(parts)
        link = {'path': '../' + path, 'label': _artifact_label(item['kind'], producer_v2, v3_context=v3_context), 'slot': item['slot']}
        (run_links if item['host_id'] is None else by_host[item['host_id']]['links']).append(link)
    for item in m['missing_artifacts']:
        parts = item['path'].split('/')
        if len(parts) == 3 and parts[0] == 'details' and parts[1] in by_host:
            by_host[parts[1]]['missing'].append(item)
        else:
            run_missing.append(item)
    hosts = sorted(overview['hosts'], key=lambda h: h['host_id'])
    run_store.require([h['host_id'] for h in hosts] == ids, 'PORTAL_HOST_IDS')
    views = []
    for i, h in enumerate(hosts):
        hid = h['host_id']; rows = by_host[hid]
        sections = {key: {'key': key, 'title': title, 'collections': [], 'assets': [], 'evidence': []}
                    for key, title in _SECTIONS}
        collections = {c['collection_id']: c for c in rows['collections']}
        assets = {a['asset_id']: a for a in rows['assets']}
        evidence_sections = {}
        for row in rows['evidence']:
            c = collections[row['collection_id']]
            section = _section(row, c, assets.get(row['asset_id']))
            evidence_sections[row['evidence_id']] = section
            sections[section]['evidence'].append({**row, 'facts': _facts(row, c)})
        for c in rows['collections']:
            groups = {evidence_sections[x] for x in c['evidence_ids']}
            section = next(iter(groups)) if len(groups) == 1 else _collection_section(c)
            sections[section]['collections'].append(c)
        for a in rows['assets']:
            groups = {evidence_sections[x] for x in a['evidence_ids']}
            section = next(iter(groups)) if len(groups) == 1 else (
                'certificates' if a['asset_kind'] in ('certificate', 'public-key', 'public_key') else 'other')
            sections[section]['assets'].append(a)
        # Present rows only; the validated model owns every identity/backref.
        # Do not manufacture empty facts, nor use opaque text as hrefs.
        views.append({**h, 'sections': list(sections.values()), 'collectors': rows['collectors'],
            'claims': rows['claims'], 'findings': rows['findings'], 'assessed': assessed is not None,
            'coverage': _counts((c['collection_state'] for c in rows['collections']), evidence.ACQUISITIONS),
            'previous': hosts[i-1] if i else None, 'next': hosts[i+1] if i+1 < len(hosts) else None,
            'links': rows['links'], 'missing': rows['missing'], 'run_links': run_links,
            'run_missing': run_missing, 'optional_missing': overview['optional_missing']})
    return hosts, views


def _render_v2(published, marker, css):
    return _render_pages(published, marker, css, history=False)


def _render_v3(published, marker, css):
    return _render_pages(published, marker, css, history=True)


def _render_v4(published, marker, css):
    return _render_pages(published, marker, css, history=True, crypto=True)


def _crypto_backlinks(projection):
    # Invert only the reviewed A membership sets. No host/group cross-product
    # and no new algorithm/library relation. Unresolved claims link to their
    # explicit unresolved section, never to a guessed group.
    from tools import portal_indexes as indexes
    links = defaultdict(set)
    count = 0

    def add(ref, prefix, href):
        nonlocal count
        indexes._id(ref, prefix)
        count += 1
        run_store.require(count <= indexes._MAX_MEMBERSHIPS, 'CRYPTO_INDEX_SIZE_LIMIT')
        links[ref].add(href)

    for name, prefix in (('algorithms', 'alg-'), ('libraries', 'lib-')):
        data = projection[name]
        for group in data['groups']:
            gid = indexes._id(group['id'], prefix)
            href = name + '.html#' + gid
            run_store.require(group['backlink'] == href, 'INVALID_CRYPTO_INDEX_PUBLICATION')
            for field, ref_prefix in (('host_ids', 'h-'), ('asset_ids', 'a-'),
                                      ('evidence_ids', 'e-'), ('claim_ids', 'cl-')):
                for ref in group[field]:
                    add(ref, ref_prefix, href)
        for cid in data['unresolved_claim_ids']:
            claim = projection['claims'][cid]
            href = name + '.html#unresolved-claims'
            add(cid, 'cl-', href)
            add(claim['subject']['host_id'], 'h-', href)
            if claim['subject'].get('asset_id') is not None:
                add(claim['subject']['asset_id'], 'a-', href)
            for eid in claim['evidence_ids']:
                add(eid, 'e-', href)
    return {ref: sorted(hrefs) for ref, hrefs in links.items()}


def _render_pages(published, marker, css, *, history, crypto=False):
    """Bounded buffers for one fixed generation, before any writes."""
    try:
        env = Environment(loader=FileSystemLoader(str(_TEMPLATES)), autoescape=True,
                          undefined=StrictUndefined, keep_trailing_newline=True)
        v = _view(published)
        hosts, views = _host_views(published, v)
        remaining = _MAX_TOTAL_HTML
        pages = {}
        backlinks = {}
        if crypto:
            from tools import portal_indexes as indexes
            projection, index_pages = indexes.render_crypto_indexes(published)
            run_store.require(set(index_pages) == set(_CRYPTO_PAGES),
                              'INVALID_CRYPTO_INDEX_PUBLICATION')
            # Serialize exactly the same A projection that rendered both pages.
            # A owns the bounded canonical JSON encoding (no second inference).
            raw = indexes._bounded_bytes(projection)
            run_store.require(len(raw) <= _MAX_CRYPTO_JSON, 'CRYPTO_INDEX_SIZE_LIMIT')
            pages[_CRYPTO_JSON] = raw
            for name in _CRYPTO_PAGES:
                raw = index_pages[name]
                run_store.require(len(raw) <= min(_MAX_HTML, remaining), 'PORTAL_SIZE_LIMIT')
                pages[name] = raw
                remaining -= len(raw)
            backlinks = _crypto_backlinks(projection)
        def page(template, *, prefix=b'', **context):
            nonlocal remaining
            limit = min(_MAX_HTML, remaining)
            run_store.require(len(prefix) <= limit, 'PORTAL_SIZE_LIMIT')
            out = bytearray(prefix)
            for chunk in env.get_template(template).generate(
                    v=v, portal_v2=True, portal_v3=history, portal_v4=crypto,
                    crypto_backlinks=backlinks, **context):
                raw = chunk.encode('utf-8')
                run_store.require(len(raw) <= limit - len(out), 'PORTAL_SIZE_LIMIT')
                out.extend(raw)
            remaining -= len(out)
            return bytes(out)
        index = page('run_index.html.j2', prefix=_CRYPTO_MARKER if crypto else
                     _HISTORY_MARKER if history else b'')
        pages['hosts.html'] = page('hosts.html.j2', nested=True, hosts=hosts)
        for host in views:
            pages[host['host_id'] + '.html'] = page('host.html.j2', nested=True, host=host)
        receipt = run_store._json_bytes({'format': 4 if crypto else 3 if history else 2, 'run_id': v['run']['run_id'],
            'manifest_sha256': _digest(marker), 'index_sha256': _digest(index), 'css_sha256': _digest(css),
            'pages': [{'name': name, 'size': len(raw), 'sha256': _digest(raw)}
                      for name, raw in sorted(pages.items())]}, _MAX_RECEIPT)
        return index, pages, receipt
    except (OSError, TemplateError, UnicodeError):
        raise run_store.StoreError('PORTAL_RENDER_ERROR') from None


def _v5_download_context(downloads, rid, ids, raw):
    # Only fixed relative names are admitted to the templates. The assembler
    # has already bound every row to the corresponding actual buffer.
    batch, pairs = downloads
    names = ('algorithms.csv', 'asset_indexes.json', 'certificates.csv', 'scan_summary.json', 'summary.csv')

    def check(rows, expected, owner):
        run_store.require(type(rows) is tuple and len(rows) == len(expected), 'PORTAL_PAYLOAD_INVALID')
        for row, name in zip(rows, expected):
            run_store.require(type(row) is dict and set(row) == {'name', 'size', 'sha256', 'run_id', 'host_id'}
                and row['name'] == name and row['run_id'] == rid and row['host_id'] == owner
                and type(row['size']) is int and row['size'] > 0 and type(row['sha256']) is str
                and re.fullmatch(r'[0-9a-f]{64}', row['sha256']) is not None, 'PORTAL_PAYLOAD_INVALID')

    check(batch, names, None)
    run_store.require(type(pairs) is dict and set(pairs) == set(ids), 'PORTAL_PAYLOAD_INVALID')
    for hid in ids:
        check(pairs[hid], (hid + '.cbom.json', hid + '.cbom.provenance.json'), hid)
    batch = tuple(sorted((*batch, dict(name=_CRYPTO_JSON, size=len(raw), sha256=_digest(raw),
        run_id=rid, host_id=None)), key=lambda row: row['name']))
    return batch, pairs


def _render_v5_core(published, projection, *, page_limit, html_limit, bundle_limit, json_limit,
                    downloads=None, reverse_inputs=None, portal_v6=False, v3_context=None, report_only=False):
    """Fixed private root/nested buffers, no receipt, marker, or publication.

    Only the trusted assembler supplies the existing verified projection and
    remaining byte budgets. No path, additional Store.open or reassessment.
    """
    from tools import portal_indexes as indexes
    run_store.require(type(report_only) is bool and (not report_only or v3_context is not None),
                      'PORTAL_PAYLOAD_INVALID')
    presentation = {'report_only': True} if report_only else {}
    run_store.require(type(portal_v6) is bool and
                      (not portal_v6 or (downloads is not None and reverse_inputs is not None)),
                      'PORTAL_PAYLOAD_INVALID')
    if v3_context is not None:
        run_store.require(type(v3_context) is _V3RenderContext and not portal_v6
                          and downloads is v3_context.state.downloads
                          and type(reverse_inputs) is tuple and len(reverse_inputs) == 2,
                          'PORTAL_PAYLOAD_INVALID')
        v3_context.check(published, projection, *reverse_inputs)
    try:
        v = _view(published, portal_v5=True, v3_context=v3_context)
        hosts, views = _host_views(published, v, portal_v5=True, v3_context=v3_context)
        run_store.require(projection['run_id'] == v['run']['run_id'] and
                          set(projection['hosts']) <= set(published.manifest['expected_host_ids']),
                          'INVALID_CRYPTO_INDEX_PUBLICATION')
        expected_hosts = {h['host_id']: h for h in hosts}
        for hid, row in projection['hosts'].items():
            h = expected_hosts[hid]
            run_store.require(row['host_id'] == hid and row['href'] == indexes._href(hid) and
                              row['target_id'] == h['target_id'] and row['host_state'] == h['host_state'],
                              'INVALID_CRYPTO_INDEX_PUBLICATION')
        raw = indexes._bounded_bytes(projection, limit=min(json_limit, _MAX_CRYPTO_JSON, bundle_limit))
        remaining = bundle_limit - len(raw)
        css = _render_css(limit=remaining)
        remaining -= len(css)
        html = min(html_limit, _MAX_TOTAL_HTML)
        page_cap = min(page_limit, _MAX_HTML)
        pages = {_CRYPTO_JSON: raw}
        navigation = downloads is not None
        if navigation:
            # The trusted assembler supplied fixed metadata for the actual
            # B1/B2 buffers. Add the sixth export from this exact JSON buffer.
            batch_downloads, host_downloads = _v5_download_context(
                downloads, v['run']['run_id'], published.manifest['expected_host_ids'], raw)
        else:
            batch_downloads, host_downloads = (), {}
        pivots = None
        if reverse_inputs is not None:
            run_store.require(navigation and type(reverse_inputs) is tuple and len(reverse_inputs) == 2,
                              'PORTAL_PAYLOAD_INVALID')
            pivots = indexes._reverse_pivot_context(published, projection, *reverse_inputs)
            run_store.require(pivots.run_id == v['run']['run_id'] and
                              pivots.expected_hosts == tuple(published.manifest['expected_host_ids']),
                              'PORTAL_PAYLOAD_INVALID')
        crypto_pages = indexes._render_crypto_projection(projection, page_limit=page_cap,
                                                       total_limit=min(html, remaining), pivots=pivots, **presentation)
        run_store.require(set(crypto_pages) == set(_CRYPTO_PAGES), 'INVALID_CRYPTO_INDEX_PUBLICATION')
        for name in _CRYPTO_PAGES:
            raw = crypto_pages[name]
            run_store.require(len(raw) <= min(page_cap, html, remaining), 'PORTAL_SIZE_LIMIT')
            pages[name] = raw
            html -= len(raw)
            remaining -= len(raw)
        backlinks = _crypto_backlinks(projection)
        env = Environment(loader=FileSystemLoader(str(_TEMPLATES)), autoescape=True,
                          undefined=StrictUndefined, keep_trailing_newline=True)

        def page(template, **context):
            nonlocal html, remaining
            root_v6 = portal_v6 and template == 'run_index.html.j2'
            root_v7 = v3_context is not None and template == 'run_index.html.j2'
            # Only the root template changes; nested templates receive their
            # existing context. The assembler already reserved total marker bytes.
            marker_size = len(_V7_MARKER) if root_v7 else len(_V6_MARKER) if root_v6 else 0
            limit = min(page_cap - marker_size, html, remaining)
            out = bytearray()
            mode = {'portal_v7': True} if (root_v7 or (v3_context is not None and template == 'host.html.j2')) else {'portal_v6': True} if root_v6 else {}
            for chunk in env.get_template(template).generate(
                    v=v, portal_v2=True, portal_v3=True, portal_v4=True, portal_v5=True,
                    crypto_backlinks=backlinks, private_navigation=navigation, **mode, **presentation, **context):
                raw = chunk.encode('utf-8')
                run_store.require(len(raw) <= limit - len(out), 'PORTAL_SIZE_LIMIT')
                out.extend(raw)
            html -= len(out)
            remaining -= len(out)
            return bytes(out)

        index = page('run_index.html.j2', batch_downloads=batch_downloads, host_downloads=host_downloads)
        pages['hosts.html'] = page('hosts.html.j2', nested=True, hosts=hosts)
        for host in views:
            pages[host['host_id'] + '.html'] = page('host.html.j2', nested=True, host=host,
                batch_downloads=batch_downloads,
                host_downloads=host_downloads[host['host_id']] if navigation else (),
                reverse_backlinks=pivots.host_links.get(host['host_id'], {}) if pivots is not None else {})
        return index, css, pages
    except (OSError, TemplateError, UnicodeError):
        raise run_store.StoreError('PORTAL_RENDER_ERROR') from None


def _v5_layout(published):
    """Fixed derived names and limits, never obtained from a receipt/path."""
    return _v5_layout_ids(published.manifest['expected_host_ids'])


def _v5_layout_ids(ids, *, limit=1000):
    from tools import portal_generation_c as assembler
    run_store.require(type(ids) is list and 0 < len(ids) <= limit,
                      'PORTAL_PAYLOAD_INVALID')
    for hid in ids:
        run_store._id(hid)
    run_store.require(ids == sorted(set(ids)), 'PORTAL_PAYLOAD_INVALID')
    html = {'index.html', 'hosts.html', 'algorithms.html', 'libraries.html',
            'certificates.html', 'services.html', 'findings.html', 'coverage.html',
            *(hid + '.html' for hid in ids)}
    json_names = {'crypto_indexes.json', 'asset_indexes.json', 'scan_summary.json'}
    csv = {'summary.csv', 'algorithms.csv', 'certificates.csv'}
    pairs = [(hid + '.cbom.json', hid + '.cbom.provenance.json') for hid in ids]
    caps = {name: min(_MAX_HTML, assembler._MAX_HTML) for name in html}
    caps.update({name: assembler._MAX_JSON for name in json_names})
    caps.update({name: assembler._MAX_CSV for name in csv})
    caps.update({name: assembler._MAX_CBOM_PAIR for pair in pairs for name in pair})
    caps.update({'portal.css': _MAX_CSS, _RECEIPT: _MAX_V5_RECEIPT})
    run_store.require(len(caps) == 16 + 3 * len(ids), 'PORTAL_PAYLOAD_INVALID')
    return caps, html, csv, pairs


def _v6_layout(published):
    """V5's fixed typed layout plus one bounded HTML slot."""
    from tools import portal_generation_c as assembler
    caps, html, csv, pairs = _v5_layout(published)
    caps['search.html'] = min(_MAX_HTML, assembler._MAX_HTML)
    html.add('search.html')
    run_store.require(len(caps) == 17 + 3 * len(published.manifest['expected_host_ids']),
                      'PORTAL_PAYLOAD_INVALID')
    return caps, html, csv, pairs


def _v7_layout(ids):
    """Closed layout for actual V3 expected hosts, never receipt supplied."""
    from tools import portal_generation_c as assembler
    caps, html, csv, pairs = _v5_layout_ids(ids, limit=10)
    caps['search.html'] = min(_MAX_HTML, assembler._MAX_HTML)
    caps[_CRYPTO_JSON] = min(caps[_CRYPTO_JSON], _MAX_CRYPTO_JSON)
    html.add('search.html')
    run_store.require(len(caps) == 17 + 3 * len(ids), 'PORTAL_PAYLOAD_INVALID')
    return caps, html, csv, pairs


def _v5_check_sizes(layout, sizes):
    """Also accepts a partial admitted set; count each fixed slot once."""
    from tools import portal_generation_c as assembler
    caps, html, csv, pairs = layout
    run_store.require(sizes.keys() <= caps.keys() and
                      all(type(n) is int and n >= 0 for n in sizes.values()),
                      'PORTAL_PAYLOAD_INVALID')
    pair_sizes = [sum(sizes.get(name, 0) for name in pair) for pair in pairs]
    run_store.require(all(n <= caps[name] for name, n in sizes.items()) and
                      sum(sizes.get(name, 0) for name in html) <=
                      min(_MAX_TOTAL_HTML, assembler._MAX_HTML_TOTAL) and
                      sum(sizes.get(name, 0) for name in csv) <= assembler._MAX_CSV_TOTAL and
                      all(n <= assembler._MAX_CBOM_PAIR for n in pair_sizes) and
                      sum(pair_sizes) <= assembler._MAX_CBOM_TOTAL and
                      sum(sizes.values()) <= assembler._MAX_BUNDLE,
                      'PORTAL_PAYLOAD_SIZE_LIMIT')
    run_store.require(all(n > 0 for n in sizes.values()), 'PORTAL_PAYLOAD_INVALID')


def _render_v5(published, marker):
    return _render_typed(published, marker, portal_v6=False)


def _render_v6(published, marker):
    return _render_typed(published, marker, portal_v6=True)


def _render_v7(published, marker):
    return _render_typed(published, marker, portal_v6=False, portal_v7=True)


def _render_typed(published, marker, *, portal_v6, portal_v7=False):
    # Complete navigable reverse-pivot payload; only V6 adds the search slot.
    # Import lazily: the assembler imports this renderer.
    from tools import portal_generation_c as assembler
    run_store.require(type(portal_v6) is bool and type(portal_v7) is bool and
                      not (portal_v6 and portal_v7), 'PORTAL_PAYLOAD_INVALID')
    layout = (_v7_layout(published.manifest['expected_host_ids']) if portal_v7 else
              _v6_layout(published) if portal_v6 else _v5_layout(published))
    prefix = _V7_MARKER if portal_v7 else _V6_MARKER if portal_v6 else _V5_MARKER
    full = (assembler._assemble_v3_render_payload(published) if portal_v7 else
            assembler._assemble_v6_render_payload(published) if portal_v6 else
            assembler._assemble_v5_render_payload(published, navigation=True, reverse_pivots=True))
    pages = full.files
    run_store.require(full.run_id == published.manifest['run_id'] and
                      set(pages) == set(layout[0]) - {'index.html', 'portal.css', _RECEIPT} and
                      all(type(raw) is bytes and raw for raw in
                          (full.index, full.css, *pages.values())), 'PORTAL_PAYLOAD_INVALID')
    # Charge the marker before allocating the marked index. The original
    # assembler has already bounded all private buffers. No full-bundle copy.
    sizes = {name: len(raw) for name, raw in pages.items()}
    sizes.update({'index.html': len(full.index) + len(prefix), 'portal.css': len(full.css)})
    _v5_check_sizes(layout, sizes)
    index = prefix + full.index
    receipt_value = {'format': 7 if portal_v7 else 6 if portal_v6 else 5, 'run_id': full.run_id, 'manifest_sha256': _digest(marker),
                     'index_sha256': _digest(index), 'css_sha256': _digest(full.css),
                     'pages': [{'name': name, 'size': len(raw), 'sha256': _digest(raw)}
                               for name, raw in sorted(pages.items())]}
    try:
        receipt = run_store._json_bytes(receipt_value, min(_MAX_V5_RECEIPT,
                                        assembler._MAX_BUNDLE - sum(sizes.values())))
    except run_store.StoreError as exc:
        if exc.code == 'SIZE_LIMIT':
            raise run_store.StoreError('PORTAL_PAYLOAD_SIZE_LIMIT') from None
        raise
    sizes[_RECEIPT] = len(receipt)
    _v5_check_sizes(layout, sizes)
    return index, full.css, pages, receipt


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _file_signature(fd, name, device):
    s = run_store._check_file_stat(os.stat(name, dir_fd=fd, follow_symlinks=False), device)
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _index_stat(fd, device):
    return _file_signature(fd, 'index.html', device)


def _replace_v1_index(fd, device, old, new, signature, *, recheck=None):
    """Replace only the proven old stable index, never an arbitrary file."""
    def check():
        if recheck is not None:
            recheck()
        if old is None:
            run_store.require(not run_store._exists(fd, 'index.html'), 'PORTAL_OUTPUT_COLLISION')
        else:
            run_store.require(_index_stat(fd, device) == signature and
                              run_store._read(fd, 'index.html', device, _MAX_HTML) == old and
                              _index_stat(fd, device) == signature, 'PORTAL_OUTPUT_COLLISION')
    check()
    temp = '.portal-index-' + secrets.token_hex(16)
    out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                  os.O_CLOEXEC, 0o600, dir_fd=fd)
    try:
        try:
            os.fchmod(out, 0o600)  # Only the exclusively created inode.
            run_store._stat_file(out, device)
            view = memoryview(new)
            while view:
                count = os.write(out, view)
                run_store.require(count > 0, 'STORE_IO')
                view = view[count:]
            run_store._sync(out)
        finally:
            os.close(out)
        check()
        if old is None:
            run_store._rename_noreplace(fd, temp, fd, 'index.html')
        else:
            os.replace(temp, 'index.html', src_dir_fd=fd, dst_dir_fd=fd)
        run_store._sync(fd)  # failure is DURABILITY_UNCONFIRMED, never rollback
    finally:
        if run_store._exists(fd, temp):
            os.unlink(temp, dir_fd=fd)
            run_store._sync(fd)


def _page_cap(name):
    if name == _RECEIPT:
        return _MAX_RECEIPT
    if name == _CRYPTO_JSON:
        return _MAX_CRYPTO_JSON
    return _MAX_HTML


def _generation(fd, device, pages, receipt, *, complete, signatures=None, caps=None):
    expected = set(pages) | {_RECEIPT}
    present = set(run_store._entries(fd, len(expected)))
    run_store.require(present <= expected, 'PORTAL_GENERATION_COLLISION')
    if complete or _RECEIPT in present:
        run_store.require(present == expected, 'PORTAL_GENERATION_INCOMPLETE')
    for name in sorted(present):
        raw = receipt if name == _RECEIPT else pages[name]
        if signatures is not None:
            signature = _file_signature(fd, name, device)
            run_store.require(signature == signatures.setdefault(name, signature), 'ARTIFACT_CHANGED')
        cap = _page_cap(name) if caps is None else caps[name]
        run_store.require(run_store._read(fd, name, device, cap) == raw,
                          'PORTAL_OUTPUT_COLLISION')
        if signatures is not None:
            run_store.require(_file_signature(fd, name, device) == signature, 'ARTIFACT_CHANGED')
    if caps is not None:
        run_store._check_dir(fd, device)
        run_store.require(set(run_store._entries(fd, len(expected))) == present and
                          all(_file_signature(fd, name, device) == signatures[name]
                              for name in present), 'ARTIFACT_CHANGED')
    return present


def _publish_portal(fd, device, old, index, css, pages, receipt, refresh, *,
                    generation=_GENERATION, recheck=None, previous=None, caps=None, expected_index=None):
    run_store.require(generation in (_GENERATION, _HISTORY_GENERATION, _CRYPTO_GENERATION,
                                     _V5_GENERATION, _V6_GENERATION, _V7_GENERATION), 'PORTAL_OUTPUT_COLLISION')
    v7 = generation == _V7_GENERATION
    v5 = generation in (_V5_GENERATION, _V6_GENERATION, _V7_GENERATION)
    run_store.require(v5 == (caps is not None), 'PORTAL_PAYLOAD_INVALID')
    strict = generation == _CRYPTO_GENERATION or v5
    signatures = {} if strict else None
    def verify(gen, *, complete):
        kwargs = {'caps': caps} if v5 else {}
        return _generation(gen, device, pages, receipt, complete=complete,
                           signatures=signatures, **kwargs)
    # Preflight the entire fixed output set before creating anything. Receipt
    # bytes are compared with our deterministic expected value, not parsed as
    # an authority for opening paths.
    css_exists = run_store._exists(fd, 'portal.css')
    index_exists = run_store._exists(fd, 'index.html')
    css_signature = _file_signature(fd, 'portal.css', device) if strict and css_exists else None
    def check_css():
        run_store.require(run_store._read(fd, 'portal.css', device, _MAX_CSS) == css,
                          'PORTAL_OUTPUT_COLLISION')
        if strict:
            run_store.require(_file_signature(fd, 'portal.css', device) == css_signature,
                              'ARTIFACT_CHANGED')
    if css_exists:
        check_css()
    signature = None
    current = None
    if index_exists:
        run_store.require(css_exists, 'PORTAL_OUTPUT_COLLISION')
        signature = _index_stat(fd, device)
        current = run_store._read(fd, 'index.html', device, _MAX_HTML)
        run_store.require(_index_stat(fd, device) == signature, 'ARTIFACT_CHANGED')
        run_store.require(current == index or (not v7 and refresh and current == old), 'PORTAL_OUTPUT_COLLISION')
    if v5:
        run_store.require(((current, signature) if index_exists else None) == expected_index, 'ARTIFACT_CHANGED')
    complete = current == index
    if previous is not None:
        previous()
    if recheck is not None:
        recheck()
    gen = None
    try:
        present = set()
        if run_store._exists(fd, generation):
            gen = run_store._open_dir(fd, generation, device)
            present = verify(gen, complete=complete)
        else:
            run_store.require(not complete, 'PORTAL_GENERATION_INCOMPLETE')
        if complete:
            # Re-confirm directory durability on retry, without rewriting files.
            run_store._sync(gen)
            run_store._sync(fd)
            run_store.require(_entry_identity(fd, generation) == _identity(gen) and
                              _current_index(fd, device) == (current, signature) and
                              run_store._read(fd, 'portal.css', device, _MAX_CSS) == css,
                              'ARTIFACT_CHANGED')
            if recheck is not None:
                recheck()
            if strict:
                check_css()
                verify(gen, complete=True)
                run_store.require(_entry_identity(fd, generation) == _identity(gen) and
                                  _current_index(fd, device) == (current, signature), 'ARTIFACT_CHANGED')
            return
        if not css_exists:
            run_store._write(fd, 'portal.css', css, device)
            if strict:
                css_signature = _file_signature(fd, 'portal.css', device)
        if gen is None:
            gen = run_store._mkdir(fd, generation, device)
        for name, content in sorted(pages.items()):
            if name not in present:
                run_store._write(gen, name, content, device)
        # Verify exact page bytes and closed set before sealing the receipt.
        present = verify(gen, complete=False)
        run_store.require(set(pages) <= present, 'PORTAL_GENERATION_INCOMPLETE')
        if _RECEIPT not in present:
            run_store._write(gen, _RECEIPT, receipt, device)
        verify(gen, complete=True)
        run_store._sync(gen)
        # Ensure the generation is still the directory pinned above.
        check = run_store._open_dir(fd, generation, device)
        try:
            run_store.require(_identity(check) == _identity(gen), 'ARTIFACT_CHANGED')
        finally:
            os.close(check)
        check_css()
        def before_index():
            if previous is not None:
                previous()
            if recheck is not None:
                recheck()
            check_css()
            # Recheck the sealed generation's identity at the stable switch.
            check = run_store._open_dir(fd, generation, device)
            try:
                run_store.require(_identity(check) == _identity(gen), 'ARTIFACT_CHANGED')
                if strict:
                    verify(check, complete=True)
                    run_store.require(_entry_identity(fd, generation) == _identity(check),
                                      'ARTIFACT_CHANGED')
            finally:
                os.close(check)
        if v7:
            run_store.require(not index_exists, 'PORTAL_OUTPUT_COLLISION')
            run_store._write(fd, 'index.html', index, device, before_publish=before_index)
            before_index()
            run_store.require(_current_index(fd, device)[0] == index, 'ARTIFACT_CHANGED')
        elif index_exists:
            _replace_v1_index(fd, device, old, index, signature, recheck=before_index)
        elif v5:
            # Recheck after the new index temp is fsynced, immediately before
            # the no-replace stable switch, just as on an upgrade.
            _replace_v1_index(fd, device, None, index, None, recheck=before_index)
        else:
            before_index()
            run_store._write(fd, 'index.html', index, device)
    finally:
        if gen is not None:
            os.close(gen)


def _identity(fd):
    s = os.fstat(fd)
    return s.st_dev, s.st_ino


def _current_index(fd, device):
    if not run_store._exists(fd, 'index.html'):
        return None
    signature = _index_stat(fd, device)
    raw = run_store._read(fd, 'index.html', device, _MAX_HTML)
    run_store.require(_index_stat(fd, device) == signature, 'ARTIFACT_CHANGED')
    return raw, signature


def _entry_identity(fd, name):
    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    return st.st_dev, st.st_ino


def _core_signatures(fd, device, published, *, portal_v5=False):
    if type(portal_v5) is not bool:
        raise run_store.StoreError('INVALID_PUBLICATION')
    if portal_v5:
        try:
            return _slot_signatures(fd, device, published, portal_v5=True)
        except OSError:
            raise run_store.StoreError('ARTIFACT_CHANGED') from None
    return _slot_signatures(fd, device, published)


def _slot_signatures(fd, device, published, *, portal_v5=False):
    # Only validated fixed Store slots. Include each detail directory identity
    # as well as its file metadata; no recursive walk or arbitrary path read.
    producer_v2 = _v5_producer(published, portal_v5)
    result = {name: _file_signature(fd, name, device)
              for name in ('run_manifest.json', 'journal.json')}
    if portal_v5:
        run_store.require(run_store._read(fd, 'run_manifest.json', device, run_store.MAX_MANIFEST)
                          == run_store._json_bytes(published.manifest), 'ARTIFACT_CHANGED')
    for row in published.manifest['artifacts']:
        if not portal_v5:
            parts, _ = run_store._slot(row['kind'], row['host_id'], row['slot'])
            with run_store._directory(fd, parts[:-1], device) as parent:
                result['/'.join(parts)] = (_identity(parent), _file_signature(parent, parts[-1], device))
            continue
        parts, cap = _artifact_parts(published, row, portal_v5=True, producer_v2=producer_v2)
        path = '/'.join(parts)
        # Capture every pinned directory in the closed slot, not just the
        # immediate parent. No traversal outside the validated slot grammar.
        chain = [_identity(fd)]
        current = os.dup(fd)
        try:
            for part in parts[:-1]:
                nxt = run_store._open_dir(current, part, device)
                os.close(current)
                current = nxt
                chain.append(_identity(current))
            sig = _file_signature(current, parts[-1], device)
            raw = run_store._read(current, parts[-1], device, cap, row['size'])
            run_store.require(raw == published.artifacts[path] and
                              _digest(raw) == row['sha256'] and
                              _file_signature(current, parts[-1], device) == sig, 'ARTIFACT_CHANGED')
            result[path] = (tuple(chain), sig)
        finally:
            os.close(current)
    if portal_v5:
        for name in ('run_manifest.json', 'journal.json'):
            run_store.require(_file_signature(fd, name, device) == result[name], 'ARTIFACT_CHANGED')
    return result


def _v5_core_signatures(fd, device, published):
    signatures = _core_signatures(fd, device, published, portal_v5=True)
    if run_store._is_producer_v2(published.manifest):
        # The independent frozen rules are not an indexed output slot, but
        # Store.open binds them to the public rules. Preserve their identity too.
        name = run_store._PRODUCER_RULES_FROZEN
        sig = _file_signature(fd, name, device)
        raw = run_store._read(fd, name, device, run_store._MAX_PRODUCER_RULES)
        run_store.require(raw == published.artifacts[run_store._PRODUCER_RULES_FILE] and
                          _file_signature(fd, name, device) == sig, 'ARTIFACT_CHANGED')
        signatures[name] = sig
    return signatures


class _PinnedStore(run_store.RunStore):
    # The actual inherited Store.open must use the same run AND lock inode as
    # its outer pinned reader. Shared with Catalog; no new reader contract.
    expected = None

    @contextmanager
    def _locked_run(self, rid, *, shared):
        with super()._locked_run(rid, shared=shared) as (fd, lock):
            if self.expected is not None:
                run_store.require(shared and self.expected == (rid, _identity(fd), _identity(lock)),
                                  'ARTIFACT_CHANGED')
            yield fd, lock


def _render_v7_in_store(report_root, store, run_id, refresh, *, catalog_check):
    from tools import run_store_v3 as v3
    device = store._device
    with store._locked_v3_run(run_id, shared=True) as (fd, lock, pinned):
        current = _current_index(fd, device)
        if current is None and catalog_check is None:
            return False
        # A stable V7 never falls back or overwrites an earlier/foreign marker.
        run_store.require(current is None or current[0].startswith(_V7_MARKER), 'PORTAL_OUTPUT_COLLISION')
        def root_check():
            pinned()
            root = run_store._root(report_root)
            try:
                run_store.require(_identity(root) == _identity(store._fd), 'ARTIFACT_CHANGED')
            finally:
                os.close(root)
            if catalog_check is not None: catalog_check()
        published, binding = v3._read_bound(store, run_id, fd, lock, root_check)
        index, css, pages, receipt = _render_v7(published, binding.raw['run_manifest.json'])
        binding.recheck(store, fd, lock, root_check, check_derived=True)
        if current is not None:
            run_store.require(current[0] == index, 'PORTAL_OUTPUT_COLLISION')
    with store._locked_v3_run(run_id, shared=False) as (fd, lock, pinned):
        def recheck():
            pinned()
            root = run_store._root(report_root)
            try:
                run_store.require(_identity(root) == _identity(store._fd), 'ARTIFACT_CHANGED')
            finally:
                os.close(root)
            if catalog_check is not None: catalog_check()
        def checked():
            binding.recheck(store, fd, lock, recheck)
        binding.recheck(store, fd, lock, recheck, check_derived=True)
        run_store.require(_current_index(fd, device) == current, 'ARTIFACT_CHANGED')
        _publish_portal(fd, device, None, index, css, pages, receipt, refresh,
                        generation=_V7_GENERATION, recheck=checked,
                        caps=_v7_layout(published.manifest['expected_host_ids'])[0], expected_index=current)
        checked()
    return True


def _render_in_store(report_root, store, run_id, refresh, history, *, crypto=False,
                     portal_v5=False, portal_search=False, portal_v7=False, catalog_check=None):
    """One run-only attempt, or a fresh attempt under a pinned catalog lock.

    False requests the catalog-first path. It is returned only before any
    publication work and after the run lock is released by the context.
    """
    if portal_v7:
        return _render_v7_in_store(report_root, store, run_id, refresh, catalog_check=catalog_check)
    device = store._device
    with store._locked_run(run_id, shared=True) as (fd, lock):
        current = _current_index(fd, device)
        existing_v3 = current is not None and current[0].startswith(_HISTORY_MARKER)
        existing_v4 = current is not None and current[0].startswith(_CRYPTO_MARKER)
        existing_v5 = current is not None and current[0].startswith(_V5_MARKER)
        existing_v6 = current is not None and current[0].startswith(_V6_MARKER)
        v6 = portal_search or existing_v6
        v5 = v6 or portal_v5 or existing_v5  # common typed V5/V6 Store admission
        strict = v5 or crypto or existing_v4
        if catalog_check is None and not existing_v6 and (
                v6 or (not existing_v5 and
                       (v5 or (not existing_v4 and (crypto or (history and not existing_v3)))))):
            return False
        identity, lock_identity = _identity(fd), _identity(lock)
        run_store.require(run_store._exists(fd, 'run_manifest.json'), 'INCOMPLETE_RUN')
        marker = run_store._read(fd, 'run_manifest.json', device, run_store.MAX_MANIFEST)
        journal_raw = run_store._read(fd, 'journal.json', device, run_store.MAX_MANIFEST)
        if strict:
            # A nested shared Store.open is still the actual authority. The
            # outer pinned run and lock remain held during the identity capture.
            if v5:
                header = run_store._loads(marker)
                run_store.require(type(header) is dict and header.get('manifest_version') == '1.0.0',
                                  'UNSUPPORTED_MANIFEST_VERSION')
                run_store.require(_entry_identity(store._fd, run_id) == identity and
                                  _entry_identity(fd, '.writer.lock') == lock_identity,
                                  'ARTIFACT_CHANGED')
                # Bind the actual Store.open nested lock to the pinned lease.
                store.expected = (run_id, identity, lock_identity)
                try:
                    published = store.open(run_id)
                finally:
                    store.expected = None
                run_store.require(_entry_identity(store._fd, run_id) == identity and
                                  _entry_identity(fd, '.writer.lock') == lock_identity,
                                  'ARTIFACT_CHANGED')
            else:
                published = store.open(run_id)
            core_signatures = (_v5_core_signatures(fd, device, published) if v5 else
                               _core_signatures(fd, device, published))
            run_store.require(run_store._read(fd, 'run_manifest.json', device, run_store.MAX_MANIFEST) == marker and
                              run_store._read(fd, 'journal.json', device, run_store.MAX_MANIFEST) == journal_raw,
                              'ARTIFACT_CHANGED')
    if not strict:
        published = store.open(run_id)
    run_store.require(marker == run_store._json_bytes(published.manifest), 'ARTIFACT_CHANGED')
    old = None
    previous_generation = None
    if v5:
        generation = _V6_GENERATION if v6 else _V5_GENERATION
        existing_target = existing_v6 if v6 else existing_v5
        if current is not None and not existing_target:
            run_store.require(refresh, 'PORTAL_OUTPUT_COLLISION')
            if existing_v5:
                # Only reachable on V5 -> V6. Prove the actual prior bytes
                # with the old renderer and its own typed caps, not legacy caps.
                old, css, old_pages, old_receipt = _render_v5(published, marker)
                previous_generation = (_V5_GENERATION, old_pages, old_receipt)
            elif existing_v4 or existing_v3:
                css = _render_css()
                render = _render_v4 if existing_v4 else _render_v3
                old, old_pages, old_receipt = render(published, marker, css)
                previous_generation = (_CRYPTO_GENERATION if existing_v4 else _HISTORY_GENERATION,
                                       old_pages, old_receipt)
            else:
                old, css = _render(published)
                if current[0] != old:
                    old, old_pages, old_receipt = _render_v2(published, marker, css)
                    previous_generation = _GENERATION, old_pages, old_receipt
            run_store.require(current[0] == old, 'PORTAL_OUTPUT_COLLISION')
        render = _render_v6 if v6 else _render_v5
        index, css, pages, receipt = render(published, marker)
        if existing_target:
            run_store.require(current[0] == index, 'PORTAL_OUTPUT_COLLISION')
    elif existing_v4:
        css = _render_css()
        index, pages, receipt = _render_v4(published, marker, css)
        run_store.require(current[0] == index, 'PORTAL_OUTPUT_COLLISION')
        generation = _CRYPTO_GENERATION
    elif crypto:
        generation = _CRYPTO_GENERATION
        css = _render_css()
        if current is not None:
            run_store.require(refresh, 'PORTAL_OUTPUT_COLLISION')
            if existing_v3:
                old, old_pages, old_receipt = _render_v3(published, marker, css)
                previous_generation = _HISTORY_GENERATION, old_pages, old_receipt
            else:
                old, css = _render(published)
                if current[0] != old:
                    old, old_pages, old_receipt = _render_v2(published, marker, css)
                    previous_generation = _GENERATION, old_pages, old_receipt
            run_store.require(current[0] == old, 'PORTAL_OUTPUT_COLLISION')
        index, pages, receipt = _render_v4(published, marker, css)
    elif existing_v3:
        # No downgrade, and no dependency on current root catalog state.
        css = _render_css()
        index, pages, receipt = _render_v3(published, marker, css)
        run_store.require(current[0] == index, 'PORTAL_OUTPUT_COLLISION')
        generation = _HISTORY_GENERATION
    elif history:
        generation = _HISTORY_GENERATION
        css = _render_css()
        if current is not None:
            run_store.require(refresh, 'PORTAL_OUTPUT_COLLISION')
            old, css = _render(published)
            if current[0] != old:
                old, old_pages, old_receipt = _render_v2(published, marker, css)
                run_store.require(current[0] == old, 'PORTAL_OUTPUT_COLLISION')
                previous_generation = _GENERATION, old_pages, old_receipt
        index, pages, receipt = _render_v3(published, marker, css)
    else:
        generation = _GENERATION
        old, css = _render(published)
        index, pages, receipt = _render_v2(published, marker, css)
    with store._locked_run(run_id, shared=False) as (fd, lock):
        def recheck():
            store._check()
            root = run_store._root(report_root)
            try:
                run_store.require(_identity(root) == _identity(store._fd), 'ARTIFACT_CHANGED')
            finally:
                os.close(root)
            run_store._check_dir(fd, device)
            run_store._stat_file(lock, device)
            run_store.require(_identity(fd) == identity == _entry_identity(store._fd, run_id) and
                              _identity(lock) == lock_identity == _entry_identity(fd, '.writer.lock'),
                              'ARTIFACT_CHANGED')
            if catalog_check is not None:
                catalog_check()
        def current_core():
            return (_v5_core_signatures(fd, device, published) if v5 else
                    _core_signatures(fd, device, published))
        def recheck_core():
            if strict:
                run_store.require(current_core() == core_signatures, 'ARTIFACT_CHANGED')
            run_store.require(run_store._read(fd, 'run_manifest.json', device, run_store.MAX_MANIFEST)
                              == marker, 'ARTIFACT_CHANGED')
            run_store.require(run_store._read(fd, 'journal.json', device, run_store.MAX_MANIFEST)
                              == journal_raw, 'ARTIFACT_CHANGED')
            journal = run_store._journal(run_store._unseal(journal_raw, run_store.MAX_MANIFEST), run_id)
            # Actual frozen-scope and complete core-byte verification, with no
            # new assessment. For v4 also repeat at the stable switch.
            run_store._read_publication(fd, device, published.manifest, run_id,
                                        frozen_scope=journal['scope'], verified=published)
            if strict:
                run_store.require(current_core() == core_signatures, 'ARTIFACT_CHANGED')
        recheck()
        run_store.require(_current_index(fd, device) == current, 'ARTIFACT_CHANGED')
        recheck_core()
        previous = None
        if previous_generation is not None:
            old_name, old_pages, old_receipt = previous_generation
            old_identity = None
            old_signatures = {} if strict else None
            old_caps = _v5_layout(published)[0] if old_name == _V5_GENERATION else None
            def previous():
                nonlocal old_identity
                with run_store._directory(fd, (old_name,), device) as gen:
                    actual = _identity(gen)
                    run_store.require(old_identity is None or actual == old_identity,
                                      'ARTIFACT_CHANGED')
                    _generation(gen, device, old_pages, old_receipt, complete=True,
                                signatures=old_signatures, caps=old_caps)
                    run_store.require(_entry_identity(fd, old_name) == actual,
                                      'ARTIFACT_CHANGED')
                    old_identity = actual
        def checked():
            recheck()
            if strict:
                recheck_core()
        layout = _v6_layout if v6 else _v5_layout
        kwargs = {'caps': layout(published)[0], 'expected_index': current} if v5 else {}
        _publish_portal(fd, device, old, index, css, pages, receipt, refresh,
                        generation=generation, recheck=checked, previous=previous, **kwargs)
    return True


@run_store._public
def render_run(report_root, run_id, *, refresh_portal=False, with_history=False,
               with_crypto_indexes=False, with_portal_v5=False, with_portal_search=False,
               with_portal_v7=False):
    """Default v2; explicit v3/v4/v5/v6 require a coherent, shared-locked catalog.

    Exact current v6 is never downgraded and needs no catalog for no-op proof.
    Exact current v5 is never downgraded and needs no catalog for no-op proof.
    Exact current v4 retains that behavior unless explicitly upgraded to v5.
    Exact current v3 retains its no-op unless explicitly upgraded to v4.
    Only an authorized refresh can replace a proven old stable index.
    """
    run_store.require(type(refresh_portal) is bool, 'INVALID_REFRESH_FLAG')
    run_store.require(type(with_history) is bool, 'INVALID_HISTORY_FLAG')
    run_store.require(type(with_crypto_indexes) is bool, 'INVALID_CRYPTO_INDEXES_FLAG')
    run_store.require(type(with_portal_v5) is bool, 'INVALID_PORTAL_V5_FLAG')
    run_store.require(type(with_portal_search) is bool, 'INVALID_PORTAL_SEARCH_FLAG')
    run_store.require(type(with_portal_v7) is bool, 'INVALID_PORTAL_V7_FLAG')
    with _PinnedStore(report_root) as store:
        root_identity = _identity(store._fd)
        done = _render_in_store(report_root, store, run_id, refresh_portal, with_history,
                                crypto=with_crypto_indexes, portal_v5=with_portal_v5,
                                portal_search=with_portal_search, portal_v7=with_portal_v7)
    if not done:
        # Lazy fixed import: Catalog also imports this renderer for exact proof.
        # All run locks from the probe have been released, before taking the
        # shared catalog lock. Use its pinned Store for the entire publication.
        from tools import run_catalog
        with run_catalog._history_root(report_root) as (store, check):
            run_store.require(_identity(store._fd) == root_identity, 'ARTIFACT_CHANGED')
            run_store.require(_render_in_store(report_root, store, run_id, refresh_portal,
                                               with_history, crypto=with_crypto_indexes,
                                               portal_v5=with_portal_v5, portal_search=with_portal_search,
                                               portal_v7=with_portal_v7, catalog_check=check),
                              'CATALOG_RECOVERY_REQUIRED')
    return Path(report_root) / run_id / 'index.html'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Render a private published Run dashboard offline',
                                     allow_abbrev=False)
    parser.add_argument('--report-root', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--refresh-portal', action='store_true')
    parser.add_argument('--with-history', action='store_true')
    parser.add_argument('--with-crypto-indexes', action='store_true')
    parser.add_argument('--with-portal-v5', action='store_true')
    parser.add_argument('--with-portal-search', action='store_true')
    parser.add_argument('--with-portal-v7', action='store_true')
    args = parser.parse_args(argv)
    try:
        render_run(args.report_root, args.run_id, refresh_portal=args.refresh_portal,
                   with_history=args.with_history, with_crypto_indexes=args.with_crypto_indexes,
                   with_portal_v5=args.with_portal_v5, with_portal_search=args.with_portal_search,
                   with_portal_v7=args.with_portal_v7)
    except run_store.StoreError as exc:
        print(exc.code, file=sys.stderr)
        return 1
    print('PORTAL_RENDERED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
