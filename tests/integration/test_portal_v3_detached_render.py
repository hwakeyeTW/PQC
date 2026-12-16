"""One verified synthetic V3 snapshot at a time; private render only, no NFS or browser."""
from copy import deepcopy
from hashlib import sha256
import json
import posixpath
from urllib.parse import urlsplit

import pytest

import test_portal_search as search
import test_portal_v3_payload as a
import test_portal_v3_projections as fixtures
import test_portal_v3_render_payload as v7
from tools import portal_generation_c as ca, run_store


class _HTML(search.HTML):
    def __init__(self, raw):
        self.text = []
        super().__init__(raw)
        self.close()

    def handle_data(self, data):
        self.text.append(data)


def _check_private_slot_paths(pub, payload):
    paths = set(pub.artifacts) | {row['path'] for row in pub.manifest['missing_artifacts']}
    assert paths
    tokens = paths | {posixpath.basename(path) for path in paths}
    html = {'index.html': payload.index,
            **{name: raw for name, raw in payload.files.items() if name.endswith('.html')}}
    for name, raw in html.items():
        page = _HTML(raw)
        text = ''.join(page.text)
        hrefs = [attrs['href'] for _, attrs in page.tags if 'href' in attrs]
        for token in tokens:
            assert token not in text, (name, token)
            assert all(token not in href for href in hrefs), (name, token)


def test_report_only_v7(tmp_path, monkeypatch):
    root = tmp_path / 'reports'
    root.mkdir(mode=0o700)
    pub = fixtures.publish(root, a.combined()[:1], monkeypatch)
    before, saved = fixtures.disk_snapshot(root), deepcopy(pub)
    hid, = pub.manifest['expected_host_ids']
    connected = ca._assemble_v3_render_payload(pub)
    original, _ = v7._check_render(pub, connected, ca._assemble_v3_payload(pub))
    # The connected validator reads absent categories through a defaultdict.
    original['portal-v7/search.html'] = search.HTML(connected.files['search.html'])
    with pytest.raises(run_store.StoreError, match='^PORTAL_PAYLOAD_INVALID$'):
        ca._assemble_v3_render_payload(pub, report_only=1)
    report = ca._assemble_v3_render_payload(pub, report_only=True)
    assert ca._assemble_v3_render_payload(pub, report_only=False) == connected
    assert pub == saved and fixtures.disk_snapshot(root) == before
    assert report.run_id == connected.run_id and report.css == connected.css
    pages = {'hosts', 'search', 'algorithms', 'libraries', 'certificates', 'services',
             'findings', 'coverage', hid}
    downloads = {'crypto_indexes.json', 'asset_indexes.json', 'scan_summary.json',
                 'summary.csv', 'algorithms.csv', 'certificates.csv',
                 hid + '.cbom.json', hid + '.cbom.provenance.json'}
    assert set(report.files) == downloads | {name + '.html' for name in pages}
    assert all(report.files[n] == connected.files[n] for n in downloads)
    _check_private_slot_paths(pub, report)
    bundle = {'index.html': report.index, 'portal.css': report.css,
              **{'portal-v7/' + name: raw for name, raw in report.files.items()}}
    assert report.entries == tuple(dict(name=n, size=len(b), sha256=sha256(b).hexdigest())
                                   for n, b in sorted(bundle.items()))
    parsed = {p: search.HTML(b) for p, b in bundle.items() if p.endswith('.html')}
    assert parsed.keys() == original.keys()
    for path, page in parsed.items():
        home = path == 'index.html'
        assert b'Cross-Run History: out of scope' in bundle[path]
        assert b'Use the History breadcrumb' not in bundle[path]
        assert page.ids == original[path].ids and page.rows == original[path].rows
        history = '../index.html' if home else '../../index.html'
        external = {history} | {('' if home else '../') + name for name in pub.artifacts}
        assert page.links == [link for link in original[path].links if link not in external]
        styles = [attrs['href'] for tag, attrs in page.tags if tag == 'link']
        assert styles == ['portal.css' if home else '../portal.css']
        assert all(tag != 'base' and not {'src', 'srcset', 'action', 'formaction'} & attrs.keys()
                   for tag, attrs in page.tags)
        targets = set()
        for href in page.links + styles:
            ref = urlsplit(href)
            assert href and '%' not in href and chr(92) not in href
            assert not (ref.scheme or ref.netloc or ref.query or ref.path.startswith('/'))
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), ref.path)) if ref.path else path
            assert target in bundle, (path, href)
            if ref.fragment:
                assert target in parsed and ref.fragment in parsed[target].ids, (path, href)
            targets.add(target)
        if home:
            assert targets == set(bundle)
        else:
            assert 'index.html' in targets
    assert hid + '.html' in parsed['portal-v7/hosts.html'].links
    assert hid + '.html#' + hid in parsed['portal-v7/search.html'].links
    assert downloads <= set(parsed['portal-v7/' + hid + '.html'].links)

    recovery_root = tmp_path / 'recovery'
    recovery_root.mkdir(mode=0o700)
    recovered = v7._noncomplete(recovery_root, monkeypatch, 'recovery')
    recovery_before = fixtures.disk_snapshot(recovery_root)
    missing = recovered.manifest['missing_artifacts']
    host_gaps = [row for row in missing if row['path'].startswith('details/')]
    batch_gaps = [row for row in missing if not row['path'].startswith('details/')]
    assert host_gaps and batch_gaps
    recovered_connected = ca._assemble_v3_render_payload(recovered)
    recovered_report = ca._assemble_v3_render_payload(recovered, report_only=True)
    _check_private_slot_paths(recovered, recovered_report)
    expected_summary = recovered_connected.files['scan_summary.json']
    assert recovered_report.files['scan_summary.json'] == expected_summary
    assert json.loads(expected_summary)['missing_artifacts'] == missing
    for row in missing:
        path = row['path'].encode()
        label = ('Required artifact missing: ' + row['reason_code']).encode()
        assert path in recovered_connected.index
        assert path in recovered_connected.files['coverage.html']
        assert label in recovered_report.index
        assert label in recovered_report.files['coverage.html']
        host_ids = ([row['path'].split('/')[1]] if row in host_gaps
                    else recovered.manifest['expected_host_ids'])
        for owner in host_ids:
            assert path in recovered_connected.files[owner + '.html']
            assert label in recovered_report.files[owner + '.html']
    assert fixtures.disk_snapshot(recovery_root) == recovery_before

    monkeypatch.setattr(ca, '_MAX_BUNDLE', sum(map(len, bundle.values())) - 1)
    with pytest.raises(run_store.StoreError, match='^PORTAL_PAYLOAD_SIZE_LIMIT$'):
        ca._assemble_v3_render_payload(pub, report_only=True)
