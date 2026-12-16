"""One-host detached V7 layout harness only, not renderer, browser or NFS evidence.

Synthetic payloads exercise path, anchor and byte closure, not report schemas.
Cross-Run History, Store data and publication receipts are not delivered.
"""
import json
import posixpath
from hashlib import sha256
from html.parser import HTMLParser
from urllib.parse import urlsplit

import pytest


RUN = 'native-' + '1' * 32
HOST = 'h-' + '2' * 64
GEN = 'portal-v7/'
HOME = 'index.html'
CSS = 'portal.css'
HOST_PAGE = GEN + HOST + '.html'
# Independent allowlist: tools/render_portal.py:_v7_layout minus the Store receipt,
# as in tests/integration/test_portal_v3_render_payload.py:_check_render.
PAGES = {GEN + name + '.html' for name in (
    'hosts', 'search', 'algorithms', 'libraries', 'certificates', 'services', 'findings', 'coverage')}
DOWNLOADS = {GEN + name for name in (
    'crypto_indexes.json', 'asset_indexes.json', 'scan_summary.json', 'summary.csv',
    'algorithms.csv', 'certificates.csv', HOST + '.cbom.json', HOST + '.cbom.provenance.json')}
EXPECTED = {HOME, CSS, HOST_PAGE} | PAGES | DOWNLOADS


def _page(css, links, extra=''):
    anchors = ''.join(f'<a href="{href}">{href}</a>' for href in links)
    return (f'<!doctype html><title>Fixture</title><link rel="stylesheet" href="{css}">'
            f'<h1 id="{RUN}">{RUN}</h1>{extra}{anchors}').encode()


@pytest.fixture
def _source():
    files = {'portal.css': b'body { color: navy; }'}
    for name in ('crypto_indexes', 'asset_indexes', 'scan_summary'):
        files[GEN + name + '.json'] = json.dumps({'run_id': RUN, 'fixture': name}).encode()
    for name in ('summary', 'algorithms', 'certificates'):
        files[GEN + name + '.csv'] = f'run_id,fixture\n{RUN},{name}\n'.encode()
    bom = b'{"components":[],"services":[]}'
    files[GEN + HOST + '.cbom.json'] = bom
    files[GEN + HOST + '.cbom.provenance.json'] = json.dumps({
        'run_id': RUN, 'host_id': HOST, 'bom_sha256': sha256(bom).hexdigest()}).encode()
    downloads = sorted(path[len(GEN):] for path in files if path.startswith(GEN))
    files[HOST_PAGE] = _page('../portal.css', ['../index.html', *downloads], f'<h2 id="{HOST}">Host</h2>')
    for name in ('hosts', 'search', 'coverage', 'services', 'findings', 'certificates', 'libraries', 'algorithms'):
        links = ['../index.html']
        if name in ('hosts', 'search'):
            links.append(HOST + '.html#' + HOST)
        files[GEN + name + '.html'] = _page('../portal.css', links)
    files[HOME] = _page('portal.css', sorted(p for p in files if p.startswith(GEN)),
                        '<p>Cross-Run History: out of scope</p>')
    return files


class _Page(HTMLParser):
    def __init__(self, raw):
        super().__init__()
        self.links, self.styles, self.ids = [], [], set()
        self.feed(raw.decode())
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        assert tag != 'base'
        if 'id' in attrs:
            self.ids.add(attrs['id'])
        if tag == 'a':
            self.links.append(attrs['href'])
        if tag == 'link':
            assert attrs['rel'] == 'stylesheet'
            self.styles.append(attrs['href'])


def _check_closure(source, detached):
    assert set(source) == EXPECTED and set(detached) == EXPECTED, 'path inventory'
    for path, raw in detached.items():
        assert type(raw) is bytes and raw
        assert sha256(raw).digest() == sha256(source[path]).digest(), 'changed bytes: ' + path
    pages = {p: _Page(detached[p]) for p in EXPECTED if p.endswith('.html')}
    for path, page in pages.items():
        assert RUN in page.ids
        assert page.styles == ['portal.css' if path == HOME else '../portal.css']
        targets = set()
        for href in page.links:
            ref = urlsplit(href)
            assert ref.path and not (ref.scheme or ref.netloc or ref.query or ref.path.startswith('/'))
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), ref.path))
            assert target in EXPECTED, (path, href)
            if ref.fragment:
                assert target in pages and ref.fragment in pages[target].ids, 'missing anchor'
            targets.add(target)
        if path == HOME:
            assert targets == EXPECTED - {HOME, CSS}
        else:
            assert HOME in targets
        if path == HOST_PAGE:
            assert DOWNLOADS <= targets
        if path in (GEN + 'hosts.html', GEN + 'search.html'):
            assert HOST + '.html#' + HOST in page.links
    assert json.loads(detached[GEN + 'scan_summary.json'])['run_id'] == RUN
    prov = json.loads(detached[GEN + HOST + '.cbom.provenance.json'])
    assert (prov['run_id'], prov['host_id']) == (RUN, HOST)
    assert prov['bom_sha256'] == sha256(detached[GEN + HOST + '.cbom.json']).hexdigest()


def test_fixture_complete(_source):
    _check_closure(_source, _source.copy())


@pytest.mark.parametrize('missing', [GEN + 'search.html', HOST_PAGE, CSS, GEN + HOST + '.cbom.json'])
def test_fixture_missing(_source, missing):
    detached = _source.copy()
    del detached[missing]
    with pytest.raises(AssertionError, match='path inventory'):
        _check_closure(_source, detached)


def test_fixture_extra_store_file(_source):
    with pytest.raises(AssertionError, match='path inventory'):
        _check_closure(_source, {**_source, 'journal.json': b'{}'})


def test_fixture_changed_download(_source):
    with pytest.raises(AssertionError, match='changed bytes'):
        _check_closure(_source, {**_source, GEN + 'summary.csv': b'run_id,fixture\n'})


def test_fixture_broken_anchor_even_when_bytes_match(_source):
    page = GEN + 'search.html'
    _source[page] = _source[page].replace(b'#h-', b'#old-')
    with pytest.raises(AssertionError, match='missing anchor'):
        _check_closure(_source, _source.copy())
