"""Synthetic byte handoff only, not rendering, links, real NFS, or Store QA."""

import hashlib
import os

import pytest

from tools import portal_tree_delivery as delivery


@pytest.fixture
def sample(tmp_path):
    tmp_path.chmod(0o700)
    src = tmp_path / 'local'
    dest = tmp_path / 'destination'
    src.mkdir(mode=0o700)
    dest.mkdir(mode=0o700)
    (src / 'portal-v7').mkdir(mode=0o700)
    host = 'h-' + 'a' * 64
    rid = 'native-' + '1' * 32
    stamp = '20261217T032100Z'
    names = ['hosts.html', 'algorithms.html', 'libraries.html', 'certificates.html',
             'services.html', 'coverage.html', 'findings.html', 'search.html',
             'asset_indexes.json', 'crypto_indexes.json', 'scan_summary.json',
             'algorithms.csv', 'certificates.csv', 'summary.csv', host + '.html',
             host + '.cbom.json', host + '.cbom.provenance.json']
    paths = ['index.html', 'portal.css'] + ['portal-v7/' + n for n in names]
    content = {p: (rid + ':' + p).encode() for p in paths}
    content['index.html'] += b'x' * 65536
    for path, data in content.items():
        (src / path).write_bytes(data)
        (src / path).chmod(0o600)
    entries = tuple(dict(name=p, size=len(data), sha256=hashlib.sha256(data).hexdigest())
                    for p, data in sorted(content.items()))
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)

    def deliver():
        return delivery._deliver_fixture(fd, stamp=stamp, run_id=rid, expected_run_id=rid,
                                         expected_host_ids=[host], entries=entries)

    try:
        yield deliver, dest / f'{stamp}-{rid}', content
        assert _contents(src) == content
        assert os.path.samestat(os.fstat(fd), tmp_path.stat())
    finally:
        os.close(fd)


def _contents(tree):
    return {p.relative_to(tree).as_posix(): p.read_bytes() for p in tree.rglob('*') if p.is_file()}


def test_deliver(sample):
    deliver, run, content = sample
    assert deliver() == 'PUBLISHED'
    assert {p.name for p in run.iterdir()} == {'portal'}
    assert _contents(run / 'portal') == content


def test_existing_reservation(sample):
    deliver, run, _ = sample
    run.mkdir(mode=0o700)
    (run / 'portal').mkdir(mode=0o700)
    (run / 'portal/index.html').write_bytes(b'prior')
    assert deliver() == 'NOT_PUBLISHED'
    assert _contents(run) == {'portal/index.html': b'prior'}
    assert not (run / '.partial').exists()


def test_copy_failure(sample, monkeypatch):
    deliver, run, _ = sample
    original = delivery._copy

    def copy(src, dst, rows, pins):
        if 'index.html' in rows:
            raise OSError('synthetic copy interruption')
        original(src, dst, rows, pins)

    monkeypatch.setattr(delivery, '_copy', copy)
    assert deliver() == 'NOT_PUBLISHED'
    assert (run / '.partial/portal-v7/hosts.html').is_file()
    assert not (run / 'portal').exists()


def test_readback_failure(sample, monkeypatch):
    deliver, run, content = sample
    original = delivery._verify

    def verify(fd, leaf, *args):
        if leaf == 'portal':
            raise OSError('synthetic readback uncertainty')
        original(fd, leaf, *args)

    monkeypatch.setattr(delivery, '_verify', verify)
    assert deliver() == 'UNCONFIRMED'
    assert _contents(run / 'portal') == content
