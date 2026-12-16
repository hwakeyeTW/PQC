"""Synthetic byte handoff only, not rendering, links, real NFS, or Store QA."""

import hashlib
import os
import stat
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from tools import portal_tree_delivery as delivery


def _populate(src):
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
    return host, rid, stamp, entries, content


@pytest.fixture
def sample(tmp_path):
    tmp_path.chmod(0o700)
    src = tmp_path / 'local'
    dest = tmp_path / 'destination'
    src.mkdir(mode=0o700)
    dest.mkdir(mode=0o700)
    host, rid, stamp, entries, content = _populate(src)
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


def test_cross_device_delivery(monkeypatch):
    # Only explicitly supplied, independently admitted, stable sole-writer scratch roots.
    roots = [os.environ.get(k) for k in ('PQC_TEST_STAGE_ROOT', 'PQC_TEST_DEST_ROOT')]
    if not all(roots) or os.name != 'posix' or not hasattr(os, 'getresuid'):
        pytest.skip('NOT_RUN_ENV: two explicit private POSIX roots and UID checks required')
    uid = os.getuid()
    if not uid or os.getresuid() != (uid, uid, uid):
        pytest.skip('NOT_RUN_ENV: ordinary nonroot UID required')

    with ExitStack() as stack:
        def pin(path):
            if not path.is_absolute() or path.resolve(strict=True) != path:
                pytest.skip('NOT_RUN_ENV: canonical absolute scratch root required')
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if (info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700
                    or not os.path.samestat(info, path.lstat())):
                pytest.skip('NOT_RUN_ENV: stable private 0700 owner directory required')
            return fd

        a, b = map(Path, roots)
        try:
            left, right = pin(a), pin(b)
        except (OSError, ValueError, RuntimeError):
            pytest.skip('NOT_RUN_ENV: supplied root unavailable')
        if os.fstat(left).st_dev == os.fstat(right).st_dev:
            pytest.skip('NOT_RUN_ENV: distinct devices required')
        src = Path(stack.enter_context(TemporaryDirectory(dir=a)))
        dest = Path(stack.enter_context(TemporaryDirectory(dir=b)))
        stage, target = pin(src), pin(dest)
        delivery._bound(left, src.name, os.fstat(stage))
        delivery._bound(right, dest.name, os.fstat(target))
        host, rid, stamp, entries, content = _populate(src)
        assert len(entries) == len(content) == 19
        old = dest / 'prior'
        old.write_bytes(b'unchanged')
        prior = old.stat()
        run = dest / f'{stamp}-{rid}'
        calls = []
        rename = os.rename

        def observe(before, after, *, src_dir_fd, dst_dir_fd):
            assert src_dir_fd == dst_dir_fd
            assert os.path.samestat(os.fstat(src_dir_fd), run.lstat())
            assert os.fstat(src_dir_fd).st_dev == os.fstat(target).st_dev
            calls.append((before, after))
            return rename(before, after, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        with monkeypatch.context() as patch:
            patch.setattr(delivery.os, 'rename', observe)
            result = delivery._deliver_staged(stage, target, destination_binding=(right, dest.name),
                                               stamp=stamp, run_id=rid, expected_run_id=rid,
                                               expected_host_ids=[host], entries=entries)
        assert result == 'PUBLISHED'
        assert calls == [('.partial', 'portal')]
        for fd, path in ((left, a), (right, b), (stage, src), (target, dest)):
            assert os.path.samestat(os.fstat(fd), path.lstat())
        assert _contents(src) == content
        assert os.path.samestat(prior, old.lstat()) and old.read_bytes() == b'unchanged'
        assert {p.name for p in dest.iterdir()} == {'prior', run.name}
        assert {p.name for p in run.iterdir()} == {'portal'}
        assert _contents(run / 'portal') == content
