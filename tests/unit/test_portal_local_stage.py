"""Synthetic private local stage, not V7 content validation or actual delivery."""

import hashlib
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from tools import portal_local_stage as local


@pytest.fixture
def sample(tmp_path):
    root, dest = tmp_path / 'private', tmp_path / 'destination'
    root.mkdir(mode=0o700)
    dest.mkdir(mode=0o700)
    files = {'hosts.html': b'x' * 65537, 'crypto_indexes.json': b'{"crypto":[]}',
             'asset_indexes.json': b'{"assets":[]}', 'scan_summary.json': b'{"summary":[]}'}
    content = {'index.html': b'home', 'portal.css': b'css',
               **{'portal-v7/' + k: b for k, b in files.items()}}
    entries = tuple(dict(name=k, size=len(b), sha256=hashlib.sha256(b).hexdigest())
                    for k, b in sorted(content.items()))
    report = SimpleNamespace(index=content['index.html'], css=content['portal.css'],
                             files=files, entries=entries)
    src = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        dst = os.open(dest, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield root, src, dst, report, content
            assert os.path.samestat(os.fstat(src), root.stat())
            assert os.path.samestat(os.fstat(dst), dest.stat())
            assert not list(dest.iterdir())
        finally:
            os.close(dst)
    finally:
        os.close(src)


def _check(path, content):
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    for item in path.rglob('*'):
        assert stat.S_IMODE(item.stat().st_mode) == (0o700 if item.is_dir() else 0o600)
    assert {p.relative_to(path).as_posix(): p.read_bytes()
            for p in path.rglob('*') if p.is_file()} == content


def test_selection(sample):
    root, src, dst, report, _ = sample
    assert local._local_root() == '/tmp'
    assert local._local_root(root) == str(root)
    for value, other in [('', dst), ('relative', dst), (root.parent, dst), (root, src)]:
        with pytest.raises(ValueError, match='^UNSAFE_DIRECTORY$'):
            with local._stage_report(src, other, report, local_root=value):
                pytest.fail('invalid selection fell back')
    assert not list(root.iterdir())


@pytest.mark.parametrize('outcome', ['NOT_PUBLISHED', 'UNCONFIRMED'])
def test_only_confirmed_invocation_removed(sample, outcome):
    root, src, dst, report, content = sample
    with local._stage_report(src, dst, report, local_root=root) as first, \
            local._stage_report(src, dst, report, local_root=root) as second:
        saved, sent = Path(first.owner_path), Path(second.owner_path)
        assert saved != sent and saved.parent == sent.parent == root
        assert os.path.samestat(os.fstat(first.fd), saved.stat())
        _check(saved, content)
        _check(sent, content)
        assert first.finish(outcome) == 'LOCAL_REPORT_RETAINED'
        assert second.finish('PUBLISHED') is None
        with pytest.raises(ValueError, match='^INVALID_STATE$'):
            first.finish('PUBLISHED')
    assert list(root.iterdir()) == [saved]
    _check(saved, content)


def test_delivery_exception_preserves_local(sample):
    root, src, dst, report, content = sample
    with pytest.raises(OSError):
        with local._stage_report(src, dst, report, local_root=root) as stage:
            raise OSError('synthetic delivery interruption')
    _check(Path(stage.owner_path), content)


def test_cleanup_uncertainty_stops_before_removal(sample):
    root, src, dst, report, content = sample
    with local._stage_report(src, dst, report, local_root=root) as stage:
        path = Path(stage.owner_path)
        extra = path / 'extra'
        extra.mkdir(mode=0o700)
        assert stage.finish('PUBLISHED') == 'LOCAL_CLEANUP_UNCONFIRMED'
    assert extra.is_dir()
    _check(path, content)
