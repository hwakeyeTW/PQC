import hashlib
import os
import stat

import pytest

from tools import report_delivery as delivery


pytestmark = pytest.mark.skipif(os.name != 'posix', reason='POSIX descriptors')
DATA = b'synthetic\x00report' * 5000


@pytest.fixture
def report(tmp_path):
    source = tmp_path / 'local'
    source.write_bytes(DATA)
    source.chmod(0o600)
    root = tmp_path / 'chosen'
    root.mkdir()
    final = root / '20261216T123456Z-run_01' / 'report.jsonl'

    def send(payload=DATA, **changes):
        options = dict(stamp='20261216T123456Z', run_id='run_01', leaf=final.name,
                       expected_size=len(payload), max_bytes=len(DATA),
                       expected_sha256=hashlib.sha256(payload).hexdigest(),
                       adapter_approved=True)
        options.update(changes)
        with source.open('rb') as local:
            parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                result = delivery._deliver(local.fileno(), parent, **options)
                assert local.tell() == 0
                assert stat.S_ISDIR(os.fstat(parent).st_mode)
                return result
            finally:
                os.close(parent)

    return source, final, send


def test_single_file_and_collision(report):
    source, final, send = report
    assert send() == 'PUBLISHED'
    assert final.read_bytes() == source.read_bytes() == DATA
    assert stat.S_IMODE(final.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(final.stat().st_mode) == 0o600
    assert list(final.parent.iterdir()) == [final]
    source.write_bytes(b'another complete item')
    assert send(b'another complete item') == 'NOT_PUBLISHED'
    assert final.read_bytes() == DATA
    assert source.read_bytes() == b'another complete item'


@pytest.mark.parametrize('changes', [dict(adapter_approved=False), dict(max_bytes=1),
                                     dict(expected_sha256='0' * 64), dict(stamp='20260230T123456Z')])
def test_preflight(report, changes):
    source, final, send = report
    assert send(**changes) == 'NOT_PUBLISHED'
    assert not list(final.parent.parent.iterdir())
    assert source.read_bytes() == DATA


@pytest.mark.parametrize('committed', [False, True])
def test_readback_io_error(report, monkeypatch, committed):
    source, final, send = report
    verify = delivery._verify

    def readback(directory, leaf, *args):
        if (leaf == final.name) == committed:
            raise OSError('synthetic read failure')
        return verify(directory, leaf, *args)

    monkeypatch.setattr(delivery, '_verify', readback)
    assert send() == ('UNCONFIRMED' if committed else 'NOT_PUBLISHED')
    assert source.read_bytes() == DATA
    assert final.exists() == committed
    if committed:
        assert final.read_bytes() == DATA
