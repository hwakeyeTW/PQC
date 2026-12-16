"""Disconnected POSIX primitive for one verified, nonempty, opaque report.

Integration HOLD. A trusted adapter must pin and lend the immutable private
local source and approved destination directory through return, supply the
verified size, digest and policy cap, and approve the Run ID and report leaf.
It must establish stable parent bindings, effective privacy (including ACLs),
sole mutation authority over the new namespace from mkdir through return,
and reliable exclusive creation, rename, sync and readback semantics. Mode
checks and a missing-name check cannot establish these on an arbitrary share.
Only the final leaf is a report. No cleanup, retry or source ownership transfer.
"""

import hashlib
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime


def _require(condition):
    if not condition:
        raise ValueError


@contextmanager
def _owned(fd):
    try:
        yield fd
    finally:
        os.close(fd)


def _named(parent, leaf, expected):
    current = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
    _require(os.path.samestat(current, expected))


def _private_file(fd, modes):
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in modes)
    return info


def _private_dir(fd):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid())
    _require(stat.S_IMODE(info.st_mode) == 0o700)
    return info


def _stream(fd, size, digest, *, output=None, compare=None):
    check = hashlib.sha256()
    pos = 0
    while pos < size:
        block = os.pread(fd, min(65536, size - pos), pos)
        _require(block)
        check.update(block)
        if compare is not None:
            _require(os.pread(compare, len(block), pos) == block)
        if output is not None:
            pending = memoryview(block)
            while pending:
                count = os.write(output, pending)
                _require(count > 0)
                pending = pending[count:]
        pos += len(block)
    _require(not os.pread(fd, 1, size) and check.hexdigest() == digest)
    if compare is not None:
        _require(not os.pread(compare, 1, size))


def _verify(directory, leaf, staged, source, size, digest):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with _owned(os.open(leaf, flags, dir_fd=directory)) as fd:
        info = _private_file(fd, (0o600,))
        _require(os.path.samestat(info, staged) and info.st_size == size)
        _stream(fd, size, digest, compare=source)
        _named(directory, leaf, _private_file(fd, (0o600,)))


def _deliver(source_fd, root_fd, *, stamp, run_id, leaf, expected_size,
             expected_sha256, max_bytes, adapter_approved):
    """Return a file-level status only. The caller retains both borrowed FDs."""
    failure = 'NOT_PUBLISHED'
    try:
        _require(os.name == 'posix' and adapter_approved is True)
        _require(type(source_fd) is int and type(root_fd) is int)
        _require(type(expected_size) is int and type(max_bytes) is int)
        _require(0 < expected_size <= max_bytes)
        _require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', stamp))
        datetime.strptime(stamp, '%Y%m%dT%H%M%SZ')
        _require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', run_id))
        _require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', leaf))
        _require(re.fullmatch(r'[0-9a-f]{64}', expected_sha256))
        _require(stat.S_ISDIR(os.fstat(root_fd).st_mode))
        source = _private_file(source_fd, (0o400, 0o600))
        _require(source.st_size == expected_size)
        _stream(source_fd, expected_size, expected_sha256)

        name = f'{stamp}-{run_id}'
        temp = '.partial'
        directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        os.mkdir(name, 0o700, dir_fd=root_fd)
        with _owned(os.open(name, directory, dir_fd=root_fd)) as run:
            reserved = _private_dir(run)
            _named(root_fd, name, reserved)
            os.fsync(root_fd)
            with _owned(os.open(temp, create, 0o600, dir_fd=run)) as out:
                staged = _private_file(out, (0o600,))
                _require(not os.path.samestat(staged, source))
                _stream(source_fd, expected_size, expected_sha256, output=out)
                os.fsync(out)
            os.fsync(run)
            _verify(run, temp, staged, source_fd, expected_size, expected_sha256)
            _named(root_fd, name, _private_dir(run))
            # Defensive only. Ordinary rename requires the adapter's sole writer.
            try:
                os.stat(leaf, dir_fd=run, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return failure
            failure = 'UNCONFIRMED'
            os.rename(temp, leaf, src_dir_fd=run, dst_dir_fd=run)
            os.fsync(run)
            os.fsync(root_fd)
            with _owned(os.open(name, directory, dir_fd=root_fd)) as reopened:
                _require(os.path.samestat(_private_dir(reopened), reserved))
                _verify(reopened, leaf, staged, source_fd, expected_size, expected_sha256)
                _named(root_fd, name, _private_dir(reopened))
    except (OSError, ValueError, TypeError, OverflowError, NotImplementedError, AttributeError):
        return failure
    return 'PUBLISHED'
