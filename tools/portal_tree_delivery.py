"""Disconnected local V7 handoff experiment, NOT a shared destination adapter.

Borrow two pinned private synthetic trees and a pinned destination parent.
The sibling fixture is a special case. Assume trusted local filesystems, stable bindings,
no other mutator (including same UID), and no serving or discovery of staging.
Mode and identity checks do NOT establish effective ACLs, sole authority or
namespace isolation on a real share. Integration remains blocked on those
and on actual filesystem semantics. Only <stamp>-<run>/portal/ is formal.
Never remove the source, reuse a reservation, retry, or clean up implicitly.
"""

import hashlib
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime


_GEN = 'portal-v7'
_MIB = 1024 * 1024
_MARKER_SIZE = len(b'<!-- PQC portal-v7 -->\n')
_RESERVED = {'con', 'prn', 'aux', 'nul', *(f'com{i}' for i in range(1, 10)),
             *(f'lpt{i}' for i in range(1, 10))}


def _require(ok):
    if not ok:
        raise ValueError


def _layout(hosts, entries):
    # Snapshot the trusted assembler's unprefixed-index entries, not a receipt.
    _require(type(hosts) in (list, tuple) and 1 <= len(hosts) <= 10)
    ids = tuple(hosts)
    _require(all(type(h) is str and re.fullmatch(r'h-[0-9a-f]{64}', h) for h in ids))
    _require(ids == tuple(sorted(set(ids))))
    _require(type(entries) is tuple and len(entries) == 16 + 3 * len(ids))
    html = {'index.html', 'hosts.html', 'algorithms.html', 'libraries.html',
            'certificates.html', 'services.html', 'findings.html', 'coverage.html',
            'search.html', *(h + '.html' for h in ids)}
    csv = {'algorithms.csv', 'certificates.csv', 'summary.csv'}
    pairs = [(h + '.cbom.json', h + '.cbom.provenance.json') for h in ids]
    caps = {name: 16 * _MIB for name in html | csv}
    caps['portal.css'] = 256 * 1024
    caps.update({name: 32 * _MIB for name in ('asset_indexes.json', 'crypto_indexes.json',
                                              'scan_summary.json')})
    caps.update({name: 32 * _MIB for pair in pairs for name in pair})
    root, pages, sizes = {}, {}, {}
    for entry in entries:
        _require(type(entry) is dict and entry.keys() == {'name', 'size', 'sha256'})
        path, size, digest = entry['name'], entry['size'], entry['sha256']
        _require(type(path) is str and type(size) is int and type(digest) is str)
        _require(re.fullmatch(r'[0-9a-f]{64}', digest))
        name = path.rsplit('/', 1)[-1]
        top = name in ('index.html', 'portal.css')
        _require(path == (name if top else _GEN + '/' + name))
        _require(name in caps and name not in sizes and 0 < size <= caps[name])
        sizes[name] = size
        target = root if top else pages
        target[name] = (size, digest)
    _require(sizes.keys() == caps.keys())
    _require(sizes['index.html'] + _MARKER_SIZE <= caps['index.html'])
    _require(sum(sizes[n] for n in html) + _MARKER_SIZE <= 128 * _MIB)
    _require(sum(sizes[n] for n in csv) <= 32 * _MIB)
    totals = [sizes[a] + sizes[b] for a, b in pairs]
    _require(max(totals) <= 32 * _MIB and sum(totals) <= 256 * _MIB)
    _require(sum(sizes.values()) + _MARKER_SIZE <= 512 * _MIB)
    return root, pages


@contextmanager
def _owned(fd):
    try:
        yield fd
    finally:
        os.close(fd)


def _private_dir(fd):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid())
    _require(stat.S_IMODE(info.st_mode) == 0o700)
    return info


def _bound(parent, name, info):
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _require(os.path.samestat(current, info) and info.st_dev == os.fstat(parent).st_dev)


@contextmanager
def _directory(parent, name, *, create=False):
    if create:
        os.mkdir(name, 0o700, dir_fd=parent)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with _owned(os.open(name, flags, dir_fd=parent)) as fd:
        _bound(parent, name, _private_dir(fd))
        yield fd
        _bound(parent, name, _private_dir(fd))


def _exact(fd, names):
    remaining = set(names)
    with os.scandir(fd) as items:
        for item in items:
            _require(item.name in remaining)
            remaining.remove(item.name)
    _require(not remaining)


def _file(parent, name, fd, size, *, source=False):
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size)
    _require(info.st_uid == os.geteuid())
    _require(stat.S_IMODE(info.st_mode) in ((0o400, 0o600) if source else (0o600,)))
    _bound(parent, name, info)
    return info


def _stream(fd, size, digest, out=None):
    check = hashlib.sha256()
    left = size
    while left:
        block = os.read(fd, min(left, 65536))
        _require(block)
        left -= len(block)
        check.update(block)
        if out is not None:
            pending = memoryview(block)
            while pending:
                written = os.write(out, pending)
                _require(written > 0)
                pending = pending[written:]
    _require(not os.read(fd, 1) and check.hexdigest() == digest)


def _copy(src, dst, rows, pins):
    read = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    for name, (size, digest) in rows.items():
        with _owned(os.open(name, read, dir_fd=src)) as fd:
            _file(src, name, fd, size, source=True)
            with _owned(os.open(name, create, 0o600, dir_fd=dst)) as out:
                _file(dst, name, out, 0)
                _stream(fd, size, digest, out)
                os.fsync(out)
                pins[name] = _file(dst, name, out, size)
            _file(src, name, fd, size, source=True)
    os.fsync(dst)


def _check_files(fd, rows, pins):
    for name, (size, digest) in rows.items():
        with _owned(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)) as item:
            _require(os.path.samestat(_file(fd, name, item, size), pins[name]))
            _stream(item, size, digest)
            _file(fd, name, item, size)


def _verify(run, leaf, root, pages, pins):
    _exact(run, {leaf})
    with _directory(run, leaf) as tree, _directory(tree, _GEN) as gen:
        _require(os.path.samestat(_private_dir(tree), pins['.']))
        _require(os.path.samestat(_private_dir(gen), pins[_GEN]))
        _exact(tree, set(root) | {_GEN})
        _exact(gen, pages)
        _check_files(tree, root, pins)
        _check_files(gen, pages, pins)


@contextmanager
def _named_destination(binding, destination_fd, expected):
    parent, leaf = binding
    _private_dir(parent)
    with _directory(parent, leaf) as fresh:
        _require(os.path.samestat(_private_dir(destination_fd), expected))
        _require(os.path.samestat(_private_dir(fresh), expected))
        yield fresh
    _private_dir(parent)


def _deliver_staged(stage_fd, destination_fd, *, destination_binding, stamp, run_id,
                    expected_run_id, expected_host_ids, entries):
    """Accept only a trusted, already verified same-run detached V7 tree and metadata.

    No content interpretation here: provenance, link closure and the association
    of entries with run_id must come from the same trusted rendering operation.
    Borrow all FDs. The caller pre-admits (stable parent FD, one leaf name)
    separately from the destination pin. No production or shared-root admission.
    """
    failure = 'NOT_PUBLISHED'
    try:
        _require(os.name == 'posix' and type(stage_fd) is int and type(destination_fd) is int)
        _require(type(destination_binding) is tuple and len(destination_binding) == 2)
        parent, leaf = destination_binding
        _require(type(parent) is int and type(leaf) is str)
        _require(leaf not in ('', '.', '..') and '/' not in leaf and '\x00' not in leaf)
        _require(type(stamp) is str and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', stamp))
        datetime.strptime(stamp, '%Y%m%dT%H%M%SZ')
        _require(type(run_id) is str and type(expected_run_id) is str and run_id == expected_run_id)
        _require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', run_id))
        _require(run_id.casefold() not in _RESERVED)
        root, pages = _layout(expected_host_ids, entries)
        name = f'{stamp}-{run_id}'
        source = _private_dir(stage_fd)
        target = _private_dir(destination_fd)
        _require(not os.path.samestat(source, target))
        with _directory(stage_fd, _GEN) as files:
            _require(not os.path.samestat(os.fstat(files), target))
            _exact(stage_fd, set(root) | {_GEN})
            _exact(files, pages)
            with _named_destination(destination_binding, destination_fd, target) as dest, \
                    _directory(dest, name, create=True) as run:
                reserved = _private_dir(run)
                os.fsync(dest)
                with _directory(run, '.partial', create=True) as tree, \
                        _directory(tree, _GEN, create=True) as gen:
                    pins = {'.': _private_dir(tree), _GEN: _private_dir(gen)}
                    _copy(files, gen, pages, pins)
                    _copy(stage_fd, tree, root, pins)
                os.fsync(run)
                _verify(run, '.partial', root, pages, pins)
                _require(os.path.samestat(_private_dir(stage_fd), source))
                _exact(stage_fd, set(root) | {_GEN})
                _exact(files, pages)
                with _named_destination(destination_binding, destination_fd, target) as checked:
                    _bound(checked, name, reserved)
                    # Only safe under the single-mutator local harness assumption.
                    _exact(run, {'.partial'})
                    failure = 'UNCONFIRMED'
                    os.rename('.partial', 'portal', src_dir_fd=run, dst_dir_fd=run)
                os.fsync(run)
                os.fsync(dest)
                with _named_destination(destination_binding, destination_fd, target) as fresh, \
                        _directory(fresh, name) as opened:
                    _require(os.path.samestat(_private_dir(opened), reserved))
                    _verify(opened, 'portal', root, pages, pins)
            _require(os.path.samestat(_private_dir(stage_fd), source))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, NotImplementedError, AttributeError):
        return failure
    return 'PUBLISHED'


def _deliver_fixture(harness_fd, *, stamp, run_id, expected_run_id, expected_host_ids, entries):
    result = 'NOT_PUBLISHED'
    try:
        _require(os.name == 'posix' and type(harness_fd) is int)
        _private_dir(harness_fd)
        with _directory(harness_fd, 'local') as src, _directory(harness_fd, 'destination') as dest:
            result = _deliver_staged(src, dest, destination_binding=(harness_fd, 'destination'),
                                     stamp=stamp, run_id=run_id, expected_run_id=expected_run_id,
                                     expected_host_ids=expected_host_ids, entries=entries)
        _private_dir(harness_fd)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, NotImplementedError, AttributeError):
        return 'UNCONFIRMED' if result == 'PUBLISHED' else result
    return result
