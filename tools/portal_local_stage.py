"""One detached report, not a Store, destination adapter or admission policy.

Borrow stable, independently qualified root FDs for the whole operation. The
trusted caller establishes local filesystem, safe ancestors, disjoint trees
(including aliases), effective permissions and sole mutation authority. Neither
different inode numbers nor modes prove these on a share. Supply only the
same-run verified report-only V7 renderer payload, never external metadata.
No automatic deletion, retry, or guarantee against system temporary cleanup.
"""

from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import stat


_GEN = 'portal-v7'
_V7_UNDERSCORE_NAMES = {'crypto_indexes.json', 'asset_indexes.json', 'scan_summary.json'}
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# Keep the lexical ID and case-insensitive reserved names of the V7 Run Store;
# this does not establish the caller's run provenance.
_RUN_ID = r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}'
_RESERVED_RUN_IDS = {'con', 'prn', 'aux', 'nul', *(f'com{i}' for i in range(1, 10)),
                     *(f'lpt{i}' for i in range(1, 10))}


def _require(ok):
    if not ok:
        raise ValueError('UNSAFE_DIRECTORY')


def _local_root(value=None):
    path = '/tmp' if value is None else os.fspath(value)
    _require(type(path) is str and path.startswith('/') and len(path) <= 4096
             and path.isprintable() and all(p not in ('', '.', '..') for p in path[1:].split('/')))
    return path


def _stage_leaf(run_id):
    if (type(run_id) is not str or not re.fullmatch(_RUN_ID, run_id)
            or run_id.casefold() in _RESERVED_RUN_IDS):
        raise ValueError('INVALID_RUN_ID')
    identity = str(os.geteuid()).encode('ascii') + b'\0' + run_id.encode('ascii')
    return 'pqc-portal-' + hashlib.sha256(b'PQC-PORTAL-LOCAL-STAGE-V1\0' + identity).hexdigest()


def _owner_report_index(run_id, *, local_root=None):
    """Locate a confirmed retained report for the original effective UID only.

    No existence, completeness or access check. This fixed digest is not a
    secret or access control; do not print the resulting private path.
    """
    return os.path.join(_local_root(local_root), _stage_leaf(run_id), 'index.html')


def _root(fd, destination_fd, path):
    here = os.fstat(fd)
    _require(stat.S_ISDIR(here.st_mode)
             and os.path.samestat(here, os.stat(path, follow_symlinks=False)))
    if destination_fd is not _LOCAL_ONLY:
        there = os.fstat(destination_fd)
        _require(stat.S_ISDIR(there.st_mode) and not os.path.samestat(here, there))
    if path == '/tmp':
        _require(here.st_uid == 0 and here.st_mode & stat.S_ISVTX)
    else:
        _require(here.st_uid == os.geteuid() and stat.S_IMODE(here.st_mode) == 0o700)
    return here.st_dev


def _bound(parent, name, fd, device):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_dev == device
             and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
             and os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False)))


def _file_pin(info, device):
    _require(stat.S_ISREG(info.st_mode) and info.st_dev == device and info.st_nlink == 1
             and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
    return info.st_ino, info.st_size, info.st_ctime_ns


def _write(parent, name, data, device):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=parent)
    try:
        _file_pin(os.fstat(fd), device)
        pending = memoryview(data)
        while pending:
            count = os.write(fd, pending)
            _require(count > 0)
            pending = pending[count:]
        os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        pending = memoryview(data)
        while pending:
            block = os.read(fd, min(len(pending), 65536))
            _require(block and block == pending[:len(block)])
            pending = pending[len(block):]
        _require(not os.read(fd, 1))
        return _file_pin(os.fstat(fd), device)
    finally:
        os.close(fd)


class _Stage:
    def __init__(self, fd, owner_path, cleanup):
        self.fd = fd                 # borrowed until scope exit
        self.owner_path = owner_path  # private local diagnostic only
        self._cleanup = cleanup

    def finish(self, outcome):
        """One terminal decision from this invocation's trusted readback caller."""
        cleanup, self._cleanup = self._cleanup, None
        if cleanup is None:
            raise ValueError('INVALID_STATE')
        if type(outcome) is not str or outcome != 'PUBLISHED':
            return 'LOCAL_REPORT_RETAINED'
        try:
            cleanup()
        except (OSError, ValueError):
            # Never broaden cleanup or claim a complete copy after partial removal.
            return 'LOCAL_CLEANUP_UNCONFIRMED'
        return None


@contextmanager
def _stage_report(local_fd, destination_fd, report, *, local_root=None):
    """Release only owned descriptors on exit, including delivery exceptions."""
    with ExitStack() as stack:
        try:
            path = _local_root(local_root)
            device = _root(local_fd, destination_fd, path)
            top = {'index.html': report.index, 'portal.css': report.css}
            pages = dict(report.files)
            _require(pages and all(type(k) is str and
                                   (k in _V7_UNDERSCORE_NAMES or
                                    re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,254}', k))
                                   for k in pages))
            bundle = {**top, **{_GEN + '/' + k: b for k, b in pages.items()}}
            _require(all(type(b) is bytes and b for b in bundle.values()))
            _require(report.entries == tuple(dict(name=k, size=len(b), sha256=hashlib.sha256(b).hexdigest())
                                             for k, b in sorted(bundle.items())))

            def create(parent, name):
                os.mkdir(name, 0o700, dir_fd=parent)
                fd = os.open(name, _DIR, dir_fd=parent)
                stack.callback(os.close, fd)
                _bound(parent, name, fd, device)
                return fd

            leaf = _stage_leaf(report.run_id)
            try:
                tree = create(local_fd, leaf)
            except FileExistsError:
                # Never reopen a prior stage or imply a new retained report.
                raise ValueError('LOCAL_STAGE_EXISTS') from None
            gen = create(tree, _GEN)
            pins = {(fd, k): _write(fd, k, b, device)
                    for fd, files in ((gen, pages), (tree, top)) for k, b in files.items()}
            for fd in (gen, tree, local_fd):
                os.fsync(fd)

            def validate():
                _root(local_fd, destination_fd, path)
                _bound(local_fd, leaf, tree, device)
                _bound(tree, _GEN, gen, device)
                _require(set(os.listdir(tree)) == set(top) | {_GEN} and set(os.listdir(gen)) == set(pages))
                for (fd, k), pin in pins.items():
                    _require(_file_pin(os.stat(k, dir_fd=fd, follow_symlinks=False), device) == pin)

            def cleanup():
                validate()
                for fd, k in pins:
                    os.unlink(k, dir_fd=fd)
                os.rmdir(_GEN, dir_fd=tree)
                os.rmdir(leaf, dir_fd=local_fd)
                os.fsync(local_fd)

            validate()
            stage = _Stage(tree, os.path.join(path, leaf), cleanup)
        except OSError:
            raise ValueError('STORE_IO') from None
        try:
            yield stage
        finally:
            stage._cleanup = None
            stage.fd = None


_LOCAL_ONLY = object()  # Never use None or a failed destination as a stage capability.


class _PrivateResult:
    # Do not expose the locator in repr, public output or a Store receipt.
    __slots__ = ('delivery', 'local', 'owner_path')

    def __init__(self, stage, outcome):
        self.delivery = outcome
        self.local = stage.finish(outcome)
        self.owner_path = stage.owner_path if self.local == 'LOCAL_REPORT_RETAINED' else None


def _stage_then_deliver(local_fd, report, *, open_destination, deliver, local_root=None):
    """Trusted synthetic Controller only; local admission precedes this call.

    The read-only opener independently pins the intended mount and parent/name,
    proves disjoint trees (including nesting and aliases), effective reader ACLs,
    exclusive writer and stable authority, or refuses with None or OSError.
    It owns both destination FDs through completion, even on failure. All FDs
    passed to delivery are borrowed. Only bind the same-run verified delivery
    adapter with its stamp, run and host pins, never an external status source.
    """
    path = _local_root(local_root)
    with _stage_report(local_fd, _LOCAL_ONLY, report, local_root=path) as stage:
        try:
            admitted = open_destination(local_fd, stage.fd)
            _require(type(admitted) is tuple and len(admitted) == 2)
            dest, binding = admitted
            _require(type(dest) is int and type(binding) is tuple and len(binding) == 2)
            parent, leaf = binding
            _require(type(parent) is int and type(leaf) is str and leaf not in ('', '.', '..')
                     and '/' not in leaf and '\x00' not in leaf)
            _root(local_fd, dest, path)
            _require(not os.path.samestat(os.fstat(stage.fd), os.fstat(dest)))
            _bound(parent, leaf, dest, os.fstat(parent).st_dev)
        except (OSError, ValueError, TypeError, OverflowError):
            return _PrivateResult(stage, 'NOT_PUBLISHED')
        try:
            outcome = deliver(stage.fd, dest, destination_binding=binding, entries=report.entries)
        except Exception:
            outcome = 'UNCONFIRMED'
        if type(outcome) is not str or outcome not in ('PUBLISHED', 'NOT_PUBLISHED', 'UNCONFIRMED'):
            outcome = 'UNCONFIRMED'
        return _PrivateResult(stage, outcome)
