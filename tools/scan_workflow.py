"""Private synthetic C3b and native B3 worker-to-V3 Store bridges.

One trusted, exclusive Controller, one original Context and one pinned Store.
No public selector, transport, arbitrary adapter or path authority. Forked
workers receive only the existing acquisition boundary, not a Store handle.
"""
import contextlib
import errno
import os
import re
import signal
import stat
import time
from typing import NamedTuple

from tools import assessment, batch_execution as batch, run_store as m
from tools import run_store_v3 as v3, scan_collectors as bridge

_PERSIST_SECONDS = 1200


class _Result(NamedTuple):
    batch_rc: int
    batch_manifest: dict
    published: m.PublishedRun
    late_interrupted: bool


class _WorkflowError(Exception):
    """Fixed private disposition; no paths, raw exceptions or diagnostics."""
    def __init__(self, stage, reason, *, store_code=None, capacity_stage=None,
                 batch_rc=None, publication_unconfirmed=False):
        super().__init__(reason)
        self.stage, self.reason = stage, reason
        self.store_code, self.capacity_stage = store_code, capacity_stage
        self.batch_rc = batch_rc
        self.publication_unconfirmed = publication_unconfirmed
        self.interrupted = self.late_interrupted = False
        self.signal_cleanup_failed = False
        self.run_state = None


class _CancellationDisposition:
    """Private invocation-local signal observation, never a dispatch grant."""
    def __init__(self):
        self.interrupted = self.late_interrupted = self.finished = False
        self.caller_exception = self.caller_result = self.caller_failure = None

    def observe(self):
        self.interrupted = True
        if self.finished:
            self.late_interrupted = True


def _identity(st):
    return st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode)


def _close_inherited(fds):
    # No unlock (flock is shared across fork), no writer.close, no fd sweep.
    # Verify all expected identities before closing any. Fail before TaskExecutor.
    for fd, identity in fds:
        if _identity(os.fstat(fd)) != identity:
            raise RuntimeError('STORE_FD_IDENTITY')
    for fd, identity in fds:
        os.close(fd)
        try:
            os.fstat(fd)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise
        else:
            raise RuntimeError('STORE_FD_CLOSE_UNCONFIRMED')


def _store_fds(store, writer, pid):
    m._storage_point()
    m.require(os.getpid() == pid and type(writer) is v3.Writer
              and writer._device == store._device,
              'INVALID_STORE_DATA')
    root, run, lock = store._fd, writer._fd, writer._lock
    m.require(all(type(fd) is int and fd > 2 for fd in (root, run, lock))
              and len({root, run, lock}) == 3, 'INVALID_STORE_DATA')
    device = store._device
    # Root environmental metadata is diagnostic; the retained Store
    # identity and device still bind the Controller-owned descriptor.
    store._check_v3_root()
    root_stat = os.fstat(root)
    m.require((root_stat.st_dev, root_stat.st_ino) == store._v3_root_identity
              and root_stat.st_dev == device and stat.S_ISDIR(root_stat.st_mode),
              'INVALID_STORE_DATA')
    identities = (_identity(root_stat),
                  _identity(m._check_dir(run, device)),
                  _identity(m._stat_file(lock, device)))
    m.require(len(set(identities)) == 3 and
              _identity(os.stat(writer.run_id, dir_fd=root, follow_symlinks=False)) == identities[1]
              and _identity(os.stat('.writer.lock', dir_fd=run, follow_symlinks=False)) == identities[2],
              'INVALID_STORE_DATA')
    # Exclusive Controller contract: reject aliases and extra descriptors
    # under this pinned root. The caller must not hold another Store.
    # This is an ownership check, never a generic descriptor close list.
    fds = tuple(zip((root, run, lock), identities))
    root_path = os.readlink(f'/proc/self/fd/{root}')
    prefix = root_path.rstrip('/') + '/'
    for entry in os.listdir('/proc/self/fd'):
        fd = int(entry)
        if fd in (root, run, lock):
            continue
        try:
            alias = _identity(os.fstat(fd))
            location = os.readlink(f'/proc/self/fd/{fd}')
        except OSError as exc:
            if exc.errno in (errno.EBADF, errno.ENOENT):
                continue
            raise
        m.require(alias not in identities and not location.startswith(prefix), 'INVALID_STORE_DATA')
    m._storage_point()
    return fds


class _Control:
    def __init__(self, ctx, store, session, rules_raw):
        self.ctx, self.store, self.session, self.rules_raw = ctx, store, session, rules_raw
        self.pid = os.getpid()
        self.writer = None
        self.failure = None
        self.storage_active = self.reserving = False
        self.frozen = self.late_interrupted = self.finalize_started = False
        self.batch_rc = self.finished_at = self.persistence_end = None
        self.ids = {}
        self.owned_fds = None

    def mark_failure(self, stage, reason, exc=None):
        if self.failure is None:
            code = exc.code if isinstance(exc, m.StoreError) else None
            if type(code) is not str or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', code):
                code = None
            capacity = exc.stage if isinstance(exc, v3.CapacityError) else None
            self.failure = _WorkflowError(stage, reason, store_code=code,
                capacity_stage=capacity, batch_rc=self.batch_rc,
                publication_unconfirmed=self.finalize_started)
        return self.failure

    def reject(self, stage, reason, exc=None):
        raise self.mark_failure(stage, reason, exc) from None

    def check_registry(self, registry, ledger):
        types = {bridge.PLATFORM: bridge._PlatformStageAdapter,
                 bridge.OPENSSL: bridge._OpenSSLStageAdapter,
                 bridge.POLICY: bridge._PolicyStageAdapter,
                 bridge.SSH: bridge._SSHStageAdapter,
                 bridge.CERT: bridge._CertStageAdapter}
        batch.require(all(type(registry[p]) is types[p]
                          for names in ledger.eligible.values() for p in names),
                      3, 'INVALID_ADAPTER_REGISTRY')

    def reserve(self, ledger):
        ctx = self.ctx
        batch.require(os.getpid() == self.pid and self.writer is None and not self.frozen,
                      3, 'NATIVE_CONTEXT_UNVERIFIED')
        self.ids = {n: bridge.host_record(self.session.run_id, n)['host_id'] for n in ctx._targets}
        self.storage_active = self.reserving = True
        try:
            self.writer = self.store._begin_v3(run_id=self.session.run_id,
                expected_hosts=[dict(target_id=n, inventory_authority_id=None, identity_key=n)
                                for n in ctx._targets],
                requested_flags=ledger.flags, limits=dict(max_hosts=ctx._request['max_hosts'],
                    forks=ctx._request['forks'], serial=2, ssh_timeout_s=15, command_timeout_s=30),
                profile=ctx._request['profile'], producer_rules_raw=self.rules_raw,
                started_at=self.session.started_at)
            m.require(type(self.writer) is v3.Writer, 'INVALID_STORE_DATA')
            self.owned_fds = self._fds()
        except batch._Deadline:
            self.reject('RESERVATION', 'STORAGE_DEADLINE')
        except Exception as exc:
            self.reject('RESERVATION', 'RESERVATION_FAILED', exc)
        finally:
            self.storage_active = self.reserving = False

    def _fds(self):
        m.require(not self.frozen, 'INVALID_STORE_DATA')
        return _store_fds(self.store, self.writer, self.pid)

    def check_worker(self, worker, host, task):
        from ansible.executor.process.worker import WorkerProcess
        from ansible.utils.multiprocessing import context
        if not (os.getpid() == self.pid and type(worker) is WorkerProcess
                and context.get_start_method() == 'fork' and worker._start_method == 'fork'
                and worker._host is host and worker._task is task and worker.pid is None
                and host.name in self.ids and task.no_log is True):
            self.reject('DISPATCH', 'WORKER_IDENTITY_UNVERIFIED')

    def intent(self, name, end):
        if self.failure is not None:
            raise self.failure
        self.storage_active = True
        try:
            self.writer.dispatch_intent(self.ids[name])
            if time.monotonic() >= end or signal.getitimer(signal.ITIMER_REAL)[0] <= 0:
                self.reject('DISPATCH_INTENT', 'STORAGE_DEADLINE')
        except _WorkflowError:
            raise
        except batch._Deadline:
            self.reject('DISPATCH_INTENT', 'STORAGE_DEADLINE')
        except Exception as exc:
            self.reject('DISPATCH_INTENT', 'INTENT_FAILED', exc)
        finally:
            self.storage_active = False

    @contextlib.contextmanager
    def isolate_child(self, worker):
        from ansible.executor.process.worker import WorkerProcess
        try:
            fds = self._fds()
            m.require(fds == self.owned_fds, 'INVALID_STORE_DATA')
        except Exception as exc:
            self.reject('DISPATCH', 'STORE_FD_IDENTITY', exc)
        original = WorkerProcess.run
        parent = self.pid

        def isolated(child):
            # The closure contains only fixed fd identities and native run,
            # never the control, Store, writer, path or persistence callable.
            try:
                if os.getpid() == parent or child is not worker:
                    raise RuntimeError('WORKER_IDENTITY_UNVERIFIED')
                _close_inherited(fds)
            except BaseException:
                os._exit(1)
            return original(child)

        WorkerProcess.run = isolated
        try:
            yield
        finally:
            WorkerProcess.run = original

    def freeze(self, rc):
        self.batch_rc = rc
        if self.failure is not None:
            if self.failure.reason != 'START_UNCONFIRMED':
                self.failure.batch_rc = rc
            raise self.failure
        if self.writer is None:
            self.reject('RESERVATION', 'RESERVATION_NOT_CONFIRMED')
        self.finished_at = bridge.stamp()
        self.persistence_end = time.monotonic() + _PERSIST_SECONDS
        self.frozen = True

    def boundary(self, stage):
        if time.monotonic() >= self.persistence_end:
            self.reject(stage, 'STORAGE_DEADLINE')
        if self.late_interrupted:
            self.reject(stage, 'PERSISTENCE_CANCELLED')

    def persist(self, manifest, ledger):
        stage = 'CHECKPOINT'
        try:
            self.boundary(stage)
            with batch._deadline(self.persistence_end - time.monotonic()):
                for row in manifest['hosts']:
                    self.boundary(stage)
                    name = row['target_id']
                    host = bridge.host_record(self.session.run_id, name,
                                              row['host_state'], row['reason_code'])
                    fragment = bridge.document(self.session.run_id, self.session.started_at,
                        [host], m._run_state([host]), self.finished_at if row['attempted'] else None)
                    details = {}
                    projection = ledger.projections.get(name)
                    if projection is not None:
                        for k in ('collections', 'assets', 'evidence'):
                            fragment[k] = projection.document[k]
                        details = {v3.HANDOFF: ledger.wires[name], **{
                            v3.PRODUCER_SLOTS[p]: v3._detail_bytes(v3.PRODUCER_SLOTS[p], value)
                            for p, value in projection.companions.items()}}
                    fragment['run']['recorded_at'] = bridge.stamp()
                    self.boundary(stage)
                    self.writer.record_host(fragment, attempted=row['attempted'], terminal=row,
                                            details=details)
                stage = 'FINALIZE'
                raw = m._json_bytes(manifest, v3.MANIFEST_BYTES)
                # Admit the single atomic finalize at this boundary. Signals
                # thereafter only latch; never change the frozen acquisition.
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
                try:
                    if {signal.SIGINT, signal.SIGTERM} & signal.sigpending():
                        self.late_interrupted = True
                    self.boundary(stage)
                    self.finalize_started = True
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                result = self.writer.finalize(batch_raw=raw, batch_rc=self.batch_rc,
                                              finished_at=self.finished_at)
                m.require(type(result) is m.PublishedRun and result.manifest['publication_state'] == 'PUBLISHED'
                          and result.manifest['run_id'] == self.session.run_id
                          and result.manifest['batch_rc'] == self.batch_rc, 'MANIFEST_MISMATCH')
                if time.monotonic() >= self.persistence_end:
                    self.reject(stage, 'STORAGE_DEADLINE')
        except _WorkflowError:
            raise
        except batch._Deadline:
            self.reject(stage, 'STORAGE_DEADLINE')
        except Exception as exc:
            self.reject(stage, 'PUBLICATION_FAILED' if self.finalize_started else 'CHECKPOINT_FAILED', exc)
        finally:
            if self.failure is not None:
                self.writer._poisoned = True
        return _Result(self.batch_rc, manifest, result, self.late_interrupted)


def _execute_scan_workflow(ctx, store, producer_rules_raw):
    """Private only; caller owns the root Store, this invocation owns its writer."""
    batch.require(type(ctx) is batch._Context and not ctx._batch_used and type(store) is m.RunStore,
                  3, 'NATIVE_CONTEXT_UNVERIFIED')
    try:
        store._check()
        rules = assessment.load_rules(producer_rules_raw)
    except (m.StoreError, assessment.AssessmentError, OSError) as exc:
        raise _WorkflowError('RESERVATION', 'INVALID_WORKFLOW_INPUT',
                             store_code=exc.code if isinstance(exc, m.StoreError) else None) from None
    session = batch._ProducerSession(rules)
    session.retain_wire = True
    control = _Control(ctx, store, session, producer_rules_raw)
    try:
        try:
            result = batch._execute_batch(ctx, session, workflow=control)
        except batch.Denied:
            if control.writer is None:
                raise
            control.reject('TERMINAL', 'TERMINAL_UNCONFIRMED')
        except _WorkflowError:
            raise
        except Exception as exc:
            control.reject('TERMINAL', 'TERMINAL_UNCONFIRMED', exc)
    finally:
        try:
            if not session.close():
                control.reject('CLEANUP', 'CONTROLLER_CLEANUP_UNCONFIRMED')
        finally:
            try:
                if control.writer is not None:
                    if control.failure is not None:
                        control.writer._poisoned = True
                    try:
                        control.writer.close()
                    except Exception as exc:
                        control.reject('CLEANUP', 'STORE_CLOSE_UNCONFIRMED', exc)
            finally:
                for sig, previous in session.handlers.items():
                    signal.signal(sig, previous)
    return result._replace(late_interrupted=control.late_interrupted)


class _NativeControl:
    """Private B3 parent-owned lifecycle for the original B1 scheduler."""
    def __init__(self, ctx, store, cancellation=None):
        batch.require(cancellation is None or type(cancellation) is _CancellationDisposition,
                      3, 'NATIVE_CONTEXT_UNVERIFIED')
        self.cancellation = _CancellationDisposition() if cancellation is None else cancellation
        self.ctx, self.store, self.pid = ctx, store, os.getpid()
        self.session = self.writer = self.budget = self.owned_fds = None
        self.current = self.failure = self.batch_rc = None
        self.checkpointed = []
        self.deferring_interruption = True  # Reservation must precede even disabled seals.
        self.finalize_started = self.late_interrupted = False
        self.signal_cleanup_failed = False
        self.run_state = None
        self._caller_transfer = None

    def observe_cancel(self, session):
        if session is not None and session.finished:
            self.cancellation.finished = True
            self.late_interrupted = True
        self.cancellation.observe()

    def disposition(self):
        # Called after the original scheduler has completed all cleanup.
        if (self.session is not None and self.session.run_interrupted) or self.batch_rc == 7:
            self.cancellation.interrupted = True
        if self.late_interrupted:
            self.cancellation.interrupted = self.cancellation.late_interrupted = True
        if self.failure is not None:
            self.failure.interrupted = self.cancellation.interrupted
            self.failure.late_interrupted = self.cancellation.late_interrupted
            self.failure.batch_rc = self.batch_rc
            self.failure.run_state = self.run_state
            self.failure.publication_unconfirmed = self.finalize_started
            self.failure.signal_cleanup_failed = self.signal_cleanup_failed

    def caller_handoff(self, exc):
        # The transfer is recorded only after owned Store/Controller cleanup.
        # Check the actual returned handlers/mask, not just a class or label.
        if self.cancellation.caller_exception is exc:
            return True
        if self._caller_transfer is None:
            return False
        ownership, result, failed, active_error = self._caller_transfer
        if ownership.caller_exception is not exc and not (
                ownership.handoff_complete and ownership._caller_interrupt(exc)):
            return False
        self.cancellation.caller_exception = exc
        self.cancellation.caller_result = result
        if self.failure is None and result is None and active_error is not None:
            if self.session is None and isinstance(active_error, (batch.Denied, batch._Deadline)):
                self.cancellation.caller_failure = active_error
            else:
                try:
                    self.reject('TERMINAL', 'TERMINAL_UNCONFIRMED', active_error)
                except _WorkflowError:
                    pass
        if failed or ownership.failed:
            try:
                self.signal_cleanup_failure()
            except _WorkflowError:
                pass
        return True

    def signal_cleanup_failure(self):
        # Signal handoff must never erase an earlier real Storage/Workflow
        # failure. The public caller adds a fixed secondary diagnostic only
        # when there is a distinct primary failure. Writer/Root priority is
        # otherwise unchanged.
        self.signal_cleanup_failed = True
        if self.failure is None:
            self.reject('CLEANUP', 'CONTROLLER_CLEANUP_UNCONFIRMED')
        raise self.failure from None

    def reject(self, stage, reason, exc=None):
        code = exc.code if isinstance(exc, m.StoreError) else None
        if type(code) is not str or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', code):
            code = None
        capacity = exc.stage if isinstance(exc, v3.CapacityError) else None
        if reason == 'STORAGE_DEADLINE' or code == 'STORAGE_DEADLINE':
            reason = 'STORAGE_DEADLINE'
        if self.failure is None or stage == 'CLEANUP':
            self.failure = _WorkflowError(stage, reason, store_code=code,
                capacity_stage=capacity, batch_rc=self.batch_rc,
                publication_unconfirmed=self.finalize_started)
        raise self.failure from None

    def healthy(self):
        return self.failure is None and self.budget is not None and not self.budget.failed

    def reserve(self, session, horizon):
        try:
            m.require(self.session is None and self.writer is None and session.ctx is self.ctx
                      and os.getpid() == self.pid, 'NATIVE_WRITER_AUTHORITY')
            self.session = session
            self.budget = v3._NativeStorageBudget(self.store, session)
            with self.budget.operation(horizon=horizon):
                self.store._check_v3_root()
                self.writer = self.store._begin_native_v3(session=session)
                m.require(type(self.writer) is v3.Writer, 'INVALID_STORE_DATA')
                self.writer._native_grant.check(self.writer)
                self.owned_fds = _store_fds(self.store, self.writer, self.pid)
        except Exception as exc:
            self.reject('RESERVATION', 'RESERVATION_FAILED', exc)

    def intent(self, name, end):
        try:
            m.require(self.healthy() and self.current is None and
                      name == self.session.targets[len(self.checkpointed)], 'NATIVE_WRITER_AUTHORITY')
            with self.budget.operation(horizon=end):
                m.require(_store_fds(self.store, self.writer, self.pid) == self.owned_fds,
                          'RUN_IDENTITY_CHANGED')
                self.writer._native_dispatch_intent(name)
            self.current = name
        except Exception as exc:
            self.reject('DISPATCH_INTENT', 'INTENT_FAILED', exc)

    def record(self, name):
        try:
            m.require(self.healthy() and self.current in (None, name) and
                      name == self.session.targets[len(self.checkpointed)], 'NATIVE_WRITER_AUTHORITY')
            with self.budget.operation():
                m.require(_store_fds(self.store, self.writer, self.pid) == self.owned_fds,
                          'RUN_IDENTITY_CHANGED')
                self.writer._native_record_host(name)
            self.checkpointed.append(name)
            self.current = None
        except Exception as exc:
            self.reject('CHECKPOINT', 'CHECKPOINT_FAILED', exc)

    def isolation(self, name):
        from multiprocessing import get_context
        from ansible.utils.multiprocessing import context
        try:
            m.require(self.healthy() and self.current == name and m._STORAGE_LEASE.get() is None
                      and context.get_start_method() == 'fork',
                      'NATIVE_WRITER_AUTHORITY')
            m.require(self.budget.remaining > 0, 'STORAGE_DEADLINE')
            self.writer._native_grant.check(self.writer)
            hid = next(h['host_id'] for h in self.writer._j['scope']['hosts'] if h['target_id'] == name)
            m.require(hid in self.writer._j['intents'] and tuple(self.checkpointed) == tuple(self.session.sealed)
                      and not self.writer._poisoned, 'NATIVE_INTENT_ORDER')
            fds = _store_fds(self.store, self.writer, self.pid)
            m.require(fds == self.owned_fds, 'RUN_IDENTITY_CHANGED')
            return self.pid, fds, get_context('fork').RawValue('b', 0)
        except Exception as exc:
            self.reject('DISPATCH', 'STORE_FD_IDENTITY', exc)

    def check_worker(self, worker, created, host, task, isolation):
        from ansible.executor.process.worker import WorkerProcess
        from ansible.utils.multiprocessing import context
        if not (self.healthy() and os.getpid() == self.pid and worker is created
                and isinstance(worker, WorkerProcess) and context.get_start_method() == 'fork'
                and worker._start_method == 'fork' and worker.pid is None
                and worker._host is host and worker._task is task and host.name == self.current
                and task.no_log is True and isolation[:2] == (self.pid, self.owned_fds)
                and isolation[2].value == 0):
            self.reject('DISPATCH', 'WORKER_IDENTITY_UNVERIFIED')
        try:
            m.require(self.budget.remaining > 0, 'STORAGE_DEADLINE')
            self.writer._native_grant.check(self.writer)
            m.require(_store_fds(self.store, self.writer, self.pid) == self.owned_fds,
                      'RUN_IDENTITY_CHANGED')
        except Exception as exc:
            self.reject('DISPATCH', 'STORE_FD_IDENTITY', exc)

    def finish_observed(self, rc):
        self.batch_rc = rc  # Only the genuine original finish establishes RC.
        self.cancellation.finished = True
        if rc == 7:
            self.cancellation.interrupted = True

    def publish(self, rc, result):
        try:
            m.require(self.healthy() and tuple(self.checkpointed) == self.session.targets
                      and self.current is None and self.session.finished and self.batch_rc == rc
                      and not self.finalize_started,
                      'NATIVE_WRITER_AUTHORITY')
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
            try:
                if signal.sigpending() & {signal.SIGINT, signal.SIGTERM}:
                    self.late_interrupted = True
                if self.late_interrupted:
                    self.reject('FINALIZE', 'PERSISTENCE_CANCELLED')
                self.finalize_started = True
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            with self.budget.operation():
                m.require(_store_fds(self.store, self.writer, self.pid) == self.owned_fds,
                          'RUN_IDENTITY_CHANGED')
                published = self.writer._native_finalize(result, rc)
                m.require(type(published) is m.PublishedRun and
                          published.manifest['publication_state'] == 'PUBLISHED' and
                          published.manifest['run_id'] == self.session.run_id and
                          published.manifest['batch_rc'] == rc and
                          published.manifest['source'] == m.evidence._native_v3_source() and
                          published.manifest['finished_at'] == result['run_facts']['finished_at'] and
                          published.artifacts['native-run-facts.json'] == bridge.wire_bytes(result['run_facts']),
                          'MANIFEST_MISMATCH')
        except _WorkflowError:
            raise
        except Exception as exc:
            self.reject('FINALIZE', 'PUBLICATION_FAILED', exc)
        self.run_state = result['manifest']['run_state']
        return _Result(rc, result['manifest'], published, self.late_interrupted)

    def close(self):
        if self.writer is not None:
            try:
                if self.failure is not None:
                    self.writer._poisoned = True
                self.writer.close()
                m.require(self.writer._fd is None and self.writer._lock is None,
                          'STORE_CLOSE_UNCONFIRMED')
            except Exception as exc:
                self.reject('CLEANUP', 'STORE_CLOSE_UNCONFIRMED', exc)


def _execute_native_scan_workflow(ctx, store, *, cancellation=None):
    """Private B3 only. The caller retains its exact pinned root Store."""
    from tools import native_transport as nt
    batch.require(type(ctx) is batch._NativeCollectorA2Context and not ctx._batch_used
                  and type(store) is m.RunStore, 3, 'NATIVE_CONTEXT_UNVERIFIED')
    control = _NativeControl(ctx, store, cancellation)
    try:
        try:
            result = nt._run(ctx, a1=True, b1=True, workflow=control)
        except (batch.Denied, batch._Deadline):
            if control.session is None:
                raise
            control.reject('TERMINAL', 'TERMINAL_UNCONFIRMED')
        except _WorkflowError:
            raise
        except KeyboardInterrupt as exc:
            if control.caller_handoff(exc):
                raise
            control.observe_cancel(control.session)
            control.reject('TERMINAL' if control.session is not None else 'PREFLIGHT', 'INTERRUPTED')
        except Exception as exc:
            control.reject('TERMINAL', 'TERMINAL_UNCONFIRMED', exc)
        finally:
            control.disposition()
        return result._replace(late_interrupted=control.cancellation.late_interrupted)
    except KeyboardInterrupt as exc:
        if control.caller_handoff(exc):
            # No additional Store operation or grant. Finish only the pure
            # private disposition, retaining the actual result and failure.
            control.disposition()
            disposition = control.cancellation
            if control.failure is not None:
                disposition.caller_failure = control.failure
            exc._pqc_native_handoff = disposition
        raise
