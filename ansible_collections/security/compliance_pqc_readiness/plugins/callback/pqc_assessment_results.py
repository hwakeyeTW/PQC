"""Private N2a fixed-task receiver. No dispatch, persistence or cleanup grant.

The native no_log callback sees a censored event, not the receipt. Native
strategy registers the result AFTER that event. After native completion, join only the
matching fixed register in the same VariableManager's nonpersistent cache.
Do not consult merged hostvars (which could supply a forged register).
The controller must establish the real scope, source and task provenance;
N2a only exposes this capability to a trusted in-process caller.
"""
import importlib.util
import json
from pathlib import Path
import re

from ansible.plugins.callback import CallbackBase
from ansible.utils.vars import transform_to_native_types

DOCUMENTATION = r'''
name: pqc_assessment_results
type: stdout
short_description: Private fixed PQC assessment result receiver
version_added: "2.0.0"
description:
  - Silent stdout callback for an explicitly bound controller invocation.
  - Never enables assessment tasks or prints native results.
'''

# Task label -> (fixed module, stage, native register).
TASKS = {
    'PQC platform metadata': ('pqc_platform_acquire', 'metadata', 'pqc_assessment_platform_metadata'),
    'PQC OpenSSL version': ('pqc_openssl_acquire', 'version', 'pqc_assessment_openssl_version'),
}
_MAX_RECEIPT = 16 * 1024
_HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}\Z')
_ORDINARY = frozenset(('COMMAND_FAILED', 'COMMAND_TIMEOUT', 'COMMAND_OUTPUT_LIMIT',
                       'COMMAND_START_FAILED', 'COMMAND_IO_FAILED', 'RESIDUAL_PROCESS'))


def _require(ok):
    if not ok:
        raise ValueError('INVALID_ADAPTER_RESULT')


def _validator(module, stage):
    # The same canonical/mirror directory as this trusted callback, never a
    # path or Python module selected by a receipt, inventory or CLI variable.
    path = Path(__file__).resolve().parents[1] / 'modules' / (module + '.py')
    _require(path.is_file() and path.resolve() == path)
    spec = importlib.util.spec_from_file_location('_pqc_receipt_' + module, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    _require(obj.OUTPUT_BYTES == _MAX_RECEIPT and stage in obj.STAGES)
    return obj.validate_receipt


def _bounded_receipt(value):
    # Preflight before native type conversion or the original validator's
    # JSON serialization; both operate only on the one selected receipt.
    remaining = _MAX_RECEIPT
    nodes = 0
    def visit(x, depth):
        nonlocal remaining, nodes
        nodes += 1
        _require(depth <= 12 and nodes <= 4096 and remaining > 0)
        remaining -= 1
        if isinstance(x, dict):
            _require(len(x) <= 4096)
            for key, item in x.items():
                _require(isinstance(key, str))
                visit(key, depth + 1)
                visit(item, depth + 1)
        elif isinstance(x, list):
            _require(len(x) <= 4096)
            for item in x:
                visit(item, depth + 1)
        elif isinstance(x, str):
            remaining -= len(x)
        else:
            _require(x is None or isinstance(x, (bool, int)))
            if isinstance(x, int):
                _require(-255 <= x <= 255)
        _require(remaining >= 0)
    visit(value, 0)
    value = transform_to_native_types(value)
    _require(type(value) is dict and len(json.dumps(value, ensure_ascii=True,
             allow_nan=False, separators=(',', ':')).encode('ascii')) <= _MAX_RECEIPT)
    return value


def _row(status='UNKNOWN', reason='OUTCOME_UNKNOWN', rc=None, receipt=None):
    return dict(status=status, reason_code=reason, rc=rc, receipt=receipt)


class ResultReceiver:
    """One bounded, controller-owned join of actual events and registers.

    Bind expected hosts and fixed labels before native execution. All
    returned receipts are private; RECEIPT means typed data, never readiness
    or proof of remote cleanup. Unknown/invalid results grant no continuation.
    The actual dispatch/authority gate is outside this receiver (N2b/N4).
    """
    def __init__(self, inventory, variables, hosts, tasks):
        hosts, tasks = tuple(hosts), tuple(tasks)
        _require(1 <= len(hosts) <= 10 and len(set(hosts)) == len(hosts)
                 and all(type(h) is str and _HOST.fullmatch(h) and h in inventory.hosts for h in hosts))
        _require(1 <= len(tasks) <= len(TASKS) and len(set(tasks)) == len(tasks)
                 and all(t in TASKS for t in tasks))
        _require(variables._inventory is inventory)
        self._inventory = inventory
        self._variables = variables
        self._hosts = hosts
        self._tasks = tasks
        self._validators = {t: _validator(*TASKS[t][:2]) for t in tasks}
        self._uuids = {}
        self._events = {}
        self.invalid = False
        self._finished = False
        self._stats_seen = False
        # Reject old register state, rather than merging inventory/extra-vars
        # or treating a pre-existing cache entry as current-run evidence.
        cache = variables._nonpersistent_fact_cache
        _require(all(TASKS[t][2] not in cache.get(h, {}) for h in hosts for t in tasks))

    def _task(self, task, *, native_event=False):
        name = str(task.name)
        _require(name in self._tasks)
        module, stage, register = TASKS[name]
        # Native execution adds its own _ansible_* module arguments to the
        # event task. Only the task-start snapshot may bind the original
        # user arguments; recheck all non-framework arguments on the event.
        args = task.args
        if native_event:
            args = {k: v for k, v in args.items() if not k.startswith('_ansible_')}
        _require(task.action in (module, 'ansible.legacy.' + module,
                                'security.compliance_pqc_readiness.' + module)
                 and args == {'stage': stage} and task.register == register
                 and task.no_log is True and task.become is False
                 and not task.delegate_to and not task.loop and not task.async_val
                 and not task.ignore_errors and not task.ignore_unreachable)
        uuid = str(task._uuid)
        _require(bool(uuid) and len(uuid) <= 128)
        return name, uuid

    def task_start(self, task):
        try:
            _require(not self._finished and not self._stats_seen)
            if task.implicit:
                return
            name, uuid = self._task(task)
            _require(self._uuids.get(name, uuid) == uuid
                     and all(t == name or u != uuid for t, u in self._uuids.items()))
            self._uuids[name] = uuid
        except (AttributeError, KeyError, TypeError, ValueError):
            self.invalid = True

    def event(self, status, result):
        try:
            task, host = result.task, result.host
            if task.implicit:
                return
            _require(not self._finished and not self._stats_seen
                     and status in ('OK', 'FAILED', 'UNREACHABLE', 'SKIPPED'))
            name, uuid = self._task(task, native_event=True)
            alias = str(host.name)
            _require(self._uuids.get(name) == uuid and alias in self._hosts
                     and self._inventory.hosts.get(alias) is host)
            key = (alias, name)
            _require(key not in self._events)
            # Do not copy any native event result/vars/exception/diagnostic.
            self._events[key] = status
        except (AttributeError, KeyError, TypeError, ValueError):
            self.invalid = True

    def stats(self, stats):
        # Only the fact of terminal native stats is needed here. The recap
        # does not authorize anything or certify cleanup or receipt success.
        if self._stats_seen or self._finished:
            self.invalid = True
        self._stats_seen = True

    def finish(self):
        """Call after the native invocation returns. One consumption only."""
        _require(not self._finished)
        self._finished = True
        rows = {(h, t): _row() for h in self._hosts for t in self._tasks}
        if not self._stats_seen or self.invalid:
            return False, rows
        cache = self._variables._nonpersistent_fact_cache
        for (host, name), status in self._events.items():
            if status != 'OK':
                rows[host, name] = _row(status)
                continue
            try:
                registered = cache.get(host, {}).get(TASKS[name][2])
                _require(isinstance(registered, dict) and registered.get('changed') is False
                         and not any(registered.get(k) for k in ('failed', 'unreachable', 'skipped'))
                         and 'receipt' in registered)
                receipt = self._validators[name](_bounded_receipt(registered['receipt']), TASKS[name][1])
                reason, rc = receipt['reason_code'], receipt['rc']
                outcome = ('RECEIPT' if reason == 'COMMAND_OK' else
                           'FAILED' if reason in _ORDINARY else 'UNKNOWN')
                rows[host, name] = _row(outcome, reason, rc, receipt)
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
                self.invalid = True
        # A missing/foreign/duplicate/invalid result is not a successful
        # handoff; preserve only closed valid data for otherwise valid keys.
        complete = (not self.invalid and len(self._events) == len(rows)
                    and all(row['status'] != 'UNKNOWN' for row in rows.values()))
        return complete, rows


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = 'stdout'
    CALLBACK_NAME = 'pqc_assessment_results'
    CALLBACK_NEEDS_ENABLED = True
    # In-process controller binding, never an option, env var or data token.
    _pending_receiver = None

    @classmethod
    def bind(cls, receiver):
        _require(type(receiver) is ResultReceiver and cls._pending_receiver is None)
        cls._pending_receiver = receiver

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._receiver = type(self)._pending_receiver
        type(self)._pending_receiver = None

    def v2_playbook_on_task_start(self, task, is_conditional):
        if self._receiver is not None:
            self._receiver.task_start(task)

    def v2_runner_on_ok(self, result):
        if self._receiver is not None:
            self._receiver.event('OK', result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        if self._receiver is not None:
            if ignore_errors:
                self._receiver.invalid = True
            else:
                self._receiver.event('FAILED', result)

    def v2_runner_on_unreachable(self, result):
        if self._receiver is not None:
            self._receiver.event('UNREACHABLE', result)

    def v2_runner_on_skipped(self, result):
        if self._receiver is not None:
            self._receiver.event('SKIPPED', result)

    def v2_playbook_on_stats(self, stats):
        if self._receiver is not None:
            self._receiver.stats(stats)
