"""Private AC-TQ-R2 / I2-LIVE-CONTRACT-A1 native task transport.

Not a registry or CLI grant. The controller owns the fixed context, snapshots,
worker groups and result bindings; Ansible owns normal module execution.
The old independent-receipt transport remains separate.
"""
import contextlib
import contextvars
import ctypes
import hashlib
import inspect
import json
import os
import re
import shlex
import signal
import sys
import uuid
import tempfile
import threading
import time
from multiprocessing import get_context
from pathlib import Path
from typing import NamedTuple

from tools import batch_execution as batch, platform, scan_collectors as bridge

MODULE = 'security.compliance_pqc_readiness.pqc_platform_acquire'
STAGES = bridge._PLATFORM_STAGES
STAGE_SECONDS = 76
CLEANUP_SECONDS = 2
SSH_SECONDS = 15
FRAME_BYTES = bridge._STAGE_FRAME_BYTES
_COLLECTION = batch.ROOT / 'ansible_collections/security/compliance_pqc_readiness'
_MODULE = _COLLECTION / 'plugins/modules/pqc_platform_acquire.py'
_HELPER = _COLLECTION / 'plugins/module_utils/pqc_bounded_execution.py'


class _Descriptor(NamedTuple):
    producer: str
    module: str
    path: Path
    stages: tuple
    receipt_bytes: int
    frame_bytes: int
    helper: Path


# Closed product selection; no registration, imported driver or caller args.
_PLATFORM = _Descriptor(bridge.PLATFORM, MODULE, _MODULE, STAGES,
                        bridge._STAGE_RECEIPT_BYTES, FRAME_BYTES, _HELPER)
_OPENSSL = _Descriptor(bridge.OPENSSL, 'security.compliance_pqc_readiness.pqc_openssl_acquire',
                       _COLLECTION / 'plugins/modules/pqc_openssl_acquire.py', bridge._OPENSSL_STAGES,
                       bridge._STAGE_RECEIPT_BYTES, FRAME_BYTES, _HELPER)


_POLICY = _Descriptor(bridge.POLICY, 'security.compliance_pqc_readiness.pqc_policy_acquire',
                      _COLLECTION / 'plugins/modules/pqc_policy_acquire.py', bridge._POLICY_STAGES,
                      bridge._POLICY_RECEIPT_BYTES, bridge._POLICY_FRAME_BYTES, _HELPER)
_SSH = _Descriptor(bridge.SSH, 'security.compliance_pqc_readiness.pqc_ssh_acquire',
                   _COLLECTION / 'plugins/modules/pqc_ssh_acquire.py', bridge._SSH_STAGES,
                   bridge._SSH_RECEIPT_BYTES, bridge._SSH_FRAME_BYTES, _HELPER)
_CERT = _Descriptor(bridge.CERT, 'security.compliance_pqc_readiness.pqc_cert_acquire',
                    _COLLECTION / 'plugins/modules/pqc_cert_acquire.py', bridge._CERT_STAGES,
                    bridge._CERT_RECEIPT_BYTES, bridge._CERT_FRAME_BYTES, _HELPER)


def _is_a2(ctx):
    return type(ctx) is batch._NativeCollectorA2Context


def _descriptor(producer, *, a2=False):
    descriptors = (_PLATFORM, _OPENSSL, _POLICY, _SSH, _CERT) if a2 else (_PLATFORM, _OPENSSL)
    _require(type(producer) is str and producer in tuple(d.producer for d in descriptors),
             'UNSUPPORTED_PRODUCER')
    return next(d for d in descriptors if d.producer == producer)


def _validator(producer, *, a2=False):
    desc = _descriptor(producer, a2=a2)
    return {
        _PLATFORM: bridge._bound_stage_validator,
        _OPENSSL: bridge._bound_openssl_stage_validator,
        _POLICY: bridge._bound_policy_stage_validator,
        _SSH: bridge._bound_ssh_stage_validator,
        _CERT: bridge._bound_cert_stage_validator,
    }[desc]()


class _NativeStageReceipt(NamedTuple):
    # Internal result of an actual fixed Task/Worker join, not a public grant.
    run_id: str
    target_id: str
    task_uuid: str
    producer_id: str
    stage: str
    module: str
    receipt: dict
_DENIED = 'CONNECTION_POLICY_DENIED'


def _require(ok, reason=_DENIED):
    batch.require(ok, 4, reason)


def _file_identity(path):
    # Only shipped controller code, never a private key or remote file.
    path = Path(path)
    _require(path.resolve(strict=True) == path and path.is_file())
    return batch._source_identity(str(path)), hashlib.sha256(path.read_bytes()).digest()


def _code_identity(producer=bridge.PLATFORM, *, a2=False):
    from ansible.plugins import loader
    from ansible.plugins.action import normal
    desc = _descriptor(producer, a2=a2)
    resolved = loader.module_loader.find_plugin_with_context(desc.module)
    action = loader.action_loader.find_plugin_with_context('ansible.legacy.normal')
    _require(resolved.resolved and Path(resolved.plugin_resolved_path).resolve() == desc.path
             and not resolved.action_plugin and action.resolved
             and Path(action.plugin_resolved_path).resolve() == Path(normal.__file__).resolve()
             and not loader.action_loader.has_plugin(desc.module), 'NATIVE_MODULE_UNVERIFIED')
    _validator(producer, a2=a2)
    return producer, _file_identity(desc.path), _file_identity(desc.helper)


def _same_code(identities, *, a2=False):
    return all(_code_identity(identity[0], a2=a2) == identity for identity in identities)


def _task_contract(task, stage, prepared=False, *, producer=bridge.PLATFORM, a2=False):
    desc = _descriptor(producer, a2=a2)
    args = dict(task.args)
    if prepared and any(k.startswith('_ansible_') for k in args):
        # Normal Action adds these private fields after fixed task resolution.
        # They are never accepted as original task arguments.
        fields = {'check_mode', 'no_log', 'debug', 'diff', 'verbosity', 'version',
                  'module_name', 'syslog_facility', 'selinux_special_fs', 'socket',
                  'shell_executable', 'keep_remote_files', 'tmpdir', 'remote_tmp',
                  'ignore_unknown_opts', 'target_log_info', 'tracebacks_for', 'string_conversion_action'}
        _require(set(args) <= {'stage', *('_ansible_' + k for k in fields)}
                 and args.get('_ansible_no_log') is True and not args.get('_ansible_debug')
                 and not args.get('_ansible_diff') and not args.get('_ansible_check_mode')
                 and not args.get('_ansible_keep_remote_files') and not args.get('_ansible_socket')
                 and args.get('_ansible_shell_executable') == '/bin/sh'
                 and args.get('_ansible_module_name') == desc.module)
        args = {k: v for k, v in args.items() if not k.startswith('_ansible_')}
    _require(stage in desc.stages and task.action == desc.module and args == {'stage': stage}
             and not task.delegate_to and not task.run_once and not task.loop
             and not task.become and task.no_log is True and not task.async_val
             and not task.until and not task.retries and all(not x for x in (task.environment or []))
             and not task.check_mode and not task.diff)


def _vars_contract(values):
    _require(values.get('ansible_connection', 'ssh') in ('ssh', 'ansible.builtin.ssh')
             and not batch._scope.flag(batch._scalar(values.get('ansible_become', False)), 4)
             and not values.get('ansible_delegated_vars')
             and values.get('ansible_shell_type', 'sh') in ('sh', 'ansible.builtin.sh')
             and values.get('ansible_shell_executable', '/bin/sh') == '/bin/sh')
    for k, v in values.items():
        if isinstance(k, str) and k.startswith('ansible_') and isinstance(v, str):
            batch._literal(v)
    # Effective interpreter inputs are resolved separately with Ansible's
    # config manager, including fallback and cached discovery facts.
    # The normal action may make a private remote work directory, but not
    # a caller-provided executable, shell script, or templated work path.
    tmp = values.get('ansible_remote_tmp', '~/.ansible/tmp')
    _require(isinstance(tmp, str) and bool(re.fullmatch(r'(?:/|~/)[A-Za-z0-9_./+-]+', tmp))
             and '..' not in tmp.split('/'))
    _require(not any(values.get(k) for k in ('ansible_password', 'ansible_ssh_pass', 'ansible_ssh_password',
             'ansible_private_key', 'ansible_ssh_private_key', 'ansible_private_key_passphrase',
             'ansible_ssh_private_key_passphrase', 'ansible_pkcs11_provider', 'ansible_ssh_pkcs11_provider')))
    # Disallow runtime injection into normal action / shell or interpreter
    # discovery. Inventory values are inputs, not dispatch grants.
    for k in ('ansible_module_defaults', 'ansible_action_plugins', 'ansible_module_utils',
              'ansible_network_os', 'ansible_transfer_method', 'ansible_environment'):
        _require(not values.get(k))


_AUTO_INTERPRETERS = frozenset(('auto', 'auto_silent', 'auto_legacy', 'auto_legacy_silent'))
_INTERPRETER_FACT = 'discovered_interpreter_python'


def _python_candidate(value, *, absolute=False):
    # Fixed literal executable grammar, not a PATH search on the controller.
    # Admit the normal distribution Python, platform-python and versioned
    # CPython names in administrator-managed absolute paths or bare fallback
    # names. No shell syntax, options, relative paths or traversal.
    _require(isinstance(value, str) and 0 < len(value) <= 4096)
    value = str(value)
    _require(bool(re.fullmatch(r'(?:/(?:[A-Za-z0-9_.+-]+/)*)?(?:python(?:[0-9]+(?:\.[0-9]+)*t?)?|platform-python)', value))
             and not any(part in ('.', '..') for part in value.split('/'))
             and (not absolute or value.startswith('/')))
    return value


def _interpreter_contract(values):
    from ansible import constants as C
    # ConfigManager performs the real variable/config/env/default precedence.
    # Do not let its coercion hide a malformed inventory list or scalar.
    if 'ansible_python_interpreter' in values:
        _require(isinstance(values['ansible_python_interpreter'], str))
    if 'ansible_interpreter_python_fallback' in values:
        _require(isinstance(values['ansible_interpreter_python_fallback'], list))
    mode = C.config.get_config_value('INTERPRETER_PYTHON', variables=values)
    _require(isinstance(mode, str))
    mode = str(mode)
    if mode not in _AUTO_INTERPRETERS:
        mode = _python_candidate(mode, absolute=True)
    fallback = C.config.get_config_value('INTERPRETER_PYTHON_FALLBACK', variables=values)
    _require(isinstance(fallback, list) and 0 < len(fallback) <= 64)
    candidates = tuple(_python_candidate(item) for item in fallback)
    _require(sum(map(len, candidates)) <= 16384)
    facts = values.get('ansible_facts', {})
    _require(isinstance(facts, dict))
    cached = (_python_candidate(facts[_INTERPRETER_FACT], absolute=True)
              if _INTERPRETER_FACT in facts else None)
    return mode, candidates, cached


def _connection_contract(conn, values):
    from ansible.plugins.connection import ssh
    from ansible.plugins.shell import sh
    _require(Path(inspect.getfile(type(conn))).resolve() == Path(ssh.__file__).resolve()
             and Path(inspect.getfile(type(conn._shell))).resolve() == Path(sh.__file__).resolve()
             and conn.become is None and not conn.force_persistence
             and conn._play_context.become is False)
    options = conn.get_options()
    _require(options.get('host_key_checking') is True
             and not any(options.get(k) for k in ('password', 'private_key', 'private_key_passphrase', 'pkcs11_provider')))
    host = batch._address(options.get('host') or conn._play_context.remote_addr)
    user, port = batch._scalar(options.get('remote_user')), batch._scalar(options.get('port'))
    if user:
        batch._option('user', user)
    if port is not None:
        _require(type(port) is int and 1 <= port <= 65535)
    for binary in ('ssh', 'sftp', 'scp'):
        _require(options.get(binary + '_executable') in (binary, '/usr/bin/' + binary))
    if options.get('private_key_file'):
        batch._option('identityfile', options['private_key_file'])
    _require(all(not options.get(k) or options[k] == options.get('ssh_extra_args')
                 for k in ('scp_extra_args', 'sftp_extra_args')))
    shell = conn._shell.get_options()
    tmp = shell.get('remote_tmp')
    _require(isinstance(tmp, str) and bool(re.fullmatch(r'(?:/|~/)[A-Za-z0-9_./+-]+', tmp))
             and '..' not in tmp.split('/') and not shell.get('world_readable_temp'))
    _require(options.get('ssh_transfer_method') in ('smart', 'sftp', 'scp', 'piped'))
    raw, groups, path = batch._native_raw(conn)
    _, directives = batch._args([x for group in groups for x in group])
    # Native option precedence must not silently send a task as a different
    # user/port than the resolved inventory identity.
    _require(all((k != 'user' or user is None or v == user)
                 and (k != 'port' or port is None or int(v) == port) for k, v in directives))
    closure = batch._config_closure(path, native_transport=True)
    return options, shell, raw, groups, _interpreter_contract(values), path, closure.fingerprint, host


def _prepare(ctx, name, stage, producer=bridge.PLATFORM):
    from ansible import constants as C
    from ansible.executor.task_executor import TaskExecutor
    from ansible.playbook.play import Play
    from ansible.playbook.play_context import PlayContext
    from ansible.plugins.loader import connection_loader
    from ansible.template import Templar
    a2 = _is_a2(ctx)
    desc = _descriptor(producer, a2=a2)
    _require(name in ctx._targets and stage in desc.stages)
    play = Play.load({'hosts': list(ctx._targets), 'gather_facts': False,
                      'connection': 'ssh', 'become': False, 'serial': 2,
                      'tasks': [{desc.module: {'stage': stage}, 'connection': 'ssh',
                                 'become': False, 'no_log': True}]},
                     variable_manager=ctx._variables, loader=ctx._loader)
    task = play.tasks[0].block[0]
    _task_contract(task, stage, producer=producer, a2=a2)
    host = ctx._inventory.hosts[name]
    values = ctx._variables.get_vars(play=play, host=host, task=task, include_hostvars=False, use_cache=False)
    _vars_contract(values)
    templar = Templar(loader=ctx._loader, variables=values)
    pc = PlayContext(play=play).set_task_and_variable_override(task=task, variables=values, templar=templar)
    pc.post_validate(templar=templar)
    if not pc.remote_addr:
        pc.remote_addr = host.address
    _require(pc.connection in ('ssh', 'ansible.builtin.ssh') and pc.become is False and not pc.password)
    batch._address(pc.remote_addr)
    conn = connection_loader.get_with_context('ansible.builtin.ssh', pc, new_stdin=None,
                         task_uuid=task._uuid, ansible_playbook_pid=os.getpid()).object
    conn.set_become_plugin(None)
    consumed = set(C.config.get_plugin_vars('connection', conn._load_name))
    consumed.update(C.config.get_plugin_vars('shell', conn._shell._load_name))
    _require(all(batch._scalar(values[k]) is None or type(batch._scalar(values[k])) in (str, bool, int)
                 for k in consumed & values.keys()))
    executor = TaskExecutor.__new__(TaskExecutor)
    executor._task, executor._play_context, executor._connection = task, pc, conn
    executor._set_connection_options(values, templar)
    return host, task, values, pc, _connection_contract(conn, values)


def _normalize(conn, expected, snapshot):
    options, _, _, groups, _, _, _, _ = expected
    protected = {k.lower() for k, _ in batch._NATIVE_SCAN_PROFILE}
    # Preserve admitted argument order, replace only per-scan protections and
    # the verified config selection. Transfer and SSH consume the same route.
    cleaned = []
    for group in groups:
        args = []
        i = 0
        while i < len(group):
            flag = group[i]
            if flag == '-C':
                args.append(flag); i += 1; continue
            value = group[i+1]; i += 2
            if flag != '-F' and value.partition('=')[0].lower() not in protected:
                args.extend((flag, value))
        cleaned.append(args)
    extra = shlex.join(cleaned[2])
    changed = dict(ssh_args=shlex.join([*batch._NATIVE_SCAN_ARGS, '-F', str(snapshot), *cleaned[0]]),
                   ssh_common_args=shlex.join(cleaned[1]), ssh_extra_args=extra,
                   scp_extra_args=extra, sftp_extra_args=extra, host_key_checking=True,
                   timeout=SSH_SECONDS, reconnection_retries=0, use_tty=False,
                   control_path=None, sftp_batch_mode=True,
                   ssh_transfer_method='sftp' if options['ssh_transfer_method'] == 'smart' else options['ssh_transfer_method'])
    for binary in ('ssh', 'scp', 'sftp'):
        changed[binary + '_executable'] = '/usr/bin/' + binary
    if 'verbosity' in options:
        changed['verbosity'] = 0
    for key, value in changed.items():
        conn.set_option(key, value)
    _require(all(conn.get_option(k) == v for k, v in changed.items()))
    return changed


def _checked_receipt(result, stage, producer=bridge.PLATFORM, *, a2=False):
    # Normal native task completion, not a manufactured _StageCompletion.
    # Ansible adds private callback/transport metadata; none is exported.
    _require(isinstance(result, dict) and result.get('changed') is False
             and not any(result.get(k) for k in ('failed', 'unreachable', 'skipped', 'exception', 'diff'))
             and result.get('invocation') == {'module_args': {'stage': stage}}, 'INVALID_NATIVE_RESULT')
    raw = json.dumps(result.get('receipt'), separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    _require(len(raw) <= _descriptor(producer, a2=a2).receipt_bytes, 'INVALID_NATIVE_RESULT')
    return _validator(producer, a2=a2)(batch._scope.strict_json(raw), stage)


class _ResultSlot:
    """Fixed-size single-writer result; parent reads only after worker join."""
    def __init__(self, run_id, name, task_id, stage, producer=bridge.PLATFORM, *, family, a2=False):
        _require(type(family) is str and family in ('classic', 'tagged'), 'INVALID_NATIVE_RESULT')
        desc = _descriptor(producer, a2=a2)
        _require(stage in desc.stages)
        self.run_id, self.name, self.task_id, self.stage = run_id, name, task_id, stage
        self.producer, self.module, self.a2 = producer, desc.module, a2
        self.family = family
        ctx = get_context('fork')
        self.data = ctx.RawArray('B', desc.frame_bytes)
        self.packaged = ctx.RawValue('B', 0)
        self.length = ctx.RawValue('i', 0)
        self.started = ctx.RawValue('B', 0)
        self.denied = ctx.RawValue('B', 0)

    def send_task_result(self, *args, **kwargs):
        try:
            _require(self.length.value == 0 and not self.denied.value and self.started.value == 1
                     and self.packaged.value == 1)
            if self.family == 'tagged':
                _require(len(args) == 1 and not kwargs)
                result = args[0].as_wire_task_result()
                name, task_id, data = result.host_name, result.task_uuid, result.return_data
                fields = result.task_fields
            else:
                # Classic callback: task_fields must be supplied exactly once.
                _require(self.family == 'classic')
                _require((len(args) == 4 and not kwargs)
                         or (len(args) == 3 and kwargs.keys() == {'task_fields'}))
                name, task_id, data = args[:3]
                fields = args[3] if len(args) == 4 else kwargs['task_fields']
            # Both native APIs must attest the actual action. Never replace
            # absent or malformed callback fields with the expected module.
            _require(type(fields) is dict and 'action' in fields)
            action = fields['action']
            _require(name == self.name and task_id == self.task_id
                     and type(action) is str and action == self.module)
            receipt = _checked_receipt(data, self.stage, self.producer, a2=self.a2)
            raw = json.dumps(dict(run_id=self.run_id, target_id=name, task_uuid=task_id,
                                  producer_id=self.producer, module=action,
                                  stage=self.stage, receipt=receipt),
                             separators=(',', ':'), ensure_ascii=True).encode('ascii')
            _require(0 < len(raw) <= _descriptor(self.producer, a2=self.a2).frame_bytes)
            self.data[:len(raw)] = raw
            self.length.value = len(raw)
        except Exception:
            self.length.value = -1
            if self.started.value:
                batch._latch_remote_cleanup()

    def send_display(self, *args, **kwargs):
        pass

    def send_callback(self, *args, **kwargs):
        pass

    def send_prompt(self, *args, **kwargs):
        self.denied.value = 1
        raise batch.Denied(4, _DENIED)

    def read(self):
        n = self.length.value
        _require(0 < n <= _descriptor(self.producer, a2=self.a2).frame_bytes and self.started.value == 1
                 and self.packaged.value == 1 and not self.denied.value, 'INVALID_NATIVE_RESULT')
        frame = batch._scope.strict_json(bytes(self.data[:n]))
        _require(type(frame) is dict and frame.keys() == {'run_id', 'target_id', 'task_uuid',
                 'producer_id', 'module', 'stage', 'receipt'}
                 and (frame['run_id'], frame['target_id'], frame['task_uuid'], frame['producer_id'],
                      frame['module'], frame['stage'])
                 == (self.run_id, self.name, self.task_id, self.producer, self.module, self.stage),
                 'INVALID_NATIVE_RESULT')
        return _validator(self.producer, a2=self.a2)(frame['receipt'], self.stage)


def _native_io(original, argv, in_data, *args, **kwargs):
    # The only test I/O seam: the real native command builder, TaskExecutor,
    # normal Action and SSH plugin run before this internal boundary.
    return original(argv, in_data, *args, **kwargs)


def _install_worker_guard(ctx, prepared, stage, snapshot, slot, end, identity):
    from ansible.executor.task_executor import TaskExecutor
    from ansible.plugins.action import normal
    host, task, _, _, expected = prepared
    get_connection = TaskExecutor._get_connection
    set_options = TaskExecutor._set_connection_options
    get_action = TaskExecutor._get_action_handler_with_module_context
    selected = []
    # Interpreter selection is bound independently of SSH options. Both
    # versions call ConfigManager during normal Action packaging; 2.18 also
    # executes the first discovered candidate for its native distro probe.
    from ansible.executor import interpreter_discovery, module_common
    from ansible.plugins import action as action_base
    from ansible.errors import AnsibleError
    original_discover = action_base.discover_interpreter
    original_shebang = module_common._get_shebang
    interpreter_expected = expected[4]
    discovered = []

    def interpreter_check(values):
        actual = _interpreter_contract(values)
        mode, fallback, cached = interpreter_expected
        if discovered:
            cached = discovered[0]
        _require(actual == (mode, fallback, cached), 'CONNECTION_CONTEXT_DRIFT')
        return actual

    def interpreter_denied():
        # Ansible 2.18/2.19 discovery catches ordinary exceptions and falls
        # back. AnsibleError must propagate instead of enabling a new probe.
        slot.denied.value = 1
        raise AnsibleError('CONNECTION_POLICY_DENIED') from None

    def discover(action, interpreter_name, discovery_mode, task_vars):
        try:
            mode, fallback, cached = interpreter_check(task_vars)
            _require(action._connection is selected[0] and interpreter_name == 'python'
                     and mode in _AUTO_INTERPRETERS and discovery_mode == mode
                     and cached is None and not discovered)
            execute = action._low_level_execute_command
            legacy = ctx._core_api.family == 'classic'
            prefix = 'echo PLATFORM; uname; echo FOUND; ' if legacy else 'echo FOUND; '
            bootstrap = prefix + '; '.join("command -v '%s'" % item for item in fallback) + '; echo ENDFOUND'
            found = []
            probes = []

            def guarded_probe(command, *args, **kwargs):
                try:
                    interpreter_check(task_vars)
                    _require(not slot.denied.value and not args and kwargs.get('sudoable') is False
                             and set(kwargs) <= {'sudoable', 'in_data'})
                    if not probes:
                        _require(command == bootstrap and not kwargs.get('in_data'))
                    else:
                        # 2.18's extended platform probe consumes the FIRST
                        # returned path before discover_interpreter returns.
                        import pkgutil
                        _require(legacy and len(probes) == 1 and found and command == found[0]
                                 and kwargs.get('in_data') == pkgutil.get_data('ansible.executor.discovery', 'python_target.py'))
                    probes.append(command)
                    result = execute(command, *args, **kwargs)
                    if len(probes) == 1:
                        stdout = result.get('stdout')
                        _require(isinstance(stdout, str) and result.get('rc') == 0)
                        match = interpreter_discovery.foundre.match(stdout)
                        _require(match is not None)
                        # Validate every candidate before upstream's second
                        # probe or selection. Bare configured names resolve
                        # to matching absolute basenames via native command -v.
                        for line in match.groups()[-1].splitlines():
                            if not line.strip():
                                continue
                            candidate = _python_candidate(line.strip(), absolute=True)
                            _require(line.startswith('/') and any(
                                candidate == item if item.startswith('/') else os.path.basename(candidate) == item
                                for item in fallback))
                            found.append(candidate)
                    return result
                except Exception:
                    interpreter_denied()

            action._low_level_execute_command = guarded_probe
            try:
                value = original_discover(action, interpreter_name, discovery_mode, task_vars)
            finally:
                action._low_level_execute_command = execute
            _require(not slot.denied.value and probes)
            value = _python_candidate(value, absolute=True)
            _require(value in found or (not found and value == '/usr/bin/python3'))
            discovered.append(value)
            return value
        except Exception:
            interpreter_denied()

    def shebang(interpreter, task_vars, templar, args=tuple(), remote_is_local=False):
        try:
            mode, _, cached = interpreter_check(task_vars)
            _require(not slot.denied.value and os.path.basename(interpreter) == 'python'
                     and not remote_is_local and not args)
        except Exception:
            interpreter_denied()
        # Preserve the native InterpreterDiscoveryRequiredError so normal
        # Action performs its usual discovery and retries module packaging.
        line, chosen = original_shebang(interpreter, task_vars, templar, args, remote_is_local)
        try:
            chosen = _python_candidate(chosen, absolute=True)
            _require(chosen == (cached if mode in _AUTO_INTERPRETERS else mode)
                     and line == '#!' + chosen)
            return line, chosen
        except Exception:
            interpreter_denied()

    action_base.discover_interpreter = discover
    module_common._get_shebang = shebang

    def check(executor):
        try:
            _require(time.monotonic() < end and not slot.denied.value
                     and not batch._remote_poisoned() and not batch._snapshot_poisoned())
            _require(executor._host.name == host.name and executor._task._uuid == task._uuid)
            _task_contract(executor._task, stage, prepared=bool(selected), producer=slot.producer, a2=slot.a2)
            _require(batch._source_identity(ctx._source) == ctx._source_id
                     and _same_code(identity, a2=_is_a2(ctx))
                     and batch._config_closure(expected[-3], native_transport=True).fingerprint == expected[-2]
                     and batch._project(ctx._inventory, ctx._variables, ctx._request)
                     == (ctx._targets, ctx._flags, ctx._decisions), 'CONNECTION_CONTEXT_DRIFT')
            snapshot.check()
        except Exception:
            slot.denied.value = 1
            raise batch.Denied(4, _DENIED) from None

    def connection(executor, cvars, templar, current_connection):
        check(executor)
        _vars_contract(cvars)
        interpreter_check(cvars)
        _require(current_connection in ('ssh', 'ansible.builtin.ssh') and not selected)
        conn = get_connection(executor, cvars, templar, current_connection)
        selected.append(conn)
        return conn

    def options(executor, variables, templar):
        check(executor)
        _vars_contract(variables)
        interpreter_check(variables)
        result = set_options(executor, variables, templar)
        conn = executor._connection
        _require(selected == [conn] and _connection_contract(conn, variables) == expected, 'CONNECTION_CONTEXT_DRIFT')
        changed = _normalize(conn, expected, snapshot)
        resolved_options = dict(expected[0], **changed)
        builder = conn._build_command
        # Transfer methods call _bare_run directly; guarding only _run would
        # leave the native module-transfer subprocess unbound.
        bare_run = conn._bare_run
        issued = []
        # Ansible plugins may be loaded under their canonical loader name.
        # Patch only the globals of the actual native Popen call, in this
        # worker, not the subprocess module or the controller.
        import sys
        module = sys.modules[type(conn).__module__]
        native_subprocess = module.subprocess
        active = []

        class OwnedSubprocess:
            def __getattr__(self, key):
                return getattr(native_subprocess, key)

            def Popen(self, argv, *args, **kwargs):
                _require(active == [tuple(argv)] and not kwargs.get('shell')
                         and not kwargs.get('start_new_session') and not kwargs.get('preexec_fn')
                         and kwargs.get('process_group', -1) in (-1, None))
                return native_subprocess.Popen(argv, *args, **kwargs)

        module.subprocess = OwnedSubprocess()

        def build(binary, subsystem, *other):
            check(executor)
            _require(conn.become is None and not issued and subsystem in ('ssh', 'sftp', 'scp')
                     and binary == '/usr/bin/' + subsystem
                     and conn.get_options() == resolved_options
                     and conn._shell.get_options() == expected[1])
            if subsystem == 'ssh':
                _require(len(other) == 2 and os.fsdecode(other[0]) == expected[-1])
            elif subsystem == 'sftp':
                _require(len(other) == 1 and os.fsdecode(other[0]).strip('[]') == expected[-1])
            else:
                _require(len(other) == 2 and any(os.fsdecode(x).startswith((expected[-1]+':', '['+expected[-1]+']:')) for x in other))
            argv = builder(binary, subsystem, *other)
            _require(argv[0] == os.fsencode(binary) and argv.count(b'-F') == 1
                     and argv[argv.index(b'-F')+1] == os.fsencode(snapshot))
            issued.append(tuple(argv))
            return argv

        def run(argv, in_data, *args, **kwargs):
            check(executor)
            _require(issued == [tuple(argv)] and conn.become is None
                     and conn.get_options() == resolved_options and conn._shell.get_options() == expected[1])
            issued.clear()
            slot.started.value = 1
            active.append(tuple(argv))
            try:
                rc, out, err = _native_io(bare_run, argv, in_data, *args, **kwargs)
            finally:
                active.clear()
            _require(type(rc) is int and isinstance(out, bytes) and isinstance(err, bytes)
                     and len(out) + len(err) <= batch._scope.OUT_BYTES)
            return rc, out, err

        conn._build_command, conn._bare_run = build, run
        return result

    def action(executor, templar):
        check(executor)
        handler, module = get_action(executor, templar)
        _require(Path(inspect.getfile(type(handler))).resolve() == Path(normal.__file__).resolve()
                 and handler._connection is selected[0] and module is None, 'NATIVE_MODULE_UNVERIFIED')
        desc = _descriptor(slot.producer, a2=slot.a2)
        configure = handler._configure_module

        def configure_fixed(module_name, module_args, task_vars):
            check(executor)
            _require(module_name == desc.module and dict(module_args) == dict(executor._task.args)
                     and not slot.packaged.value, 'NATIVE_MODULE_UNVERIFIED')
            result = configure(module_name=module_name, module_args=module_args, task_vars=task_vars)
            # Enforce the selected packaging protocol, not an arbitrary
            # two/four tuple or a version-number default.
            arity = 4 if ctx._core_api.family == 'classic' else 2
            _require(isinstance(result, tuple) and len(result) == arity
                     and Path(result[-1]).resolve() == desc.path and _same_code(identity, a2=_is_a2(ctx)),
                     'NATIVE_MODULE_UNVERIFIED')
            slot.packaged.value = 1
            return result

        handler._configure_module = configure_fixed
        # Native Action may use the selected account's private module work
        # directory. Never transfer/delete at an arbitrary path returned by
        # a target, and do not accept success after a failed native removal.
        shell = handler._connection._shell
        make_tmp, expand, remove = handler._make_tmp_path, handler._remote_expand_user, handler._remove_tmp_path
        generate = shell._generate_temp_dir_name
        root = expected[1]['remote_tmp']
        parent, names, owned = [], [], []

        def valid_path(value):
            return (isinstance(value, str) and len(value) <= 4096
                    and bool(re.fullmatch(r'/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+/?', value))
                    and not any(x in ('.', '..') for x in value.strip('/').split('/')))

        def expand_user(path, *args, **kwargs):
            value = expand(path, *args, **kwargs)
            _require(path == root and valid_path(value)
                     and (value.rstrip('/') == root.rstrip('/') if not root.startswith('~/')
                          else value.rstrip('/').endswith(root[1:].rstrip('/'))))
            parent[:] = [value.rstrip('/')]
            return value

        def generate_name():
            value = generate()
            _require(isinstance(value, str) and re.fullmatch(r'ansible-tmp-[0-9.]+-[0-9]+-[0-9]+', value))
            names.append(value)
            return value

        def create_tmp(*args, **kwargs):
            _require(not owned and not names)
            try:
                value = make_tmp(*args, **kwargs)
                _require(len(parent) == len(names) == 1 and valid_path(value)
                         and value.rstrip('/') == parent[0] + '/' + names[0]
                         and shell.tmpdir == value)
                owned.append(value.rstrip('/'))
                return value
            except Exception:
                shell.tmpdir = None
                handler._cleanup_remote_tmp = False
                raise

        def remove_tmp(path, *args, **kwargs):
            if path is None and shell.tmpdir is None:
                _require(not owned)
                return remove(path, *args, **kwargs)
            _require(len(owned) == 1 and valid_path(path) and path.rstrip('/') == owned[0])
            result = remove(path, *args, **kwargs)
            _require(shell.tmpdir is None, 'REMOTE_CLEANUP_UNCONFIRMED')
            owned.clear()
            return result

        shell._generate_temp_dir_name = generate_name
        handler._remote_expand_user, handler._make_tmp_path = expand_user, create_tmp
        handler._remove_tmp_path = remove_tmp
        return handler, module

    TaskExecutor._get_connection = connection
    TaskExecutor._set_connection_options = options
    TaskExecutor._get_action_handler_with_module_context = action


def _worker(ctx, prepared, stage, snapshot, slot, end, identity, local_tmp, *, isolation=None):
    from ansible import constants as C, context
    from ansible.executor.process.worker import WorkerProcess
    from ansible.plugins import loader
    api = batch._check_core_context(ctx, native_transport=True)
    legacy = api.family == 'classic'
    host, task, values, pc, _ = prepared

    class NativeWorker(WorkerProcess):
        def run(self):
            if isolation is not None:
                from tools.scan_workflow import _close_inherited
                parent, fds, confirmed = isolation
                try:
                    if os.getpid() == parent or type(self) is not NativeWorker or self is not worker:
                        raise RuntimeError('WORKER_IDENTITY_UNVERIFIED')
                    _close_inherited(fds)
                    _B1_ACTIVE.set(None)
                    _B1_PROJECTION.set(None)
                    confirmed.value = 1
                except BaseException:
                    confirmed.value = -1
                    os._exit(1)
            batch._check_core_context(ctx, native_transport=True)
            # Tagged workers detach natively; classic workers do not.
            if legacy:
                os.setsid()
                fd = os.open(os.devnull, os.O_RDWR)
                for n in (0, 1, 2):
                    os.dup2(fd, n)
                os.close(fd)
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            _, hard = resource.getrlimit(resource.RLIMIT_AS)
            limit = 768 * 1024 * 1024
            if hard != resource.RLIM_INFINITY:
                limit = min(limit, hard)
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
            C.DEFAULT_LOCAL_TMP = local_tmp
            _install_worker_guard(ctx, prepared, stage, snapshot, slot, end, identity)
            super().run()

    kwargs = dict(final_q=slot, task_vars=values, host=host, task=task, play_context=pc,
                  loader=ctx._loader, variable_manager=ctx._variables, worker_id=0,
                  shared_loader_obj=loader if legacy else loader.get_plugin_loader_namespace())
    if not legacy:
        kwargs['cliargs'] = context.CLIARGS
    worker = NativeWorker(**kwargs)
    _require(worker._start_method == "fork" and worker._host is host and worker._task is task
             and worker.pid is None and worker._final_q is slot, "NATIVE_CONTEXT_UNVERIFIED")
    if isolation is not None:
        _B3_CREATED_WORKER.set(worker)
    return worker


# B1 is an in-process acquisition session, not a serialized source grant.
# The only projection authority is installed briefly by the same scheduler
# while sealing the exact prefix it committed. It never crosses a worker or
# survives the projection call.
_B3_CREATED_WORKER = contextvars.ContextVar('_pqc_b3_created_worker', default=None)
_B1_ACTIVE = contextvars.ContextVar('_pqc_b1_active', default=None)
_B1_PROJECTION = contextvars.ContextVar('_pqc_b1_projection', default=None)
_B1_STAGE_KEYS = frozenset(('ordinal', 'producer_id', 'stage', 'module', 'start_state',
    'io_state', 'local_cleanup', 'remote_cleanup', 'reason_code', 'task_uuid',
    'receipt_sha256', 'record_index'))
_B1_HOST_KEYS = frozenset(('lifecycle_version', 'run_id', 'target_id', 'scope_sha256',
    'rules_sha256', 'prefix_sha256', 'stages', 'stop_reason', 'ssh_local_halt',
    'cleanup_unconfirmed', 'sealed_at', 'evidence_sha256', 'companions_sha256',
    'outcomes_sha256', 'terminal_sha256'))
_B1_RUN_KEYS = frozenset(('lifecycle_version', 'run_id', 'scope_sha256', 'rules_version',
    'rules_sha256', 'started_at', 'finished_at', 'stop_reason', 'interrupted',
    'cleanup_unconfirmed', 'host_facts_sha256s'))
_B1_HOST_STOPS = batch._HOST_REASONS - {'COMPLETE', 'INCOMPLETE_COLLECTION', 'NO_VALID_RESULT'}
_B1_STAGE_REASONS = (bridge.FAILURES | batch._FATAL | bridge.CONNECTIONS |
                     {'COMMAND_OK', 'TOOL_UNAVAILABLE', 'NOT_SELECTED', 'NOT_DISPATCHED', 'STOPPED'})
_B1_PENDING = {'NOT_SELECTED', 'NOT_DISPATCHED', 'STOPPED'}
_B1_UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
_B1_CLEANUP = {'NOT_REQUIRED', 'CONFIRMED', 'UNCONFIRMED'}


def _b1_sha(value):
    return hashlib.sha256(bridge.wire_bytes(value)).hexdigest()


def _b1_hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _b1_digest(value):
    return type(value) is str and bridge.SHA.fullmatch(value) is not None


def _require_native_projection(prefix, run_id, target, flags, started_at, rules, facts):
    session = _B1_ACTIVE.get()
    _require(type(session) is _B1Session and session.owner_pid == os.getpid() and not session.finished,
             'INVALID_NATIVE_RESULT')
    session.check_frozen()
    active = _B1_PROJECTION.get()
    _require(active is not None and active[0] is prefix and active[1] is facts
             and active[2] is flags and active[3] is rules and active[4] == started_at
             and facts['run_id'] == run_id and facts['target_id'] == target
             and run_id == session.run_id and target in session.targets
             and flags == session.scope['flags'][target] and facts['scope_sha256'] == session.scope_sha,
             'INVALID_NATIVE_RESULT')
    return session.scope


def _b1_rules():
    path = batch.ROOT / 'config/assessment_rules.yml'
    before = batch._source_identity(str(path))
    with path.open('rb') as stream:
        raw = stream.read(bridge.assessment.MAX_RULE_BYTES + 1)
    _require(batch._source_identity(str(path)) == before, 'INVALID_NATIVE_RESULT')
    return raw, bridge.assessment.load_rules(raw)


def _b1_validate_stages(stages, plan, records, uuids):
    fixed = [(p, s, _descriptor(p, a2=True).module) for p, ss in plan for s in ss]
    _require(type(stages) is list and len(stages) == len(fixed) <= 16, 'INVALID_NATIVE_RESULT')
    actual = 0
    stopped = False
    last_record = -1
    for ordinal, (row, descriptor) in enumerate(zip(stages, fixed)):
        _require(type(row) is dict and row.keys() == _B1_STAGE_KEYS
                 and type(row['ordinal']) is int and row['ordinal'] == ordinal
                 and (row['producer_id'], row['stage'], row['module']) == descriptor
                 and row['start_state'] in ('NOT_STARTED', 'STARTED', 'START_UNCERTAIN')
                 and row['io_state'] in ('NOT_ENTERED', 'ENTERED', 'UNKNOWN')
                 and row['local_cleanup'] in _B1_CLEANUP and row['remote_cleanup'] in _B1_CLEANUP
                 and type(row['reason_code']) is str and row['reason_code'] in _B1_STAGE_REASONS,
                 'INVALID_NATIVE_RESULT')
        uid, digest, index = row['task_uuid'], row['receipt_sha256'], row['record_index']
        if uid is not None:
            _require(type(uid) is str and len(uid) <= 128 and _B1_UUID.fullmatch(uid)
                     and uid not in uuids and row['reason_code'] not in _B1_PENDING,
                     'INVALID_NATIVE_RESULT')
            uuids.add(uid)
        if row['start_state'] == 'NOT_STARTED':
            _require(row['io_state'] == 'NOT_ENTERED' and digest is None and index is None
                     and row['remote_cleanup'] == 'NOT_REQUIRED', 'INVALID_NATIVE_RESULT')
            if row['reason_code'] in _B1_PENDING:
                _require(uid is None and row['local_cleanup'] == 'NOT_REQUIRED', 'INVALID_NATIVE_RESULT')
        else:
            actual += 1
            _require(not stopped and uid is not None and row['local_cleanup'] != 'NOT_REQUIRED'
                     and row['reason_code'] not in _B1_PENDING, 'INVALID_NATIVE_RESULT')
            if row['start_state'] == 'START_UNCERTAIN':
                _require(digest is None and index is None, 'INVALID_NATIVE_RESULT')
            if row['io_state'] != 'NOT_ENTERED' and digest is None:
                _require(row['remote_cleanup'] == 'UNCONFIRMED', 'INVALID_NATIVE_RESULT')
        if digest is not None:
            _require(_b1_digest(digest) and uid is not None and row['start_state'] == 'STARTED'
                     and row['io_state'] == 'ENTERED' and row['local_cleanup'] == row['remote_cleanup'] == 'CONFIRMED',
                     'INVALID_NATIVE_RESULT')
        if index is not None:
            _require(digest is not None and type(index) is int and 0 <= index < len(records) and last_record <= index
                     and records[index]['producer_id'] == row['producer_id'], 'INVALID_NATIVE_RESULT')
            last_record = index
        if ('UNCONFIRMED' in (row['local_cleanup'], row['remote_cleanup'])
                or row['reason_code'] in batch._FATAL):
            stopped = True
    _require(actual <= 15, 'INVALID_NATIVE_RESULT')


class _B1Session:
    """One scheduler's actual stage facts and committed prefix, never a grant."""
    def __init__(self, ctx, run_id, flags, plans, started_at, *, workflow=None):
        _require(_is_a2(ctx) and ctx._batch_used and tuple(flags) == ctx._targets,
                 'INVALID_NATIVE_RESULT')
        self.ctx, self.run_id, self.started_at = ctx, run_id, started_at
        self.owner_pid = os.getpid()
        self.targets = tuple(ctx._targets)
        self.scope = batch._native_b1_scope(ctx, flags)
        self.workflow = workflow
        if 'inventory_authority_id' in self.scope:
            from tools.scan_workflow import _NativeControl
            _require(type(workflow) is _NativeControl and workflow.ctx is ctx and workflow.session is None,
                     'INVALID_NATIVE_RESULT')
        self.scope_sha = _b1_sha(self.scope)
        self.rules_raw, self.rules = _b1_rules()
        self.rules_sha = _b1_hash(self.rules_raw)
        self.rules_version = self.rules['rule_version']
        self.rules_value_sha = _b1_sha(self.rules)
        self.plans = {n: bridge._native_a2_plan(self.scope['flags'][n]) for n in ctx._targets}
        _require(self.plans == plans, 'INVALID_NATIVE_RESULT')
        self.stages = {n: [dict(ordinal=i, producer_id=p, stage=s, module=_descriptor(p, a2=True).module,
            start_state='NOT_STARTED', io_state='NOT_ENTERED', local_cleanup='NOT_REQUIRED',
            remote_cleanup='NOT_REQUIRED', reason_code='NOT_DISPATCHED', task_uuid=None,
            receipt_sha256=None, record_index=None)
            for i, (p, s) in enumerate((p, s) for p, ss in self.plans[n] for s in ss)]
            for n in ctx._targets}
        self.commits = {n: [] for n in ctx._targets}
        self.last = {n: -1 for n in ctx._targets}
        self.uuids = set()
        self.pending = None
        self.accepted = []  # single actual receipt references until record commit
        self.sealed = {}
        # Accepted remote interruption is independent of Controller signals.
        self.run_interrupted = False
        self.finished = False
        self.run_digest = None

    def active(self):
        _require(_B1_ACTIVE.get() is self and os.getpid() == self.owner_pid and not self.finished,
                 'INVALID_NATIVE_RESULT')

    def check_frozen(self):
        _require(self.scope_sha == _b1_sha(self.scope) and
                 self.scope.get('inventory_authority_id') == self.ctx._identity_authority() and
                 self.rules_value_sha == _b1_sha(self.rules)
                 and self.rules_sha == _b1_hash(self.rules_raw)
                 and self.rules_version == self.rules['rule_version'], 'INVALID_NATIVE_RESULT')

    def _selected(self, name, producer, snapshot):
        flags = self.scope['flags'][name]
        if producer == bridge.PLATFORM:
            return STAGES if snapshot is None or bridge._rpm_eligible(snapshot) else STAGES[:1]
        if snapshot is None or bridge._platform_status(snapshot) != 'UNVERIFIED':
            return ()
        if producer == bridge.OPENSSL:
            plan = bridge._openssl_plan(flags)
        else:
            plan = {bridge.POLICY: bridge._policy_plan, bridge.SSH: bridge._ssh_plan,
                    bridge.CERT: bridge._cert_plan}[producer](flags, snapshot)
        return tuple(stage for _, stage in plan)

    def begin(self, ctx, run_id, name, producer, stage):
        self.active()
        self.check_frozen()
        _require(not self.finished and not self.run_interrupted
                 and ctx is self.ctx and run_id == self.run_id
                 and name not in self.sealed and self.pending is None
                 and batch._native_b1_scope(ctx, {n: ctx._decisions[n]['requested_flags']
                     for n in ctx._targets}) == self.scope, 'INVALID_NATIVE_RESULT')
        prior = self._records(name)
        _require(len(prior) < len(self.plans[name]) and self.plans[name][len(prior)][0] == producer
                 and not any(bridge.record_stop(r, staged_ssh=True) or bridge._host_local_stop(r, staged_ssh=True)
                             for r in prior), 'INVALID_NATIVE_RESULT')
        seen = self.accepted
        _require(all(n == name and f['producer_id'] == producer and f['receipt_sha256'] == _b1_sha(proof.receipt)
                     for n, f, proof in seen), 'INVALID_NATIVE_RESULT')
        snapshot = prior[0]['snapshot'] if prior else None
        if producer == bridge.PLATFORM and seen:
            first = seen[0][2].receipt
            _require(first['reason_code'] == 'COMMAND_OK', 'INVALID_NATIVE_RESULT')
            snapshot = {**first['payload'], 'rpms': {}}
        selected = self._selected(name, producer, snapshot)
        _require(len(seen) < len(selected) and tuple(f['stage'] for _, f, _ in seen) == selected[:len(seen)]
                 and selected[len(seen)] == stage, 'INVALID_NATIVE_RESULT')
        fact, = (r for r in self.stages[name] if (r['producer_id'], r['stage']) == (producer, stage))
        _require(fact['ordinal'] > self.last[name] and fact['reason_code'] == 'NOT_DISPATCHED',
                 'INVALID_NATIVE_RESULT')
        self.last[name] = fact['ordinal']
        fact['reason_code'] = 'GUARD_REJECTED'
        return fact

    def task(self, fact, task_uuid):
        self.active()
        _require(type(task_uuid) is str and len(task_uuid) <= 128 and _B1_UUID.fullmatch(task_uuid)
                 and task_uuid not in self.uuids, 'INVALID_NATIVE_RESULT')
        fact['task_uuid'] = task_uuid
        self.uuids.add(task_uuid)

    def joined(self, name, fact, proof):
        self.active()
        # Called only by _stage after actual worker/stack cleanup. Keep the
        # exact object, not just a NamedTuple/hash supplied to acquire().
        _require(self.pending is None and fact is self.stages[name][fact['ordinal']]
                 and proof.task_uuid == fact['task_uuid'], 'INVALID_NATIVE_RESULT')
        self.pending = (name, fact, proof)

    def accept(self, name, proof, receipt):
        self.active()
        _require(self.pending is not None and self.pending[0] == name
                 and self.pending[2] is proof and proof.receipt is receipt, 'INVALID_NATIVE_RESULT')
        fact = self.pending[1]
        _require(fact['start_state'] == 'STARTED' and fact['io_state'] == 'ENTERED'
                 and fact['local_cleanup'] == 'CONFIRMED', 'INVALID_NATIVE_RESULT')
        digest = _b1_sha(receipt)
        # Only the small journal update is alarm-atomic. A deadline during
        # validation or hashing leaves pending unaccepted; one after this
        # point keeps the validated digest, without creating a record.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGALRM,))
        try:
            if signal.SIGALRM in signal.sigpending():
                raise batch._Deadline()
            fact.update(receipt_sha256=digest, remote_cleanup='CONFIRMED', reason_code=receipt['reason_code'])
            self.accepted.append((name, fact, proof))
            if receipt['reason_code'] == 'INTERRUPTED':
                self.run_interrupted = True
            self.pending = None
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def reject(self):
        self.active()
        if self.pending is not None:
            fact = self.pending[1]
            fact.update(remote_cleanup='UNCONFIRMED', reason_code='REMOTE_CLEANUP_UNCONFIRMED')
            self.pending = None
            batch._latch_remote_cleanup()

    def _reproduce(self, producer, platform_snapshot, flags, accepted):
        # Reuse the fixed collectors' existing projection functions. This
        # only checks the actual accepted data before a record can commit;
        # it cannot start or authorize another worker.
        receipts = {f['stage']: p.receipt for _, f, p in accepted}
        stages = list(receipts)
        if producer == bridge.PLATFORM:
            _require(stages and stages[0] == STAGES[0], 'INVALID_NATIVE_RESULT')
            first = receipts[STAGES[0]]
            if first['reason_code'] != 'COMMAND_OK':
                _require(len(stages) == 1, 'INVALID_NATIVE_RESULT')
                return dict(reason_code=first['reason_code'], rc=first['rc'],
                            cleanup_confirmed=True, snapshot=None)
            snapshot = {**first['payload'], 'rpms': {}}
            _require(stages == list(STAGES if bridge._rpm_eligible(snapshot) else STAGES[:1]),
                     'INVALID_NATIVE_RESULT')
            for i, stage in enumerate(stages[1:]):
                r = receipts[stage]
                if r['reason_code'] == 'COMMAND_OK':
                    value = r['payload']
                elif r['reason_code'] in bridge._STAGE_RPM_FAILURES:
                    value = dict(state='ERROR', reason=bridge._STAGE_RPM_FAILURES[r['reason_code']], rows=[])
                else:
                    return dict(reason_code=r['reason_code'], rc=r['rc'], cleanup_confirmed=True, snapshot=None)
                snapshot['rpms'][platform.PACKAGES[i]] = value
            return dict(reason_code='COMMAND_OK', rc=0, cleanup_confirmed=True, snapshot=snapshot)
        if producer == bridge.OPENSSL:
            status = bridge._platform_status(platform_snapshot)
            if status != 'UNVERIFIED':
                _require(not receipts, 'INVALID_NATIVE_RESULT')
                return dict(reason_code='PLATFORM_GAP', rc=None, cleanup_confirmed=True,
                            snapshot=bridge._gap_snapshot(producer, flags, status))
            _require(stages == [s for _, s in bridge._openssl_plan(flags)], 'INVALID_NATIVE_RESULT')
            slots = {}
            for stage, r in receipts.items():
                reason = r['reason_code']
                if reason == 'COMMAND_OK':
                    slots[stage] = r['payload']
                elif reason in bridge._STAGE_RPM_FAILURES:
                    slots[stage] = dict(state='ERROR', reason=bridge._STAGE_RPM_FAILURES[reason], rc=None, rows=[])
                else:
                    return dict(reason_code=reason, rc=r['rc'], cleanup_confirmed=True, snapshot=None)
            return dict(reason_code='COMMAND_OK', rc=0, cleanup_confirmed=True,
                        snapshot=bridge._native_a1_openssl_snapshot(flags, platform_snapshot, slots))
        consumed = []
        def acquire(ordinal, stage):
            _require(len(consumed) < len(stages) and stages[len(consumed)] == stage, 'INVALID_NATIVE_RESULT')
            consumed.append(stage)
            return receipts[stage]
        project = {bridge.POLICY: bridge._project_policy_stages, bridge.SSH: bridge._project_ssh_stages,
                   bridge.CERT: bridge._project_cert_stages}[producer]
        value = project(flags, platform_snapshot, acquire, lambda fn, *a, **k: fn(*a, **k))
        _require(consumed == stages, 'INVALID_NATIVE_RESULT')
        return value

    def commit(self, name, record, cancelled):
        self.active()
        self.check_frozen()
        _require(self.pending is None and name not in self.sealed, 'INVALID_NATIVE_RESULT')
        if cancelled():
            return False
        old = self.commits[name]
        flags = self.scope['flags'][name]
        producer = record['producer_id']
        _require(len(old) < len(self.plans[name]) and self.plans[name][len(old)][0] == producer,
                 'INVALID_NATIVE_RESULT')
        accepted = self.accepted
        _require(all(n == name and f['producer_id'] == producer and f['receipt_sha256'] == _b1_sha(p.receipt)
                     for n, f, p in accepted), 'INVALID_NATIVE_RESULT')
        # A guard/timeout/unknown result without a matching accepted receipt
        # is a lifecycle stop, not an invented failed producer record.
        if record['snapshot'] is None and (not accepted or accepted[-1][2].receipt['reason_code'] != record['reason_code']):
            return False
        prior = old[0][0]['snapshot'] if old else None
        if record['snapshot'] is None and producer in (bridge.PLATFORM, bridge.OPENSSL):
            last = accepted[-1][2].receipt
            value = dict(reason_code=last['reason_code'], rc=last['rc'], cleanup_confirmed=True, snapshot=None)
        else:
            value = self._reproduce(producer, prior, flags, accepted)
        _require(bridge.wire_bytes(value) == bridge.wire_bytes({k: record[k] for k in
                 ('reason_code', 'rc', 'cleanup_confirmed', 'snapshot')}), 'INVALID_NATIVE_RESULT')
        if record['snapshot'] is not None:
            _require(not batch._remote_poisoned() and not batch._snapshot_poisoned(),
                     'REMOTE_CLEANUP_UNCONFIRMED')
        prefix = dict(native_prefix_version=1, run_id=self.run_id, target_id=name,
                      records=[*(r for r, _, _ in old), record])
        bridge._native_prefix_envelope(prefix, self.run_id, name, flags)
        # Bind only the receipts used by this record; a failed whole producer
        # does not claim its earlier uncommitted observations.
        used = accepted if record['snapshot'] is not None else accepted[-1:]
        entry = (record, _b1_sha(record), tuple(f['ordinal'] for _, f, _ in used))
        if cancelled():
            return False
        # A single journal assignment is the commit point. Record indices are
        # derived from this journal (never the legacy A2 row) at host seal.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM, signal.SIGALRM))
        try:
            pending = signal.sigpending()
            if signal.SIGALRM in pending:
                raise batch._Deadline()
            if cancelled() or pending & {signal.SIGINT, signal.SIGTERM}:
                return False
            self.commits[name] = [*old, entry]
            self.accepted = []
            return True
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def _records(self, name):
        entries = self.commits[name]
        _require(all(_b1_sha(r) == digest for r, digest, _ in entries), 'INVALID_NATIVE_RESULT')
        return [r for r, _, _ in entries]

    def seal(self, name, stop, cancelled):
        self.active()
        self.check_frozen()
        _require(name not in self.sealed and not self.finished, 'INVALID_NATIVE_RESULT')
        self.reject()
        self.accepted = []
        flags = self.scope['flags'][name]
        records = self._records(name)
        stages = self.stages[name]
        for i, (_, _, ordinals) in enumerate(self.commits[name]):
            for ordinal in ordinals:
                _require(stages[ordinal]['record_index'] is None, 'INVALID_NATIVE_RESULT')
                stages[ordinal]['record_index'] = i
        cleanup = any('UNCONFIRMED' in (r['local_cleanup'], r['remote_cleanup']) for r in stages)
        local_halt = any(bridge._host_local_stop(r, staged_ssh=True) for r in records)
        if cleanup:
            stop = 'REMOTE_CLEANUP_UNCONFIRMED'
        elif cancelled():
            stop = 'INTERRUPTED'
        if stop is None and not self.plans[name]:
            stop = 'NO_EXECUTABLE_COLLECTORS'
        # Pending potential slots are either ineligible by the validated
        # prerequisite/plan or not dispatched because the host stopped.
        prerequisite = records[0]['snapshot'] if records else None
        for fact in stages:
            if fact['reason_code'] == 'NOT_DISPATCHED':
                known = prerequisite is not None and fact['stage'] not in self._selected(
                    name, fact['producer_id'], prerequisite)
                fact['reason_code'] = ('NOT_SELECTED' if known or fact['ordinal'] < self.last[name] or
                    (stop is None and not local_halt) else 'STOPPED')
        prefix = dict(native_prefix_version=1, run_id=self.run_id, target_id=name, records=records)
        facts = dict(lifecycle_version=1, run_id=self.run_id, target_id=name,
            scope_sha256=self.scope_sha, rules_sha256=self.rules_sha, prefix_sha256=_b1_sha(prefix),
            stages=stages, stop_reason=stop, ssh_local_halt=local_halt, cleanup_unconfirmed=cleanup,
            sealed_at=bridge.stamp(), evidence_sha256=None, companions_sha256=None,
            outcomes_sha256=None, terminal_sha256=None)
        _b1_validate_stages(stages, self.plans[name], records, set())
        _require(stop is None or stop in _B1_HOST_STOPS, 'INVALID_NATIVE_RESULT')
        _require(not any(r['record_index'] is not None and r['receipt_sha256'] is None for r in stages),
                 'INVALID_NATIVE_RESULT')
        token = _B1_PROJECTION.set((prefix, facts, flags, self.rules, self.started_at))
        try:
            projection = bridge._normalize_native_prefix(prefix, self.run_id, name, flags, self.started_at, self.rules, facts)
        finally:
            _B1_PROJECTION.reset(token)
        # Pure bounded terminal projection does not dispatch, renew a worker
        # horizon or discard the prefix when acquisition timed out. Observe
        # cancellation again after normalizing and before sealing this host.
        while True:
            if cancelled() and not cleanup:
                facts['stop_reason'] = 'INTERRUPTED'
            terminal = batch._native_b1_host(name, flags, projection, facts)
            outcomes = [terminal['platform'], *terminal['collectors']]
            doc = projection.document
            facts['sealed_at'] = bridge.stamp()
            doc['hosts'][0].update(host_state=terminal['host_state'], reason_code=terminal['reason_code'])
            state = terminal['host_state'] if terminal['host_state'] in ('COMPLETE', 'PARTIAL') else 'ERROR'
            doc['run'].update(run_state=state, recorded_at=facts['sealed_at'], finished_at=facts['sealed_at'])
            bridge.evidence.validate_document(doc)
            facts.update(evidence_sha256=_b1_hash(bridge.evidence._encode(doc)),
                companions_sha256=_b1_sha(projection.companions), outcomes_sha256=_b1_sha(outcomes),
                terminal_sha256=_b1_sha(terminal))
            _require(len(bridge.wire_bytes(facts)) <= 16 * 1024, 'HANDOFF_SIZE_LIMIT')
            result = dict(prefix=prefix, facts=facts, evidence=doc, companions=projection.companions,
                          outcomes=outcomes, terminal=terminal)
            # The seal point is tiny and parent-owned. A signal pending before
            # it is observed as host cancellation, not a later host rewrite.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
            try:
                late = (cancelled() or bool(signal.sigpending() & {signal.SIGINT, signal.SIGTERM}))
                if not late or cleanup or facts['stop_reason'] == 'INTERRUPTED':
                    self.sealed[name] = (result, _b1_sha(facts))
                    break
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        return terminal

    def finish(self, stop, cancelled, cleanup):
        self.active()
        self.check_frozen()
        _require(not self.finished and tuple(self.sealed) == self.targets, 'INVALID_NATIVE_RESULT')
        rows = [r[0] for r in self.sealed.values()]
        cleanup = cleanup or any(r['facts']['cleanup_unconfirmed'] for r in rows)
        if cleanup and stop not in ('REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'):
            stop = 'REMOTE_CLEANUP_UNCONFIRMED'
        while True:
            interrupted = self.run_interrupted or cancelled()
            reason = 'INTERRUPTED' if interrupted else stop
            rc, manifest = batch._native_b1_manifest(self.scope, [r['terminal'] for r in rows], reason)
            facts = dict(lifecycle_version=1, run_id=self.run_id, scope_sha256=self.scope_sha,
                rules_version=self.rules_version, rules_sha256=self.rules_sha, started_at=self.started_at,
                finished_at=bridge.stamp(), stop_reason=reason, interrupted=interrupted,
                cleanup_unconfirmed=cleanup, host_facts_sha256s=[h for _, h in self.sealed.values()])
            result = dict(run_id=self.run_id, scope=self.scope, run_facts=facts, hosts=rows, manifest=manifest)
            self.run_digest = _b1_sha(facts)
            self.validate(result, rc)
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
            try:
                late = cancelled() or bool(signal.sigpending() & {signal.SIGINT, signal.SIGTERM})
                if not late or interrupted:
                    self.finished = True
                    if self.workflow is not None:
                        # Bind disposition at the actual freeze, before the
                        # return/admission handoff can observe a late signal.
                        self.workflow.finish_observed(rc)
                    return rc, result
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def validate(self, result, rc):
        # Revalidate exactly the session's committed facts and projections.
        # Digests are integrity bindings, not grants to acquire or write native.
        self.check_frozen()
        _require(type(result) is dict and result.keys() == {'run_id', 'scope', 'run_facts', 'hosts', 'manifest'}
                 and result['run_id'] == self.run_id and _b1_sha(result['scope']) == self.scope_sha,
                 'INVALID_NATIVE_RESULT')
        run, hosts = result['run_facts'], result['hosts']
        _require(type(run) is dict and run.keys() == _B1_RUN_KEYS
                 and type(run['lifecycle_version']) is int and run['lifecycle_version'] == 1
                 and (run['run_id'], run['scope_sha256'], run['rules_version'], run['rules_sha256'], run['started_at']) ==
                     (self.run_id, self.scope_sha, self.rules_version, self.rules_sha, self.started_at)
                 and type(run['interrupted']) is bool and type(run['cleanup_unconfirmed']) is bool
                 and (run['stop_reason'] is None or run['stop_reason'] in batch._FATAL)
                 and run['interrupted'] == (run['stop_reason'] == 'INTERRUPTED')
                 and (not run['cleanup_unconfirmed'] or run['stop_reason'] in ('INTERRUPTED',
                     'REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'))
                 and _b1_sha(run) == self.run_digest
                 and type(hosts) is list and len(hosts) == len(self.targets)
                 and type(run['host_facts_sha256s']) is list and len(run['host_facts_sha256s']) == len(hosts)
                 and len(bridge.wire_bytes(run)) <= 4 * 1024, 'INVALID_NATIVE_RESULT')
        stamp = bridge.evidence._timestamp_key
        bridge.evidence.STAMP.check(run['finished_at'], '$lifecycle.finished_at')
        uuids, terminal_rows, size, cleanup = set(), [], len(bridge.wire_bytes(run)), False
        for i, (name, row) in enumerate(zip(self.targets, hosts)):
            _require(type(row) is dict and row.keys() == {'prefix', 'facts', 'evidence', 'companions', 'outcomes', 'terminal'},
                     'INVALID_NATIVE_RESULT')
            facts, prefix = row['facts'], row['prefix']
            _require(type(facts) is dict and facts.keys() == _B1_HOST_KEYS
                     and type(facts['lifecycle_version']) is int and facts['lifecycle_version'] == 1
                     and (facts['run_id'], facts['target_id'], facts['scope_sha256'], facts['rules_sha256']) ==
                         (self.run_id, name, self.scope_sha, self.rules_sha)
                     and type(facts['ssh_local_halt']) is bool and type(facts['cleanup_unconfirmed']) is bool
                     and (facts['stop_reason'] is None or facts['stop_reason'] in _B1_HOST_STOPS)
                     and _b1_sha(facts) == self.sealed[name][1] == run['host_facts_sha256s'][i]
                     and facts['prefix_sha256'] == _b1_sha(prefix), 'INVALID_NATIVE_RESULT')
            bridge._native_prefix_envelope(prefix, self.run_id, name, self.scope['flags'][name])
            _require(prefix['records'] == self._records(name), 'INVALID_NATIVE_RESULT')
            _b1_validate_stages(facts['stages'], self.plans[name], prefix['records'], uuids)
            bridge.evidence.STAMP.check(facts['sealed_at'], '$lifecycle.sealed_at')
            _require(stamp(self.started_at) <= stamp(facts['sealed_at']) <= stamp(run['finished_at'])
                     and all(stamp(self.started_at) <= stamp(r['observed_at']) <= stamp(facts['sealed_at'])
                             for r in prefix['records']), 'INVALID_NATIVE_RESULT')
            _require(facts['ssh_local_halt'] == any(bridge._host_local_stop(r, staged_ssh=True) for r in prefix['records'])
                     and facts['cleanup_unconfirmed'] == any('UNCONFIRMED' in (f['local_cleanup'], f['remote_cleanup'])
                             for f in facts['stages']), 'INVALID_NATIVE_RESULT')
            cleanup |= facts['cleanup_unconfirmed']
            n = len(bridge.wire_bytes(facts))
            _require(n <= 16 * 1024, 'HANDOFF_SIZE_LIMIT')
            size += n
            doc = row['evidence']
            bridge.evidence.validate_document(doc)
            _require(_b1_hash(bridge.evidence._encode(doc)) == facts['evidence_sha256']
                     and _b1_sha(row['companions']) == facts['companions_sha256']
                     and _b1_sha(row['outcomes']) == facts['outcomes_sha256']
                     and _b1_sha(row['terminal']) == facts['terminal_sha256']
                     and row['outcomes'] == [row['terminal']['platform'], *row['terminal']['collectors']]
                     and doc['run']['run_id'] == self.run_id and doc['run']['started_at'] == self.started_at
                     and doc['run']['recorded_at'] == doc['run']['finished_at'] == facts['sealed_at']
                     and doc['run']['source'] == dict(source_kind='NATIVE_COLLECTOR', producer_id='pqc-producer-bridge',
                         producer_version='1.0.0', origin_ref='i2-native-a2', input_sha256=None)
                     and doc['hosts'] == [bridge.host_record(self.run_id, name, row['terminal']['host_state'],
                         row['terminal']['reason_code'], inventory_authority_id=self.scope.get('inventory_authority_id'))],
                     'INVALID_NATIVE_RESULT')
            refs = [cid for outcome in row['outcomes'] for cid in outcome['collection_ids']]
            _require(len(refs) == len(set(refs)) == len(doc['collections'])
                     and set(refs) == {c['collection_id'] for c in doc['collections']}, 'INVALID_NATIVE_RESULT')
            sources = {r['producer_id']: _b1_sha(r['snapshot']) for r in prefix['records'] if r['snapshot'] is not None}
            _require(all(c['source'] == dict(source_kind='NATIVE_COLLECTOR', producer_id=c['collector_id'],
                         producer_version=bridge.VERSIONS[c['collector_id']], origin_ref='i2-native-a2',
                         input_sha256=sources[c['collector_id']]) for c in doc['collections']), 'INVALID_NATIVE_RESULT')
            projection = bridge.HostProjection(doc, {c['collector_id']: c for c in row['outcomes']},
                row['companions'], 0, bridge.record_stop(prefix['records'][-1], staged_ssh=True)
                if prefix['records'] else None)
            _require(batch._native_b1_host(name, self.scope['flags'][name], projection, facts) == row['terminal'],
                     'INVALID_NATIVE_RESULT')
            terminal_rows.append(row['terminal'])
        _require(size <= 164 * 1024 and (not cleanup or run['cleanup_unconfirmed'])
                 and batch._native_b1_manifest(self.scope, terminal_rows, run['stop_reason']) == (rc, result['manifest']),
                 'INVALID_NATIVE_RESULT')


def _stage(ctx, run_id, name, stage, expected, identity, horizon, cancelled, *, producer=bridge.PLATFORM, session=None, workflow=None):
    start = time.monotonic()
    end = min(start + STAGE_SECONDS, horizon)
    work_end = end - CLEANUP_SECONDS
    fact = None
    if session is not None:
        if cancelled() or time.monotonic() >= work_end:
            return ('INTERRUPTED' if cancelled() else 'CONTROLLER_TIMEOUT'), None, None
        # Include lifecycle selection and hashing in the same absolute stage
        # budget; do not reset the deadline for native preparation.
        with batch._deadline(work_end-time.monotonic()):
            fact = session.begin(ctx, run_id, name, producer, stage)
    worker = slot = receipt = isolation = None
    launching = False
    reason = 'CONTROLLER_TIMEOUT'
    local_clean = False
    stack = contextlib.ExitStack()
    try:
        try:
            with batch._deadline(work_end - time.monotonic(), defer=lambda: launching):
                _require(not cancelled() and batch._source_identity(ctx._source) == ctx._source_id
                         and batch._project(ctx._inventory, ctx._variables, ctx._request)
                         == (ctx._targets, ctx._flags, ctx._decisions)
                         and not batch._remote_poisoned() and not batch._snapshot_poisoned()
                         and _same_code(identity, a2=_is_a2(ctx)))
                prepared = _prepare(ctx, name, stage, producer)
                if fact is not None:
                    session.task(fact, prepared[1]._uuid)
                _require(prepared[-1] == expected, 'CONNECTION_CONTEXT_DRIFT')
                snapshot = stack.enter_context(batch._validated_snapshot(expected[-3], expected[-2], native_transport=True))
                local_tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix='pqc-native-'))
                slot = _ResultSlot(run_id, name, prepared[1]._uuid, stage, producer,
                                   family=ctx._core_api.family, a2=_is_a2(ctx))
                if workflow is not None:
                    isolation = workflow.isolation(name)
                worker = _worker(ctx, prepared, stage, snapshot, slot, work_end, identity, local_tmp,
                                 **({'isolation': isolation} if workflow is not None else {}))
                if workflow is not None:
                    created = _B3_CREATED_WORKER.get()
                    _B3_CREATED_WORKER.set(None)
                    workflow.check_worker(worker, created, prepared[0], prepared[1], isolation)
                _require(not cancelled() and time.monotonic() < work_end)
                if workflow is not None:
                    _require(not session.run_interrupted and not batch._remote_poisoned()
                             and not batch._snapshot_poisoned())
                launching = True
                try:
                    if fact is not None:
                        fact['start_state'] = 'START_UNCERTAIN'
                    try:
                        worker.start()
                    except (Exception, SystemExit) as exc:
                        if workflow is not None:
                            workflow.reject('DISPATCH', 'START_UNCONFIRMED', exc)
                        raise
                    if fact is not None:
                        fact['start_state'] = 'STARTED'
                finally:
                    launching = False
                while worker.is_alive() and not cancelled() and not batch._remote_poisoned():
                    worker.join(min(.02, max(0, work_end-time.monotonic())))
                    if time.monotonic() >= work_end:
                        break
                if not worker.is_alive():
                    worker.join(0)
                    batch._scope.reap_group(worker.pid)
                    local_clean = not batch._scope.group_exists(worker.pid)
                    if local_clean and worker.exitcode == 0 and not cancelled() and not batch._remote_poisoned():
                        checked = slot.read()
                        snapshot.check()
                        _require(_same_code(identity, a2=_is_a2(ctx)) and time.monotonic() < work_end)
                        receipt = checked
                        reason = receipt['reason_code']
                    elif fact is not None and local_clean and not cancelled():
                        reason = 'CONTROLLER_WORKER_FAILED'
        except batch._Deadline:
            receipt = None
            reason = 'CONTROLLER_TIMEOUT'
        except (Exception, SystemExit):
            receipt = None
            reason = 'GUARD_REJECTED' if not slot or not slot.started.value else 'INVALID_NATIVE_RESULT'
        finally:
            if worker is not None and worker.pid is not None and not local_clean:
                local_clean = batch._stop_workers([worker], deadline=end)
            elif worker is None or worker.pid is None:
                local_clean = fact is None or fact['start_state'] == 'NOT_STARTED'
    except Exception:
        local_clean = False
    finally:
        if workflow is not None:
            _B3_CREATED_WORKER.set(None)
        try:
            with batch._deadline(end-time.monotonic()):
                stack.close()
        except (Exception, batch._Deadline):
            local_clean = False
            receipt = None
            batch._latch_snapshot_cleanup()
    # Only a joined, group-clean worker can supply a checked receipt.
    if (workflow is not None and local_clean and receipt is not None and reason == 'COMMAND_OK'
            and receipt['cleanup_confirmed'] is True and fact['start_state'] == 'STARTED'
            and workflow.failure is None and isolation[2].value == 1
            and not batch._snapshot_poisoned() and not batch._remote_poisoned()
            and not cancelled() and time.monotonic() < end):
        try:
            with batch._absolute_guard(end):
                worker.close()
        except (Exception, batch._Deadline):
            local_clean, receipt = False, None
    if cancelled():
        reason, receipt = 'INTERRUPTED', None
    if fact is not None:
        launched = fact['start_state'] != 'NOT_STARTED'
        entered = bool(slot and slot.started.value)
        fact['io_state'] = ('ENTERED' if entered else 'UNKNOWN' if launched and
                            (fact['start_state'] == 'START_UNCERTAIN' or not local_clean) else 'NOT_ENTERED')
        fact['local_cleanup'] = ('UNCONFIRMED' if not local_clean or time.monotonic() >= end or batch._snapshot_poisoned() else
                                 'CONFIRMED' if launched or fact['task_uuid'] else 'NOT_REQUIRED')
        fact['remote_cleanup'] = 'NOT_REQUIRED' if fact['io_state'] == 'NOT_ENTERED' else 'UNCONFIRMED'
        fact['reason_code'] = reason
    if (not local_clean or time.monotonic() >= end or batch._snapshot_poisoned()
            or (slot and slot.started.value and (receipt is None or not receipt['cleanup_confirmed']))
            or (fact is not None and fact['io_state'] == 'UNKNOWN')):
        batch._latch_remote_cleanup()
        if fact is not None:
            fact['reason_code'] = 'REMOTE_CLEANUP_UNCONFIRMED'
        if workflow is not None and workflow.failure is not None:
            raise workflow.failure from None
        if workflow is not None and fact['start_state'] == 'START_UNCERTAIN':
            workflow.reject('DISPATCH', 'START_UNCONFIRMED')
        if workflow is not None and fact['start_state'] != 'NOT_STARTED' and isolation[2].value != 1:
            workflow.reject('DISPATCH', 'STORE_FD_ISOLATION_UNCONFIRMED')
        return 'REMOTE_CLEANUP_UNCONFIRMED', None, None
    if workflow is not None:
        if workflow.failure is not None:
            raise workflow.failure from None
        if fact['start_state'] == 'START_UNCERTAIN':
            workflow.reject('DISPATCH', 'START_UNCONFIRMED')
        if fact['start_state'] != 'NOT_STARTED' and isolation[2].value != 1:
            workflow.reject('DISPATCH', 'STORE_FD_ISOLATION_UNCONFIRMED')
    proof = (_NativeStageReceipt(run_id, name, slot.task_id, producer, stage,
                                 slot.module, receipt) if receipt is not None else None)
    if session is not None and proof is not None:
        session.joined(name, fact, proof)
    return reason, receipt, proof


def _collect_a1_host(ctx, run_id, name, row, plan, expected, identity, end, cancelled, used, *, session=None, workflow=None):
    """Consume only joined fixed-stage results from this host and run."""
    a2 = _is_a2(ctx)
    flags = row['requested_flags']
    proofs = row['native_receipts']
    started_at = session.started_at if session is not None else bridge.stamp()
    acquired = set()
    planned = dict(plan)
    # Reserve each fixed producer horizon once, within the immutable host/run
    # horizon. No slot or successful predecessor can replenish its budget.
    producer_end = min(end, time.monotonic() + batch._platform_budget())

    def set_producer_end(value):
        nonlocal producer_end
        producer_end = value

    def remaining():
        left = producer_end - time.monotonic()
        if left <= 0:
            raise batch._Deadline()
        return left

    def acquire(producer, stage):
        remaining()
        _require(session is None or not session.run_interrupted, 'INVALID_NATIVE_RESULT')
        if a2:
            _require(stage in planned[producer] and (producer, stage) not in acquired
                     and not cancelled() and not batch._remote_poisoned()
                     and not batch._snapshot_poisoned(), 'INVALID_NATIVE_RESULT')
            acquired.add((producer, stage))
        reason, receipt, proof = _stage(ctx, run_id, name, stage, expected, identity,
                                       producer_end, cancelled, producer=producer,
                                       **({'session': session} if session is not None else {}),
                                       **({'workflow': workflow} if workflow is not None else {}))
        if receipt is not None:
            try:
                _require(type(proof) is _NativeStageReceipt
                         and (proof.run_id, proof.target_id, proof.producer_id, proof.stage, proof.module)
                         == (run_id, name, producer, stage, _descriptor(producer, a2=a2).module)
                         and type(proof.task_uuid) is str and bool(proof.task_uuid)
                         and proof.task_uuid not in used and proof.receipt is receipt
                         and receipt['cleanup_confirmed'] is True and receipt['reason_code'] == reason)
                with (batch._deadline(remaining()) if a2 else contextlib.nullcontext()):
                    _validator(producer, a2=a2)(receipt, stage)
                    if a2:
                        bridge.wire_bytes(receipt)
                        _require(producer not in (bridge.OPENSSL, bridge.POLICY, bridge.CERT)
                                 or not bridge._uncertain(receipt['payload']), 'REMOTE_CLEANUP_UNCONFIRMED')
                        _require(not batch._remote_poisoned() and not batch._snapshot_poisoned())
                    if session is not None:
                        session.accept(name, proof, receipt)
            except batch._Deadline:
                if session is not None:
                    session.reject()
                raise
            except Exception:
                if session is not None:
                    session.reject()
                batch._latch_remote_cleanup()
                return 'REMOTE_CLEANUP_UNCONFIRMED', None
            used.add(proof.task_uuid)
            if session is None:
                proofs.append(proof)
        elif proof is not None or (session is not None and session.pending is not None):
            if session is not None:
                session.reject()
            batch._latch_remote_cleanup()
            return 'REMOTE_CLEANUP_UNCONFIRMED', None
        return reason, receipt

    def envelope(records):
        return dict(handoff_version=bridge.WIRE_VERSION, run_id=run_id, target_id=name,
                    connection='CONNECTED', records=records)

    def commit(record):
        if session is not None:
            with batch._deadline(remaining()):
                if session.commit(name, record, cancelled):
                    row['records'].append(record)
            return
        if a2:
            with batch._deadline(remaining()):
                data = envelope([*row['records'], record])
                bridge.wire_bytes(data)
                if flags[bridge.CERT_FLAG]:
                    bridge._cert_handoff_budget(data)
                # The worker has already joined. A successful snapshot must
                # not be accepted after a known cleanup or cancellation stop.
                if record['snapshot'] is not None:
                    _require(not batch._remote_poisoned() and not batch._snapshot_poisoned(),
                             'REMOTE_CLEANUP_UNCONFIRMED')
                    _require(not cancelled(), 'INTERRUPTED')
        row['records'].append(record)

    def failure(producer, reason, receipt, prerequisite=None):
        # Closed typed failure record; never turn a transport error into a
        # successful adapter result. Preserve earlier validated stage data.
        typed = reason if reason in bridge.FAILURES else 'INVALID_ADAPTER_RESULT'
        rc = receipt['rc'] if receipt is not None else None
        if typed == 'COMMAND_FAILED' and rc is None:
            typed = 'INVALID_ADAPTER_RESULT'
        if session is None or (receipt is not None and not cancelled()):
            record = bridge.record(producer, dict(reason_code=typed, rc=rc,
                cleanup_confirmed=typed != 'REMOTE_CLEANUP_UNCONFIRMED', snapshot=None),
                flags, prerequisite, run_id, name, staged_openssl=producer == bridge.OPENSSL)
            if session is None:
                row['records'].append(record)
            else:
                commit(record)
        stop = 'INTERRUPTED' if cancelled() else (reason if reason in batch._FATAL else None)
        row['reason_code'] = (reason if reason in batch._HOST_REASONS else
                              'INCOMPLETE_COLLECTION' if prerequisite is not None else 'NO_VALID_RESULT')
        if stop is None and prerequisite is not None:
            row['host_state'] = 'PARTIAL'
        return stop

    try:
        _require(plan[0] == (bridge.PLATFORM, STAGES) and plan ==
                 (bridge._native_a2_plan(flags) if a2 else bridge._native_a1_plan(flags)))
        # Complete the actual Platform producer before the dependent producer.
        for ordinal, stage in enumerate(STAGES):
            reason, receipt = acquire(bridge.PLATFORM, stage)
            if cancelled():
                return failure(bridge.PLATFORM, reason if reason == 'REMOTE_CLEANUP_UNCONFIRMED' else 'INTERRUPTED', receipt)
            if reason != 'COMMAND_OK':
                if ordinal and receipt is not None and reason in bridge._STAGE_RPM_FAILURES:
                    row['snapshot']['rpms'][platform.PACKAGES[ordinal-1]] = dict(
                        state='ERROR', reason=bridge._STAGE_RPM_FAILURES[reason], rows=[])
                    continue
                return failure(bridge.PLATFORM, reason, receipt)
            _require(receipt is not None)
            if ordinal == 0:
                row['snapshot'] = {**receipt['payload'], 'rpms': {}}
                if not bridge._rpm_eligible(row['snapshot']):
                    break
            else:
                package = platform.PACKAGES[ordinal-1]
                platform.normalize_rpm(package, receipt['payload'])
                row['snapshot']['rpms'][package] = receipt['payload']
        snapshot = row['snapshot']
        # This prerequisite comes only from the actual receipts above, not
        # from a synthetic handoff, caller flag, or another host's snapshot.
        with batch._deadline(remaining()):
            p_record = bridge.record(bridge.PLATFORM, dict(reason_code='COMMAND_OK', rc=0,
                cleanup_confirmed=True, snapshot=snapshot), flags, None, run_id, name)
            status = bridge._platform_status(p_record['snapshot'])
        commit(p_record)
        if cancelled():
            row['reason_code'] = 'INTERRUPTED'
            return 'INTERRUPTED'
        if bridge.OPENSSL in planned:
            ssl_stages = planned[bridge.OPENSSL]
            producer_end = min(end, time.monotonic() + (batch._native_a2_producer_budget(bridge.OPENSSL, ssl_stages)
                                                           if a2 else batch._native_a1_openssl_budget(plan)))
            if status != 'UNVERIFIED':
                ssl_snapshot = bridge._gap_snapshot(bridge.OPENSSL, flags, status)
                value = dict(reason_code='PLATFORM_GAP', rc=None, cleanup_confirmed=True, snapshot=ssl_snapshot)
            else:
                slots = {}
                for stage in ssl_stages:
                    reason, receipt = acquire(bridge.OPENSSL, stage)
                    if cancelled():
                        return failure(bridge.OPENSSL, reason if reason == 'REMOTE_CLEANUP_UNCONFIRMED' else 'INTERRUPTED', receipt, snapshot)
                    if reason != 'COMMAND_OK':
                        if receipt is None or reason not in bridge._STAGE_RPM_FAILURES:
                            return failure(bridge.OPENSSL, reason, receipt, snapshot)
                        slots[stage] = dict(state='ERROR', reason=bridge._STAGE_RPM_FAILURES[reason], rc=None, rows=[])
                    else:
                        _require(receipt is not None, 'INVALID_NATIVE_RESULT')
                        if bridge._uncertain(receipt['payload']):
                            batch._latch_remote_cleanup()
                            return failure(bridge.OPENSSL, 'REMOTE_CLEANUP_UNCONFIRMED', None, snapshot)
                        slots[stage] = receipt['payload']
                with batch._deadline(remaining()):
                    ssl_snapshot = bridge._native_a1_openssl_snapshot(flags, snapshot, slots)
                value = dict(reason_code='COMMAND_OK', rc=0, cleanup_confirmed=True, snapshot=ssl_snapshot)
            with batch._deadline(remaining()):
                record = bridge.record(bridge.OPENSSL, value, flags, snapshot, run_id, name,
                                       gap=status != 'UNVERIFIED', staged_openssl=True)
            commit(record)
        if a2:
            return _complete_a2_host(row, plan, snapshot, run_id, name, started_at,
                                     end, cancelled, acquire, commit, remaining,
                                     set_producer_end, session=session)
        complete = ((status == 'OUT_OF_SCOPE' or (status == 'UNVERIFIED' and bridge._rpm_eligible(snapshot)
                     and all(p['state'] in ('COLLECTED', 'ABSENT') for p in snapshot['rpms'].values())))
                    and all(v['state'] in ('COLLECTED', 'NOT_APPLICABLE', 'NOT_SCANNED') for v in ssl_snapshot['slots'].values()))
        row.update(host_state='COMPLETE' if complete else 'PARTIAL',
                   reason_code='COMPLETE' if complete else 'INCOMPLETE_COLLECTION')
        return None
    except batch._Deadline:
        row['reason_code'] = 'CONTROLLER_TIMEOUT'
        return 'INTERRUPTED' if cancelled() else 'CONTROLLER_TIMEOUT'
    except (Exception, SystemExit):
        if workflow is not None and workflow.failure is not None:
            raise workflow.failure from None
        # No unvalidated producer snapshot can become a prerequisite or a
        # positive result; any already-confirmed receipts remain available.
        reason = ('REMOTE_CLEANUP_UNCONFIRMED' if a2 and
                  (batch._remote_poisoned() or batch._snapshot_poisoned()) else 'INVALID_NATIVE_RESULT')
        row['reason_code'] = reason
        return 'INTERRUPTED' if cancelled() else reason


def _complete_a2_host(row, plan, snapshot, run_id, name, started_at, end, cancelled,
                      acquire, commit, remaining, set_producer_end, *, session=None):
    flags = row['requested_flags']
    projections = {bridge.POLICY: bridge._project_policy_stages,
                   bridge.SSH: bridge._project_ssh_stages,
                   bridge.CERT: bridge._project_cert_stages}
    contexts = {bridge.POLICY: 'staged_policy', bridge.SSH: 'staged_ssh', bridge.CERT: 'staged_cert'}
    plans = {bridge.POLICY: bridge._policy_plan, bridge.SSH: bridge._ssh_plan, bridge.CERT: bridge._cert_plan}

    def validate(fn, *args, **kwargs):
        with batch._deadline(remaining()):
            return fn(*args, **kwargs)

    for producer, stages in plan:
        if producer in (bridge.PLATFORM, bridge.OPENSSL):
            continue
        if cancelled():
            row['reason_code'] = 'INTERRUPTED'
            return 'INTERRUPTED'
        set_producer_end(min(end, time.monotonic() + batch._native_a2_producer_budget(producer, stages)))
        fatal = None
        selected = validate(plans[producer], flags, snapshot)
        consumed = []

        def joined(ordinal, stage):
            nonlocal fatal
            # The preflight includes every possible task. Only the exact
            # same-host selected sequence may actually consume that budget.
            _require(fatal is None and len(consumed) < len(selected)
                     and selected[len(consumed)] == (ordinal, stage), 'INVALID_NATIVE_RESULT')
            consumed.append((ordinal, stage))
            reason, receipt = acquire(producer, stage)
            if cancelled() or receipt is None:
                fatal = 'INTERRUPTED' if cancelled() else (reason if reason in batch._FATAL else 'INVALID_NATIVE_RESULT')
                typed = 'REMOTE_CLEANUP_UNCONFIRMED' if reason == 'REMOTE_CLEANUP_UNCONFIRMED' else (
                    fatal if fatal in bridge.FAILURES else 'INVALID_ADAPTER_RESULT')
                raise bridge._StageFailure(typed, clean=typed != 'REMOTE_CLEANUP_UNCONFIRMED')
            return receipt

        value = projections[producer](flags, snapshot, joined, validate)
        record = validate(bridge.record, producer, value, flags, snapshot, run_id, name,
                          gap=value['reason_code'] == 'PLATFORM_GAP', **{contexts[producer]: True})
        local_stop = bridge._host_local_stop(record, staged_ssh=producer == bridge.SSH)
        stop = bridge.record_stop(record, staged_ssh=producer == bridge.SSH)
        _require(fatal or stop or local_stop or tuple(consumed) == selected,
                 'INVALID_NATIVE_RESULT')
        commit(record)
        if stop or fatal or cancelled():
            if stop == 'REMOTE_CLEANUP_UNCONFIRMED':
                batch._latch_remote_cleanup()
            row['reason_code'] = stop or fatal or 'INTERRUPTED'
            return 'INTERRUPTED' if cancelled() else (fatal or stop)
        if local_stop:
            break
    if session is not None:
        return 'INTERRUPTED' if cancelled() else None
    # Existing closed handoff grammar is reused only for validation and
    # terminal coverage. Its synthetic projection is neither published nor
    # returned. Native authority remains the separately joined proofs.
    with batch._deadline(remaining()):
        wire = dict(handoff_version=bridge.WIRE_VERSION, run_id=run_id, target_id=name,
                    connection='CONNECTED', records=row['records'])
        rules = bridge.assessment.load_rules((batch.ROOT / 'config/assessment_rules.yml').read_bytes())
        projection = bridge.normalize_handoff(wire, run_id, name, flags, started_at, rules,
            staged_openssl=any(flags[f] for f in (bridge.PACKAGES, bridge.SSL)),
            staged_policy=flags[bridge.POLICY_FLAG], staged_ssh=any(flags[f] for f in (bridge.SSHD, bridge.KEYS)),
            staged_cert=flags[bridge.CERT_FLAG])
        terminal = batch._host(name, True, [projection.outcomes[f] for f in batch._COLLECTORS], projection.special)
        # The mandatory platform prerequisite also contributes to coverage;
        # an eligible platform's partial RPM acquisition cannot be hidden.
        if terminal['host_state'] == 'COMPLETE' and (
                projection.outcomes[bridge.PLATFORM]['state'] not in batch._FULL
                or not any(p.producer_id != bridge.PLATFORM for p in row['native_receipts'])):
            terminal.update(host_state='PARTIAL', reason_code='INCOMPLETE_COLLECTION')
        _require(not batch._remote_poisoned() and not batch._snapshot_poisoned(),
                 'REMOTE_CLEANUP_UNCONFIRMED')
    if cancelled():
        row['reason_code'] = 'INTERRUPTED'
        return 'INTERRUPTED'
    row.update(host_state=terminal['host_state'], reason_code=terminal['reason_code'])
    return None


def _execute(ctx):
    """Retain the original private Platform-only result contract."""
    _require(type(ctx) is batch._NativePlatformContext)
    return _run(ctx, a1=False)


def _execute_collectors(ctx):
    """A1 only: no public execution, Evidence source or Store grant."""
    _require(type(ctx) is batch._NativeCollectorContext)
    return _run(ctx, a1=True)


def _execute_collectors_a2(ctx):
    """A2 only; no Evidence/Store source promotion or public entry."""
    _require(_is_a2(ctx))
    return _run(ctx, a1=True)


def _execute_collectors_b1(ctx):
    _require(_is_a2(ctx), 'INVALID_NATIVE_RESULT')
    return _run(ctx, a1=True, b1=True)


def _run(ctx, *, a1, b1=False, workflow=None):
    if workflow is not None:
        from tools.scan_workflow import _NativeControl
        _require(type(workflow) is _NativeControl and workflow.ctx is ctx and a1 and b1
                 and _B3_CREATED_WORKER.get() is None, 'INVALID_NATIVE_RESULT')
    a2 = _is_a2(ctx)
    _require(type(ctx) in ((batch._NativeCollectorContext, batch._NativeCollectorA2Context)
                           if a1 else (batch._NativePlatformContext,))
             and not ctx._batch_used
             and threading.current_thread() is threading.main_thread() and threading.active_count() == 1
             and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0))
    _require(not b1 or (a2 and a1 and not signal.pthread_sigmask(signal.SIG_BLOCK, set()) &
                        {signal.SIGINT, signal.SIGTERM}), 'INVALID_NATIVE_RESULT')
    # The optional trusted namespace is not execution authority. Reject all
    # non-B3 callers before preflight, reservation or managed dispatch.
    if a2:
        authority = ctx._identity_authority()
        _require(authority is None or (b1 and workflow is not None), 'INVALID_NATIVE_RESULT')
    started = time.monotonic()
    initial_end = started + batch._GUARD_SECONDS
    with batch._absolute_guard(initial_end):
        batch._check_core_context(ctx, native_transport=True)
    ctx._batch_used = True
    session = None
    result = None
    run_started_at = bridge.stamp() if b1 else None
    run_id = ctx._request['run_id'] or 'native-' + uuid.uuid4().hex
    from ansible import constants as C, context
    _require(not context.CLIARGS.get('extra_vars') and not C.DEFAULT_KEEP_REMOTE_FILES
             and C.DEFAULT_EXECUTABLE == '/bin/sh' and not os.environ.get('SSH_AUTH_SOCK'))
    batch._prepare_snapshot_latch()
    batch._prepare_remote_latch()
    with batch._quiet(), batch._absolute_guard(initial_end):
        _require(batch._source_identity(ctx._source) == ctx._source_id)
        if a1:
            _require(not ctx._request['active_opt_in'] and not ctx._request['active_endpoints'],
                     'UNSUPPORTED_PRODUCER')
            _require(batch._project(ctx._inventory, ctx._variables, ctx._request)
                     == (ctx._targets, ctx._flags, ctx._decisions), 'CONNECTION_CONTEXT_DRIFT')
            flags = {name: dict(ctx._decisions[name]['requested_flags']) for name in ctx._targets}
            try:
                plan_for = bridge._native_a2_plan if a2 else bridge._native_a1_plan
                plans = {name: plan_for(value) for name, value in flags.items()}
            except bridge.BridgeError:
                raise batch.Denied(4, 'UNSUPPORTED_PRODUCER') from None
            eligible = {name: bool(plan) for name, plan in plans.items()}
            identity = tuple(_code_identity(p, a2=a2) for p in
                             (bridge.PRODUCERS if a2 else (bridge.PLATFORM, bridge.OPENSSL))
                             if any(p == prod for plan in plans.values() for prod, _ in plan))
            expected = {}
            for name in ctx._targets:
                # Validate every potentially executable fixed task across all
                # selected hosts before the first native dispatch.
                baseline = _prepare(ctx, name, STAGES[0])[-1]
                expected[name] = baseline
                for producer, stages in plans[name]:
                    for stage in stages:
                        if (producer, stage) != (bridge.PLATFORM, STAGES[0]):
                            _require(_prepare(ctx, name, stage, producer)[-1] == baseline,
                                     'CONNECTION_CONTEXT_DRIFT')
            if b1:
                session = _B1Session(ctx, run_id, flags, plans, run_started_at, workflow=workflow)
        else:
            identity = (_code_identity(),)
            expected = {name: _prepare(ctx, name, STAGES[0])[-1] for name in ctx._targets}
            eligible = {name: bool(bridge.requested(ctx._decisions[name]['requested_flags'])) for name in ctx._targets}
    # Retain existing upper host/run horizons; dispatch serially inside the
    # two-host wave cap. Never restart a stage or extend an absolute budget.
    host_budget = batch._GUARD_SECONDS + SSH_SECONDS + batch._platform_budget() + batch._WORKER_GRACE + 5
    budgets = {n: (host_budget + (sum(batch._native_a2_producer_budget(p, stages)
                                     for p, stages in plans[n] if p != bridge.PLATFORM)
                                 if a2 else batch._native_a1_openssl_budget(plans[n]) if a1 else 0))
               for n in ctx._targets}
    horizon = started + 2 * batch._GUARD_SECONDS + sum(2 * batch._GUARD_SECONDS + budgets[n] for n in ctx._targets if eligible[n]) + 5
    rows, stop, interrupted = [], None, False
    used_task_ids = set()
    libc, old = ctypes.CDLL(None, use_errno=True), ctypes.c_int()
    completed = False
    session_token = None
    subreaper_changed = False

    def cancel(*_):
        nonlocal interrupted
        if workflow is not None:
            workflow.observe_cancel(session)
            if session.finished:
                return
        interrupted = True
        if session is not None and (workflow is None or not workflow.deferring_interruption):
            session.run_interrupted = True

    # Short protected transfer only: no Store I/O, worker or acquisition
    # under this mask. The caller's non-raising invocation latch covers
    # preflight and receives ownership back after native cleanup.
    try:
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    except Exception:
        if workflow is not None:
            workflow.signal_cleanup_failure()
        _require(False, 'CONTROLLER_CLEANUP_UNCONFIRMED')
    _require(not b1 or not mask.intersection((signal.SIGINT, signal.SIGTERM)),
             'INVALID_NATIVE_RESULT')
    ownership = batch._scope._SignalOwnership(mask, cancel)
    signals = ownership.signals
    setup_masked = True
    # Record only failures escaping this invocation's own protected stages.
    # sys.exception() in a finally can instead be an ambient caller error.
    active_error = None
    try:
        _require(ownership.block() and not ownership.failed, 'CONTROLLER_CLEANUP_UNCONFIRMED')
        _require(libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0)
        ownership.install(cancel)
        _require(libc.prctl(36, 1, 0, 0, 0) == 0)
        subreaper_changed = True
        session_token = _B1_ACTIVE.set(session) if session is not None else None
        try:
            if (signal.sigpending().intersection(signals) or
                    workflow is not None and workflow.cancellation.interrupted):
                cancel()
        except Exception:
            ownership.failed = True
            raise
        _require(ownership.unmask() and not ownership.failed, 'CONTROLLER_CLEANUP_UNCONFIRMED')
        setup_masked = False
        if workflow is not None:
            # Linearize admission with cancellation. A signal after this
            # point may stop dispatch but cannot undo the admitted reserve.
            admitted = False
            admission_mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
            try:
                # The final pending check is the admission point while
                # signals are blocked. Later arrivals are post-admission.
                admitted = (not interrupted and not workflow.cancellation.interrupted
                            and not signal.sigpending().intersection(signals))
                if not admitted:
                    cancel()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, admission_mask)
            if not admitted:
                workflow.reject('PREFLIGHT', 'INTERRUPTED')
            try:
                workflow.reserve(session, horizon)
            finally:
                workflow.deferring_interruption = False
                if interrupted:
                    session.run_interrupted = True
        for name in (session.targets if session is not None else ctx._targets):
            row = dict(target_id=name, attempted=False, host_state='NOT_ATTEMPTED',
                       reason_code=stop or 'NO_EXECUTABLE_COLLECTORS', snapshot=None)
            if a1:
                row.update(records=[], native_receipts=[], requested_flags=flags[name])
            rows.append(row)
            if interrupted or (session is not None and session.run_interrupted):
                stop = 'INTERRUPTED'
            elif batch._remote_poisoned() or batch._snapshot_poisoned():
                stop = 'REMOTE_CLEANUP_UNCONFIRMED'
            if session is not None and not stop and eligible[name] and time.monotonic() >= horizon:
                stop = 'CONTROLLER_TIMEOUT'
            if stop or not eligible[name]:
                if stop:
                    row['reason_code'] = stop
                if session is not None:
                    session.seal(name, stop or 'NO_EXECUTABLE_COLLECTORS', lambda: interrupted)
                    if workflow is not None:
                        workflow.record(name)
                continue
            end = min(horizon, time.monotonic()+budgets[name])
            if workflow is not None:
                # Admit only this eligible intent. A signal after admission
                # latches immediately for the scheduler; do not invalidate
                # the already admitted native Store transition midway.
                admitted = False
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
                try:
                    if interrupted or session.run_interrupted or signal.sigpending() & {signal.SIGINT, signal.SIGTERM}:
                        stop = 'INTERRUPTED'
                    elif time.monotonic() >= end:
                        stop = 'CONTROLLER_TIMEOUT'
                    else:
                        admitted = workflow.deferring_interruption = True
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                if admitted:
                    try:
                        workflow.intent(name, end)
                    finally:
                        workflow.deferring_interruption = False
                        if interrupted:
                            session.run_interrupted = True
                    if interrupted or session.run_interrupted:
                        stop = 'INTERRUPTED'
                    elif time.monotonic() >= end:
                        stop = 'CONTROLLER_TIMEOUT'
                if stop:
                    session.seal(name, stop, lambda: interrupted)
                    workflow.record(name)
                    continue
            if session is None:
                row.update(attempted=True, host_state='ERROR')
            if a1:
                stop = _collect_a1_host(ctx, run_id, name, row, plans[name], expected[name],
                                        identity, end, lambda: interrupted, used_task_ids, session=session,
                                        **({'workflow': workflow} if workflow is not None else {}))
                if session is not None:
                    # This stop comes from the actual trusted scheduler,
                    # not an unvalidated receipt or serialized fact. Keep
                    # it before seal/final cleanup can change the reason.
                    if stop == 'INTERRUPTED':
                        session.run_interrupted = True
                    if session.run_interrupted and stop not in (
                            'REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'):
                        stop = 'INTERRUPTED'
                    session.seal(name, stop, lambda: interrupted)
                    if workflow is not None:
                        workflow.record(name)
                continue
            for ordinal, stage in enumerate(STAGES):
                reason, receipt, _ = _stage(ctx, run_id, name, stage, expected[name], identity, end, lambda: interrupted)
                row['reason_code'] = reason
                if reason == 'REMOTE_CLEANUP_UNCONFIRMED' or interrupted:
                    stop = reason if not interrupted else 'INTERRUPTED'
                    break
                if reason != 'COMMAND_OK':
                    if ordinal and receipt is not None and reason in bridge._STAGE_RPM_FAILURES:
                        row['snapshot']['rpms'][platform.PACKAGES[ordinal-1]] = dict(state='ERROR', reason=bridge._STAGE_RPM_FAILURES[reason], rows=[])
                        continue
                    if reason in batch._FATAL:
                        stop = reason
                    break
                if ordinal == 0:
                    row['snapshot'] = {**receipt['payload'], 'rpms': {}}
                    if not bridge._rpm_eligible(row['snapshot']):
                        row.update(host_state='COMPLETE', reason_code='COMMAND_OK')
                        break
                else:
                    package = platform.PACKAGES[ordinal-1]
                    try:
                        platform.normalize_rpm(package, receipt['payload'])
                    except Exception:
                        stop = row['reason_code'] = 'INVALID_NATIVE_RESULT'
                        break
                    row['snapshot']['rpms'][package] = receipt['payload']
            else:
                row.update(host_state='COMPLETE', reason_code='COMMAND_OK')
            if row['host_state'] != 'COMPLETE' and row['snapshot'] is not None and not stop:
                row.update(host_state='PARTIAL', reason_code='INCOMPLETE_COLLECTION')
            elif row['host_state'] == 'COMPLETE':
                row['reason_code'] = 'COMPLETE'
            elif row['reason_code'] not in batch._HOST_REASONS:
                row['reason_code'] = 'NO_VALID_RESULT'
        completed = True
    except BaseException as exc:
        active_error = exc
        raise
    finally:
        # The same protected lifetime covers partial setup and cleanup. Never
        # keep the setup mask across storage operations or worker execution.
        cleanup_failed = False
        try:
            if setup_masked and ownership.acquired:
                # Partial setup has no Store admission. Observe only this
                # invocation's signals; the short reverse handoff drains them.
                if ownership.pending():
                    cancel()
            if subreaper_changed:
                try:
                    restored = libc.prctl(36, old.value, 0, 0, 0) == 0
                except Exception:
                    restored = False
                if not restored:
                    batch._latch_remote_cleanup()
                    stop = 'CONTROLLER_CLEANUP_UNCONFIRMED'
                    # The original private no-Store result reports this
                    # through its fatal stop (and cancellation priority).
                    cleanup_failed = workflow is not None
            if cleanup_failed and workflow is not None:
                workflow.signal_cleanup_failure()
            if session is not None and len(session.sealed) == len(session.targets) and (
                    workflow is None or (completed and workflow.healthy())):
                result = session.finish(stop, lambda: interrupted,
                    batch._remote_poisoned() or batch._snapshot_poisoned())
                if workflow is not None:
                    result = workflow.publish(*result)
        except BaseException as exc:
            active_error = exc
            raise
        finally:
            try:
                if workflow is not None:
                    workflow.close()
            except BaseException as exc:
                active_error = exc
                raise
            finally:
                # All owned Store I/O is finished. Independently attempt the
                # token and signal restorations even after an earlier fault.
                if session_token is not None:
                    try:
                        _B1_ACTIVE.reset(session_token)
                    except Exception:
                        cleanup_failed = True
                if workflow is not None:
                    # Carry actual result and primary error through the
                    # final helper and outer B3 workflow return boundary.
                    workflow._caller_transfer = (ownership, result, cleanup_failed, active_error)
                try:
                    ownership.handoff()
                    if ownership.caller_exception is not None:
                        raise ownership.caller_exception
                    if cleanup_failed or ownership.failed:
                        if workflow is not None:
                            workflow.signal_cleanup_failure()
                        _require(False, 'CONTROLLER_CLEANUP_UNCONFIRMED')
                except KeyboardInterrupt as exc:
                    if workflow is None and (ownership.caller_exception is exc or (
                            ownership.handoff_complete and ownership._caller_interrupt(exc))):
                        exc._pqc_signal_cleanup_failed = cleanup_failed or ownership.failed
                        if result is not None:
                            exc._pqc_native_result = result
                        if active_error is not None and active_error is not exc:
                            exc._pqc_native_failure = active_error
                    raise
    try:
        if session is not None:
            _require(result is not None, 'INVALID_NATIVE_RESULT')
            return result
        if interrupted:
            stop = 'INTERRUPTED'
        state, reason, rc = batch._run_state(rows, stop)
        result = rc, dict(run_id=run_id, run_state=state, reason_code=reason, hosts=rows)
        return result
    except KeyboardInterrupt as exc:
        if workflow is None and ownership.handoff_complete and ownership._caller_interrupt(exc):
            exc._pqc_signal_cleanup_failed = cleanup_failed or ownership.failed
            if result is not None:
                exc._pqc_native_result = result
        raise
