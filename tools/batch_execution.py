"""Private S1 native context. No public entry point or managed dispatch.

This adapter is for an exclusive, trusted, isolated controller worker. The
private Ansible APIs below require a stable minimum and a coherent API contract.
"""
from collections import namedtuple
import contextlib
import contextvars
import copy
import errno
import hashlib
import importlib.util
import ipaddress
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('_pqc_scope_contract', ROOT / 'tools/pqc_scan.py')
_scope = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_scope)
Denied = _scope.Denied
require = _scope.require
REQUEST = frozenset(('hosts', 'groups', 'max_hosts', 'forks', 'run_id', 'profile',
                     'plan_only', 'run_flags', 'active_opt_in', 'active_endpoints'))
CORE_MINIMUM = '2.18.3'
_PROVIDER_SECONDS = 30
COMMAND = ':'  # fixed synthetic boundary witness, never executed by S1


def _request(value):
    require(type(value) is dict and value.keys() == REQUEST and value['plan_only'] is True,
            2, 'INVALID_BATCH_REQUEST')
    require(type(value['run_flags']) is dict and value['run_flags'].keys() <= _scope.FLAGS,
            2, 'INVALID_BATCH_REQUEST')
    raw = {'pqc_scan_hosts': value['hosts'], 'pqc_scan_groups': value['groups'],
           'pqc_max_hosts': value['max_hosts'], 'pqc_scan_profile': value['profile'],
           'pqc_active_opt_in': value['active_opt_in'], 'pqc_active_endpoints': value['active_endpoints'],
           **value['run_flags']}
    if value['run_id'] is not None:
        raw['pqc_run_id'] = value['run_id']
    normalized = _scope.parse_scope(raw, value['forks'])
    require(normalized == value and type(value['active_opt_in']) is bool
            and all(type(v) is bool for v in value['run_flags'].values()), 2, 'INVALID_BATCH_REQUEST')
    require(normalized['profile'] != 'active', 2, 'ACTIVE_NOT_AVAILABLE_V2_0')
    return copy.deepcopy(normalized)


@contextlib.contextmanager
def _quiet():
    # Exclusive worker only. Do not forward native diagnostics or raw options.
    with open(os.devnull, 'w', encoding='utf-8') as sink:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            try:
                yield
            except Denied:
                raise
            except (Exception, SystemExit):
                raise Denied(3, 'NATIVE_CONTEXT_ERROR') from None


def _source_identity(path):
    try:
        p = Path(path)
        s = p.stat()
        require(p.resolve(strict=True) == p and stat.S_ISREG(s.st_mode), 4, 'UNSAFE_INVENTORY_SOURCE')
        return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns
    except (OSError, ValueError):
        raise Denied(4, 'UNSAFE_INVENTORY_SOURCE') from None


_CoreAPI = namedtuple('_CoreAPI', 'version family')


def _core_version(value):
    """Minimum-version eligibility only; never a runtime support verdict."""
    from packaging.version import InvalidVersion, Version
    try:
        if type(value) is not str or not value or len(value) > 128 or value != value.strip():
            return False
        version = Version(value)
        return (version.epoch == 0 and not version.is_prerelease and not version.is_devrelease
                and version >= Version(CORE_MINIMUM))
    except InvalidVersion:
        return False


def _core_family(inventory, worker, discovery, packaging, queue, *, native_transport):
    # No default for a new or partially changed API generation. A coherent
    # classic (2.18-style) or tagged (2.19-style) contract is necessary.
    require(inventory in ('classic', 'tagged') and
            inventory == worker == discovery == packaging == queue and
            (native_transport or inventory == 'tagged'), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    return inventory


def _core_capabilities(*, native_transport):
    try:
        return _inspect_core_capabilities(native_transport=native_transport)
    except Denied:
        raise
    except (Exception, SystemExit):
        raise Denied(3, 'NATIVE_CONTEXT_UNVERIFIED') from None


def _inspect_core_capabilities(*, native_transport):
    """Recognize the actual API family, not a version-number surrogate.

    Check the hooks the guard depends on before inventory provider execution.
    The local inventory probe and actual guarded worker execution remain
    necessary: matching a version, or finding an attribute, proves neither.
    """
    import dis
    import inspect
    import pkgutil
    from multiprocessing.process import BaseProcess
    import ansible
    require(_core_version(ansible.__version__), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    from ansible import context
    from ansible.executor import interpreter_discovery, module_common
    from ansible.executor.process.worker import WorkerProcess
    from ansible.executor.task_executor import TaskExecutor
    from ansible.executor.task_queue_manager import FinalQueue, TaskQueueManager
    from ansible.inventory.manager import InventoryManager
    from ansible.parsing.dataloader import DataLoader
    from ansible.playbook.play import Play
    from ansible.playbook.play_context import PlayContext
    from ansible.playbook.task import Task
    from ansible.plugins import action, loader
    from ansible.plugins.action import normal
    from ansible.plugins.inventory import script
    from ansible.plugins.strategy import StrategyBase
    from ansible.template import Templar
    from ansible.utils.multiprocessing import context as mp_context
    from ansible.vars.manager import VariableManager

    def check(condition):
        require(condition, 3, 'NATIVE_CONTEXT_UNVERIFIED')

    def accepts(func, count, **kwargs):
        inspect.signature(func).bind(*([None] * count), **kwargs)

    def names(func):
        return set(func.__code__.co_names)

    def returns_tuple(func):
        instructions = list(dis.get_instructions(func))
        sizes = {instructions[i-1].arg if i and instructions[i-1].opname == 'BUILD_TUPLE' else None
                 for i, op in enumerate(instructions) if op.opname in ('RETURN_VALUE', 'RETURN_CONST')}
        return {frozenset({2}): 'tagged', frozenset({4}): 'classic'}.get(frozenset(sizes))

    try:
        parse, host_vars = script.InventoryModule.parse, script.InventoryModule.get_host_variables
        accepts(parse, 4, cache=False)
        hooks = [names(parse), names(host_vars)]
        if all('run_command' in h and not h & {'Popen', 'subprocess'} for h in hooks):
            inventory = 'tagged'
            accepts(script.run_command, 3)
            accepts(host_vars, 3)
            origin = script.Origin(description='PQC local capability check')
            tagged = script.TrustedAsTemplate().tag(origin.tag('pqc'))
            check(tagged == 'pqc' and script.TrustedAsTemplate.is_tagged_on(tagged)
                  and script.Origin.get_tag(tagged) == origin)
        elif all({'subprocess', 'Popen'} <= h and 'run_command' not in h for h in hooks):
            inventory = 'classic'
            accepts(host_vars, 3)
            accepts(script.subprocess.Popen, 1, stdout=None, stderr=None)
        else:
            raise Denied(3, 'NATIVE_CONTEXT_UNVERIFIED')
        # Worker constructor and session/result protocol must agree. A
        # classic worker is detached by our adapter; a tagged worker must
        # perform its own native detach, never two setsid calls.
        args = dict.fromkeys(('final_q', 'task_vars', 'host', 'task', 'play_context',
                             'loader', 'variable_manager', 'shared_loader_obj', 'worker_id'))
        params = inspect.signature(WorkerProcess.__init__).parameters
        run_names, inner_names = names(WorkerProcess.run), names(WorkerProcess._run)
        check(issubclass(WorkerProcess, BaseProcess) and mp_context.get_start_method() == 'fork'
              and WorkerProcess._start_method == 'fork'
              and {'_host', '_task', '_final_q', '_loader', '_variable_manager',
                   '_shared_loader_obj', 'worker_queue'} <= names(WorkerProcess.__init__)
              and {'TaskExecutor', 'send_task_result'} <= inner_names and '_run' in run_names)
        if 'cliargs' in params and '_detach' in run_names and 'setsid' in names(WorkerProcess._detach):
            worker = 'tagged'
            accepts(WorkerProcess.__init__, 1, **args, cliargs=context.CLIARGS)
            accepts(loader.get_plugin_loader_namespace, 0)
            namespace = loader.get_plugin_loader_namespace()
            check(namespace.module_loader is loader.module_loader and namespace.action_loader is loader.action_loader
                  and namespace.connection_loader is loader.connection_loader and '_RawTaskResult' in inner_names)
        elif 'cliargs' not in params and not run_names & {'_detach', 'setsid'} and 'setsid' not in inner_names:
            worker = 'classic'
            accepts(WorkerProcess.__init__, 1, **args)
            check('_RawTaskResult' not in inner_names)
        else:
            raise Denied(3, 'NATIVE_CONTEXT_UNVERIFIED')
        callback_params = inspect.signature(FinalQueue.send_task_result).parameters
        queue = 'tagged' if len(callback_params) == 2 and 'as_wire_task_result' in names(FinalQueue.send_task_result) else None
        if queue == 'tagged':
            accepts(FinalQueue.send_task_result, 2)
        if queue is None and len(callback_params) == 5:
            accepts(FinalQueue.send_task_result, 5)
            queue = 'classic'
        check(queue is not None)
        discovery_func = interpreter_discovery.discover_interpreter
        accepts(discovery_func, 4)
        check(action.discover_interpreter is discovery_func and
              {'_low_level_execute_command', 'foundre', 'match'} <= names(discovery_func))
        patterns = [x for x in discovery_func.__code__.co_consts if isinstance(x, str) and
                    'echo FOUND;' in x and 'echo ENDFOUND' in x]
        check(len(patterns) == 1)
        if patterns[0] == 'echo FOUND; {0}; echo ENDFOUND':
            discovery, witness = 'tagged', 'FOUND\n/usr/bin/python3\nENDFOUND'
        elif patterns[0] == 'echo PLATFORM; uname; echo FOUND; {0}; echo ENDFOUND':
            discovery, witness = 'classic', 'PLATFORM\nLinux\nFOUND\n/usr/bin/python3\nENDFOUND'
            check(bool(pkgutil.get_data('ansible.executor.discovery', 'python_target.py')))
        else:
            raise Denied(3, 'NATIVE_CONTEXT_UNVERIFIED')
        match = interpreter_discovery.foundre.match(witness)
        check(match is not None and match.groups()[-1].strip() == '/usr/bin/python3')
        packaging = returns_tuple(action.ActionBase._configure_module)
        check('_configure_module' in names(action.ActionBase._execute_module)
              and '_execute_module' in names(normal.ActionModule.run))
        family = _core_family(inventory, worker, discovery, packaging, queue, native_transport=native_transport)
        # Verify the actual call shapes of shared private APIs, including
        # loader/variable precedence and every guarded Task/Action hook.
        for func, count, kwargs in (
                (DataLoader, 0, {}), (InventoryManager, 0, dict(loader=None, sources=[], parse=False, cache=False)),
                (VariableManager, 0, dict(loader=None, inventory=None)),
                (VariableManager.get_vars, 1, dict(play=None, host=None, task=None, include_hostvars=False, use_cache=False)),
                (Play.load, 1, dict(variable_manager=None, loader=None)),
                (Task.load, 1, dict(variable_manager=None, loader=None)),
                (PlayContext.set_task_and_variable_override, 1, dict(task=None, variables=None, templar=None)),
                (PlayContext.post_validate, 1, dict(templar=None)),
                (Templar, 0, dict(loader=None, variables=None)),
                (TaskExecutor._get_connection, 4, {}), (TaskExecutor._set_connection_options, 3, {}),
                (TaskExecutor._get_action_handler_with_module_context, 2, {}),
                (action.ActionBase._configure_module, 1, dict(module_name=None, module_args=None, task_vars=None)),
                (action.ActionBase._make_tmp_path, 1, {}), (action.ActionBase._remote_expand_user, 2, {}),
                (action.ActionBase._remove_tmp_path, 2, {}), (module_common._get_shebang, 5, {}),
                (loader.connection_loader.get_with_context, 2, dict(new_stdin=None, task_uuid=None, ansible_playbook_pid=None)),
                (loader.module_loader.find_plugin_with_context, 1, {})):
            accepts(func, count, **kwargs)
        if family == 'tagged':
            # Both tagged consumers call the real wire method. The classic
            # family must not depend on this tagged-only API.
            from ansible.executor.task_result import _RawTaskResult
            wire = _RawTaskResult.as_wire_task_result
            check(callable(wire))
            accepts(wire, 1)
        if not native_transport:
            # The retained strict scheduler additionally owns native
            # StrategyBase queues under the tagged-only contract.
            accepts(StrategyBase._queue_task, 5)
            check({'WorkerProcess', '_workers', '_queued_task_cache', 'start', '_pending_results'} <= names(StrategyBase._queue_task))
            accepts(TaskQueueManager, 4, forks=1, run_additional_callbacks=False)
            accepts(TaskQueueManager._initialize_processes, 2)
        return _CoreAPI(ansible.__version__, family)
    except (AttributeError, ImportError, TypeError, ValueError, OSError, KeyError):
        raise Denied(3, 'NATIVE_CONTEXT_UNVERIFIED') from None


@contextlib.contextmanager
def _inventory_api_hook(script, family, provider):
    # The same bounded hook is used for the local probe and real provider.
    if family == 'classic':
        from types import SimpleNamespace
        original = script.subprocess
        def popen(argv, *, stdout, stderr):
            require(type(argv) is list and len(argv) in (2, 3)
                    and stdout == original.PIPE and stderr == original.PIPE, 3, 'INVENTORY_SOURCE_DRIFT')
            out = provider(argv[0], argv[1:])
            return SimpleNamespace(returncode=0, communicate=lambda: (out, b''))
        script.subprocess = SimpleNamespace(Popen=popen, PIPE=original.PIPE)
        try:
            yield
        finally:
            script.subprocess = original
    else:
        require(family == 'tagged', 3, 'NATIVE_CONTEXT_UNVERIFIED')
        original = script.run_command
        def bounded(path, options, origin):
            out = provider(path, options)
            return script.TrustedAsTemplate().tag(origin.tag(out.decode('utf-8'))), '', None
        script.run_command = bounded
        try:
            yield
        finally:
            script.run_command = original


def _probe_core_inventory(api, script, inventory_loader, DataLoader, InventoryManager, VariableManager):
    # In-memory native parser witness, not a second load of the operator's
    # inventory. No actual provider or managed host is invoked by this probe.
    name, path, key = 'pqc-core-probe.invalid', '/dev/null/pqc-core-probe', 'pqc_core_probe_value'
    calls = []
    def provider(actual, options):
        require(actual == path, 3, 'NATIVE_CONTEXT_UNVERIFIED')
        calls.append(tuple(options))
        if calls == [('--list',)]:
            value = {'all': {'vars': {key: 'all'}}, 'pqc_core_probe': {'hosts': [name], 'vars': {key: 'group'}}}
        else:
            require(calls == [('--list',), ('--host', name)], 3, 'NATIVE_CONTEXT_UNVERIFIED')
            value = {key: 'host'}
        return json.dumps(value).encode('ascii')
    loader = DataLoader()
    loader.set_basedir(path)
    inventory = InventoryManager(loader=loader, sources=[], parse=False, cache=False)
    plugin = inventory_loader.get('script')
    require(type(plugin) is script.InventoryModule, 3, 'NATIVE_CONTEXT_UNVERIFIED')
    with _inventory_api_hook(script, api.family, provider):
        plugin.parse(inventory._inventory, loader, path, cache=False)
    inventory._inventory.reconcile_inventory()
    variables = VariableManager(loader=loader, inventory=inventory)
    require(calls == [('--list',), ('--host', name)] and set(inventory.hosts) == {name}
            and not variables.extra_vars and
            variables.get_vars(host=inventory.hosts[name], include_hostvars=False, use_cache=False).get(key) == 'host',
            3, 'NATIVE_CONTEXT_UNVERIFIED')


def _check_core_context(ctx, *, native_transport):
    require(ctx._core_api == _core_capabilities(native_transport=native_transport),
            3, 'NATIVE_CONTEXT_UNVERIFIED')
    return ctx._core_api


def _native(source, *, native_transport=False):
    # Fatal controls must be established before importing Ansible in the worker.
    require(all(os.environ.get(k) == v for k, v in _scope.FATAL_ENV.items()),
            3, 'INVENTORY_CONFIG_UNVERIFIED')
    api = _core_capabilities(native_transport=native_transport)
    from ansible import constants as C, context
    from ansible.inventory.manager import InventoryManager
    from ansible.parsing.dataloader import DataLoader
    from ansible.plugins.loader import init_plugin_loader, inventory_loader
    from ansible.vars.manager import VariableManager
    from ansible.plugins.inventory import script

    require(C.INVENTORY_ENABLED == ['script']
            and C.INVENTORY_ANY_UNPARSED_IS_FAILED is True and C.INVENTORY_UNPARSED_IS_FAILED is True
            and C.CACHE_PLUGIN == 'memory' and not C.DEFAULT_LOG_PATH and not C.DEFAULT_DEBUG
            and not context.CLIARGS.get('extra_vars'), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    require(set(C.VARIABLE_PLUGINS_ENABLED) <= {'host_group_vars', 'ansible.builtin.host_group_vars'},
            3, 'NATIVE_CONTEXT_UNVERIFIED')
    require(not os.environ.get('SSH_AUTH_SOCK'), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    from ansible.utils.collection_loader import AnsibleCollectionConfig
    if AnsibleCollectionConfig.collection_finder is None:
        init_plugin_loader()
    _probe_core_inventory(api, script, inventory_loader, DataLoader, InventoryManager, VariableManager)
    loader = DataLoader()
    # Keep native vars-loader precedence; do not synthesize/merge hostvars.
    before = _source_identity(source)
    deadline = time.monotonic() + _PROVIDER_SECONDS
    remaining_bytes = _scope.OUT_BYTES
    calls = set()
    failure = []

    def provider_bytes(path, options):
        nonlocal remaining_bytes
        key = tuple(options)
        require(path == source and _source_identity(source) == before
                and (key == ('--list',) or len(key) == 2 and key[0] == '--host'
                     and isinstance(key[1], str)
                     and _scope.inventory_name(str(key[1]))) and key not in calls
                and (not calls or ('--list',) in calls), 3, 'INVENTORY_SOURCE_DRIFT')
        calls.add(key)
        left = deadline - time.monotonic()
        require(left > 1 and remaining_bytes > 0, 3, 'INVENTORY_TIMEOUT')
        rc, out, err = _scope.bounded_command([source, *options], dict(os.environ),
                                               timeout=left, out_cap=remaining_bytes)
        remaining_bytes -= len(out)
        require(rc == 0 and not err.strip(), 3, 'INVENTORY_PROVIDER_ERROR')
        if key != ('--list',) and not out.strip():
            out = b'{}'
        raw = _scope.strict_json(out)
        require(type(raw) is dict, 3, 'INVALID_INVENTORY_STRUCTURE')
        if key == ('--list',):
            meta = raw.get('_meta', {})
            require(type(meta) is dict and meta.get('profile', 'inventory_legacy') == 'inventory_legacy',
                    3, 'INVALID_INVENTORY_STRUCTURE')
        return out

    def checked_provider(path, options):
        try:
            return provider_bytes(path, options)
        except Denied as exc:
            failure.append(exc)
            raise

    with _inventory_api_hook(script, api.family, checked_provider):
        try:
            inventory = InventoryManager(loader=loader, sources=[source], cache=False)
        except Exception:
            if failure:
                raise failure[0] from None
            raise
    if failure:
        raise failure[0] from None
    require(('--list',) in calls and _source_identity(source) == before,
            3, 'INVENTORY_SOURCE_DRIFT')
    variables = VariableManager(loader=loader, inventory=inventory)
    require(not variables.extra_vars, 2, 'INVALID_EXTRA_VARS')
    return loader, inventory, variables, before, api


def _scalar(value):
    # Native data tags subclass str/int. Strip only tags on selected scalars,
    # never stringify a complex value, coerce an int to bool or evaluate Jinja.
    if isinstance(value, str):
        return str(value)
    if type(value) is bool or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    return value


def _project(inventory, variables, request):
    graph = {str(name): {'hosts': [str(h.name) for h in group.hosts],
                         'children': [str(g.name) for g in group.child_groups]}
             for name, group in inventory.groups.items()}
    graph['_meta'] = {'hostvars': {}}
    targets, _, _ = _scope.resolve_targets(graph, request)
    require(all(h in inventory.hosts for h in targets), 4, 'UNKNOWN_TARGET')
    for name in targets:
        values = variables.get_vars(host=inventory.hosts[name], include_hostvars=False, use_cache=False)
        keys = {k for k in values if isinstance(k, str) and
                (k in _scope.FLAGS | _scope.RUN_FIELDS | _scope.INTERNAL_FIELDS
                 or k.startswith(('pqc_write_', 'pqc_collect_'))
                 or k in ('ansible_connection', 'ansible_host', 'ansible_ssh_host'))}
        graph['_meta']['hostvars'][name] = {str(k): _scalar(values[k]) for k in keys}
    targets, flags, _ = _scope.resolve_targets(graph, request)
    decisions = _scope.profile_plan(targets, flags, request)['profile_decisions']
    return tuple(targets), flags, decisions


def _literal(value):
    require(isinstance(value, str) and len(value) <= 4096
            and not re.search(r'[\x00-\x1f\x7f]|\{\{|\{%|\{#', value), 4, 'UNRESOLVED_CONNECTION')
    return str(value)


def _address(value):
    value = _literal(value)
    try:
        ipaddress.ip_address(value)
        valid = True
    except ValueError:
        valid = bool(_scope.HOST.fullmatch(value))
    require(valid and not _scope.loopback(value), 4, 'LOCAL_OR_UNSAFE_CONNECTION')
    return value


def _native_binding(ctx, name):
    from ansible import constants as C
    from ansible.executor.task_executor import TaskExecutor
    from ansible.playbook.play import Play
    from ansible.playbook.play_context import PlayContext
    from ansible.playbook.task import Task
    from ansible.plugins.loader import connection_loader
    from ansible.plugins.connection import ssh
    from ansible.template import Templar

    host = ctx._inventory.hosts[name]
    # Fixed task contract; no user-provided task, delegate, vars, loop or role.
    play = Play.load({'hosts': list(ctx._targets), 'gather_facts': False,
                      'connection': 'ssh', 'become': False},
                     variable_manager=ctx._variables, loader=ctx._loader)
    task = Task.load({'ansible.builtin.raw': COMMAND, 'connection': 'ssh', 'become': False,
                      'no_log': True}, variable_manager=ctx._variables, loader=ctx._loader)
    values = ctx._variables.get_vars(play=play, host=host, task=task, include_hostvars=False, use_cache=False)
    # Do not evaluate connection-related templates or permit a variable to
    # select a plugin before the guard. Other unconsumed hostvars stay private.
    for key, value in values.items():
        if isinstance(key, str) and key.startswith('ansible_') and isinstance(value, str):
            _literal(value)
    require(values.get('ansible_connection', 'ssh') in ('ssh', 'ansible.builtin.ssh')
            and _scope.flag(_scalar(values.get('ansible_become', False)), 4) is False
            and not values.get('ansible_delegated_vars'), 4, 'CONNECTION_POLICY_DENIED')
    require(values.get('ansible_shell_type', 'sh') in ('sh', 'ansible.builtin.sh')
            and values.get('ansible_shell_executable', '/bin/sh') == '/bin/sh',
            4, 'CONNECTION_POLICY_DENIED')
    templar = Templar(loader=ctx._loader, variables=values)
    pc = PlayContext(play=play).set_task_and_variable_override(task=task, variables=values, templar=templar)
    pc.post_validate(templar=templar)
    if not pc.remote_addr:
        pc.remote_addr = host.address
    require(pc.connection in ('ssh', 'ansible.builtin.ssh') and pc.become is False,
            4, 'CONNECTION_POLICY_DENIED')
    _address(pc.remote_addr)
    require(not pc.password, 4, 'CONNECTION_POLICY_DENIED')
    loaded = connection_loader.get_with_context('ansible.builtin.ssh', pc, new_stdin=None,
                                                 task_uuid=task._uuid, ansible_playbook_pid=os.getpid())
    conn = loaded.object
    import inspect
    require(type(conn).__name__ == 'Connection' and Path(inspect.getfile(type(conn))).resolve() == Path(ssh.__file__).resolve(),
            3, 'NATIVE_CONTEXT_UNVERIFIED')
    conn.set_become_plugin(None)
    # Use the actual native executor option resolution, not a parallel
    # hand-written inventory/ini/env precedence implementation.
    executor = TaskExecutor.__new__(TaskExecutor)
    executor._task, executor._play_context, executor._connection = task, pc, conn
    consumed = set(C.config.get_plugin_vars('connection', conn._load_name))
    consumed.update(C.config.get_plugin_vars('shell', conn._shell._load_name))
    require(all(_scalar(values[k]) is None or type(_scalar(values[k])) in (str, bool, int)
                for k in consumed & values.keys()), 4, 'UNRESOLVED_CONNECTION')
    executor._set_connection_options(values, templar)
    require(conn.become is None and not task.delegate_to and not task.run_once
            and not task.loop and task.action == 'ansible.builtin.raw', 4, 'CONNECTION_POLICY_DENIED')
    return conn


# B: the validated configuration graph is bounded before native parsing.
# Implicit source qualification is separate from the synthetic source seam.
_CONFIG_FILES = 32
_CONFIG_DEPTH = 8
_CONFIG_TOTAL = 256 * 1024
_CONFIG_FILE = 64 * 1024
_CONFIG_EXPANSIONS = 32
_CONFIG_ENUM = 256
_SENDENV_DIRECTIVE = 32
_SENDENV_CLOSURE = 128
_SENDENV_NAMES = frozenset(('LANG', 'LANGUAGE', 'LC_*', 'LC_ALL', 'LC_CTYPE',
                            'LC_NUMERIC', 'LC_TIME', 'LC_COLLATE', 'LC_MONETARY',
                            'LC_MESSAGES', 'LC_PAPER', 'LC_NAME', 'LC_ADDRESS',
                            'LC_TELEPHONE', 'LC_MEASUREMENT', 'LC_IDENTIFICATION',
                            'COLORTERM', 'NO_COLOR', 'XMODIFIERS'))


def _sendenv(value):
    # Syntax only. Do not consult or expand the local environment. OpenSSH
    # owns order, duplicates and removal of these exact allowed patterns.
    tokens = _literal(value).split()
    require(0 < len(tokens) <= _SENDENV_DIRECTIVE and
            all(t in _SENDENV_NAMES or t.startswith('-') and t[1:] in _SENDENV_NAMES
                for t in tokens), 4, 'UNSUPPORTED_SSH_OPTION')
    return tokens
_MUX = frozenset(('controlmaster', 'controlpersist', 'controlpath'))
_NO_MUX = ('-o', 'ControlMaster=no', '-o', 'ControlPersist=no', '-o', 'ControlPath=none')
# Owner-approved scan-only first-set profile. Raw source/argv admission
# remains separate; these values cannot hide an unsafe original directive.
_SCAN_PROFILE = (('ControlMaster', 'no'), ('ControlPersist', 'no'),
                 ('ControlPath', 'none'), ('StrictHostKeyChecking', 'yes'),
                 ('BatchMode', 'yes'), ('PasswordAuthentication', 'no'),
                 ('KbdInteractiveAuthentication', 'no'), ('UpdateHostKeys', 'no'),
                 ('ForwardAgent', 'no'), ('ForwardX11', 'no'),
                 ('GSSAPIDelegateCredentials', 'no'), ('PermitLocalCommand', 'no'))
_SCAN_PROFILE_ARGS = tuple(x for k, v in _SCAN_PROFILE for x in ('-o', k + '=' + v))
_SCAN_PROFILE_CONFIG = ''.join(k + ' ' + v + '\n' for k, v in _SCAN_PROFILE).encode('ascii')
# Native module transfer uses the same per-invocation protections at the
# destination and the trusted configured jump chain. Strict fixture bytes
# and its qualification path are unchanged.
_NATIVE_SCAN_PROFILE = (*_SCAN_PROFILE, ('ClearAllForwardings', 'yes'),
                        ('ConnectionAttempts', '1'), ('ConnectTimeout', '15'))
_NATIVE_SCAN_ARGS = tuple(x for k, v in _NATIVE_SCAN_PROFILE for x in ('-o', k + '=' + v))
_NATIVE_SCAN_CONFIG = ''.join(k + ' ' + v + '\n' for k, v in _NATIVE_SCAN_PROFILE).encode('ascii')
_OPTION = frozenset(('port', 'user', 'identityfile', 'identitiesonly', 'stricthostkeychecking',
                     'userknownhostsfile', 'globalknownhostsfile', 'connecttimeout', 'batchmode',
                     'controlmaster', 'controlpersist', 'controlpath', 'proxyjump', 'canonicalizehostname',
                     'passwordauthentication', 'kbdinteractiveauthentication', 'preferredauthentications',
                     'compression', 'loglevel', 'serveraliveinterval', 'serveralivecountmax', 'numberofpasswordprompts',
                     'ciphers', 'macs', 'kexalgorithms', 'hostkeyalgorithms', 'pubkeyacceptedalgorithms',
                     'casignaturealgorithms', 'hostbasedacceptedalgorithms',
                     'sendenv', 'hashknownhosts', 'gssapiauthentication',
                     'gssapidelegatecredentials', 'forwardagent', 'forwardx11',
                     'permitlocalcommand', 'updatehostkeys', 'proxycommand'))
_SSSD_PROXY_PATH = '/usr/bin/sss_ssh_knownhostsproxy'
_SSSD_PROXY_SHAPE = _SSSD_PROXY_PATH + ' -p %p %h'
_SSSD_PROXY = Path(_SSSD_PROXY_PATH)


def _proxy_command(value):
    # Closed token grammar, not a shell or a token expansion.
    value = _literal(value)
    require(value.isascii(), 4, 'UNSUPPORTED_SSH_OPTION')
    value = re.sub(r' +', ' ', value).strip(' ')
    require(value in ('none', _SSSD_PROXY_SHAPE), 4, 'UNSUPPORTED_SSH_OPTION')
    return value


def _mux_path(value, ansible=False):
    value = _literal(value)
    if ansible and value.startswith('%(directory)s/'):
        value = '/pqc-control-dir/' + value[len('%(directory)s/'):]
    # Syntax only: never expand, stat, create or connect to a mux pathname.
    require(value.lower() == 'none' or re.fullmatch(r'(?:/|~/)[A-Za-z0-9_./%+-]+', value)
            and not any(x == '..' for x in value.split('/'))
            and not re.search(r'%(?![%CdhijkLlnpru])', value), 4, 'UNSUPPORTED_SSH_OPTION')


def _option(key, value):
    key, value = key.lower(), _literal(value)
    if key == 'proxycommand':
        return key, _proxy_command(value)
    if key == 'sendenv':
        _sendenv(value)
        return key, value
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    require(key in _OPTION and value, 4, 'UNSUPPORTED_SSH_OPTION')
    if key in ('hashknownhosts', 'gssapiauthentication'):
        require(value.lower() in ('yes', 'no'), 4, 'UNSUPPORTED_SSH_OPTION')
        return key, value
    if key in ('gssapidelegatecredentials', 'forwardagent', 'forwardx11', 'permitlocalcommand', 'updatehostkeys'):
        require(value.lower() == 'no', 4, 'UNSUPPORTED_SSH_OPTION')
        return key, value
    if key == 'controlpath':
        _mux_path(value)
        return key, value
    require(re.fullmatch(r'[A-Za-z0-9_./@:,=*!?+~%-]+', value), 4, 'UNSUPPORTED_SSH_OPTION')
    if key in ('port', 'connecttimeout', 'serveraliveinterval', 'serveralivecountmax'):
        require(value.isdecimal() and len(value) <= 6, 4, 'UNSUPPORTED_SSH_OPTION')
        number = int(value)
        require((1 <= number <= 65535 if key == 'port' else 1 <= number <= 15
                 if key == 'connecttimeout' else 0 <= number <= 60), 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'numberofpasswordprompts':
        require(value == '1', 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'user':
        require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}', value), 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'stricthostkeychecking':
        require(value.lower() in ('yes', 'ask'), 4, 'HOST_KEY_CHECKING_REQUIRED')
    elif key in ('canonicalizehostname', 'passwordauthentication', 'kbdinteractiveauthentication'):
        require(value.lower() == 'no', 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'controlmaster':
        require(value.lower() in ('no', 'yes', 'auto', 'autoask', 'ask'), 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'controlpersist':
        if value.lower() not in ('no', 'yes'):
            # OpenSSH accepts compound literal durations (e.g. 1h30m).
            # Bound syntax and total before the scan-only no-mux override;
            # never expand the value or extend the existing seven-day cap.
            duration = value.lower()
            require(len(duration) <= 64 and
                    re.fullmatch(r'(?:[0-9]{1,6}[smhdw])*[0-9]{1,6}[smhdw]?', duration),
                    4, 'UNSUPPORTED_SSH_OPTION')
            units = {'':1, 's':1, 'm':60, 'h':3600, 'd':86400, 'w':604800}
            require(sum(int(n) * units[u] for n, u in re.findall(r'([0-9]+)([smhdw]?)', duration)) <= 604800,
                    4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'batchmode':
        require(value.lower() == 'yes', 4, 'UNSUPPORTED_SSH_OPTION')
    elif key in ('identityfile', 'userknownhostsfile', 'globalknownhostsfile'):
        require(re.fullmatch(r'(?:/|~/)[A-Za-z0-9_./+-]+', value) and '..' not in value.split('/'),
                4, 'UNSUPPORTED_SSH_OPTION')
        p = (_passwd_ssh_dir().parent / value[2:] if value.startswith('~/') else Path(value))
        require(p.is_absolute() and p.resolve() != Path('/dev/null'), 4, 'UNSUPPORTED_SSH_OPTION')
    elif key == 'proxyjump':
        _jump_sequence(value)
    else:
        # Non-mux options never carry tokens, shell syntax or variable expansion.
        require(not re.search(r'[%~?]', value), 4, 'UNSUPPORTED_SSH_OPTION')
    return key, value


def _hop_key(host):
    # No DNS/aliases are consulted. Reject repeated literal identities even
    # when the supplied users/ports differ; alias equivalence is Q2-B work.
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower().rstrip('.')


def _jump_sequence(value, destination=None):
    if value.lower() == 'none':
        return ()
    chain = value.split(',')
    require(0 < len(chain) <= _CONFIG_FILES, 4, 'UNSUPPORTED_SSH_OPTION')
    seen = {_hop_key(destination)} if destination is not None else set()
    result = []
    for jump in chain:
        match = re.fullmatch(r'(?:([A-Za-z_][A-Za-z0-9_.-]{0,63})@)?([A-Za-z0-9][A-Za-z0-9.-]*)(?::([0-9]{1,5}))?', jump)
        require(match is not None, 4, 'UNSUPPORTED_SSH_OPTION')
        user, host, port = match.groups()
        _address(host)
        require(port is None or 1 <= int(port) <= 65535, 4, 'UNSUPPORTED_SSH_OPTION')
        key = _hop_key(host)
        require(key not in seen, 4, 'UNSUPPORTED_SSH_OPTION')
        seen.add(key)
        result.append((jump, host, user, port))
    return tuple(result)


def _args(tokens):
    configs, options = [], []
    i = 0
    while i < len(tokens):
        arg = _literal(tokens[i]); i += 1
        if arg == '-C':
            continue
        require(arg in ('-F', '-o') and i < len(tokens), 4, 'UNSUPPORTED_SSH_OPTION')
        value = _literal(tokens[i]); i += 1
        if arg == '-F':
            _config_path(value)
            configs.append(value)
        else:
            key, sep, val = value.partition('=')
            require(sep == '=', 4, 'UNSUPPORTED_SSH_OPTION')
            options.append(_option(key, val))
    require(sum(len(_sendenv(v)) for k, v in options if k == 'sendenv') <= _SENDENV_CLOSURE,
            4, 'SSH_CONFIG_LIMIT')
    require(len(configs) <= 1, 4, 'SSH_CONFIG_UNVERIFIED')
    return configs[0] if configs else None, tuple(options)


def _config_path(value, pattern=False):
    chars = r'[A-Za-z0-9_.+*?\[\]-]' if pattern else r'[A-Za-z0-9_.+-]'
    require(isinstance(value, str) and len(value) <= 4096 and value.startswith('/')
            and all(x not in ('', '.', '..') and re.fullmatch(chars + '+', x)
                    for x in value.split('/')[1:]), 4, 'SSH_CONFIG_UNVERIFIED')
    return Path(value)


def _passwd_ssh_dir():
    import pwd
    try:
        return _config_path(pwd.getpwuid(os.geteuid()).pw_dir) / '.ssh'
    except (KeyError, OSError, UnicodeError):
        raise Denied(4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED') from None


# Fixed, extensible build contracts, not an OS-version guess or a runtime
# allowlist supplied by Inventory. The signed-package evidence in #8
# 7140990021 identifies this archive and ELF. The same archive ships
# /etc/ssh/ssh_config and ssh(1)/ssh_config(5), which explicitly document
# the default per-user and system paths and first-set order. Unknown or
# rebuilt clients are unqualified until their own contract is established.
_IMPLICIT_BUILDS = {
    (1047584, 'af3b04ec5653755032fc18ad02445e4e51170e75d8bac4265647d423caa9a83e'):
        ('Debian openssh-client 1:10.0p1-7+deb13u4 amd64', '/etc/ssh'),
}


def _qualified_implicit_client(binary):
    # Only _fixed_ssh selects the product binary. A private native test may
    # exercise this exact same qualification on an approved local copy.
    events = []
    try:
        owner = 0 if binary == Path('/usr/bin/ssh') else os.geteuid()
        with _directory(binary.parent, events, owner=owner, managed_root=binary.parent) as fd:
            st = os.stat(binary.name, dir_fd=fd, follow_symlinks=False)
            _trusted_stat(st, owner=owner)
            require(0 < st.st_size <= 16 * 1024**2
                    and st.st_mode & 0o111 and not st.st_mode & 0o7000,
                    4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            with os.fdopen(os.open(binary.name, flags, dir_fd=fd), 'rb') as stream:
                before = _node_id(os.fstat(stream.fileno()), True)
                require(before == _node_id(st, True), 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
                raw = stream.read(st.st_size + 1)
                require(len(raw) == st.st_size and before == _node_id(os.fstat(stream.fileno()), True)
                        and before == _node_id(os.stat(binary.name, dir_fd=fd, follow_symlinks=False), True),
                        4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
            digest = hashlib.sha256(raw).hexdigest()
            build = _IMPLICIT_BUILDS.get((st.st_size, digest))
            if build is not None:
                return Path(build[1]), (build[0], digest, before, tuple(events))
            return _ol9_qualified_client(binary, raw, before, tuple(events))
    except (OSError, ValueError, Denied):
        raise Denied(4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED') from None



# OL9 stock installed-package contract: Oracle ELSA-2026-13381 (8.7p1)
# and ELSA-2026-19219 (9.9p1), Oracle OpenSSH client documentation,
# and OL9 RPM 4.16/SQLite. The existing trusted OS/admin and RPM DB are
# the local authority, not a fresh signature or remote attestation.
_OL9_SSH = Path('/usr/bin/ssh')
_OL9_RPM = Path('/usr/bin/rpm')
_OL9_OS_RELEASE = Path('/etc/os-release')
_OL9_OS_RELEASE_TARGET = Path('/usr/lib/os-release')
_OL9_RPM_DB = Path('/var/lib/rpm')
_OL9_RPM_RC = Path('/usr/lib/rpm/rpmrc')
_OL9_RPM_MACROS = Path('/usr/lib/rpm/macros')
_OL9_OWNER = 0
_OL9_DIGESTS = {'8': 'sha256', '9': 'sha384', '10': 'sha512'}
_OL9_QF = ('PQC_PACKAGE\t%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t'
           '%{VENDOR}\t%{SOURCERPM}\t%{FILEDIGESTALGO}\n'
           '[PQC_FILE\t%{FILENAMES}\t%{FILESIZES}\t%{FILEDIGESTS}\n]')
_RPM_PROOF = contextvars.ContextVar('_pqc_rpm_proof', default=None)


def _ol9_file(path, cap, executable=False, sssd_proxy=False):
    events = []
    with _directory(path.parent, events, owner=_OL9_OWNER, managed_root=path.parent) as fd:
        st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        _trusted_stat(st, owner=_OL9_OWNER)
        require(0 < st.st_size <= cap and not st.st_mode & 0o7000
                and (not executable or st.st_mode & 0o111), 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
        identity = _node_id(st, True)
        with os.fdopen(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=fd), 'rb') as stream:
            require(_node_id(os.fstat(stream.fileno()), True) == identity,
                    4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
            if sssd_proxy:
                require(stat.S_IMODE(st.st_mode) == 0o755, 4, 'SSSD_PROXY_UNVERIFIED')
                try:
                    os.getxattr(stream.fileno(), 'security.capability')
                except OSError as exc:
                    require(exc.errno == errno.ENODATA, 4, 'SSSD_PROXY_UNVERIFIED')
                else:
                    raise Denied(4, 'SSSD_PROXY_UNVERIFIED')
            raw = stream.read(st.st_size + 1)
            require(len(raw) == st.st_size and _node_id(os.fstat(stream.fileno()), True) == identity
                    and _node_id(os.stat(path.name, dir_fd=fd, follow_symlinks=False), True) == identity,
                    4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    return raw, (str(path), identity, tuple(events), hashlib.sha256(raw).hexdigest())


def _ol9_identity():
    # /etc/os-release takes precedence; admit only the stock link to
    # /usr/lib/os-release, not an arbitrary administrator/user pathname.
    path = _OL9_OS_RELEASE
    events = []
    with _directory(path.parent, events, owner=_OL9_OWNER, managed_root=path.parent) as fd:
        st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        source = _node_id(st, True)
        if stat.S_ISLNK(st.st_mode):
            link = os.readlink(path.name, dir_fd=fd)
            require(st.st_uid == _OL9_OWNER and st.st_nlink == 1
                    and link in ('../usr/lib/os-release', '/usr/lib/os-release'),
                    4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
            path = _OL9_OS_RELEASE_TARGET
        raw, proof = _ol9_file(path, 16384)
        require(_node_id(os.stat(_OL9_OS_RELEASE.name, dir_fd=fd, follow_symlinks=False), True) == source,
                4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    fields = {}
    for line in raw.decode('ascii').splitlines():
        key, sep, value = line.partition('=')
        if key not in ('ID', 'VERSION_ID'):
            continue
        require(sep and key not in fields, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        fields[key] = value
    require(fields.get('ID') == 'ol' and re.fullmatch(r'9(?:\.[0-9]+)?', fields.get('VERSION_ID', '')),
            4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    arch = os.uname().machine
    require(arch in ('x86_64', 'aarch64'), 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    return arch, (tuple(events), source, proof, tuple(sorted(fields.items())))


def _ol9_db_identity():
    # Only the fixed OL9 SQLite DB and its known sidecars; never enumerate
    # the package inventory or read DB contents directly. Absence is bound.
    events = []
    with _directory(_OL9_RPM_DB, events, owner=_OL9_OWNER, managed_root=_OL9_RPM_DB) as fd:
        entries = []
        ds = _node_id(os.fstat(fd), True)
        for name in ('rpmdb.sqlite', 'rpmdb.sqlite-wal', 'rpmdb.sqlite-shm', '.rpm.lock'):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                require(name != 'rpmdb.sqlite', 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
                entries.append((name, None)); continue
            _trusted_stat(st, owner=_OL9_OWNER)
            require(name != 'rpmdb.sqlite' or st.st_size > 0, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
            entries.append((name, _node_id(st, True)))
        require(_node_id(os.fstat(fd), True) == ds, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    return tuple(events), ds, tuple(entries)


def _ol9_metadata(out, raw, arch, *, sssd_proxy=False):
    # Exactly one owner package and one record for the fixed binary. The
    # array is from that one package only; other files are never opened.
    require(len(out) <= (131072 if sssd_proxy else 65536) and not re.search(rb'[\x00-\x08\x0b-\x1f\x7f]', out),
            4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    rows = out.decode('ascii').splitlines()
    require(2 <= len(rows) <= (1025 if sssd_proxy else 257), 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    header = rows[0].split('\t')
    require(len(header) == 9 and header[0] == 'PQC_PACKAGE', 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    name, epoch, version, release, package_arch, vendor, source, algo = header[1:]
    package = 'sssd-common' if sssd_proxy else 'openssh-clients'
    source_name = 'sssd' if sssd_proxy else 'openssh'
    version_ok = (re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){2}', version) if sssd_proxy
                  else version in ('8.7p1', '9.9p1'))
    require(name == package and (epoch == '(none)' or re.fullmatch(r'[0-9]{1,4}', epoch))
            and version_ok
            and re.fullmatch(r'[0-9][A-Za-z0-9.]*\.el9(?:_[0-9]+)?(?:\.[0-9]+)*', release)
            and package_arch == arch and vendor == 'Oracle America'
            and source == source_name + '-' + version + '-' + release + '.src.rpm'
            and algo in _OL9_DIGESTS, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    files = {}
    for line in rows[1:]:
        fields = line.split('\t')
        require(len(fields) == 4 and fields[0] == 'PQC_FILE' and fields[1].startswith('/')
                and fields[1] not in files, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
        files[fields[1]] = tuple(fields[2:])
    binary_path = _SSSD_PROXY_PATH if sssd_proxy else '/usr/bin/ssh'
    require(binary_path in files and (sssd_proxy or '/etc/ssh/ssh_config' in files),
            4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    size, digest = files[binary_path]
    actual = hashlib.new(_OL9_DIGESTS[algo], raw).hexdigest()
    require(size.isascii() and size.isdecimal() and len(size) <= 9 and int(size) == len(raw)
            and digest == actual, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    return tuple(header[1:]), (size, digest)


def _ol9_local_state():
    arch, os_proof = _ol9_identity()
    _, rpm_proof = _ol9_file(_OL9_RPM, 16 * 1024**2, executable=True)
    _, rc_proof = _ol9_file(_OL9_RPM_RC, 256 * 1024)
    _, macros_proof = _ol9_file(_OL9_RPM_MACROS, 256 * 1024)
    return arch, os_proof, rpm_proof, rc_proof, macros_proof, _ol9_db_identity()


def _ol9_rpm_query(local, *, sssd_proxy=False):
    # Fixed read-only owner query; no plugins, user macros or caller path.
    left = signal.getitimer(signal.ITIMER_REAL)[0]
    budget = min(5, left - 0.05) if left > 0 else 5
    require(budget > 0, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    argv = [str(_OL9_RPM), '--noplugins', '--rcfile', str(_OL9_RPM_RC),
            '--macros', str(_OL9_RPM_MACROS), '--dbpath', str(_OL9_RPM_DB),
            '--define', '_db_backend sqlite', '-qf', '--queryformat', _OL9_QF,
            _SSSD_PROXY_PATH if sssd_proxy else '/usr/bin/ssh']
    rc, out, err = _scope.bounded_command(argv, {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/'},
                                           timeout=budget, out_cap=131072 if sssd_proxy else 65536, err_cap=65536)
    require(rc == 0 and not err and _ol9_local_state() == local, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    return out


def _sssd_proxy_identity():
    # Recognition only; no proof/transport child, helper invocation or
    # SSSD cache, known_hosts, ticket or credential acquisition.
    try:
        raw, identity = _ol9_file(_SSSD_PROXY, 16 * 1024**2, executable=True, sssd_proxy=True)
        local = _ol9_local_state()
        out = _ol9_rpm_query(local, sssd_proxy=True)
        require(_ol9_file(_SSSD_PROXY, 16 * 1024**2, executable=True, sssd_proxy=True) == (raw, identity),
                4, 'SSSD_PROXY_UNVERIFIED')
        _ol9_metadata(out, raw, local[0], sssd_proxy=True)
    except (OSError, ValueError, Denied):
        raise Denied(4, 'SSSD_PROXY_UNVERIFIED') from None


def _ol9_qualified_client(binary, raw, before, events):
    require(binary == _OL9_SSH, 4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
    # Reuse only an exact state during one destination/jump proof. No TTL.
    local = _ol9_local_state()
    state = (before, events, hashlib.sha256(raw).hexdigest(), local)
    cache = _RPM_PROOF.get()
    if cache is not None and cache:
        require(cache[0] == state, 4, 'CONNECTION_CONTEXT_DRIFT')
        metadata = cache[1]
    else:
        out = _ol9_rpm_query(local)
        # Recheck the selected executable after metadata acquisition as well.
        current, identity = _ol9_file(binary, 16 * 1024**2, executable=True)
        require(current == raw and identity[1] == before and identity[2] == events,
                4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED')
        metadata = _ol9_metadata(out, raw, local[0])
        if cache is not None:
            cache.extend((state, metadata))
    return Path('/etc/ssh'), ('Oracle Linux 9 installed openssh-clients', metadata, state)

def _implicit_roots():
    try:
        system, binding = _qualified_implicit_client(_fixed_ssh((b'/usr/bin/ssh',)))
        return _passwd_ssh_dir(), system, binding
    except (OSError, ValueError, Denied):
        raise Denied(4, 'SSH_IMPLICIT_ROOT_UNQUALIFIED') from None


def _managed_config_roots():
    # No Inventory, CLI, environment or user-config path can designate an
    # OS-managed trust root. Tests exercise the same checks on isolated trees.
    return (Path('/etc/ssh'), Path('/etc/crypto-policies'), Path('/usr/share/crypto-policies')), 0


def _trusted_stat(s, directory=False, owner=None):
    sticky = owner is None and directory and s.st_uid == 0 and bool(s.st_mode & stat.S_ISVTX)
    owners = (0, os.geteuid()) if owner is None else (owner,)
    require(s.st_uid in owners and (not s.st_mode & 0o022 or sticky),
            4, 'SSH_CONFIG_UNVERIFIED')
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1,
            4, 'SSH_CONFIG_UNVERIFIED')


def _node_id(s, content=False):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid) + (
        (s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns) if content else ())


@contextlib.contextmanager
def _directory(path, events, absent=False, owner=None, managed_root=None):
    # Pin every traversed directory with no-follow directory descriptors.
    # Production system roots require root-owned, non-writable ancestors too.
    # The nonzero owner form is used solely with private synthetic roots.
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _trusted_stat(os.fstat(fd), True, owner=0 if owner == 0 else None)
        current = Path('/')
        for part in path.parts[1:]:
            current = current / part
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                require(absent, 4, 'SSH_CONFIG_UNVERIFIED')
                events.append(('missing-dir', str(path), _node_id(os.fstat(fd), True), part))
                yield None
                return
            os.close(fd); fd = child
            ds = os.fstat(fd)
            strict = owner if owner == 0 or (managed_root is not None and _is_under(current, managed_root)) else None
            _trusted_stat(ds, True, owner=strict)
            events.append(('directory', part, _node_id(ds)))
        yield fd
    finally:
        os.close(fd)


def _is_under(path, root):
    return path == root or root in path.parents


def _config_name(path):
    # Never treat key, known-host or arbitrary file names in an Include glob
    # as candidate configuration. Explicit -F remains an operator config path.
    name = path.name.lower()
    return name in ('config', 'ssh_config') or name.endswith(('.conf', '.config'))


class _ConfigClosure:
    def __init__(self, path, *, native_transport=False):
        self.path = path
        self.events, self.files, self.roots = [], {}, []
        self.proxy_options = []
        self.total = self.expansions = self.enumerated = self.links = self.sendenv = 0
        self.overlay = path is None or native_transport
        self.managed, self.managed_owner = _managed_config_roots()
        user = _passwd_ssh_dir()
        if path is None:
            if native_transport:
                # AC-TQ-R2 trusts the installed administrator-managed
                # configuration, not a particular vendor RPM/ELF proof.
                system = self.managed[0]
                self.events.append(('native-admin-roots', str(user), str(system)))
            else:
                user, system, binding = _implicit_roots()
                self.events.append(('implicit-client', binding, str(user), str(system)))
            roots = ((user / 'config', user, True), (system / 'ssh_config', system, True))
        else:
            p = _config_path(path)
            roots = ((p, user, False),)
            system = self.managed[0]
        self.allowed = {user, system, *self.managed}
        if path is not None:
            # An explicit private config directory is an additional trusted
            # absolute Include root; relative Include still uses passwd .ssh.
            parent = Path(path).parent
            if parent != Path('/'):
                with _directory(parent, self.events) as fd:
                    ds = os.fstat(fd)
                    if ds.st_uid == os.geteuid() and stat.S_IMODE(ds.st_mode) == 0o700:
                        self.allowed.add(parent)
        try:
            for p, relative, absent in roots:
                self.roots.append(self.visit(p, relative, (), 0, absent))
        except (OSError, UnicodeError, ValueError):
            raise Denied(4, 'SSH_CONFIG_UNVERIFIED') from None
        self.fingerprint = hashlib.sha256(repr((self.roots, self.events)).encode('utf-8')).hexdigest()

    def managed_root(self, path):
        return next((r for r in self.managed if _is_under(path, r)), None)

    def directory(self, path, absent=False):
        root = self.managed_root(path)
        return _directory(path, self.events, absent=absent,
                          owner=self.managed_owner if root is not None else None,
                          managed_root=root)

    def link_target(self, path, value):
        # Relative links may traverse pinned ancestors (leading ../ only).
        # Reject ambiguous a/../b, intermediate symlinks, unverified roots
        # and secret-name targets before opening a target file.
        require(isinstance(value, str) and len(value) <= 4096 and value,
                4, 'SSH_CONFIG_OS_LINK_UNQUALIFIED')
        if value.startswith('/'):
            target = _config_path(value)
        else:
            parts = value.split('/')
            parent = path.parent
            if parts[0] == '.':
                parts.pop(0)
            while parts and parts[0] == '..':
                require(parent != Path('/'), 4, 'SSH_CONFIG_OS_LINK_UNQUALIFIED')
                parent = parent.parent; parts.pop(0)
            require(parts and all(re.fullmatch(r'[A-Za-z0-9_.+-]+', x) and x not in ('.', '..') for x in parts),
                    4, 'SSH_CONFIG_OS_LINK_UNQUALIFIED')
            target = _config_path(str(parent.joinpath(*parts)))
        root = self.managed_root(target)
        # Distribution crypto-policy client backends commonly use a .txt
        # target; admit only the named OpenSSH client policy basename there.
        require(root is not None and root != target and
                ((_config_name(target) if root == self.managed[0] else
                  target.name in ('openssh.config', 'openssh.txt')))
                and not re.search(r'^(?:id_|known_hosts|authorized_keys)|\.(?:pem|key|p12|pfx)$', target.name, re.I),
                4, 'SSH_CONFIG_OS_LINK_UNQUALIFIED')
        return target

    def read(self, path, absent, links=()):
        root = self.managed_root(path)
        owner = self.managed_owner if root is not None else None
        with self.directory(path.parent, absent=absent) as fd:
            if fd is None:
                self.events.append(('absent', str(path)))
                return None
            try:
                st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                require(absent, 4, 'SSH_CONFIG_UNVERIFIED')
                self.events.append(('absent', str(path), _node_id(os.fstat(fd), True)))
                return None
            if stat.S_ISLNK(st.st_mode):
                require(root is not None, 4, 'SSH_CONFIG_UNVERIFIED')
                require((root == self.managed[0] and _config_name(path) or
                         root in self.managed[1:] and path.name in ('openssh.config', 'openssh.txt'))
                        and st.st_uid == owner and st.st_nlink == 1
                        and path not in links and len(links) < _CONFIG_DEPTH,
                        4, 'SSH_CONFIG_OS_LINK_UNQUALIFIED')
                self.links += 1
                require(self.links <= _CONFIG_EXPANSIONS, 4, 'SSH_CONFIG_LIMIT')
                parent = _node_id(os.fstat(fd), True)
                identity = _node_id(st, True)
                value = os.readlink(path.name, dir_fd=fd)
                target = self.link_target(path, value)
                self.events.append(('os-link', str(path), identity, parent, value, str(target)))
                raw = self.read(target, False, (*links, path))
                require(raw is not None and parent == _node_id(os.fstat(fd), True)
                        and identity == _node_id(os.stat(path.name, dir_fd=fd, follow_symlinks=False), True)
                        and value == os.readlink(path.name, dir_fd=fd), 4, 'CONNECTION_CONTEXT_DRIFT')
                return raw
            _trusted_stat(st, owner=owner)
            require(st.st_size <= _CONFIG_FILE, 4, 'SSH_CONFIG_LIMIT')
            f = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
            with os.fdopen(f, 'rb') as stream:
                before = os.fstat(stream.fileno()); _trusted_stat(before, owner=owner)
                require(_node_id(before, True) == _node_id(st, True), 4, 'CONNECTION_CONTEXT_DRIFT')
                require(before.st_size <= _CONFIG_FILE, 4, 'SSH_CONFIG_LIMIT')
                raw = stream.read(_CONFIG_FILE + 1)
                require(len(raw) <= _CONFIG_FILE and len(raw) == before.st_size
                        and _node_id(before, True) == _node_id(os.fstat(stream.fileno()), True)
                        and _node_id(before, True) == _node_id(os.stat(path.name, dir_fd=fd, follow_symlinks=False), True),
                        4, 'SSH_CONFIG_LIMIT_OR_DRIFT')
                self.events.append(('file', str(path), _node_id(before, True), hashlib.sha256(raw).hexdigest()))
                return raw

    def matches(self, value, relative):
        import fnmatch
        require(re.fullmatch(r'[A-Za-z0-9_./+*?\[\]~-]+', value) is not None,
                4, 'SSH_CONFIG_UNVERIFIED')
        require('..' not in value.split('/') and '.' not in value.split('/')
                and '//' not in value, 4, 'SSH_CONFIG_UNVERIFIED')
        if value.startswith('~/'):
            path = _passwd_ssh_dir().parent / value[2:]
        elif value.startswith('/'):
            path = Path(value)
        else:
            path = relative / value
        _config_path(str(path), pattern=True)
        bases = sorted((r for r in self.allowed if _is_under(path, r)), key=lambda r: -len(r.parts))
        require(bases and path != bases[0], 4, 'SSH_CONFIG_INCLUDE_UNVERIFIED')
        base = bases[0]; parts = path.relative_to(base).parts
        wildcard = any(re.search(r'[*?\[]', part) for part in parts)
        if wildcard:
            require((os.environ.get('LC_ALL') or os.environ.get('LC_COLLATE') or os.environ.get('LANG') or 'C')
                    in ('C', 'C.UTF-8', 'C.utf8', 'POSIX'), 4, 'SSH_CONFIG_GLOB_ORDER_UNVERIFIED')
        current = [base]
        for part in parts:
            if not re.search(r'[*?\[]', part):
                current = [x / part for x in current]
                continue
            found = []
            for parent in current:
                with self.directory(parent, absent=True) as fd:
                    if fd is None:
                        continue
                    before = _node_id(os.fstat(fd), True)
                    with os.scandir(fd) as it:
                        for item in it:
                            self.enumerated += 1
                            require(self.enumerated <= _CONFIG_ENUM, 4, 'SSH_CONFIG_LIMIT')
                            if (not item.name.startswith('.') or part.startswith('.')) and fnmatch.fnmatchcase(item.name, part):
                                _config_path(str(parent / item.name)); found.append(parent / item.name)
                    require(before == _node_id(os.fstat(fd), True), 4, 'CONNECTION_CONTEXT_DRIFT')
                    self.events.append(('glob-dir', str(parent), before))
            current = found
        current.sort(key=lambda p: os.fsencode(str(p)))
        require(len(current) <= _CONFIG_FILES and all(_config_name(p) for p in current), 4, 'SSH_CONFIG_INCLUDE_UNVERIFIED')
        self.events.append(('include', value, str(relative), tuple(map(str, current))))
        return current, wildcard

    def visit(self, path, relative, chain, depth, absent=False):
        require(depth <= _CONFIG_DEPTH and path not in chain, 4, 'SSH_CONFIG_LIMIT_OR_CYCLE')
        # Explicit root is operator-selected configuration, not a key or
        # known-host input. Included files have the closed config-name gate.
        require(not re.search(r'^(?:id_|known_hosts|authorized_keys)|\.(?:pem|key|p12|pfx)$', path.name, re.I),
                4, 'SSH_CONFIG_INCLUDE_UNVERIFIED')
        raw = self.read(path, absent)
        if raw is None:
            return None
        self.expansions += 1; self.total += len(raw)
        require(self.expansions <= _CONFIG_EXPANSIONS and self.total <= _CONFIG_TOTAL
                and len(self.files) < _CONFIG_FILES, 4, 'SSH_CONFIG_LIMIT')
        require(not re.search(rb'[\x00-\x08\x0b-\x1f\x7f]', raw), 4, 'SSH_CONFIG_UNVERIFIED')
        parts = []
        for line in raw.decode('ascii').splitlines(keepends=True):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                parts.append(line.encode('ascii')); continue
            # Closed syntax, not a shell interpreter. Native parser owns
            # effective options; retain ordered parts for the independent
            # ProxyJump-only first-set evidence below.
            fields = stripped.split(); key = fields[0].lower(); values = fields[1:]
            if key == 'host':
                require(values and all(re.fullmatch(r'!?[A-Za-z0-9_.?*-]+', x) for x in values),
                        4, 'SSH_CONFIG_UNVERIFIED')
            elif key == 'match':
                require([v.lower() for v in values] == ['final', 'all'], 4, 'SSH_CONFIG_UNVERIFIED')
            elif key == 'include':
                require(values, 4, 'SSH_CONFIG_UNVERIFIED')
                children = []
                for value in values:
                    matches, wildcard = self.matches(value, relative)
                    children.extend(self.visit(p, relative, (*chain, path), depth + 1, wildcard) for p in matches)
                parts.append(('include', tuple(children))); continue
            elif key == 'proxycommand':
                self.proxy_options.append(_option(key, ' '.join(values)))
            elif key == 'sendenv':
                _, value = _option(key, ' '.join(values))
                self.sendenv += len(_sendenv(value))
                require(self.sendenv <= _SENDENV_CLOSURE, 4, 'SSH_CONFIG_LIMIT')
            else:
                require(len(values) == 1, 4, 'SSH_CONFIG_UNVERIFIED')
                k,v = _option(key, values[0])
                if k == 'proxyjump':
                    self.proxy_options.append((k, v))
                if k in _MUX and v.lower() not in {'controlmaster': ('no',), 'controlpersist': ('no','0'), 'controlpath': ('none',)}[k]:
                    self.overlay = True
            parts.append(line.encode('ascii'))
        node = (str(path), str(relative))
        if node in self.files:
            require(self.files[node] == parts, 4, 'CONNECTION_CONTEXT_DRIFT')
        self.files[node] = parts
        return node


def _config_closure(path, *, native_transport=False):
    try:
        return _ConfigClosure(path, native_transport=True) if native_transport else _ConfigClosure(path)
    except (OSError, UnicodeError, ValueError):
        raise Denied(4, 'SSH_CONFIG_UNVERIFIED') from None


def _config(path):
    return _config_closure(path).fingerprint


# Immutable view of the already admitted graph. Include edges retain every
# occurrence (including repeated references to one file); no source is reopened
# by the selection helper. This is not an alternate SSH configuration parser.
_ProxySource = namedtuple('_ProxySource', 'roots files fingerprint')
_ProxySelection = namedtuple('_ProxySelection', 'status chain origin')


def _proxy_source(closure):
    return _ProxySource(tuple(closure.roots), tuple((node, tuple(parts))
                        for node, parts in closure.files.items()), closure.fingerprint)


def _selected_proxy_jump(source, options, destination):
    """Only the admitted ProxyJump first-set language; never inspect -G."""
    import fnmatch

    unproved = _ProxySelection('UNPROVED', (), ())
    if (type(source) is not _ProxySource or not isinstance(destination, str)
            or len(source.roots) not in (1, 2)):
        return unproved

    def selected(key, value, origin):
        # The original whole-closure gate admits only the all-none mixture.
        # ProxyCommand none also occupies the native proxy first-set slot;
        # do not falsely attribute that choice to a later ProxyJump none.
        if key == 'proxycommand':
            return _ProxySelection('PROVED_NONE', (), origin) if value == 'none' else unproved
        chain = _jump_sequence(value, destination)
        return _ProxySelection('SELECTED_CHAIN' if chain else 'PROVED_NONE', chain, origin)

    # The actual admitted argv wins over both configuration roots and passes.
    for i, (key, value) in enumerate(options):
        if key in ('proxyjump', 'proxycommand'):
            return selected(key, value, ('cli', i))

    files = dict(source.files)
    result = None
    want_final = False
    visited = total = 0

    def visit(node, active, suppressed, occurrence, final, host, depth):
        nonlocal result, want_final, visited, total
        if node is None or result is not None:
            return
        visited += 1
        if depth > _CONFIG_DEPTH or visited > _CONFIG_EXPANSIONS or node not in files:
            raise ValueError('unproved selection graph')
        for i, part in enumerate(files[node]):
            if result is not None:
                return
            if isinstance(part, bytes):
                total += len(part)
                if total > _CONFIG_TOTAL:
                    raise ValueError('unproved selection bound')
                fields = part.decode('ascii').split()
                if not fields or fields[0].startswith('#'):
                    continue
                key, values = fields[0].lower(), fields[1:]
                if key == 'host':
                    # Only ASCII literals, * and ? are admitted. In this
                    # restricted alphabet fnmatchcase has the same wildcard
                    # language as native match_pattern (no bracket classes).
                    # A matching negation vetoes every positive, not just the
                    # next token. Host matching is case-sensitive.
                    if not values or not all(re.fullmatch(r'!?[A-Za-z0-9_.?*-]+', v) for v in values):
                        raise ValueError('unproved Host grammar')
                    active = (not suppressed and any(fnmatch.fnmatchcase(host, v) for v in values
                              if not v.startswith('!')) and not any(fnmatch.fnmatchcase(host, v[1:])
                              for v in values if v.startswith('!')))
                elif key == 'match':
                    if [v.lower() for v in values] != ['final', 'all']:
                        raise ValueError('unproved Match grammar')
                    want_final = True
                    active = final and not suppressed
                elif key in ('proxyjump', 'proxycommand') and active:
                    if key == 'proxyjump' and len(values) != 1:
                        raise ValueError('unproved ProxyJump grammar')
                    _, value = _option(key, ' '.join(values))
                    result = selected(key, value, ('source', int(final), occurrence, i))
                # Every other directive was admitted by the original closure;
                # none can change Host/Match selection in its closed grammar.
            else:
                if type(part) is not tuple or len(part) != 2 or part[0] != 'include':
                    raise ValueError('unproved Include grammar')
                # Native Include inherits the current active flag, forbids a
                # match anywhere below an inactive caller, and restores the
                # caller flag after EACH child. Do not flatten or deduplicate.
                for j, child in enumerate(part[1]):
                    visit(child, active, suppressed or not active, (*occurrence, i, j),
                          final, host, depth + 1)

    try:
        for final in (False, True):
            if final and (result is not None or not want_final):
                break
            visited = total = 0
            # With canonicalization disabled and no HostName directive, the
            # final pass uses the native lowercased hostname. First-set values
            # remain set. Explicit root or user then system start active.
            for root_index, node in enumerate(source.roots):
                visit(node, True, False, (root_index,), final,
                      destination.lower() if final else destination, 0)
            if result is not None:
                return result
        return _ProxySelection('PROVED_NONE', (), ('no-applicable', 2 if want_final else 1))
    except (KeyError, TypeError, ValueError, UnicodeError):
        return unproved


def _require_proxy_selection(source, options, destination):
    proof = _selected_proxy_jump(source, options, destination)
    require(proof.status in ('SELECTED_CHAIN', 'PROVED_NONE'), 4, 'SSH_CONFIG_UNVERIFIED')
    return proof


def _transport_proxy_gate(closure, options, destination=None):
    # All admitted sources, including unselected blocks, are checked.
    # Never infer hop or selection authority from SSSD metadata.
    declared = (*closure.proxy_options, *options)
    commands = {v for k, v in declared if k == 'proxycommand'}
    jumps = [v for k, v in declared if k == 'proxyjump']
    # Preserve the whole-closure unsafe gate, even for unselected directives.
    # CLI cycles are rejected before native parsing, including ignored options.
    for k, v in options:
        if k == 'proxyjump':
            _jump_sequence(v, destination)
    require(len(commands) <= 1 and not (commands and jumps and
            (commands != {'none'} or any(v.lower() != 'none' for v in jumps))),
            4, 'SSH_PROXY_CONFLICT')
    if _SSSD_PROXY_SHAPE in commands:
        _sssd_proxy_identity()
        require(_config(closure.path) == closure.fingerprint, 4, 'CONNECTION_CONTEXT_DRIFT')
        # Metadata-qualified shape is recognized, NOT transport-qualified.
        raise Denied(4, 'SSSD_PROXY_UNQUALIFIED')
    if destination is not None:
        source = _proxy_source(closure)
        selected = _require_proxy_selection(source, options, destination)
        if selected.chain:
            # The first jump has no generated CLI prefix. Its independently
            # selected source MUST prove no further jump, before any -G.
            first = _require_proxy_selection(source, (), selected.chain[0][1])
            require(first.status == 'PROVED_NONE', 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')


# Controller-lifetime deny-only state. The actual native Linux workers
# inherit one shared byte before the first fork; there is no reset on a new
# Context, ledger, session or wave. No result/diagnostic can clear it.
_SNAPSHOT_POISONED = False
_SNAPSHOT_LATCH = None
_REMOTE_POISONED = False
_REMOTE_LATCH = None
_FINAL_BINDING = contextvars.ContextVar('_pqc_final_snapshot_binding', default=None)


def _snapshot_poisoned():
    global _SNAPSHOT_POISONED
    if _SNAPSHOT_LATCH is not None:
        try:
            if _SNAPSHOT_LATCH.value != 0:
                _SNAPSHOT_POISONED = True
        except Exception:
            # An unreadable deny indication is not permission to continue.
            _SNAPSHOT_POISONED = True
    return _SNAPSHOT_POISONED


def _prepare_snapshot_latch():
    global _SNAPSHOT_LATCH, _SNAPSHOT_POISONED
    require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
    if _SNAPSHOT_LATCH is None:
        try:
            from multiprocessing import get_context
            # On the existing trusted Linux fork boundary, a byte store has
            # no read-modify-write or lock ownership. All writers only set 1.
            # A killed worker cannot strand the controller on a latch lock.
            _SNAPSHOT_LATCH = get_context('fork').RawValue('B', 0)
        except Exception:
            _SNAPSHOT_POISONED = True
            raise Denied(4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED') from None
    require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')


def _latch_snapshot_cleanup():
    global _SNAPSHOT_POISONED
    # Preserve the fault in the inherited mapping BEFORE unwinding to the
    # Ansible executor or attempting a result send. Only trusted cleanup
    # code writes this fixed deny indication; it carries no host/raw data.
    if _SNAPSHOT_LATCH is not None:
        _SNAPSHOT_LATCH.value = 1
    _SNAPSHOT_POISONED = True


def _remote_poisoned():
    global _REMOTE_POISONED
    if _REMOTE_LATCH is not None:
        try:
            if _REMOTE_LATCH.value != 0:
                _REMOTE_POISONED = True
        except Exception:
            _REMOTE_POISONED = True
    return _REMOTE_POISONED


def _require_remote_clean():
    require(not _remote_poisoned(), 3, 'REMOTE_CLEANUP_UNCONFIRMED')


def _prepare_remote_latch():
    global _REMOTE_LATCH
    _require_remote_clean()
    if _REMOTE_LATCH is None:
        try:
            from multiprocessing import get_context
            _REMOTE_LATCH = get_context('fork').RawValue('B', 0)
        except Exception:
            _latch_remote_cleanup()
            raise Denied(3, 'REMOTE_CLEANUP_UNCONFIRMED') from None
    _require_remote_clean()


def _latch_remote_cleanup():
    global _REMOTE_POISONED
    _REMOTE_POISONED = True
    if _REMOTE_LATCH is not None:
        _REMOTE_LATCH.value = 1


def _snapshot_ledger_stop(ledger):
    # Both latches only deny, but preserve their distinct terminal reasons.
    if _remote_poisoned():
        ledger.fail('REMOTE_CLEANUP_UNCONFIRMED')
        return True
    if _snapshot_poisoned():
        ledger.fail('INVALID_NATIVE_RESULT')
        return True
    return False


class _SnapshotPath(str):
    """Pinned private closure, valid only inside its owning context."""
    def __new__(cls, path, fd, files, logical, proxy_source):
        obj = super().__new__(cls, str(path))
        obj.fd = fd
        obj.directory = path.parent
        obj.identity = _node_id(os.fstat(fd), True)
        obj.files = files
        obj.logical = logical
        obj.proxy_source = proxy_source
        obj.active = True
        return obj

    def check(self):
        require(self.active and not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_UNAVAILABLE')
        try:
            require(_node_id(self.directory.lstat(), True) == self.identity
                    == _node_id(os.fstat(self.fd), True)
                    and set(os.listdir(self.fd)) == set(self.files),
                    4, 'SSH_CONFIG_SNAPSHOT_DRIFT')
            for name, (identity, raw) in self.files.items():
                before = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
                require(_node_id(before, True) == identity, 4, 'SSH_CONFIG_SNAPSHOT_DRIFT')
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=self.fd), 'rb') as stream:
                    require(_node_id(os.fstat(stream.fileno()), True) == identity
                            and stream.read(len(raw) + 1) == raw
                            and _node_id(os.fstat(stream.fileno()), True) == identity
                            and _node_id(os.stat(name, dir_fd=self.fd, follow_symlinks=False), True) == identity,
                            4, 'SSH_CONFIG_SNAPSHOT_DRIFT')
            require(_node_id(self.directory.lstat(), True) == self.identity
                    == _node_id(os.fstat(self.fd), True), 4, 'SSH_CONFIG_SNAPSHOT_DRIFT')
        except (OSError, ValueError):
            raise Denied(4, 'SSH_CONFIG_SNAPSHOT_DRIFT') from None


@contextlib.contextmanager
def _validated_snapshot(path, fingerprint, *, native_transport=False):
    require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
    closure = (_config_closure(path, native_transport=True) if native_transport
               else _config_closure(path))
    profile_config = _NATIVE_SCAN_CONFIG if native_transport else _SCAN_PROFILE_CONFIG
    require(closure.fingerprint == fingerprint, 4, 'CONNECTION_CONTEXT_DRIFT')
    try:
        temporary = tempfile.TemporaryDirectory(prefix='pqc-ssh-', dir='/tmp')
    except OSError:
        raise Denied(4, 'SSH_CONFIG_SNAPSHOT_ERROR') from None
    fd = None
    directory = Path(temporary.name)
    original_dir = None
    snapshot_binding = None
    try:
        try:
            ds = directory.lstat()
            original_dir = _node_id(ds)
            require(directory.resolve(strict=True) == directory and stat.S_ISDIR(ds.st_mode)
                    and stat.S_IMODE(ds.st_mode) == 0o700 and ds.st_uid == os.geteuid(),
                    4, 'SSH_CONFIG_SNAPSHOT_ERROR')
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            require(_node_id(os.fstat(fd)) == original_dir, 4, 'SSH_CONFIG_SNAPSHOT_ERROR')
            snapshot = directory / 'config'
            names = {node: directory / ('source-%02d.conf' % i) for i, node in enumerate(closure.files)}
            if not closure.overlay and len(closure.roots) == 1 and closure.roots[0] is not None:
                names[closure.roots[0]] = snapshot
            files, logical = {}, []
            def write(p, raw, plan):
                flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(p.name, flags, 0o600, dir_fd=fd), 'w+b') as f:
                    fs = os.fstat(f.fileno())
                    require(stat.S_ISREG(fs.st_mode) and stat.S_IMODE(fs.st_mode) == 0o600
                            and fs.st_uid == os.geteuid() and fs.st_nlink == 1, 4, 'SSH_CONFIG_SNAPSHOT_ERROR')
                    require(f.write(raw) == len(raw), 4, 'SSH_CONFIG_SNAPSHOT_ERROR')
                    f.flush(); f.seek(0); require(f.read(len(raw)+1) == raw, 4, 'SSH_CONFIG_SNAPSHOT_ERROR')
                    identity = _node_id(os.fstat(f.fileno()), True)
                    require(identity == _node_id(os.stat(p.name, dir_fd=fd, follow_symlinks=False), True),
                            4, 'SSH_CONFIG_SNAPSHOT_ERROR')
                    files[p.name] = (identity, raw)
                    logical.append((p.name, plan))
            for node, parts in closure.files.items():
                data, plan = [], []
                for part in parts:
                    if isinstance(part, bytes):
                        data.append(part); plan.append(part)
                    else:
                        children = [names[x] for x in part[1] if x is not None]
                        data.append(b'Include ' + (b' '.join(os.fsencode(x) for x in children)
                                    if children else os.fsencode(directory/'empty-*')) + b'\n')
                        plan.append(('include', tuple(x.name for x in children)))
                if names[node] == snapshot:
                    data.insert(0, profile_config)
                    plan.insert(0, profile_config)
                write(names[node], b''.join(data), tuple(plan))
            if snapshot not in names.values():
                roots = [names[x] for x in closure.roots if x is not None]
                write(snapshot, profile_config + b''.join(b'Include ' + os.fsencode(p) + b'\n' for p in roots),
                      (profile_config, ('roots', tuple(p.name for p in roots))))
            snapshot_binding = _SnapshotPath(snapshot, fd, files,
                hashlib.sha256(repr((fingerprint, logical)).encode('ascii')).hexdigest(),
                _proxy_source(closure))
            snapshot_binding.check()
        except (OSError, ValueError):
            raise Denied(4, 'SSH_CONFIG_SNAPSHOT_ERROR') from None
        yield snapshot_binding
    finally:
        if snapshot_binding is not None:
            snapshot_binding.active = False
        try:
            # Do not recursively delete a substituted directory. TemporaryDirectory
            # owns a finalizer too; detach it on identity failure to prevent a retry.
            require(original_dir is not None and _node_id(directory.lstat()) == original_dir
                    and (fd is None or _node_id(os.fstat(fd)) == original_dir)
                    and shutil.rmtree.avoids_symlink_attacks, 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
            temporary.cleanup()
            try:
                directory.lstat()
            except FileNotFoundError:
                pass
            else:
                raise Denied(4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
        except BaseException:
            _latch_snapshot_cleanup()
            temporary._finalizer.detach()
            raise Denied(4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED') from None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException:
                    _latch_snapshot_cleanup()
                    raise Denied(4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED') from None


_MUX_OPTIONS = ('ssh_args', 'ssh_common_args', 'ssh_extra_args', 'control_path', 'control_path_dir')


def _native_raw(conn):
    raw = tuple(_scalar(conn.get_option(k)) for k in _MUX_OPTIONS)
    require(all(v is None or isinstance(v, str) for v in raw), 4, 'UNSUPPORTED_SSH_OPTION')
    try:
        tokens = [shlex.split(_literal(v or '')) for v in raw[:3]]
    except ValueError:
        raise Denied(4, 'UNSUPPORTED_SSH_OPTION') from None
    for raw_group, group in zip(raw[:3], tokens):
        _, options = _args(group)
        if any(k == 'proxycommand' for k, _ in options):
            require('\\' not in raw_group, 4, 'UNSUPPORTED_SSH_OPTION')
    path, _ = _args([x for group in tokens for x in group])
    for v in raw[3:]:
        if v:
            _mux_path(v, ansible=True)
    return raw, tokens, path


@contextlib.contextmanager
def _no_mux(conn):
    raw, groups, _ = _native_raw(conn)
    saved = {k: getattr(conn, k, None) for k in ('_persistent','control_path','control_path_dir')}
    try:
        for i, (k, tokens) in enumerate(zip(_MUX_OPTIONS[:3], groups)):
            normalized = list(_NO_MUX) if i == 0 else []
            j = 0
            while j < len(tokens):
                if tokens[j] == '-o' and tokens[j+1].partition('=')[0].lower() in _MUX:
                    j += 2
                else:
                    normalized.append(tokens[j]); j += 1
            conn.set_option(k, shlex.join(normalized))
        conn.set_option('control_path', None)
        yield
    finally:
        for k, v in zip(_MUX_OPTIONS, raw):
            conn.set_option(k, v)
        for k, v in saved.items():
            setattr(conn, k, v)


@contextlib.contextmanager
def _consume_builder(conn, expected_raw, end=None):
    original = conn._build_command
    def build(*args, **kwargs):
        def consume():
            require(_native_raw(conn)[0] == expected_raw, 4, 'CONNECTION_CONTEXT_DRIFT')
            with _no_mux(conn):
                return original(*args, **kwargs)
        if end is not None:
            with _deadline(end - time.monotonic()):
                return consume()
        return consume()
    conn._build_command = build
    try:
        yield
    finally:
        conn._build_command = original


def _native_argv(conn):
    require(conn.get_option('host_key_checking') is True and conn.become is None,
            4, 'HOST_KEY_CHECKING_REQUIRED')
    require(not any(conn.get_option(k) for k in ('password', 'private_key', 'private_key_passphrase',
                                                 'pkcs11_provider', 'reconnection_retries')),
            4, 'CONNECTION_POLICY_DENIED')
    binary = conn.get_option('ssh_executable')
    require(binary in ('ssh', '/usr/bin/ssh'), 4, 'UNSUPPORTED_SSH_EXECUTABLE')
    _, groups, path = _native_raw(conn)  # reject before builder side effects
    host = _address(conn.get_option('host') or conn._play_context.remote_addr)
    port = conn.get_option('port')
    if port is not None:
        _option('port', str(port))
    closure = _config_closure(path)
    _, options = _args([x for group in groups for x in group])
    _transport_proxy_gate(closure, options, host)
    fingerprint = closure.fingerprint
    conn.host = host
    with _no_mux(conn):
        argv = tuple(conn._build_command(binary, 'ssh', host, COMMAND))
    actual_path, actual_options = _args([x.decode('utf-8') for x in argv[1:-2]])
    require(actual_path == path and argv[-2:] == (host.encode(), COMMAND.encode()), 4, 'CONNECTION_POLICY_DENIED')
    _transport_proxy_gate(closure, actual_options, host)
    require([(k, v) for k, v in options if k in ('proxycommand', 'proxyjump')] ==
            [(k, v) for k, v in actual_options if k in ('proxycommand', 'proxyjump')],
            4, 'CONNECTION_CONTEXT_DRIFT')
    return argv, fingerprint


def _fixed_ssh(argv):
    binary = Path('/usr/bin/ssh')
    selected = shutil.which(os.fsdecode(argv[0]))
    require(binary.is_file() and os.access(binary, os.X_OK) and selected is not None
            and Path(selected).resolve() == binary.resolve(), 3, 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE')
    return binary


def _ssh_binary_identity(binary):
    # Pin the selected executable as well as the config closure. The existing
    # implicit-source path additionally qualifies its OS/RPM package identity.
    try:
        owner = 0 if binary == Path('/usr/bin/ssh') else os.geteuid()
        events = []
        with _directory(binary.parent, events, owner=owner, managed_root=binary.parent) as fd:
            st = os.stat(binary.name, dir_fd=fd, follow_symlinks=False)
            _trusted_stat(st, owner=owner)
            identity = _node_id(st, True)
            require(0 < st.st_size <= 16 * 1024**2 and st.st_mode & 0o111 and not st.st_mode & 0o7000,
                    4, 'CONNECTION_CONTEXT_DRIFT')
            with os.fdopen(os.open(binary.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                  dir_fd=fd), 'rb') as stream:
                require(_node_id(os.fstat(stream.fileno()), True) == identity, 4, 'CONNECTION_CONTEXT_DRIFT')
                raw = stream.read(st.st_size + 1)
                require(len(raw) == st.st_size and _node_id(os.fstat(stream.fileno()), True) == identity
                        and _node_id(os.stat(binary.name, dir_fd=fd, follow_symlinks=False), True) == identity,
                        4, 'CONNECTION_CONTEXT_DRIFT')
            return identity, hashlib.sha256(raw).hexdigest(), tuple(events)
    except (OSError, ValueError):
        raise Denied(4, 'CONNECTION_CONTEXT_DRIFT') from None


def _snapshot_argv(raw, snapshot):
    args = list(raw[1:-2])
    if b'-F' in args:
        args[args.index(b'-F') + 1] = os.fsencode(snapshot)
    else:
        args = [b'-F', os.fsencode(snapshot), *args]
    return (b'/usr/bin/ssh', *map(os.fsencode, _SCAN_PROFILE_ARGS), *args, *raw[-2:])


# Comparison evidence is immutable and ordered first jump -> destination.
# It carries no usable pathname for a retired private snapshot. The live
# plan separately pins each exact argv to the actual SnapshotPath object.
_HopProjection = namedtuple('_HopProjection',
    'selected host user port prefix source binary logical proof profile gssapi dependencies argv selection')
_HopConsumption = namedtuple('_HopConsumption', 'snapshot args projection')


def _hop_argv(binding, chain, index):
    _, host, user, port = chain[index]
    args = [*_SCAN_PROFILE_ARGS, '-F', str(binding.snapshot)]
    if port:
        args += ['-o', 'Port=' + port]
    if user:
        args += ['-o', 'User=' + user]
    if index:
        args += ['-o', 'ProxyJump=' + ','.join(x[0] for x in chain[:index])]
    return tuple([*args, host])


def _logical_hop_args(args, snapshot):
    require(args.count('-F') == 1 and args[args.index('-F') + 1] == str(snapshot),
            4, 'BATCH_GUARD_DENIED')
    result = list(args)
    result[result.index('-F') + 1] = '<same-private-snapshot>'
    return tuple(result)


def _dependency_disposition(entries, gssapi, via_jump):
    # Raw directives are closed before -G. Also refuse unexpected effective
    # dependency mechanisms; absence of a default field is NOT proof that
    # a service, credential or IPC will be unused. No QUALIFIED state.
    optional_no = ('addkeystoagent', 'hostbasedauthentication', 'enablesshkeysign',
                   'gssapikeyexchange', 'gssapitrustdns', 'gssapirenewalforcesrekey',
                   'proxyusefdpass', 'forkafterauthentication', 'tunnel', 'gatewayports',
                   'streamlocalbindunlink', 'nohostauthenticationforlocalhost', 'verifyhostkeydns')
    denied = any(k in entries and entries[k] not in (['no'], ['false'], ['0']) for k in optional_no)
    for key, allowed in (('identityagent', ('none', 'SSH_AUTH_SOCK')),
                         ('pkcs11provider', ('none',)), ('securitykeyprovider', ('internal', 'none')),
                         ('knownhostscommand', ('none',)), ('remotecommand', ('none',)),
                         ('sessiontype', ('default',))):
        if key in entries and (len(entries[key]) != 1 or entries[key][0] not in allowed):
            denied = True
    result = (('fixed_client', 'UNQUALIFIED'), ('identity_source', 'UNQUALIFIED'),
              ('sssd_helper', 'NOT_APPLICABLE'),  # recognized SSSD is stopped before -G
              ('nss_sssd_nscd', 'UNQUALIFIED'),
              ('gssapi_kerberos', 'UNQUALIFIED' if gssapi else 'NOT_APPLICABLE'),
              ('local_authentication', 'UNQUALIFIED'), ('known_hosts', 'UNQUALIFIED'),
              ('service_cache', 'UNQUALIFIED'), ('ipc_internal_network', 'UNQUALIFIED'),
              ('proxyjump_child', 'UNQUALIFIED' if via_jump else 'NOT_APPLICABLE'),
              ('unexpected_dependency', 'DENIED' if denied else 'NOT_APPLICABLE'))
    require(all(state != 'DENIED' for _, state in result), 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
    return result


class _SnapshotBinding:
    """Ephemeral final argv and proof, never a public/serialized grant."""
    def __init__(self, argv, path, fingerprint, snapshot, binary):
        self.raw = tuple(argv)
        self.path, self.fingerprint, self.snapshot = path, fingerprint, snapshot
        self.binary, self.binary_identity = binary, _ssh_binary_identity(binary)
        self.argv = _snapshot_argv(self.raw, snapshot)
        self.evidence = None
        self._hop_plan = ()
        self.used = False
        self.hop_status = 'NOT_APPLICABLE'
        self._origin = (snapshot, self.raw, path, fingerprint, binary, self.binary_identity, self.argv,
                        snapshot.proxy_source)
        self._proved = None

    def check(self):
        require(self.snapshot is self._origin[0] and self._origin[1:-1] == (
            self.raw, self.path, self.fingerprint, self.binary, self.binary_identity, self.argv)
            and self.snapshot.proxy_source is self._origin[-1]
            and self.snapshot.proxy_source.fingerprint == self.fingerprint,
            4, 'BATCH_GUARD_DENIED')
        self.snapshot.check()
        require(_fixed_ssh(self.raw) == self.binary and _ssh_binary_identity(self.binary) == self.binary_identity
                and _config(self.path) == self.fingerprint, 4, 'CONNECTION_CONTEXT_DRIFT')
        require(self.argv == _snapshot_argv(self.raw, self.snapshot), 4, 'BATCH_GUARD_DENIED')
        self.snapshot.check()


@contextlib.contextmanager
def _proved_ssh(argv, fingerprint):
    require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
    _require_remote_clean()
    require(len(argv) >= 3 and argv[-1] == COMMAND.encode(), 4, 'CONNECTION_POLICY_DENIED')
    _address(argv[-2].decode('utf-8'))
    path, options = _args([x.decode('utf-8') for x in argv[1:-2]])
    token = _RPM_PROOF.set([])
    try:
        closure = _config_closure(path)
        require(closure.fingerprint == fingerprint, 4, 'CONNECTION_CONTEXT_DRIFT')
        _transport_proxy_gate(closure, options, os.fsdecode(argv[-2]))
        binary = _fixed_ssh(argv)
        with _validated_snapshot(path, fingerprint) as snapshot:
            binding = _SnapshotBinding(argv, path, fingerprint, snapshot, binary)
            binding.evidence = _effective_ssh_proof(binding, closure, options)
            binding._proved = (binding.evidence, binding.hop_status, binding._hop_plan)
            active = _FINAL_BINDING.set(binding)
            try:
                yield binding
            finally:
                _FINAL_BINDING.reset(active)
    finally:
        _RPM_PROOF.reset(token)


def _effective_ssh(argv, fingerprint):
    # Only comparison evidence survives cleanup, never the final argv/binding.
    with _proved_ssh(argv, fingerprint) as binding:
        return binding.evidence


def _terminal_snapshot_witness(binding, expected):
    # This is the only final synthetic consumer. No original _run and no
    # transport callback. A comparison proof is not a reusable grant.
    require(type(binding) is _SnapshotBinding and binding is _FINAL_BINDING.get()
            and not binding.used and binding.evidence == expected
            and binding._proved == (binding.evidence, binding.hop_status, binding._hop_plan),
            4, 'BATCH_GUARD_DENIED')
    binding.check()
    _check_hop_plan(binding, binding.evidence, binding._hop_plan)
    binding.used = True


def _selection_for_argv(binding, args):
    path, options = _args(args[:-1])
    require(path == str(binding.snapshot), 4, 'BATCH_GUARD_DENIED')
    return _require_proxy_selection(binding.snapshot.proxy_source, options, args[-1])


def _check_hop_plan(binding, evidence, plan):
    require(type(evidence) is tuple and 0 < len(evidence) <= _CONFIG_FILES + 1
            and type(plan) is tuple and len(plan) == len(evidence)
            and all(type(h) is _HopProjection for h in evidence), 4, 'BATCH_GUARD_DENIED')
    dest = os.fsdecode(binding.raw[-2])
    destination_args = tuple(os.fsdecode(x) for x in binding.argv[1:-1])
    # The source selection, not the accepted effective prefix, is authority.
    chain = _selection_for_argv(binding, destination_args).chain
    require(len(evidence) == len(chain) + 1, 4, 'BATCH_GUARD_DENIED')
    for i, (h, consumer) in enumerate(zip(evidence, plan)):
        args = (_hop_argv(binding, chain, i) if i < len(chain) else
                destination_args)
        selected = chain[i][0] if i < len(chain) else dest
        selection = _selection_for_argv(binding, args)
        require(type(consumer) is _HopConsumption and consumer.snapshot is binding.snapshot
                and consumer.args == args and consumer.projection == h
                and h.selected == selected and h.host == args[-1]
                and h.prefix == tuple(x[0] for x in chain[:i])
                and selection.chain == chain[:i] and h.selection == selection
                and h.source == (binding.raw, binding.fingerprint)
                and h.binary == (str(binding.binary), binding.binary_identity)
                and h.logical == binding.snapshot.logical and h.profile == _SCAN_PROFILE
                and h.argv == _logical_hop_args(args, binding.snapshot)
                and all(state in ('NOT_APPLICABLE', 'UNQUALIFIED') for _, state in h.dependencies),
                4, 'BATCH_GUARD_DENIED')
    binding.snapshot.check()


def _effective_ssh_proof(binding, closure, options):
    path, fingerprint, binary = binding.path, binding.fingerprint, binding.binary
    snapshot = binding.snapshot
    require(closure.path == path and closure.fingerprint == fingerprint
            and _proxy_source(closure) == snapshot.proxy_source
            and _args([os.fsdecode(x) for x in binding.raw[1:-2]]) == (path, options),
            4, 'CONNECTION_CONTEXT_DRIFT')
    # -G evaluates only the validated private closure, never a live transport.
    def dump(args, selection):
        binding.check()
        left = signal.getitimer(signal.ITIMER_REAL)[0]
        budget = min(5, left) if left > 0 else 5
        rc, out, _ = _scope.bounded_command([str(binary), '-G', *args],
                                             {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'},
                                             timeout=budget, out_cap=65536, err_cap=65536)
        require(rc == 0, 3, 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE')
        entries = {}
        for line in out.decode('utf-8').splitlines():
            key, sep, val = line.partition(' ')
            require(sep and key and val, 3, 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE')
            entries.setdefault(key, []).append(val)
        jumps = entries.get('proxyjump', [])
        require(len(jumps) <= 1, 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        if jumps:
            _option('proxyjump', jumps[0])
            require(_jump_sequence(jumps[0], args[-1]) == selection.chain,
                    4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        else:
            # Native -G may omit none. Missing is not proof of none.
            require(selection.status == 'PROVED_NONE', 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        def one(key, allowed):
            require(len(entries.get(key, [])) == 1 and entries[key][0] in allowed,
                    4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        one('hostname', [args[-1]])
        if 'host' in entries:
            one('host', [args[-1]])
        selected, declared = _args(args[:-1])
        require(selected == str(snapshot), 4, 'BATCH_GUARD_DENIED')
        first = {}
        for key, value in declared:
            first.setdefault(key, value)
        for key in ('user', 'port'):
            if key in first:
                one(key, [str(int(first[key])) if key == 'port' else first[key]])
        for key in ('user', 'port', 'connecttimeout'):
            require(len(entries.get(key, [])) == 1, 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
            _option(key, entries[key][0])
        _address(entries['hostname'][0])
        for key, value in _SCAN_PROFILE:
            k = key.lower()
            require(first.get(k) == value, 4, 'BATCH_GUARD_DENIED')
            if k == 'controlpath':
                # OpenSSH -G omits the explicit none pathname. The exact
                # forced first-set argv and root plus absent/none is the
                # existing no-mux contract, never a default-path fallback.
                require(entries.get(k, ['none']) == ['none'], 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
            else:
                one(k, ('yes', 'true') if value == 'yes' else
                    ('no', 'false', '0') if k == 'controlpersist' else ('no', 'false'))
        one('canonicalizehostname', ('no', 'false'))
        one('hashknownhosts', ('yes', 'no'))
        for pattern in entries.get('sendenv', []):
            require(pattern in _SENDENV_NAMES, 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        one('gssapiauthentication', ('yes', 'no', 'true', 'false'))
        for key in ('gssapiauthentication', 'hashknownhosts'):
            if key in first:
                require((entries[key][0] in ('yes', 'true')) == (first[key].lower() == 'yes'),
                        4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        for key in ('identityfile', 'userknownhostsfile', 'globalknownhostsfile'):
            records = entries.get(key, [])
            require(records and (key == 'identityfile' or len(records) == 1),
                    4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
            for record in records:
                for value in record.split():
                    try:
                        _option(key, value)
                    except Denied:
                        raise Denied(4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG') from None
        require(entries.get('proxycommand', ['none']) == ['none'],
                4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        if any(k == 'proxycommand' for k, _ in (*closure.proxy_options, *options)):
            require(entries.get('proxyjump', ['none']) == ['none'],
                    4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        require(not entries.get('localcommand') and not entries.get('remoteforward')
                and not entries.get('localforward') and not entries.get('dynamicforward'),
                4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        # Full effective output remains significant; the stable logical
        # render binds each generated Include to a specific closure node.
        binding.snapshot.check()
        return entries, hashlib.sha256(snapshot.logical.encode('ascii') + b'\0'
                                      + repr(binding.binary_identity).encode('ascii') + b'\0' + out).hexdigest()
    args = tuple(x.decode('utf-8') for x in binding.argv[1:-1])
    destination_selection = _selection_for_argv(binding, args)
    chain = destination_selection.chain
    # Close every actual proof argv against the same captured source BEFORE
    # the first native result. Never infer an allowed chain from that result.
    hop_inputs = []
    for i in range(len(chain)):
        ja = _hop_argv(binding, chain, i)
        selection = _selection_for_argv(binding, ja)
        require(selection.chain == chain[:i], 4, 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG')
        hop_inputs.append((ja, selection))
    effective, digest = dump(args, destination_selection)

    def project(selected, prefix, fields, proof, argv, selection):
        gssapi = fields['gssapiauthentication'][0] in ('yes', 'true')
        hop = _HopProjection(selected, fields['hostname'][0], fields['user'][0], int(fields['port'][0]),
            tuple(x[0] for x in prefix), (binding.raw, fingerprint),
            (str(binary), binding.binary_identity), snapshot.logical, proof, _SCAN_PROFILE, gssapi,
            _dependency_disposition(fields, gssapi, bool(chain)), _logical_hop_args(argv, snapshot), selection)
        return _HopConsumption(snapshot, argv, hop)

    # Native destination first, then reverse prefix proofs as in T2a. Keep
    # the resulting private consumption plan in actual connection order.
    consumers = [project(args[-1], chain, effective, digest, args, destination_selection)]
    for i in reversed(range(len(chain))):
        ja, selection = hop_inputs[i]
        j, proof = dump(ja, selection)
        consumers.append(project(chain[i][0], chain[:i], j, proof, ja, selection))
    plan = tuple(reversed(consumers))
    evidence = tuple(c.projection for c in plan)
    binding.check()
    _check_hop_plan(binding, evidence, plan)
    status = 'SSH_PROXYJUMP_CONSUMPTION_UNQUALIFIED' if chain else 'NOT_APPLICABLE'
    if binding._proved is None:
        binding._hop_plan, binding.hop_status = plan, status
    else:
        # Staged reproof never replaces the live proved plan or its authority.
        require(binding._proved == (binding.evidence, binding.hop_status, binding._hop_plan)
                and (evidence, status, plan) == binding._proved,
                4, 'CONNECTION_CONTEXT_DRIFT')
        _check_hop_plan(binding, binding.evidence, binding._hop_plan)
    return evidence


class _Context:
    """Private object graph, never a serialized plan or reusable public grant."""
    __slots__ = ('_loader', '_inventory', '_variables', '_source', '_source_id',
                 '_request', '_targets', '_flags', '_decisions', '_bound', '_proofs', '_batch_used', '_core_api')

    def __init__(self, source, request):
        self._initialize(source, request)

    def _initialize(self, source, request, *, native_transport=False):
        self._batch_used = False
        self._request = _request(request)
        self._source = _scope.inventory_source(source)
        with _quiet():
            self._loader, self._inventory, self._variables, self._source_id, self._core_api = (
                _native(self._source, native_transport=True) if native_transport else _native(self._source))
            self._targets, self._flags, self._decisions = _project(self._inventory, self._variables, self._request)
        self._bound = {}
        self._proofs = {}

    def _preflight(self):
        _check_core_context(self, native_transport=False)
        require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
        _require_remote_clean()
        self._bound, self._proofs = {}, {}
        with _quiet():
            require(_source_identity(self._source) == self._source_id, 4, 'CONNECTION_CONTEXT_DRIFT')
            bindings, proofs, candidates = {}, {}, {}
            # Validate the complete batch before starting any native proof.
            for name in self._targets:
                conn = _native_binding(self, name)
                argv, fingerprint = _native_argv(conn)
                candidates[name] = (argv, fingerprint, _native_raw(conn)[0])
                bindings[name] = conn
            # Even PATH resolution/selected binary identity must be checked
            # for the whole batch before the first native parser invocation.
            binaries = {name: (b, _ssh_binary_identity(b))
                        for name, (argv, _, _) in candidates.items() for b in (_fixed_ssh(argv),)}
            for name, (argv, fingerprint, raw) in candidates.items():
                b, identity = binaries[name]
                require(_fixed_ssh(argv) == b and _ssh_binary_identity(b) == identity,
                        4, 'CONNECTION_CONTEXT_DRIFT')
                proofs[name] = (argv, fingerprint, _effective_ssh(argv, fingerprint), raw)
                require(_ssh_binary_identity(b) == identity, 4, 'CONNECTION_CONTEXT_DRIFT')
            self._bound, self._proofs = bindings, proofs

    def _boundary(self, name):
        """S1 guarded native SSH argv boundary; deliberately no dispatch."""
        timer = signal.getitimer(signal.ITIMER_REAL)[0]
        with (contextlib.nullcontext() if timer > 0 else _deadline(_GUARD_SECONDS)), _quiet():
            require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
            _require_remote_clean()
            require(name in self._targets and self._bound.keys() == set(self._targets)
                    and self._proofs.keys() == set(self._targets), 4, 'BATCH_GUARD_DENIED')
            require(_source_identity(self._source) == self._source_id
                    and _project(self._inventory, self._variables, self._request)
                    == (self._targets, self._flags, self._decisions), 4, 'CONNECTION_CONTEXT_DRIFT')
            # Recheck the whole batch, then compare the actual consumed argv at
            # the native plugin's _run boundary. Never call its original _run.
            for target in self._targets:
                current = _native_binding(self, target)
                argv, fingerprint = _native_argv(current)
                expected = self._proofs[target]
                _fixed_ssh(argv)
                require((argv, fingerprint) == expected[:2] and _native_raw(current)[0] == expected[3],
                        4, 'CONNECTION_CONTEXT_DRIFT')
            conn = self._bound[name]
            expected = self._proofs[name]
            require(_native_raw(conn)[0] == expected[3] and _native_argv(conn) == expected[:2],
                    4, 'CONNECTION_CONTEXT_DRIFT')
            for target in self._targets:
                av, fp, proof, _ = self._proofs[target]
                require(_effective_ssh(av, fp) == proof, 4, 'CONNECTION_CONTEXT_DRIFT')
            original = conn._run
            native_builder = conn._build_command

            def guarded(argv, in_data, sudoable=True, checkrc=True):
                require(in_data is None and sudoable is False and conn.become is None
                        and tuple(argv) == expected[0], 4, 'BATCH_GUARD_DENIED')
                with _proved_ssh(tuple(argv), expected[1]) as binding:
                    require(_source_identity(self._source) == self._source_id
                            and _project(self._inventory, self._variables, self._request)
                            == (self._targets, self._flags, self._decisions)
                            and _native_raw(conn)[0] == expected[3], 4, 'CONNECTION_CONTEXT_DRIFT')
                    for target in self._targets:
                        current = _native_binding(self, target)
                        proof = self._proofs[target]
                        _fixed_ssh(proof[0])
                        require(_native_argv(current) == proof[:2] and _native_raw(current)[0] == proof[3],
                                4, 'CONNECTION_CONTEXT_DRIFT')
                    builder = conn._build_command
                    try:
                        conn._build_command = native_builder
                        require(_native_argv(conn) == expected[:2], 4, 'CONNECTION_CONTEXT_DRIFT')
                    finally:
                        conn._build_command = builder
                    _terminal_snapshot_witness(binding, expected[2])
                    return _stop_s1()

            try:
                conn._run = guarded
                with _consume_builder(conn, expected[3]):
                    return conn.exec_command(COMMAND, sudoable=False)
            finally:
                conn._run = original


class _NativePlatformContext(_Context):
    """Private first native slice, never selected by the public plan-only path."""
    __slots__ = ()

    def __init__(self, source, request):
        self._initialize(source, request, native_transport=True)


def _execute_native_platform(ctx):
    # Only this fixed internal context is eligible. No registry, arbitrary
    # task, callable, serialized grant, environment or public CLI switch.
    from tools import native_transport
    return native_transport._execute(ctx)


class _NativeCollectorContext(_Context):
    """Fixed A1 private context, never a public scope/adapter/source grant."""
    __slots__ = ()

    def __init__(self, source, request):
        self._initialize(source, request, native_transport=True)


def _execute_native_collectors(ctx):
    from tools import native_transport
    return native_transport._execute_collectors(ctx)


class _NativeCollectorA2Context(_Context):
    """Fixed private five-producer context; not a CLI mode or source grant."""
    __slots__ = ('_inventory_authority_id', '_inventory_authority_pin')

    def __init__(self, source, request, *, inventory_authority_id=None):
        from tools import evidence
        if inventory_authority_id is not None:
            try:
                evidence.REF.check(inventory_authority_id, '$identity.authority')
            except evidence.EvidenceError:
                raise Denied(2, 'INVALID_INVENTORY_AUTHORITY') from None
        self._inventory_authority_id = self._inventory_authority_pin = inventory_authority_id
        self._initialize(source, request, native_transport=True)

    def _identity_authority(self):
        require(type(self) is _NativeCollectorA2Context and
                self._inventory_authority_id == self._inventory_authority_pin and
                type(self._inventory_authority_id) is type(self._inventory_authority_pin),
                4, 'CONNECTION_CONTEXT_DRIFT')
        return self._inventory_authority_pin


def _execute_native_collectors_a2(ctx):
    from tools import native_transport
    return native_transport._execute_collectors_a2(ctx)


def _execute_native_collectors_b1(ctx):
    # Same exact A2 context and one scheduler invocation. No public source,
    # registry, arbitrary rules, callback or serialized lifecycle input.
    from tools import native_transport
    return native_transport._execute_collectors_b1(ctx)


def _stop_s1():
    raise Denied(2, 'LIVE_NOT_AVAILABLE')


# S2: capability-gated native queue execution; product transport remains closed.
import json
import signal
import sys

_GUARD_SECONDS = 30
_SSH_SECONDS = 15
_COMMAND_SECONDS = 30
_WORKER_GRACE = 2
_QUEUE_BYTES = 3500
_PLATFORM_WORKER = contextvars.ContextVar('_pqc_platform_worker', default=None)
_TRANSPORT_HOST = contextvars.ContextVar('_pqc_transport_host', default=None)
_ACTIVE_OPERATION = contextvars.ContextVar('_pqc_transport_operation', default=None)


def _platform_budget():
    return 3 * (_GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1) + _GUARD_SECONDS


def _openssl_budget():
    return 7 * (_GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1) + _GUARD_SECONDS


def _native_a1_openssl_budget(plan):
    # Only the frozen fixed plan from the A1 scheduler is used. Do not
    # restart a producer budget after its predecessor or after each stage.
    if not plan:
        return 0
    from tools import scan_collectors as bridge
    require(plan[0] == (bridge.PLATFORM, bridge._PLATFORM_STAGES)
            and len(plan) == 2 and plan[1][0] == bridge.OPENSSL
            and 0 < len(plan[1][1]) <= len(bridge._OPENSSL_STAGES), 4, 'UNSUPPORTED_PRODUCER')
    return min(_openssl_budget(), len(plan[1][1]) * (_GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1) + _GUARD_SECONDS)


def _native_a2_producer_budget(producer, stages):
    from tools import scan_collectors as bridge
    if producer == bridge.PLATFORM:
        require(stages == bridge._PLATFORM_STAGES, 4, 'UNSUPPORTED_PRODUCER')
        return _platform_budget()
    if producer == bridge.OPENSSL:
        return _native_a1_openssl_budget(((bridge.PLATFORM, bridge._PLATFORM_STAGES),
                                         (producer, stages)))
    if producer == bridge.POLICY:
        # The two show candidates are mutually exclusive at execution.
        require(stages == bridge._POLICY_STAGES, 4, 'UNSUPPORTED_PRODUCER')
        return _policy_budget()
    if producer == bridge.SSH:
        require(stages in (('config',), ('keys',), bridge._SSH_STAGES), 4, 'UNSUPPORTED_PRODUCER')
        return min(_ssh_budget(), 76 * len(stages) + _GUARD_SECONDS)
    require(producer == bridge.CERT and stages == bridge._CERT_STAGES, 4, 'UNSUPPORTED_PRODUCER')
    return _cert_budget()


def _policy_budget():
    return 2 * (_GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1) + _GUARD_SECONDS


def _ssh_budget():
    return 2 * (_GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1) + _GUARD_SECONDS


def _cert_budget():
    return _GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1 + _GUARD_SECONDS


_COLLECTORS = tuple(sorted(_scope.FLAGS))
_PASSIVE = frozenset(_COLLECTORS) - {'pqc_collect_tls_services'}
_VALID = frozenset(('COLLECTED', 'NOT_APPLICABLE', 'PARTIAL'))
_FULL = frozenset(('COLLECTED', 'NOT_APPLICABLE'))
# A requested, unavailable adapter is a gap, not a successful empty result.
_OUTCOMES = {
    'COLLECTED': frozenset(('COLLECTED',)),
    'NOT_APPLICABLE': frozenset(('NOT_APPLICABLE',)),
    'PARTIAL': frozenset(('INCOMPLETE_COLLECTION',)),
    'UNKNOWN': frozenset(('UNKNOWN_RESULT',)),
    'PERMISSION_DENIED': frozenset(('PERMISSION_DENIED',)),
    'ERROR': frozenset(('COMMAND_FAILED', 'COMMAND_TIMEOUT', 'COMMAND_OUTPUT_LIMIT',
                        'COMMAND_START_FAILED', 'COMMAND_IO_FAILED', 'RESIDUAL_PROCESS',
                        'REMOTE_CLEANUP_UNCONFIRMED', 'INVALID_ADAPTER_RESULT',
                        'PROCESS_CONTROL_UNAVAILABLE', 'INVALID_COMMAND_CONTRACT',
                        'INTERRUPTED', 'OUTCOME_UNKNOWN', 'CONNECTION_TIMEOUT')),
    'UNREACHABLE': frozenset(('CONNECTION_FAILED',)),
    'NOT_SCANNED': frozenset(('DISABLED', 'ADAPTER_NOT_AVAILABLE',
                              'NO_EXECUTABLE_COLLECTORS', 'NOT_DISPATCHED',
                              'GUARD_REJECTED', 'STOPPED', 'INTERRUPTED')),
}
_FATAL = frozenset(('REMOTE_CLEANUP_UNCONFIRMED', 'INVALID_ADAPTER_RESULT',
                    'PROCESS_CONTROL_UNAVAILABLE', 'INVALID_COMMAND_CONTRACT',
                    'GUARD_REJECTED', 'OUTCOME_UNKNOWN', 'INVALID_NATIVE_RESULT',
                    'CONTROLLER_TIMEOUT', 'CONTROLLER_CLEANUP_UNCONFIRMED', 'CONTROLLER_WORKER_FAILED', 'INTERRUPTED'))
_HOST_REASONS = frozenset(('COMPLETE', 'INCOMPLETE_COLLECTION', 'NO_VALID_RESULT',
                           'CONNECTION_FAILED', 'CONNECTION_TIMEOUT', 'NO_EXECUTABLE_COLLECTORS',
                           'NOT_DISPATCHED', 'STOPPED')) | _FATAL
_RUN_REASONS = frozenset(('COMPLETE', 'INCOMPLETE_COLLECTION', 'NO_VALID_RESULT',
                          'NO_EXECUTABLE_COLLECTORS')) | _FATAL


def _passive_adapters():
    # Deliberately empty until producer-specific integration and qualification.
    # No public parameter, environment, hostvar, plan or entry point selects a
    # callable. Only test code in an isolated trusted worker replaces this.
    return {}


def _restricted_connection(name):
    # No production transport, including a localhost fallback.
    raise Denied(2, 'LIVE_NOT_AVAILABLE')


class _LegacySyntheticConnection:
    """Explicit old offline witness seam, never a lifecycle receipt or grant.

    Only trusted in-process test fixtures replace the hard-deny function
    above with this exact type. A strict operation never falls back to it.
    """
    def __init__(self, witness):
        self.witness = witness

    def __call__(self, name):
        return self.witness(name)


def _outcome(flag, requested, state, reason, rc=None, ids=()):
    return {'collector_id': flag, 'requested': requested, 'state': state,
            'reason_code': reason, 'rc': rc, 'collection_ids': list(ids)}


def _valid_outcome(row, flag, requested):
    if (type(row) is not dict or row.keys() != {'collector_id', 'requested', 'state',
                                                'reason_code', 'rc', 'collection_ids'}
            or row['collector_id'] != flag or row['requested'] is not requested
            or type(row['state']) is not str or row['state'] not in _OUTCOMES
            or type(row['reason_code']) is not str or row['reason_code'] not in _OUTCOMES[row['state']]):
        return False
    rc, ids = row['rc'], row['collection_ids']
    if ((rc is not None and (type(rc) is not int or not -255 <= rc <= 255))
            or type(ids) is not list or len(ids) > 8
            or any(type(x) is not str or not re.fullmatch(r'c-[0-9a-f]{64}', x) for x in ids)
            or ids != sorted(set(ids))):
        return False
    state, reason = row['state'], row['reason_code']
    if not requested:
        return state == 'NOT_SCANNED' and reason == 'DISABLED' and rc is None and not ids
    if state == 'NOT_SCANNED':
        return reason != 'DISABLED' and rc is None and not ids
    if state == 'UNREACHABLE':
        return rc is None and not ids
    if state == 'COLLECTED':
        return rc == 0
    if state == 'NOT_APPLICABLE':
        return rc in (None, 0)
    if state == 'ERROR' and reason == 'COMMAND_FAILED':
        return rc is not None and rc != 0
    return True


def _host(name, attempted, collectors, special=None):
    requested = [r for r in collectors if r['requested']]
    usable = any(r['state'] in _VALID for r in requested)
    if not attempted:
        state, reason = 'NOT_ATTEMPTED', special or 'NO_EXECUTABLE_COLLECTORS'
    elif special == 'CONNECTION_FAILED':
        state, reason = 'UNREACHABLE', special
    elif special in _FATAL or special == 'CONNECTION_TIMEOUT':
        # An unconfirmed remote cleanup is ERROR, even if an earlier slot
        # acquired data. Retain those typed slot outcomes without claiming a
        # safely completed host.
        state, reason = 'ERROR', special
    elif requested and all(r['state'] in _FULL for r in requested):
        state, reason = 'COMPLETE', 'COMPLETE'
    elif usable:
        state, reason = 'PARTIAL', 'INCOMPLETE_COLLECTION'
    else:
        state, reason = 'ERROR', 'NO_VALID_RESULT'
    return {'target_id': name, 'host_state': state, 'attempted': attempted,
            'reason_code': reason, 'collectors': collectors}


def _blank(name, flags, reason, attempted=False):
    if attempted:
        rows = [_outcome(f, flags[f], 'ERROR', 'OUTCOME_UNKNOWN') if flags[f]
                else _outcome(f, False, 'NOT_SCANNED', 'DISABLED') for f in _COLLECTORS]
    else:
        gap = reason if reason in _OUTCOMES['NOT_SCANNED'] else 'STOPPED'
        rows = [_outcome(f, flags[f], 'NOT_SCANNED', gap if flags[f] else 'DISABLED')
                for f in _COLLECTORS]
    return _host(name, attempted, rows, reason)


def _valid_host(row, name, flags):
    if (type(row) is not dict or row.keys() != {'target_id', 'host_state', 'attempted',
                                                'reason_code', 'collectors'}
            or row['target_id'] != name or type(row['attempted']) is not bool
            or type(row['reason_code']) is not str or row['reason_code'] not in _HOST_REASONS
            or type(row['collectors']) is not list or len(row['collectors']) != len(_COLLECTORS)):
        return False
    rows = row['collectors']
    if not all(_valid_outcome(r, f, flags[f]) for r, f in zip(rows, _COLLECTORS)):
        return False
    ids = [i for r in rows for i in r['collection_ids']]
    if len(ids) > 16 or len(ids) != len(set(ids)):
        return False
    reason = row['reason_code']
    if not row['attempted']:
        return (reason in ('NO_EXECUTABLE_COLLECTORS', 'NOT_DISPATCHED', 'STOPPED', 'GUARD_REJECTED', 'INTERRUPTED')
                and all(r['state'] == 'NOT_SCANNED' for r in rows)
                and row == _host(name, False, rows, reason))
    if not any(flags.values()):
        return False
    if reason == 'CONNECTION_FAILED':
        if not all(r['state'] == 'UNREACHABLE' for r in rows if r['requested']):
            return False
    elif any(r['state'] == 'UNREACHABLE' for r in rows):
        return False
    fatal = [r['reason_code'] for r in rows if r['reason_code'] in _FATAL
             and r['state'] == 'ERROR']
    if fatal and reason not in _FATAL:
        return False
    special = reason if reason in _FATAL or reason in ('CONNECTION_FAILED', 'CONNECTION_TIMEOUT') else None
    return row == _host(name, True, rows, special)


def _run_state(rows, stopped=None):
    if rows and all(r['host_state'] == 'COMPLETE' for r in rows) and stopped is None:
        return 'COMPLETE', 'COMPLETE', 0
    # B05 derives run coverage from terminal host states, not individual
    # successful slots in a host whose safe termination remains unconfirmed.
    valid = any(r['host_state'] in ('COMPLETE', 'PARTIAL') for r in rows)
    state, rc = ('PARTIAL', 5) if valid else ('ERROR', 6)
    reason = stopped or ('INCOMPLETE_COLLECTION' if valid else 'NO_VALID_RESULT')
    if stopped is None and all(r['reason_code'] == 'NO_EXECUTABLE_COLLECTORS' for r in rows):
        reason = 'NO_EXECUTABLE_COLLECTORS'
    return state, reason, 7 if stopped == 'INTERRUPTED' else rc


def validate_terminal_manifest(manifest, rc):
    """Validate the closed B04/B05 terminal shape and recompute its summary.

    This checks the batch contract, not authenticity or the referenced
    Evidence document. Only a trusted in-process result is a native result.
    """
    require(type(manifest) is dict and manifest.keys() == {'batch_manifest_version', 'target_ids',
                'target_count', 'limits', 'profile', 'run_state', 'reason_code', 'hosts'}
            and type(manifest['batch_manifest_version']) is int and manifest['batch_manifest_version'] == 1,
            3, 'INVALID_TERMINAL_MANIFEST')
    targets, limits, rows = manifest['target_ids'], manifest['limits'], manifest['hosts']
    require(type(targets) is list and 1 <= len(targets) <= 10
            and all(type(n) is str and _scope.HOST.fullmatch(n) and n.lower() not in _scope.RESERVED
                    and not _scope.loopback(n) for n in targets) and targets == sorted(set(targets))
            and type(manifest['target_count']) is int and manifest['target_count'] == len(targets)
            and type(limits) is dict and limits.keys() == {'max_hosts', 'forks', 'serial', 'ssh_timeout_s', 'command_timeout_s'}
            and all(type(v) is int for v in limits.values())
            and len(targets) <= limits['max_hosts'] <= 10 and limits['forks'] in (1, 2)
            and limits['serial'] == 2 and limits['ssh_timeout_s'] == 15 and limits['command_timeout_s'] == 30
            and manifest['profile'] in ('baseline', 'extended')
            and type(rows) is list and len(rows) == len(targets)
            and type(rc) is int and rc in (0, 5, 6, 7), 3, 'INVALID_TERMINAL_MANIFEST')
    all_ids = set()
    for name, row in zip(targets, rows):
        require(type(row) is dict and type(row.get('collectors')) is list
                and len(row['collectors']) == len(_COLLECTORS)
                and all(type(c) is dict and type(c.get('requested')) is bool for c in row['collectors']),
                3, 'INVALID_TERMINAL_MANIFEST')
        flags = {f: c['requested'] for f, c in zip(_COLLECTORS, row['collectors'])}
        require(not flags['pqc_collect_tls_services'] and
                (manifest['profile'] == 'extended' or not flags['pqc_collect_nginx_certs'])
                and _valid_host(row, name, flags), 3, 'INVALID_TERMINAL_MANIFEST')
        ids = {i for c in row['collectors'] for i in c['collection_ids']}
        require(not all_ids & ids, 3, 'INVALID_TERMINAL_MANIFEST')
        all_ids.update(ids)
    reason = manifest['reason_code']
    require(type(reason) is str and reason in _RUN_REASONS, 3, 'INVALID_TERMINAL_MANIFEST')
    stopped = reason if reason in _FATAL else None
    require(stopped is not None or not any(r['reason_code'] in _FATAL or r['reason_code'] == 'STOPPED' for r in rows),
            3, 'INVALID_TERMINAL_MANIFEST')
    require((manifest['run_state'], reason, rc) == _run_state(rows, stopped), 3, 'INVALID_TERMINAL_MANIFEST')
    return None


def _manifest(ctx, rows, stopped=None):
    state, reason, rc = _run_state(rows, stopped)
    out = {'batch_manifest_version': 1, 'target_ids': list(ctx._targets), 'target_count': len(ctx._targets),
           'limits': {'max_hosts': ctx._request['max_hosts'], 'forks': ctx._request['forks'],
                      'serial': 2, 'ssh_timeout_s': 15, 'command_timeout_s': 30},
           'profile': ctx._request['profile'], 'run_state': state, 'reason_code': reason, 'hosts': rows}
    validate_terminal_manifest(out, rc)
    return rc, out


class _Ledger:
    """One terminal row per frozen target, never infer from a recap."""
    def __init__(self, ctx, registry):
        self.targets = ctx._targets
        self.flags = {n: dict(ctx._decisions[n]['requested_flags']) for n in self.targets}
        self.eligible = {n: tuple(f for f in _COLLECTORS if self.flags[n][f] and f in registry)
                         for n in self.targets}
        self.started = {}
        self.rows = {n: _blank(n, self.flags[n], 'NO_EXECUTABLE_COLLECTORS')
                     for n in self.targets if not self.eligible[n]}
        self.stop = None
        self.ids = set()
        self._accept_end = float('inf')

    def fail(self, reason):
        if (self.stop is None or reason == 'INTERRUPTED'
                or reason in ('CONTROLLER_CLEANUP_UNCONFIRMED', 'REMOTE_CLEANUP_UNCONFIRMED')
                and self.stop != 'INTERRUPTED'):
            self.stop = reason

    def start(self, name, task_uuid):
        require(name in self.eligible and self.eligible[name] and name not in self.started
                and name not in self.rows and self.stop is None, 3, 'INVALID_NATIVE_RESULT')
        self.started[name] = task_uuid

    def _accept_check(self, timed):
        # The two inherited deny bytes are monotone. A zero remote read
        # followed by a zero snapshot read proves both clear at the remote
        # read, not that they will remain clear. Check again AFTER the
        # provisional assignments; that successful read is the acceptance
        # point. An unreadable latch is a deny, never a reset.
        _snapshot_ledger_stop(self)
        pending = signal.sigpending()
        if pending & {signal.SIGINT, signal.SIGTERM}:
            self.fail('INTERRUPTED')
        if self.stop is not None:
            raise Denied(3, self.stop)
        if (time.monotonic() >= self._accept_end or signal.SIGALRM in pending
                or (timed and signal.getitimer(signal.ITIMER_REAL)[0] <= 0)):
            self.fail('CONTROLLER_TIMEOUT')
            raise Denied(3, 'CONTROLLER_TIMEOUT')

    def _accept_observation(self, changes, reason, *, timed=False):
        # Single Controller writer. All new values are prepared outside this
        # short signal-masked section. No I/O, callbacks or cross-fork locks
        # here; signals alone do not synchronize the shared deny bytes.
        previous = tuple((key, getattr(self, key)) for key, _ in changes)
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGALRM, signal.SIGINT, signal.SIGTERM))
        try:
            self._accept_check(timed)
            try:
                for key, value in changes:
                    setattr(self, key, value)
                # Nothing has been handed to the next drain, document or
                # Store. Discard ONLY this unaccepted observation on denial.
                self._accept_check(timed)
            except BaseException:
                for key, value in previous:
                    setattr(self, key, value)
                raise
            if reason in _FATAL:
                self.fail(reason)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def accept(self, message):
        require(type(message) is dict and message.keys() == {'target_id', 'task_uuid', 'row'}
                and type(message['target_id']) is str, 3, 'INVALID_NATIVE_RESULT')
        n = message['target_id']
        require(n in self.started and n not in self.rows and self.started[n] == message['task_uuid'],
                3, 'INVALID_NATIVE_RESULT')
        row = message['row']
        require(_valid_host(row, n, self.flags[n]) and row['attempted'], 3, 'INVALID_NATIVE_RESULT')
        # Unavailable slots cannot contribute success. A connection-level
        # failure is recorded for the requested host, not treated as evidence.
        require(all(c['collector_id'] in self.eligible[n] or c['state'] == 'NOT_SCANNED'
                    or row['reason_code'] in ('CONNECTION_FAILED', 'CONNECTION_TIMEOUT')
                    for c in row['collectors']), 3, 'INVALID_NATIVE_RESULT')
        ids = {i for c in row['collectors'] for i in c['collection_ids']}
        require(not self.ids & ids, 3, 'INVALID_NATIVE_RESULT')
        copied = copy.deepcopy(row)
        self._accept_observation((('ids', self.ids | ids), ('rows', {**self.rows, n: copied})),
                                 row['reason_code'])

    def worker_failed(self, name, reason):
        # Results are provisional until the native worker is joined. Preserve
        # known slot observations but do not promote an unsafe worker to COMPLETE.
        if name in self.rows and self.rows[name]['attempted']:
            old = self.rows[name]
            if old['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED' and reason != 'CONTROLLER_CLEANUP_UNCONFIRMED':
                reason = old['reason_code']
            # A connection failure is provisional until normal worker exit.
            # Do not retain UNREACHABLE slots when that receipt is missing.
            rows = [_outcome(c['collector_id'], True, 'ERROR', 'OUTCOME_UNKNOWN')
                    if c['state'] == 'UNREACHABLE' else c for c in old['collectors']]
            self.rows[name] = _host(name, True, rows, reason)
        elif name in self.started:
            self.rows[name] = _blank(name, self.flags[name], reason, True)
        self.fail(reason)

    def finish(self):
        result = []
        for n in self.targets:
            if n in self.rows:
                result.append(self.rows[n])
            elif n in self.started:
                result.append(_blank(n, self.flags[n], self.stop or 'OUTCOME_UNKNOWN', True))
            else:
                result.append(_blank(n, self.flags[n], 'INTERRUPTED' if self.stop == 'INTERRUPTED'
                                     else 'GUARD_REJECTED' if self.stop == 'GUARD_REJECTED' else 'STOPPED'))
        return result


class _Deadline(BaseException):
    pass


class _Cancelled(BaseException):
    pass


@contextlib.contextmanager
def _deadline(seconds, defer=None):
    # No nested/external timer or blocked alarm. The parent may defer an
    # exception only across the native fork-to-process-receipt critical section.
    require(seconds > 0 and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
            and signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, ())
            and signal.SIGALRM not in signal.sigpending(), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    expired = False
    def expire(signum, frame):
        nonlocal expired
        expired = True
        if defer is None or not defer():
            raise _Deadline()
    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
        if expired:
            raise _Deadline()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextlib.contextmanager
def _absolute_guard(end):
    # Sequential initial phases borrow one fixed budget, never a fresh timer
    # after a completed compatibility check. Check both sides of the alarm.
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise _Deadline()
    with _deadline(remaining):
        yield
    if time.monotonic() >= end:
        raise _Deadline()


class _PlatformLease:
    """Bounded private shared memory, one per staged native worker wave.

    Each active worker's deadline only decreases. Removing a confirmed worker
    from the minimum cannot extend a phase already begun. An unavailable
    lock/lease fails closed, including a worker killed in its tiny critical
    section. No external service, serialized plan or filesystem grant.
    """
    def __init__(self, targets, deadline):
        from multiprocessing import get_context
        self.slots = {n: 2 + 3*i for i, n in enumerate(targets)}
        self.data = get_context('fork').Array('d', [0.0, deadline] + [0.0] * (3*len(targets)))

    @contextlib.contextmanager
    def locked(self):
        lock = self.data.get_lock()
        if not lock.acquire(timeout=.05):
            raise Denied(3, 'PLATFORM_LEASE_UNAVAILABLE')
        try:
            yield self.data.get_obj()
        finally:
            lock.release()

    def _pin_phases(self, data):
        # Record reductions BEFORE any later peer removal. No phase can
        # recover time by observing the peer only after it has exited.
        earliest = min([data[1]] + [data[i] for i in self.slots.values() if data[i] > 0])
        for slot in self.slots.values():
            if data[slot + 1] in (2, 3):
                data[slot + 2] = min(data[slot + 2], earliest)

    def reserve(self, name, end):
        with self.locked() as data:
            require(not _snapshot_poisoned() and not _remote_poisoned() and not data[0]
                    and data[self.slots[name]] == 0 and data[self.slots[name]+1] == 0,
                    3, 'INVALID_NATIVE_RESULT')
            data[self.slots[name]] = min(end, data[1])
            self._pin_phases(data)

    def sync(self, wave):
        with self.locked() as data:
            if wave.ledger.stop is not None:
                data[0] = 1
            self._pin_phases(data)
            for name, end in wave.ends.items():
                slot = self.slots[name]
                if data[slot] > 0:
                    data[slot] = min(data[slot], end, wave.grace.get(name, end))
                else:
                    require(name in wave.confirmed, 3, 'INVALID_NATIVE_RESULT')
            self._pin_phases(data)
            for name in wave.confirmed:
                data[self.slots[name]] = 0

    def stop(self):
        with self.locked() as data:
            data[0] = 1

    def _limit(self, data, name):
        if data[0] or _snapshot_poisoned() or _remote_poisoned():
            raise _Cancelled()
        require(data[self.slots[name]] > 0, 3, 'PLATFORM_LEASE_UNAVAILABLE')
        return min([data[1]] + [data[i] for i in self.slots.values() if data[i] > 0])

    def limit(self, name):
        with self.locked() as data:
            return self._limit(data, name)

    def begin(self, name, horizon):
        with self.locked() as data:
            now = time.monotonic()
            end = min(horizon, self._limit(data, name))
            if end - now < _COMMAND_SECONDS + 1:
                raise _Deadline()
            slot = self.slots[name] + 1
            require(data[slot] == 0, 3, 'INVALID_NATIVE_RESULT')
            data[slot] = 1
            return now + _COMMAND_SECONDS + 1

    def clean(self, name):
        with self.locked() as data:
            data[self.slots[name] + 1] = 0

    def pending(self, name):
        try:
            with self.locked() as data:
                return data[self.slots[name] + 1] != 0
        except Denied:
            return True


    def arm(self, name, kind, horizon, allowance):
        # New strict pending: connection=2, command=3. Register before any
        # possible launch, not after a result or a driver's begin callback.
        with self.locked() as data:
            now = time.monotonic()
            end = min(horizon, self._limit(data, name))
            if kind == 2:
                end = min(end, now + allowance)
            if end <= now or (kind == 3 and end - now < _COMMAND_SECONDS + 1):
                raise _Deadline()
            slot = self.slots[name]
            require(kind in (2, 3) and data[slot + 1] == 0, 3, 'INVALID_NATIVE_RESULT')
            data[slot + 2] = end
            data[slot + 1] = kind
            return now, end

    def command_begin(self, name):
        with self.locked() as data:
            slot = self.slots[name]
            now = time.monotonic()
            end = min(data[slot + 2], self._limit(data, name))
            require(data[slot + 1] == 3, 3, 'INVALID_NATIVE_RESULT')
            if end - now < _COMMAND_SECONDS + 1:
                raise _Deadline()
            end = now + _COMMAND_SECONDS + 1
            data[slot + 2] = end
            return end

    def operation_end(self, name, kind):
        with self.locked() as data:
            slot = self.slots[name]
            require(data[slot + 1] == kind, 3, 'INVALID_NATIVE_RESULT')
            return min(data[slot + 2], self._limit(data, name))

    def operation_complete(self, name, kind):
        with self.locked() as data:
            slot = self.slots[name]
            require(data[slot + 1] == kind, 3, 'INVALID_NATIVE_RESULT')
            if time.monotonic() >= min(data[slot + 2], self._limit(data, name)):
                raise _Deadline()
            data[slot + 1] = 0
            data[slot + 2] = 0

    def expired_strict(self, name):
        try:
            with self.locked() as data:
                slot = self.slots[name]
                return data[slot + 1] in (2, 3) and time.monotonic() >= data[slot + 2]
        except Denied:
            return True

    def strict_pending(self, name):
        try:
            with self.locked() as data:
                return data[self.slots[name] + 1] in (2, 3)
        except Denied:
            return True


# Private trusted driver receipts. They are never put on the native queue,
# derived from target output alone, or accepted as public qualification.
_TransportCompletion = namedtuple('_TransportCompletion',
                                  'operation started clean result value')
_StageOperationCompletion = namedtuple('_StageOperationCompletion', 'operation completion')


class _TransportOperation:
    def __init__(self, host, kind, horizon, stage):
        host.check()
        require(_ACTIVE_OPERATION.get() is None, 3, 'INVALID_NATIVE_RESULT')
        self.host, self.kind, self.stage = host, kind, stage
        self.origin = (host.binding, host.plan, host.name, host.task_uuid, host.run_id, stage)
        self.started_at, self.end = host.lease.arm(host.name, kind, horizon, host.ssh_left)
        self.begun = kind == 2
        self.completed = False

    def check(self):
        self.host.check()
        origin = (self.host.binding, self.host.plan, self.host.name, self.host.task_uuid,
                  self.host.run_id, self.stage)
        require(not self.completed and _ACTIVE_OPERATION.get() is self
                and all(a is b for a, b in zip(self.origin, origin)),
                3, 'REMOTE_CLEANUP_UNCONFIRMED')

    def remaining(self):
        self.check()
        self.end = min(self.end, self.host.lease.operation_end(self.host.name, self.kind))
        left = self.end - time.monotonic()
        if left <= 0:
            raise _Deadline()
        return left

    def begin(self):
        self.check()
        require(self.kind == 3 and not self.begun, 3, 'INVALID_NATIVE_RESULT')
        self.end = min(self.end, self.host.lease.command_begin(self.host.name))
        self.begun = True
        return self.end

    def complete(self):
        if self.completed:
            _latch_remote_cleanup()
        self.check()
        require(self.begun, 3, 'REMOTE_CLEANUP_UNCONFIRMED')
        self.remaining()
        self.host.lease.operation_complete(self.host.name, self.kind)
        self.completed = True

    def receive(self, receipt):
        # Use the canonical helper's typed result plus the independently
        # owned supervisor completion. A dict/string/clean bit is not a
        # receipt. Only trusted in-process synthetic driver code supplies it.
        from ansible_collections.security.compliance_pqc_readiness.plugins.module_utils import pqc_bounded_execution as helper
        if self.completed:
            _latch_remote_cleanup()
        self.check()
        require(type(receipt) is _TransportCompletion and receipt.operation is self
                and type(receipt.started) is bool and receipt.clean is True
                and type(receipt.result) is helper.CommandResult,
                3, 'REMOTE_CLEANUP_UNCONFIRMED')
        result = receipt.result
        require(result.cleanup_confirmed is True and type(result.stdout) is bytes
                and type(result.stderr) is bytes
                and len(result.stdout) + len(result.stderr) <= helper.OUTPUT_BYTES
                and type(result.reason_code) is str
                and result.reason_code in ('COMMAND_OK', 'COMMAND_FAILED', 'COMMAND_TIMEOUT',
                                           'COMMAND_OUTPUT_LIMIT', 'COMMAND_START_FAILED',
                                           'COMMAND_IO_FAILED', 'RESIDUAL_PROCESS', 'INTERRUPTED')
                and ((receipt.started and type(result.rc) is int and -255 <= result.rc <= 255
                      and result.reason_code != 'COMMAND_START_FAILED')
                     or (not receipt.started and result.reason_code == 'COMMAND_START_FAILED'
                         and result.rc is None and not result.stdout and not result.stderr))
                and (result.reason_code != 'COMMAND_OK' or result.rc == 0)
                and (result.reason_code != 'COMMAND_FAILED' or result.rc not in (None, 0))
                and (result.reason_code == 'COMMAND_OK' or not result.stdout and not result.stderr),
                3, 'REMOTE_CLEANUP_UNCONFIRMED')
        # Connection completion has no data projection. Validate its
        # closed envelope and reason while the SAME operation is pending.
        # A generic command-only outcome is not a connection receipt.
        if self.kind == 2:
            require(receipt.value is None and result.reason_code in (
                        'COMMAND_OK', 'COMMAND_FAILED', 'COMMAND_START_FAILED', 'COMMAND_TIMEOUT'),
                    3, 'REMOTE_CLEANUP_UNCONFIRMED')
        self.complete()
        return result, receipt.value

    def close(self):
        if self.kind == 2:
            self.host.ssh_left = max(0., self.host.ssh_left - (time.monotonic() - self.started_at))
        if not self.completed:
            _latch_remote_cleanup()


class _TransportHost:
    """One native worker's binding and cumulative connection allowance.

    No real driver is registered. The old synthetic fixture path is chosen
    explicitly before any operation and cannot rescue a strict failure.
    """
    def __init__(self, binding, name, task_uuid, run_id, host_end, lease):
        self.binding, self.plan = binding, binding._hop_plan
        self.snapshot, self.origin, self.proved = binding.snapshot, binding._origin, binding._proved
        self.name, self.task_uuid, self.run_id = name, task_uuid, run_id
        self.host_end, self.lease = host_end, lease
        self.ssh_left = _SSH_SECONDS
        self.connection_failure = None
        self.witness = _restricted_connection
        self.legacy = type(self.witness) is _LegacySyntheticConnection

    def check(self):
        _require_remote_clean()
        require(self.binding is _FINAL_BINDING.get() and self.binding.used
                and self.snapshot is self.binding.snapshot and self.origin is self.binding._origin
                and self.origin[1:-1] == (self.binding.raw, self.binding.path, self.binding.fingerprint,
                    self.binding.binary, self.binding.binary_identity, self.binding.argv)
                and self.snapshot.proxy_source is self.origin[-1]
                and self.plan is self.binding._hop_plan and self.proved is self.binding._proved
                and self.proved == (self.binding.evidence, self.binding.hop_status, self.plan)
                and self.witness is _restricted_connection, 4, 'BATCH_GUARD_DENIED')
        self.binding.snapshot.check()

    def limit(self, end):
        self.check()
        end = min(end, self.host_end, self.lease.limit(self.name))
        if end <= time.monotonic():
            raise _Deadline()
        return end

    @contextlib.contextmanager
    def operation(self, kind, horizon, stage):
        op = _TransportOperation(self, kind, self.limit(horizon), stage)
        token = _ACTIVE_OPERATION.set(op)
        try:
            yield op
        finally:
            op.close()
            _ACTIVE_OPERATION.reset(token)

    def connect(self, horizon, stage=None):
        self.check()
        if self.legacy:
            # The pre-existing string witness is *not* an actual connection
            # establishment or a T2c-qualified receipt; keep old test timing.
            with _deadline(self.limit(min(horizon, time.monotonic()+_SSH_SECONDS)) - time.monotonic()):
                return self.witness(self.name)
        if self.connection_failure is not None:
            return self.connection_failure  # no reattempt after failure
        with self.operation(2, horizon, stage) as op:
            with _deadline(op.remaining()):
                result, _ = op.receive(self.witness(self.name))
            # receive has validated this closed mapping before retirement.
            status = {'COMMAND_OK': 'CONNECTED', 'COMMAND_FAILED': 'CONNECTION_FAILED',
                      'COMMAND_START_FAILED': 'CONNECTION_FAILED',
                      'COMMAND_TIMEOUT': 'CONNECTION_TIMEOUT'}[result.reason_code]
            if status != 'CONNECTED':
                self.connection_failure = status
            return status

    def command(self, horizon, stage, invoke):
        # invoke is the existing trusted fixed adapter call, not a new
        # executor registry or an externally supplied command/argv.
        require(self.connection_failure is None, 3, 'COMMAND_START_FAILED')
        with self.operation(3, horizon, stage) as op:
            end = op.begin()
            with _deadline(op.remaining()):
                result, value = op.receive(invoke())
            if time.monotonic() >= end:
                raise _Deadline()
            require(type(value) is dict and value.get('rc') == result.rc
                    and ('cleanup_confirmed' not in value or value['cleanup_confirmed'] is True)
                    and (value.get('reason_code') == result.reason_code
                         or (result.reason_code == 'COMMAND_OK'
                             and value.get('reason_code') in ('COLLECTED', 'NOT_APPLICABLE',
                                                             'INCOMPLETE_COLLECTION'))),
                    3, 'INVALID_ADAPTER_RESULT')
            return value


def _connection_witness(name, horizon=None, stage=None):
    host = _TRANSPORT_HOST.get()
    require(type(host) is _TransportHost and host.name == name, 3, 'INVALID_NATIVE_RESULT')
    return host.connect(host.host_end if horizon is None else horizon, stage)


class _PlatformWorker:
    """Only constructed inside the actual native fixed raw witness."""
    def __init__(self, name, task_uuid, host_end, lease, verify, flags):
        self.name, self.task_uuid = name, task_uuid
        self.host_end, self.lease, self.verify = host_end, lease, verify
        self.producer_end = None
        self.validation_left = _GUARD_SECONDS
        self.ordinal = 0
        self.run_id = None
        from tools import scan_collectors as b
        self.producer = None
        self.plan = ()
        self.platform_proof = None
        self.openssl_plan = b._openssl_plan(flags)
        self.policy_requested = flags[b.POLICY_FLAG]
        self.ssh_flags = {f: flags[f] for f in (b.SSHD, b.KEYS)}
        self.openssl_completed = False
        self.openssl_gap_completed = False
        self.policy_completed = False
        self.ssh_completed = False
        self.ssh_halted = False
        self.cert_requested = flags[b.CERT_FLAG]
        self.cert_completed = False

    def limit(self, end):
        end = min(end, self.host_end, self.lease.limit(self.name))
        if end <= time.monotonic():
            raise _Deadline()
        return end

    def start(self, run_id):
        from tools import scan_collectors as b
        require(self.producer_end is None and self.producer is None, 3, 'INVALID_NATIVE_RESULT')
        self.run_id = run_id
        self.producer = b.PLATFORM
        self.plan = tuple(enumerate(b._PLATFORM_STAGES))
        self.producer_end = min(self.host_end, time.monotonic() + _platform_budget())

    def note_platform(self, row):
        from tools import scan_collectors as b
        require(self.producer == b.PLATFORM and self.platform_proof is None
                and row['producer_id'] == b.PLATFORM and row['reason_code'] == 'COMMAND_OK'
                and row['cleanup_confirmed'] is True and row['snapshot'] is not None
                and not b.record_stop(row) and not self.lease.pending(self.name),
                3, 'INVALID_NATIVE_RESULT')
        expected = len(self.plan) if self.validate(b._rpm_eligible, row['snapshot']) else 1
        require(self.ordinal == expected, 3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.platform_proof = row['snapshot']

    def start_openssl(self, run_id, flags, platform_snapshot):
        from tools import scan_collectors as b
        require(self.producer == b.PLATFORM and self.run_id == run_id
                and self.platform_proof is not None and self.platform_proof is platform_snapshot
                and self.openssl_plan and b._openssl_plan(flags) == self.openssl_plan
                and not self.lease.pending(self.name), 3, 'INVALID_NATIVE_RESULT')
        require(self.validate(b._platform_status, platform_snapshot) == 'UNVERIFIED',
                3, 'INVALID_NATIVE_RESULT')
        # Only the next fixed producer gets a new local budget. The same host,
        # task UUID and shared earliest lease still cap every operation.
        self.producer_end = min(self.limit(self.host_end), time.monotonic() + _openssl_budget())
        self.producer = b.OPENSSL
        self.plan = self.openssl_plan
        self.ordinal = 0
        self.validation_left = _GUARD_SECONDS

    def note_openssl(self, row):
        from tools import scan_collectors as b
        require(self.producer == b.OPENSSL and not self.openssl_completed
                and row['producer_id'] == b.OPENSSL and row['cleanup_confirmed'] is True
                and not b.record_stop(row) and not self.lease.pending(self.name)
                and ((row['reason_code'] == 'COMMAND_OK' and row['snapshot'] is not None
                      and self.ordinal == len(self.plan))
                     or (row['reason_code'] in b._STAGE_RPM_FAILURES
                         and row['snapshot'] is None and 0 < self.ordinal <= len(self.plan))),
                3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.openssl_completed = True

    def note_openssl_gap(self, row, flags, platform_snapshot):
        from tools import scan_collectors as b
        require(self.producer == b.PLATFORM and self.platform_proof is platform_snapshot
                and self.platform_proof is not None and self.openssl_plan
                and b._openssl_plan(flags) == self.openssl_plan
                and not self.openssl_completed and not self.openssl_gap_completed
                and row['producer_id'] == b.OPENSSL and row['reason_code'] == 'PLATFORM_GAP'
                and row['cleanup_confirmed'] is True and not self.lease.pending(self.name),
                3, 'INVALID_NATIVE_RESULT')
        status = self.validate(b._platform_status, platform_snapshot)
        require(status != 'UNVERIFIED' and row['snapshot'] == b._gap_snapshot(b.OPENSSL, flags, status),
                3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.openssl_gap_completed = True

    def start_policy(self, run_id, flags, platform_snapshot):
        from tools import scan_collectors as b
        require(self.producer in (b.PLATFORM, b.OPENSSL) and self.run_id == run_id
                and self.platform_proof is not None and self.platform_proof is platform_snapshot
                and self.policy_requested is True and flags[b.POLICY_FLAG] is True
                and b._openssl_plan(flags) == self.openssl_plan
                and not self.lease.pending(self.name), 3, 'INVALID_NATIVE_RESULT')
        previous = self.producer
        # One bounded producer interval, capped by the original host and
        # shared wave lease. Empty plans have the same proof requirements.
        self.producer_end = min(self.limit(self.host_end), time.monotonic() + _policy_budget())
        self.producer = b.POLICY
        self.ordinal = 0
        self.validation_left = _GUARD_SECONDS
        status = self.validate(b._platform_status, platform_snapshot)
        if status == 'UNVERIFIED' and self.openssl_plan:
            require(previous == b.OPENSSL and self.openssl_completed, 3, 'INVALID_NATIVE_RESULT')
        else:
            require(previous == b.PLATFORM and not self.openssl_completed, 3, 'INVALID_NATIVE_RESULT')
        self.plan = self.validate(b._policy_plan, flags, platform_snapshot)

    def note_policy(self, row):
        from tools import scan_collectors as b
        require(self.producer == b.POLICY and not self.policy_completed
                and row['producer_id'] == b.POLICY and row['reason_code'] in ('COMMAND_OK', 'PLATFORM_GAP')
                and row['cleanup_confirmed'] is True and row['snapshot'] is not None
                and not b.record_stop(row) and self.ordinal == len(self.plan)
                and not self.lease.pending(self.name), 3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.policy_completed = True

    def start_ssh(self, run_id, flags, platform_snapshot):
        from tools import scan_collectors as b
        require(self.run_id == run_id and self.platform_proof is not None
                and self.platform_proof is platform_snapshot and any(self.ssh_flags.values())
                and {f: flags[f] for f in self.ssh_flags} == self.ssh_flags
                and b._openssl_plan(flags) == self.openssl_plan
                and flags[b.POLICY_FLAG] is self.policy_requested
                and not self.lease.pending(self.name), 3, 'INVALID_NATIVE_RESULT')
        previous = self.producer
        self.producer_end = min(self.limit(self.host_end), time.monotonic() + _ssh_budget())
        self.validation_left = _GUARD_SECONDS
        status = self.validate(b._platform_status, platform_snapshot)
        require((not self.openssl_plan or (self.openssl_completed if status == 'UNVERIFIED'
                                         else self.openssl_gap_completed))
                and (previous == b.POLICY and self.policy_completed if self.policy_requested else
                     previous == (b.OPENSSL if self.openssl_plan and status == 'UNVERIFIED' else b.PLATFORM)),
                3, 'INVALID_NATIVE_RESULT')
        self.producer = b.SSH
        self.ordinal = 0
        self.plan = self.validate(b._ssh_plan, flags, platform_snapshot)

    def note_ssh(self, row):
        from tools import scan_collectors as b
        require(self.producer == b.SSH and not self.ssh_completed and row['producer_id'] == b.SSH
                and row['cleanup_confirmed'] is True and row['snapshot'] is not None
                and not b.record_stop(row, staged_ssh=True) and not self.lease.pending(self.name),
                3, 'INVALID_NATIVE_RESULT')
        expected = sum(row['snapshot']['slots'][stage]['reason'] != 'ACQUISITION_STOPPED'
                       for _, stage in self.plan)
        require(self.ordinal == expected, 3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.ssh_completed = True
        self.ssh_halted = b._host_local_stop(row, staged_ssh=True)

    def start_cert(self, run_id, flags, platform_snapshot):
        from tools import scan_collectors as b
        require(self.run_id == run_id and self.platform_proof is platform_snapshot
                and platform_snapshot is not None and self.cert_requested is True
                and flags[b.CERT_FLAG] is True and not self.cert_completed
                and b._openssl_plan(flags) == self.openssl_plan
                and flags[b.POLICY_FLAG] is self.policy_requested
                and {f: flags[f] for f in self.ssh_flags} == self.ssh_flags
                and not self.ssh_halted and not self.lease.pending(self.name),
                3, 'INVALID_NATIVE_RESULT')
        previous = self.producer
        self.producer_end = min(self.limit(self.host_end), time.monotonic() + _cert_budget())
        self.validation_left = _GUARD_SECONDS
        status = self.validate(b._platform_status, platform_snapshot)
        openssl_done = self.openssl_completed if status == 'UNVERIFIED' else self.openssl_gap_completed
        require((openssl_done if self.openssl_plan else not (self.openssl_completed or self.openssl_gap_completed))
                and self.policy_completed is self.policy_requested
                and self.ssh_completed == any(self.ssh_flags.values())
                and previous == (b.SSH if any(self.ssh_flags.values()) else
                                 b.POLICY if self.policy_requested else
                                 b.OPENSSL if self.openssl_plan and status == 'UNVERIFIED' else b.PLATFORM),
                3, 'INVALID_NATIVE_RESULT')
        self.producer = b.CERT
        self.ordinal = 0
        self.plan = self.validate(b._cert_plan, flags, platform_snapshot)

    def note_cert(self, row):
        from tools import scan_collectors as b
        require(self.producer == b.CERT and not self.cert_completed
                and row['producer_id'] == b.CERT and row['cleanup_confirmed'] is True
                and not b.record_stop(row) and self.ordinal == len(self.plan)
                and not self.lease.pending(self.name), 3, 'INVALID_NATIVE_RESULT')
        self.limit(self.producer_end)
        self.cert_completed = True

    def validate(self, fn, *args, **kwargs):
        # Cumulative per-producer 30s validation, not 30s for each stage.
        start = time.monotonic()
        end = self.limit(min(self.producer_end, start + self.validation_left))
        try:
            with _deadline(end - time.monotonic()):
                result = fn(*args, **kwargs)
            self.limit(end)
            return result
        finally:
            self.validation_left -= time.monotonic() - start

    def invoke(self, prepare, binding):
        from tools import scan_collectors as b
        require(((self.producer == b.PLATFORM and type(binding) is b._StageBinding)
                 or (self.producer == b.OPENSSL and type(binding) is b._OpenSSLStageBinding
                     and binding.producer_id == b.OPENSSL)
                 or (self.producer == b.POLICY and type(binding) is b._PolicyStageBinding
                     and binding.producer_id == b.POLICY)
                 or (self.producer == b.SSH and type(binding) is b._SSHStageBinding
                     and binding.producer_id == b.SSH)
                 or (self.producer == b.CERT and type(binding) is b._CertStageBinding
                     and binding.producer_id == b.CERT))
                and binding.run_id == self.run_id and binding.target_id == self.name
                and binding.task_uuid == self.task_uuid and type(binding.ordinal) is int
                and self.ordinal < len(self.plan)
                and (binding.ordinal, binding.stage) == self.plan[self.ordinal],
                3, 'INVALID_NATIVE_RESULT')
        self.ordinal += 1
        used = False
        trusted_clean = False
        receipt_failure = None
        command_end = None
        transport = _TRANSPORT_HOST.get()
        strict = transport is not None and not transport.legacy
        operation = None
        trusted_prestart = None
        try:
            start = time.monotonic()
            stage_end = self.limit(min(self.producer_end,
                                      start + _GUARD_SECONDS + _SSH_SECONDS + _COMMAND_SECONDS + 1))
            if self.producer in (b.POLICY, b.SSH, b.CERT) and stage_end - start < _COMMAND_SECONDS + 1:
                raise _Deadline()
            # Packaging and both guard checks share one G budget. No launch
            # inside prepare. Recheck the actual consumed binding immediately
            # after the separate synthetic connection witness.
            with _deadline(self.limit(min(stage_end, start + _GUARD_SECONDS)) - time.monotonic()):
                self.verify()
                launch = prepare(binding)
                require(callable(launch), 3, 'INVALID_NATIVE_RESULT')
            guard_left = _GUARD_SECONDS - (time.monotonic() - start)
            connected = _connection_witness(self.name, stage_end, binding)
            if connected != 'CONNECTED':
                if strict and connected in ('CONNECTION_FAILED', 'CONNECTION_TIMEOUT'):
                    # Same host already has a proved connection history.
                    # No stage command began; existing typed no-start outcome,
                    # not a fabricated host-level UNREACHABLE after evidence.
                    trusted_prestart = b._StageFailure('COMMAND_START_FAILED', clean=True)
                    raise trusted_prestart
                raise b._StageFailure('REMOTE_CLEANUP_UNCONFIRMED')
            with _deadline(self.limit(min(stage_end, time.monotonic() + guard_left)) - time.monotonic()):
                self.verify()
            end = self.limit(stage_end)
            if end - time.monotonic() < _COMMAND_SECONDS + 1:
                raise _Deadline()

            def begin():
                # Called exactly once by the trusted launcher immediately
                # before P1 dispatch. No path/argv or deadline input.
                nonlocal used, command_end
                require(not used, 3, 'INVALID_NATIVE_RESULT')
                command_end = operation.begin() if strict else self.lease.begin(self.name, end)
                used = True
                timer = signal.getitimer(signal.ITIMER_REAL)[0]
                left = command_end - time.monotonic()
                if timer <= 0 or left <= 0:
                    raise _Deadline()
                if left < timer:
                    signal.setitimer(signal.ITIMER_REAL, left)
                return command_end

            with (transport.operation(3, end, binding) if strict else contextlib.nullcontext()) as operation:
                with _deadline(end - time.monotonic()):
                    completion = launch(begin)
                    # No arbitrary launch path and no second consumption.
                    # Strict pending was armed BEFORE invoking the launcher.
                    if not used:
                        raise b._StageFailure('REMOTE_CLEANUP_UNCONFIRMED')
                    if strict:
                        require(type(completion) is _StageOperationCompletion
                                and completion.operation is operation
                                and operation.stage is binding, 3, 'REMOTE_CLEANUP_UNCONFIRMED')
                        completion = completion.completion
                    try:
                        receipt = b._stage_receipt(completion, binding)
                        if strict:
                            operation.complete()
                        trusted_clean = True
                    except b._StageFailure as exc:
                        receipt_failure = exc
                        if exc.clean and (not strict or exc.reason != 'INVALID_ADAPTER_RESULT'):
                            if strict:
                                operation.complete()
                            trusted_clean = True
                        raise
                    finally:
                        if trusted_clean and not strict:
                            self.lease.clean(self.name)
                    self.limit(command_end)
                self.limit(command_end)
                return receipt
        except b._StageFailure as exc:
            if strict and _remote_poisoned():
                raise b._StageFailure('REMOTE_CLEANUP_UNCONFIRMED',
                                      exc.rc if exc is receipt_failure else None) from None
            if self.producer in (b.POLICY, b.SSH, b.CERT):
                # Only a matching completion, not a launcher exception,
                # can prove clean termination of an active native stage.
                if used and not trusted_clean:
                    # Only a matching, validated Cert receipt can carry its
                    # actual fatal rc; a launch exception cannot supply it.
                    if (self.producer == b.CERT and exc is receipt_failure
                            and exc.reason == 'REMOTE_CLEANUP_UNCONFIRMED'):
                        raise
                    raise b._StageFailure('REMOTE_CLEANUP_UNCONFIRMED') from None
                if not used and exc.clean and exc is not trusted_prestart:
                    raise b._StageFailure('INVALID_ADAPTER_RESULT', clean=True) from None
            if used and trusted_clean:
                try:
                    self.limit(command_end)
                except _Deadline:
                    raise b._StageFailure('CONTROLLER_TIMEOUT', clean=True) from None
            raise
        except _Cancelled:
            # The controller has already observed a stop; do not produce a
            # later successful envelope or dispatch another stage.
            raise
        except _Deadline:
            clean = (not used or trusted_clean) and not (strict and _remote_poisoned())
            raise b._StageFailure('CONTROLLER_TIMEOUT' if clean else 'REMOTE_CLEANUP_UNCONFIRMED',
                                  clean=clean) from None
        except Denied as exc:
            clean = (not used or trusted_clean) and not (strict and _remote_poisoned())
            reason = 'GUARD_REJECTED' if exc.code == 4 else 'INVALID_ADAPTER_RESULT'
            raise b._StageFailure(reason if clean else 'REMOTE_CLEANUP_UNCONFIRMED', clean=clean) from None
        except Exception:
            clean = (not used or trusted_clean) and not (strict and _remote_poisoned())
            raise b._StageFailure('INVALID_ADAPTER_RESULT' if clean else 'REMOTE_CLEANUP_UNCONFIRMED',
                                  clean=clean) from None


def _collect(name, flags, registry):
    """Trusted adapter bridge, one connection and at most one call per slot."""
    try:
        connected = _connection_witness(name)
    except _Deadline:
        # A controller-side deadline is not a cleanup receipt. A strict
        # pre-start refusal (or already confirmed cleanup) stays a timeout.
        if not _TRANSPORT_HOST.get().legacy and not _remote_poisoned():
            return _blank(name, flags, 'CONTROLLER_TIMEOUT', True)
        connected = 'REMOTE_CLEANUP_UNCONFIRMED'
    except Exception:
        connected = 'REMOTE_CLEANUP_UNCONFIRMED'
    if connected != 'CONNECTED':
        reason = connected if connected in ('CONNECTION_FAILED', 'CONNECTION_TIMEOUT',
                                             'REMOTE_CLEANUP_UNCONFIRMED') else 'INVALID_ADAPTER_RESULT'
        rows = [_outcome(f, flags[f], 'UNREACHABLE' if reason == 'CONNECTION_FAILED' else 'ERROR', reason)
                if flags[f] and (f in registry or reason in ('CONNECTION_FAILED', 'CONNECTION_TIMEOUT'))
                else _outcome(f, flags[f], 'NOT_SCANNED', 'ADAPTER_NOT_AVAILABLE' if flags[f] else 'DISABLED')
                for f in _COLLECTORS]
        return _host(name, True, rows, reason)
    rows = []
    stop = None
    for f in _COLLECTORS:
        if not flags[f] or f not in registry or stop:
            rows.append(_outcome(f, flags[f], 'NOT_SCANNED', 'DISABLED' if not flags[f] else
                                 'STOPPED' if stop else 'ADAPTER_NOT_AVAILABLE'))
            continue
        try:
            # The remote helper owns the 30s wall clock and cleanup. The
            # controller additionally bounds a trusted adapter's return.
            # A lost return cannot prove remote termination.
            transport = _TRANSPORT_HOST.get()
            if transport.legacy:
                with _deadline(_COMMAND_SECONDS + 1):
                    value = registry[f](name)
            else:
                value = transport.command(transport.host_end, f, lambda: registry[f](name))
            require(type(value) is dict and value.keys() == {'state', 'reason_code', 'rc', 'collection_ids'},
                    3, 'INVALID_ADAPTER_RESULT')
            row = {'collector_id': f, 'requested': True, **value}
            require(_valid_outcome(row, f, True) and row['state'] not in ('UNREACHABLE', 'NOT_SCANNED'),
                    3, 'INVALID_ADAPTER_RESULT')
        except _Deadline:
            if not transport.legacy and not _remote_poisoned():
                rows.append(_outcome(f, True, 'ERROR', 'OUTCOME_UNKNOWN'))
                stop = 'CONTROLLER_TIMEOUT'
                continue
            row = _outcome(f, True, 'ERROR', 'REMOTE_CLEANUP_UNCONFIRMED')
        except Exception:
            row = _outcome(f, True, 'ERROR', 'REMOTE_CLEANUP_UNCONFIRMED' if _remote_poisoned()
                           else 'INVALID_ADAPTER_RESULT')
        rows.append(row)
        if row['reason_code'] in _FATAL:
            stop = row['reason_code']
    return _host(name, True, rows, stop)


def _task(ctx, names):
    from ansible.playbook.play import Play
    from ansible.playbook.play_context import PlayContext
    play = Play.load({'hosts': list(names), 'gather_facts': False, 'connection': 'ssh',
                      'become': False, 'serial': 2, 'tasks': [
                          {'ansible.builtin.raw': COMMAND, 'connection': 'ssh', 'become': False,
                           'no_log': True}]}, variable_manager=ctx._variables, loader=ctx._loader)
    task = play.tasks[0].block[0]
    return play, task, PlayContext(play=play)


@contextlib.contextmanager
def _worker_boundary(ctx, name, registry, collect=None, staged=None, transport=None):
    """Inherited only by the next native fork; never invoke original SSH _run."""
    from ansible.executor.task_executor import TaskExecutor
    from ansible.plugins.connection import ssh
    from ansible.plugins.loader import connection_loader
    expected = ctx._proofs[name]
    flags = ctx._decisions[name]['requested_flags']
    original_run = ssh.Connection._run
    original_get = TaskExecutor._get_connection
    used = False
    guard_end = None
    raw_proof = None
    native_builder = None
    actual_executor = None

    def get_connection(executor, cvars, templar, current_connection):
        nonlocal native_builder, actual_executor
        require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
        _require_remote_clean()
        require(current_connection in ('ssh', 'ansible.builtin.ssh') and executor._host.name == name
                and executor._task.action == 'ansible.builtin.raw' and not executor._task.delegate_to
                and not executor._task.loop and not executor._task.run_once
                and _scope.flag(_scalar(cvars.get('ansible_become', False)), 4) is False
                and not cvars.get('ansible_delegated_vars'), 4, 'BATCH_GUARD_DENIED')
        connection = original_get(executor, cvars, templar, current_connection)
        # Loader may create separate class objects for FQCN/short plugin
        # names. Check the actual source, and put the deny boundary on the
        # consumed instance as well, never a different class's method.
        import inspect
        require(Path(inspect.getfile(type(connection))).resolve() == Path(ssh.__file__).resolve()
                and connection.become is None, 4, 'BATCH_GUARD_DENIED')
        if staged is not None:
            require(executor._task._uuid == staged[0] and executor._task.no_log is True,
                    4, 'BATCH_GUARD_DENIED')
        actual_executor, native_builder = executor, connection._build_command
        native_exec = connection.exec_command
        def exec_witness(cmd, in_data=None, sudoable=True):
            nonlocal guard_end, raw_proof
            require(not _snapshot_poisoned(), 4, 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED')
            _require_remote_clean()
            require(cmd == COMMAND and in_data is None and connection.become is None,
                    4, 'BATCH_GUARD_DENIED')
            guard_end = time.monotonic() + _GUARD_SECONDS
            with _deadline(_GUARD_SECONDS):
                raw_proof = _native_raw(connection)[0]
                require(raw_proof == expected[3] and _native_argv(connection) == expected[:2],
                        4, 'BATCH_GUARD_DENIED')
            with _consume_builder(connection, expected[3], guard_end):
                return native_exec(cmd, in_data=None, sudoable=False)
        connection.exec_command = exec_witness
        connection.reset = lambda *a, **k: deny(*a, **k)
        connection._run = lambda argv, in_data, sudoable=True, checkrc=True: guarded(
            connection, argv, in_data, sudoable, checkrc)
        return connection

    def guarded(conn, argv, in_data, sudoable=True, checkrc=True):
        nonlocal used
        require(not used and in_data is None and sudoable is False and conn.become is None
                and tuple(argv) == expected[0], 4, 'BATCH_GUARD_DENIED')
        used = True
        require(guard_end is not None and raw_proof == expected[3], 4, 'BATCH_GUARD_DENIED')
        with contextlib.ExitStack() as lifetime:
            with _deadline(guard_end - time.monotonic()):
                require(_source_identity(ctx._source) == ctx._source_id
                        and _project(ctx._inventory, ctx._variables, ctx._request)
                        == (ctx._targets, ctx._flags, ctx._decisions), 4, 'CONNECTION_CONTEXT_DRIFT')
                # Verify the actual native option consumer and exact argv again,
                # including the existing validated -F snapshot proof.
                for target in ctx._targets:
                    current = _native_binding(ctx, target)
                    proof = ctx._proofs[target]
                    _fixed_ssh(proof[0])
                    require(_native_argv(current) == proof[:2] and _native_raw(current)[0] == proof[3],
                            4, 'CONNECTION_CONTEXT_DRIFT')
                require(_native_raw(conn)[0] == expected[3], 4, 'BATCH_GUARD_DENIED')
                binding = lifetime.enter_context(_proved_ssh(tuple(argv), expected[1]))
                require(_source_identity(ctx._source) == ctx._source_id
                        and _project(ctx._inventory, ctx._variables, ctx._request)
                        == (ctx._targets, ctx._flags, ctx._decisions)
                        and _native_raw(conn)[0] == expected[3], 4, 'CONNECTION_CONTEXT_DRIFT')
                for target in ctx._targets:
                    current = _native_binding(ctx, target)
                    proof = ctx._proofs[target]
                    _fixed_ssh(proof[0])
                    require(_native_argv(current) == proof[:2] and _native_raw(current)[0] == proof[3],
                            4, 'CONNECTION_CONTEXT_DRIFT')
                builder = conn._build_command
                try:
                    conn._build_command = native_builder
                    require(_native_argv(conn) == expected[:2], 4, 'CONNECTION_CONTEXT_DRIFT')
                finally:
                    conn._build_command = builder
                _terminal_snapshot_witness(binding, expected[2])
            transport_host = None
            if transport is not None:
                task_id, host_end, transport_lease, run_id = transport
                require(actual_executor._task._uuid == task_id, 4, 'BATCH_GUARD_DENIED')
                transport_host = _TransportHost(binding, name, task_id, run_id, host_end, transport_lease)
                lifetime.callback(_TRANSPORT_HOST.reset, _TRANSPORT_HOST.set(transport_host))
            if staged is None:
                result = _collect(name, flags, registry) if collect is None else collect(name, flags, registry)
            else:
                task_uuid, host_end, lease = staged

                def verify():
                    require(actual_executor._host.name == name and actual_executor._task._uuid == task_uuid
                            and actual_executor._task.no_log is True and conn.become is None
                            and _source_identity(ctx._source) == ctx._source_id
                            and _project(ctx._inventory, ctx._variables, ctx._request)
                            == (ctx._targets, ctx._flags, ctx._decisions), 4, 'CONNECTION_CONTEXT_DRIFT')
                    # Recheck the whole existing preflight closure, including
                    # effective proof and the actual native connection consumer.
                    # Do not execute a second raw witness or original SSH _run.
                    for target in ctx._targets:
                        current = _native_binding(ctx, target)
                        proof = ctx._proofs[target]
                        av, fingerprint = _native_argv(current)
                        _fixed_ssh(av)
                        require((av, fingerprint) == proof[:2] and _native_raw(current)[0] == proof[3],
                                4, 'CONNECTION_CONTEXT_DRIFT')
                    # _consume_builder is still on the original witness stack;
                    # use its original native builder for this guarded rebuild,
                    # not the expired initial guard timer. Never call _run.
                    builder = conn._build_command
                    try:
                        conn._build_command = native_builder
                        require(_native_raw(conn)[0] == expected[3] and _native_argv(conn) == expected[:2],
                                4, 'CONNECTION_CONTEXT_DRIFT')
                    finally:
                        conn._build_command = builder
                    for target in ctx._targets:
                        av, fp, proof, _ = ctx._proofs[target]
                        if target != name:
                            require(_effective_ssh(av, fp) == proof, 4, 'CONNECTION_CONTEXT_DRIFT')
                    # Staged rechecks use the same live final binding, not another
                    # snapshot or a new final consumer. Refresh package proof cache.
                    rpm_token = _RPM_PROOF.set([])
                    try:
                        closure = _config_closure(binding.path)
                        _, options = _args([x.decode('utf-8') for x in binding.raw[1:-2]])
                        _transport_proxy_gate(closure, options, os.fsdecode(binding.raw[-2]))
                        require(binding.used and _effective_ssh_proof(binding, closure, options) == expected[2],
                                4, 'CONNECTION_CONTEXT_DRIFT')
                    finally:
                        _RPM_PROOF.reset(rpm_token)

                token = _PLATFORM_WORKER.set(_PlatformWorker(name, task_uuid, host_end, lease, verify, flags))
                try:
                    result = collect(name, flags, registry)
                finally:
                    _PLATFORM_WORKER.reset(token)
            if transport_host is not None and not transport_host.legacy:
                if transport_host.lease.strict_pending(name):
                    _latch_remote_cleanup()
                _require_remote_clean()
            require(binding.used, 4, 'BATCH_GUARD_DENIED')
            binding.snapshot.check()
            raw = json.dumps(result, sort_keys=True, separators=(',', ':')).encode('ascii')
            require(len(raw) <= _QUEUE_BYTES - 350, 3, 'INVALID_NATIVE_RESULT')
            return 0, raw, b''

    def deny(*args, **kwargs):
        raise Denied(2, 'LIVE_NOT_AVAILABLE')

    try:
        # Defensive class stop: actual instance receives only the restricted
        # witness above. No original _run call, even on adapter failure.
        ssh.Connection._run = deny
        TaskExecutor._get_connection = get_connection
        yield
    finally:
        TaskExecutor._get_connection = original_get
        ssh.Connection._run = original_run


def _make_queue(receipt_validator=None):
    from ansible.executor.task_queue_manager import FinalQueue
    class ClosedQueue(FinalQueue):
        # The actual WorkerProcess calls this native result boundary. Do not
        # send raw task fields, exceptions, stdout/stderr, or arbitrary vars.
        def send_task_result(self, result):
            wire = result.as_wire_task_result()
            data = wire.return_data
            row = None
            try:
                out = data.get('stdout')
                if (type(data.get('rc')) is int and data['rc'] == 0 and not data.get('failed')
                        and not data.get('unreachable') and not data.get('skipped') and data.get('stderr') == ''
                        and isinstance(out, str) and len(out) <= _QUEUE_BYTES):
                    row = _scope.strict_json(out.encode('utf-8'))
            except Exception:
                pass
            # Filter before IPC as well as at the controller. Native failure
            # output can contain arbitrary diagnostics and is not an outcome.
            name, task_id = wire.host_name, wire.task_uuid
            if not isinstance(name, str) or not _scope.HOST.fullmatch(name):
                name = 'invalid-target'
                row = None
            if not isinstance(task_id, str) or not re.fullmatch(r'[0-9a-f-]{1,128}', task_id):
                task_id = 'invalid-task'
                row = None
            if row is not None and receipt_validator is not None:
                if not receipt_validator(row, name):
                    row = None
            elif row is not None:
                try:
                    rows = row['collectors']
                    flags = {f: c['requested'] for f, c in zip(_COLLECTORS, rows)}
                    if (set(flags) != set(_COLLECTORS) or not all(type(v) is bool for v in flags.values())
                            or not _valid_host(row, name, flags) or not row['attempted']):
                        row = None
                except (KeyError, TypeError, ValueError):
                    row = None
            if _snapshot_poisoned() or _remote_poisoned():
                row = None
            msg = {'target_id': name, 'task_uuid': task_id, 'row': row}
            raw = json.dumps(msg, separators=(',', ':'), ensure_ascii=True).encode('ascii')
            if len(raw) > _QUEUE_BYTES:
                msg['row'] = None
                raw = json.dumps(msg, separators=(',', ':'), ensure_ascii=True).encode('ascii')
            # Atomic small multiprocessing pipe message on supported Linux;
            # no raw diagnostic path. Receiver checks the bound independently.
            if len(raw) <= _QUEUE_BYTES:
                self.put(raw)

        def send_display(self, *args, **kwargs):
            return None

        def send_callback(self, *args, **kwargs):
            return None

        def send_prompt(self, *args, **kwargs):
            raise Denied(3, 'INVALID_NATIVE_RESULT')
    return ClosedQueue()


def _queue_strategy(tqm):
    from ansible.plugins.strategy import StrategyBase
    # Use the capability-checked native _queue_task, WorkerProcess and
    # TaskExecutor. This private fixed-task driver owns waves and bounded
    # result polling; it does not start the general playbook result thread
    # (which can dispatch prompts/callbacks and join without a deadline).
    class FixedQueue(StrategyBase):
        def __init__(self, manager):
            self._tqm, self._loader = manager, manager.get_loader()
            self._variable_manager = manager.get_variable_manager()
            self._workers, self._final_q = manager._workers, manager._final_q
            self._cur_worker = self._pending_results = 0
            self._queued_task_cache = {}
    return FixedQueue(tqm)


def _drain(queue, ledger, after_accept=None, *, end=float('inf')):
    while ledger.stop is None and not _snapshot_ledger_stop(ledger) and queue._reader.poll(0):
        raw = queue.get()
        if _snapshot_ledger_stop(ledger):
            break
        require(type(raw) is bytes and len(raw) <= _QUEUE_BYTES, 3, 'INVALID_NATIVE_RESULT')
        previous_end = ledger._accept_end
        ledger._accept_end = min(previous_end, end)
        try:
            ledger.accept(_scope.strict_json(raw))
        finally:
            ledger._accept_end = previous_end
        if _snapshot_ledger_stop(ledger) or (after_accept is not None and after_accept() is False):
            break


def _stop_workers(workers, *, deadline=None):
    """Bounded controller-side group termination and join, not remote proof."""
    end = time.monotonic() + _WORKER_GRACE
    if deadline is not None:
        end = min(end, deadline)
    try:
        for sig, until in ((signal.SIGTERM, min(end, time.monotonic() + 1.25)), (signal.SIGKILL, end)):
            for worker in workers:
                if worker is None or worker.pid is None:
                    continue
                try:
                    worker.join(0)
                    if not worker.is_alive():
                        _scope.reap_group(worker.pid)
                        if not _scope.group_exists(worker.pid):
                            continue
                    # Native WorkerProcess calls setsid. A pre-setsid worker
                    # must be signalled by its own pid, never our group.
                    if os.getpgid(worker.pid) == worker.pid:
                        os.killpg(worker.pid, sig)
                    elif worker.is_alive():
                        os.kill(worker.pid, sig)
                except ProcessLookupError:
                    if _scope.group_exists(worker.pid):
                        os.killpg(worker.pid, sig)
            while True:
                for worker in workers:
                    if worker is not None and worker.pid is not None:
                        worker.join(0)
                        if not worker.is_alive():
                            _scope.reap_group(worker.pid)
                if all(w is None or w.pid is None or (not w.is_alive() and not _scope.group_exists(w.pid))
                       for w in workers):
                    return True
                if time.monotonic() >= until:
                    break
                time.sleep(0.01)
    except (Denied, OSError, AssertionError, ValueError):
        pass
    return False


def _guard(ctx, name):
    # S1 remains a fixed stop. Only that exact terminal reason proves the
    # retained native boundary was reached; no return value is authorization.
    try:
        # The scheduler owns the bounded phase, including the earliest
        # outstanding worker deadline; do not install a nested timer here.
        ctx._boundary(name)
    except Denied as exc:
        if exc.code == 2 and exc.reason == 'LIVE_NOT_AVAILABLE':
            return
        raise
    raise Denied(4, 'BATCH_GUARD_DENIED')


class _WorkerWave:
    """Callback and process completion are separate, bounded receipts."""
    def __init__(self, ledger, queue):
        self.ledger, self.queue = ledger, queue
        self.lease = None
        self.transport_lease = None
        self.workers, self.ends, self.grace = {}, {}, {}
        self.confirmed, self.faults = set(), {}

    def track(self, name, worker, task_uuid, end):
        self.ledger.start(name, task_uuid)
        self.workers[name], self.ends[name] = worker, end
        if self.transport_lease is not None:
            self.transport_lease.sync(self)

    def limit(self):
        return min((min(end, self.grace.get(n, end)) for n, end in self.ends.items()
                    if n not in self.confirmed), default=float('inf'))

    def fail(self, name, reason):
        self.faults.setdefault(name, reason)
        self.ledger.fail(reason)

    def _drain_receipts(self):
        _drain(self.queue, self.ledger, end=self.limit())

    def _grace_changed(self):
        pass

    def _observe_snapshot_stop(self):
        # Dead native worker + strict pending is independent of the result
        # queue. Do not let a null/lost callback erase the active operation.
        if self.transport_lease is not None:
            for name, worker in self.workers.items():
                if name not in self.confirmed and (self.transport_lease.expired_strict(name)
                        or (not worker.is_alive() and self.transport_lease.strict_pending(name))):
                    _latch_remote_cleanup()
        if not _snapshot_ledger_stop(self.ledger):
            return False
        lease = self.transport_lease or self.lease
        if lease is not None:
            try:
                lease.stop()
            except Denied:
                self.ledger.fail('REMOTE_CLEANUP_UNCONFIRMED')
        return True

    def _abandon_pending(self):
        if self.transport_lease is not None:
            for name in self.workers:
                if name not in self.confirmed and self.transport_lease.strict_pending(name):
                    _latch_remote_cleanup()
            self._observe_snapshot_stop()

    def poll(self):
        if self._observe_snapshot_stop():
            return
        self._drain_receipts()
        if self._observe_snapshot_stop():
            return
        for n, worker in self.workers.items():
            if self._observe_snapshot_stop():
                return
            if n in self.confirmed or n in self.faults:
                continue
            worker.join(0)
            if not worker.is_alive():
                # SimpleQueue sends synchronously. Drain again after exit so
                # a last legitimate callback is not mistaken for a lost one.
                self._drain_receipts()
                if self._observe_snapshot_stop():
                    return
                _scope.reap_group(worker.pid)
                if n not in self.ledger.rows:
                    self.fail(n, 'OUTCOME_UNKNOWN')
                elif worker.exitcode != 0 or _scope.group_exists(worker.pid):
                    self.fail(n, 'CONTROLLER_WORKER_FAILED')
                elif time.monotonic() >= min(self.ends[n], self.grace.get(n, self.ends[n])):
                    self.fail(n, 'CONTROLLER_TIMEOUT')
                else:
                    if self._observe_snapshot_stop():
                        return
                    self.confirmed.add(n)
                    if self.transport_lease is not None:
                        self.transport_lease.sync(self)
            else:
                now = time.monotonic()
                if n in self.ledger.rows:
                    self.grace.setdefault(n, min(self.ends[n], now + _WORKER_GRACE))
                    if self.transport_lease is not None:
                        self.transport_lease.sync(self)
                    self._grace_changed()
                if now >= min(self.ends[n], self.grace.get(n, self.ends[n])):
                    self.fail(n, 'CONTROLLER_TIMEOUT')

    def finish(self, workers):
        # Observe normal exits before forcing termination, then drain any
        # last callback. A callback received during forced cleanup cannot
        # itself convert an unconfirmed worker into a successful terminal.
        try:
            self.poll()
        except (Exception, SystemExit):
            self.ledger.fail('INVALID_NATIVE_RESULT')
        self._abandon_pending()
        try:
            quiet = _stop_workers(workers)
        except (Exception, SystemExit):
            quiet = False
        try:
            if not self._observe_snapshot_stop():
                _drain(self.queue, self.ledger, end=self.limit())
        except (Exception, SystemExit):
            self.ledger.fail('INVALID_NATIVE_RESULT')
        self._abandon_pending()
        if not quiet:
            self.ledger.fail('CONTROLLER_CLEANUP_UNCONFIRMED')
        for n in self.workers:
            if not quiet or n not in self.confirmed:
                reason = ('CONTROLLER_CLEANUP_UNCONFIRMED' if not quiet else
                          self.faults.get(n, 'CONTROLLER_WORKER_FAILED'))
                if self.transport_lease is not None and self.transport_lease.strict_pending(n):
                    reason = 'REMOTE_CLEANUP_UNCONFIRMED'
                self.ledger.worker_failed(n, reason)
        return quiet


class _ProducerWorkerWave(_WorkerWave):
    """V2 receipt work shares the scheduler's existing deadline."""
    def __init__(self, ledger, queue, phase, lease=None):
        super().__init__(ledger, queue)
        self.phase = phase
        self.lease = lease

    def track(self, name, worker, task_uuid, end):
        super().track(name, worker, task_uuid, end)
        if self.lease is not None and self.lease is not self.transport_lease:
            self.lease.sync(self)

    def _drain_receipts(self):
        # Includes queue read, receipt validation and actual normalization.
        # An exit drain may follow a newly established shorter grace.
        if self.lease is not None and self.ledger.stop is not None:
            return
        with self.phase():
            _drain(self.queue, self.ledger, self._receipt_accepted, end=self.limit())

    def _receipt_accepted(self):
        # Establish grace before another queued receipt can start expensive
        # projection work, not only after the complete queue drain.
        now = time.monotonic()
        for n, worker in self.workers.items():
            if n not in self.confirmed and n not in self.faults and n in self.ledger.rows and worker.is_alive():
                self.grace.setdefault(n, min(self.ends[n], now + _WORKER_GRACE))
        self._grace_changed()
        return None if self.lease is None else self.ledger.stop is None

    def _grace_changed(self):
        if self.transport_lease is not None:
            self.transport_lease.sync(self)
        elif self.lease is not None:
            self.lease.sync(self)
        with self.phase():
            pass

    def poll(self):
        if self._observe_snapshot_stop():
            return
        with self.phase():
            super().poll()
            if self.transport_lease is not None:
                self.transport_lease.sync(self)
            elif self.lease is not None:
                self.lease.sync(self)

    def finish(self, workers):
        # A timeout/cancellation/fatal stop is not permission for another
        # normalization. Even a normal final poll must use the original limit.
        try:
            if not self._observe_snapshot_stop() and self.ledger.stop is None:
                self.poll()
        except _Cancelled:
            self.ledger.fail('INTERRUPTED')
        except _Deadline:
            self.ledger.fail('CONTROLLER_TIMEOUT')
        except (Exception, SystemExit):
            self.ledger.fail('INVALID_NATIVE_RESULT')
        finally:
            self._abandon_pending()
            if self.lease is not None:
                try:
                    self.lease.stop()
                except Denied:
                    self.ledger.fail('REMOTE_CLEANUP_UNCONFIRMED')
            # The phase has unwound. This is the separate bounded termination
            # budget, not a new worker/receipt deadline. Do not consume late
            # receipts after forced termination; retain already validated rows.
            try:
                quiet = _stop_workers(workers)
            except (Exception, SystemExit):
                quiet = False
        self._abandon_pending()
        if not quiet:
            self.ledger.fail('CONTROLLER_CLEANUP_UNCONFIRMED')
        for n in self.workers:
            if not quiet or n not in self.confirmed:
                stopped = self.ledger.stop
                reason = ('CONTROLLER_CLEANUP_UNCONFIRMED' if not quiet else
                          self.faults.get(n, stopped if stopped in ('CONTROLLER_TIMEOUT', 'INTERRUPTED')
                                          else 'CONTROLLER_WORKER_FAILED'))
                if ((self.lease is not None and self.lease.pending(n)) or
                        (self.transport_lease is not None and self.transport_lease.strict_pending(n))):
                    # Controller-group exit is not independent P1 target
                    # cleanup. A missing trusted completion remains fatal.
                    reason = 'REMOTE_CLEANUP_UNCONFIRMED'
                self.ledger.worker_failed(n, reason)
        return quiet


def execute_batch(ctx):
    """One private native batch invocation -> (rc, closed terminal manifest).

    Denied(2/3/4) before dispatch is a preflight rejection, not a run.
    There is no public adapter/transport parameter or live execution grant.
    """
    return _execute_batch(ctx)


def _execute_batch(ctx, producer_session=None, *, workflow=None):
    import threading
    import ctypes
    from ansible import context
    from ansible.executor.task_queue_manager import TaskQueueManager
    from multiprocessing.process import BaseProcess
    require(type(ctx) is _Context and not ctx._batch_used and sys.platform == 'linux'
            and threading.current_thread() is threading.main_thread()
            and threading.active_count() == 1 and not context.CLIARGS.get('extra_vars')
            and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
            and not {signal.SIGALRM, signal.SIGINT, signal.SIGTERM}
            & signal.pthread_sigmask(signal.SIG_BLOCK, ()), 3, 'NATIVE_CONTEXT_UNVERIFIED')
    started = time.monotonic()
    initial_end = started + _GUARD_SECONDS
    try:
        with _absolute_guard(initial_end):
            _check_core_context(ctx, native_transport=False)
    except _Deadline:
        raise Denied(3, 'BATCH_GUARD_TIMEOUT') from None
    if workflow is not None:
        from tools.scan_workflow import _Control
        require(type(workflow) is _Control and workflow.ctx is ctx
                and type(producer_session) is _ProducerSession
                and workflow.session is producer_session, 3, 'NATIVE_CONTEXT_UNVERIFIED')
    _prepare_snapshot_latch()
    _prepare_remote_latch()
    ctx._batch_used = True
    deadline = initial_end
    interrupted = phase_active = fork_critical = False
    active_phase_end = None
    controller_pid = os.getpid()
    handlers = {}
    if producer_session is not None:
        producer_session.handlers = handlers
    tqm = queue = ledger = None
    wave = None
    subreaper = scheduling = False
    libc = ctypes.CDLL(None, use_errno=True)
    old = ctypes.c_int()

    def interrupt(signum, frame):
        nonlocal interrupted
        if os.getpid() != controller_pid:
            return
        if workflow is not None and workflow.frozen:
            workflow.late_interrupted = True
            return
        if interrupted:
            return
        interrupted = True
        # Complete the bounded Store call's ownership/durability handoff
        # before observing cancellation. The original alarm is not renewed.
        if workflow is not None and workflow.storage_active:
            return
        if phase_active and not fork_critical:
            # Disarm before unwinding a bounded child/guard's own finally.
            signal.setitimer(signal.ITIMER_REAL, 0)
            raise _Cancelled()

    @contextlib.contextmanager
    def phase():
        nonlocal phase_active, active_phase_end
        end = min(deadline, time.monotonic() + _GUARD_SECONDS,
                  wave.limit() if wave is not None else float('inf'))
        if interrupted:
            raise _Cancelled()
        if phase_active and producer_session is not None:
            # Polling inside the native pre-fork phase, and drain/grace checks
            # inside a poll, borrow the outer alarm. Never restore a longer
            # timer, renew an expired one, or install another handler.
            end = min(end, active_phase_end)
            remaining = end - time.monotonic()
            timer = signal.getitimer(signal.ITIMER_REAL)[0]
            if remaining <= 0 or timer <= 0:
                raise _Deadline()
            if end < active_phase_end:
                active_phase_end = end
                if remaining < timer:
                    signal.setitimer(signal.ITIMER_REAL, remaining)
            yield active_phase_end
            if interrupted:
                raise _Cancelled()
            if time.monotonic() >= active_phase_end:
                raise _Deadline()
            return
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise _Deadline()
        with _deadline(remaining, lambda: fork_critical or
                       (workflow is not None and workflow.reserving)):
            # Reservation has its own ownership-transfer window. A latched
            # expiration still rejects the reservation, never grants dispatch.
            phase_active = True
            active_phase_end = end
            try:
                if interrupted:
                    raise _Cancelled()
                yield end
            finally:
                end = active_phase_end
                active_phase_end = None
                phase_active = False
        if interrupted:
            raise _Cancelled()
        if time.monotonic() >= end:
            raise _Deadline()

    def poll():
        # Observe independently of the native receipt and even when an
        # earlier failure has already stopped this ledger.
        if (wave._observe_snapshot_stop() if wave is not None else _snapshot_ledger_stop(ledger)):
            return False
        if producer_session is not None:
            if interrupted:
                ledger.fail('INTERRUPTED')
            if time.monotonic() >= deadline:
                ledger.fail('CONTROLLER_TIMEOUT')
            if ledger.stop is not None:
                return False
        if wave is not None:
            wave.poll()
            if wave._observe_snapshot_stop():
                return False
        if interrupted:
            ledger.fail('INTERRUPTED')
        if time.monotonic() >= deadline:
            ledger.fail('CONTROLLER_TIMEOUT')
        return ledger.stop is None

    def queue_one(strategy, host, task, vals, pc, name):
        # Native _queue_task assigns its WorkerProcess to this empty slot
        # before start(). Capture ownership even when queuing raises after
        # fork. Do not interrupt multiprocessing's narrow start receipt.
        nonlocal fork_critical
        slot = strategy._cur_worker
        pending = strategy._pending_results
        require(tqm._workers[slot] is None, 3, 'INVALID_NATIVE_RESULT')
        end = min(deadline, time.monotonic() + budgets[name])
        original_start = BaseProcess.start
        try:
            with phase() as phase_end:
                def start_worker(worker):
                    nonlocal fork_critical
                    # Last observable boundary inside native queueing, after
                    # worker initialization but before the actual child fork.
                    if not poll():
                        raise _Cancelled() if interrupted else Denied(3, 'INVALID_NATIVE_RESULT')
                    require(worker is tqm._workers[slot], 3, 'INVALID_NATIVE_RESULT')
                    launch_end = min(phase_end, wave.limit(),
                                     active_phase_end if producer_session is not None else phase_end)
                    remaining = launch_end - time.monotonic()
                    if remaining <= 0:
                        raise _Deadline()
                    # A newly observed callback may shorten the grace while
                    # native queuing is in progress. Never extend the timer.
                    timer = signal.getitimer(signal.ITIMER_REAL)[0]
                    if timer <= 0:
                        raise _Deadline()
                    if remaining < timer:
                        signal.setitimer(signal.ITIMER_REAL, remaining)
                    if workflow is not None:
                        workflow.check_worker(worker, host, task)
                        workflow.intent(name, min(end, launch_end))
                        # The durable intent is not a start receipt. Recheck
                        # the original proof and every live horizon after I/O.
                        if not poll():
                            raise _Cancelled() if interrupted else Denied(3, 'INVALID_NATIVE_RESULT')
                        try:
                            _guard(ctx, name)
                        except Denied:
                            ledger.fail('GUARD_REJECTED')
                            raise
                        workflow.check_worker(worker, host, task)
                        require(worker is tqm._workers[slot], 3, 'INVALID_NATIVE_RESULT')
                        if not poll():
                            raise _Cancelled() if interrupted else Denied(3, 'INVALID_NATIVE_RESULT')
                    wave.transport_lease.reserve(name, end)
                    isolation = (contextlib.nullcontext() if workflow is None else
                                 workflow.isolate_child(worker))
                    with isolation:
                        if workflow is not None:
                            launch_end = min(launch_end, end, active_phase_end, wave.limit(),
                                             wave.lease.limit(name))
                            remaining = launch_end - time.monotonic()
                            timer = signal.getitimer(signal.ITIMER_REAL)[0]
                            if interrupted:
                                raise _Cancelled()
                            if remaining <= 0 or timer <= 0:
                                raise _Deadline()
                            if remaining < timer:
                                signal.setitimer(signal.ITIMER_REAL, remaining)
                        fork_critical = True
                        try:
                            original_start(worker)
                        except BaseException:
                            if workflow is not None and worker.pid is None:
                                workflow.mark_failure('DISPATCH', 'START_UNCONFIRMED')
                            raise
                        finally:
                            fork_critical = False
                    if interrupted:
                        raise _Cancelled()
                    if time.monotonic() >= launch_end:
                        raise _Deadline()
                BaseProcess.start = start_worker
                transport = (task._uuid, end, wave.transport_lease,
                             ctx._request['run_id'] if producer_session is None else producer_session.run_id)
                boundary = (_worker_boundary(ctx, name, registry, transport=transport) if producer_session is None else
                            _worker_boundary(ctx, name, registry, producer_session.collect,
                                             (task._uuid, end, wave.lease) if producer_session.staged else None,
                                             transport=transport))
                with boundary:
                    strategy._queue_task(host, task, vals, pc)
        finally:
            BaseProcess.start = original_start
            # Outside the interruptible phase: register every actual start
            # before classifying any queue exception or cancellation.
            worker = tqm._workers[slot]
            if worker is not None and worker.pid is not None:
                wave.track(name, worker, task._uuid, end)
        require(worker is not None and worker.pid is not None
                and strategy._pending_results == pending + 1, 3, 'INVALID_NATIVE_RESULT')

    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            handlers[sig] = signal.signal(sig, interrupt)
        # Include the initial native VariableManager projection even when
        # there are no eligible adapters. No provider reload.
        try:
            with phase():
                require(_request(ctx._request) == ctx._request and _source_identity(ctx._source) == ctx._source_id
                        and _project(ctx._inventory, ctx._variables, ctx._request)
                        == (ctx._targets, ctx._flags, ctx._decisions), 4, 'CONNECTION_CONTEXT_DRIFT')
                if producer_session is None:
                    registry = _passive_adapters()
                    require(type(registry) is dict and registry.keys() <= _PASSIVE
                            and all(callable(v) for v in registry.values()), 3, 'INVALID_ADAPTER_REGISTRY')
                    ledger = _Ledger(ctx, registry)
                else:
                    registry, ledger = producer_session.prepare(ctx)
                    if workflow is not None:
                        workflow.check_registry(registry, ledger)
        except _Deadline:
            if not interrupted:
                raise Denied(3, 'BATCH_GUARD_TIMEOUT') from None
            raise _Cancelled()
        names = [n for n in ledger.targets if ledger.eligible[n]]
        if names:
            width = min(ctx._request['forks'], 2)
            budgets = {n: _GUARD_SECONDS + _SSH_SECONDS + (
                producer_session.budget(ledger.eligible[n]) if producer_session is not None else
                (_COMMAND_SECONDS + 1) * len(ledger.eligible[n]))
                + _WORKER_GRACE + 5 for n in names}
            # Initial projection and preflight each have the existing guard
            # cap; account for both in the single absolute invocation budget.
            deadline = started + 2 * _GUARD_SECONDS + sum(2 * _GUARD_SECONDS + budgets[n] for n in names) + 5
            require(libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0
                    and libc.prctl(36, 1, 0, 0, 0) == 0, 3, 'NATIVE_CONTEXT_UNVERIFIED')
            subreaper = True
            try:
                with phase():
                    ctx._preflight()
            except _Deadline:
                if not interrupted:
                    raise Denied(3, 'BATCH_GUARD_TIMEOUT') from None
                raise _Cancelled()
            if workflow is not None:
                try:
                    with phase():
                        workflow.reserve(ledger)
                except _Deadline:
                    workflow.reject('RESERVATION', 'STORAGE_DEADLINE')
            scheduling = True
            # Keep a reference even if native initialization partially fails.
            # TQM installs its own CLI handlers, so restore ours before
            # unmasking on every path; SIGALRM remains unblocked.
            with phase():
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, handlers)
                try:
                    tqm = TaskQueueManager.__new__(TaskQueueManager)
                    tqm.__init__(ctx._inventory, ctx._variables, ctx._loader, {}, forks=width,
                                 run_additional_callbacks=False)
                finally:
                    for sig in handlers:
                        signal.signal(sig, interrupt)
                    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
                tqm._final_q.close()
                queue = tqm._final_q = (_make_queue() if producer_session is None else
                                        _make_queue(producer_session.bridge.valid_receipt))
            with _quiet():
                for offset in range(0, len(names), width):
                    if not poll():
                        break
                    selected = names[offset:offset + width]
                    with phase():
                        tqm._initialize_processes(len(selected))
                        strategy = _queue_strategy(tqm)
                    wave = (_WorkerWave(ledger, queue) if producer_session is None else
                            _ProducerWorkerWave(ledger, queue, phase,
                                _PlatformLease(selected, deadline) if producer_session.staged else None))
                    wave.transport_lease = wave.lease or _PlatformLease(selected, deadline)
                    try:
                        for n in selected:
                            if not poll():
                                break
                            try:
                                with phase():
                                    _guard(ctx, n)
                                if not poll():
                                    break
                                with phase():
                                    play, task, pc = _task(ctx, selected)
                                    host = ctx._inventory.hosts[n]
                                    vals = ctx._variables.get_vars(play=play, host=host, task=task,
                                                                    include_hostvars=False, use_cache=False)
                            except (Denied, _Deadline) as exc:
                                if producer_session is None:
                                    poll()
                                elif isinstance(exc, _Deadline) and time.monotonic() >= min(deadline, wave.limit()):
                                    ledger.fail('CONTROLLER_TIMEOUT')
                                    break
                                ledger.fail('GUARD_REJECTED')
                                break
                            if not poll():
                                break
                            queue_one(strategy, host, task, vals, pc, n)
                        while poll() and len(wave.confirmed) != len(wave.workers):
                            queue._reader.poll(max(0, min(0.02, wave.limit() - time.monotonic(),
                                                          deadline - time.monotonic())))
                    except _Cancelled:
                        ledger.fail('INTERRUPTED')
                    except _Deadline:
                        ledger.fail('CONTROLLER_TIMEOUT')
                    except (Exception, SystemExit):
                        ledger.fail('INVALID_NATIVE_RESULT')
                    finally:
                        if wave.finish(tqm._workers):
                            for worker in tqm._workers:
                                if worker is not None:
                                    worker.close()
                            tqm._workers[:] = []
                        wave = None
                    if interrupted:
                        ledger.fail('INTERRUPTED')
        elif workflow is not None:
            try:
                with phase():
                    workflow.reserve(ledger)
            except _Deadline:
                workflow.reject('RESERVATION', 'STORAGE_DEADLINE')
    except _Cancelled:
        if ledger is None:
            ledger = (_Ledger(ctx, {}) if producer_session is None else
                      producer_session.cancelled_before_prepare(ctx))
            ledger.rows.clear()
        ledger.fail('INTERRUPTED')
    except _Deadline:
        if ledger is None:
            raise Denied(3, 'BATCH_GUARD_TIMEOUT') from None
        ledger.fail('CONTROLLER_TIMEOUT')
    except (Exception, SystemExit):
        if not scheduling:
            raise
        ledger.fail('INVALID_NATIVE_RESULT')
    finally:
        try:
            if tqm is not None:
                workers = getattr(tqm, '_workers', ())
                if workers:
                    try:
                        quiet = _stop_workers(workers)
                    except (Exception, SystemExit):
                        quiet = False
                    if not quiet:
                        ledger.fail('CONTROLLER_CLEANUP_UNCONFIRMED')
                    if wave is not None:
                        wave._abandon_pending()
                    else:
                        _snapshot_ledger_stop(ledger)
                # Native local queue/lockfile closure is bounded separately
                # from process-group termination. Attempt each owned resource
                # even if partial construction or another close failed.
                for resource in ('_final_q', '_connection_lockfile'):
                    obj = getattr(tqm, resource, None)
                    if obj is not None:
                        try:
                            with _deadline(_WORKER_GRACE):
                                obj.close()
                        except (Exception, SystemExit, _Deadline):
                            ledger.fail('CONTROLLER_CLEANUP_UNCONFIRMED')
                tqm.terminate()
        finally:
            if producer_session is None:
                for sig, previous in handlers.items():
                    signal.signal(sig, previous)
            if subreaper:
                require(libc.prctl(36, old.value, 0, 0, 0) == 0, 3, 'NATIVE_CONTEXT_UNVERIFIED')
    if wave is not None:
        wave._observe_snapshot_stop()
    else:
        _snapshot_ledger_stop(ledger)
    if interrupted:
        ledger.fail('INTERRUPTED')
    if producer_session is not None:
        if workflow is not None:
            return producer_session.finish(ctx, ledger, lambda: interrupted, workflow=workflow)
        return producer_session.finish(ctx, ledger, lambda: interrupted)
    return _manifest(ctx, ledger.finish(), ledger.stop)


# I1a: the same guarded queue, worker deadlines and lifecycle, with a distinct
# private receipt path. V1 never consumes a V2 result or its reference limits.
def _v2_base_row(row):
    result = {k: v for k, v in row.items() if k != 'platform'}
    result['collectors'] = [{**c, 'collection_ids': [],
        'reason_code': ('COMMAND_IO_FAILED' if c['reason_code'] == 'COLLECTION_ERROR' else
                        'INVALID_ADAPTER_RESULT' if c['state'] == 'ERROR'
                        and c['collector_id'] in ('pqc_collect_packages', 'pqc_collect_openssl', 'pqc_collect_crypto_policy',
                                                  'pqc_collect_sshd', 'pqc_collect_ssh_host_keys', 'pqc_collect_system_certs')
                        and c['reason_code'] in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT')
                        else c['reason_code'])}
        for c in row['collectors']]
    return result


def _valid_v2_outcome(row, flag, requested, cap):
    if type(row) is not dict or type(row.get('collection_ids')) is not list:
        return False
    ids = row['collection_ids']
    if (len(ids) > cap or any(type(x) is not str or not re.fullmatch(r'c-[0-9a-f]{64}', x) for x in ids)
            or ids != sorted(set(ids))):
        return False
    reduced = {**row, 'collection_ids': []}
    # V2 can report an aggregate collection error without inventing a command
    # rc. Reuse V1's state/rc shape, not its collection-reference capacity.
    if reduced.get('reason_code') == 'COLLECTION_ERROR':
        if reduced.get('state') != 'ERROR' or reduced.get('rc') is not None:
            return False
        reduced['reason_code'] = 'COMMAND_IO_FAILED'
    if (reduced.get('state') == 'ERROR'
            and reduced.get('reason_code') in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT')):
        if (flag not in ('pqc-platform', 'pqc_collect_packages', 'pqc_collect_openssl', 'pqc_collect_crypto_policy',
                         'pqc_collect_sshd', 'pqc_collect_ssh_host_keys', 'pqc_collect_system_certs')
                or reduced.get('rc') is not None or ids):
            return False
        reduced['reason_code'] = 'INVALID_ADAPTER_RESULT'
    return _valid_outcome(reduced, flag, requested) and (row['state'] != 'UNREACHABLE' or not ids)


def _native_b1_scope(ctx, flags):
    # This small value is frozen before dispatch, not derived from results.
    scope = dict(target_ids=list(ctx._targets), flags=copy.deepcopy(flags),
        limits=dict(max_hosts=ctx._request['max_hosts'], forks=ctx._request['forks'],
                    serial=2, ssh_timeout_s=15, command_timeout_s=30),
        profile=ctx._request['profile'])
    authority = ctx._identity_authority()
    if authority is not None:
        scope['inventory_authority_id'] = authority
    return scope


def _native_b1_host(name, flags, projection, facts):
    """Native terminal derivation; the old V2 reducer is intentionally unchanged."""
    from tools import scan_collectors as bridge
    stages, stop = facts['stages'], facts['stop_reason']
    attempted = any(s['start_state'] != 'NOT_STARTED' for s in stages)
    caps = {bridge.PLATFORM: 10, bridge.PACKAGES: 2, bridge.SSL: 261, bridge.POLICY_FLAG: 9,
            bridge.SSHD: 8, bridge.KEYS: 1, bridge.CERT_FLAG: 3, bridge.NGINX: 0, bridge.TLS: 0}
    outcomes = projection.outcomes
    require(outcomes.keys() == set(caps)
            and _valid_v2_outcome(outcomes[bridge.PLATFORM], bridge.PLATFORM, any(flags.values()), 10)
            and all(_valid_v2_outcome(outcomes[f], f, flags[f], caps[f]) for f in _COLLECTORS),
            3, 'INVALID_TERMINAL_MANIFEST')
    if not attempted:
        require(not projection.document['collections'] and not projection.companions
                and all(c['state'] == 'NOT_SCANNED' for c in outcomes.values())
                and (not any(flags.values()) or stop is not None), 3, 'INVALID_NATIVE_RESULT')
        reason = ('INTERRUPTED' if stop == 'INTERRUPTED' else 'GUARD_REJECTED' if stop == 'GUARD_REJECTED'
                  else 'NO_EXECUTABLE_COLLECTORS' if stop in (None, 'NO_EXECUTABLE_COLLECTORS')
                  else 'NOT_DISPATCHED' if stop == 'NOT_DISPATCHED' else 'STOPPED')
        state = 'NOT_ATTEMPTED'
        gap = reason if reason in _OUTCOMES['NOT_SCANNED'] else 'STOPPED'
        outcomes = {f: bridge.outcome(f, c['requested'], 'NOT_SCANNED', gap if c['requested'] else 'DISABLED')
                    for f, c in outcomes.items()}
    else:
        require(any(flags.values()), 3, 'INVALID_NATIVE_RESULT')
        if facts['cleanup_unconfirmed']:
            require(stop in ('REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'),
                    3, 'INVALID_NATIVE_RESULT')
        if projection.special is not None:
            require(stop in (projection.special, 'INTERRUPTED', 'REMOTE_CLEANUP_UNCONFIRMED',
                             'CONTROLLER_CLEANUP_UNCONFIRMED'), 3, 'INVALID_NATIVE_RESULT')
        requested = [outcomes[f] for f in _COLLECTORS if flags[f]]
        complete = (bool(requested) and all(c['state'] in _FULL for c in requested)
                    and outcomes[bridge.PLATFORM]['state'] in _FULL and not facts['ssh_local_halt']
                    and any(s['producer_id'] != bridge.PLATFORM and s['receipt_sha256'] is not None
                            and s['record_index'] is not None for s in stages))
        if stop == 'CONNECTION_FAILED':
            state, reason = 'UNREACHABLE', stop
        elif stop is not None:
            state, reason = 'ERROR', stop
        elif complete:
            state, reason = 'COMPLETE', 'COMPLETE'
        elif any(c['state'] in _VALID for c in requested):
            state, reason = 'PARTIAL', 'INCOMPLETE_COLLECTION'
        else:
            state, reason = 'ERROR', 'NO_VALID_RESULT'
    return dict(target_id=name, attempted=attempted, host_state=state, reason_code=reason,
                collectors=[outcomes[f] for f in _COLLECTORS], platform=outcomes[bridge.PLATFORM])


def _native_b1_manifest(scope, rows, stop):
    # V2-compatible fields, but not the synthetic V2 _host recomputation.
    targets, limits = scope['target_ids'], scope['limits']
    require(type(targets) is list and 1 <= len(targets) <= limits['max_hosts'] <= 10
            and targets == sorted(set(targets)) and [r['target_id'] for r in rows] == targets
            and limits['forks'] in (1, 2) and limits['serial'] == 2
            and limits['ssh_timeout_s'] == 15 and limits['command_timeout_s'] == 30
            and scope['profile'] in ('baseline', 'extended') and (stop is None or stop in _FATAL),
            3, 'INVALID_TERMINAL_MANIFEST')
    refs = [i for r in rows for c in (r['platform'], *r['collectors']) for i in c['collection_ids']]
    require(len(refs) == len(set(refs)), 3, 'INVALID_TERMINAL_MANIFEST')
    state, reason, rc = _run_state(rows, stop)
    return rc, dict(batch_manifest_version=2, target_ids=list(targets), target_count=len(targets),
        limits=copy.deepcopy(limits), profile=scope['profile'], run_state=state, reason_code=reason, hosts=rows)


def validate_producer_manifest(manifest, rc):
    """V2 terminal shape only; exact Evidence binding is a separate check."""
    from tools import scan_collectors as bridge
    require(type(manifest) is dict and type(manifest.get('batch_manifest_version')) is int
            and manifest['batch_manifest_version'] == 2 and type(manifest.get('hosts')) is list
            and 1 <= len(manifest['hosts']) <= 10, 3, 'INVALID_TERMINAL_MANIFEST')
    caps = {bridge.PLATFORM: 10, bridge.PACKAGES: 2, bridge.SSL: 261, bridge.POLICY_FLAG: 9,
            bridge.SSHD: 8, bridge.KEYS: 1, bridge.CERT_FLAG: 3, bridge.NGINX: 0, bridge.TLS: 0}
    reduced = []
    refs = set()
    for row in manifest['hosts']:
        require(type(row) is dict and row.keys() == {'target_id', 'host_state', 'attempted', 'reason_code', 'collectors', 'platform'}
                and type(row['collectors']) is list and len(row['collectors']) == len(_COLLECTORS)
                and all(type(c) is dict and type(c.get('requested')) is bool for c in row['collectors']),
                3, 'INVALID_TERMINAL_MANIFEST')
        flags = {f: c['requested'] for f, c in zip(_COLLECTORS, row['collectors'])}
        require(not flags[bridge.NGINX] and not flags[bridge.TLS]
                and _valid_v2_outcome(row['platform'], bridge.PLATFORM, any(flags.values()), 10)
                and all(_valid_v2_outcome(c, f, flags[f], caps[f]) for c, f in zip(row['collectors'], _COLLECTORS)),
                3, 'INVALID_TERMINAL_MANIFEST')
        # V2 shape only: O2 fatal outcomes must follow retained Platform
        # evidence, not fabricate a standalone fatal SSL projection.
        ssl_rows = [c for c in row['collectors'] if c['collector_id'] in (bridge.PACKAGES, bridge.SSL)
                    and c['requested']]
        ssl_fatal = [c for c in ssl_rows if c['state'] == 'ERROR'
                     and c['reason_code'] in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT')]
        if ssl_fatal:
            require(row['attempted'] and row['reason_code'] in _FATAL
                    and row['platform']['collection_ids']
                    and len(ssl_fatal) == len(ssl_rows)
                    and len({c['reason_code'] for c in ssl_fatal}) == 1,
                    3, 'INVALID_TERMINAL_MANIFEST')
        # CP2-only fatal extension: no Policy references, with prior Platform
        # evidence and no later producer dispatch. V1's outcome grammar stays closed.
        policy_row = next(c for c in row['collectors'] if c['collector_id'] == bridge.POLICY_FLAG)
        if policy_row['state'] == 'ERROR' and policy_row['reason_code'] in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT'):
            # A selected O2 producer must have completed before Policy. Its
            # snapshot projects every requested flag with references; a clean
            # ordinary whole-producer failure instead projects the same error
            # and rc without references. Neither shape proves cleanup itself.
            ssl_complete = not ssl_rows or all(
                c['collection_ids'] and (c['state'] in ('COLLECTED', 'NOT_APPLICABLE', 'PARTIAL',
                                                        'UNKNOWN', 'PERMISSION_DENIED')
                    or (c['state'], c['reason_code']) in (('ERROR', 'COLLECTION_ERROR'),
                                                          ('NOT_SCANNED', 'ADAPTER_NOT_AVAILABLE')))
                for c in ssl_rows)
            ssl_ordinary_failure = bool(ssl_rows) and all(
                c['state'] == 'ERROR' and c['reason_code'] in bridge._STAGE_RPM_FAILURES
                and not c['collection_ids']
                and (c['reason_code'], c['rc']) == (ssl_rows[0]['reason_code'], ssl_rows[0]['rc'])
                for c in ssl_rows)
            require(row['attempted'] and row['reason_code'] in _FATAL
                    and row['platform']['collection_ids'] and (ssl_complete or ssl_ordinary_failure)
                    and all(c['state'] == 'NOT_SCANNED' and not c['collection_ids']
                            for c in row['collectors'] if c['collector_id'] in (bridge.SSHD, bridge.KEYS, bridge.CERT_FLAG)),
                    3, 'INVALID_TERMINAL_MANIFEST')
        # Only the new SSH guard/deadline terminal extension: prior selected
        # producers must have completed, not merely have a plausible state.
        # Existing generic V2 fatal outcomes and V1 retain their grammar.
        ssh_rows = [c for c in row['collectors'] if c['requested']
                    and c['collector_id'] in (bridge.SSHD, bridge.KEYS)]
        ssh_fatal = [c for c in ssh_rows if c['state'] == 'ERROR'
                     and c['reason_code'] in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT')]
        if ssh_fatal:
            def projected(c):
                return bool(c['collection_ids']) and (c['state'] in (
                    'COLLECTED', 'NOT_APPLICABLE', 'PARTIAL', 'UNKNOWN', 'PERMISSION_DENIED')
                    or (c['state'], c['reason_code']) in (('ERROR', 'COLLECTION_ERROR'),
                                                          ('NOT_SCANNED', 'ADAPTER_NOT_AVAILABLE')))
            ssl_complete = all(projected(c) and (len(c['collection_ids']) == 2 if c['collector_id'] == bridge.PACKAGES
                                                else len(c['collection_ids']) >= 5) for c in ssl_rows)
            ssl_ordinary = bool(ssl_rows) and all(
                c['state'] == 'ERROR' and c['reason_code'] in bridge._STAGE_RPM_FAILURES
                and not c['collection_ids'] and (c['reason_code'], c['rc']) ==
                (ssl_rows[0]['reason_code'], ssl_rows[0]['rc']) for c in ssl_rows)
            require(row['attempted'] and row['reason_code'] in _FATAL
                    and projected(row['platform']) and len(row['platform']['collection_ids']) == 10
                    and (ssl_complete or ssl_ordinary)
                    and (not policy_row['requested'] or (projected(policy_row) and len(policy_row['collection_ids']) == 9))
                    and len(ssh_fatal) == len(ssh_rows) and len({c['reason_code'] for c in ssh_fatal}) == 1
                    and all(c['state'] == 'NOT_SCANNED' and not c['collection_ids']
                            for c in row['collectors'] if c['collector_id'] in (bridge.SSHD, bridge.KEYS, bridge.CERT_FLAG)
                            and c not in ssh_fatal), 3, 'INVALID_TERMINAL_MANIFEST')
        cert_row = next(c for c in row['collectors'] if c['collector_id'] == bridge.CERT_FLAG)
        if cert_row['state'] == 'ERROR' and cert_row['reason_code'] in ('GUARD_REJECTED', 'CONTROLLER_TIMEOUT'):
            def projected(c):
                return bool(c['collection_ids']) and (c['state'] in (
                    'COLLECTED', 'NOT_APPLICABLE', 'PARTIAL', 'UNKNOWN', 'PERMISSION_DENIED')
                    or (c['state'], c['reason_code']) in (('ERROR', 'COLLECTION_ERROR'),
                                                          ('NOT_SCANNED', 'ADAPTER_NOT_AVAILABLE')))
            ssl_complete = all(projected(c) and (len(c['collection_ids']) == 2 if c['collector_id'] == bridge.PACKAGES
                                                else len(c['collection_ids']) >= 5) for c in ssl_rows)
            ssl_ordinary = bool(ssl_rows) and all(
                c['state'] == 'ERROR' and c['reason_code'] in bridge._STAGE_RPM_FAILURES
                and not c['collection_ids'] and (c['reason_code'], c['rc']) ==
                (ssl_rows[0]['reason_code'], ssl_rows[0]['rc']) for c in ssl_rows)
            require(row['attempted'] and row['reason_code'] in _FATAL
                    and projected(row['platform']) and len(row['platform']['collection_ids']) == 10
                    and (ssl_complete or ssl_ordinary)
                    and (not policy_row['requested'] or (projected(policy_row) and len(policy_row['collection_ids']) == 9))
                    and all(projected(c) and len(c['collection_ids']) ==
                            (1 if c['collector_id'] == bridge.KEYS else 7) for c in ssh_rows)
                    and not cert_row['collection_ids'], 3, 'INVALID_TERMINAL_MANIFEST')
        ids = [i for c in [row['platform'], *row['collectors']] for i in c['collection_ids']]
        require(len(ids) <= bridge.MAX_REFS and len(ids) == len(set(ids)) and not refs.intersection(ids)
                and (row['attempted'] or (not ids and row['platform']['state'] == 'NOT_SCANNED')),
                3, 'INVALID_TERMINAL_MANIFEST')
        refs.update(ids)
        reduced.append(_v2_base_row(row))
    require(len(refs) <= bridge.MAX_REFS * 10, 3, 'INVALID_TERMINAL_MANIFEST')
    validate_terminal_manifest({**manifest, 'batch_manifest_version': 1, 'hosts': reduced}, rc)
    return None


class _ProducerLedger(_Ledger):
    """Retain validated snapshots independently of the provisional terminal."""
    def __init__(self, ctx, session, eligible):
        self.session = session
        self.targets = ctx._targets
        self.flags = {n: dict(ctx._decisions[n]['requested_flags']) for n in self.targets}
        self.eligible = eligible
        self.started = {}
        self.rows = {n: _blank(n, self.flags[n], 'NO_EXECUTABLE_COLLECTORS')
                     for n in self.targets if not eligible[n]}
        self.stop = None
        self.ids = set()
        self.projections = {}
        self.metrics = {}
        self.wires = {}
        self.wire_total = 0
        self._accept_end = float('inf')

    def accept(self, message):
        require(type(message) is dict and message.keys() == {'target_id', 'task_uuid', 'row'}
                and type(message['target_id']) is str, 3, 'INVALID_NATIVE_RESULT')
        n, receipt = message['target_id'], message['row']
        if n in self.started and n in self.rows:
            # Duplicate receipt invalidates the host terminal, not its
            # previously validated observations. Never continue dispatch.
            self.worker_failed(n, 'INVALID_NATIVE_RESULT')
            raise Denied(3, 'INVALID_NATIVE_RESULT')
        require(n in self.started and n not in self.rows and self.started[n] == message['task_uuid']
                and self.session.bridge.valid_receipt(receipt, n), 3, 'INVALID_NATIVE_RESULT')
        # Only the V2 scheduler may authorize receipt work. In particular,
        # an expired/missing alarm must not turn into a fresh guard interval.
        if signal.getitimer(signal.ITIMER_REAL)[0] <= 0:
            raise _Deadline()
        try:
            envelope = self.session.handoff.read(n, receipt)
            context = {'staged_openssl': True} if self.session.openssl_staged else {}
            if self.session.policy_staged and self.flags[n][self.session.bridge.POLICY_FLAG]:
                context['staged_policy'] = True
            if self.session.ssh_staged and any(self.flags[n][f] for f in (self.session.bridge.SSHD, self.session.bridge.KEYS)):
                context['staged_ssh'] = True
            if self.session.cert_staged and self.flags[n][self.session.bridge.CERT_FLAG]:
                context['staged_cert'] = True
            projection = self.session.bridge.normalize_handoff(envelope, self.session.run_id, n, self.flags[n],
                                                                self.session.started_at, self.session.rules, **context)
        except Exception:
            # Never send a raw parsing/normalizer exception or retained snapshot
            # through the queue. Known earlier valid hosts remain available.
            self.fail('INVALID_NATIVE_RESULT')
            raise Denied(3, 'INVALID_NATIVE_RESULT') from None
        wire = None
        if self.session.retain_wire:
            wire = self.session.bridge.wire_bytes(envelope)
            require(len(wire) == receipt['byte_count'] <= self.session.bridge.MAX_WIRE
                    and hashlib.sha256(wire).hexdigest() == receipt['sha256']
                    and n not in self.wires
                    and self.wire_total + len(wire) <= self.session.bridge.MAX_WIRE * self.session.bridge.MAX_HOSTS,
                    3, 'INVALID_NATIVE_RESULT')
        row = _host(n, True, [projection.outcomes[f] for f in _COLLECTORS], projection.special)
        row['platform'] = projection.outcomes[self.session.bridge.PLATFORM]
        ids = {i for c in [row['platform'], *row['collectors']] for i in c['collection_ids']}
        require(not self.ids & ids, 3, 'INVALID_NATIVE_RESULT')
        merged_ids = self.ids | ids
        metrics = {'typed_bytes': receipt['byte_count'],
                   'ipc_bytes': len(json.dumps(message, separators=(',', ':'), ensure_ascii=True).encode('ascii'))}
        # Prepare all replacement containers outside the masked acceptance
        # section, including retained wire accounting. Rollback restores the
        # original objects, never clears an earlier accepted observation.
        changes = [('ids', merged_ids), ('projections', {**self.projections, n: projection}),
                   ('metrics', {**self.metrics, n: metrics})]
        if wire is not None:
            changes.extend((('wires', {**self.wires, n: wire}),
                            ('wire_total', self.wire_total + len(wire))))
        changes.append(('rows', {**self.rows, n: row}))
        self._accept_observation(tuple(changes), row['reason_code'], timed=True)

    def worker_failed(self, name, reason):
        old = self.rows.get(name, {}).get('platform')
        super().worker_failed(name, reason)
        if old is not None:
            self.rows[name]['platform'] = (_outcome(self.session.bridge.PLATFORM, True, 'ERROR', 'OUTCOME_UNKNOWN')
                                          if old['state'] == 'UNREACHABLE' else old)

    def finish(self):
        rows = super().finish()
        for row in rows:
            if 'platform' not in row:
                enabled = any(self.flags[row['target_id']].values())
                reason = row['reason_code']
                row['platform'] = (_outcome(self.session.bridge.PLATFORM, enabled, 'ERROR', 'OUTCOME_UNKNOWN')
                                   if row['attempted'] else
                                   _outcome(self.session.bridge.PLATFORM, enabled, 'NOT_SCANNED',
                                            'DISABLED' if not enabled else reason if reason in _OUTCOMES['NOT_SCANNED'] else 'STOPPED'))
        return rows


class _ProducerSession:
    def __init__(self, rules):
        from tools import scan_collectors as bridge
        self.bridge = bridge
        self.rules = copy.deepcopy(rules)
        bridge.assessment.validate_rules(self.rules)
        self.handoff = None
        self.run_id = None
        self.started_at = None
        self.handlers = {}
        self.staged = False
        self.openssl_staged = False
        self.policy_staged = False
        self.ssh_staged = False
        self.cert_staged = False
        self.retain_wire = False

    def _identity(self, ctx):
        import uuid
        self.run_id = ctx._request['run_id'] or 'i1a-' + uuid.uuid4().hex
        self.started_at = self.bridge.stamp()

    def prepare(self, ctx):
        self._identity(ctx)
        registry = self.bridge._producer_adapters()
        require(type(registry) is dict and registry.keys() <= set(self.bridge.PRODUCERS)
                and all((k == self.bridge.PLATFORM and callable(v.prepare))
                        if type(v) is self.bridge._PlatformStageAdapter else
                        (k == self.bridge.OPENSSL and callable(v.prepare))
                        if type(v) is self.bridge._OpenSSLStageAdapter else
                        (k == self.bridge.POLICY and callable(v.prepare))
                        if type(v) is self.bridge._PolicyStageAdapter else
                        (k == self.bridge.SSH and callable(v.prepare))
                        if type(v) is self.bridge._SSHStageAdapter else
                        (k == self.bridge.CERT and callable(v.prepare))
                        if type(v) is self.bridge._CertStageAdapter else callable(v)
                        for k, v in registry.items()),
                3, 'INVALID_ADAPTER_REGISTRY')
        self.staged = type(registry.get(self.bridge.PLATFORM)) is self.bridge._PlatformStageAdapter
        self.openssl_staged = type(registry.get(self.bridge.OPENSSL)) is self.bridge._OpenSSLStageAdapter
        self.policy_staged = type(registry.get(self.bridge.POLICY)) is self.bridge._PolicyStageAdapter
        self.ssh_staged = type(registry.get(self.bridge.SSH)) is self.bridge._SSHStageAdapter
        self.cert_staged = type(registry.get(self.bridge.CERT)) is self.bridge._CertStageAdapter
        require(not (self.openssl_staged or self.policy_staged or self.ssh_staged or self.cert_staged) or self.staged,
                3, 'INVALID_ADAPTER_REGISTRY')
        try:
            eligible = {n: self.bridge.requested(ctx._decisions[n]['requested_flags']) for n in ctx._targets}
        except self.bridge.BridgeError:
            raise Denied(2, 'UNSUPPORTED_PRODUCER') from None
        require(all(set(v) <= registry.keys() for v in eligible.values()), 2, 'PRODUCER_ADAPTER_NOT_AVAILABLE')
        # A staged CP2 host must not derive its ordered acquisition from a
        # generic OpenSSL surrogate when that same host requests O2.
        require(not self.policy_staged or self.openssl_staged or
                all(not {self.bridge.POLICY, self.bridge.OPENSSL} <= set(v)
                    for v in eligible.values()), 3, 'INVALID_ADAPTER_REGISTRY')
        require(not self.ssh_staged or all(
            self.bridge.SSH not in v or ((self.bridge.OPENSSL not in v or self.openssl_staged)
                                         and (self.bridge.POLICY not in v or self.policy_staged))
            for v in eligible.values()), 3, 'INVALID_ADAPTER_REGISTRY')
        require(not self.cert_staged or all(
            self.bridge.CERT not in v or ((self.bridge.OPENSSL not in v or self.openssl_staged)
                                         and (self.bridge.POLICY not in v or self.policy_staged)
                                         and (self.bridge.SSH not in v or self.ssh_staged))
            for v in eligible.values()), 3, 'INVALID_ADAPTER_REGISTRY')
        ledger = _ProducerLedger(ctx, self, eligible)
        targets = [n for n in ctx._targets if eligible[n]]
        if targets:
            self.handoff = self.bridge.Handoff(self.run_id, targets)
        return registry, ledger

    def cancelled_before_prepare(self, ctx):
        if self.run_id is None:
            self._identity(ctx)
        return _ProducerLedger(ctx, self, {n: () for n in ctx._targets})

    def budget(self, producers):
        return sum(_platform_budget() if self.staged and p == self.bridge.PLATFORM else
                   _openssl_budget() if self.openssl_staged and p == self.bridge.OPENSSL else
                   _policy_budget() if self.policy_staged and p == self.bridge.POLICY else
                   _ssh_budget() if self.ssh_staged and p == self.bridge.SSH else
                   _cert_budget() if self.cert_staged and p == self.bridge.CERT else
                   _COMMAND_SECONDS + 1 for p in producers)

    def collect(self, name, flags, registry):
        """Called only after the unchanged native per-dispatch/argv guard."""
        b = self.bridge
        flags = copy.deepcopy(flags)
        records = []
        worker = _PLATFORM_WORKER.get()
        if self.staged:
            require(type(worker) is _PlatformWorker and worker.name == name, 3, 'INVALID_NATIVE_RESULT')
        try:
            connected = _connection_witness(name)
        except _Deadline:
            connected = ('CONNECTION_TIMEOUT' if not _TRANSPORT_HOST.get().legacy
                         and not _remote_poisoned() else 'REMOTE_CLEANUP_UNCONFIRMED')
        except Exception:
            connected = 'REMOTE_CLEANUP_UNCONFIRMED'
        if connected not in b.CONNECTIONS:
            connected = 'INVALID_ADAPTER_RESULT'
        if connected == 'CONNECTED':
            platform_snapshot = None
            ssh_requested = self.ssh_staged and any(flags[f] for f in (b.SSHD, b.KEYS))
            cert_requested = self.cert_staged and flags[b.CERT_FLAG]
            for producer in b.requested(flags):
                value = None
                staged_producer = ((self.staged and producer == b.PLATFORM) or
                                   (self.openssl_staged and producer == b.OPENSSL) or
                                   (self.policy_staged and producer == b.POLICY) or
                                   (ssh_requested and producer == b.SSH) or
                                   (cert_requested and producer == b.CERT))
                try:
                    if self.staged and producer == b.PLATFORM:
                        worker.start(self.run_id)
                        value = registry[producer].collect(self.run_id, name, worker.task_uuid,
                                                           worker.invoke, worker.validate)
                        row = worker.validate(b.record, producer, value, flags, platform_snapshot, self.run_id, name)
                        if (((self.openssl_staged and b.OPENSSL in b.requested(flags))
                             or (self.policy_staged and flags[b.POLICY_FLAG]) or ssh_requested or cert_requested)
                                and row['snapshot'] is not None and not b.record_stop(row)):
                            worker.note_platform(row)
                    elif (self.openssl_staged and producer == b.OPENSSL
                          and b._platform_status(platform_snapshot) == 'UNVERIFIED'):
                        worker.start_openssl(self.run_id, flags, platform_snapshot)
                        value = registry[producer].collect(self.run_id, name, worker.task_uuid, flags,
                                                           platform_snapshot, worker.invoke, worker.validate)
                        row = worker.validate(b.record, producer, value, flags, platform_snapshot,
                                              self.run_id, name, staged_openssl=True)
                        require(row['snapshot'] is None or worker.ordinal == len(worker.plan),
                                3, 'INVALID_NATIVE_RESULT')
                        if ((self.policy_staged and flags[b.POLICY_FLAG]) or ssh_requested or cert_requested) and not b.record_stop(row):
                            worker.note_openssl(row)
                    elif self.policy_staged and producer == b.POLICY:
                        worker.start_policy(self.run_id, flags, platform_snapshot)
                        value = registry[producer].collect(self.run_id, name, worker.task_uuid, flags,
                                                           platform_snapshot, worker.invoke, worker.validate)
                        row = worker.validate(b.record, producer, value, flags, platform_snapshot,
                                              self.run_id, name,
                                              gap=value['reason_code'] == 'PLATFORM_GAP', staged_policy=True)
                        require(row['snapshot'] is None or
                                (worker.ordinal == len(worker.plan) and not worker.lease.pending(name)),
                                3, 'INVALID_NATIVE_RESULT')
                        worker.limit(worker.producer_end)
                        if (ssh_requested or cert_requested) and not b.record_stop(row):
                            worker.note_policy(row)
                    elif ssh_requested and producer == b.SSH:
                        worker.start_ssh(self.run_id, flags, platform_snapshot)
                        value = registry[producer].collect(self.run_id, name, worker.task_uuid, flags,
                                                           platform_snapshot, worker.invoke, worker.validate)
                        row = worker.validate(b.record, producer, value, flags, platform_snapshot,
                                              self.run_id, name, gap=value['reason_code'] == 'PLATFORM_GAP',
                                              staged_ssh=True)
                        if row['snapshot'] is not None:
                            worker.note_ssh(row)
                        worker.limit(worker.producer_end)
                    elif cert_requested and producer == b.CERT:
                        worker.start_cert(self.run_id, flags, platform_snapshot)
                        value = registry[producer].collect(self.run_id, name, worker.task_uuid, flags,
                                                           platform_snapshot, worker.invoke, worker.validate)
                        row = worker.validate(b.record, producer, value, flags, platform_snapshot,
                                              self.run_id, name, gap=value['reason_code'] == 'PLATFORM_GAP',
                                              staged_cert=True)
                        if not b.record_stop(row):
                            worker.note_cert(row)
                        worker.limit(worker.producer_end)
                    else:
                        # Legacy single-call surrogate budget unchanged. A
                        # staged host's later producers also observe the lease.
                        seconds = _COMMAND_SECONDS + 1
                        if worker is not None:
                            seconds = worker.limit(time.monotonic() + seconds) - time.monotonic()
                        transport = _TRANSPORT_HOST.get()
                        gap = producer != b.PLATFORM and b._platform_status(platform_snapshot) != 'UNVERIFIED'
                        if not transport.legacy and not gap and transport.connection_failure is not None:
                            # Earlier confirmed connection failure cannot grant
                            # another connection or any later producer command.
                            row = b.failed_record(producer, 'COMMAND_START_FAILED', cleanup=True)
                        elif not transport.legacy and not gap:
                            horizon = transport.host_end if worker is None else worker.limit(worker.host_end)
                            value = transport.command(horizon, producer, lambda: registry[producer](
                                name, copy.deepcopy(flags), copy.deepcopy(platform_snapshot)))
                            row = b.record(producer, value, flags, platform_snapshot, self.run_id, name, gap=False)
                        else:
                            with _deadline(seconds):
                                if gap:
                                    value = dict(reason_code='PLATFORM_GAP', rc=None, cleanup_confirmed=True,
                                                 snapshot=b._gap_snapshot(producer, flags, b._platform_status(platform_snapshot)))
                                else:
                                    value = registry[producer](name, copy.deepcopy(flags), copy.deepcopy(platform_snapshot))
                                row = b.record(producer, value, flags, platform_snapshot, self.run_id, name, gap=gap)
                        if worker is not None:
                            worker.limit(worker.host_end)
                        if (ssh_requested or cert_requested) and producer == b.OPENSSL:
                            # A selected noneligible O2 is an exact typed gap,
                            # not authorization to invoke a generic callable.
                            worker.note_openssl_gap(row, flags, platform_snapshot)
                except _Deadline:
                    transport = _TRANSPORT_HOST.get()
                    clean = (not _remote_poisoned() and not transport.lease.strict_pending(name)
                             if not transport.legacy else staged_producer and not worker.lease.pending(name))
                    row = b.failed_record(producer, 'CONTROLLER_TIMEOUT' if clean else 'REMOTE_CLEANUP_UNCONFIRMED', cleanup=clean)
                except Exception:
                    # A malformed projection is not a successful acquisition.
                    # Only a genuine adapter cleanup receipt permits the less
                    # severe invalid-result classification.
                    transport = _TRANSPORT_HOST.get()
                    clean = ((not _remote_poisoned() and not transport.lease.strict_pending(name))
                             if not transport.legacy else not worker.lease.pending(name) if staged_producer else
                             type(value) is dict and value.get('cleanup_confirmed') is True)
                    row = b.failed_record(producer, 'INVALID_ADAPTER_RESULT' if clean else 'REMOTE_CLEANUP_UNCONFIRMED', cleanup=clean)
                records.append(row)
                if producer == b.PLATFORM:
                    platform_snapshot = row['snapshot']
                    if platform_snapshot is None:
                        break
                if b.record_stop(row, staged_ssh=ssh_requested) or b._host_local_stop(row, staged_ssh=ssh_requested):
                    break
        if worker is not None:
            worker.limit(worker.host_end)
        envelope = dict(handoff_version=b.WIRE_VERSION, run_id=self.run_id, target_id=name,
                        connection=connected, records=records)
        if self.cert_staged and flags[b.CERT_FLAG]:
            if worker is not None:
                with _deadline(worker.limit(worker.host_end) - time.monotonic()):
                    b._cert_handoff_budget(envelope)
            else:
                b._cert_handoff_budget(envelope)
        return self.handoff.write(name, envelope)

    def close(self):
        if self.handoff is not None:
            handoff, self.handoff = self.handoff, None
            try:
                with _deadline(_WORKER_GRACE):
                    return handoff.close()
            except (_Deadline, OSError, self.bridge.BridgeError):
                return False
        return True

    def finish(self, ctx, ledger, interrupted, *, workflow=None):
        if not self.close():
            ledger.fail('CONTROLLER_CLEANUP_UNCONFIRMED')
            for name in ledger.started:
                ledger.worker_failed(name, 'CONTROLLER_CLEANUP_UNCONFIRMED')
        # Freeze only after all original lifecycle and Handoff cleanup
        # decisions. The private path never enters the legacy aggregation.
        cancellation = {signal.SIGINT, signal.SIGTERM}
        mask = None if workflow is None else signal.pthread_sigmask(
            signal.SIG_BLOCK, cancellation)

        def validated_terminal():
            rows = ledger.finish()
            # Use the original B05 classification with platform excluded.
            rc, base = _manifest(ctx, [_v2_base_row(r) for r in rows], ledger.stop)
            manifest = {**base, 'batch_manifest_version': 2, 'hosts': rows}
            validate_producer_manifest(manifest, rc)
            return rows, rc, manifest

        try:
            if interrupted():
                ledger.fail('INTERRUPTED')
            rows, rc, manifest = validated_terminal()
            if workflow is not None:
                pending = cancellation & signal.sigpending()
                if pending and rc != 7:
                    # Cancellation is sticky. Rebuild and validate the rc7
                    # terminal at most once, including arrivals during validation.
                    ledger.fail('INTERRUPTED')
                    rows, rc, manifest = validated_terminal()
                    pending = cancellation & signal.sigpending()
                # The LAST snapshot, after the applicable validation, is the
                # masked linearization point. Consume only that observed set,
                # once per signal, without waiting or sampling it again. New
                # distinguishable pending signals survive to the storage latch
                # on unmask; ordinary same-signal coalescing is unavoidable.
                for sig in sorted(pending):
                    info = signal.sigtimedwait({sig}, 0)
                    require(info is not None and info.si_signo == sig,
                            3, 'NATIVE_CONTEXT_UNVERIFIED')
                workflow.freeze(rc)
        finally:
            if mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        if workflow is not None:
            return workflow.persist(manifest, ledger)
        b = self.bridge
        hosts = [b.host_record(self.run_id, r['target_id'], r['host_state'], r['reason_code']) for r in rows]
        doc = b.document(self.run_id, self.started_at, hosts, manifest['run_state'], b.stamp())
        companions = {}
        for name, projection in ledger.projections.items():
            doc = b._append(doc, projection.document)
            companions[name] = projection.companions
        # Existing validator and evaluator keep their own document limits.
        # No truncation, second evaluator or fake Evidence on overflow.
        try:
            with _deadline(_GUARD_SECONDS):
                b.validate_bindings(manifest, doc, companions, ledger.projections)
                raw = b.evidence.canonical_bytes(doc)
                doc = b.evidence.parse_evidence_bytes(raw)
                assessed = b.assessment.evaluate_document(doc, self.rules)
                assessed = b.evidence.parse_evidence_bytes(b.evidence.canonical_bytes(assessed))
                # Keep the original interrupt handler active throughout the
                # bounded final evaluation. The evaluator's results depend on
                # host/evidence rows, not run_state; only update the run state.
                if interrupted() and rc != 7:
                    ledger.fail('INTERRUPTED')
                    rc, base = _manifest(ctx, [_v2_base_row(r) for r in rows], ledger.stop)
                    manifest = {**base, 'batch_manifest_version': 2, 'hosts': rows}
                    validate_producer_manifest(manifest, rc)
                    doc['run']['run_state'] = assessed['run']['run_state'] = manifest['run_state']
                    b.validate_bindings(manifest, doc, companions, ledger.projections)
                    b.evidence.validate_document(assessed)
        except _Deadline:
            raise Denied(3, 'PRODUCER_VALIDATION_TIMEOUT') from None
        except b.evidence.EvidenceError as exc:
            raise Denied(3, 'PRODUCER_EVIDENCE_SIZE_LIMIT' if exc.code == 'SIZE_LIMIT' else 'INVALID_PRODUCER_PROJECTION') from None
        return rc, manifest, dict(document=doc, assessed=assessed, companions=companions,
                                  handoff_metrics=ledger.metrics)


def execute_producer_batch(ctx, rules):
    """I1a private V2 API -> (rc, manifest, typed Controller bundle).

    No adapter/transport/path argument. Product registry remains empty; the
    only positive route is a trusted test-injected synthetic adapter.
    """
    session = _ProducerSession(rules)
    try:
        return _execute_batch(ctx, session)
    finally:
        # Covers before-dispatch denial and initialization/validation errors.
        try:
            if not session.close():
                raise Denied(3, 'CONTROLLER_CLEANUP_UNCONFIRMED') from None
        finally:
            for sig, previous in session.handlers.items():
                signal.signal(sig, previous)
