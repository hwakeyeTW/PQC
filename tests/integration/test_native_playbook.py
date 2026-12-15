"""N1 only: actual native inventory and list-hosts, never managed execution."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

from tools import pqc_scan as scan

ROOT = Path(__file__).resolve().parents[2]
A, B, C = 'a.example.invalid', 'b.example.invalid', 'outside.example.invalid'
PKG = 'pqc_collect_packages'
SECRET = 'SYNTHETIC_N1_PRIVATE_SENTINEL'


def _script(path, body):
    path.write_text(f'#!{sys.executable}\n' + textwrap.dedent(body), encoding='utf-8')
    path.chmod(0o700)
    return path


@pytest.fixture
def native(tmp_path):
    if importlib.util.find_spec('ansible') is None:
        pytest.skip('actual ansible-core runtime not installed; N1 native evidence unavailable')
    config = tmp_path / 'ansible.cfg'
    config.write_text('[defaults]\nretry_files_enabled = False\n[inventory]\nenable_plugins = yaml\n')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    trap = tmp_path / 'forbidden'
    trace = tmp_path / 'provider.trace'
    # No production environment, credentials, inventory, SSH or external calls.
    env = {'PATH': str(bindir) + os.pathsep + os.environ['PATH'], 'HOME': str(tmp_path),
           'LC_ALL': 'C.UTF-8', 'ANSIBLE_CONFIG': str(config), 'ANSIBLE_NOCOLOR': '1',
           'PYTHONDONTWRITEBYTECODE': '1', 'ANSIBLE_TRANSFORM_INVALID_GROUP_CHARS': 'never',
           'ANSIBLE_COLLECTIONS_SCAN_SYS_PATH': 'false'}
    if 'ANSIBLE_COLLECTIONS_PATH' in os.environ:
        env['ANSIBLE_COLLECTIONS_PATH'] = os.environ['ANSIBLE_COLLECTIONS_PATH']
    for tool in ('ssh', 'scp', 'sftp', 'ssh-agent', 'ssh-add', 'ansible', 'ansible-playbook',
                 'curl', 'wget', 'rpm', 'openssl', 'sshd'):
        _script(bindir / tool, f'''
            from pathlib import Path
            Path({str(trap)!r}).write_text({tool!r})
            raise SystemExit(91)
        ''')
    assert subprocess.run([str(bindir / 'ssh-agent')], env=env, timeout=5).returncode == 91
    assert trap.read_text() == 'ssh-agent'
    trap.unlink()

    def provider(mode='inline', diagnostic=b'', fault=None, overrides=None, collision=False):
        hosts = {A: {PKG: False, 'ansible_password': SECRET}, B: {PKG: True}, C: {}}
        for h, fields in (overrides or {}).items():
            hosts[h].update(fields)
        graph = {'all': {'children': ['g', 'outside'],
                         'vars': {'ansible_connection': 'ssh', PKG: True}},
                 'g': {'hosts': [A], 'children': ['nested']},
                 'nested': {'hosts': [A, B]}, 'outside': {'hosts': [C]}}
        if collision:
            graph['all']['children'].append(A)
            graph[A] = {'hosts': [B]}
        if mode == 'inline':
            graph['_meta'] = {'hostvars': hosts}
        return _script(tmp_path / 'synthetic provider.py', f'''
            import json, os, sys
            from pathlib import Path
            assert all(os.environ.get(k) == v for k, v in {scan.FATAL_ENV!r}.items())
            with open({str(trace)!r}, 'a') as stream:
                stream.write(json.dumps(sys.argv[1:]) + '\\n')
            if {fault!r} == 'nonzero':
                sys.stderr.write({SECRET!r})
                raise SystemExit(7)
            if {fault!r} == 'malformed':
                print('not JSON')
                raise SystemExit(0)
            if sys.argv[1:] == ['--list']:
                value = {graph!r}
            elif len(sys.argv) == 3 and sys.argv[1] == '--host':
                value = {hosts!r}[sys.argv[2]]
            else:
                raise SystemExit(9)
            if {fault!r} == 'effective-cap' and sys.argv[1:] == ['--list']:
                value['_meta']['hostvars'][{A!r}]['synthetic_large'] = 'x' * (32 * 1024 * 1024)
            if {fault!r} == 'residual' and os.fork() == 0:
                import time
                os.close(1); os.close(2)
                time.sleep(35)
                Path({str(trap)!r}).write_text('LATE_CHILD')
                os._exit(0)
            if {fault!r} == 'source-drift' and sys.argv[1:] == ['--list']:
                with open(__file__, 'a') as stream:
                    stream.write('\\n# synthetic source mutation\\n')
            sys.stderr.buffer.write({diagnostic!r})
            print(json.dumps(value))
        ''')

    def calls():
        return [json.loads(row) for row in trace.read_text().splitlines()] if trace.exists() else []

    def reset():
        trace.unlink(missing_ok=True)

    def plan(source, *args, extra_env=None):
        result = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/pqc_scan.py'),
                                 '-i', str(source), *args, '--plan-only'], cwd=ROOT,
                                env=dict(env, **(extra_env or {})), capture_output=True, timeout=40)
        assert SECRET.encode() not in result.stdout + result.stderr
        assert str(tmp_path).encode() not in result.stdout + result.stderr
        assert not trap.exists()
        return result

    yield provider, calls, reset, plan, env, trap, config
    assert not trap.exists()
    assert config.read_text() == '[defaults]\nretry_files_enabled = False\n[inventory]\nenable_plugins = yaml\n'


def _once(calls, mode):
    assert calls[0] == ['--list'] and calls.count(['--list']) == 1
    assert len(calls) == len({tuple(c) for c in calls})
    assert sorted(c[1] for c in calls[1:]) == (sorted((A, B, C)) if mode == 'lookup' else [])
    assert all(c[0] == '--host' and len(c) == 2 for c in calls[1:])


def _ready(result, targets):
    assert result.returncode == 0 and result.stderr == b''
    data = json.loads(result.stdout)
    assert set(data) == set(scan.PUBLIC_FIELDS) and len(data) == 12
    assert data['target_ids'] == targets and data['target_count'] == len(targets)
    assert data['plan_status'] == 'READY' and data['profile_status'] == 'VALIDATED'
    assert data['plan_only'] is True and data['execution_allowed'] is False
    assert data['active_dispatch_allowed'] is False
    return data


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
@pytest.mark.parametrize('diagnostic', [b'', b'[WARNING]: synthetic provider notice\n',
    b'[DEPRECATION WARNING]: synthetic provider notice\n',
    b'/synthetic/provider.py:1: RuntimeWarning: synthetic notice\n  unrelated_source()\n',
    b'unclassified synthetic provider diagnostic\n'])
def test_native_plan_real_provider(native, mode, diagnostic):
    source, calls, reset, plan, _, _, _ = native
    path = source(mode, diagnostic)
    before = path.read_bytes()
    data = _ready(plan(path, '--group', 'g', '--host', A), [A, B])
    assert data['profile_decisions'][A]['requested_flags'][PKG] is False
    assert data['profile_decisions'][B]['requested_flags'][PKG] is True
    _once(calls(), mode)
    reset()
    _ready(plan(path, '--host', A), [A])
    _once(calls(), mode)
    assert path.read_bytes() == before
    # A same-name group is a separate native case: the script plugin can
    # assign variables to that group, not the host, so do not assume the
    # non-collision hostvar precedence oracle applies to it.
    reset()
    collision = source(mode, diagnostic, collision=True)
    _ready(plan(collision, '--host', A), [A])
    _once(calls(), mode)
    reset()
    _ready(plan(collision, '--group', A), [B])
    _once(calls(), mode)


@pytest.mark.parametrize('fault', ['malformed', 'nonzero'])
def test_native_plan_actual_parse_failure(native, fault):
    source, calls, _, plan, _, _, _ = native
    result = plan(source(fault=fault), '--host', A)
    assert (result.returncode, result.stdout, result.stderr) == (3, b'', b'INVENTORY_PROVIDER_ERROR\n')
    assert calls() == [['--list']]


@pytest.mark.parametrize('fault,reason', [('effective-cap', 'INVENTORY_OUTPUT_LIMIT'),
    ('residual', 'INVENTORY_RESIDUAL_PROCESS'), ('source-drift', 'INVENTORY_SOURCE_DRIFT')])
def test_native_plan_owned_bounds(native, fault, reason):
    source, calls, _, plan, _, trap, _ = native
    result = plan(source(fault=fault), '--host', A)
    assert (result.returncode, result.stdout, result.stderr) == (3, b'', (reason + '\n').encode())
    assert calls() == [['--list']] and not trap.exists()


@pytest.mark.parametrize('overrides,reason', [({A: {'ansible_connection': 'local'}}, 'LOCAL_TARGET'),
    ({A: {'ansible_host': '{{ unresolved }}'}}, 'UNRESOLVED_CONNECTION'),
    ({A: {'pqc_target_ids': [C]}}, 'INVENTORY_SCOPE_CONFLICT')])
def test_native_plan_unsafe_effective_selection(native, overrides, reason):
    source, calls, _, plan, _, _, _ = native
    result = plan(source(overrides=overrides), '--host', A)
    assert (result.returncode, result.stdout, result.stderr) == (4, b'', (reason + '\n').encode())
    assert calls() == [['--list']]


def test_native_plan_installed_non_c_locale(native):
    source, calls, _, plan, env, _, _ = native
    # Exercise an actually available locale, not an uninstalled LANG string.
    listed = subprocess.run(['locale', '-a'], env=env, capture_output=True, check=True, timeout=5)
    names = [x for x in listed.stdout.decode('ascii').splitlines() if x not in ('C', 'POSIX')]
    if not names:
        pytest.skip('no installed non-C locale')
    selected = next((x for x in names if x.lower() not in ('c.utf8', 'c.utf-8')), names[0])
    witness = subprocess.run(['locale', 'charmap'], env=dict(env, LC_ALL=selected),
                             capture_output=True, check=True, timeout=5)
    assert witness.stdout.strip() and not witness.stderr
    _ready(plan(source(), '--host', A, extra_env={'LC_ALL': selected}), [A])
    assert calls() == [['--list']]


def test_native_plan_no_vault_start(native, tmp_path):
    source, calls, _, plan, _, trap, _ = native
    password = _script(tmp_path / 'vault-client', f'''
        from pathlib import Path
        Path({str(trap)!r}).write_text('VAULT')
        print('synthetic')
    ''')
    result = plan(source(), '--host', A, extra_env={'ANSIBLE_VAULT_PASSWORD_FILE': str(password)})
    assert (result.returncode, result.stdout, result.stderr) == (3, b'', b'INVENTORY_CONFIG_UNVERIFIED\n')
    assert calls() == [] and not trap.exists()


# Actual PlaybookCLI listing: the only subclass seam is native setup; the
# test disables the connection-only SSH agent startup. No executor/task hook.
# Native get_host_list is called again by PlaybookCLI and --list-hosts prints
# the actual fixed play selection. This is NOT a live or remote-safety test.
_LIST_WITNESS = r'''
import json, sys, os
from pathlib import Path
from contextlib import ExitStack
from ansible import context
from ansible.cli import CLI
from ansible.cli.playbook import PlaybookCLI
from tools import ansible_entry as entry
from tools import pqc_scan as scan
source, playbook, report, cleanup, limit, selector = sys.argv[1:]
raw = json.loads(selector)
request = scan.parse_scope(raw)
class Listing(PlaybookCLI):
    USES_CONNECTION = False
    seen = False
    def _play_prereqs(self):
        assert not self.seen
        self.seen = True
        entry.check_native_options(source, plan_only=False)
        before = entry._source_stamp(source)
        loader, inventory, variables = super()._play_prereqs()
        assert entry._source_stamp(source) == before
        original = CLI.get_host_list
        if limit == '<mismatch>':
            # Targeted negative only: genuine setup above, simulated unexpected
            # native result at the exact-set guard (no executor may be reached).
            CLI.get_host_list = staticmethod(lambda *a, **k: original(*a, **k) + [inventory.hosts['outside.example.invalid']])
        try:
            plan, aliases, path = stack.enter_context(entry.bind_exact_scope(
                source, loader, inventory, variables, request))
        finally:
            CLI.get_host_list = staticmethod(original)
        assert context.CLIARGS['subset'] == '@' + str(path)
        assert variables._inventory is inventory and inventory._loader is loader
        assert path.read_text().splitlines() == list(aliases)
        assert (path.stat().st_mode & 0o777) == 0o600
        assert (path.parent.stat().st_mode & 0o777) == 0o700
        self.limit_path = path
        self.inventory = inventory
        self.aliases = aliases
        Path(report).write_text(json.dumps({'targets': plan['target_ids'], 'aliases': aliases,
                                            'decisions': plan['profile_decisions']}))
        return loader, inventory, variables
args = ['ansible-playbook', '-i', source, playbook, '--list-hosts']
if limit == '<extra-vars>':
    args += ['-e', '{"pqc_target_ids":["outside.example.invalid"]}']
elif limit not in ('<none>', '<mismatch>'):
    args += ['--limit', limit]
cli = Listing(args)
try:
    with ExitStack() as stack:
        rc = cli.run()
        assert cli.seen and {str(h.name) for h in cli.inventory.list_hosts('all')} == set(cli.aliases)
        assert rc in (None, 0)
    assert not cli.limit_path.exists() and not cli.limit_path.parent.exists()
    Path(cleanup).write_text('clean')
except scan.Denied as exc:
    print(exc.reason, file=sys.stderr)
    raise SystemExit(exc.code)
'''


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
@pytest.mark.parametrize('limit,raw,expected,allowed', [
    ('<none>', {'pqc_scan_hosts': [A]}, [A], [A]),
    ('<none>', {'pqc_scan_groups': [A]}, [B], [B]),
    ('all', {'pqc_scan_groups': ['g'], 'pqc_scan_hosts': [A]}, [A, B], [A, B]),
    (B + ',' + C, {'pqc_scan_groups': ['g']}, [A, B], [B]),
    (C, {'pqc_scan_groups': ['g']}, [A, B], []),
    ('@empty', {'pqc_scan_groups': ['g']}, [A, B], []),
    ('<extra-vars>', {'pqc_scan_groups': ['g']}, [A, B], []),
    ('<mismatch>', {'pqc_scan_groups': ['g']}, [A, B], [])])
def test_native_playbook_actual_limit(native, tmp_path, mode, limit, raw, expected, allowed):
    provider, calls, reset, plan, env, _, _ = native
    source = provider(mode, b'[WARNING]: synthetic provider notice\n', collision=True)
    scope_file = tmp_path / 'scope.json'
    scope_file.write_text(json.dumps(raw))
    plan_data = _ready(plan(source, '--scope-file', str(scope_file)), expected)
    _once(calls(), mode)
    reset()
    playbook = tmp_path / 'witness.yml'
    playbook.write_text('- name: N1 listing only\n  hosts: all\n  gather_facts: false\n  tasks: []\n')
    report, cleanup = tmp_path / 'binding.json', tmp_path / 'cleanup'
    if limit == '@empty':
        empty = tmp_path / 'empty-limit'
        empty.write_text('')
        limit = '@' + str(empty)
    result = subprocess.run([sys.executable, '-B', '-c', _LIST_WITNESS, str(source), str(playbook),
                             str(report), str(cleanup), limit, json.dumps(raw)], cwd=ROOT,
                            env=dict(env, **scan.FATAL_ENV), capture_output=True, timeout=40)
    if limit == '<extra-vars>':
        assert (result.returncode, result.stdout) == (2, b'')
        assert b'INVALID_EXTRA_VARS\n' in result.stderr
        assert calls() == [] and not report.exists() and not cleanup.exists()
        return
    _once(calls(), mode)
    if not allowed:
        reason = b'TARGET_NOT_AUTHORIZED\n' if limit == '<mismatch>' else b'EMPTY_SCOPE\n'
        assert result.returncode == 4 and reason in result.stderr
        assert not report.exists() and not cleanup.exists()
        assert b'hosts (' not in result.stdout
    else:
        assert result.returncode == 0, result.stderr.decode(errors='replace')
        actual = json.loads(report.read_text())
        assert actual == {'targets': expected, 'aliases': allowed,
                          'decisions': plan_data['profile_decisions']}
        assert cleanup.read_text() == 'clean'
        listing = result.stdout.decode().splitlines()
        line = next(i for i, row in enumerate(listing) if row.strip().startswith('hosts ('))
        assert listing[line].strip() == f'hosts ({len(allowed)}):'
        assert sorted(row.strip() for row in listing[line + 1:] if row.strip()) == allowed


# Controller boundary unit tests only: these do not count as native proof.
@pytest.mark.parametrize('rc,output,diagnostics,reason', [
    (0, b'{"_meta":{"hostvars":{}}}', b'[ERROR]: synthetic provider warning\n', None),
    (0, b'{"x":1,"x":2}', b'', 'DUPLICATE_INVENTORY_KEY'),
    (0, b'{"x":NaN}', b'', 'INVALID_INVENTORY_JSON'),
    (0, b'\xff', b'', 'INVALID_INVENTORY_JSON'),
    (3, b'{"pqc_entry_failure":"INVENTORY_CONFIG_UNVERIFIED"}', b'', 'INVENTORY_CONFIG_UNVERIFIED'),
    (7, b'{"pqc_entry_failure":"SYNTHETIC_N1_PRIVATE_SENTINEL"}', b'', 'INVENTORY_PROVIDER_ERROR')])
def test_native_inventory_wire(tmp_path, monkeypatch, rc, output, diagnostics, reason):
    path = _script(tmp_path / 'provider', 'raise SystemExit(99)\n')
    monkeypatch.delenv('ANSIBLE_CONFIG', raising=False)
    seen = []
    def bounded(argv, env):
        seen.append((argv, env))
        return rc, output, diagnostics
    monkeypatch.setattr(scan, 'bounded_command', bounded)
    if reason:
        with pytest.raises(scan.Denied) as exc:
            scan.load_native_inventory(str(path))
        assert exc.value.reason == reason and exc.value.code == 3
    else:
        effective, diagnostic = scan.load_native_inventory(str(path))
        assert effective == {'_meta': {'hostvars': {}}}
        assert diagnostic == {'reason_code': 'OPERATIONAL_DIAGNOSTIC_UNKNOWN', 'warning_count': None}
    assert len(seen) == 1 and seen[0][0] == [sys.executable, '-B', str(ROOT / 'tools/ansible_entry.py'), str(path)]
    assert all(seen[0][1][k] == v for k, v in scan.FATAL_ENV.items())


# N2a: private fixed-task witness only. Never activate the product playbook.
_N2A_COLLECTION = ROOT / 'ansible_collections/security/compliance_pqc_readiness'
_N2A_TASKS = ('PQC platform metadata', 'PQC OpenSSL version')


def _n2a_layout(env, layout):
    base = _N2A_COLLECTION if layout == 'collection' else ROOT
    env = dict(env, **scan.FATAL_ENV)
    # Force independently resolved loader paths; standalone does not silently
    # borrow the canonical collection modules or callback.
    runtime_collections = os.environ.get('ANSIBLE_COLLECTIONS_PATH', '')
    env['ANSIBLE_COLLECTIONS_PATH'] = os.pathsep.join(
        p for p in ((str(ROOT) if layout == 'collection' else ''), runtime_collections) if p)
    if layout == 'standalone':
        env.update(ANSIBLE_LIBRARY=str(ROOT / 'plugins/modules'),
                   ANSIBLE_MODULE_UTILS=str(ROOT / 'plugins/module_utils'),
                   ANSIBLE_CALLBACK_PLUGINS=str(ROOT / 'plugins/callback'),
                   ANSIBLE_STDOUT_CALLBACK='pqc_assessment_results')
    else:
        env['ANSIBLE_STDOUT_CALLBACK'] = 'security.compliance_pqc_readiness.pqc_assessment_results'
    return base, env


def _n2a_load_callback():
    path = _N2A_COLLECTION / 'plugins/callback/pqc_assessment_results.py'
    spec = importlib.util.spec_from_file_location('_n2a_test_callback', path)
    plugin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin)
    return plugin


@pytest.mark.parametrize('layout', ['collection', 'standalone'])
def test_n2a_native_syntax_and_disabled(native, layout):
    provider, calls, reset, _, env, trap, _ = native
    base, env = _n2a_layout(env, layout)
    source = provider()
    playbook = base / 'playbooks/pqc_assessment.yml'
    from yaml import safe_load
    definition, = safe_load(playbook.read_text())
    assert definition['gather_facts'] is False and definition['become'] is False
    assert definition['serial'] == 2 and definition['strategy'] == 'linear'
    assert definition['tasks'][0]['when'] is False
    tasks = definition['tasks'][0]['block']
    assert [t['name'] for t in tasks] == list(_N2A_TASKS)
    assert all(t['no_log'] is True and t['become'] is False for t in tasks)
    for part in ('playbooks/pqc_assessment.yml', 'plugins/callback/pqc_assessment_results.py'):
        canonical, mirror = _N2A_COLLECTION / part, ROOT / part
        assert canonical.read_bytes() == mirror.read_bytes()
        assert (canonical.stat().st_mode & 0o777) == (mirror.stat().st_mode & 0o777) == 0o644
    cli = str(Path(sys.executable).with_name('ansible-playbook'))
    # Actual installed executable, not the negative PATH tripwire.
    cmd = [cli, '-i', str(source), str(playbook), '--forks', '2']
    result = subprocess.run(cmd + ['--syntax-check'], env=env, cwd=ROOT, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    _once(calls(), 'inline')
    for extra in ([], ['--start-at-task', _N2A_TASKS[0], '--skip-tags', 'always',
                       '-e', '{"pqc_assessment_enabled":true}']):
        reset()
        result = subprocess.run(cmd + extra, env=env, cwd=ROOT, capture_output=True, timeout=30)
        # The guard fails normally; even starting directly at the fixed
        # collector leaves the literal false block condition in force.
        assert result.returncode == (0 if extra else 2), result.stderr.decode(errors='replace')
        assert not trap.exists() and SECRET.encode() not in result.stdout + result.stderr
        _once(calls(), 'inline')


_N2A_WITNESS = r'''
import json, os, sys
from contextlib import ExitStack
from pathlib import Path
from ansible.cli.playbook import PlaybookCLI
from ansible.plugins.loader import callback_loader, module_loader
from ansible import context
from tools import ansible_entry as entry
from tools import pqc_scan as scan
source, playbook, stage, expected_root, outcome = sys.argv[1:]
root = Path(expected_root)
class Witness(PlaybookCLI):
    USES_CONNECTION = False
    def _play_prereqs(self):
        entry.check_native_options(source, plan_only=False)
        stamp = entry._source_stamp(source)
        loader, inventory, variables = super()._play_prereqs()
        assert entry._source_stamp(source) == stamp
        request = scan.parse_scope({'pqc_scan_hosts': ['a.example.invalid']})
        plan, aliases, path = stack.enter_context(entry.bind_exact_scope(
            source, loader, inventory, variables, request))
        assert aliases == ('a.example.invalid',) and plan['target_ids'] == list(aliases)
        assert variables._inventory is inventory and inventory._loader is loader
        self.limit = path
        # Only the synthetic local witness, AFTER N1 selection. Not a product
        # transport override or authorization token; the actual fixed playbook
        # stays disabled. The outside inventory alias remains unselected.
        host = inventory.hosts[aliases[0]]
        host.set_variable('ansible_connection', 'local')
        host.set_variable('ansible_python_interpreter', sys.executable if outcome != 'failed'
                          else str(Path(playbook).parent / 'no-such-python'))
        callback_name = os.environ['ANSIBLE_STDOUT_CALLBACK']
        cls = callback_loader.get(callback_name, class_only=True)
        assert Path(cls._original_path).resolve() == root / 'plugins/callback/pqc_assessment_results.py'
        plugin = sys.modules[cls.__module__]
        mod, fixed_stage, register = plugin.TASKS[stage]
        found = module_loader.find_plugin_with_context(mod, collection_list=[
            'security.compliance_pqc_readiness', 'ansible.legacy'])
        assert found.resolved and Path(found.plugin_resolved_path).resolve() == root / 'plugins/modules' / (mod + '.py')
        self.receiver = plugin.ResultReceiver(inventory, variables, aliases, [stage])
        self.callback_class = cls
        cls.bind(self.receiver)
        return loader, inventory, variables
cli = Witness(['ansible-playbook', '-i', source, playbook, '--forks', '2'])
with ExitStack() as stack:
    rc = cli.run()
    assert cli.callback_class._pending_receiver is None, 'callback did not load'
    complete, rows = cli.receiver.finish()
    assert complete and len(rows) == 1 and not cli.receiver.invalid
    row = rows['a.example.invalid', stage]
    if outcome == 'failed':
        assert rc != 0 and row['status'] == 'FAILED' and row['receipt'] is None
    else:
        assert rc == 0 and row['status'] == 'RECEIPT' and row['reason_code'] == 'COMMAND_OK'
        receipt = row['receipt']
        assert receipt['stage'] in ('metadata', 'version') and receipt['rc'] == 0
        if receipt['stage'] == 'metadata':
            assert receipt['payload']['facts_state'] == 'OK'
            assert receipt['payload']['facts'] and receipt['payload']['tools']
        else:
            # Actual typed tool result: do not require an installed OpenSSL
            # on all controllers, nor equate version with PQC support.
            assert receipt['payload']['state'] in ('COLLECTED', 'UNKNOWN', 'ERROR', 'PERMISSION_DENIED')
            if receipt['payload']['state'] == 'COLLECTED':
                assert len(receipt['payload']['rows']) == 1
assert not cli.limit.exists() and not cli.limit.parent.exists()
print('N2A_WITNESS_OK', row['status'], receipt['payload'].get('state', 'METADATA') if outcome != 'failed' else 'NATIVE_FAILURE')
'''


@pytest.mark.parametrize('layout,stage,outcome', [
    ('collection', _N2A_TASKS[0], 'ok'),
    ('standalone', _N2A_TASKS[1], 'ok'),
    ('collection', _N2A_TASKS[0], 'failed'),
])
def test_n2a_native_fixed_task_result(native, tmp_path, layout, stage, outcome):
    provider, calls, _, _, env, trap, _ = native
    base, env = _n2a_layout(env, layout)
    source = provider()
    from yaml import safe_load, safe_dump
    fixed, = safe_load((base / 'playbooks/pqc_assessment.yml').read_text())
    selected, = [t for t in fixed['tasks'][0]['block'] if t['name'] == stage]
    # Separate single fixed-stage witness. This does NOT invent eligibility
    # on Debian or assert that metadata authorizes the OpenSSL stage.
    witness = tmp_path / 'fixed-stage-witness.yml'
    witness.write_text(safe_dump([dict(name='N2a isolated task witness', hosts='all',
        gather_facts=False, become=False, strategy='linear', serial=2,
        collections=fixed['collections'], tasks=[selected])]))
    result = subprocess.run([sys.executable, '-B', '-c', _N2A_WITNESS, str(source), str(witness),
                             stage, str(base), outcome], cwd=ROOT, env=env,
                            capture_output=True, timeout=50)
    assert SECRET.encode() not in result.stdout + result.stderr
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    assert result.stdout.startswith(b'N2A_WITNESS_OK '), result.stdout
    assert len(result.stdout.strip().splitlines()) == 1
    # Only the closed synthetic witness status, never the receipt or raw output.
    print(result.stdout.decode('ascii').strip())
    assert b'"receipt"' not in result.stdout + result.stderr
    _once(calls(), 'inline')
    assert not trap.exists()


@pytest.mark.parametrize('fault', ['valid-failure', 'wrong-host', 'wrong-task', 'wrong-stage',
    'foreign-task-uuid', 'duplicate', 'missing', 'oversize', 'invalid', 'failed', 'unreachable',
    'skipped', 'unknown-status', 'no-stats', 'stale-register', 'foreign-host-object',
    'unknown-cleanup', 'missing-event', 'wrong-event-stage', 'wrong-event-args',
    'post-stats-event', 'duplicate-stats', 'wrong-start-args'])
def test_n2a_receiver_boundary(fault):
    if importlib.util.find_spec('ansible') is None:
        pytest.skip('actual ansible-core runtime not installed')
    from types import SimpleNamespace as NS
    plugin = _n2a_load_callback()
    name = _N2A_TASKS[1]
    module, stage, register = plugin.TASKS[name]
    host, outside = NS(name=A), NS(name=C)
    inventory = NS(hosts={A: host, C: outside})
    cache = {}
    variables = NS(_inventory=inventory, _nonpersistent_fact_cache=cache)
    receipt = dict(format=1, stage=stage, reason_code='COMMAND_FAILED', rc=1,
                   cleanup_confirmed=True, payload=None)
    if fault == 'stale-register':
        cache[A] = {register: {'changed': False, 'receipt': receipt}}
        with pytest.raises(ValueError, match='INVALID_ADAPTER_RESULT'):
            plugin.ResultReceiver(inventory, variables, [A], [name])
        return
    receiver = plugin.ResultReceiver(inventory, variables, [A], [name])
    task = NS(name=name, action=module, args={'stage': stage}, register=register,
              no_log=True, become=False, delegate_to=None, loop=None, async_val=0,
              ignore_errors=False, ignore_unreachable=False, implicit=False, _uuid='fixed-uuid')
    if fault == 'wrong-start-args':
        task.args['_ansible_no_log'] = False
    receiver.task_start(task)
    event = NS(task=task, host=host)
    status = {'failed': 'FAILED', 'unreachable': 'UNREACHABLE', 'skipped': 'SKIPPED',
              'unknown-status': 'ARBITRARY'}.get(fault, 'OK')
    if fault == 'wrong-host':
        event.host = outside
    if fault == 'foreign-host-object':
        event.host = NS(name=A)
    if fault == 'wrong-task':
        event.task = NS(**dict(vars(task), name='Foreign task'))
    if fault == 'foreign-task-uuid':
        event.task = NS(**dict(vars(task), _uuid='foreign'))
    if fault == 'wrong-stage':
        receipt['stage'] = 'providers'
    if fault == 'wrong-event-stage':
        event.task = NS(**dict(vars(task), args={'stage': 'providers'}))
    if fault == 'wrong-event-args':
        event.task = NS(**dict(vars(task), args={'stage': stage, 'command': 'unexpected'}))
    if fault == 'unknown-cleanup':
        receipt.update(reason_code='REMOTE_CLEANUP_UNCONFIRMED', rc=None, cleanup_confirmed=False)
    if fault == 'oversize':
        receipt['payload'] = 'x' * 16385
    if fault == 'invalid':
        receipt['rc'] = True
    if fault == 'post-stats-event':
        receiver.stats(None)
    if fault != 'missing-event':
        receiver.event(status, event)
    if fault == 'duplicate':
        receiver.event(status, event)
    if fault != 'missing':
        cache[A] = {register: {'changed': False, 'receipt': receipt,
                                'stdout': SECRET}}
    if fault not in ('no-stats', 'post-stats-event'):
        receiver.stats(None)
    if fault == 'duplicate-stats':
        receiver.stats(None)
    complete, rows = receiver.finish()
    row = rows[A, name]
    assert SECRET not in repr(rows)
    if fault == 'valid-failure':
        assert complete and row['status'] == 'FAILED' and row['rc'] == 1
    elif fault == 'unknown-cleanup':
        assert not complete and row['status'] == 'UNKNOWN'
        assert row['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert row['receipt']['cleanup_confirmed'] is False
    elif fault in ('failed', 'unreachable', 'skipped'):
        assert complete and row['status'] == status and row['receipt'] is None and row['rc'] is None
    else:
        assert not complete and row['status'] == 'UNKNOWN' and row['receipt'] is None
    with pytest.raises(ValueError, match='INVALID_ADAPTER_RESULT'):
        receiver.finish()
