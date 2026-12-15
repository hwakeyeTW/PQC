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
