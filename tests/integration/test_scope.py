"""Native synthetic Inventory, scope/profile plans and no managed dispatch."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import textwrap

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / 'tools/pqc_scan.py'
FIXTURE = ROOT / 'tests/fixtures/inventory_synthetic.py'
CONFIG = ROOT / 'ansible.cfg'
A, B, C, D = [f'host-{letter}.example.invalid' for letter in 'abcd']
SECRET = 'SYNTHETIC_SECRET_SENTINEL'
PKG = 'pqc_collect_packages'
SSL = 'pqc_collect_openssl'
TLS = 'pqc_collect_tls_services'
NGINX = 'pqc_collect_nginx_certs'
PROFILE_POLICY = ROOT / 'config/scan_profiles.yml'
PROFILE_MODULE = ROOT / ('ansible_collections/security/compliance_pqc_readiness/'
                         'plugins/modules/resolve_scan_profile.py')
FLAG_KEYS = {f'pqc_collect_{name}' for name in (
    'packages', 'openssl', 'sshd', 'ssh_host_keys', 'system_certs',
    'crypto_policy', 'nginx_certs', 'tls_services')}
SPEC = importlib.util.spec_from_file_location('pqc_scan', LAUNCHER)
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)


def legacy_plan_command(launcher, args):
    """Historical NEF helper oracle, never a product fallback."""
    code = """
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('pqc_scan', sys.argv[1])
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
try:
    source, request = scan.parse_cli(sys.argv[2:])
    plan = scan.build_plan(scan.load_effective_inventory(source), request)
    print(json.dumps({k: plan[k] for k in scan.PUBLIC_FIELDS}, sort_keys=True))
except scan.Denied as exc:
    print(exc.reason, file=sys.stderr)
    raise SystemExit(exc.code)
except (OSError, ValueError, RecursionError, KeyboardInterrupt):
    print('INVENTORY_TOOL_ERROR', file=sys.stderr)
    raise SystemExit(3)
"""
    return [sys.executable, '-B', '-c', code, str(launcher), *args]


def snapshot(path):
    return hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode)


def request(hosts=(), groups=(), **kwargs):
    return scan.parse_scope(dict(pqc_scan_hosts=list(hosts), pqc_scan_groups=list(groups), **kwargs))


def basic_inventory():
    return {'_meta': {'hostvars': {A: {'ansible_connection': 'ssh'}, B: {}, C: {}}},
            'all': {'children': ['g', 'outside', 'ungrouped', 'empty']},
            'g': {'children': ['sub'], 'hosts': [A]}, 'sub': {'hosts': [A, B]},
            'outside': {'hosts': [C]}}


def reject(call, code, reason=None):
    with pytest.raises(scan.Denied) as exc:
        call()
    assert exc.value.code == code
    if reason:
        assert exc.value.reason == reason


def script(path, body):
    path.write_text(f'#!{sys.executable}\n' + textwrap.dedent(body), encoding='utf-8')
    path.chmod(0o700)
    return path


@pytest.fixture
def native(tmp_path):
    """Trace actual installed Ansible CLI, and detect every forbidden executable."""
    real = {name: shutil.which(name) for name in ('ansible-inventory', 'ansible-config', 'ansible-playbook')}
    assert all(real.values()), 'Required actual Ansible tools are missing'
    work = tmp_path / 'bin'
    work.mkdir()
    trace, traps, provider_trace = [tmp_path / n for n in ('native.trace', 'forbidden.trace', 'provider.trace')]
    env = dict(os.environ)
    env.update(PATH=str(work) + os.pathsep + env['PATH'], ANSIBLE_CONFIG=str(CONFIG),
               ANSIBLE_NOCOLOR='1', PYTHONDONTWRITEBYTECODE='1')
    for name in ('ansible-inventory', 'ansible-config'):
        script(work / name, f'''
            import json, os, sys
            with open({str(trace)!r}, 'a') as log:
                log.write(json.dumps([{name!r}, sys.argv[1:], {{k: os.environ.get(k) for k in {list(scan.FATAL_ENV)!r}}}]) + '\\n')
            os.execv({real[name]!r}, [{real[name]!r}] + sys.argv[1:])
        ''')
    for name in ('ssh', 'scp', 'sftp', 'ansible', 'ansible-playbook', 'curl', 'wget', 'openssl', 'sshd', 'rpm'):
        script(work / name, f'''
            import sys
            with open({str(traps)!r}, 'a') as log:
                log.write({name!r} + '\\n')
            sys.exit(91)
        ''')
    # Positive controls prove the detector sees transport, play/collector and probe tools.
    for name in ('ssh', 'ansible-playbook', 'openssl'):
        assert subprocess.run([str(work / name)], env=env, capture_output=True, timeout=5).returncode == 91
    assert traps.read_text() == 'ssh\nansible-playbook\nopenssl\n'
    traps.unlink()
    original = {p: snapshot(p) for p in (FIXTURE, CONFIG, PROFILE_POLICY, PROFILE_MODULE)}
    provider = script(tmp_path / 'synthetic provider.py', f'''
        import json, os, runpy, sys
        f = runpy.run_path({str(FIXTURE)!r})
        mode = os.environ.get('PQC_SYNTHETIC_INVENTORY_MODE', 'inline')
        assert all(os.environ.get(k) == v for k, v in {scan.FATAL_ENV!r}.items())
        with open({str(provider_trace)!r}, 'a') as log:
            log.write(json.dumps(sys.argv[1:]) + '\\n')
        hostvars = f['hostvars']()
        for h, values in hostvars.items():
            values['ansible_connection'] = 'ssh'
            values['ansible_password'] = {SECRET!r}
        hostvars[{B!r}][{PKG!r}] = 'false'
        hostvars[{A!r}][{SSL!r}] = True
        if sys.argv[1:] == ['--list']:
            data = f['inventory'](mode)
            if mode != 'empty':
                data['pqc_targets']['vars'][{PKG!r}] = True
                if mode == 'inline':
                    data['_meta']['hostvars'] = hostvars
        elif len(sys.argv) == 3 and sys.argv[1] == '--host':
            data = hostvars.get(sys.argv[2], {{}})
        else:
            sys.exit(9)
        print(json.dumps(data))
    ''')
    original[provider] = snapshot(provider)
    def launch(*args, source=provider, mode='inline', extra_env=None, launcher=LAUNCHER, cwd=ROOT,
               legacy=False):
        argv = ['-i', str(source), *args]
        command = legacy_plan_command(launcher, argv) if legacy else [sys.executable, str(launcher), *argv]
        result = subprocess.run(command,
                                cwd=cwd, env=dict(env, PQC_SYNTHETIC_INVENTORY_MODE=mode, **(extra_env or {})),
                                capture_output=True, timeout=65)
        assert SECRET.encode() not in result.stdout + result.stderr
        assert str(tmp_path).encode() not in result.stdout + result.stderr
        assert not traps.exists(), 'unexpected managed execution or service tool'
        return result
    def records(path):
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    yield {'launch': launch, 'provider': provider, 'env': env, 'trace': trace,
           'records': lambda: records(trace), 'provider_records': lambda: records(provider_trace),
           'bin': work, 'real': real, 'traps': traps}
    assert all(snapshot(p) == before for p, before in original.items())
    assert not traps.exists()


def assert_ready(result, targets, profile='baseline'):
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    assert result.stderr == b''
    plan = json.loads(result.stdout)
    # Independent field list: no extra raw inputs or replayable authorization.
    scope = {'scope_plan_version': 1, 'plan_status': 'READY', 'reason_code': 'TARGET_PLAN_READY',
             'plan_only': True, 'execution_allowed': False, 'active_dispatch_allowed': False,
             'target_ids': targets, 'target_count': len(targets)}
    profile_fields = {'profile_decision_version', 'profile', 'profile_status', 'profile_decisions'}
    assert set(plan) == set(scope) | profile_fields == set(scan.PUBLIC_FIELDS)
    assert {k: plan[k] for k in scope} == scope
    status, reason = ('DEFERRED', 'ACTIVE_NOT_AVAILABLE_V2_0') if profile == 'active' else ('VALIDATED', 'PLAN_ONLY')
    assert type(plan['profile_decision_version']) is int and plan['profile_decision_version'] == 1
    assert plan['profile'] == profile and plan['profile_status'] == status
    assert set(plan['profile_decisions']) == set(targets)
    for decision in plan['profile_decisions'].values():
        assert set(decision) == {'profile_decision_version', 'profile', 'decision', 'reason_code',
                                 'plan_only', 'requested_flags', 'per_collector',
                                 'active_intent_validated', 'active_dispatch_allowed', 'execution_allowed'}
        assert type(decision['profile_decision_version']) is int and decision['profile_decision_version'] == 1
        assert (decision['profile'], decision['decision'], decision['reason_code']) == (profile, status, reason)
        assert decision['plan_only'] is True
        assert decision['execution_allowed'] is False and decision['active_dispatch_allowed'] is False
        assert decision['active_intent_validated'] is (profile == 'active')
        flags, rows = decision['requested_flags'], decision['per_collector']
        assert set(flags) == FLAG_KEYS and all(type(v) is bool for v in flags.values())
        assert len(rows) == len(FLAG_KEYS) and {row['id'] for row in rows} == FLAG_KEYS
        for row in rows:
            assert set(row) == {'id', 'requested', 'allowed_by_profile', 'planned_scope',
                                'request_source', 'collection_state', 'reason_code'}
            assert row['requested'] is flags[row['id']] and type(row['allowed_by_profile']) is bool
            assert row['collection_state'] == 'NOT_SCANNED'
            assert row['planned_scope'] in ('baseline', 'extended', 'active')
            assert row['request_source'] in ('PROFILE_DEFAULT', 'RUN', 'INVENTORY_EFFECTIVE', 'NARROWED')
            assert row['reason_code'] in ('DISABLED_BY_USER', 'DISABLED_BY_PROFILE', 'NARROWED_BY_INVENTORY',
                                          'PLAN_ONLY', 'ADAPTER_NOT_AVAILABLE', 'ACTIVE_NOT_AVAILABLE_V2_0')
    return plan


def assert_denied(result, rc, reason):
    assert result.returncode == rc
    assert result.stdout == b''
    assert result.stderr == (reason + '\n').encode()


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
def test_native_nested_scope_and_effective_flags(native, monkeypatch, mode):
    for key, value in native['env'].items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv('PQC_SYNTHETIC_INVENTORY_MODE', mode)
    # Actual native CLI uses one explicit source even if config/env names another.
    monkeypatch.setenv('ANSIBLE_INVENTORY', '/not-a-real-inventory')
    data = scan.load_effective_inventory(str(native['provider']))
    assert data['_meta']['hostvars'][B]['fixture_precedence'] == 'host'
    assert data['_meta']['hostvars'][A]['fixture_precedence'] == 'group'
    plan = scan.build_plan(data, request([B], ['pqc_targets', 'fixture_a'],
                                       pqc_collect_packages=False, pqc_run_id='Run_1'))
    assert plan['target_ids'] == [A, B, C] and D not in plan['target_ids']
    assert plan['run_flags'] == {PKG: False}
    assert plan['inventory_flags'] == {A: {PKG: True, SSL: True}, B: {PKG: False}, C: {PKG: True}}
    assert plan['inventory_flags_source'] == 'INVENTORY_EFFECTIVE'
    assert plan['limits'] == {'max_hosts': 10, 'forks': 2, 'serial': 2,
                              'ssh_timeout_s': 15, 'command_timeout_s': 30}
    assert SECRET not in json.dumps(plan) and 'ansible_password' not in json.dumps(plan)
    assert not plan['execution_allowed'] and not plan['active_dispatch_allowed']
    assert native['records']() == [
        ['ansible-config', ['dump', '--format', 'json'], scan.FATAL_ENV],
        ['ansible-inventory', ['-i', str(native['provider']), '--list'], scan.FATAL_ENV]]
    calls = native['provider_records']()
    assert calls.count(['--list']) == 1
    if mode == 'lookup':
        assert sorted(a[1] for a in calls if a[0] == '--host') == [A, B, C, D]
    else:
        assert calls == [['--list']]
    old_records, old_calls = native['records'](), native['provider_records']()
    current = assert_ready(native['launch']('--group', 'pqc_targets', '--host', B, '--plan-only', mode=mode),
                           [A, B, C])
    assert current['profile_decisions'][B]['requested_flags'][PKG] is False
    assert current['profile_decisions'][A]['requested_flags'][SSL] is True
    # The current public entry uses the actual native context once, not the
    # external diagnostic shims exercised by the preceding historical helper.
    assert native['records']() == old_records
    new_calls = native['provider_records']()[len(old_calls):]
    assert new_calls[0] == ['--list'] and new_calls.count(['--list']) == 1
    assert len(new_calls) == len({tuple(c) for c in new_calls})
    assert sorted(c[1] for c in new_calls[1:]) == ([A, B, C, D] if mode == 'lookup' else [])


@pytest.mark.parametrize('args,targets', [(['--host', A], [A]), (['--group', 'fixture_b'], [B, C])])
def test_native_literal_selection(native, args, targets):
    assert_ready(native['launch'](*args, '--plan-only'), targets)


@pytest.mark.parametrize('alias', [False, True])
def test_native_scope_file(native, tmp_path, alias):
    scope = tmp_path / 'scope.yml'
    scope.write_text('pqc_scan_groups: [fixture_a]\npqc_max_hosts: 2\npqc_collect_packages: "FALSE"\n'
                     'pqc_scan_profile: extended\npqc_active_opt_in: false\npqc_active_endpoints: []\n')
    before = snapshot(scope)
    args = ['-e', '@' + str(scope)] if alias else ['--scope-file', str(scope)]
    plan = assert_ready(native['launch'](*args, '--plan-only', '--forks', '1'), [A, B], 'extended')
    assert all(not d['requested_flags'][PKG] and d['requested_flags'][NGINX]
               for d in plan['profile_decisions'].values())
    assert snapshot(scope) == before


@pytest.mark.parametrize('args,rc,reason', [
    (['--host', 'HOST-A.example.invalid'], 4, 'UNKNOWN_TARGET'),
    (['--group', A], 4, 'UNKNOWN_TARGET'),
    (['--host', 'fixture_a'], 4, 'UNKNOWN_TARGET'),
    (['--group', 'missing'], 4, 'UNKNOWN_TARGET'),
])
def test_native_unknown(native, args, rc, reason):
    assert_denied(native['launch'](*args, '--plan-only'), rc, reason)


def test_native_empty_local_and_cap(native, tmp_path):
    assert_denied(native['launch']('--group', 'pqc_targets', '--plan-only', mode='empty'), 4, 'EMPTY_SCOPE')
    assert_denied(native['launch']('--host', A, '--plan-only', source=FIXTURE), 4, 'LOCAL_TARGET')
    hosts = [f'node-{i}.example.invalid' for i in range(11)]
    provider = script(tmp_path / 'eleven.py', f'''
        import json
        print(json.dumps({{'all': {{'children': ['g']}}, 'g': {{'hosts': {hosts!r}}}, '_meta': {{'hostvars': {{}}}}}}))
    ''')
    assert_denied(native['launch']('--group', 'g', '--plan-only', source=provider), 4, 'HOST_LIMIT_EXCEEDED')
    assert_ready(native['launch']('--host', hosts[0], '--plan-only', source=provider), [hosts[0]])


@pytest.mark.parametrize('kind', ['malformed', 'exit7'])
def test_native_provider_failure(native, tmp_path, kind):
    body = 'print("not-json")' if kind == 'malformed' else 'import sys; print("' + SECRET + '", file=sys.stderr); sys.exit(7)'
    trace = tmp_path / 'bad.calls'
    bad = script(tmp_path / 'bad.py',
                 f'import json, sys\nwith open({str(trace)!r}, "a") as f:\n    f.write(json.dumps(sys.argv[1:]) + "\\n")\n' + body)
    assert_denied(native['launch']('--host', A, '--plan-only', source=bad), 3, 'INVENTORY_PROVIDER_ERROR')
    assert [json.loads(x) for x in trace.read_text().splitlines()] == [['--list']]
    assert native['records']() == []


def test_native_rc_zero_with_parse_warning(native):
    # Controlled diagnostic injection around a genuinely executed native --list.
    script(native['bin'] / 'ansible-inventory', f'''
        import subprocess, sys
        result = subprocess.run([{native['real']['ansible-inventory']!r}] + sys.argv[1:], capture_output=True)
        assert result.returncode == 0
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        print("[WARNING]: Failed to parse inventory with 'script' plugin: {SECRET}", file=sys.stderr)
    ''')
    # Retain the historical NEF diagnostic-only oracle; current N1 tests
    # verify real provider parsing separately.
    assert_denied(native['launch']('--host', A, '--plan-only', legacy=True), 3, 'INVENTORY_PARSE_FAILURE')


@pytest.mark.parametrize('args,rc,reason', [
    (['--limit', A], 2, 'INVALID_CLI'), (['-l', A], 2, 'INVALID_CLI'),
    (['--limit=' + A], 2, 'INVALID_CLI'), (['-e', 'x=y'], 2, 'INVALID_EXTRA_VARS'),
    (['--extra-vars', 'x=y'], 2, 'INVALID_CLI'), (['--tags', 'x'], 2, 'INVALID_CLI'),
    (['--skip-tags', 'x'], 2, 'INVALID_CLI'), (['--start-at-task', 'x'], 2, 'INVALID_CLI'),
    (['--check'], 2, 'INVALID_CLI'), (['--step'], 2, 'INVALID_CLI'),
    (['--connection', 'local'], 2, 'INVALID_CLI'), (['--become'], 2, 'INVALID_CLI'),
    (['--ssh-common-args', 'x'], 2, 'INVALID_CLI'), (['-v'], 2, 'INVALID_CLI'),
    (['--for', '1'], 2, 'INVALID_CLI'), (['--forks', '3'], 2, 'INVALID_FORKS'),
    (['--forks', '1', '--forks', '2'], 2, 'DUPLICATE_OPTION'),
    (['--plan-only'], 2, 'DUPLICATE_OPTION'), (['-i', 'another'], 2, 'DUPLICATE_OPTION'),
    (['--group', 'all'], 4, 'RESERVED_TARGET'), (['--group', 'ungrouped'], 4, 'RESERVED_TARGET'),
    (['--group', 'pqc_runtime_targets'], 4, 'RESERVED_TARGET'),
    (['--host', 'localhost'], 4, 'LOCAL_TARGET'), (['--host', '127.1'], 4, 'LOCAL_TARGET'),
    (['--group', 'g\nname'], 4, 'UNSAFE_TARGET_NAME'), (['--host', ''], 4, 'UNSAFE_TARGET_NAME'),
])
def test_invalid_cli_before_inventory(native, args, rc, reason):
    assert_denied(native['launch']('--host', A, '--plan-only', *args), rc, reason)
    assert native['records']() == [] and native['provider_records']() == []


def test_missing_plan_and_scope_conflict(native, tmp_path):
    assert_denied(native['launch']('--host', A), 2, 'LIVE_NOT_AVAILABLE')
    assert_denied(native['launch']('--plan-only'), 4, 'EMPTY_SCOPE')
    assert_denied(native['launch']('--host', A, '--scope-file', str(tmp_path / 'missing'), '--plan-only'),
                  2, 'CONFLICTING_SCOPE')
    assert native['records']() == [] and native['provider_records']() == []


@pytest.mark.parametrize('data,reason', [
    ('pqc_scan_hosts: [a]\npqc_scan_hosts: [b]', 'DUPLICATE_SCOPE_KEY'),
    ('pqc_scan_hosts: &x [a]\npqc_scan_groups: *x', 'UNSAFE_SCOPE_YAML'),
    ('pqc_scan_hosts: !tag [a]', 'UNSAFE_SCOPE_YAML'),
    ('pqc_scan_hosts: ["{{ x }}"]', 'UNSAFE_SCOPE_YAML'),
    ('pqc_scan_hosts: [a]\npqc_max_hosts: true', 'INVALID_MAX_HOSTS'),
    ('pqc_scan_hosts: [a]\npqc_max_hosts: 11', 'INVALID_MAX_HOSTS'),
    ('pqc_scan_hosts: [a]\npqc_collect_packages: yes', 'INVALID_COLLECTOR_FLAG'),
    ('pqc_scan_hosts: [a]\npqc_collect_unknown: true', 'UNSUPPORTED_SCOPE_FIELD'),
    ('pqc_scan_hosts: [a]\nexecution_allowed: true', 'UNSUPPORTED_SCOPE_FIELD'),
    ('pqc_scan_hosts: [a]\nreport_root: secret', 'UNSUPPORTED_SCOPE_FIELD'),
    ('pqc_scan_hosts: [a]\npqc_scan_profile: active', 'ACTIVE_OPT_IN_REQUIRED'),
    ('pqc_scan_hosts: [a]\npqc_active_opt_in: true', 'PROFILE_CONFLICT'),
    ('pqc_scan_hosts: [a]\npqc_active_endpoints: [x]', 'PROFILE_CONFLICT'),
    ('pqc_scan_hosts: [a]\npqc_run_id: ../x', 'INVALID_RUN_ID'),
    ('[a]', 'INVALID_SCOPE'),
    ('pqc_scan_hosts: [a]\nother: ' + '[' * 20 + '0' + ']' * 20, 'SCOPE_COMPLEXITY'),
    pytest.param(' ' * (scan.SCOPE_BYTES + 1), 'SCOPE_TOO_LARGE', id='scope-size-cap'),
])
def test_invalid_scope_file(native, tmp_path, data, reason):
    path = tmp_path / 'scope.yml'
    path.write_text(data)
    assert_denied(native['launch']('--scope-file', str(path), '--plan-only'), 2, reason)
    assert native['records']() == [] and native['provider_records']() == []


def test_unsafe_sources_and_missing_config(native, tmp_path):
    for source in ('localhost,', str(tmp_path), 'a;echo x', str(tmp_path / 'missing')):
        assert_denied(native['launch']('--host', A, '--plan-only', source=source), 4, 'UNSAFE_INVENTORY_SOURCE')
    assert_denied(native['launch']('--host', A, '--plan-only',
                                  extra_env={'ANSIBLE_CONFIG': str(tmp_path / 'absent')}), 3, 'INVENTORY_CONFIG_MISSING')
    assert native['records']() == []
    assert_denied(native['launch']('--host', A, '--plan-only', extra_env={'PATH': str(tmp_path / 'empty')},
                                  legacy=True), 3, 'INVENTORY_TOOL_MISSING')
    # The current entry uses the installed Python runtime, not external PATH shims.
    assert_ready(native['launch']('--host', A, '--plan-only', extra_env={'PATH': str(tmp_path / 'empty')}), [A])


def test_native_typed_ambiguity(native, tmp_path):
    provider = script(tmp_path / 'ambiguous.py', f'''
        import json
        print(json.dumps({{'all': {{'children': ['g', {A!r}]}}, 'g': {{'hosts': [{A!r}]}},
                           {A!r}: {{'hosts': [{B!r}]}}, '_meta': {{'hostvars': {{}}}}}}))
    ''')
    assert_ready(native['launch']('--host', A, '--plan-only', source=provider), [A])
    assert_ready(native['launch']('--group', A, '--plan-only', source=provider), [B])


def test_json_scope_and_lower_cap(native, tmp_path):
    scope = tmp_path / 'scope.json'
    scope.write_text(json.dumps({'pqc_scan_groups': ['fixture_a'], 'pqc_max_hosts': 1}))
    assert_denied(native['launch']('--scope-file', str(scope), '--plan-only'), 4, 'HOST_LIMIT_EXCEEDED')
    scope.write_text(json.dumps({'pqc_scan_groups': ['fixture_a'], 'pqc_max_hosts': 2}))
    assert_ready(native['launch']('--scope-file', str(scope), '--plan-only'), [A, B])


def test_native_bad_config(native, tmp_path):
    bad = tmp_path / 'ansible.cfg'
    bad.write_text('this is not an INI config\n')
    assert_denied(native['launch']('--host', A, '--plan-only', extra_env={'ANSIBLE_CONFIG': str(bad)}),
                  3, 'INVENTORY_CONFIG_ERROR')
    assert native['provider_records']() == []


def test_typed_ambiguity_and_unknown_connection():
    data = basic_inventory()
    data[A] = {'hosts': [B]}
    data['all']['children'].append(A)
    assert scan.build_plan(data, request([A]))['target_ids'] == [A]
    assert scan.build_plan(data, request(groups=[A]))['target_ids'] == [B]
    assert scan.build_plan(data, request(groups=[A]))['connection_status'] == {B: 'UNKNOWN'}
    # Actual native formatter can omit hostvars for hosts with no variables.
    del data['_meta']['hostvars'][B]
    assert scan.build_plan(data, request(groups=[A]))['target_ids'] == [B]
    assert scan.build_plan(data, request(groups=[A]))['inventory_flags'] == {B: {}}


@pytest.mark.parametrize('change,reason', [
    ('cycle', 'INVENTORY_CYCLE'), ('orphan', 'ORPHAN_INVENTORY_GROUP'),
    ('hostvars', 'INCONSISTENT_INVENTORY_HOSTS'), ('bad-group', 'INVALID_INVENTORY_STRUCTURE'),
    ('bad-meta', 'INVALID_INVENTORY_STRUCTURE'), ('duplicate-host', 'INVALID_INVENTORY_STRUCTURE'),
])
def test_invalid_effective_topology(change, reason):
    data = basic_inventory()
    if change == 'cycle':
        data['sub']['children'] = ['g']
    elif change == 'orphan':
        data['orphan'] = {'hosts': []}
    elif change == 'hostvars':
        data['_meta']['hostvars']['orphan.example.invalid'] = {}
    elif change == 'bad-group':
        data['g']['children'] = 'sub'
    elif change == 'bad-meta':
        data['_meta']['hostvars'] = []
    elif change == 'duplicate-host':
        data['g']['hosts'] = [A, A]
    reject(lambda: scan.build_plan(data, request(groups=['g'])), 3, reason)


@pytest.mark.parametrize('key,value,reason', [
    ('ansible_connection', 'ansible.builtin.local', 'LOCAL_TARGET'),
    ('ansible_connection', '{{ transport }}', 'UNRESOLVED_CONNECTION'),
    ('ansible_host', '::ffff:127.0.0.1', 'LOCAL_TARGET'),
    ('ansible_host', 'LOCALHOST.', 'LOCAL_TARGET'),
    ('ansible_ssh_host', '127.0.0.2', 'LOCAL_TARGET'),
    ('ansible_host', '0.0.0.0', 'LOCAL_TARGET'),
    ('pqc_scan_profile', 'baseline', 'INVENTORY_SCOPE_CONFLICT'),
    ('execution_allowed', True, 'INVENTORY_SCOPE_CONFLICT'),
    ('pqc_collect_unknown', True, 'INVENTORY_SCOPE_CONFLICT'),
    (PKG, 1, 'INVALID_COLLECTOR_FLAG'), (PKG, '{{ flag }}', 'INVALID_COLLECTOR_FLAG'),
])
def test_effective_local_or_conflict(key, value, reason):
    data = basic_inventory()
    data['_meta']['hostvars'][A][key] = value
    reject(lambda: scan.build_plan(data, request([A])), 4, reason)


@pytest.mark.parametrize('data', [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}', b'\xff', b'{'])
def test_strict_effective_json(data):
    reject(lambda: scan.strict_json(data), 3)


@pytest.mark.parametrize('diagnostic,reason', [
    (b'ERROR! Completely failed to parse inventory source x', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: No inventory was parsed, only implicit localhost is available', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: Inventory script returned non-zero exit code 7.', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: Unable to get JSON decoder for inventory script result: x', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: plugin failed to load', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: inventory source was ignored', 'INVENTORY_PARSE_FAILURE'),
    (b'[WARNING]: inventory parser emitted an unfamiliar diagnostic', None),
    (b'unclassified raw diagnostic', 'UNKNOWN_INVENTORY_DIAGNOSTIC'),
])
def test_parse_diagnostic_families(diagnostic, reason):
    if reason:
        reject(lambda: scan.check_diagnostics(diagnostic), 3, reason)
    else:
        scan.check_diagnostics(diagnostic)


def test_unrelated_warning_is_not_failure():
    scan.check_diagnostics(b'[WARNING]: An unrelated deprecation notice.')
    scan.check_diagnostics(b'[WARNING]: Found both group and host with same name: a')


@pytest.mark.parametrize('kind,reason', [('timeout', 'INVENTORY_TIMEOUT'),
    ('stdout', 'INVENTORY_OUTPUT_LIMIT'), ('stderr', 'INVENTORY_OUTPUT_LIMIT'),
    ('residual', 'INVENTORY_RESIDUAL_PROCESS')])
def test_bounded_process_group(tmp_path, kind, reason):
    # Child handshake guarantees a same-group descendant exists before leader exit/overflow.
    # It cannot write a late marker unless released after the command returns.
    ready, release, late = [tmp_path / n for n in ('ready', 'release', 'late')]
    child = f'''
import os, pathlib, time
pathlib.Path({str(ready)!r}).write_text(str(os.getpid()))
for _ in range(500):
    if pathlib.Path({str(release)!r}).exists():
        pathlib.Path({str(late)!r}).write_text('late'); break
    time.sleep(.01)
'''
    code = f'''
import os, pathlib, subprocess, sys, time
subprocess.Popen([sys.executable, '-c', {child!r}], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while not pathlib.Path({str(ready)!r}).exists(): time.sleep(.005)
'''
    code += {'timeout': 'time.sleep(10)', 'stdout': 'os.write(1,b"x"*8192)',
             'stderr': 'os.write(2,b"x"*8192)', 'residual': 'pass'}[kind]
    reject(lambda: scan.bounded_command([sys.executable, '-c', code], os.environ.copy(),
                                        timeout=2, out_cap=4096, err_cap=4096), 3, reason)
    pid = int(ready.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    release.touch()
    assert not late.exists()


def test_controller_only_stubs():
    entry = yaml.safe_load((ROOT / 'playbooks/scan_ol9.yml').read_text())
    assert len(entry) == 1 and entry[0]['ansible.builtin.import_playbook'] == 'preflight.yml'
    assert set(entry[0]) == {'name', 'ansible.builtin.import_playbook'}
    preflight = yaml.safe_load((ROOT / 'playbooks/preflight.yml').read_text())
    assert len(preflight) == 1
    play = preflight[0]
    assert set(play) == {'name', 'hosts', 'connection', 'gather_facts', 'become', 'tasks'}
    assert play['hosts'] == 'localhost' and play['connection'] == 'local'
    assert play['gather_facts'] is False and play['become'] is False
    assert len(play['tasks']) == 1 and set(play['tasks'][0]) == {'name', 'ansible.builtin.fail', 'tags'}
    assert 'LIVE_NOT_AVAILABLE' in play['tasks'][0]['ansible.builtin.fail']['msg']


# S3 tests run through the actual launcher. Alternate installations/providers
# are disposable synthetic fixtures, never runtime switches in the launcher.
def profile_scope(tmp_path, profile='baseline', **extra):
    data = dict(pqc_scan_groups=['pqc_targets'], pqc_scan_profile=profile, **extra)
    path = tmp_path / 'profile-scope.json'
    path.write_text(json.dumps(data), encoding='utf-8')
    return path


def intent(host=A, protocol='tls', **extra):
    row = {'source_host': host, 'protocol': protocol, 'address': 'endpoint.example.invalid',
           'port': 443 if protocol == 'tls' else 22,
           'sni': 'sni.example.invalid' if protocol == 'tls' else None}
    row.update(extra)
    return row


def row_for(plan, host, flag):
    return next(row for row in plan['profile_decisions'][host]['per_collector'] if row['id'] == flag)


def assert_one_inventory(native):
    assert native['records']() == []
    calls = native['provider_records']()
    assert calls[0] == ['--list'] and calls.count(['--list']) == 1
    assert len(calls) == len({tuple(c) for c in calls})
    assert all(c[0] == '--host' and len(c) == 2 for c in calls[1:])


def assert_legacy_one_inventory(native):
    assert native['records']() == [
        ['ansible-config', ['dump', '--format', 'json'], scan.FATAL_ENV],
        ['ansible-inventory', ['-i', str(native['provider']), '--list'], scan.FATAL_ENV]]
    assert native['provider_records']().count(['--list']) == 1


def with_hostvars(native, tmp_path, values):
    # Extend only the synthetic provider, retaining real native --list/--host.
    original = native['provider'].read_text()
    needle = 'if sys.argv[1:] == [\'--list\']:'
    assert original.count(needle) == 1
    update = 'for h, fields in ' + repr(values) + '.items():\n    hostvars[h].update(fields)\n'
    path = tmp_path / 'profile-provider.py'
    path.write_text(original.replace(needle, update + needle))
    path.chmod(0o700)
    return path


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
def test_s3_native_profile_sources(native, tmp_path, mode):
    scope = profile_scope(tmp_path, 'extended', pqc_collect_openssl=False)
    before = snapshot(scope)
    plan = assert_ready(native['launch']('--scope-file', str(scope), '--plan-only', mode=mode),
                        [A, B, C], 'extended')
    assert_one_inventory(native)
    assert snapshot(scope) == before
    assert row_for(plan, A, PKG)['request_source'] == 'INVENTORY_EFFECTIVE'
    assert row_for(plan, A, PKG)['requested'] is True
    assert row_for(plan, B, PKG)['request_source'] == 'NARROWED'
    assert row_for(plan, B, PKG)['reason_code'] == 'NARROWED_BY_INVENTORY'
    assert row_for(plan, B, PKG)['requested'] is False
    assert all(row_for(plan, h, SSL)['reason_code'] == 'DISABLED_BY_USER'
               and row_for(plan, h, SSL)['request_source'] == 'RUN'
               and row_for(plan, h, SSL)['requested'] is False for h in [A, B, C])
    calls = native['provider_records']()
    assert calls == [['--list']] if mode == 'inline' else sorted(
        row[1] for row in calls if row[0] == '--host') == [A, B, C, D]


@pytest.mark.parametrize('profile', ['baseline', 'extended'])
def test_s3_native_all_disabled(native, tmp_path, profile):
    scope = profile_scope(tmp_path, profile, **dict.fromkeys(FLAG_KEYS, False))
    plan = assert_ready(native['launch']('--scope-file', str(scope), '--plan-only'), [A, B, C], profile)
    assert_one_inventory(native)
    for decision in plan['profile_decisions'].values():
        assert not any(decision['requested_flags'].values())
        assert all(row['reason_code'] == 'DISABLED_BY_USER' and row['request_source'] == 'RUN'
                   for row in decision['per_collector'])


@pytest.mark.parametrize('kind', ['tls', 'ssh', 'mixed'])
def test_s3_native_active_run_intent(native, tmp_path, kind):
    endpoints = [intent(A, 'tls'), intent(B, 'ssh')] if kind == 'mixed' else [intent(A, kind)]
    scope = profile_scope(tmp_path, 'active', pqc_active_opt_in='TRUE', pqc_active_endpoints=endpoints)
    before = snapshot(scope)
    result = native['launch']('--scope-file', str(scope), '--plan-only')
    plan = assert_ready(result, [A, B, C], 'active')
    assert_one_inventory(native)
    assert snapshot(scope) == before
    assert b'endpoint.example.invalid' not in result.stdout and b'sni.example.invalid' not in result.stdout
    # C has no row. A TLS request remains a run-level policy request, not a grant.
    for host in [A, B, C]:
        assert row_for(plan, host, TLS)['requested'] is (kind != 'ssh')
        assert row_for(plan, host, TLS)['allowed_by_profile'] is True
    assert_denied(native['launch']('--scope-file', str(scope)), 2, 'LIVE_NOT_AVAILABLE')
    assert_one_inventory(native)  # no second inventory on live attempt


@pytest.mark.parametrize('profile,run,host_flags,rc,reason', [
    ('baseline', {TLS: True}, {A: {TLS: False}}, 2, 'PROFILE_CONFLICT'),
    ('baseline', {}, {B: {NGINX: True}}, 4, 'PROFILE_CONFLICT'),
    ('extended', {}, {B: {TLS: True}}, 4, 'PROFILE_CONFLICT'),
    ('baseline', {}, {A: {NGINX: False}, B: {NGINX: True}}, 4, 'PROFILE_CONFLICT'),
    ('active', {TLS: False}, {}, 2, 'PROFILE_CONFLICT'),
    ('active', {}, {B: {TLS: False}}, 4, 'PROFILE_CONFLICT'),
])
def test_s3_native_whole_batch_denied(native, tmp_path, profile, run, host_flags, rc, reason):
    active = {'pqc_active_opt_in': True, 'pqc_active_endpoints': [intent(A)]} if profile == 'active' else {}
    scope = profile_scope(tmp_path, profile, **dict(run, **active))
    source = with_hostvars(native, tmp_path, host_flags)
    before = snapshot(source)
    assert_denied(native['launch']('--scope-file', str(scope), '--plan-only', source=source), rc, reason)
    assert snapshot(source) == before
    assert native['provider_records']() == [['--list']]


def test_s3_native_run_false_narrows_inventory_expansion(native, tmp_path):
    source = with_hostvars(native, tmp_path, {B: {TLS: True, NGINX: True}})
    scope = profile_scope(tmp_path, **{TLS: False, NGINX: False})
    plan = assert_ready(native['launch']('--scope-file', str(scope), '--plan-only', source=source), [A, B, C])
    for flag in (TLS, NGINX):
        assert row_for(plan, B, flag)['requested'] is False
        assert row_for(plan, B, flag)['reason_code'] == 'DISABLED_BY_USER'
    assert native['provider_records']() == [['--list']]


@pytest.mark.parametrize('overrides,reason', [
    ({'pqc_scan_profile': None}, 'INVALID_PROFILE'),
    ({'pqc_scan_profile': ''}, 'INVALID_PROFILE'),
    ({'pqc_scan_profile': 'Baseline'}, 'INVALID_PROFILE'),
    ({'pqc_scan_profile': ['active']}, 'INVALID_PROFILE'),
    ({'pqc_scan_profile': 'active', 'pqc_active_opt_in': True}, 'ENDPOINT_INVALID'),
    ({'pqc_active_opt_in': 1}, 'INVALID_ACTIVE_INTENT'),
    ({'pqc_active_opt_in': ' true '}, 'INVALID_ACTIVE_INTENT'),
    ({'pqc_active_opt_in': 'yes'}, 'INVALID_ACTIVE_INTENT'),
    ({'pqc_active_endpoints': {}}, 'INVALID_ACTIVE_INTENT'),
    ({'pqc_scan_profile': 'active', 'pqc_active_opt_in': True,
      'pqc_active_endpoints': [intent()] * 201}, 'ENDPOINT_INVALID'),
    ({'pqc_profile_policy': {}}, 'UNSUPPORTED_SCOPE_FIELD'),
    ({'profile_decisions': {}}, 'UNSUPPORTED_SCOPE_FIELD'),
    ({'pqc_scan_profile': '{{ unsafe }}'}, 'UNSAFE_SCOPE_YAML'),
])
def test_s3_native_early_denials(native, tmp_path, overrides, reason):
    data = dict(pqc_scan_hosts=[A], **overrides)
    path = tmp_path / 'invalid.json'
    path.write_text(json.dumps(data))
    assert_denied(native['launch']('--scope-file', str(path), '--plan-only'), 2, reason)
    assert native['records']() == [] and native['provider_records']() == []


@pytest.mark.parametrize('endpoints,rc,reason', [
    ([intent(D)], 4, 'TARGET_NOT_AUTHORIZED'),
    ([intent(A), intent(A, address='ENDPOINT.example.invalid.')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, port=True)], 2, 'ENDPOINT_INVALID'),
    ([intent(A, port='443')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, port=65536)], 2, 'ENDPOINT_INVALID'),
    ([intent(A, address='*.example.invalid')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, address='192.0.2.0/24')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, address='https://endpoint.example.invalid')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, protocol='ssh', sni='sni.example.invalid')], 2, 'ENDPOINT_INVALID'),
    ([intent(A, unexpected=SECRET)], 2, 'ENDPOINT_INVALID'),
])
def test_s3_native_endpoint_denials(native, tmp_path, endpoints, rc, reason):
    scope = profile_scope(tmp_path, 'active', pqc_active_opt_in=True, pqc_active_endpoints=endpoints)
    assert_denied(native['launch']('--scope-file', str(scope), '--plan-only'), rc, reason)
    assert_one_inventory(native)


@pytest.mark.parametrize('key', ['pqc_profile_policy', 'pqc_profile_request', 'pqc_profile_result',
    'profile_decision_version', 'profile_status', 'profile_decisions', 'decision', 'requested_flags',
    'per_collector', 'active_intent_validated', 'inventory_flags_source', 'connection_status'])
def test_s3_reserved_effective_fields(key):
    data = basic_inventory()
    data['_meta']['hostvars'][B][key] = SECRET
    reject(lambda: scan.build_plan(data, request(groups=['g'])), 4, 'INVENTORY_SCOPE_CONFLICT')


def test_s3_native_reserved_inventory_input(native, tmp_path):
    source = with_hostvars(native, tmp_path, {B: {'pqc_profile_result': SECRET}})
    assert_denied(native['launch']('--group', 'pqc_targets', '--plan-only', source=source),
                  4, 'INVENTORY_SCOPE_CONFLICT')
    assert native['provider_records']() == [['--list']]


@pytest.mark.parametrize('kind', ['missing-policy', 'duplicate', 'drift', 'malformed', 'oversize',
    'nonregular', 'redirected', 'missing-module', 'invalid-module'])
def test_s3_native_fixed_source_failures(native, tmp_path, kind):
    root = tmp_path / 'installation'
    for source in (LAUNCHER, LAUNCHER.with_name('ansible_entry.py'), PROFILE_MODULE, PROFILE_POLICY):
        dest = root / source.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    policy = root / PROFILE_POLICY.relative_to(ROOT)
    module = root / PROFILE_MODULE.relative_to(ROOT)
    if kind == 'missing-policy':
        policy.unlink()
    elif kind == 'duplicate':
        policy.write_text('{"policy_version":1,' + PROFILE_POLICY.read_text().lstrip()[1:])
    elif kind == 'drift':
        data = json.loads(PROFILE_POLICY.read_text())
        data['profiles']['baseline'][TLS] = True
        policy.write_text(json.dumps(data))
    elif kind == 'malformed':
        policy.write_bytes(b'\xff')
    elif kind == 'oversize':
        policy.write_bytes(b' ' * 16385)
    elif kind == 'nonregular':
        policy.unlink()
        os.mkfifo(policy)
    elif kind == 'redirected':
        policy.unlink()
        policy.symlink_to(PROFILE_POLICY)
    elif kind == 'missing-module':
        module.unlink()
    else:
        module.write_text('this is invalid python !')
    reason = 'PROFILE_RESOLVER_ERROR' if kind.endswith('module') else 'PROFILE_POLICY_ERROR'
    assert_denied(native['launch']('--host', A, '--plan-only', launcher=root / 'tools/pqc_scan.py'), 3, reason)
    assert_one_inventory(native)


def test_s3_fixed_loader_ignores_cwd_and_module_search(native, tmp_path, monkeypatch):
    fake = tmp_path / 'resolve_scan_profile.py'
    fake.write_text('raise RuntimeError("' + SECRET + '")\n')
    other = tmp_path / 'config'
    other.mkdir()
    (other / 'scan_profiles.yml').write_text('{}')
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    policy, resolver = scan.load_profile_contract()
    assert Path(resolver.__code__.co_filename) == PROFILE_MODULE
    assert policy == json.loads(PROFILE_POLICY.read_text())
    result = native['launch']('--host', A, '--plan-only', cwd=tmp_path,
                              extra_env={'PYTHONPATH': str(tmp_path)})
    assert_ready(result, [A])
    assert_one_inventory(native)


@pytest.mark.parametrize('fault', ['extra', 'secret-reason', 'dispatch', 'integer-bool',
    'missing-row', 'duplicate-row', 'bad-source', 'wrong-status', 'exception'])
def test_s3_bad_resolver_output_is_closed(monkeypatch, capsys, fault):
    policy, real = scan.load_profile_contract()
    data = basic_inventory()
    before = copy.deepcopy(data)
    req = request(groups=['g'])
    def broken(p, r):
        decision = real(p, r)
        if not r['inventory_flags'] and r['target_ids'] == [A, B]:
            # Fault can occur on the run result or on a later host.
            if fault == 'exception':
                raise RuntimeError(SECRET)
            if fault == 'extra':
                decision['endpoint'] = SECRET
            elif fault == 'secret-reason':
                decision['reason_code'] = SECRET
            elif fault == 'dispatch':
                decision['execution_allowed'] = True
            elif fault == 'integer-bool':
                decision['active_dispatch_allowed'] = 0
            elif fault == 'missing-row':
                decision['per_collector'].pop()
            elif fault == 'duplicate-row':
                decision['per_collector'][-1] = decision['per_collector'][0]
            elif fault == 'bad-source':
                decision['per_collector'][0]['request_source'] = SECRET
            elif fault == 'wrong-status':
                decision['decision'] = 'DEFERRED'
        return decision
    monkeypatch.setattr(scan, 'load_profile_contract', lambda: (policy, broken))
    monkeypatch.setattr(scan, 'parse_cli', lambda _argv: ('synthetic', req))
    monkeypatch.setattr(scan, 'load_effective_inventory', lambda _source: data)
    assert scan.main([]) == 3
    assert capsys.readouterr() == ('', 'PROFILE_RESOLVER_ERROR\n')
    assert data == before


def test_s3_later_host_failure_never_publishes_partial_plan(monkeypatch, capsys):
    policy, real = scan.load_profile_contract()
    data = basic_inventory()
    data['_meta']['hostvars'][B][PKG] = False
    req = request(groups=['g'])
    observed = []
    def broken(p, r):
        observed.append(copy.deepcopy(r))
        result = real(p, r)
        if r['inventory_flags'] == {PKG: False}:
            result['active_dispatch_allowed'] = True
        return result
    monkeypatch.setattr(scan, 'load_profile_contract', lambda: (policy, broken))
    monkeypatch.setattr(scan, 'parse_cli', lambda _argv: ('synthetic', req))
    monkeypatch.setattr(scan, 'load_effective_inventory', lambda _source: data)
    assert scan.main([]) == 3
    assert capsys.readouterr() == ('', 'PROFILE_RESOLVER_ERROR\n')
    assert [r['inventory_flags'] for r in observed] == [{}, {}, {PKG: False}]
    assert all(r['target_ids'] == [A, B] for r in observed)


# G R2: names are native lookup keys, not PQC patterns or naming policy.
@pytest.mark.parametrize('selector', [['--group', 'g:*'], ['--host', 'a,b']])
def test_inventory_g_unknown_literal_union_denied(native, selector):
    assert_denied(native['launch']('--host', A, '--plan-only', *selector), 4, 'UNKNOWN_TARGET')
    assert_one_inventory(native)


@pytest.mark.parametrize('bad', ['', 'bad\x00name', 'bad\nname', '\ud800', 1, None])
def test_inventory_g_invalid_name_data(bad):
    reject(lambda: request(groups=[bad]), 4, 'UNSAFE_TARGET_NAME')
    reject(lambda: request(hosts=[bad]), 4, 'UNSAFE_TARGET_NAME')
    data = basic_inventory()
    data['g']['children'] = [bad]
    reject(lambda: scan.build_plan(data, request([A])), 3, 'INVALID_INVENTORY_STRUCTURE')
    data = basic_inventory()
    data['outside']['hosts'] = [bad]
    reject(lambda: scan.build_plan(data, request([A])), 3, 'INVALID_INVENTORY_STRUCTURE')


def test_inventory_g_exact_keys_and_selected_identity():
    outer = '\u7ba1\u7406/Zone:*'
    child = 'G' * 300
    odd = '\u672a\u9078/alias'
    data = {'all': {'children': [outer, 'outside']},
            outer: {'hosts': [A], 'children': [child]}, child: {'hosts': [A, B]},
            'outside': {'hosts': [odd]}, '_meta': {'hostvars': {odd: {'ansible_connection': 'local'}}}}
    assert scan.build_plan(data, request([A], [outer]))['target_ids'] == [A, B]
    assert scan.build_plan(data, request(groups=[child]))['target_ids'] == [A, B]
    assert scan.build_plan(data, request([A]))['target_ids'] == [A]
    reject(lambda: scan.build_plan(data, request(groups=[outer.lower()])), 4, 'UNKNOWN_TARGET')
    reject(lambda: scan.build_plan(data, request([odd])), 4, 'UNSAFE_TARGET_NAME')
    reject(lambda: scan.build_plan(data, request(groups=['outside'])), 4, 'UNSAFE_TARGET_NAME')
    # Preserve topology and whole-scope guards after relaxing name syntax.
    data[child]['children'] = [outer]
    reject(lambda: scan.build_plan(data, request([A])), 3, 'INVENTORY_CYCLE')


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
@pytest.mark.parametrize('transform', ['never', 'always'])
def test_inventory_g_native_literal_names(native, tmp_path, mode, transform):
    group, nested, odd = '\u7ba1\u7406/Zone:*', 'nested', '\u672a\u9078/alias'
    raw = {'all': {'children': [group, 'unused:group']},
           group: {'hosts': [A], 'children': [nested]},
           nested: {'hosts': [A, B], 'vars': {PKG: True}},
           'unused:group': {'hosts': [odd]}}
    hv = {A: {PKG: False}, B: {}, odd: {'ansible_connection': 'local'}}
    if mode == 'inline':
        raw['_meta'] = {'hostvars': hv}
    trace = tmp_path / 'name-provider.trace'
    body = f'''
        import json, sys
        if sys.argv[1:] == ['--list']:
            value = {raw!r}
        elif len(sys.argv) == 3 and sys.argv[1] == '--host':
            value = {hv!r}[sys.argv[2]]
        else:
            raise SystemExit(7)
        print(json.dumps(value))
    '''
    witness = script(tmp_path / 'native-witness.py', body)
    env = dict(native['env'], **scan.FATAL_ENV, ANSIBLE_TRANSFORM_INVALID_GROUP_CHARS=transform)
    # A distinct synthetic witness obtains the effective name from Ansible,
    # not a duplicated PQC transform. The product invocation still loads once.
    result = subprocess.run([native['real']['ansible-inventory'], '-i', str(witness), '--list'],
                            env=env, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    effective = json.loads(result.stdout)
    actual, = [k for k, v in effective.items() if 'nested' in v.get('children', [])]
    assert (actual == group) is (transform == 'never')
    assert odd in effective['_meta']['hostvars']
    provider = script(tmp_path / 'name-provider.py', textwrap.dedent(f'''
        import json, sys
        with open({str(trace)!r}, 'a') as log:
            log.write(json.dumps(sys.argv[1:]) + '\\n')
    ''') + textwrap.dedent(body))
    before = snapshot(provider)
    extra_env = {'ANSIBLE_TRANSFORM_INVALID_GROUP_CHARS': transform}
    plan = assert_ready(native['launch']('--group', actual, '--host', A, '--plan-only',
                                        source=provider, extra_env=extra_env), [A, B])
    assert plan['profile_decisions'][A]['requested_flags'][PKG] is False
    assert plan['profile_decisions'][B]['requested_flags'][PKG] is True
    calls = [json.loads(x) for x in trace.read_text().splitlines()]
    assert calls.count(['--list']) == 1
    assert sorted(c[1] for c in calls if c[0] == '--host') == (sorted(hv) if mode == 'lookup' else [])
    trace.unlink()
    scope = tmp_path / 'name-scope.json'
    scope.write_text(json.dumps({'pqc_scan_groups': [actual]}))
    assert_ready(native['launch']('--scope-file', str(scope), '--plan-only', source=provider,
                                  extra_env=extra_env), [A, B])
    assert [json.loads(x) for x in trace.read_text().splitlines()].count(['--list']) == 1
    trace.unlink()
    assert_ready(native['launch']('--host', A, '--plan-only', source=provider,
                                  extra_env=extra_env), [A])
    assert [json.loads(x) for x in trace.read_text().splitlines()].count(['--list']) == 1
    assert snapshot(provider) == before


# Exact synthetic Python formatting of the confirmed upstream record. This is
# not a claim that the local test runtime is cryptography 51.0.1/core 2.20.12.
def _inventory_g_dsa_warning():
    import warnings
    from cryptography.utils import CryptographyDeprecationWarning
    return warnings.formatwarning(
        'DSA is deprecated and support will be removed in a future release. '
        'Use a more modern signature algorithm.', CryptographyDeprecationWarning,
        '/synthetic/site-packages/ansible/_internal/_ssh/_ssh_agent.py', 18,
        line='from cryptography.hazmat.primitives.asymmetric.dsa import (').encode('utf-8')


# Independent fixture of the actual native multiline lookup shape. See the
# core script plugin, display formatter and SourceContext/Origin rendering.
def _inventory_g_dsa_lookup_record(path='/synthetic/provider with space.py'):
    return ("[DEPRECATION WARNING]: Inventory scripts should always provide 'meta.hostvars'. "
            "Host variables will be collected by running the inventory script with the '--host' option for each host. "
            "This feature will be removed from inventory plugin 'script' in ansible-core version 2.23.\n"
            f"Origin: <inventory script output from {path!r}>\n\n").encode('utf-8')


_INVENTORY_G_DSA_NOTICE = b'[WARNING]: An unrelated deprecation notice.\n'
_INVENTORY_G_DSA_UNKNOWN = b'unclassified raw diagnostic\n'


@pytest.mark.parametrize('tail', [
    b'', _INVENTORY_G_DSA_NOTICE, _INVENTORY_G_DSA_NOTICE * 2,
    _inventory_g_dsa_lookup_record(),
    _INVENTORY_G_DSA_NOTICE + _inventory_g_dsa_lookup_record() + _INVENTORY_G_DSA_NOTICE,
    _inventory_g_dsa_lookup_record('/synthetic/provider with \' and " quotes.py'),
])
def test_inventory_g_dsa_complete_records(tail):
    warning = _inventory_g_dsa_warning()
    scan.check_diagnostics(warning + warning + tail)


@pytest.mark.parametrize('tail,accepted', [
    (_INVENTORY_G_DSA_NOTICE + _INVENTORY_G_DSA_UNKNOWN, False),
    (_INVENTORY_G_DSA_NOTICE * 2 + _INVENTORY_G_DSA_UNKNOWN, False),
    (_INVENTORY_G_DSA_NOTICE + b'  ' + _INVENTORY_G_DSA_UNKNOWN, False),
    (_INVENTORY_G_DSA_NOTICE + b'\n\t' + _INVENTORY_G_DSA_UNKNOWN, False),
    (_INVENTORY_G_DSA_NOTICE + b'\r' + _INVENTORY_G_DSA_UNKNOWN, False),
    (_inventory_g_dsa_lookup_record() + _INVENTORY_G_DSA_UNKNOWN, False),
    (_inventory_g_dsa_lookup_record() + b'  ' + _INVENTORY_G_DSA_UNKNOWN + _INVENTORY_G_DSA_NOTICE, False),
    (_inventory_g_dsa_lookup_record().replace(b'\nOrigin:', b'\n\nOrigin:'), False),
    (_inventory_g_dsa_lookup_record().replace(b'\nOrigin:', b'\n  Origin:'), True),
    (_inventory_g_dsa_lookup_record().replace(b'2.23.', b'2.23. unexpected text'), True),
    (_inventory_g_dsa_lookup_record().replace(b".py'>", b".py'> unexpected text"), True),
    (_inventory_g_dsa_lookup_record().replace(b"'/synthetic/", b"'relative/"), True),
    (_INVENTORY_G_DSA_NOTICE + _inventory_g_dsa_lookup_record().split(b'\n', 1)[1], True),
    (_inventory_g_dsa_lookup_record() + _inventory_g_dsa_lookup_record().split(b'\n', 1)[1], False),
])
def test_inventory_g_dsa_mixed_record_boundary(tail, accepted):
    raw = _inventory_g_dsa_warning() + tail
    if accepted:
        scan.check_diagnostics(raw)
    else:
        reject(lambda: scan.check_diagnostics(raw), 3, 'UNKNOWN_INVENTORY_DIAGNOSTIC')


def test_inventory_g_dsa_legacy_only_boundary_now_fail_closed():
    # NEF supersedes the historical no-DSA arbitrary continuation exception.
    reject(lambda: scan.check_diagnostics(_INVENTORY_G_DSA_NOTICE + _INVENTORY_G_DSA_UNKNOWN),
           3, 'UNKNOWN_INVENTORY_DIAGNOSTIC')


def test_inventory_g_dsa_exact_record():
    warning = _inventory_g_dsa_warning()
    scan.check_diagnostics(warning)
    scan.check_diagnostics(warning + b'[WARNING]: An unrelated deprecation notice.\n')


@pytest.mark.parametrize('kind,reason', [
    ('fatal', 'INVENTORY_PARSE_FAILURE'), ('unknown', 'UNKNOWN_INVENTORY_DIAGNOSTIC'),
    ('unknown-native', None), ('invalid-utf8', 'INVALID_INVENTORY_DIAGNOSTIC'),
    ('message', None), ('category', None), ('path', None), ('line-number', None),
    ('continuation', None), ('truncated', None),
    ('extra-line', 'UNKNOWN_INVENTORY_DIAGNOSTIC'), ('mixed-python', None),
    ('mixed-other-python', None),
])
def test_inventory_g_dsa_other_diagnostics(kind, reason):
    warning = _inventory_g_dsa_warning()
    if kind == 'fatal': raw = warning + b'[WARNING]: Failed to parse inventory with script plugin\n'
    elif kind == 'unknown': raw = warning + b'unclassified raw diagnostic\n'
    elif kind == 'unknown-native': raw = warning + b'[WARNING]: inventory parser emitted an unfamiliar diagnostic\n'
    elif kind == 'invalid-utf8': raw = warning + b'\xff'
    elif kind == 'message': raw = warning.replace(b'DSA is deprecated', b'Other API is deprecated')
    elif kind == 'category': raw = warning.replace(b'CryptographyDeprecationWarning', b'DeprecationWarning')
    elif kind == 'path': raw = warning.replace(b'_ssh_agent.py', b'unknown.py')
    elif kind == 'line-number': raw = warning.replace(b'.py:18:', b'.py:19:')
    elif kind == 'continuation': raw = warning.replace(b'  from cryptography.', b'  other cryptography.')
    elif kind == 'truncated': raw = warning.splitlines(keepends=True)[0]
    elif kind == 'extra-line': raw = warning + b'  unexpected continuation\n'
    elif kind == 'mixed-python':
        raw = warning + b'[WARNING]: An unrelated deprecation notice.\n' + warning.replace(b'DSA is deprecated', b'Other API is deprecated')
    else:
        raw = warning + b'[WARNING]: An unrelated deprecation notice.\n/synthetic/other.py:1: RuntimeWarning: unclassified\n'
    if reason:
        reject(lambda: scan.check_diagnostics(raw), 3, reason)
    else:
        scan.check_diagnostics(raw)


@pytest.mark.parametrize('tool,tail,exit_code,reason', [
    ('ansible-config', b'', 0, None), ('ansible-inventory', b'', 0, None),
    ('ansible-config', b'', 7, 'INVENTORY_CONFIG_ERROR'),
    ('ansible-inventory', b'', 7, 'INVENTORY_PROVIDER_ERROR'),
    ('ansible-config', b'unclassified raw diagnostic\n', 0, 'UNKNOWN_INVENTORY_DIAGNOSTIC'),
    ('ansible-inventory', b'[WARNING]: Failed to parse inventory with script plugin\n', 0, 'INVENTORY_PARSE_FAILURE'),
    *[(tool, tail, 0, reason)
      for tool in ('ansible-config', 'ansible-inventory')
      for tail, reason in (
          (_INVENTORY_G_DSA_NOTICE, None),
          (_inventory_g_dsa_lookup_record(), None),
          (_INVENTORY_G_DSA_NOTICE + _INVENTORY_G_DSA_UNKNOWN, 'UNKNOWN_INVENTORY_DIAGNOSTIC'),
          (_inventory_g_dsa_lookup_record() + b'  ' + _INVENTORY_G_DSA_UNKNOWN,
           'UNKNOWN_INVENTORY_DIAGNOSTIC'),
      )],
])
def test_inventory_g_dsa_native_cli(native, tool, tail, exit_code, reason):
    _inventory_g_dsa_cli_shim(native, tool, tail, exit_code)
    result = native['launch']('--host', A, '--plan-only', legacy=True)
    if reason:
        assert_denied(result, 3, reason)
        assert native['provider_records']().count(['--list']) == int(tool == 'ansible-inventory')
        assert native['records']() == (
            [['ansible-config', ['dump', '--format', 'json'], scan.FATAL_ENV]]
            + ([['ansible-inventory', ['-i', str(native['provider']), '--list'], scan.FATAL_ENV]]
               if tool == 'ansible-inventory' else []))
    else:
        assert_ready(result, [A])
        assert_legacy_one_inventory(native)


def _inventory_g_dsa_cli_shim(native, tool, tail, exit_code, *, native_records=(), after=b''):
    # Preserve real config/inventory execution and its output. Only the
    # diagnostic record (and negative RC when specified) is synthetic.
    warning = _inventory_g_dsa_warning() + tail
    script(native['bin'] / tool, f'''
        import json, os, subprocess, sys
        with open({str(native['trace'])!r}, 'a') as log:
            log.write(json.dumps([{tool!r}, sys.argv[1:], {{k: os.environ.get(k) for k in {list(scan.FATAL_ENV)!r}}}]) + '\\n')
        result = subprocess.run([{native['real'][tool]!r}] + sys.argv[1:], capture_output=True)
        assert result.returncode == 0
        assert all(record in result.stderr for record in {native_records!r}), result.stderr
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write({warning!r} + result.stderr + {after!r})
        raise SystemExit({exit_code!r})
    ''')


@pytest.mark.parametrize('transform', ['never', 'always'])
@pytest.mark.parametrize('after', [b'', _INVENTORY_G_DSA_UNKNOWN])
def test_inventory_g_dsa_actual_native_lookup_and_name(native, tmp_path, transform, after):
    # Reuse the trusted synthetic provider and original call trace, with a
    # literal slash group to obtain real native name and lookup diagnostics.
    body = native['provider'].read_text().split('\n', 1)[1]
    needle = 'print(json.dumps(data))'
    assert body.count(needle) == 1
    body = body.replace(needle, "if sys.argv[1:] == ['--list']:\n"
                        "    data['pqc/group'] = data.pop('fixture_outside')\n"
                        "    data['all']['children'] = ['pqc/group' if g == 'fixture_outside' else g "
                        "for g in data['all']['children']]\n" + needle)
    source = script(tmp_path / 'diagnostic provider.py', body)
    before = snapshot(source)
    name = (b'Invalid characters were found in group names '
            + (b'but not replaced' if transform == 'never' else b'and automatically replaced')
            + b', use -vvvv to see details')
    _inventory_g_dsa_cli_shim(native, 'ansible-inventory', b'', 0,
                             native_records=(b'[WARNING]: ' + name + b'\n',
                                             _inventory_g_dsa_lookup_record(str(source))), after=after)
    result = native['launch']('--host', A, '--plan-only', source=source, mode='lookup',
                              extra_env={'ANSIBLE_TRANSFORM_INVALID_GROUP_CHARS': transform}, legacy=True)
    if after:
        assert_denied(result, 3, 'UNKNOWN_INVENTORY_DIAGNOSTIC')
    else:
        assert_ready(result, [A])
    assert native['records']() == [
        ['ansible-config', ['dump', '--format', 'json'], scan.FATAL_ENV],
        ['ansible-inventory', ['-i', str(source), '--list'], scan.FATAL_ENV]]
    calls = native['provider_records']()
    assert calls.count(['--list']) == 1
    assert sorted(c[1] for c in calls if c[0] == '--host') == sorted((A, B, C, D))
    assert len(calls) == 5 and snapshot(source) == before


# NEF: content-independent warning admission, with explicit error-first and
# bounded record context. All diagnostic strings here are synthetic.
_NEF_NATIVE = (b'[WARNING]: inventory parser emitted an unfamiliar diagnostic\n'
               b'[WARNING]: inventory plugin documentation describes execution error handling\n'
               b'[WARNING]: Invalid characters were found in group names but not replaced\n')
_NEF_DEPRECATED = (b'[DEPRECATION WARNING]: A new script source API is deprecated.\n'
                   b'Origin: <synthetic plugin context>\n\n')
_NEF_PYTHON = (b'relative/dependency.py:42: NewDependencyWarning: New source API.\n'
               b'  unrelated_source()\n'
               b'<stdin>:7: Warning: New warning without a source line.\n')


def _native_error_first_stream(with_dsa):
    # Representative legacy group conversion shape, not a private raw fixture
    # or a claim about the exact current Ansible message.
    legacy = b''.join(
        (f'[DEPRECATION WARNING]: Legacy group type conversion for synthetic group {i}.\n'
         f'Origin: <synthetic group {i}>\n\n').encode('utf-8') for i in range(128))
    return ((_inventory_g_dsa_warning() if with_dsa else b'') + _NEF_NATIVE
            + _inventory_g_dsa_lookup_record() + _NEF_DEPRECATED + _NEF_PYTHON + legacy)


@pytest.mark.parametrize('with_dsa', [False, True])
def test_native_error_first_mixed_warnings(with_dsa):
    scan.check_diagnostics(_native_error_first_stream(with_dsa))


@pytest.mark.parametrize('position', ['before', 'between', 'after'])
@pytest.mark.parametrize('with_dsa', [False, True])
@pytest.mark.parametrize('bad,reason', [
    pytest.param(b'ERROR! actual failure\n', 'INVENTORY_PARSE_FAILURE', id='error'),
    pytest.param(b'FATAL: actual failure\n', 'INVENTORY_PARSE_FAILURE', id='fatal'),
    pytest.param(b'Traceback (most recent call last):\n', 'INVENTORY_PARSE_FAILURE', id='traceback'),
    pytest.param(b'[DEPRECATION WARNING]: Failed to parse inventory with script plugin\n',
                 'INVENTORY_PARSE_FAILURE', id='false-deprecation'),
    pytest.param(b'[WARNING]: source could not be loaded\n', 'INVENTORY_PARSE_FAILURE', id='load'),
    pytest.param(b'[WARNING]: inventory source was ignored\n', 'INVENTORY_PARSE_FAILURE', id='ignored'),
    pytest.param(b'[WARNING]: source /synthetic/example was skipped\n', 'INVENTORY_PARSE_FAILURE', id='skipped'),
    pytest.param(b'[WARNING]: source declined parsing\n', 'INVENTORY_PARSE_FAILURE', id='declined'),
    pytest.param(b'[WARNING]: No inventory was parsed, only implicit localhost is available\n',
                 'INVENTORY_PARSE_FAILURE', id='no-inventory'),
    pytest.param(b'[WARNING]: Inventory script returned non-zero exit code 7.\n',
                 'INVENTORY_PARSE_FAILURE', id='provider-failure'),
    pytest.param(b'unclassified raw diagnostic\n', 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='unknown'),
    pytest.param(b'\xff\n', 'INVALID_INVENTORY_DIAGNOSTIC', id='utf8'),
])
def test_native_error_first_failure_precedence(position, with_dsa, bad, reason):
    a = (_inventory_g_dsa_warning() if with_dsa else b'') + _NEF_NATIVE
    b = _NEF_DEPRECATED + _NEF_PYTHON
    raw = {'before': bad + a + b, 'between': a + bad + b, 'after': a + b + bad}[position]
    reject(lambda: scan.check_diagnostics(raw), 3, reason)


@pytest.mark.parametrize('raw,reason', [
    pytest.param(b'[WARNING]: warning\nOrigin: ERROR: actual failure\n',
                 'INVENTORY_PARSE_FAILURE', id='origin-error'),
    pytest.param(b'example.py:1: UserWarning: notice\n  FATAL: actual failure\n',
                 'INVENTORY_PARSE_FAILURE', id='python-source-error'),
    pytest.param(b'unclassified raw diagnostic\n[WARNING]: notice\nERROR: actual failure\n',
                 'INVENTORY_PARSE_FAILURE', id='error-after-unknown'),
    pytest.param(b'Origin: <orphan>\n', 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='orphan-origin'),
    pytest.param(b'[WARNING]: notice\n\nOrigin: <orphan>\n', 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='blank-boundary'),
    pytest.param(b'[WARNING]: notice\nOrigin: <context>\nOrigin: <extra>\n',
                 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='duplicate-origin'),
    pytest.param(b'[WARNING]: notice\n  arbitrary continuation\n',
                 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='native-continuation'),
    pytest.param(b'example.py:1: UserWarning: notice\n  source()\n  arbitrary continuation\n',
                 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='python-extra-line'),
    pytest.param(b'  arbitrary source()\n', 'UNKNOWN_INVENTORY_DIAGNOSTIC', id='orphan-python-source'),
])
def test_native_error_first_context_boundary(raw, reason):
    reject(lambda: scan.check_diagnostics(raw), 3, reason)


# R2: equivalent anonymous fixtures for the reviewer's three explicit
# failure counterexamples. A path is diagnostic text, not an input to open.
_NEF_R2_FAILURES = {
    'provider_nonzero_unquoted_path_spaces':
        b'[WARNING]: Inventory script /synthetic/provider with spaces.py returned non-zero exit code 7.\n',
    'source_skipped_unquoted_path_spaces':
        b'[WARNING]: Inventory source /synthetic/source with spaces.py was skipped.\n',
    'source_open_failure':
        b'[WARNING]: Inventory source /synthetic/source.py could not be opened.\n',
}


@pytest.mark.parametrize('kind', list(_NEF_R2_FAILURES))
@pytest.mark.parametrize('position', ['before', 'between', 'after'])
def test_native_error_first_r2_counterproof(kind, position):
    a = b'[WARNING]: Inventory plugin documentation was updated.\n'
    b = b'[DEPRECATION WARNING]: New source API is deprecated.\nOrigin: <synthetic context>\n'
    bad = _NEF_R2_FAILURES[kind]
    raw = {'before': bad + a + b, 'between': a + bad + b, 'after': a + b + bad}[position]
    reject(lambda: scan.check_diagnostics(raw), 3, 'INVENTORY_PARSE_FAILURE')


@pytest.mark.parametrize('raw', [
    pytest.param(b'[WARNING]: Inventory script /synthetic/provider with spaces.py is deprecated.\n'
                 b'[WARNING]: returned non-zero exit code 7 is documented separately.\n', id='nonzero-record'),
    pytest.param(b'[WARNING]: Inventory source /synthetic/source with spaces.py is deprecated.\n'
                 b'[DEPRECATION WARNING]: was skipped is an old message example.\n', id='skipped-record'),
    pytest.param(b'[WARNING]: Inventory source /synthetic/source with spaces.py is deprecated.\n'
                 b'[WARNING]: could not be opened is a documented message.\n', id='open-record'),
    pytest.param(b'[WARNING]: Inventory script /synthetic/provider with spaces.py documents non-zero exit code handling.\n',
                 id='ordinary-path'),
    pytest.param(b'[DEPRECATION WARNING]: A source plugin /synthetic/plugin with spaces.py uses a new API.\n'
                 b'Origin: <synthetic context>\n', id='deprecation-origin'),
    pytest.param(_NEF_PYTHON, id='python-context'),
])
def test_native_error_first_r2_warning_boundaries(raw):
    scan.check_diagnostics(raw)


@pytest.mark.parametrize('raw', [
    b'[WARNING]: source could not be opened.\n',
    b'[WARNING]: source /synthetic/source with spaces.py could not be opened.\n',
    b"[WARNING]: source '/synthetic/source with spaces.py' could not be opened.\n",
])
def test_native_error_first_r2_open_failure(raw):
    reject(lambda: scan.check_diagnostics(raw), 3, 'INVENTORY_PARSE_FAILURE')


@pytest.mark.parametrize('case,rc,reason,calls', [
    ('ready', 0, None, 2), ('ready-dsa', 0, None, 2),
    ('config-rc', 3, 'INVENTORY_CONFIG_ERROR', 1),
    ('inventory-rc', 3, 'INVENTORY_PROVIDER_ERROR', 2),
    ('config-error', 3, 'INVENTORY_PARSE_FAILURE', 1),
    ('inventory-error', 3, 'INVENTORY_PARSE_FAILURE', 2),
    *[(f'{tool}-r2-{kind}', 3, 'INVENTORY_PARSE_FAILURE', calls)
      for tool, calls in (('config', 1), ('inventory', 2))
      for kind in _NEF_R2_FAILURES],
    ('config-r2-nonzero', 3, 'INVENTORY_CONFIG_ERROR', 1),
    ('inventory-r2-nonzero', 3, 'INVENTORY_PROVIDER_ERROR', 2),
    ('config-unknown', 3, 'UNKNOWN_INVENTORY_DIAGNOSTIC', 1),
    ('inventory-unknown', 3, 'UNKNOWN_INVENTORY_DIAGNOSTIC', 2),
    ('config-utf8', 3, 'INVALID_INVENTORY_DIAGNOSTIC', 1),
    ('inventory-utf8', 3, 'INVALID_INVENTORY_DIAGNOSTIC', 2),
    ('config-json', 3, 'INVALID_INVENTORY_JSON', 1),
    ('inventory-json', 3, 'INVALID_INVENTORY_JSON', 2),
    ('config-fatal-value', 3, 'INVENTORY_CONFIG_UNVERIFIED', 1),
    ('unknown-target', 4, 'UNKNOWN_TARGET', 2),
    ('local-target', 4, 'LOCAL_TARGET', 2),
    ('scope-conflict', 4, 'INVENTORY_SCOPE_CONFLICT', 2),
    ('host-limit', 4, 'HOST_LIMIT_EXCEEDED', 2),
    ('forks', 2, 'INVALID_FORKS', 0),
])
def test_native_error_first_synthetic_cli(tmp_path, case, rc, reason, calls):
    # Real PQC CLI and bounded_command; only Ansible CLI outputs are synthetic.
    # No actual Inventory, Ansible runtime, SSH, or remote operation is used.
    work = tmp_path / 'bin'
    work.mkdir()
    trace, provider_trace, traps = [tmp_path / n for n in ('native.trace', 'provider.trace', 'forbidden.trace')]
    data = basic_inventory()
    data['_meta']['hostvars'][A]['ansible_password'] = SECRET
    settings = [{'name': 'INVENTORY_ENABLED', 'value': ['script']},
                {'name': 'INVENTORY_ANY_UNPARSED_IS_FAILED', 'value': True},
                {'name': 'INVENTORY_UNPARSED_IS_FAILED', 'value': True}]
    args = ['--host', A, '--plan-only']
    if case == 'config-fatal-value':
        settings[1]['value'] = False
    elif case == 'unknown-target':
        args = ['--host', 'unknown.example.invalid', '--plan-only']
    elif case == 'local-target':
        data['_meta']['hostvars'][A]['ansible_connection'] = 'local'
    elif case == 'scope-conflict':
        data['_meta']['hostvars'][A]['execution_allowed'] = True
    elif case == 'host-limit':
        data['g']['hosts'] = [f'node-{i}.example.invalid' for i in range(11)]
        args = ['--group', 'g', '--plan-only']
    elif case == 'forks':
        args += ['--forks', '3']
    config_out = b'{' if case == 'config-json' else json.dumps(settings).encode()
    inv_out = b'{' if case == 'inventory-json' else json.dumps(data).encode()
    provider = script(tmp_path / 'synthetic provider.py', f'''
        import sys
        assert sys.argv[1:] == ['--list']
        with open({str(provider_trace)!r}, 'a') as log:
            log.write('--list\\n')
        sys.stdout.buffer.write({inv_out!r})
    ''')
    original = snapshot(provider)
    mixed = _native_error_first_stream(case == 'ready-dsa')
    for tool, prefix, output in (('ansible-config', 'config', config_out),
                                 ('ansible-inventory', 'inventory', inv_out)):
        stderr = mixed
        exit_code = 0
        if case == prefix + '-rc':
            exit_code, stderr = 7, mixed + b'\xff'
        elif case == prefix + '-error':
            stderr = mixed + b'[DEPRECATION WARNING]: inventory source was ignored\n'
        elif case == prefix + '-r2-nonzero':
            exit_code = 7
            stderr = mixed + _NEF_R2_FAILURES['provider_nonzero_unquoted_path_spaces']
        elif case.startswith(prefix + '-r2-'):
            stderr = mixed + _NEF_R2_FAILURES[case.removeprefix(prefix + '-r2-')]
        elif case == prefix + '-unknown':
            stderr = mixed + b'unclassified raw diagnostic\n'
        elif case == prefix + '-utf8':
            stderr = mixed + b'\xff'
        produce = (f'sys.stdout.buffer.write({output!r})' if tool == 'ansible-config' else
                   f'assert sys.argv[1:] == {["-i", str(provider), "--list"]!r}\n'
                   f'subprocess.run([{str(provider)!r}, "--list"], check=True)')
        body = (
            'import json, os, subprocess, sys\n'
            f'with open({str(trace)!r}, "a") as log:\n'
            f'    log.write(json.dumps([{tool!r}, sys.argv[1:], '
            f'{{k: os.environ.get(k) for k in {list(scan.FATAL_ENV)!r}}}]) + "\\n")\n'
            + produce + f'\nsys.stderr.buffer.write({stderr!r})\nraise SystemExit({exit_code})\n')
        script(work / tool, body)
    for name in ('ssh', 'scp', 'sftp', 'ansible', 'ansible-playbook', 'curl', 'wget', 'openssl', 'sshd', 'rpm'):
        script(work / name, f'''
            import sys
            with open({str(traps)!r}, 'a') as log:
                log.write({name!r} + '\\n')
            sys.exit(91)
        ''')
    env = {'PATH': str(work), 'HOME': str(tmp_path), 'LC_ALL': 'C.UTF-8',
           'PYTHONDONTWRITEBYTECODE': '1'}
    assert subprocess.run([str(work / 'ssh')], env=env, timeout=5).returncode == 91
    assert traps.read_text() == 'ssh\n'
    traps.unlink()
    result = subprocess.run(legacy_plan_command(LAUNCHER, ['-i', str(provider), *args]),
                            cwd=ROOT, env=env, capture_output=True, timeout=65)
    if reason:
        assert_denied(result, rc, reason)
    else:
        assert_ready(result, [A])
    expected = [['ansible-config', ['dump', '--format', 'json'], scan.FATAL_ENV],
                ['ansible-inventory', ['-i', str(provider), '--list'], scan.FATAL_ENV]][:calls]
    assert ([json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []) == expected
    assert (provider_trace.read_text().splitlines() if provider_trace.exists() else []) == (
        ['--list'] if calls == 2 else [])
    assert not traps.exists() and snapshot(provider) == original
    assert SECRET.encode() not in result.stdout + result.stderr
    assert str(tmp_path).encode() not in result.stdout + result.stderr
