"""S1 native synthetic context tests; never dispatch a real SSH command."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('batch_execution', ROOT / 'tools/batch_execution.py')
batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(batch)
A, B, C = 'a.example.invalid', 'b.example.invalid', 'unselected.example.invalid'
PKG = 'pqc_collect_packages'
TLS = 'pqc_collect_tls_services'

# Independent literal oracle for the only owner-approved overlay. The
# original options and original-source bytes remain checked after it.
_T2B_PROFILE = (('ControlMaster', 'no'), ('ControlPersist', 'no'),
                ('ControlPath', 'none'), ('StrictHostKeyChecking', 'yes'),
                ('BatchMode', 'yes'), ('PasswordAuthentication', 'no'),
                ('KbdInteractiveAuthentication', 'no'), ('UpdateHostKeys', 'no'),
                ('ForwardAgent', 'no'), ('ForwardX11', 'no'),
                ('GSSAPIDelegateCredentials', 'no'), ('PermitLocalCommand', 'no'))
_T2B_ARGS = tuple(x for k, v in _T2B_PROFILE for x in ('-o', k + '=' + v))
_T2B_CONFIG = ''.join(k + ' ' + v + '\n' for k, v in _T2B_PROFILE).encode('ascii')


@pytest.fixture
def native(tmp_path):
    cfg = tmp_path / 'ssh_config'
    cfg.write_text('Host *\n StrictHostKeyChecking yes\n ControlMaster no\n ConnectTimeout 10\n BatchMode yes\n UpdateHostKeys no\n')
    path = tmp_path / 'provider'
    trace = tmp_path / 'trace'
    marker = tmp_path / 'dispatch'

    def source(mode='inline', overrides=None, behavior='normal'):
        hv = {A: {PKG: False, 'ansible_host': 'a-address.example.invalid', 'ansible_port': 2222},
              B: {'ansible_user': 'dummy-b'}, C: {'ansible_connection': 'local'}}
        for name, values in (overrides or {}).items():
            hv[name].update(values)
        raw = {'all': {'vars': {'ansible_user': 'dummy', 'ansible_connection': 'ssh',
                               'ansible_ssh_args': f'-F {cfg} -o ControlMaster=no -o ControlPath=none',
                               'ansible_ssh_common_args': '-o ProxyJump=jump.example.invalid', PKG: True}},
               'pqc_targets': {'hosts': [A], 'children': ['nested']},
               'nested': {'hosts': [A, B], 'vars': {'ansible_user': 'dummy-group'}},
               'excluded': {'hosts': [C]}}
        if mode == 'inline':
            raw['_meta'] = {'hostvars': hv}
        script = f'''#!{sys.executable}
import json, sys, pathlib, time, os
p = pathlib.Path({str(trace)!r})
previous = p.read_text().splitlines() if p.exists() else []
with p.open('a') as f:
    f.write(json.dumps(sys.argv[1:]) + '\\n')
if {behavior!r} == 'timeout':
    time.sleep(30)
if {behavior!r} == 'residual':
    if os.fork() == 0:
        os.close(1); os.close(2); time.sleep(0.4)
        pathlib.Path({str(marker)!r}).write_text('LATE_CHILD')
        os._exit(0)
if {behavior!r} == 'flood':
    sys.stdout.write('x' * 4096); sys.exit(0)
if {behavior!r} == 'error':
    print('DUMMY_PRIVATE_SENTINEL', file=sys.stderr); sys.exit(7)
if {behavior!r} == 'duplicate':
    print('{{"duplicate":{{}},"duplicate":{{}}}}'); sys.exit(0)
if sys.argv[1:] == ['--list']:
    if any(json.loads(x) == ['--list'] for x in previous):
        print(json.dumps({{'changed':{{'hosts':['drift.example.invalid']}}}}))
    else:
        print(json.dumps({raw!r}))
elif len(sys.argv) == 3 and sys.argv[1] == '--host':
    print(json.dumps({hv!r}[sys.argv[2]]))
else:
    sys.exit(8)
'''
        path.write_text(script)
        path.chmod(0o700)
        return str(path)

    def calls():
        return [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []

    def request(**extra):
        return batch._scope.parse_scope({'pqc_scan_groups': ['pqc_targets'], **extra})

    def trap():
        # Positive control: an actual subprocess writes a synthetic marker.
        exe = tmp_path / 'ssh'
        exe.write_text(f'#!{sys.executable}\nfrom pathlib import Path\nPath({str(marker)!r}).write_text("TRIGGERED")\nraise SystemExit(91)\n')
        exe.chmod(0o700)
        assert subprocess.run([str(exe)], timeout=5, capture_output=True).returncode == 91
        assert marker.read_text() == 'TRIGGERED'
        marker.unlink()
        return str(exe)

    return source, calls, request, cfg, marker, trap


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
def test_native_context_once_and_precedence(native, mode):
    source, calls, request, _, _, _ = native
    path = source(mode)
    before = Path(path).read_bytes()
    ctx = batch._Context(path, request(pqc_scan_hosts=[A]))
    assert ctx._targets == (A, B)
    assert ctx._variables._inventory is ctx._inventory
    assert ctx._flags == {A: {PKG: False}, B: {PKG: True}}
    assert ctx._decisions[A]['requested_flags'][PKG] is False
    assert ctx._decisions[B]['requested_flags'][PKG] is True
    binding = batch._native_binding(ctx, A)
    assert binding.get_option('host') == 'a-address.example.invalid'
    assert binding.get_option('port') == 2222
    assert binding.get_option('remote_user') == 'dummy-group'
    binding_b = batch._native_binding(ctx, B)
    assert binding_b.get_option('remote_user') == 'dummy-b'
    argv, _ = batch._native_argv(binding)
    assert b'ProxyJump=jump.example.invalid' in argv
    assert b'Port=2222' in argv and b'User="dummy-group"' in argv
    assert argv[-2:] == (b'a-address.example.invalid', b':')
    assert calls().count(['--list']) == 1
    if mode == 'inline':
        assert calls() == [['--list']]
    else:
        assert sorted(c[1] for c in calls() if c[0] == '--host') == sorted((A, B, C))
    assert Path(path).read_bytes() == before


def test_native_group_host_vars_precedence(native, tmp_path):
    source, calls, request, _, _, _ = native
    p = source()
    group = tmp_path / 'group_vars'
    group.mkdir()
    (group / 'nested.yml').write_text('pqc_collect_openssl: false\n')
    host = tmp_path / 'host_vars'
    host.mkdir()
    (host / (B + '.yml')).write_text('pqc_collect_openssl: true\n')
    ctx = batch._Context(p, request())
    assert ctx._flags[A]['pqc_collect_openssl'] is False
    assert ctx._flags[B]['pqc_collect_openssl'] is True
    assert calls() == [['--list']]


@pytest.mark.parametrize('values', [
    {'ansible_connection': 'local'}, {'ansible_connection': 'paramiko'},
    {'ansible_host': '127.0.0.1'}, {'ansible_ssh_host': 'localhost'},
    {'ansible_become': True}, {'ansible_become': 'yes'},
    {'ansible_ssh_host_key_checking': False},
    {'ansible_ssh_common_args': '-o StrictHostKeyChecking=no'},
    {'ansible_ssh_common_args': '-o ProxyCommand=bad'},
    {'ansible_ssh_common_args': '-o LocalCommand=bad'},
    {'ansible_ssh_common_args': '-o HostName=localhost'},
    {'ansible_ssh_common_args': '-o ProxyJump=127.0.0.1'},
    {'ansible_ssh_common_args': '-o ControlPersist=60qq'},
    {'ansible_ssh_common_args': '-o ControlPersist="60s'},
    {'ansible_ssh_common_args': '-o ConnectTimeout=60'},
    {'ansible_ssh_common_args': '{{ unsafe }}'},
    {'ansible_ssh_retries': 1}, {'ansible_password': 'DUMMY_PRIVATE_SENTINEL'},
    {'ansible_shell_type': 'powershell'}, {'pqc_target_ids': [C]},
    {'pqc_collect_tls_services': True},
])
def test_before_connect_rejects_negative(native, values, capsys, monkeypatch):
    source, calls, request, _, marker, trap = native
    exe = trap()
    monkeypatch.setenv('PATH', str(Path(exe).parent) + ':' + os.environ['PATH'])
    # This witness isolates the native Ansible guard from the unavailable
    # OpenSSH -G verification. It is not an effective OpenSSH proof.
    monkeypatch.setattr(batch, '_effective_ssh', lambda argv, fingerprint: ('SYNTHETIC_ONLY',))
    # A first, valid host must not permit partial batch dispatch.
    with pytest.raises(batch.Denied) as error:
        ctx = batch._Context(source(overrides={B: values}), request())
        ctx._preflight()
    assert error.value.code in (3, 4)
    assert calls().count(['--list']) <= 1
    assert not marker.exists()
    assert 'DUMMY_PRIVATE_SENTINEL' not in str(error.value)
    assert 'DUMMY_PRIVATE_SENTINEL' not in ''.join(capsys.readouterr())


def test_forged_plan_active_extra_vars(native):
    source, calls, request, _, _, _ = native
    p = source()
    for forged in ({'plan_status': 'READY', 'target_ids': [C], 'execution_allowed': True},
                   dict(request(), extra_vars={'ansible_become': True}),
                   request(pqc_scan_profile='active', pqc_active_opt_in=True,
                           pqc_active_endpoints=[{'source_host': A, 'protocol': 'ssh',
                                                  'address': A, 'port': 22, 'sni': None}])):
        with pytest.raises(batch.Denied) as error:
            batch._Context(p, forged)
        assert error.value.code == 2
    assert calls() == []


@pytest.mark.parametrize('behavior, reason', [('error', 'INVENTORY_PROVIDER_ERROR'),
    ('duplicate', 'DUPLICATE_INVENTORY_KEY'), ('timeout', 'INVENTORY_TIMEOUT'),
    ('flood', 'INVENTORY_OUTPUT_LIMIT'), ('residual', 'INVENTORY_RESIDUAL_PROCESS')])
def test_bounded_native_provider(native, monkeypatch, behavior, reason, capsys):
    source, calls, request, _, marker, _ = native
    if behavior == 'timeout':
        monkeypatch.setattr(batch, '_PROVIDER_SECONDS', 2)
    if behavior == 'flood':
        monkeypatch.setattr(batch._scope, 'OUT_BYTES', 1024)
    with pytest.raises(batch.Denied) as error:
        batch._Context(source(behavior=behavior), request())
    assert error.value.reason == reason
    assert calls() == [['--list']]
    assert 'DUMMY_PRIVATE_SENTINEL' not in ''.join(capsys.readouterr())
    if behavior == 'residual':
        time.sleep(0.6)
        assert not marker.exists()


def test_no_public_live_contract(native):
    source, calls, request, _, marker, trap = native
    trap()
    ctx = batch._Context(source(), request())
    for name in (A, C):
        with pytest.raises(batch.Denied) as error:
            ctx._boundary(name)
        assert error.value.reason == 'BATCH_GUARD_DENIED'
    assert not marker.exists()
    assert calls() == [['--list']]
    assert len(batch._scope.PUBLIC_FIELDS) == 12


def test_native_boundary_instrumentation_without_openssh_proof(native, snapshot_consumer, monkeypatch):
    source, calls, request, _, marker, trap = native
    exe = trap()
    monkeypatch.setenv('PATH', str(Path(exe).parent) + ':' + os.environ['PATH'])
    ctx = batch._Context(source(), request())
    # Positive control uses the *actual* native Connection.exec_command with
    # the test-only ssh executable. No network or managed host is involved.
    raw = batch._native_binding(ctx, A)
    try:
        raw.exec_command(batch.COMMAND, sudoable=False)
    except Exception:
        pass
    assert marker.read_text() == 'TRIGGERED'
    marker.unlink()
    # The synthetic -G reader consumes the real private snapshot; a bare
    # fabricated comparison digest can no longer authorize a final witness.
    # Native option consumption, argv construction and _run guard are real.
    ctx._preflight()
    original = ctx._bound[A]
    seen = []
    monkeypatch.setattr(batch, '_stop_s1', lambda: seen.append('guarded') or (0, b'', b''))
    assert ctx._boundary(A) == (0, b'', b'')
    assert ctx._bound[A] is original and ctx._variables._inventory is ctx._inventory
    assert seen == ['guarded'] and not marker.exists()
    assert calls().count(['--list']) == 1
    with pytest.raises(batch.Denied):
        ctx._boundary(C)
    ctx._inventory.hosts[B].set_variable('ansible_user', 'drift')
    with pytest.raises(batch.Denied):
        ctx._boundary(A)
    assert seen == ['guarded'] and not marker.exists()


def test_actual_openssh_effective_config_required(native, monkeypatch):
    source, calls, request, _, marker, _ = native
    ctx = batch._Context(source(), request())
    if not Path('/usr/bin/ssh').is_file():
        with pytest.raises(batch.Denied) as error:
            ctx._preflight()
        assert error.value.reason == 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE'
        assert ctx._bound == ctx._proofs == {}
        assert not marker.exists()
        pytest.skip('NOT_TESTED: actual OpenSSH effective config and positive guarded boundary unavailable')
    ctx._preflight()
    seen = []
    monkeypatch.setattr(batch, '_stop_s1', lambda: seen.append('guarded') or (0, b'', b''))
    assert ctx._boundary(A) == (0, b'', b'')
    assert seen == ['guarded'] and not marker.exists()
    assert calls().count(['--list']) == 1


def test_original_plan_only_cli_unchanged(native):
    source, calls, _, _, marker, trap = native
    trap()
    path = source()
    prefix = [sys.executable, '-I', '-B', str(ROOT / 'tools/pqc_scan.py'), '-i', path,
              '--group', 'pqc_targets']
    denied = subprocess.run(prefix, capture_output=True, timeout=15)
    assert denied.returncode == 2 and not denied.stdout
    assert b'LIVE_NOT_AVAILABLE' in denied.stderr and calls() == []
    result = subprocess.run(prefix + ['--plan-only'], capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    plan = json.loads(result.stdout)
    assert set(plan) == set(batch._scope.PUBLIC_FIELDS) and len(plan) == 12
    assert plan['target_ids'] == [A, B] and plan['plan_only'] is True
    assert plan['execution_allowed'] is False and plan['active_dispatch_allowed'] is False
    assert plan['profile_status'] == 'VALIDATED' and calls() == [['--list']]
    assert not marker.exists()


@pytest.mark.parametrize('config_line', ['Match exec /bin/false', 'Include /tmp/another.conf',
    'HostName localhost', 'ProxyCommand /bin/false', 'UserKnownHostsFile /dev/null'])
def test_config_file_unsafe_syntax(native, config_line, monkeypatch):
    source, calls, request, cfg, marker, trap = native
    exe = trap()
    monkeypatch.setenv('PATH', str(Path(exe).parent) + ':' + os.environ['PATH'])
    cfg.write_text(cfg.read_text() + config_line + '\n')
    ctx = batch._Context(source(), request())
    with pytest.raises(batch.Denied) as error:
        ctx._preflight()
    assert error.value.code == 4
    assert ctx._bound == ctx._proofs == {} and not marker.exists()
    assert calls() == [['--list']]


def test_native_cli_extra_vars_denied(native, monkeypatch):
    from ansible import context
    source, calls, request, _, _, _ = native
    path = source()
    monkeypatch.setattr(context, 'CLIARGS', {'extra_vars': ['ansible_become=true']})
    with pytest.raises(batch.Denied) as error:
        batch._Context(path, request())
    assert error.value.reason == 'NATIVE_CONTEXT_UNVERIFIED' and calls() == []


@pytest.fixture
def snapshot_source(tmp_path):
    # The ordered Host blocks, whitespace and absolute identity paths are
    # intentional: the snapshot must copy the validated bytes, not re-render
    # or interpret the OpenSSH config. All values are synthetic.
    source = tmp_path / 'source_config'
    source.write_bytes(b'# ordered configuration\nHost destination.example.invalid\n'
                       b' User dummy-destination\n IdentityFile /dummy/destination-id\n'
                       b'Host jump-one.example.invalid\n User dummy-jump\n'
                       b' IdentityFile /dummy/jump-one-id\nHost *\n'
                       b' StrictHostKeyChecking yes\n ControlMaster no\n'
                       b' ConnectTimeout 10\n BatchMode yes\n UpdateHostKeys no\n')
    argv = (b'ssh', b'-C', b'-o', b'User="dummy-cli"', b'-F', os.fsencode(source),
            b'-o', b'Port=2222', b'-o',
            b'ProxyJump=jumpuser@jump-one.example.invalid:2201,jump-two.example.invalid:2202',
            b'destination.example.invalid', b':')
    return source, argv


@pytest.fixture
def snapshot_consumer(monkeypatch):
    # Fixed-binary availability seam only. Never launch OpenSSH in these
    # cases; the real bounded child reads the actual -F path and returns its
    # bytes. The synthetic -G output is explicitly NOT an OpenSSH proof.
    original_is_file = Path.is_file
    original_access = os.access
    original_which = batch.shutil.which
    original_command = batch._scope.bounded_command
    monkeypatch.setattr(Path, 'is_file', lambda p: str(p) == '/usr/bin/ssh' or original_is_file(p))
    monkeypatch.setattr(os, 'access', lambda p, *a, **kw: str(p) == '/usr/bin/ssh'
                        or original_access(p, *a, **kw))
    monkeypatch.setattr(batch.shutil, 'which', lambda exe, *a, **kw: '/usr/bin/ssh'
                        if exe in ('ssh', '/usr/bin/ssh') else original_which(exe, *a, **kw))
    monkeypatch.setattr(batch, '_ssh_binary_identity', lambda binary: ('SYNTHETIC_BINARY_ONLY',))
    calls = []
    controls = {'before': lambda i: None, 'after': lambda i: None, 'error': None}

    def consume(argv, env, **limits):
        if argv[:2] != ['/usr/bin/ssh', '-G']:
            return original_command(argv, env, **limits)
        assert limits == {'timeout': 5, 'out_cap': 65536, 'err_cap': 65536}
        args = argv[2:]
        p = Path(args[args.index('-F') + 1])
        i = len(calls)
        controls['before'](i)
        try:
            # Record the exact file a consumer reopened, not just a hash or
            # the ultimate guard status. No unsafe config is interpreted.
            code = ('import pathlib,sys; p=pathlib.Path(sys.argv[1]); '
                    'sys.stdout.buffer.write(p.read_bytes())')
            rc, raw, err = original_command([sys.executable, '-I', '-B', '-c', code, str(p)],
                                            env, **limits)
            assert rc == 0 and not err
            calls.append((tuple(args), p, raw, p.parent.stat().st_mode & 0o777,
                          p.stat().st_mode & 0o777, p.stat().st_uid, p.is_symlink()))
            if controls['error'] is not None:
                raise controls['error']
            opts = {}
            for x in args:
                if '=' in x:
                    k, v = x.split('=', 1)
                    opts.setdefault(k, v)
            # Fixed, synthetic records exercise the existing output parser;
            # input option preservation is independently asserted below.
            fields = {'hostname': args[-1], 'user': opts.get('User', 'dummy').strip('"'),
                      'port': opts.get('Port', '22'), 'connecttimeout': '10',
                      'stricthostkeychecking': 'yes', 'controlmaster': 'no',
                      'controlpersist': 'no', 'canonicalizehostname': 'no',
                      'batchmode': 'yes', 'hashknownhosts': 'no', 'forwardagent': 'no', 'forwardx11': 'no',
                      'gssapiauthentication': 'no', 'gssapidelegatecredentials': 'no', 'updatehostkeys': 'no',
                      'permitlocalcommand': 'no', 'passwordauthentication': 'no',
                      'kbdinteractiveauthentication': 'no', 'identityfile': '/dummy/identity',
                      'userknownhostsfile': '/dummy/known_hosts',
                      'globalknownhostsfile': '/dummy/system_known_hosts',
                      'proxyjump': opts.get('ProxyJump', 'none')}
            out = ''.join(f'{k} {v}\n' for k, v in fields.items()).encode('ascii')
            return 0, out, b''
        finally:
            controls['after'](i)

    monkeypatch.setattr(batch._scope, 'bounded_command', consume)
    return calls, controls


def _assert_snapshot_calls(calls, source, validated):
    assert calls
    for args, p, raw, dm, fm, owner, symlink in calls:
        assert args.count('-F') == 1 and args[args.index('-F') + 1] == str(p)
        assert str(source) not in args and p != source
        assert args[:len(_T2B_ARGS)] == _T2B_ARGS
        assert raw == _T2B_CONFIG + validated and (dm, fm, owner, symlink) == (0o700, 0o600, os.geteuid(), False)
        assert not p.exists() and not p.parent.exists()


def test_validated_snapshot_preserves_consumer_argv_and_bytes(snapshot_source, snapshot_consumer):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    validated = source.read_bytes()
    fingerprint = batch._config(str(source))
    first = batch._effective_ssh(argv, fingerprint)
    assert len(first) == len(calls) == 3
    _assert_snapshot_calls(calls, source, validated)
    snapshot = calls[0][1]
    assert all(c[1] == snapshot for c in calls)
    original_args = [os.fsdecode(x) for x in argv[1:-1]]
    expected = original_args[:]
    expected[expected.index('-F') + 1] = str(snapshot)
    assert calls[0][0] == (*_T2B_ARGS, *expected)
    assert calls[1][0] == (*_T2B_ARGS, '-F', str(snapshot), '-o', 'Port=2202', '-o',
                           'ProxyJump=jumpuser@jump-one.example.invalid:2201', 'jump-two.example.invalid')
    assert calls[2][0] == (*_T2B_ARGS, '-F', str(snapshot), '-o', 'Port=2201', '-o', 'User=jumpuser',
                           'jump-one.example.invalid')
    assert source.read_bytes() == validated and argv[5] == os.fsencode(source)
    assert batch._effective_ssh(argv, fingerprint) == first
    _assert_snapshot_calls(calls, source, validated)
    assert len(calls) == 6 and calls[3][1] != snapshot
    assert all(c[1] == calls[3][1] for c in calls[3:])


@pytest.mark.parametrize('consumer_index', [0, 1, 2], ids=['destination', 'jump-one', 'jump-two'])
@pytest.mark.parametrize('transient', [False, True], ids=['permanent', 'transient'])
def test_snapshot_source_reopen_race(snapshot_source, snapshot_consumer, consumer_index, transient):
    source, argv = snapshot_source
    calls, controls = snapshot_consumer
    validated = source.read_bytes()
    fingerprint = batch._config(str(source))
    unsafe = validated + b'Include /dummy/unvalidated.conf\n'

    def before(i):
        if i == consumer_index:
            source.write_bytes(unsafe)

    def after(i):
        if i == consumer_index and transient:
            source.write_bytes(validated)

    controls.update(before=before, after=after)
    # The stronger closure identity detects a restored transient edit as
    # well as a permanent change; every completed consumer still read only
    # the validated snapshot, never the changed source pathname.
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, fingerprint)
    assert error.value.code == 4
    assert error.value.reason == ('CONNECTION_CONTEXT_DRIFT' if transient else 'SSH_CONFIG_INCLUDE_UNVERIFIED')
    assert len(calls) == consumer_index + 1
    assert source.read_bytes() == (validated if transient else unsafe)
    _assert_snapshot_calls(calls, source, validated)
    assert len({c[1] for c in calls}) == 1


@pytest.mark.parametrize('unsafe', [False, True], ids=['valid-but-changed', 'unvalidated-include'])
def test_snapshot_refuses_source_drift_before_first_consumer(snapshot_source, snapshot_consumer, unsafe):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    fingerprint = batch._config(str(source))
    source.write_bytes(source.read_bytes() + (b'Include /dummy/unvalidated.conf\n' if unsafe
                                             else b'# changed source\n'))
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, fingerprint)
    assert error.value.code == 4
    assert error.value.reason == ('SSH_CONFIG_INCLUDE_UNVERIFIED' if unsafe else 'CONNECTION_CONTEXT_DRIFT')
    assert calls == []


def test_snapshot_drift_after_validation_before_child(snapshot_source, snapshot_consumer, monkeypatch):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    validated = source.read_bytes()
    fingerprint = batch._config(str(source))
    original = batch.tempfile.TemporaryDirectory
    paths = []

    def create(*a, **kw):
        directory = original(*a, **kw)
        paths.append(Path(directory.name))
        source.write_bytes(validated + b'# changed after validated read\n')
        return directory

    monkeypatch.setattr(batch.tempfile, 'TemporaryDirectory', create)
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, fingerprint)
    assert error.value.reason == 'CONNECTION_CONTEXT_DRIFT' and calls == []
    assert len(paths) == 1 and not paths[0].exists()


@pytest.mark.parametrize('failure', ['timeout', 'exception', 'interrupt'])
def test_snapshot_cleanup_on_consumer_failure(snapshot_source, snapshot_consumer, failure):
    source, argv = snapshot_source
    calls, controls = snapshot_consumer
    exc = {'timeout': batch.Denied(3, 'INVENTORY_TIMEOUT'), 'exception': RuntimeError('synthetic'),
           'interrupt': KeyboardInterrupt()}[failure]
    controls['error'] = exc
    validated = source.read_bytes()
    with pytest.raises(type(exc)) as error:
        batch._effective_ssh(argv, batch._config(str(source)))
    assert error.value is exc and len(calls) == 1
    _assert_snapshot_calls(calls, source, validated)
    assert source.read_bytes() == validated


def test_snapshot_creation_failure_is_closed(snapshot_source, snapshot_consumer, monkeypatch):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    original = os.open
    paths = []

    def deny(path, flags, *args, **kwargs):
        p = Path(path)
        parent = Path(os.readlink(f'/proc/self/fd/{kwargs["dir_fd"]}')) if kwargs.get('dir_fd') is not None else p.parent
        if p.name == 'config' and parent.name.startswith('pqc-ssh-'):
            paths.append(parent)
            raise PermissionError('synthetic creation failure')
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, 'open', deny)
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, batch._config(str(source)))
    assert error.value.reason == 'SSH_CONFIG_SNAPSHOT_ERROR' and calls == []
    assert len(paths) == 1 and not paths[0].exists()


def test_snapshot_cleanup_failure_discards_completed_proof(snapshot_source, snapshot_consumer, monkeypatch):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    monkeypatch.setattr(batch, '_SNAPSHOT_POISONED', False)
    monkeypatch.setattr(batch, '_SNAPSHOT_LATCH', None)
    original = batch.tempfile.TemporaryDirectory.cleanup

    def fail_after_cleanup(directory):
        original(directory)
        if Path(directory.name).name.startswith('pqc-ssh-'):
            # Reported cleanup failure must deny even after all valid output.
            # Remove the test directory first so this oracle leaks no files.
            raise OSError('synthetic cleanup failure')

    monkeypatch.setattr(batch.tempfile.TemporaryDirectory, 'cleanup', fail_after_cleanup)
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, batch._config(str(source)))
    assert error.value.reason == 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED' and len(calls) == 3
    _assert_snapshot_calls(calls, source, source.read_bytes())


def test_native_guard_uses_snapshots_and_terminal_stop(native, snapshot_consumer, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    calls, controls = snapshot_consumer
    validated = cfg.read_bytes()
    ctx = batch._Context(source(), request())
    original_runs = []

    def deny_run(*args, **kwargs):
        original_runs.append(True)
        pytest.fail('original native _run must not be called')

    monkeypatch.setattr(ssh.Connection, '_run', deny_run)
    ctx._preflight()
    assert len(calls) == 4 and set(ctx._proofs) == {A, B}
    assert all(os.fsencode(cfg) in proof[0] for proof in ctx._proofs.values())
    # Clean positive path: all original native transport calls remain blocked.
    with pytest.raises(batch.Denied) as error:
        ctx._boundary(A)
    assert error.value.code == 2 and error.value.reason == 'LIVE_NOT_AVAILABLE'
    assert len(calls) == 10 and original_runs == [] and not marker.exists()
    assert provider_calls() == [['--list']] and cfg.read_bytes() == validated
    _assert_snapshot_calls(calls, cfg, validated)
    assert len({c[1] for c in calls}) == 5
    # Inject a restored edit on the retained connection's last jump proof.
    controls['before'] = lambda i: cfg.write_bytes(validated + b'Include /dummy/unvalidated.conf\n') if i == 15 else None
    controls['after'] = lambda i: cfg.write_bytes(validated) if i == 15 else None
    with pytest.raises(batch.Denied) as error:
        ctx._boundary(A)
    assert error.value.code == 4 and error.value.reason == 'CONNECTION_CONTEXT_DRIFT'
    assert len(calls) == 16 and original_runs == [] and not marker.exists()
    assert provider_calls() == [['--list']] and cfg.read_bytes() == validated
    _assert_snapshot_calls(calls, cfg, validated)
    # Persistent drift must stop before another consumer.
    cfg.write_bytes(validated + b'# persistent edit\n')
    with pytest.raises(batch.Denied) as error:
        ctx._boundary(A)
    assert error.value.reason == 'CONNECTION_CONTEXT_DRIFT'
    assert original_runs == [] and not marker.exists() and len(calls) == 16
    _assert_snapshot_calls(calls, cfg, validated)


@pytest.mark.parametrize('line, reason', [
    (b'Include /dummy/unvalidated.conf\n', 'SSH_CONFIG_INCLUDE_UNVERIFIED'),
    (b'Match exec /dummy/never-execute\n', 'SSH_CONFIG_UNVERIFIED'),
])
def test_snapshot_stable_unsafe_zero_child(snapshot_source, snapshot_consumer, line, reason):
    import hashlib
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    raw = source.read_bytes() + line
    source.write_bytes(raw)
    # Even an exact hash of stable disallowed content is not validation.
    with pytest.raises(batch.Denied) as error:
        batch._effective_ssh(argv, hashlib.sha256(raw).hexdigest())
    assert error.value.code == 4 and error.value.reason == reason and calls == []


# Only a private engineering harness may replace this test fixture's path.
# No product option, environment variable or inventory field selects it.
_TEST_NATIVE_CLIENT = Path('/usr/bin/ssh')


@pytest.fixture
def native_client(monkeypatch):
    if not _TEST_NATIVE_CLIENT.is_file():
        pytest.skip('NOT_TESTED: approved actual OpenSSH client unavailable')
    if _TEST_NATIVE_CLIENT != Path('/usr/bin/ssh'):
        monkeypatch.setattr(batch, '_fixed_ssh', lambda argv: _TEST_NATIVE_CLIENT)
    original = batch._scope.bounded_command
    calls = []

    def observed(argv, env, **limits):
        result = original(argv, env, **limits)
        if argv[:2] == [str(_TEST_NATIVE_CLIENT), '-G']:
            assert limits['timeout'] <= 5 and limits['out_cap'] == limits['err_cap'] == 65536
            assert result[0] == 0
            p = Path(argv[argv.index('-F') + 1])
            fields = {}
            for line in result[1].decode('utf-8').splitlines():
                key, value = line.split(' ', 1)
                fields.setdefault(key, []).append(value)
            calls.append((tuple(argv[2:]), p, fields))
        return result

    monkeypatch.setattr(batch._scope, 'bounded_command', observed)
    return original, calls


def _native_fields(command, args):
    rc, out, _ = command([str(_TEST_NATIVE_CLIENT), '-G', *args], dict(os.environ),
                         timeout=5, out_cap=65536, err_cap=65536)
    assert rc == 0
    fields = {}
    for line in out.decode('utf-8').splitlines():
        k, v = line.split(' ', 1)
        fields.setdefault(k, []).append(v)
    return fields


def _without_mux(fields):
    return {k: v for k, v in fields.items() if k not in ('controlmaster','controlpersist','controlpath')}


def _assert_no_mux(fields):
    assert fields['controlmaster'] == ['false'] and fields['controlpersist'] == ['no']
    assert fields.get('controlpath', ['none']) == ['none']


def test_b_native_explicit_closure_and_no_mux(native, native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    command, consumers = native_client
    mux = tmp_path / 'mux-must-not-exist'
    parts = tmp_path / 'parts'; parts.mkdir(mode=0o700)
    inner = parts / 'inner'; inner.mkdir(mode=0o700)
    (inner / '00.conf').write_text('Host jump-two.example.invalid\n User jump-second\n Host *\n Ciphers aes256-ctr\n')
    (parts / '10.conf').write_text(f'Include {inner}/*.conf\nHost *\nPort 2233\n')
    (parts / '20.conf').write_text('Host *\nPort 2244\n')
    cfg.write_text(f'Include {parts}/*.conf {parts}/empty-*.conf\n'
                   'Host *\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\nConnectTimeout 10\n'
                   'ControlMaster auto\nControlPersist 60s\n'
                   f'ControlPath {mux}/%C\nMatch final all\nIdentityFile /dummy/identity\n')
    raw = f'-C -o ControlMaster=auto -o ControlPersist=60s -F {cfg}'
    chain = 'jumpuser@jump-one.example.invalid:2201,jump-two.example.invalid:2202'
    override = {h: {'ansible_ssh_args': raw, 'ansible_ssh_common_args': f'-o ProxyJump={chain}',
                    'ansible_control_path_dir': str(mux), 'ansible_control_path': '%(directory)s/%%h-%%p-%%r'}
                for h in (A, B)}
    ctx = batch._Context(source(overrides=override), request())
    ran = []
    def deny_run(*a, **kw):
        ran.append(True)
        pytest.fail('original _run must not execute')
    monkeypatch.setattr(ssh.Connection, '_run', deny_run)
    ctx._preflight()
    assert len(consumers) == 6 and not mux.exists() and ran == []
    assert provider_calls() == [['--list']]
    dest, last, first = consumers[:3]
    assert dest[1] == last[1] == first[1] and not dest[1].parent.exists()
    for _, _, f in (dest, last, first):
        _assert_no_mux(f)
        assert f['ciphers'] == ['aes256-ctr']
    assert last[2]['user'] == ['jump-second'] and last[2]['port'] == ['2202']
    assert last[2]['proxyjump'] == ['jumpuser@jump-one.example.invalid:2201']
    assert first[2]['user'] == ['jumpuser'] and first[2]['port'] == ['2201']
    for args, snapshot, f in (dest, last, first):
        # Direct real OpenSSH baseline on the validated synthetic source;
        # compare every effective field except the owner-approved mux change.
        baseline = list(args); baseline[baseline.index('-F') + 1] = str(cfg)
        assert _without_mux(_native_fields(command, baseline)) == _without_mux(f)
    assert not mux.exists()
    conn = ctx._bound[A]
    saved = batch._native_raw(conn)[0]
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'LIVE_NOT_AVAILABLE' and ran == [] and not marker.exists()
    assert batch._native_raw(conn)[0] == saved and not mux.exists()
    # Same effective no-mux argv, but a different raw intent is still drift.
    conn.set_option('ssh_args', raw.replace('60s', '90s'))
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT' and ran == [] and not mux.exists()


def test_b_native_synthetic_implicit_source_selection(native, native_client, tmp_path, monkeypatch):
    # Controlled source-selection oracle; does not qualify the installed
    # client's real compiled implicit system pathname.
    source, provider_calls, request, _, _, _ = native
    command, consumers = native_client
    user, system = tmp_path/'user', tmp_path/'system'
    user.mkdir(mode=0o700); system.mkdir(mode=0o700)
    monkeypatch.setattr(batch, '_implicit_roots', lambda: (user, system, ('synthetic-selection-only',)))
    (user/'10.conf').write_text('Host *\n Port 2233\n Ciphers aes256-ctr\n')
    (system/'10.conf').write_text('Host *\n Port 2244\n BatchMode yes\n UpdateHostKeys no\n StrictHostKeyChecking yes\n')
    (user/'config').write_text('Include 10.conf empty-*.conf\nHost *\n ControlMaster auto\n ControlPersist 60s\n')
    (system/'ssh_config').write_text('Include 10.conf\nHost *\nConnectTimeout 10\n')
    raw = '-C -o ControlMaster=auto -o ControlPersist=60s'
    overrides = {h: {'ansible_ssh_args': raw, 'ansible_ssh_common_args': ''} for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request())
    ctx._preflight()
    assert len(consumers) == 2 and provider_calls() == [['--list']]
    assert all(b'-F' not in ctx._proofs[h][0] for h in (A,B))
    assert consumers[1][2]['port'] == ['2233'] and consumers[1][2]['batchmode'] == ['yes']
    _assert_no_mux(consumers[1][2])
    baseline = tmp_path/'baseline'
    baseline.write_text(f'Include {user}/10.conf\nControlMaster auto\nControlPersist 60s\n'
                        f'Include {system}/10.conf\nConnectTimeout 10\n')
    for args, snapshot, fields in consumers:
        ba = list(args); ba[ba.index('-F') + 1] = str(baseline)
        assert _without_mux(_native_fields(command, ba)) == _without_mux(fields)
        assert not snapshot.parent.exists()
    (user/'empty-new.conf').write_text('Host *\n User drift\n')
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(B)
    assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT'


@pytest.mark.parametrize('case', ['cycle','depth','files','bytes','aggregate','enumeration','symlink','secret','exec','foreign'])
def test_b_closure_rejects_unsafe_or_unbounded(tmp_path, case):
    root = tmp_path/'config'
    root.write_text('Host *\nBatchMode yes\nUpdateHostKeys no\n')
    if case == 'cycle':
        root.write_text(f'Include {root}\n')
    elif case == 'depth':
        prev = root
        for i in range(9):
            nxt = tmp_path/f'{i}.conf'; prev.write_text(f'Include {nxt}\n'); prev = nxt
        prev.write_text('Host *\n')
    elif case == 'files':
        for i in range(32):
            (tmp_path/f'{i}.conf').write_text('Host *\n')
        root.write_text(f'Include {tmp_path}/*.conf\n')
    elif case == 'bytes':
        root.write_bytes(b'#'+b'x'*65536)
    elif case == 'aggregate':
        for i in range(5):
            (tmp_path/f'{i}.conf').write_bytes(b'#'+b'x'*65534+b'\n')
        root.write_text(f'Include {tmp_path}/*.conf\n')
    elif case == 'enumeration':
        for i in range(257):
            (tmp_path/f'item-{i}').touch()
        root.write_text(f'Include {tmp_path}/empty-*.conf\n')
    elif case == 'symlink':
        other = tmp_path/'link.conf'; other.symlink_to(root)
        root.write_text(f'Include {other}\n')
    elif case == 'secret':
        # Synthetic name only; do not create or read a private key.
        root.write_text(f'Include {tmp_path}/id_rsa\n')
    elif case == 'exec':
        root.write_text('Host never.example.invalid\n Match exec /dummy/never-execute\n')
    else:
        root.write_text('Include /dummy/unvalidated.conf\n')
    with pytest.raises(batch.Denied) as exc:
        batch._config(str(root))
    assert exc.value.code == 4


def test_b_native_worker_consumption_no_mux(native, native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    _, consumers = native_client
    mux = tmp_path/'worker-mux-must-not-exist'
    raw = f'-C -F {cfg} -o ControlMaster=auto -o ControlPersist=60s'
    overrides = {h: {PKG: True, 'ansible_ssh_args': raw, 'ansible_control_path_dir': str(mux)}
                 for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request(**{f:f == PKG for f in batch._COLLECTORS}))
    parent = os.getpid()
    command = batch._scope.bounded_command
    def proof(argv, env, **limits):
        result = command(argv, env, **limits)
        if argv[:2] == [str(_TEST_NATIVE_CLIENT), '-G']:
            assert result[0] == 0
            f = dict(x.split(' ',1) for x in result[1].decode().splitlines())
            assert f['controlmaster'] == 'false' and f['controlpersist'] == 'no'
            assert f.get('controlpath','none') == 'none'
            if os.getpid() != parent:
                with (tmp_path/f'proof-{os.getpid()}').open('a') as stream:
                    stream.write('native-proof\n')
        return result
    monkeypatch.setattr(batch._scope, 'bounded_command', proof)
    def forbidden(*a, **kw):
        marker.write_text('ORIGINAL_RUN_FORBIDDEN')
        raise AssertionError('original _run')
    monkeypatch.setattr(ssh.Connection, '_run', forbidden)
    monkeypatch.setattr(batch, '_restricted_connection', batch._LegacySyntheticConnection(lambda name: 'CONNECTED'))
    def adapter(name):
        (tmp_path/f'adapter-{name}').write_text(str(os.getpid()))
        return {'state':'COLLECTED','reason_code':'COLLECTED','rc':0,'collection_ids':[]}
    monkeypatch.setattr(batch, '_passive_adapters', lambda: {PKG:adapter})
    rc, manifest = batch.execute_batch(ctx)
    assert rc == 0 and batch.validate_terminal_manifest(manifest, rc) is None
    assert [h['host_state'] for h in manifest['hosts']] == ['COMPLETE','COMPLETE']
    pids = [int((tmp_path/f'adapter-{h}').read_text()) for h in (A,B)]
    assert len(set(pids)) == 2 and parent not in pids
    for pid in pids:
        assert len((tmp_path/f'proof-{pid}').read_text().splitlines()) == 2
    assert not marker.exists() and not mux.exists() and provider_calls() == [['--list']]
    assert consumers


def test_b_unqualified_implicit_entry_stops_before_consumer(native, monkeypatch, tmp_path):
    source, provider_calls, request, _, marker, _ = native
    raw = '-C -o ControlMaster=auto -o ControlPersist=60s'
    ctx = batch._Context(source(overrides={A: {'ansible_ssh_args': raw}}), request())
    # An unknown binary must fail regardless of whether a qualified stock
    # client happens to be installed on the test host.
    unknown = tmp_path/'unqualified-client'; unknown.write_bytes(b'not an approved ELF'); unknown.chmod(0o700)
    monkeypatch.setattr(batch, '_fixed_ssh', lambda argv: unknown)
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('unqualified consumer'))
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.reason == 'SSH_IMPLICIT_ROOT_UNQUALIFIED' and exc.value.code == 4
    assert not ctx._bound and not ctx._proofs and not marker.exists()
    assert provider_calls() == [['--list']]


@pytest.fixture
def qualified_native_client(native_client):
    import hashlib
    if hashlib.sha256(_TEST_NATIVE_CLIENT.read_bytes()).hexdigest() not in {digest for _,digest in batch._IMPLICIT_BUILDS}:
        pytest.skip('NOT_TESTED: qualified stock client build unavailable')
    return native_client


def _qualified_test_roots(monkeypatch, user, system):
    # The real resolver must qualify the actual selected ELF and its passwd
    # home before the test maps its two source roots into synthetic storage.
    # No qualification result, digest, or installed build identity is mocked.
    resolver = batch._implicit_roots
    def select():
        real_user, real_system, binding = resolver()
        assert real_system == Path('/etc/ssh')
        return user, system, binding
    monkeypatch.setattr(batch, '_implicit_roots', select)


def _managed_fixture(tmp_path, monkeypatch):
    system = tmp_path/'system-ssh'
    crypto = tmp_path/'etc'/'crypto-policies'
    policies = tmp_path/'usr'/'share'/'crypto-policies'
    for p in (system, crypto/'back-ends', crypto/'bridge', policies/'DEFAULT'):
        p.mkdir(mode=0o700, parents=True)
    # Fixture maps the OS trust roots and owner, not stat/link verification.
    # Product roots remain literal system paths with root ownership.
    monkeypatch.setattr(batch, '_managed_config_roots', lambda: ((system, crypto, policies), os.geteuid()))
    return system, crypto, policies


def test_b_native_qualified_implicit_client_identity(qualified_native_client, tmp_path, monkeypatch):
    import pwd
    user, system, binding = batch._implicit_roots()
    assert user == Path(pwd.getpwuid(os.geteuid()).pw_dir)/'.ssh'
    assert system == Path('/etc/ssh') and binding[1] == 'af3b04ec5653755032fc18ad02445e4e51170e75d8bac4265647d423caa9a83e'
    monkeypatch.setenv('HOME', str(tmp_path/'untrusted-home'))
    assert batch._implicit_roots() == (user, system, binding)
    # Unknown binary of the same size (no execution), and an unsafe mode.
    copy = tmp_path/'client-copy'
    raw = _TEST_NATIVE_CLIENT.read_bytes()
    copy.write_bytes(raw); copy.chmod(0o700)
    monkeypatch.setattr(batch, '_fixed_ssh', lambda argv: copy)
    assert batch._implicit_roots()[2][1] == binding[1]
    copy.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(batch.Denied) as exc:
        batch._implicit_roots()
    assert exc.value.reason == 'SSH_IMPLICIT_ROOT_UNQUALIFIED'
    copy.write_bytes(raw); copy.chmod(0o722)
    with pytest.raises(batch.Denied) as exc:
        batch._implicit_roots()
    assert exc.value.reason == 'SSH_IMPLICIT_ROOT_UNQUALIFIED'
    copy.chmod(0o700)
    def unknown_home(uid):
        raise KeyError(uid)
    monkeypatch.setattr(pwd, 'getpwuid', unknown_home)
    with pytest.raises(batch.Denied) as exc:
        batch._implicit_roots()
    assert exc.value.reason == 'SSH_IMPLICIT_ROOT_UNQUALIFIED'


def test_b_native_qualified_implicit_absence_and_binary_drift(native, qualified_native_client, tmp_path, monkeypatch):
    source, provider_calls, request, _, marker, _ = native
    _, consumers = qualified_native_client
    user, system = tmp_path/'user-ssh', tmp_path/'system-ssh'
    user.mkdir(mode=0o700); system.mkdir(mode=0o700)
    # Use the same approved bytes at a private test path so replacement is
    # safe to exercise, never alter the reused client or installed binary.
    client = tmp_path/'client-copy'; data = _TEST_NATIVE_CLIENT.read_bytes()
    client.write_bytes(data); client.chmod(0o700)
    monkeypatch.setattr(batch, '_fixed_ssh', lambda argv: client)
    _qualified_test_roots(monkeypatch, user, system)
    baseline = batch._config(None)
    (system/'ssh_config').write_text('Host *\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\nConnectTimeout 10\n')
    assert batch._config(None) != baseline
    root_state = batch._config(None)
    # The fixture's observation follows the exact copied binary as well.
    monkeypatch.setattr(sys.modules[__name__], '_TEST_NATIVE_CLIENT', client)
    raw = '-C -o ControlMaster=auto -o ControlPersist=60s'
    ctx = batch._Context(source(overrides={h:{'ansible_ssh_args':raw} for h in (A,B)}),request())
    ctx._preflight()
    assert len(consumers)==4
    # A previously absent user config is part of the fingerprint too.
    (user/'config').write_text('Host *\nUser drift\n')
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT' and len(consumers)==4
    (user/'config').unlink(); ctx._preflight()
    before=len(consumers); assert before==8
    root_state=batch._config(None)
    # Same-byte replacement changes the qualified identity, not the build.
    replacement = tmp_path/'replacement'; replacement.write_bytes(data); replacement.chmod(0o700)
    replacement.replace(client)
    assert batch._config(None) != root_state
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT' and len(consumers)==before
    # Re-preflight rejects a changed client before any builder/consumer.
    # Do not execute the changed file.
    bad = data[:-1] + bytes([data[-1] ^ 1]); client.write_bytes(bad)
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.reason == 'SSH_IMPLICIT_ROOT_UNQUALIFIED'
    assert len(consumers)==before and not marker.exists() and not ctx._bound and not ctx._proofs
    assert provider_calls() == [['--list']]


def test_b_native_qualified_implicit_os_link_worker(native, qualified_native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, _, marker, _ = native
    command, consumers = qualified_native_client
    system, crypto, policies = _managed_fixture(tmp_path, monkeypatch)
    user = tmp_path/'user-ssh'; user.mkdir(mode=0o700)
    _qualified_test_roots(monkeypatch, user, system)
    (user/'10.conf').write_text('Host *\nPort 2233\n')
    (user/'config').write_text('Include 10.conf empty-*.conf\nHost *\nControlMaster auto\nControlPersist 60s\n')
    link = crypto/'back-ends'/'openssh.config'
    bridge = crypto/'bridge'/'openssh.config'
    target = policies/'DEFAULT'/'openssh.txt'
    target.write_text('Host *\nCiphers aes256-ctr\nMatch final all\nMACs hmac-sha2-256\n')
    bridge.symlink_to(target)
    link.symlink_to('../bridge/openssh.config')
    (system/'10.conf').write_text(f'Include {link}\nHost *\nPort 2244\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\n')
    (system/'ssh_config').write_text('Include 10.conf\nHost *\nConnectTimeout 10\n')
    graph = batch._ConfigClosure(None)
    assert len([e for e in graph.events if e[0]=='os-link']) == 2
    assert any(e[0]=='file' and e[1]==str(target) for e in graph.events)
    baseline = tmp_path/'baseline'
    baseline.write_text(f'Include {user}/10.conf\nControlMaster auto\nControlPersist 60s\n'
                        f'Include {system}/10.conf\nHost *\nConnectTimeout 10\n')
    raw = '-C -o ControlMaster=auto -o ControlPersist=60s'
    mux = tmp_path/'must-not-exist'
    chain = 'jumpuser@jump.example.invalid:2201'
    overrides = {h:{PKG:True,'ansible_ssh_args':raw,'ansible_ssh_common_args':f'-o ProxyJump={chain}',
                    'ansible_control_path_dir':str(mux)} for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request(**{f:f==PKG for f in batch._COLLECTORS}))
    parent = os.getpid()
    def proof(argv, env, **limits):
        result = command(argv,env,**limits)
        if argv[:2] == [str(_TEST_NATIVE_CLIENT),'-G']:
            assert result[0] == 0 and limits['timeout'] <= 5
            fields = dict(x.split(' ',1) for x in result[1].decode().splitlines())
            assert fields['ciphers']=='aes256-ctr' and fields['macs']=='hmac-sha2-256'
            assert fields['controlmaster']=='false' and fields['controlpersist']=='no'
            assert fields.get('controlpath','none')=='none'
            if os.getpid()!=parent:
                with (tmp_path/f'proof-{os.getpid()}').open('a') as stream:
                    stream.write('native-proof\n')
        return result
    # Keep the actual native_client capture for parent baseline comparisons.
    observed = batch._scope.bounded_command
    def both(argv,env,**limits):
        if os.getpid()==parent:
            return observed(argv,env,**limits)
        return proof(argv,env,**limits)
    monkeypatch.setattr(batch._scope,'bounded_command',both)
    def forbidden(*a,**kw):
        marker.write_text('FORBIDDEN'); raise AssertionError('original _run')
    monkeypatch.setattr(ssh.Connection,'_run',forbidden)
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda name:'CONNECTED'))
    def adapter(name):
        (tmp_path/f'adapter-{name}').write_text(str(os.getpid()))
        return {'state':'COLLECTED','reason_code':'COLLECTED','rc':0,'collection_ids':[]}
    monkeypatch.setattr(batch,'_passive_adapters',lambda:{PKG:adapter})
    rc, manifest = batch.execute_batch(ctx)
    assert rc==0 and batch.validate_terminal_manifest(manifest,rc) is None
    assert [h['host_state'] for h in manifest['hosts']]==['COMPLETE','COMPLETE']
    pids=[int((tmp_path/f'adapter-{h}').read_text()) for h in (A,B)]
    assert len(set(pids))==2 and parent not in pids
    for pid in pids:
        assert len((tmp_path/f'proof-{pid}').read_text().splitlines())==2
    # Preflight and both dispatch checks deliberately re-prove the whole
    # target set. Every parent proof must still be a native consumer.
    assert len(consumers)>=4 and len(consumers)%4==0 and not marker.exists() and not mux.exists()
    for args,snapshot,fields in consumers:
        _assert_no_mux(fields)
        ba=list(args);ba[ba.index('-F')+1]=str(baseline)
        assert _without_mux(_native_fields(command,ba))==_without_mux(fields)
        assert not snapshot.parent.exists()
    assert provider_calls()==[['--list']]


@pytest.mark.parametrize('case', ['foreign','secret','cycle','dangling','unsafe-dir','unsafe-file','hardlink','depth','ambiguous','user-link','wrong-owner','dir-link'])
def test_b_managed_link_rejects_untrusted_or_unbounded(tmp_path, monkeypatch, case):
    system,crypto,policies=_managed_fixture(tmp_path,monkeypatch)
    cfg=tmp_path/'config'; link=crypto/'back-ends'/'openssh.config'
    target=policies/'DEFAULT'/'openssh.txt'; target.write_text('Host *\nCiphers aes256-ctr\n')
    cfg.write_text(f'Include {link}\n')
    if case=='foreign':
        outside=tmp_path/'outside.conf';outside.write_text('Host *\n');link.symlink_to(outside)
    elif case=='secret':
        link.symlink_to(policies/'DEFAULT'/'id_rsa')  # do not create a key
    elif case=='cycle':
        link.symlink_to(link)
    elif case=='dangling':
        link.symlink_to(policies/'DEFAULT'/'missing.conf')
    elif case=='unsafe-dir':
        target.parent.chmod(0o777);link.symlink_to(target)
    elif case=='unsafe-file':
        target.chmod(0o666);link.symlink_to(target)
    elif case=='hardlink':
        os.link(target,target.parent/'copy.conf');link.symlink_to(target)
    elif case=='depth':
        last=link
        for i in range(8):
            nxt=crypto/'bridge'/str(i)/'openssh.config'; nxt.parent.mkdir(mode=0o700);last.symlink_to(nxt);last=nxt
        last.symlink_to(target)
    elif case=='ambiguous':
        link.symlink_to('unknown/../openssh.config')
    elif case=='wrong-owner':
        link.symlink_to(target)
        monkeypatch.setattr(batch,'_managed_config_roots',lambda:((system,crypto,policies),os.geteuid()+1))
    elif case=='dir-link':
        alias=crypto/'alias'; alias.symlink_to(target.parent,target_is_directory=True)
        link.symlink_to(alias/'openssh.txt')
    else:
        private=tmp_path/'private.conf';private.symlink_to(target)
        cfg.write_text(f'Include {private}\n')
    monkeypatch.setattr(batch._scope,'bounded_command',lambda *a,**kw:pytest.fail('unsafe native child'))
    with pytest.raises(batch.Denied) as exc:
        batch._config(str(cfg))
    assert exc.value.code==4
    if case in ('foreign','secret','cycle','depth','ambiguous'):
        assert exc.value.reason=='SSH_CONFIG_OS_LINK_UNQUALIFIED'


def test_b_native_managed_link_snapshot_drift(native, native_client, tmp_path, monkeypatch):
    source,calls,request,cfg,marker,_=native
    _,consumers=native_client
    system,crypto,policies=_managed_fixture(tmp_path,monkeypatch)
    target=policies/'DEFAULT'/'openssh.txt';raw=b'Host *\nCiphers aes256-ctr\n';target.write_bytes(raw)
    alt=policies/'DEFAULT'/'openssh.config';alt.write_text('Host *\nCiphers aes128-ctr\n')
    link=crypto/'back-ends'/'openssh.config';link.symlink_to(target)
    cfg.write_text(cfg.read_text()+f'Include {link}\n')
    ctx=batch._Context(source(),request());ctx._preflight()
    assert len(consumers)==4 and all(c[2]['ciphers']==['aes256-ctr'] for c in consumers)
    # Actual retained boundary must reject even a retargeted-and-restored link.
    link.unlink();link.symlink_to(alt);link.unlink();link.symlink_to(target)
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason=='CONNECTION_CONTEXT_DRIFT' and len(consumers)==4 and not marker.exists()
    # Separate, direct snapshot consumer: transient mutation cannot change
    # the private native parser bytes, and the late check must see drift.
    fp=batch._config(str(cfg))
    argv=ctx._proofs[A][0]
    original=batch._scope.bounded_command
    seen=[]
    def mutate(argv,env,**limits):
        if argv[:2]==[str(_TEST_NATIVE_CLIENT),'-G']:
            target.write_text('Host *\nCiphers aes128-ctr\n')
            try:
                rc,out,err=original(argv,env,**limits)
                assert b'ciphers aes256-ctr\n' in out
                seen.append(True)
                return rc,out,err
            finally:
                target.write_bytes(raw)
        return original(argv,env,**limits)
    monkeypatch.setattr(batch._scope,'bounded_command',mutate)
    with pytest.raises(batch.Denied) as exc:
        batch._effective_ssh(argv,fp)
    assert exc.value.reason=='CONNECTION_CONTEXT_DRIFT' and seen==[True]
    assert all(not snap.parent.exists() for _,snap,_ in consumers)


def test_b_native_qualified_duration_literal_equivalence(native_client, tmp_path):
    # This is the existing no-mux vocabulary, not a new duration budget.
    # The package-backed native parser admits compound literal durations.
    command, _ = native_client
    cfg = tmp_path/'config'
    for value, seconds in (('60s', '60'), ('1w', '604800'), ('604800', '604800'),
                           ('1h30m', '5400'), ('1H30M', '5400'), ('1m30', '90')):
        cfg.write_text('Host *\nControlMaster auto\nControlPersist '+value+'\n')
        fp = batch._config(str(cfg))
        baseline = _native_fields(command, ['-F', str(cfg), 'dummy.example.invalid'])
        assert baseline['controlpersist'] == [seconds]
        with batch._validated_snapshot(str(cfg), fp) as snapshot:
            fields = _native_fields(command, ['-F', snapshot, 'dummy.example.invalid'])
            _assert_no_mux(fields)
            # The original duration oracle above is retained; compare all
            # effective fields against the explicitly approved profile.
            assert fields == _native_fields(command, [*_T2B_ARGS, '-F', str(cfg), 'dummy.example.invalid'])
    for value in ('1w1s','1hX','1.5h','1h30m-1s','1s'*33):
        cfg.write_text('Host *\nControlMaster auto\nControlPersist '+value+'\n')
        with pytest.raises(batch.Denied) as exc:
            batch._config(str(cfg))
        assert exc.value.reason == 'UNSUPPORTED_SSH_OPTION'


# R2: stock settings are syntax/proof only, never a live environment grant.
def test_b_native_stock_config_and_consumed_argv(native, native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    import shlex
    source, provider_calls, request, cfg, marker, _ = native
    command, consumers = native_client
    part = tmp_path/'stock.conf'
    kh = tmp_path/'synthetic-known-hosts'; kh.write_bytes(b'SYNTHETIC_ONLY\n')
    kh_before = (kh.read_bytes(), kh.stat().st_mtime_ns, kh.stat().st_ctime_ns)
    part.write_text('Host *\nSendEnv LANG LC_* COLORTERM NO_COLOR\nHashKnownHosts YES\n'
                    'SendEnv -LC_*\nSendEnv LC_TIME\n')
    cfg.write_text(f'Include {part}\nHost *\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\n'
                   f'ConnectTimeout 10\nUserKnownHostsFile {kh}\nControlMaster auto\n'
                   'ControlPersist 60s\nMatch final all\nSendEnv XMODIFIERS\n')
    # Explicit synthetic value must never be inherited by the proof child.
    monkeypatch.setenv('LC_PQC_SYNTHETIC_SENTINEL', 'synthetic-never-forward')
    observed = batch._scope.bounded_command
    def checked(argv, env, **limits):
        if argv[:2] == [str(_TEST_NATIVE_CLIENT), '-G']:
            assert env == {'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}
        return observed(argv, env, **limits)
    monkeypatch.setattr(batch._scope, 'bounded_command', checked)
    raw = shlex.join(['-F',str(cfg),'-o','ControlMaster=auto','-o','ControlPersist=60s',
                      '-o','SendEnv=LANGUAGE LC_ALL','-o','HashKnownHosts=No'])
    mux = tmp_path/'mux-must-not-exist'
    overrides = {h:{'ansible_ssh_args':raw,'ansible_control_path_dir':str(mux)} for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request())
    monkeypatch.setattr(ssh.Connection,'_run',lambda *a,**kw:pytest.fail('original _run'))
    ctx._preflight()
    assert len(consumers)==4 and provider_calls()==[['--list']]
    assert b'SendEnv=LANGUAGE LC_ALL' in ctx._proofs[A][0]
    for i,(args,snapshot,fields) in enumerate(consumers):
        baseline=list(args); baseline[baseline.index('-F')+1]=str(cfg)
        assert _without_mux(_native_fields(command,baseline))==_without_mux(fields)
        _assert_no_mux(fields)
        assert fields['hashknownhosts']==['no' if i%2==0 else 'yes']
        assert fields['sendenv'].count('LANG')==2 and 'LC_*' not in fields['sendenv']
        assert 'LC_TIME' in fields['sendenv'] and 'XMODIFIERS' in fields['sendenv']
        assert not snapshot.parent.exists()
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason=='LIVE_NOT_AVAILABLE' and not marker.exists() and not mux.exists()
    assert (kh.read_bytes(),kh.stat().st_mtime_ns,kh.stat().st_ctime_ns)==kh_before
    # Even a benign admitted source edit invalidates the retained proof.
    part.write_text(part.read_text().replace('HashKnownHosts YES','HashKnownHosts no'))
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason=='CONNECTION_CONTEXT_DRIFT'
    assert not marker.exists() and not mux.exists()


@pytest.mark.parametrize('key,value', [('SendEnv','PATH'),('SendEnv','SSH_AUTH_SOCK'),
    ('SendEnv','LC_X*'),('SendEnv','*'),('SendEnv','-PATH'),('SendEnv','lc_*'),
    ('SendEnv','LANG=secret'),('SendEnv','${LANG}'),('SendEnv','--LANG'),
    ('SendEnv','"LANG LC_*"'),('SendEnv',''),('SendEnv','LANG '*32+'LANG'),
    ('HashKnownHosts','maybe'),('SetEnv','LANG=en_US')])
def test_b_stock_syntax_rejects_both_sources(tmp_path,key,value):
    cfg=tmp_path/'config';cfg.write_text(f'Host *\n{key} {value}\n')
    with pytest.raises(batch.Denied) as exc:
        batch._config(str(cfg))
    assert exc.value.code==4
    with pytest.raises(batch.Denied) as exc:
        batch._args(['-o',key+'='+value])
    assert exc.value.code==4



@pytest.mark.parametrize('key', ['GSSAPIAuthentication', 'gssapiauthentication', 'gSsApIaUtHeNtIcAtIoN'])
@pytest.mark.parametrize('value', ['yes', 'no', 'nonsense'])
@pytest.mark.parametrize('entry', ['config', 'argv', 'include-inactive-host'])
def test_transport_t1_gssapi_authentication_syntax(tmp_path, key, value, entry):
    # T1 supersedes the former B-only blanket rejection. Keep the same
    # inputs and inactive-Host negative; legal yes/no must retain intent.
    cfg = tmp_path / 'config'
    if entry == 'config':
        cfg.write_text(f'Host *\n{key} {value}\n')
    elif entry == 'include-inactive-host':
        part = tmp_path / 'included.conf'
        part.write_text(f'Host unselected.example.invalid\n{key} {value}\n')
        cfg.write_text(f'Host *\nInclude {part}\n')
    def parse():
        if entry == 'argv':
            return batch._args(['-o', key + '=' + value])
        return batch._config(str(cfg))
    if value in ('yes', 'no'):
        result = parse()
        if entry == 'argv':
            assert result == (None, (('gssapiauthentication', value),))
        else:
            assert len(result) == 64
        return
    with pytest.raises(batch.Denied) as exc:
        parse()
    assert exc.value.code == 4
    assert exc.value.reason == 'UNSUPPORTED_SSH_OPTION'


def test_b_stock_sendenv_aggregate_limit(tmp_path):
    cfg=tmp_path/'config'; part=tmp_path/'part.conf'
    part.write_text('SendEnv '+' '.join(['LANG']*32)+'\n')
    cfg.write_text(('Include '+str(part)+'\n')*4)
    assert batch._ConfigClosure(str(cfg)).sendenv==128
    cfg.write_text(cfg.read_text()+'SendEnv LC_TIME\n')
    with pytest.raises(batch.Denied) as exc:
        batch._config(str(cfg))
    assert exc.value.reason=='SSH_CONFIG_LIMIT'
    options=['-o','SendEnv='+' '.join(['LANG']*32)]*4
    assert len(batch._args(options)[1])==4
    with pytest.raises(batch.Denied) as exc:
        batch._args(options+['-o','SendEnv=LC_TIME'])
    assert exc.value.reason=='SSH_CONFIG_LIMIT'


def test_b_native_stock_guard_rejects_raw_drift(native,native_client,tmp_path,monkeypatch):
    source, calls, request, cfg, marker, _ = native
    _, consumers = native_client
    cfg.write_text(cfg.read_text()+'SendEnv LANG LC_*\nHashKnownHosts yes\n')
    raw = f'-F {cfg} -o "SendEnv=LANGUAGE LC_ALL"'
    ctx = batch._Context(source(overrides={A:{'ansible_ssh_args':raw}}),request())
    ctx._preflight(); before=len(consumers)
    ctx._bound[A].set_option('ssh_args',raw.replace('LANGUAGE','LC_TIME'))
    with pytest.raises(batch.Denied) as exc:ctx._boundary(A)
    assert exc.value.reason=='CONNECTION_CONTEXT_DRIFT' and not marker.exists()
    assert len(consumers)>=before and calls()==[['--list']]


@pytest.fixture
def ol9_local_package(tmp_path,monkeypatch):
    """Private typed RPM records emitted by a real bounded fixture process.

    No installed OL RPM, RPM DB or vendor ELF is claimed by this test.
    Only fixed-path/owner inputs are mapped; product qualification is real.
    """
    import hashlib
    root=tmp_path/'rpm-fixture';root.mkdir(mode=0o700)
    bindir=root/'bin';bindir.mkdir(mode=0o700)
    db=root/'rpmdb';db.mkdir(mode=0o700)
    etc=root/'etc';etc.mkdir(mode=0o700)
    usr=root/'usr'/'lib';usr.mkdir(mode=0o700,parents=True)
    os_release=etc/'os-release'; target=usr/'os-release'
    target.write_text('ID="ol"\nVERSION_ID="9.7"\n');os_release.symlink_to('../usr/lib/os-release')
    rpm=bindir/'rpm'; client=bindir/'ssh';client.write_bytes(b'SYNTHETIC ELF CONTENT FOR METADATA TEST');client.chmod(0o700)
    dbfile=db/'rpmdb.sqlite';dbfile.write_bytes(b'SYNTHETIC RPMDB')
    rc=usr/'rpmrc';rc.write_text('# synthetic trusted rpmrc\n')
    macros=usr/'macros';macros.write_text('# synthetic trusted macros\n')
    calls=root/'queries';pid=root/'query-pid'
    paths={'_OL9_SSH':client,'_OL9_RPM':rpm,'_OL9_OS_RELEASE':os_release,'_OL9_OS_RELEASE_TARGET':target,
           '_OL9_RPM_DB':db,'_OL9_RPM_RC':rc,'_OL9_RPM_MACROS':macros}
    for key,value in paths.items():monkeypatch.setattr(batch,key,value)
    monkeypatch.setattr(batch,'_OL9_OWNER',os.geteuid())
    monkeypatch.setattr(batch,'_fixed_ssh',lambda argv:client)
    # Force the tested RPM branch even when a native consumer copies the
    # existing approved Debian engineering ELF into the private fixture.
    monkeypatch.setattr(batch,'_IMPLICIT_BUILDS',{})
    def emit(version='8.7p1',release='46.0.2.el9',mode='normal',change=None,algo='8'):
        name='openssh-clients';vendor='Oracle America';arch=os.uname().machine;epoch='1'
        source=f'openssh-{version}-{release}.src.rpm'; data=client.read_bytes()
        digest=hashlib.new(batch._OL9_DIGESTS.get(algo,'sha256'),data).hexdigest();size=str(len(data))
        header=[name,epoch,version,release,arch,vendor,source,algo]
        if change:
            i,value=change
            if i<8: header[i]=value
            elif i==8:size=value
            elif i==9:digest=value
        metadata='PQC_PACKAGE\t'+'\t'.join(header)+'\n'+f'PQC_FILE\t/usr/bin/ssh\t{size}\t{digest}\nPQC_FILE\t/etc/ssh/ssh_config\t10\t'+'a'*64+'\n'
        if mode=='multi':metadata+=metadata
        if mode=='wrong-owner-file':metadata=metadata.replace('/usr/bin/ssh','/usr/bin/other')
        if mode=='duplicate-file':metadata+=metadata.splitlines()[1]+'\n'
        if mode=='missing-config':metadata='\n'.join(metadata.splitlines()[:2])+'\n'
        args=['--noplugins','--rcfile',str(rc),'--macros',str(macros),'--dbpath',str(db),
              '--define','_db_backend sqlite','-qf','--queryformat',batch._OL9_QF,'/usr/bin/ssh']
        # This fixture asserts the real invocation, not the requested result.
        code=f'''#!{sys.executable}
import os,sys,time,pathlib
assert sys.argv[1:]=={args!r},repr(sys.argv[1:])
assert os.environ.get('HOME')=='/' and os.environ.get('LC_ALL')=='C'
assert 'LC_PQC_SYNTHETIC_SENTINEL' not in os.environ
with pathlib.Path({str(calls)!r}).open('a') as f:f.write(str(os.getpid())+'\\n')
pathlib.Path({str(pid)!r}).write_text(str(os.getpid()))
if {mode!r}=='timeout':time.sleep(10)
if {mode!r}=='cap':sys.stdout.write('x'*70000);sys.exit(0)
if {mode!r}=='db-drift':pathlib.Path({str(dbfile)!r}).write_bytes(b'CHANGED SYNTHETIC RPMDB')
if {mode!r}=='binary-drift':pathlib.Path({str(client)!r}).write_bytes(b'CHANGED SYNTHETIC CLIENT')
if {mode!r}=='error':sys.exit(1)
if {mode!r}=='stderr':sys.stderr.write('synthetic warning')
sys.stdout.write({metadata!r})
'''
        rpm.write_text(code);rpm.chmod(0o700)
    return {'emit':emit,'client':client,'rpm':rpm,'target':target,'os_release':os_release,
            'db':db,'dbfile':dbfile,'calls':calls,'pid':pid,'root':root,'rc':rc,'macros':macros}


@pytest.mark.parametrize('version,release,algo',[('8.7p1','46.0.2.el9','8'),('9.9p1','7.0.2.el9_8','8'),
                                               ('9.9p1','8.0.1.el9_9','10')])
def test_b_ol9_local_package_qualification(ol9_local_package,version,release,algo,monkeypatch):
    f=ol9_local_package;f['emit'](version,release,algo=algo)
    monkeypatch.setenv('LC_PQC_SYNTHETIC_SENTINEL','synthetic-never-inherit')
    user,system,binding=batch._implicit_roots()
    assert system==Path('/etc/ssh') and user==batch._passwd_ssh_dir()
    assert binding[0]=='Oracle Linux 9 installed openssh-clients'
    assert binding[1][0][2:4]==(version,release)
    assert binding[1][0][-1]==algo and len(f['calls'].read_text().splitlines())==1
    assert batch._implicit_roots()==(user,system,binding)
    assert len(f['calls'].read_text().splitlines())==2
    # There is no persistent cache; legitimate later package updates
    # receive a new identity even when a test fixture keeps its ELF bytes.
    f['emit'](version,'99.1.el9_9',algo=algo)
    assert batch._implicit_roots()[2]!=binding


@pytest.mark.parametrize('case',['os','os-version','os-link','unsafe-rpm','unsafe-db','unsafe-db-dir','db-link','wrong-owner',
    'missing-db','missing-rpm','unsafe-client','unsafe-macros','package','vendor','release','arch','source','epoch',
    'version','digest-algorithm','size','digest','multi','wrong-owner-file','duplicate-file','missing-config',
    'error','stderr','db-drift','binary-drift','timeout','cap'])
def test_b_ol9_local_package_rejects(ol9_local_package,case,monkeypatch):
    f=ol9_local_package
    changes={'package':(0,'gsi-openssh-clients'),'vendor':(5,'Other Vendor'),'release':(3,'1.el8'),
             'arch':(4,'i686'),'source':(6,'other.src.rpm'),'epoch':(1,'unknown'),
             'version':(2,'10.0p1'),'digest-algorithm':(7,'1'),'size':(8,'1'),'digest':(9,'0'*64)}
    modes={'multi','wrong-owner-file','duplicate-file','missing-config','error','stderr','db-drift','binary-drift','timeout','cap'}
    f['emit'](change=changes.get(case),mode=case if case in modes else 'normal')
    if case=='os':f['target'].write_text('ID=rhel\nVERSION_ID=9.7\n')
    if case=='os-version':f['target'].write_text('ID=ol\nVERSION_ID=10\n')
    if case=='os-link':
        f['os_release'].unlink();f['os_release'].symlink_to('/untrusted/os-release')
    if case=='unsafe-rpm':f['rpm'].chmod(0o722)
    if case=='unsafe-client':f['client'].chmod(0o722)
    if case=='unsafe-db':f['dbfile'].chmod(0o622)
    if case=='unsafe-db-dir':f['db'].chmod(0o722)
    if case=='db-link':
        f['dbfile'].unlink();f['dbfile'].symlink_to(f['target'])
    if case=='missing-db':f['dbfile'].unlink()
    if case=='missing-rpm':f['rpm'].unlink()
    if case=='unsafe-macros':f['macros'].chmod(0o622)
    if case=='wrong-owner':monkeypatch.setattr(batch,'_OL9_OWNER',os.geteuid()+1)
    started=time.monotonic()
    with pytest.raises(batch.Denied) as exc:
        if case=='timeout':
            with batch._deadline(1.0):batch._implicit_roots()
        else:batch._implicit_roots()
    assert exc.value.reason=='SSH_IMPLICIT_ROOT_UNQUALIFIED'
    if case in changes or case in modes:
        assert len(f['calls'].read_text().splitlines())==1
        p=int(f['pid'].read_text());assert not Path(f'/proc/{p}').exists() and not batch._scope.group_exists(p)
    else:assert not f['calls'].exists()
    if case=='timeout':assert time.monotonic()-started<1.0


def test_b_native_ol9_stock_worker_and_late_drift(native,native_client,ol9_local_package,tmp_path,monkeypatch):
    from ansible.plugins.connection import ssh
    source,provider_calls,request,_,marker,_=native
    command,_=native_client;f=ol9_local_package
    # Synthetic RPM identity, actual approved native consumer (not an OL ELF).
    f['client'].write_bytes(_TEST_NATIVE_CLIENT.read_bytes());f['client'].chmod(0o700)
    f['emit']('9.9p1','7.0.2.el9_8');client=f['client']
    user=tmp_path/'user';system=tmp_path/'system';user.mkdir(mode=0o700);system.mkdir(mode=0o700)
    _qualified_test_roots(monkeypatch,user,system)
    (user/'config').write_text('Host *\nSendEnv LANG LC_*\nControlMaster auto\nControlPersist 60s\n')
    kh=tmp_path/'known-hosts-test';kh.write_text('SYNTHETIC_ONLY\n');kh_before=(kh.read_bytes(),kh.stat().st_mtime_ns,kh.stat().st_ctime_ns)
    (system/'ssh_config').write_text(f'Host *\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\nConnectTimeout 10\n'
                                     f'UserKnownHostsFile {kh}\nHashKnownHosts yes\nSendEnv -LC_* LC_TIME\n')
    raw='-C -o ControlMaster=auto -o ControlPersist=60s -o "SendEnv=LANGUAGE LC_ALL"'
    mux=tmp_path/'must-not-exist'
    chain='jumpuser@jump.example.invalid:2201'
    overrides={h:{PKG:True,'ansible_ssh_args':raw,'ansible_ssh_common_args':f'-o ProxyJump={chain}',
                  'ansible_control_path_dir':str(mux)} for h in (A,B)}
    parent=os.getpid();observations=[]
    baseline=tmp_path/'baseline';baseline.write_text(f'Include {user}/config\nInclude {system}/ssh_config\n')
    def proof(argv,env,**limits):
        r=command(argv,env,**limits)
        if argv[:2]==[str(client),'-G']:
            assert env=={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'} and r[0]==0
            fields={}
            for line in r[1].decode().splitlines():
                k,v=line.split(' ',1);fields.setdefault(k,[]).append(v)
            _assert_no_mux(fields);assert fields['hashknownhosts']==['yes']
            assert 'LANG' in fields['sendenv'] and 'LC_*' not in fields['sendenv'] and 'LC_TIME' in fields['sendenv']
            if os.getpid()==parent:observations.append((tuple(argv[2:]),fields))
            else:
                with (tmp_path/f'worker-proof-{os.getpid()}').open('a') as stream:stream.write('native\n')
        return r
    monkeypatch.setattr(batch._scope,'bounded_command',proof)
    monkeypatch.setattr(ssh.Connection,'_run',lambda *a,**k:pytest.fail('original _run'))
    ctx=batch._Context(source(overrides=overrides),request(**{f:f==PKG for f in batch._COLLECTORS}))
    # A destination+one jump consumes exactly one package query inside the
    # proof; _native_argv and each later dispatch still freshly qualify.
    binding=batch._native_binding(ctx,A);argv,fp=batch._native_argv(binding)
    count=len(f['calls'].read_text().splitlines());assert count==1
    assert len(batch._effective_ssh(argv,fp))==2
    assert len(f['calls'].read_text().splitlines())==count+1
    ctx._preflight()
    before=len(observations); f['dbfile'].write_bytes(b'LATE SYNTHETIC RPM DB CHANGE')
    with pytest.raises(batch.Denied) as exc:ctx._boundary(A)
    assert exc.value.reason=='CONNECTION_CONTEXT_DRIFT' and len(observations)==before
    # Requalify the changed but trusted synthetic DB only through a fresh
    # preflight. Real native WorkerProcess path still consumes the proof.
    monkeypatch.setattr(batch,'_restricted_connection', batch._LegacySyntheticConnection(lambda name:'CONNECTED'))
    def adapter(name):
        (tmp_path/f'adapter-{name}').write_text(str(os.getpid()))
        return {'state':'COLLECTED','reason_code':'COLLECTED','rc':0,'collection_ids':[]}
    monkeypatch.setattr(batch,'_passive_adapters',lambda:{PKG:adapter})
    rc,manifest=batch.execute_batch(ctx)
    assert rc==0 and batch.validate_terminal_manifest(manifest,rc) is None
    assert [h['host_state'] for h in manifest['hosts']]==['COMPLETE','COMPLETE']
    pids=[int((tmp_path/f'adapter-{h}').read_text()) for h in (A,B)]
    assert len(set(pids))==2 and parent not in pids
    for pid in pids:assert len((tmp_path/f'worker-proof-{pid}').read_text().splitlines())==2
    assert not mux.exists() and not marker.exists() and provider_calls()==[['--list']]
    assert (kh.read_bytes(),kh.stat().st_mtime_ns,kh.stat().st_ctime_ns)==kh_before
    # Every observed real -G input agrees with the original ordered roots.
    for args,fields in observations:
        ba=list(args);ba[ba.index('-F')+1]=str(baseline)
        rr=command([str(client),'-G',*ba],{'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'},timeout=5,out_cap=65536,err_cap=65536)
        assert rr[0]==0
        expected={}
        for line in rr[1].decode().splitlines():
            k,v=line.split(' ',1);expected.setdefault(k,[]).append(v)
        assert _without_mux(expected)==_without_mux(fields)


def test_b_native_ol9_stock_in_proof_db_drift(native,native_client,ol9_local_package,tmp_path,monkeypatch):
    source,provider_calls,request,_,marker,_=native
    command,_=native_client;f=ol9_local_package
    f['client'].write_bytes(_TEST_NATIVE_CLIENT.read_bytes());f['client'].chmod(0o700)
    f['emit']('8.7p1','46.0.2.el9');client=f['client']
    user=tmp_path/'user';system=tmp_path/'system';user.mkdir(mode=0o700);system.mkdir(mode=0o700)
    _qualified_test_roots(monkeypatch,user,system)
    (system/'ssh_config').write_text('Host *\nBatchMode yes\nUpdateHostKeys no\nStrictHostKeyChecking yes\nConnectTimeout 10\n'
                                    'SendEnv LANG LC_*\nHashKnownHosts yes\n')
    raw='-C -o ControlMaster=auto -o ControlPersist=60s'
    ctx=batch._Context(source(overrides={h:{'ansible_ssh_args':raw} for h in (A,B)}),request())
    conn=batch._native_binding(ctx,A);argv,fp=batch._native_argv(conn)
    consumed=[];original=f['dbfile'].read_bytes()
    def changed(argv,env,**limits):
        r=command(argv,env,**limits)
        if argv[:2]==[str(client),'-G']:
            consumed.append(Path(argv[argv.index('-F')+1]))
            assert r[0]==0
            # Simulate transient package DB drift after the first actual
            # consumer. Content restored does not restore identity/ctime.
            f['dbfile'].write_bytes(b'TEMPORARY SYNTHETIC CHANGE')
            f['dbfile'].write_bytes(original)
        return r
    monkeypatch.setattr(batch._scope,'bounded_command',changed)
    with pytest.raises(batch.Denied) as exc:batch._effective_ssh(argv,fp)
    assert exc.value.reason=='SSH_IMPLICIT_ROOT_UNQUALIFIED'
    assert len(consumed)==1 and not consumed[0].parent.exists() and f['dbfile'].read_bytes()==original
    assert len(f['calls'].read_text().splitlines())==2 and provider_calls()==[['--list']]
    assert not marker.exists() and batch._RPM_PROOF.get() is None


@pytest.mark.parametrize('key,value,accepted', [
    ('GSSAPIDelegateCredentials', 'no', True), ('GSSAPIDelegateCredentials', 'yes', False),
    ('ForwardAgent', 'NO', True), ('ForwardAgent', 'yes', False), ('ForwardAgent', '/dummy/socket', False),
    ('UpdateHostKeys', 'no', True), ('UpdateHostKeys', 'yes', False), ('UpdateHostKeys', 'ask', False),
    ('GSSAPIAuthentication', 'true', False), ('UpdateHostKeys', 'false', False),
])
def test_transport_t1_flags_all_sources(tmp_path, key, value, accepted):
    cfg = tmp_path / 'config'; included = tmp_path / 'included.conf'
    included.write_text(f'Host *\n{key} {value}\n')
    cfg.write_text(f'Include {included}\n')
    for parse in (lambda: batch._args(['-o', key + '=' + value]), lambda: batch._config(str(cfg))):
        if accepted:
            assert parse()
        else:
            with pytest.raises(batch.Denied) as exc:
                parse()
            assert exc.value.code == 4 and exc.value.reason == 'UNSUPPORTED_SSH_OPTION'


@pytest.mark.parametrize('key', ['gssapiauthentication', 'gssapidelegatecredentials', 'forwardagent', 'updatehostkeys'])
@pytest.mark.parametrize('case', ['missing', 'duplicate', 'conflict', 'unknown', 'unsafe', 'safe-equivalent'])
def test_transport_t1_effective_flags(snapshot_source, snapshot_consumer, monkeypatch, key, case):
    source, argv = snapshot_source; calls, _ = snapshot_consumer
    original = batch._scope.bounded_command
    def changed(*args, **kwargs):
        rc, out, err = original(*args, **kwargs)
        if len(calls) != 1:
            return rc, out, err
        line = (key + ' no\n').encode()
        assert line in out
        values = {'missing': b'', 'duplicate': line * 2, 'conflict': line + (key + ' yes\n').encode(),
                  'unknown': (key + ' maybe\n').encode(), 'unsafe': (key + ' true\n').encode(),
                  'safe-equivalent': (key + ' false\n').encode()}
        return rc, out.replace(line, values[case], 1), err
    monkeypatch.setattr(batch._scope, 'bounded_command', changed)
    if case == 'safe-equivalent' or (key == 'gssapiauthentication' and case == 'unsafe'):
        assert len(batch._effective_ssh(argv, batch._config(str(source)))) == len(calls) == 3
    else:
        with pytest.raises(batch.Denied) as exc:
            batch._effective_ssh(argv, batch._config(str(source)))
        assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG' and len(calls) == 1
    assert all(not c[1].parent.exists() for c in calls)


@pytest.mark.parametrize('setting', ['yes', 'no'])
@pytest.mark.parametrize('group', ['ansible_ssh_args', 'ansible_ssh_common_args', 'ansible_ssh_extra_args'])
def test_transport_t1_native_first_set(native, native_client, monkeypatch, setting, group):
    import shlex
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    _, consumers = native_client
    other = 'no' if setting == 'yes' else 'yes'
    cfg.write_text(cfg.read_text() + f'GSSAPIAuthentication {other}\nGSSAPIAuthentication {setting}\n'
                   'GSSAPIDelegateCredentials no\nForwardAgent no\nProxyCommand none\n')
    before = cfg.read_bytes()
    argv = ['-o', f'GSSAPIAuthentication={setting}', '-o', 'UpdateHostKeys=no', '-o', 'ForwardAgent=no',
            '-o', 'GSSAPIDelegateCredentials=no']
    overrides = {h: {'ansible_ssh_args': f'-F {cfg}', 'ansible_ssh_common_args': '',
                     'ansible_ssh_extra_args': ''} for h in (A, B)}
    for h in (A, B):
        overrides[h][group] += ' ' + shlex.join(argv)
    ctx = batch._Context(source(overrides=overrides), request())
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    ctx._preflight()
    assert len(consumers) == 2 and provider_calls() == [['--list']]
    for _, _, fields in consumers:
        assert fields['gssapiauthentication'][0] in (('yes', 'true') if setting == 'yes' else ('no', 'false'))
        for key in ('gssapidelegatecredentials', 'forwardagent', 'updatehostkeys'):
            assert fields[key][0] in ('no', 'false')
        assert fields.get('proxycommand', ['none']) == ['none']
        _assert_no_mux(fields)
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'LIVE_NOT_AVAILABLE' and cfg.read_bytes() == before and not marker.exists()


@pytest.mark.parametrize('value', ['/usr/bin/sss_ssh_knownhostsproxy -p %p %h',
    ' /usr/bin/sss_ssh_knownhostsproxy  -p %p  %h ', 'none'])
def test_transport_t1_proxy_shape(tmp_path, value):
    expected = 'none' if value == 'none' else batch._SSSD_PROXY_SHAPE
    cfg = tmp_path / 'config'; cfg.write_text(f'Host *\nProxyCommand {value}\n')
    assert batch._ConfigClosure(str(cfg)).proxy_options == [('proxycommand', expected)]
    assert batch._args(['-o', 'ProxyCommand=' + value])[1] == (('proxycommand', expected),)


@pytest.mark.parametrize('value', ['/bin/false', 'sss_ssh_knownhostsproxy -p %p %h',
    '/usr/bin/sss_ssh_knownhostsproxy -p %p %h -d dummy', '/usr/bin/sss_ssh_knownhostsproxy -p %h %p',
    '/usr/bin/sss_ssh_knownhostsproxy -p 22 %h', '/usr/bin/sss_ssh_knownhostsproxy -p %p %h;false',
    '/usr/bin/sss_ssh_knownhostsproxy -p %p %h > /dummy', '/usr/bin/sss_ssh_knownhostsproxy -p %p "$HOST"',
    '"/usr/bin/sss_ssh_knownhostsproxy" -p %p %h', '/usr/bin/sss_ssh_knownhostsproxy -p %p %h # extra',
    '/usr/bin/sss_ssh_knownhostsproxy -p %p %h $(false)', '/usr/bin/sss_ssh_knownhostsproxy -p %p \u00a0%h'])
def test_transport_t1_proxy_reject_syntax(tmp_path, value):
    cfg = tmp_path / 'config'; cfg.write_text(f'Host *\nProxyCommand {value}\n')
    for parse in (lambda: batch._args(['-o', 'ProxyCommand=' + value]), lambda: batch._config(str(cfg))):
        with pytest.raises(batch.Denied) as exc:
            parse()
        assert exc.value.code == 4


@pytest.fixture
def t1_sssd(ol9_local_package, monkeypatch):
    import hashlib
    f = ol9_local_package; helper = f['root'] / 'bin' / 'sss_ssh_knownhostsproxy'
    helper.write_bytes(b'SYNTHETIC NONEXECUTED HELPER'); helper.chmod(0o755)
    monkeypatch.setattr(batch, '_SSSD_PROXY', helper)
    def emit(case='valid', config=None):
        release = '3.0.1.el9'; version = '2.9.7'
        header = ['sssd-common', '0', version, release, os.uname().machine, 'Oracle America',
                  f'sssd-{version}-{release}.src.rpm', '8']
        for field, index, replacement in [('package', 0, 'other'), ('vendor', 5, 'Other'),
                ('source', 6, 'other.src.rpm'), ('arch', 4, 'i686'), ('algo', 7, '1')]:
            if case == field:
                header[index] = replacement
        raw = helper.read_bytes(); digest = hashlib.sha256(raw).hexdigest()
        row = f'PQC_FILE\t{batch._SSSD_PROXY_PATH}\t{len(raw)}\t{digest}\n'
        if case == 'digest': row = row.replace(digest, '0' * 64)
        if case == 'path': row = row.replace(batch._SSSD_PROXY_PATH, '/usr/bin/other')
        metadata = 'PQC_PACKAGE\t' + '\t'.join(header) + '\n' + row
        if case == 'duplicate': metadata += row
        args = ['--noplugins', '--rcfile', str(f['rc']), '--macros', str(f['macros']), '--dbpath', str(f['db']),
                '--define', '_db_backend sqlite', '-qf', '--queryformat', batch._OL9_QF, batch._SSSD_PROXY_PATH]
        drift = {'binary-drift': helper, 'db-drift': f['dbfile'], 'config-drift': config}.get(case)
        script = f"#!{sys.executable}\nimport os,sys,pathlib\nassert sys.argv[1:]=={args!r}\n"
        script += "assert os.environ.get('HOME')=='/' and os.environ.get('LC_ALL')=='C'\n"
        script += f"pathlib.Path({str(f['calls'])!r}).write_text('metadata')\n"
        if drift is not None:
            script += f"p=pathlib.Path({str(drift)!r}); b=p.read_bytes(); p.write_bytes(b+b'X'); p.write_bytes(b)\n"
        script += f"sys.stdout.write({metadata!r})\n"
        f['rpm'].write_text(script); f['rpm'].chmod(0o700)
    return f, helper, emit


@pytest.mark.parametrize('case', ['valid', 'package', 'vendor', 'source', 'arch', 'algo', 'digest', 'path',
    'duplicate', 'mode', 'link', 'hardlink', 'capability', 'binary-drift', 'db-drift', 'config-drift'])
def test_transport_t1_sssd_metadata_no_proof(t1_sssd, native, monkeypatch, case):
    f, helper, emit = t1_sssd
    source, provider_calls, request, cfg, marker, _ = native
    cfg.write_text(cfg.read_text() + 'ProxyCommand ' + batch._SSSD_PROXY_SHAPE + '\n')
    emit(case, config=cfg)
    if case == 'mode': helper.chmod(0o775)
    if case == 'link':
        helper.unlink(); helper.symlink_to(f['client'])
    if case == 'hardlink': os.link(helper, helper.with_name('alias'))
    if case == 'capability': monkeypatch.setattr(batch.os, 'getxattr', lambda *a: b'fake-capability')
    # No real SSH or helper executable may start; allow only the existing
    # provider and actual bounded synthetic RPM metadata query.
    original = batch._scope.bounded_command
    def only_metadata(argv, env, **kwargs):
        assert '-G' not in argv and str(helper) != argv[0]
        assert argv[0] in (str(f['rpm']), str(source_path))
        return original(argv, env, **kwargs)
    source_path = source(overrides={h: {'ansible_ssh_common_args': ''} for h in (A, B)})
    monkeypatch.setattr(batch._scope, 'bounded_command', only_metadata)
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('native proof before denial'))
    ctx = batch._Context(source_path, request())
    with pytest.raises(batch.Denied) as exc: ctx._preflight()
    reason = ('SSSD_PROXY_UNQUALIFIED' if case == 'valid' else 'CONNECTION_CONTEXT_DRIFT'
              if case == 'config-drift' else 'SSSD_PROXY_UNVERIFIED')
    assert exc.value.code == 4 and exc.value.reason == reason
    assert f['calls'].exists() == (case not in ('mode', 'link', 'hardlink', 'capability'))
    assert ctx._bound == ctx._proofs == {} and provider_calls() == [['--list']] and not marker.exists()


@pytest.mark.parametrize('case', ['mixed', 'none-first', 'none-last', 'bad-hop', 'bad-host', 'bad-port',
    'late-bad-host', 'escape', 'unsafe-flag'])
def test_transport_t1_static_denial_zero_proof(native, monkeypatch, case):
    import shlex
    source, provider_calls, request, cfg, marker, _ = native
    proxy = shlex.join(['-o', 'ProxyCommand=' + batch._SSSD_PROXY_SHAPE])
    bad = {'ansible_ssh_common_args': proxy}
    if case == 'mixed': bad['ansible_ssh_extra_args'] = '-o ProxyJump=jump.example.invalid'
    if case in ('none-first', 'none-last'):
        bad['ansible_ssh_common_args'] = (('-o ProxyCommand=none ' + proxy) if case == 'none-first'
                                          else (proxy + ' -o ProxyCommand=none'))
    if case == 'bad-hop': bad['ansible_ssh_extra_args'] = '-o ProxyJump=localhost'
    if case in ('bad-host', 'late-bad-host'): bad['ansible_host'] = 'localhost'
    if case == 'bad-port': bad['ansible_port'] = 65536
    if case == 'escape': bad['ansible_ssh_common_args'] = proxy.replace(' -p ', ' -\\p ')
    if case == 'unsafe-flag': bad['ansible_ssh_extra_args'] = '-o ForwardAgent=yes'
    monkeypatch.setattr(batch, '_sssd_proxy_identity', lambda: pytest.fail('metadata before static denial'))
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('native proof before denial'))
    with pytest.raises(batch.Denied) as exc:
        ctx = batch._Context(source(overrides={(B if case == 'late-bad-host' else A): bad}), request())
        ctx._preflight()
    assert exc.value.code == 4 and not marker.exists() and provider_calls() == [['--list']]


@pytest.mark.parametrize('value', ['/bin/false', '/usr/bin/sss_ssh_knownhostsproxy -p %p %h', 'none\nproxycommand none'])
def test_transport_t1_effective_proxy_denied(snapshot_source, snapshot_consumer, monkeypatch, value):
    source, argv = snapshot_source; calls, _ = snapshot_consumer
    original = batch._scope.bounded_command
    def changed(*args, **kwargs):
        rc, out, err = original(*args, **kwargs)
        return rc, out + ('proxycommand ' + value + '\n').encode(), err
    monkeypatch.setattr(batch._scope, 'bounded_command', changed)
    with pytest.raises(batch.Denied) as exc:
        batch._effective_ssh(argv, batch._config(str(source)))
    assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG' and len(calls) == 1
    assert not calls[0][1].parent.exists()


@pytest.mark.parametrize('setting', ['yes', 'no'])
def test_transport_t1_implicit_first_set(native, qualified_native_client, tmp_path, monkeypatch, setting):
    source, provider_calls, request, _, marker, _ = native
    _, consumers = qualified_native_client
    user, system = tmp_path/'user-ssh', tmp_path/'system-ssh'
    user.mkdir(mode=0o700); system.mkdir(mode=0o700)
    _qualified_test_roots(monkeypatch, user, system)
    other = 'no' if setting == 'yes' else 'yes'
    user_conf = user/'config'; part = user/'01.conf'; system_conf = system/'ssh_config'
    user_conf.write_text('Include 01.conf\nHost *\nControlMaster auto\n')
    part.write_text(f'Host *\nGSSAPIAuthentication {setting}\n')
    system_conf.write_text(f'Host *\nGSSAPIAuthentication {other}\nGSSAPIDelegateCredentials no\n'
                           'ForwardAgent no\nUpdateHostKeys no\nBatchMode yes\nStrictHostKeyChecking yes\n'
                           'ConnectTimeout 10\nMatch final all\nSendEnv LANG\n')
    before = [p.read_bytes() for p in (user_conf, part, system_conf)]
    raw = '-C -o ControlMaster=auto -o ControlPersist=60s'
    ctx = batch._Context(source(overrides={h: {'ansible_ssh_args': raw} for h in (A,B)}), request())
    ctx._preflight()
    assert len(consumers) == 4 and provider_calls() == [['--list']]
    for _, _, fields in consumers:
        assert fields['gssapiauthentication'][0] in (('yes', 'true') if setting == 'yes' else ('no', 'false'))
        for key in ('gssapidelegatecredentials', 'forwardagent', 'updatehostkeys'):
            assert fields[key][0] in ('no', 'false')
        _assert_no_mux(fields)
    assert [p.read_bytes() for p in (user_conf, part, system_conf)] == before and not marker.exists()
    # An unsafe, overridden system declaration is still forbidden before
    # the native consumer, not silently hidden by a valid user source.
    system_conf.write_text(system_conf.read_text() + 'GSSAPIDelegateCredentials yes\n')
    with pytest.raises(batch.Denied) as exc: ctx._boundary(A)
    assert exc.value.code == 4 and len(consumers) == 4 and not marker.exists()


@pytest.mark.parametrize('entry', ['ssh_args', 'ssh_common_args', 'ssh_extra_args', 'inactive-include'])
def test_transport_t1_sssd_all_entrypoints(native, t1_sssd, monkeypatch, tmp_path, entry):
    import shlex
    source, provider_calls, request, cfg, marker, _ = native
    f, helper, emit = t1_sssd; emit()
    override = {'ansible_ssh_args': f'-F {cfg}', 'ansible_ssh_common_args': '', 'ansible_ssh_extra_args': '',
                'pqc_sssd_proxy_qualified': True, 'pqc_sssd_proxy_path': str(helper)}
    if entry == 'inactive-include':
        part = tmp_path/'inactive.conf'; part.write_text('Host never.example.invalid\nProxyCommand ' + batch._SSSD_PROXY_SHAPE + '\n')
        cfg.write_text(cfg.read_text() + f'Include {part}\n')
    else:
        override['ansible_' + entry] += ' ' + shlex.join(['-o', 'ProxyCommand=' + batch._SSSD_PROXY_SHAPE])
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('native proof before denial'))
    overrides = {B: override}
    if entry == 'inactive-include':
        overrides[A] = {'ansible_ssh_common_args': ''}
    ctx = batch._Context(source(overrides=overrides), request())
    with pytest.raises(batch.Denied) as exc: ctx._preflight()
    assert exc.value.code == 4 and exc.value.reason == 'SSSD_PROXY_UNQUALIFIED'
    assert ctx._bound == ctx._proofs == {} and not marker.exists() and provider_calls() == [['--list']]
    assert f['calls'].read_text() == 'metadata'


def test_transport_t1_late_raw_policy_denial(native, snapshot_consumer, monkeypatch):
    source, provider_calls, request, _, marker, _ = native
    calls, _ = snapshot_consumer
    ctx = batch._Context(source(), request()); ctx._preflight()
    assert len(calls) == 4
    conn = ctx._bound[A]; conn.set_option('ssh_extra_args', '-o UpdateHostKeys=yes')
    with pytest.raises(batch.Denied) as exc: ctx._boundary(A)
    assert exc.value.code == 4 and len(calls) == 4 and not marker.exists()


@pytest.mark.parametrize('chain', ['none', 'jumpuser@jump.example.invalid:2201',
    'jumpuser@jump-one.example.invalid:2201,jump-two.example.invalid:2202'])
def test_transport_t2a_native_same_snapshot_terminal(native, native_client, monkeypatch, chain):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    _, calls = native_client
    part = cfg.parent / 'included.conf'
    part.write_text('Host *\nGSSAPIAuthentication no\n')
    cfg.write_text(f'Include {part}\n' + cfg.read_text())
    original_bytes = cfg.read_bytes(), part.read_bytes()
    overrides = {h: {'ansible_ssh_common_args': f'-o ProxyJump={chain}'} for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request())
    witness = batch._terminal_snapshot_witness
    seen, actual = [], []
    command = batch._scope.bounded_command
    def capture(argv, env, **limits):
        if argv[:2] == [str(_TEST_NATIVE_CLIENT), '-G']:
            path = Path(argv[argv.index('-F')+1])
            actual.append((path, batch._node_id(path.stat(), True), path.read_bytes()))
        return command(argv, env, **limits)
    monkeypatch.setattr(batch._scope, 'bounded_command', capture)
    def terminal(binding, expected):
        n = 1 if chain == 'none' else len(chain.split(',')) + 1
        last = calls[-n:]
        path = Path(binding.snapshot)
        assert binding.argv[0] == b'/usr/bin/ssh' and binding.argv.count(b'-F') == 1
        assert binding.argv[1:-1] == tuple(os.fsencode(x) for x in last[0][0])
        assert os.fsencode(cfg) not in binding.argv and all(c[1] == path for c in last)
        assert binding.snapshot.active and path.is_file()
        assert all((p, identity, raw) == (path, batch._node_id(path.stat(), True), path.read_bytes())
                   for p, identity, raw in actual[-n:])
        assert binding.hop_status == ('NOT_APPLICABLE' if n == 1 else 'SSH_PROXYJUMP_CONSUMPTION_UNQUALIFIED')
        binding.snapshot.check()
        for _, _, fields in last:
            _assert_no_mux(fields)
        witness(binding, expected)
        with pytest.raises(batch.Denied):
            witness(binding, expected)
        seen.append(binding)
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', terminal)
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    ctx._preflight()
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'LIVE_NOT_AVAILABLE' and len(seen) == 1
    assert not Path(seen[0].snapshot).parent.exists() and not seen[0].snapshot.active
    with pytest.raises(batch.Denied):
        seen[0].check()
    assert (cfg.read_bytes(), part.read_bytes()) == original_bytes
    assert provider_calls() == [['--list']] and not marker.exists()


@pytest.mark.parametrize('mutation', ['content', 'restored-content', 'substitution', 'include-extra', 'argv', 'false-evidence'])
def test_transport_t2a_snapshot_drift_before_witness(snapshot_source, snapshot_consumer, monkeypatch, mutation):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    with batch._proved_ssh(argv, batch._config(str(source))) as binding:
        path = Path(binding.snapshot)
        if mutation == 'content':
            path.write_bytes(path.read_bytes() + b'# changed\n')
        elif mutation == 'restored-content':
            raw = path.read_bytes(); path.write_bytes(raw + b'# changed\n'); path.write_bytes(raw)
        elif mutation == 'substitution':
            raw = path.read_bytes(); path.unlink(); path.write_bytes(raw); path.chmod(0o600)
        elif mutation == 'include-extra':
            (path.parent / 'empty-unproved.conf').write_text('Host *\n')
        elif mutation == 'argv':
            binding.argv = (*binding.argv[:-2], b'drift.example.invalid', binding.argv[-1])
        with pytest.raises(batch.Denied):
            batch._terminal_snapshot_witness(binding, ('false',) if mutation == 'false-evidence' else binding.evidence)
        assert not binding.used and len(calls) == 3
    assert not path.parent.exists()


def test_transport_t2a_sticky_cleanup(snapshot_source, snapshot_consumer, monkeypatch):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    original = batch.tempfile.TemporaryDirectory.cleanup
    monkeypatch.setattr(batch, '_SNAPSHOT_POISONED', False)
    monkeypatch.setattr(batch, '_SNAPSHOT_LATCH', None)
    def cleanup(directory):
        original(directory)
        raise OSError('synthetic failure')
    monkeypatch.setattr(batch.tempfile.TemporaryDirectory, 'cleanup', cleanup)
    fp = batch._config(str(source))
    with pytest.raises(batch.Denied) as exc:
        batch._effective_ssh(argv, fp)
    assert exc.value.reason == 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED'
    assert batch._SNAPSHOT_POISONED and len(calls) == 3
    monkeypatch.setattr(batch.tempfile.TemporaryDirectory, 'cleanup', original)
    with pytest.raises(batch.Denied) as exc:
        batch._effective_ssh(argv, fp)
    assert exc.value.reason == 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED' and len(calls) == 3
    assert all(not c[1].parent.exists() for c in calls)


def test_transport_t2a_worker_lifetime(native, native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    _, calls = native_client
    ctx = batch._Context(source(overrides={h: {PKG: True} for h in (A,B)}),
                         request(**{f:f == PKG for f in batch._COLLECTORS}))
    witness = batch._terminal_snapshot_witness
    parent = os.getpid()
    seen = []
    def terminal(binding, expected):
        witness(binding, expected)
        if os.getpid() != parent:
            assert binding.argv[0] == b'/usr/bin/ssh' and os.fsencode(cfg) not in binding.argv
            assert tuple(os.fsencode(x) for x in calls[-2][0]) == binding.argv[1:-1]
            assert all(c[1] == Path(binding.snapshot) for c in calls[-2:])
            seen.append(binding)
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', terminal)
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    monkeypatch.setattr(batch, '_restricted_connection', batch._LegacySyntheticConnection(lambda name: 'CONNECTED'))
    def adapter(name):
        assert len(seen) == 1 and seen[0].used
        seen[0].snapshot.check()
        (tmp_path / f'witness-{name}').write_text(str(seen[0].snapshot))
        return {'state':'COLLECTED','reason_code':'COLLECTED','rc':0,'collection_ids':[]}
    monkeypatch.setattr(batch, '_passive_adapters', lambda: {PKG: adapter})
    rc, manifest = batch.execute_batch(ctx)
    assert rc == 0 and batch.validate_terminal_manifest(manifest, rc) is None
    assert [h['host_state'] for h in manifest['hosts']] == ['COMPLETE','COMPLETE']
    for name in (A,B):
        assert not Path((tmp_path / f'witness-{name}').read_text()).parent.exists()
    assert not marker.exists() and provider_calls() == [['--list']]


def test_transport_t2a_different_snapshot_substitution(snapshot_source, snapshot_consumer):
    source, argv = snapshot_source
    fp = batch._config(str(source))
    with batch._proved_ssh(argv, fp) as first:
        with batch._proved_ssh(argv, fp) as second:
            assert first.evidence == second.evidence and first.snapshot != second.snapshot
            with pytest.raises(batch.Denied):
                batch._terminal_snapshot_witness(first, first.evidence)
            original = second.snapshot
            second.snapshot = first.snapshot
            second.argv = tuple(os.fsencode(first.snapshot) if x == os.fsencode(original) else x
                                for x in second.argv)
            with pytest.raises(batch.Denied):
                batch._terminal_snapshot_witness(second, second.evidence)
            assert not second.used
        assert not Path(original).parent.exists()
        batch._terminal_snapshot_witness(first, first.evidence)
    assert not Path(first.snapshot).parent.exists()


def test_transport_t2a_implicit_final(native, native_client, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, _, marker, _ = native
    _, calls = native_client
    user, system = tmp_path/'user-ssh', tmp_path/'system-ssh'
    user.mkdir(mode=0o700); system.mkdir(mode=0o700)
    _qualified_test_roots(monkeypatch, user, system)
    (user/'config').write_text('Include 10.conf\nHost *\nControlMaster auto\n')
    (user/'10.conf').write_text('Host *\nPort 2233\nGSSAPIAuthentication no\n')
    (system/'ssh_config').write_text('Host *\nPort 2244\nBatchMode yes\nUpdateHostKeys no\n'
                                     'StrictHostKeyChecking yes\nConnectTimeout 10\nMatch final all\nSendEnv LANG\n')
    overrides = {h: {'ansible_ssh_args': '-C -o ControlMaster=auto -o ControlPersist=60s',
                     'ansible_ssh_common_args': ''} for h in (A,B)}
    ctx = batch._Context(source(overrides=overrides), request())
    original = batch._terminal_snapshot_witness
    seen = []
    def terminal(binding, expected):
        assert b'-F' not in binding.raw
        assert binding.argv[:2+len(_T2B_ARGS)] == (b'/usr/bin/ssh', *map(os.fsencode, _T2B_ARGS), b'-F')
        assert binding.argv[1:-1] == tuple(os.fsencode(x) for x in calls[-1][0])
        assert Path(binding.snapshot) == calls[-1][1] and calls[-1][2]['port'] == ['2233']
        binding.snapshot.check()
        original(binding, expected); seen.append(binding)
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', terminal)
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    ctx._preflight()
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(B)
    assert exc.value.reason == 'LIVE_NOT_AVAILABLE' and len(seen) == 1
    assert not Path(seen[0].snapshot).parent.exists() and not marker.exists()
    assert provider_calls() == [['--list']]


def test_transport_t2a_late_other_host_source_drift(native, snapshot_consumer, tmp_path, monkeypatch):
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    calls, controls = snapshot_consumer
    later = tmp_path/'later.conf'; later.write_bytes(cfg.read_bytes())
    ctx = batch._Context(source(overrides={B: {'ansible_ssh_args': f'-F {later}'}}), request())
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', lambda *a: pytest.fail('late host bypass'))
    ctx._preflight()
    controls['after'] = lambda i: later.write_bytes(later.read_bytes() + b'# drift\n') if i == 9 else None
    with pytest.raises(batch.Denied) as exc:
        ctx._boundary(A)
    assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT' and len(calls) == 10
    assert not marker.exists() and all(not c[1].parent.exists() for c in calls)
    assert provider_calls() == [['--list']]


@pytest.mark.parametrize('failure', ['exception', 'timeout'])
def test_transport_t2a_final_cleanup(snapshot_source, snapshot_consumer, failure):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    exc = RuntimeError('synthetic') if failure == 'exception' else batch._Deadline()
    with pytest.raises(type(exc)) as error:
        with batch._proved_ssh(argv, batch._config(str(source))) as binding:
            batch._terminal_snapshot_witness(binding, binding.evidence)
            raise exc
    assert error.value is exc and len(calls) == 3
    assert not Path(binding.snapshot).parent.exists() and not binding.snapshot.active
    assert batch._FINAL_BINDING.get() is None


def test_transport_t2a_staged_recheck_same_snapshot(native, native_client, monkeypatch):
    # Exercise the actual native plugin's raw-command construction and
    # worker verification closure, without a real stage or SSH transport.
    from types import SimpleNamespace
    from ansible.executor.task_executor import TaskExecutor
    from ansible.plugins.connection import ssh
    source, provider_calls, request, cfg, marker, _ = native
    _, calls = native_client
    ctx = batch._Context(source(), request()); ctx._preflight()
    conn = ctx._bound[A]
    task = SimpleNamespace(action='ansible.builtin.raw', delegate_to=None, loop=None,
                           run_once=False, no_log=True, _uuid='dummy-stage')
    executor = SimpleNamespace(_host=SimpleNamespace(name=A), _task=task)
    monkeypatch.setattr(TaskExecutor, '_get_connection', lambda *a: conn)
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    witness = batch._terminal_snapshot_witness
    seen = []
    def terminal(binding, expected):
        witness(binding, expected); seen.append(binding)
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', terminal)
    monkeypatch.setattr(batch, '_PlatformWorker', lambda name, uuid, end, lease, verify, flags:
                        SimpleNamespace(verify=verify))
    def collect(name, flags, registry):
        binding, = seen
        assert binding.used and Path(binding.snapshot).exists()
        for _ in range(2):
            with batch._deadline(batch._GUARD_SECONDS):
                batch._PLATFORM_WORKER.get().verify()
            assert calls[-1][1] == Path(binding.snapshot) == calls[-2][1]
            binding.snapshot.check()
        return {'synthetic': True}
    with batch._worker_boundary(ctx, A, {}, collect=collect,
                               staged=('dummy-stage', time.monotonic()+60, None)):
        actual = TaskExecutor._get_connection(executor, {}, None, 'ssh')
        rc, out, err = actual.exec_command(batch.COMMAND, sudoable=False)
        assert rc == 0 and not err and json.loads(out) == {'synthetic': True}
    assert len(seen) == 1 and not Path(seen[0].snapshot).parent.exists()
    assert not marker.exists() and provider_calls() == [['--list']]


def test_transport_t2a_late_binary_resolution_zero_proof(native, snapshot_consumer, monkeypatch):
    source, provider_calls, request, _, marker, _ = native
    calls, _ = snapshot_consumer
    original = batch._fixed_ssh
    def fixed(argv):
        if argv[0] == b'ssh':
            raise batch.Denied(3, 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE')
        return original(argv)
    monkeypatch.setattr(batch, '_fixed_ssh', fixed)
    ctx = batch._Context(source(overrides={A: {'ansible_ssh_executable': '/usr/bin/ssh'},
                                           B: {'ansible_ssh_executable': 'ssh'}}), request())
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.reason == 'OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE'
    assert calls == [] and not ctx._bound and not ctx._proofs and not marker.exists()
    assert provider_calls() == [['--list']]


@pytest.mark.parametrize('drift', ['raw', 'actual'])
def test_transport_t2a_worker_argv_drift(native, snapshot_consumer, monkeypatch, drift):
    from types import SimpleNamespace
    from ansible.executor.task_executor import TaskExecutor
    from ansible.plugins.connection import ssh
    source, provider_calls, request, _, marker, _ = native
    calls, _ = snapshot_consumer
    ctx = batch._Context(source(), request()); ctx._preflight()
    conn = ctx._bound[A]
    task = SimpleNamespace(action='ansible.builtin.raw', delegate_to=None, loop=None, run_once=False)
    executor = SimpleNamespace(_host=SimpleNamespace(name=A), _task=task)
    monkeypatch.setattr(TaskExecutor, '_get_connection', lambda *a: conn)
    monkeypatch.setattr(ssh.Connection, '_run', lambda *a, **k: pytest.fail('original _run'))
    monkeypatch.setattr(batch, '_terminal_snapshot_witness', lambda *a: pytest.fail('unexpected witness'))
    if drift == 'raw':
        conn.set_option('ssh_extra_args', '-o GSSAPIAuthentication=yes')
    else:
        build = conn._build_command
        builds = []
        def changed(*args, **kwargs):
            argv = list(build(*args, **kwargs)); builds.append(True)
            if len(builds) == 2:
                argv[-2] = b'drift.example.invalid'
            return argv
        conn._build_command = changed
    with batch._worker_boundary(ctx, A, {}, collect=lambda *a: pytest.fail('unexpected collector')):
        actual = TaskExecutor._get_connection(executor, {}, None, 'ssh')
        with pytest.raises(batch.Denied):
            actual.exec_command(batch.COMMAND, sudoable=False)
    assert len(calls) == 4 and not marker.exists() and provider_calls() == [['--list']]


@pytest.fixture
def transport_t2a_fix_isolated(monkeypatch):
    # Test-only fixture isolation. The production controller never resets.
    monkeypatch.setattr(batch, '_SNAPSHOT_POISONED', False)
    monkeypatch.setattr(batch, '_SNAPSHOT_LATCH', None)


def _transport_t2a_fix_context(native):
    source, _, request, _, _, _ = native
    flags = {f: f == PKG for f in batch._COLLECTORS}
    return batch._Context(source(overrides={h: {PKG: True} for h in (A, B)}),
                          dict(request(**flags), forks=1))


def _transport_t2a_fix_fresh_context(native, tmp_path, calls):
    # Reuse only this test's own provider, in a fresh inventory context.
    (tmp_path / 'trace').unlink()
    fresh = _transport_t2a_fix_context(native)
    before = len(calls)
    for operation in (fresh._preflight, lambda: batch.execute_batch(fresh)):
        with pytest.raises(batch.Denied) as exc:
            operation()
        assert exc.value.reason == 'SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED'
        assert len(calls) == before and not fresh._bound and not fresh._proofs
    assert not fresh._batch_used and not (tmp_path / f'worker-{B}').exists()


@pytest.mark.parametrize('mode', ['null', 'lost', 'normal', 'host-failure'])
def test_transport_t2a_fix_native_cleanup_latch(native, native_client, tmp_path,
                                                monkeypatch, transport_t2a_fix_isolated, mode):
    from ansible.executor.process.worker import WorkerProcess
    from ansible.plugins.connection import ssh
    _, calls = native_client
    _, provider_calls, _, _, marker, _ = native
    ctx = _transport_t2a_fix_context(native)
    parent = os.getpid()
    failed = mode in ('null', 'lost')
    actual_cleanup = batch.tempfile.TemporaryDirectory.cleanup
    actual_queue = batch._make_queue
    actual_track = batch._WorkerWave.track
    actual_witness = batch._terminal_snapshot_witness
    launched = []
    binding_dir = []

    def witness(binding, expected):
        actual_witness(binding, expected)
        if os.getpid() != parent:
            binding_dir.append(Path(binding.snapshot).parent)

    def cleanup(directory):
        actual_cleanup(directory)
        if (failed and os.getpid() != parent and binding_dir
                and Path(directory.name) == binding_dir[-1]):
            assert not Path(directory.name).exists()
            (tmp_path / 'cleanup-failed').write_text(str(os.getpid()))
            raise OSError('synthetic snapshot cleanup failure')

    def queue_factory(*args, **kwargs):
        q = actual_queue(*args, **kwargs)
        put, send = q.put, q.send_task_result

        def observed_put(raw):
            msg = json.loads(raw)
            put(raw)
            (tmp_path / ('wire-' + msg['target_id'])).write_text(
                'null' if msg['row'] is None else 'row')

        def observed_send(result):
            if failed and (tmp_path / 'cleanup-failed').exists():
                assert os.getpid() != parent and batch._SNAPSHOT_POISONED
                assert batch._SNAPSHOT_LATCH.value == 1
                if mode == 'lost':
                    (tmp_path / ('wire-' + A)).write_text('lost')
                    os._exit(17)  # fault already latched; no native result sent
            send(result)

        q.put, q.send_task_result = observed_put, observed_send
        return q

    def track(wave, name, worker, task_uuid, end):
        assert isinstance(worker, WorkerProcess) and worker.pid != parent
        actual_track(wave, name, worker, task_uuid, end)
        launched.append((name, worker.pid))
        if failed and name == A:
            # Test-only bounded timing control: exercise actual null conversion
            # or lost send before allowing controller polling to reap the child.
            # Do not replace the worker, its queue conversion or the ledger.
            limit = min(end, time.monotonic() + 10)
            while not (tmp_path / ('wire-' + A)).exists() and time.monotonic() < limit:
                time.sleep(.01)
            assert (tmp_path / ('wire-' + A)).exists(), 'required native send observation missing'

    def forbidden(*args, **kwargs):
        marker.write_text('ORIGINAL_RUN_FORBIDDEN')
        pytest.fail('original _run')

    def connection(name):
        assert os.getpid() != parent
        (tmp_path / ('worker-' + name)).write_text(str(os.getpid()))
        return 'CONNECTION_FAILED' if mode == 'host-failure' and name == A else 'CONNECTED'

    def adapter(name):
        assert os.getpid() != parent and batch._FINAL_BINDING.get().used
        return {'state': 'COLLECTED', 'reason_code': 'COLLECTED', 'rc': 0, 'collection_ids': []}

    monkeypatch.setattr(batch, '_terminal_snapshot_witness', witness)
    monkeypatch.setattr(batch.tempfile.TemporaryDirectory, 'cleanup', cleanup)
    monkeypatch.setattr(batch, '_make_queue', queue_factory)
    monkeypatch.setattr(batch._WorkerWave, 'track', track)
    monkeypatch.setattr(ssh.Connection, '_run', forbidden)
    monkeypatch.setattr(batch, '_restricted_connection', batch._LegacySyntheticConnection(connection))
    monkeypatch.setattr(batch, '_passive_adapters', lambda: {PKG: adapter})
    rc, manifest = batch.execute_batch(ctx)
    assert batch.validate_terminal_manifest(manifest, rc) is None
    assert not marker.exists() and provider_calls() == [['--list']]
    assert [name for name, _ in launched] == ([A] if failed else [A, B])
    if failed:
        assert rc == 6 and manifest['hosts'][0]['host_state'] == 'ERROR'
        assert manifest['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
        assert not any(c['state'] == 'COLLECTED' for c in manifest['hosts'][0]['collectors'])
        assert (tmp_path / ('wire-' + A)).read_text() == mode
        assert int((tmp_path / 'cleanup-failed').read_text()) == launched[0][1]
        assert batch._SNAPSHOT_POISONED and batch._SNAPSHOT_LATCH.value == 1
        _transport_t2a_fix_fresh_context(native, tmp_path, calls)
        assert [name for name, _ in launched] == [A]
    else:
        assert not batch._SNAPSHOT_POISONED and batch._SNAPSHOT_LATCH.value == 0
        assert not (tmp_path / 'cleanup-failed').exists()
        assert manifest['hosts'][1]['host_state'] == 'COMPLETE'
        assert manifest['hosts'][0]['host_state'] == ('COMPLETE' if mode == 'normal' else 'UNREACHABLE')
        assert (tmp_path / ('wire-' + A)).read_text() == 'row'
        assert (tmp_path / ('wire-' + B)).read_text() == 'row'
        assert (rc == 0) == (mode == 'normal')


def test_transport_t2a_fix_staged_cleanup_latch(native, native_client, tmp_path,
                                                monkeypatch, transport_t2a_fix_isolated):
    # Reuse the existing real P2 native WorkerProcess/typed stage fixture.
    # Its test-only acquisition uses synthetic facts and local bounded RPM
    # surrogate; its genuine SSH _run is never permitted.
    from ansible.executor.process.worker import WorkerProcess
    from ansible.plugins.connection import ssh
    import test_scan_collectors as staged_helpers
    _, calls = native_client
    _, provider_calls, _, _, marker, _ = native
    ctx = _transport_t2a_fix_context(native)
    monkeypatch.setattr(staged_helpers, 'batch', batch)
    driver = staged_helpers._p2_register(monkeypatch, ctx, tmp_path / 'trace', ol=True)
    parent = os.getpid()
    actual_cleanup = batch.tempfile.TemporaryDirectory.cleanup
    actual_lease = batch._PlatformLease.__init__
    actual_track = batch._WorkerWave.track
    leases, launched = [], []

    def cleanup(directory):
        actual_cleanup(directory)
        fault = tmp_path / 'staged-cleanup-failed'
        if (os.getpid() != parent and Path(directory.name).name.startswith('pqc-ssh-')
                and driver.markers(A, 'done') and not fault.exists()):
            # A completed metadata stage is observed; the next guard's
            # temporary proof snapshot must actually fail cleanup before
            # the subsequent native stage launcher can begin.
            assert not Path(directory.name).exists()
            fault.write_text(str(os.getpid()))
            raise OSError('synthetic staged snapshot cleanup failure')

    def lease_init(self, *args, **kwargs):
        actual_lease(self, *args, **kwargs)
        assert os.getpid() == parent
        leases.append(self)

    def track(wave, name, worker, task_uuid, end):
        assert isinstance(worker, WorkerProcess) and worker.pid != parent
        actual_track(wave, name, worker, task_uuid, end)
        launched.append((name, worker.pid))

    def forbidden(*args, **kwargs):
        marker.write_text('ORIGINAL_RUN_FORBIDDEN')
        pytest.fail('original _run')

    monkeypatch.setattr(batch.tempfile.TemporaryDirectory, 'cleanup', cleanup)
    monkeypatch.setattr(batch._PlatformLease, '__init__', lease_init)
    monkeypatch.setattr(batch._WorkerWave, 'track', track)
    monkeypatch.setattr(ssh.Connection, '_run', forbidden)
    rc, manifest, bundle = batch.execute_producer_batch(ctx, staged_helpers.RULES)
    assert batch.validate_producer_manifest(manifest, rc) is None and rc == 6
    assert [name for name, _ in launched] == [A]
    assert int((tmp_path / 'staged-cleanup-failed').read_text()) == launched[0][1]
    assert [r['ordinal'] for r in staged_helpers._p2_rows(driver, A)] == [0]
    assert len(driver.markers(A, 'done')) == 1 and not driver.markers(B)
    assert manifest['hosts'][0]['host_state'] == 'ERROR'
    assert manifest['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
    assert not bundle['document']['collections'] and A not in bundle['handoff_metrics']
    assert batch._SNAPSHOT_POISONED and batch._SNAPSHOT_LATCH.value == 1
    lease, = leases
    with lease.locked() as data:
        assert data[0] == 1
    assert not lease.pending(A)
    with pytest.raises(batch._Cancelled):
        lease.begin(A, time.monotonic() + 60)
    assert not marker.exists() and provider_calls() == [['--list']]
    _transport_t2a_fix_fresh_context(native, tmp_path, calls)
    assert [name for name, _ in launched] == [A]


# T2b: closed, private hop plans and scan-only noninteractive policy. These
# are native -G or explicitly synthetic result faults, never actual SSH.
def _assert_t2b_profile(fields):
    for key, value in _T2B_PROFILE:
        key = key.lower()
        if key == 'controlpath':
            assert fields.get(key, ['none']) == ['none']
        else:
            actual = fields[key]
            assert len(actual) == 1
            assert actual[0] in (('yes', 'true') if value == 'yes' else
                                 ('no', 'false', '0') if key == 'controlpersist' else ('no', 'false'))
    assert not any(fields.get(k) for k in ('localforward', 'remoteforward', 'dynamicforward', 'localcommand'))


@pytest.mark.parametrize('mode', ['direct', 'single', 'multi', 'implicit'])
@pytest.mark.parametrize('intent', ['yes', 'no'])
def test_transport_t2b_native_ordered_profile(native_client, tmp_path, monkeypatch, mode, intent):
    _, calls = native_client
    destination, one, two = 'dest.example.invalid', 'jump-one.example.invalid', 'jump-two.example.invalid'
    chain = () if mode == 'direct' else ('jumpuser@' + one + ':2201',)
    if mode in ('multi', 'implicit'):
        chain += (two,)
    opposite = 'no' if intent == 'yes' else 'yes'
    kh = tmp_path / 'synthetic-known-hosts'; kh.write_text('SYNTHETIC_ONLY\n')
    global_kh = tmp_path / 'synthetic-system-known-hosts'
    identity = tmp_path / 'nonexistent-identity'
    before = kh.read_bytes(), kh.stat().st_mtime_ns, kh.stat().st_ctime_ns
    config = (f'Host {one}\nUser other-one\nPort 2241\n'
              f'Host {two}\nUser second-user\nPort 2202\n'
              f'Host *\nStrictHostKeyChecking ask\nConnectTimeout 10\n'
              f'GSSAPIAuthentication {opposite}\nIdentityFile {identity}\n'
              f'UserKnownHostsFile {kh}\nGlobalKnownHostsFile {global_kh}\n'
              'HashKnownHosts yes\nSendEnv LANG\nForwardX11 no\nPermitLocalCommand no\n')
    if mode == 'implicit':
        user, system = tmp_path / 'user', tmp_path / 'system'
        user.mkdir(mode=0o700); system.mkdir(mode=0o700)
        _qualified_test_roots(monkeypatch, user, system)
        cfg = user / 'config'; cfg.write_text(config)
        (system / 'ssh_config').write_text('Host *\nStrictHostKeyChecking yes\nPort 2299\n')
        root_args, path = (), None
    else:
        cfg = tmp_path / 'config'; cfg.write_text(config)
        root_args, path = (b'-F', os.fsencode(cfg)), str(cfg)
    source_before = cfg.read_bytes()
    raw = (b'ssh', *root_args, b'-o', b'StrictHostKeyChecking=ask', b'-o', b'User=dest-user',
           b'-o', b'Port=2222', b'-o', ('GSSAPIAuthentication=' + intent).encode(),
           b'-o', ('ProxyJump=' + (','.join(chain) or 'none')).encode(), destination.encode(), b':')
    # These untrusted environment strings cannot be forwarded to the parser
    # or confer a transport qualification. No real socket/ticket is accessed.
    monkeypatch.setenv('PQC_TRANSPORT_QUALIFIED', '1')
    monkeypatch.setenv('SSH_AUTH_SOCK', str(tmp_path / 'not-a-socket'))
    monkeypatch.setenv('KRB5CCNAME', 'FILE:' + str(tmp_path / 'not-a-ticket'))
    observed = batch._scope.bounded_command
    def check_env(argv, env, **limits):
        if argv[:2] == [str(_TEST_NATIVE_CLIENT), '-G']:
            assert env == {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}
        return observed(argv, env, **limits)
    monkeypatch.setattr(batch._scope, 'bounded_command', check_env)
    with batch._proved_ssh(raw, batch._config(path)) as binding:
        proof = binding.evidence
        expected_hosts = ([one] if chain else []) + ([two] if len(chain) == 2 else []) + [destination]
        expected_users = (['jumpuser'] if chain else []) + (['second-user'] if len(chain) == 2 else []) + ['dest-user']
        expected_ports = ([2201] if chain else []) + ([2202] if len(chain) == 2 else []) + [2222]
        assert [h.host for h in proof] == expected_hosts
        assert [h.user for h in proof] == expected_users and [h.port for h in proof] == expected_ports
        assert [h.prefix for h in proof] == [chain[:i] for i in range(len(proof))]
        assert [h.selected for h in proof] == [*chain, destination]
        assert [h.gssapi for h in proof] == [opposite == 'yes'] * len(chain) + [intent == 'yes']
        assert len(calls) == len(proof) and all(c[1] == Path(binding.snapshot) for c in calls)
        assert binding.argv[1:1+len(_T2B_ARGS)] == tuple(map(os.fsencode, _T2B_ARGS))
        assert Path(binding.snapshot).read_bytes().startswith(_T2B_CONFIG)
        for h, consumer, call in zip(proof, binding._hop_plan, reversed(calls)):
            assert consumer.snapshot is binding.snapshot and consumer.args == call[0]
            assert consumer.projection == h and h.profile == _T2B_PROFILE
            assert h.source == (raw, binding.fingerprint) and h.logical == binding.snapshot.logical
            assert h.binary == (str(_TEST_NATIVE_CLIENT), binding.binary_identity)
            assert len(h.proof) == 64 and '<same-private-snapshot>' in h.argv
            _assert_t2b_profile(call[2])
            assert call[2]['hashknownhosts'] == ['yes'] and 'LANG' in call[2]['sendenv']
            assert call[2]['userknownhostsfile'] == [str(kh)]
            assert call[2]['globalknownhostsfile'] == [str(global_kh)]
            assert call[2]['identityfile'] == [str(identity)]
            deps = dict(h.dependencies)
            assert deps['nss_sssd_nscd'] == deps['ipc_internal_network'] == deps['service_cache'] == 'UNQUALIFIED'
            assert deps['identity_source'] == deps['local_authentication'] == deps['known_hosts'] == 'UNQUALIFIED'
            assert deps['sssd_helper'] == 'NOT_APPLICABLE'
            assert deps['gssapi_kerberos'] == ('UNQUALIFIED' if h.gssapi else 'NOT_APPLICABLE')
            assert deps['proxyjump_child'] == ('UNQUALIFIED' if chain else 'NOT_APPLICABLE')
            assert set(deps.values()) == {'UNQUALIFIED', 'NOT_APPLICABLE'}
        assert binding.hop_status == ('SSH_PROXYJUMP_CONSUMPTION_UNQUALIFIED' if chain else 'NOT_APPLICABLE')
        batch._terminal_snapshot_witness(binding, proof)
        assert binding.used and Path(binding.snapshot).exists()
        with pytest.raises(batch.Denied) as exc:
            batch._stop_s1()
        assert exc.value.reason == 'LIVE_NOT_AVAILABLE'
    assert cfg.read_bytes() == source_before and not Path(binding.snapshot).parent.exists()
    assert (kh.read_bytes(), kh.stat().st_mtime_ns, kh.stat().st_ctime_ns) == before
    assert not global_kh.exists() and not identity.exists()
    with pytest.raises(batch.Denied):
        batch._terminal_snapshot_witness(binding, proof)


@pytest.mark.parametrize('option', ['StrictHostKeyChecking=no', 'StrictHostKeyChecking=accept-new',
    'ForwardAgent=yes', 'ForwardX11=yes', 'GSSAPIDelegateCredentials=yes', 'UpdateHostKeys=yes',
    'PasswordAuthentication=yes', 'KbdInteractiveAuthentication=yes', 'PermitLocalCommand=yes',
    'UserKnownHostsFile=/dev/null', 'GlobalKnownHostsFile=none', 'IdentityFile=/dev/null',
    'LocalForward=1234:other.example.invalid:22', 'RemoteCommand=anything',
    'IdentityAgent=/dummy/agent', 'ProxyJump=one.example.invalid,ONE.example.invalid',
    'ProxyJump=b.example.invalid', 'ProxyJump=localhost', 'ProxyCommand=arbitrary'])
def test_transport_t2b_static_denial_late_target(native, monkeypatch, option):
    source, provider_calls, request, cfg, marker, _ = native
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('proof before whole-batch static gate'))
    overrides = {B: {'ansible_ssh_common_args': '-o ' + option}}
    before = cfg.read_bytes()
    ctx = batch._Context(source(overrides=overrides), request())
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.code == 4 and ctx._bound == ctx._proofs == {}
    assert cfg.read_bytes() == before and not marker.exists() and provider_calls() == [['--list']]


@pytest.mark.parametrize('directive', ['StrictHostKeyChecking no', 'UpdateHostKeys ask', 'ForwardX11 yes',
    'PermitLocalCommand yes', 'GSSAPIDelegateCredentials yes', 'ProxyJump repeat.example.invalid,repeat.example.invalid'])
def test_transport_t2b_unsafe_unselected_source(native, monkeypatch, directive):
    source, provider_calls, request, cfg, marker, _ = native
    cfg.write_text(cfg.read_text() + '\nHost unused.example.invalid\n' + directive + '\n')
    before = cfg.read_bytes()
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('unsafe source hidden by overlay'))
    ctx = batch._Context(source(), request())
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.code == 4 and ctx._proofs == {} and not marker.exists()
    assert cfg.read_bytes() == before and provider_calls() == [['--list']]


@pytest.mark.parametrize('key,value', [('stricthostkeychecking', 'yes'), ('batchmode', 'yes'),
    ('passwordauthentication', 'no'), ('kbdinteractiveauthentication', 'no'), ('updatehostkeys', 'no'),
    ('forwardagent', 'no'), ('forwardx11', 'no'), ('gssapidelegatecredentials', 'no'),
    ('permitlocalcommand', 'no'), ('controlmaster', 'no'), ('controlpersist', 'no')])
@pytest.mark.parametrize('fault', ['missing', 'duplicate', 'conflict', 'unsafe', 'unsupported'])
def test_transport_t2b_effective_profile_fault(snapshot_source, snapshot_consumer, monkeypatch, key, value, fault):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    original = batch._scope.bounded_command
    def change(*a, **kw):
        rc, out, err = original(*a, **kw)
        if len(calls) == 2:
            line = f'{key} {value}\n'.encode(); assert line in out
            opposite = 'ask' if key == 'stricthostkeychecking' else ('no' if value == 'yes' else 'yes')
            unsafe = f'{key} {opposite}\n'.encode()
            altered = {'missing': b'', 'duplicate': line * 2, 'conflict': line + unsafe,
                       'unsafe': unsafe, 'unsupported': f'{key} maybe\n'.encode()}[fault]
            out = out.replace(line, altered, 1)
        return rc, out, err
    monkeypatch.setattr(batch._scope, 'bounded_command', change)
    with pytest.raises(batch.Denied) as exc:
        with batch._proved_ssh(argv, batch._config(str(source))):
            pytest.fail('fault reached live binding')
    assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG' and len(calls) == 2
    assert all(not c[1].parent.exists() for c in calls)


@pytest.mark.parametrize('fault', ['order', 'prefix', 'host', 'user', 'port', 'trust', 'agent', 'cache', 'proxy', 'forward'])
def test_transport_t2b_effective_hop_fault(snapshot_source, snapshot_consumer, monkeypatch, fault):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    original = batch._scope.bounded_command
    def change(*a, **kw):
        rc, out, err = original(*a, **kw)
        step = 1 if fault == 'order' else 2 if fault in ('prefix', 'host', 'trust', 'agent', 'cache', 'proxy', 'forward') else 3
        if len(calls) != step:
            return rc, out, err
        if fault == 'order':
            old = b'proxyjump jumpuser@jump-one.example.invalid:2201,jump-two.example.invalid:2202\n'
            new = b'proxyjump jump-two.example.invalid:2202,jumpuser@jump-one.example.invalid:2201\n'
        elif fault == 'prefix':
            old, new = b'proxyjump jumpuser@jump-one.example.invalid:2201\n', b'proxyjump none\n'
        elif fault == 'host':
            old, new = b'hostname jump-two.example.invalid\n', b'hostname other.example.invalid\n'
        elif fault == 'user':
            old, new = b'user jumpuser\n', b'user other\n'
        elif fault == 'port':
            old, new = b'port 2201\n', b'port 2299\n'
        elif fault == 'trust':
            old, new = b'userknownhostsfile /dummy/known_hosts\n', b'userknownhostsfile /dev/null\n'
        else:
            addition = {'agent': b'identityagent /dummy/unknown-socket\n', 'cache': b'addkeystoagent yes\n',
                        'proxy': b'proxycommand /bin/false\n', 'forward': b'localforward 1234 other:22\n'}[fault]
            return rc, out + addition, err
        assert old in out
        return rc, out.replace(old, new, 1), err
    monkeypatch.setattr(batch._scope, 'bounded_command', change)
    with pytest.raises(batch.Denied) as exc:
        with batch._proved_ssh(argv, batch._config(str(source))):
            pytest.fail('invalid hop reached witness')
    assert exc.value.code == 4
    assert len(calls) == (1 if fault == 'order' else 3 if fault in ('user', 'port') else 2)
    assert all(not c[1].parent.exists() for c in calls)


@pytest.mark.parametrize('fault', ['order', 'prefix', 'user', 'port', 'argv', 'snapshot', 'qualification'])
def test_transport_t2b_terminal_plan_substitution(snapshot_source, snapshot_consumer, fault):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    with batch._proved_ssh(argv, batch._config(str(source))) as binding:
        evidence, plan = binding.evidence, binding._hop_plan
        if fault == 'order':
            binding._hop_plan = tuple(reversed(plan))
        elif fault == 'snapshot':
            # String equality alone would pass; the consumer must pin the
            # actual live SnapshotPath object, not just its pathname.
            binding._hop_plan = (plan[0]._replace(snapshot=str(binding.snapshot)), *plan[1:])
            assert binding._hop_plan == plan and binding._hop_plan[0].snapshot is not binding.snapshot
        elif fault == 'argv':
            binding._hop_plan = (plan[0]._replace(args=(*plan[0].args, ':')), *plan[1:])
        elif fault == 'qualification':
            binding.evidence = (evidence[0]._replace(dependencies=(('nss_sssd_nscd', 'QUALIFIED'),)), *evidence[1:])
        else:
            changed = {'prefix': {'prefix': ('foreign.example.invalid',)}, 'user': {'user': 'other'},
                       'port': {'port': 1}}[fault]
            binding.evidence = (evidence[0]._replace(**changed), *evidence[1:])
        with pytest.raises(batch.Denied) as exc:
            batch._terminal_snapshot_witness(binding, evidence)
        assert exc.value.reason == 'BATCH_GUARD_DENIED' and not binding.used and len(calls) == 3
    assert not Path(binding.snapshot).parent.exists()


def test_transport_t2b_staged_projection_drift(snapshot_source, snapshot_consumer, monkeypatch):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    with batch._proved_ssh(argv, batch._config(str(source))) as binding:
        original = batch._scope.bounded_command
        plan = binding._hop_plan
        batch._terminal_snapshot_witness(binding, binding.evidence)
        def drift(*a, **kw):
            rc, out, err = original(*a, **kw)
            # A valid but changed dependency intent cannot refresh the plan.
            return rc, out.replace(b'gssapiauthentication no\n', b'gssapiauthentication yes\n'), err
        monkeypatch.setattr(batch._scope, 'bounded_command', drift)
        closure = batch._config_closure(str(source))
        _, options = batch._args([os.fsdecode(x) for x in argv[1:-2]])
        with pytest.raises(batch.Denied) as exc:
            batch._effective_ssh_proof(binding, closure, options)
        assert exc.value.reason == 'CONNECTION_CONTEXT_DRIFT'
        assert binding._hop_plan is plan and binding.used and len(calls) == 6
        binding.snapshot.check()
    assert not Path(binding.snapshot).parent.exists()


def test_transport_t2b_no_external_qualification(native, monkeypatch):
    source, provider_calls, request, _, marker, _ = native
    monkeypatch.setenv('PQC_TRANSPORT_QUALIFIED', 'true')
    monkeypatch.setenv('PQC_SSSD_PROXY_QUALIFIED', 'true')
    p = source(overrides={A: {'pqc_transport_qualified': True}})
    for forged in (dict(request(), transport_qualified=True),
                   dict(request(), run_flags={'pqc_transport_qualified': True})):
        with pytest.raises(batch.Denied) as exc:
            batch._Context(p, forged)
        assert exc.value.code == 2
    assert batch._passive_adapters() == {} and provider_calls() == [] and not marker.exists()
    with pytest.raises(batch.Denied) as exc:
        batch._restricted_connection(A)
    assert exc.value.reason == 'LIVE_NOT_AVAILABLE'


@pytest.mark.parametrize('key', ['GSSAPIAuthentication', 'HashKnownHosts'])
def test_transport_t2b_explicit_intent_conflict(snapshot_source, snapshot_consumer, key):
    source, argv = snapshot_source
    calls, _ = snapshot_consumer
    # The synthetic consumer deliberately reports no despite explicit yes.
    # A syntactically valid opposite value is still a closed-contract fault.
    argv = (*argv[:-2], b'-o', (key + '=yes').encode(), *argv[-2:])
    with pytest.raises(batch.Denied) as exc:
        with batch._proved_ssh(argv, batch._config(str(source))):
            pytest.fail('opposite effective intent accepted')
    assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG' and len(calls) == 1
    assert not calls[0][1].parent.exists()


@pytest.mark.parametrize('cycle', [False, True])
def test_transport_t2b_source_declared_hops(native_client, tmp_path, monkeypatch, cycle):
    command, calls = native_client
    destination, one, two = 'dest.example.invalid', 'one.example.invalid', 'two.example.invalid'
    chain = f'{one},{destination if cycle else two}'
    cfg = tmp_path / 'config'
    cfg.write_text(f'Host {destination}\nProxyJump {chain}\nUser dest\n'
                   f'Host {one}\nUser one\nPort 2201\n'
                   f'Host {two}\nUser two\nPort 2202\n'
                   'Host *\nStrictHostKeyChecking ask\nConnectTimeout 10\n')
    argv = (b'ssh', b'-F', os.fsencode(cfg), destination.encode(), b':')
    if cycle:
        # The original selected-loop rejection now occurs before native
        # proof, so zero product -G calls is the stronger required oracle.
        with pytest.raises(batch.Denied) as exc:
            with batch._proved_ssh(argv, batch._config(str(cfg))):
                pytest.fail('selected destination cycle reached witness')
        assert (exc.value.code, exc.value.reason) == (4, 'UNSUPPORTED_SSH_OPTION')
        assert not calls
        # Retain the original real-parser negative control separately, with
        # only this explicit synthetic config and the same bounded command.
        rc, out, _ = command([str(_TEST_NATIVE_CLIENT), '-G', '-F', str(cfg), destination],
                             {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'},
                             timeout=5, out_cap=65536, err_cap=65536)
        assert rc != 0 or b'proxyjump ' + chain.encode() + b'\n' in out
    else:
        with batch._proved_ssh(argv, batch._config(str(cfg))) as binding:
            assert [(h.host, h.user, h.port, h.prefix) for h in binding.evidence] == [
                (one, 'one', 2201, ()), (two, 'two', 2202, (one,)),
                (destination, 'dest', 22, (one, two))]
            batch._terminal_snapshot_witness(binding, binding.evidence)
            assert binding.used and len(calls) == 3
            assert all(c[1] == Path(binding.snapshot) for c in calls)
    assert all(not c[1].parent.exists() for c in calls)


# F-T2B-R1-01: independent selected-source evidence, not a flat list or
# an accepted effective result. Preserve the exact R1 synthetic config.
_T2B_FIX_DEST = 'dest.example.invalid'
_T2B_FIX_GOOD = 'good.example.invalid'
_T2B_FIX_OTHER = 'other.example.invalid'
_T2B_FIX_SOURCE = (f'Host {_T2B_FIX_DEST}\nProxyJump {_T2B_FIX_GOOD}\n'
                   f'Host unused.example.invalid\nProxyJump {_T2B_FIX_OTHER}\n')


def _t2b_fix_argv(cfg, *extra):
    roots = () if cfg is None else (b'-F', os.fsencode(cfg))
    return (b'ssh', *roots, *extra, _T2B_FIX_DEST.encode(), b':')


def _t2b_fix_replace_jump(out, value):
    # Replace only the synthetic fault field; all other effective fields
    # and the original snapshot reader remain intact.
    kept = b''.join(line for line in out.splitlines(keepends=True)
                    if not line.startswith(b'proxyjump '))
    return kept + value


@pytest.mark.parametrize('fault,reported', [
    ('selected_positive', b'proxyjump good.example.invalid\n'),
    ('inactive_chain_substitution', b'proxyjump other.example.invalid\n'),
    ('selected_chain_omission', b''),
    ('selected_chain_none', b'proxyjump none\n'),
    ('undeclared_chain_negative', b'proxyjump unknown.example.invalid\n'),
    ('explicit_chain_negative', b'proxyjump other.example.invalid\n'),
    ('duplicate', b'proxyjump good.example.invalid\nproxyjump good.example.invalid\n'),
    ('malformed', b'proxyjump good.example.invalid,\n')])
def test_transport_t2b_fix_r1_selected_source(snapshot_consumer, tmp_path, monkeypatch, fault, reported):
    cfg = tmp_path / 'config'; cfg.write_text(_T2B_FIX_SOURCE)
    calls, _ = snapshot_consumer
    extra = (b'-o', b'ProxyJump=good.example.invalid') if fault == 'explicit_chain_negative' else ()
    argv = _t2b_fix_argv(cfg, *extra)
    original = batch._scope.bounded_command
    def result(*a, **kw):
        rc, out, err = original(*a, **kw)
        if len(calls) == 1:
            out = _t2b_fix_replace_jump(out, reported)
        return rc, out, err
    monkeypatch.setattr(batch._scope, 'bounded_command', result)
    created = []
    init = batch._SnapshotBinding.__init__
    def observe(binding, *a, **kw):
        init(binding, *a, **kw); created.append(binding)
    monkeypatch.setattr(batch._SnapshotBinding, '__init__', observe)
    if fault == 'selected_positive':
        with batch._proved_ssh(argv, batch._config(str(cfg))) as binding:
            assert [h.host for h in binding.evidence] == [_T2B_FIX_GOOD, _T2B_FIX_DEST]
            assert binding.evidence[-1].selection.status == 'SELECTED_CHAIN'
            assert binding.evidence[-1].selection.origin == ('source', 0, (0,), 1)
            assert binding.evidence[0].selection.status == 'PROVED_NONE'
            batch._terminal_snapshot_witness(binding, binding.evidence)
            assert binding.used and len(calls) == 2
    else:
        with pytest.raises(batch.Denied) as exc:
            with batch._proved_ssh(argv, batch._config(str(cfg))):
                pytest.fail('unselected or omitted chain created a baseline')
        assert exc.value.code == 4 and len(calls) == 1
        binding, = created
        assert binding.evidence is None and binding._proved is None and binding._hop_plan == ()
        assert not binding.used
    assert batch._FINAL_BINDING.get() is None
    assert all(not c[1].parent.exists() for c in calls)
    assert cfg.read_text() == _T2B_FIX_SOURCE


@pytest.mark.parametrize('mode', ['competing', 'include-occurrences', 'include-return', 'include-caller-return',
    'final', 'first-before-final', 'implicit-user-first', 'implicit-system-root',
    'cli-chain', 'cli-none', 'cli-proxycommand-none', 'source-none', 'proxycommand-none', 'no-applicable'])
def test_transport_t2b_fix_native_first_set(native_client, tmp_path, monkeypatch, mode):
    _, calls = native_client
    dest, good, other = _T2B_FIX_DEST, _T2B_FIX_GOOD, _T2B_FIX_OTHER
    common = 'Host *\nConnectTimeout 10\nStrictHostKeyChecking ask\n'
    cfg = tmp_path / 'config'
    extra, expected = (), (good,)
    root, pass_index = 0, 0
    if mode == 'competing':
        cfg.write_text(f'Host *.example.invalid !{dest} !{good}\nProxyJump {other}\n'
                       f'Host DEST.example.invalid\nProxyJump {other}\n'
                       f'Host d?st.example.invalid\nProxyJump {good}\n'
                       f'Host {dest}\nProxyJump {other}\n' + common)
    elif mode == 'include-occurrences':
        # The same file is inactive first, then selected on its second
        # occurrence. Each child restores the active state of the caller.
        child, sibling = tmp_path / 'child.conf', tmp_path / 'sibling.conf'
        child.write_text(f'ProxyJump {good}\nHost *\nProxyJump {other}\n')
        sibling.write_text(f'ProxyJump {other}\n')
        cfg.write_text(f'Host unused.example.invalid\nInclude {child}\n'
                       f'Host {dest}\nInclude {child} {sibling}\n' + common)
    elif mode == 'include-return':
        child, sibling = tmp_path / 'child.conf', tmp_path / 'sibling.conf'
        child.write_text(f'Host unused.example.invalid\nProxyJump {other}\n')
        sibling.write_text(f'ProxyJump {good}\nHost unused.example.invalid\n')
        cfg.write_text(f'Host {dest}\nInclude {child} {sibling}\nProxyJump {other}\n' + common)
    elif mode == 'include-caller-return':
        child = tmp_path / 'child.conf'
        child.write_text(f'Host unused.example.invalid\nProxyJump {other}\n')
        cfg.write_text(f'Host {dest}\nInclude {child}\nProxyJump {good}\n' + common)
    elif mode == 'final':
        child = tmp_path / 'final.conf'
        child.write_text(f'Host {dest}\nProxyJump {good}\n')
        cfg.write_text(f'Host {good}\nProxyJump none\nMatch final all\nInclude {child}\n' + common)
        pass_index = 1
    elif mode == 'first-before-final':
        cfg.write_text(f'Match final all\nProxyJump {other}\nHost {dest}\nProxyJump {good}\n'
                       f'Host {good}\nProxyJump none\n' + common)
    elif mode.startswith('implicit-'):
        user, system = tmp_path / 'user', tmp_path / 'system'
        user.mkdir(mode=0o700); system.mkdir(mode=0o700)
        _qualified_test_roots(monkeypatch, user, system)
        if mode == 'implicit-user-first':
            (user / 'config').write_text(_T2B_FIX_SOURCE)
            (system / 'ssh_config').write_text(f'Host {dest}\nProxyJump {other}\n' + common)
        else:
            (user / 'config').write_text(f'Host {good}\nProxyJump none\nHost unused.example.invalid\nProxyJump {other}\n')
            (system / 'ssh_config').write_text(f'ProxyJump {good}\n' + common)
            root = 1
        cfg = None
    elif mode == 'cli-chain':
        cfg.write_text(f'Host {dest}\nProxyJump {other}\nHost {good}\nProxyJump none\n' + common)
        extra = (b'-o', b'ProxyJump=good.example.invalid', b'-o', b'ProxyJump=other.example.invalid')
    elif mode == 'cli-none':
        cfg.write_text(_T2B_FIX_SOURCE + common)
        extra, expected = (b'-o', b'ProxyJump=none', b'-o', b'ProxyJump=good.example.invalid'), ()
    elif mode == 'cli-proxycommand-none':
        cfg.write_text(f'Host {dest}\nProxyJump none\n' + common)
        extra, expected = (b'-o', b'ProxyCommand=none', b'-o', b'ProxyJump=none'), ()
    elif mode == 'source-none':
        cfg.write_text(f'Host {dest}\nProxyJump none\nProxyJump {other}\n' + common)
        expected = ()
    elif mode == 'proxycommand-none':
        cfg.write_text(f'Host {dest}\nProxyCommand none\nProxyJump none\n' + common)
        expected = ()
    else:
        cfg.write_text(f'Host unused.example.invalid\nProxyJump {other}\n' + common)
        expected = ()
    path = None if cfg is None else str(cfg)
    argv = _t2b_fix_argv(cfg, *extra)
    with batch._proved_ssh(argv, batch._config(path)) as binding:
        evidence = binding.evidence
        assert [h.host for h in evidence] == [*expected, dest]
        assert [h.prefix for h in evidence] == [expected[:i] for i in range(len(evidence))]
        assert len(calls) == len(evidence)
        assert all(c[1] == Path(binding.snapshot) for c in calls)
        selection = evidence[-1].selection
        assert selection.status == ('SELECTED_CHAIN' if expected else 'PROVED_NONE')
        assert tuple(x[0] for x in selection.chain) == expected
        assert calls[0][2].get('proxyjump', ['none']) == [','.join(expected) or 'none']
        if mode.startswith('cli-'):
            assert selection.origin == ('cli', len(_T2B_PROFILE))
        elif mode == 'no-applicable':
            assert selection.origin == ('no-applicable', 1)
        else:
            assert selection.origin[:2] == ('source', pass_index)
            assert selection.origin[2][0] == root
            if mode == 'include-occurrences':
                assert selection.origin[2] == (0, 3, 0)
            elif mode == 'include-return':
                assert selection.origin[2] == (0, 1, 1)
            elif mode == 'include-caller-return':
                assert selection.origin == ('source', 0, (0,), 2)
            elif mode == 'proxycommand-none':
                assert selection.origin == ('source', 0, (0,), 1)
        assert all(h.selection.status == ('SELECTED_CHAIN' if h.prefix else 'PROVED_NONE') for h in evidence)
        assert all(c.snapshot is binding.snapshot for c in binding._hop_plan)
        batch._terminal_snapshot_witness(binding, evidence)
        assert binding.used
    assert all(not c[1].parent.exists() for c in calls)


@pytest.mark.parametrize('reported', [b'', b'proxyjump none\n', b'proxyjump other.example.invalid\n'])
def test_transport_t2b_fix_selected_none(snapshot_consumer, tmp_path, monkeypatch, reported):
    cfg = tmp_path / 'config'; cfg.write_text('Host unused.example.invalid\nProxyJump other.example.invalid\n')
    calls, _ = snapshot_consumer
    original = batch._scope.bounded_command
    def result(*a, **kw):
        rc, out, err = original(*a, **kw)
        return rc, _t2b_fix_replace_jump(out, reported), err
    monkeypatch.setattr(batch._scope, 'bounded_command', result)
    argv = _t2b_fix_argv(cfg)
    if reported.endswith(b'other.example.invalid\n'):
        with pytest.raises(batch.Denied) as exc:
            with batch._proved_ssh(argv, batch._config(str(cfg))):
                pytest.fail('inactive hop replaced independently proved none')
        assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG'
    else:
        with batch._proved_ssh(argv, batch._config(str(cfg))) as binding:
            h, = binding.evidence
            assert h.selection == batch._ProxySelection('PROVED_NONE', (), ('no-applicable', 1))
            assert h.prefix == () and binding.hop_status == 'NOT_APPLICABLE'
            batch._terminal_snapshot_witness(binding, binding.evidence)
    assert len(calls) == 1 and not calls[0][1].parent.exists()


@pytest.mark.parametrize('fault', ['substitution', 'omission', 'none', 'first-hop-extra'])
def test_transport_t2b_fix_native_selected_fault(native_client, tmp_path, monkeypatch, fault):
    _, calls = native_client
    cfg = tmp_path / 'config'
    cfg.write_text(_T2B_FIX_SOURCE + 'Host *\nConnectTimeout 10\n')
    original = batch._scope.bounded_command
    def result(*a, **kw):
        rc, out, err = original(*a, **kw)
        step = 2 if fault == 'first-hop-extra' else 1
        if len(calls) == step:
            # Real native result is the positive control before injection.
            assert calls[-1][2].get('proxyjump', ['none']) == [
                'none' if step == 2 else _T2B_FIX_GOOD]
            field = {'substitution': b'proxyjump other.example.invalid\n', 'omission': b'',
                     'none': b'proxyjump none\n', 'first-hop-extra': b'proxyjump other.example.invalid\n'}[fault]
            out = _t2b_fix_replace_jump(out, field)
        return rc, out, err
    monkeypatch.setattr(batch._scope, 'bounded_command', result)
    with pytest.raises(batch.Denied) as exc:
        with batch._proved_ssh(_t2b_fix_argv(cfg), batch._config(str(cfg))):
            pytest.fail('native selected-source disagreement reached witness')
    assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG'
    assert len(calls) == (2 if fault == 'first-hop-extra' else 1)
    assert all(not c[1].parent.exists() for c in calls)
    assert batch._FINAL_BINDING.get() is None


@pytest.mark.parametrize('fault', ['substitution', 'omission'])
def test_transport_t2b_fix_staged_selected_drift(native_client, tmp_path, monkeypatch, fault):
    _, calls = native_client
    cfg = tmp_path / 'config'; cfg.write_text(_T2B_FIX_SOURCE + 'Host *\nConnectTimeout 10\n')
    argv = _t2b_fix_argv(cfg)
    with batch._proved_ssh(argv, batch._config(str(cfg))) as binding:
        evidence, plan, proved = binding.evidence, binding._hop_plan, binding._proved
        batch._terminal_snapshot_witness(binding, evidence)
        assert len(calls) == 2
        original = batch._scope.bounded_command
        def result(*a, **kw):
            rc, out, err = original(*a, **kw)
            assert calls[-1][1] == Path(binding.snapshot)
            assert calls[-1][2]['proxyjump'] == [_T2B_FIX_GOOD]
            return rc, _t2b_fix_replace_jump(out, b'proxyjump other.example.invalid\n'
                                             if fault == 'substitution' else b''), err
        monkeypatch.setattr(batch._scope, 'bounded_command', result)
        with pytest.raises(batch.Denied) as exc:
            batch._effective_ssh_proof(binding, batch._config_closure(str(cfg)), ())
        assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG'
        assert len(calls) == 3 and binding.used and binding._hop_plan is plan
        assert binding._proved is proved and binding.evidence is evidence
        binding.snapshot.check()
    assert all(not c[1].parent.exists() for c in calls)


def test_transport_t2b_fix_late_source_extra_hop_zero_proof(native, monkeypatch):
    source, provider_calls, request, cfg, marker, _ = native
    cfg.write_text(cfg.read_text() + 'Host b.example.invalid\nProxyJump good.example.invalid\n'
                   'Host good.example.invalid\nProxyJump other.example.invalid\n')
    overrides = {B: {'ansible_ssh_common_args': ''}}
    monkeypatch.setattr(batch, '_effective_ssh', lambda *a: pytest.fail('proof before selected-source admission'))
    ctx = batch._Context(source(overrides=overrides), request())
    with pytest.raises(batch.Denied) as exc:
        ctx._preflight()
    assert exc.value.reason == 'UNSUPPORTED_SSH_EFFECTIVE_CONFIG'
    assert ctx._proofs == ctx._bound == {} and not marker.exists()
    assert provider_calls() == [['--list']]


def test_transport_t2b_fix_unproved_graph(tmp_path):
    cfg = tmp_path / 'config'; cfg.write_text(_T2B_FIX_SOURCE)
    graph = batch._proxy_source(batch._config_closure(str(cfg)))
    # Missing a validated occurrence cannot silently become proved-none.
    incomplete = graph._replace(files=())
    assert batch._selected_proxy_jump(incomplete, (), _T2B_FIX_DEST).status == 'UNPROVED'
    with pytest.raises(batch.Denied) as exc:
        batch._require_proxy_selection(incomplete, (), _T2B_FIX_DEST)
    assert exc.value.reason == 'SSH_CONFIG_UNVERIFIED'


def test_transport_t2b_fix_terminal_selection_binding(native_client, tmp_path):
    _, calls = native_client
    cfg = tmp_path / 'config'; cfg.write_text(_T2B_FIX_SOURCE + 'Host *\nConnectTimeout 10\n')
    with batch._proved_ssh(_t2b_fix_argv(cfg), batch._config(str(cfg))) as binding:
        proof, plan = binding.evidence, binding._hop_plan
        dest = proof[-1]._replace(selection=proof[-1].selection._replace(origin=('source', 0, (0,), 3)))
        # Even mutually consistent supplied evidence/consumer objects cannot
        # substitute a different source occurrence for the captured graph.
        with pytest.raises(batch.Denied) as exc:
            batch._check_hop_plan(binding, (*proof[:-1], dest), (*plan[:-1], plan[-1]._replace(projection=dest)))
        assert exc.value.reason == 'BATCH_GUARD_DENIED' and not binding.used
        batch._terminal_snapshot_witness(binding, proof)
        assert binding.used and len(calls) == 2
    assert all(not c[1].parent.exists() for c in calls)


@pytest.fixture
def transport_t2c_clock(monkeypatch,native_client,tmp_path,native):
    from types import SimpleNamespace
    # Initialize the existing native collection loader before importing the helper.
    _transport_t2a_fix_context(native)
    from ansible_collections.security.compliance_pqc_readiness.plugins.module_utils import pqc_bounded_execution as runner
    monkeypatch.setattr(batch,'_REMOTE_LATCH',None)
    monkeypatch.setattr(batch,'_REMOTE_POISONED',False)
    batch._prepare_remote_latch()
    cfg=tmp_path/'t2c-config'
    cfg.write_text(_T2B_FIX_SOURCE+'Host *\nConnectTimeout 10\n')
    with batch._proved_ssh(_t2b_fix_argv(cfg),batch._config(str(cfg))) as binding:
        batch._terminal_snapshot_witness(binding,binding.evidence)
        token=batch._FINAL_BINDING.set(binding)
        clock=[100.]
        with monkeypatch.context() as scoped:
            scoped.setattr(batch,'time',SimpleNamespace(monotonic=lambda:clock[0]))
            lease=batch._PlatformLease((A,B),300.)
            lease.reserve(A,250.)
            host=batch._TransportHost(binding,A,'t2c-task','t2c-run',250.,lease)
            assert len(host.plan)==2 and runner.COMMAND_SECONDS==30
            try:
                yield clock,lease,host,runner
            finally:
                batch._FINAL_BINDING.reset(token)


def test_transport_t2c_cumulative_clock(transport_t2c_clock):
    clock,lease,host,runner=transport_t2c_clock
    assert batch._SSH_SECONDS==15 and batch._COMMAND_SECONDS==30 and batch._WORKER_GRACE==2
    # Two hops share one fixed end, even when the driver rechecks between
    # hops. Guard and commands outside the connection phase are not charged.
    with host.operation(2,250.,'first') as op:
        assert op.remaining()==15
        clock[0]+=6
        assert op.remaining()==9
        clock[0]+=2
        op.receive(batch._TransportCompletion(op,True,True,runner.CommandResult('COMMAND_OK',0,b'',b'',True),None))
    assert host.ssh_left==7 and not lease.pending(A)
    clock[0]+=10  # guard outside establishment
    with host.operation(2,250.,'later-stage') as op:
        assert op.remaining()==7
        clock[0]+=6.5
        assert op.remaining()==.5
        op.receive(batch._TransportCompletion(op,True,True,runner.CommandResult('COMMAND_OK',0,b'',b'',True),None))
    assert host.ssh_left==.5
    # An exact boundary is not a timely receipt; unknown cleanup sticks.
    with pytest.raises(batch._Deadline):
        with host.operation(2,250.,'last-stage') as op:
            clock[0]+=.5
            op.receive(batch._TransportCompletion(op,True,True,runner.CommandResult('COMMAND_OK',0,b'',b'',True),None))
    assert lease.strict_pending(A) and batch._remote_poisoned()


def test_transport_t2c_earliest_peer_and_command_clock(transport_t2c_clock):
    from types import SimpleNamespace
    clock,lease,host,runner=transport_t2c_clock
    lease.reserve(B,130.)
    with pytest.raises(batch._Deadline):
        with host.operation(3,250.,'insufficient'):
            pytest.fail('31-second command reserve not available')
    assert not lease.pending(A) and not batch._remote_poisoned()
    lease.sync(SimpleNamespace(ledger=SimpleNamespace(stop=None),ends={A:250.,B:130.},grace={},confirmed={B}))
    with host.operation(3,250.,'command') as op:
        assert op.begin()==131. and op.remaining()==31
        clock[0]+=20
        lease.reserve(B,125.)
        assert op.remaining()==5
        lease.sync(SimpleNamespace(ledger=SimpleNamespace(stop=None),ends={A:250.,B:125.},grace={},confirmed={B}))
        assert op.remaining()==5  # peer exit cannot restore original 31
        clock[0]+=4
        result=runner.CommandResult('COMMAND_FAILED',7,b'',b'',True)
        assert op.receive(batch._TransportCompletion(op,True,True,result,None))[0] is result
    assert not lease.pending(A) and not batch._remote_poisoned() and host.ssh_left==15
    with pytest.raises(batch._Deadline):
        with host.operation(3,250.,'late') as op:
            end=op.begin()
            clock[0]=end
            op.receive(batch._TransportCompletion(op,True,True,result,None))
    assert lease.strict_pending(A) and batch._remote_poisoned()


# AC-TQ-R2: true normal Task/Action/SSH builder; only final I/O is substituted.
@pytest.mark.parametrize('mode', ['normal', 'rpm', 'ordinary', 'bad-result', 'unknown', 'timeout', 'cancel', 'sssd', 'late-unknown',
                                  'cancel-last', 'cancel-late', 'cancel-cleanup', 'cancel-final-cleanup'])
def test_native_transport_normal_task(native, monkeypatch, mode):
    from tools import batch_execution as native_batch, native_transport as nt
    source, calls, request, cfg, marker, _ = native
    common = {'ansible_python_interpreter': '/usr/bin/python3', 'ansible_pipelining': True}
    if mode == 'sssd':
        common['ansible_ssh_common_args'] = '-o ProxyCommand="/usr/bin/sss_ssh_knownhostsproxy -p %p %h" -o Ciphers=aes128-cbc'
    path = source(overrides={A: common, B: common})
    ctx = native_batch._NativePlatformContext(path, request())
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_platform_acquire as mod
    receipt = dict(format=1, stage='metadata', reason_code='COMMAND_OK', rc=0,
                   cleanup_confirmed=True, rpm_rc=None, payload=dict(facts_state='OK',
                   facts={key: None for key in mod.FACT_NAMES},
                   tools={k: [dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)
                              for _ in paths] for k, paths in mod.TOOL_PATHS.items()}))
    if mode in ('rpm', 'late-unknown', 'cancel-late'):
        receipt['payload']['facts'].update(distribution='OracleLinux', os_family='RedHat',
            distribution_version='9.9', distribution_major_version='9', architecture='x86_64')
        for k in ('rpm', 'timeout'):
            receipt['payload']['tools'][k] = [dict(state='OK', exists=True, isreg=True, islnk=False, executable=True)]
    mod.validate_receipt(receipt, 'metadata')
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    original = cfg.read_bytes()
    if mode == 'cancel-cleanup':
        stop_workers = native_batch._stop_workers
        def failed_cleanup(*args, **kwargs):
            assert stop_workers(*args, **kwargs)  # actual group removed first
            return False  # synthetic failure of local cleanup confirmation
        monkeypatch.setattr(native_batch, '_stop_workers', failed_cleanup)
    if mode == 'cancel-final-cleanup':
        # Preserve real subreaper setup/restoration; inject a failure report
        # and a real cancellation during the final controller cleanup.
        import signal
        from types import SimpleNamespace
        lib = nt.ctypes.CDLL(None, use_errno=True)
        changes = []
        def prctl(op, *args):
            rc = lib.prctl(op, *args)
            if op == 36:
                changes.append(op)
            if len(changes) == 2:
                assert rc == 0
                os.kill(os.getpid(), signal.SIGTERM)
                return -1
            return rc
        monkeypatch.setattr(nt, 'ctypes', SimpleNamespace(
            CDLL=lambda *a, **k: SimpleNamespace(prctl=prctl),
            c_int=nt.ctypes.c_int, byref=nt.ctypes.byref))
    if mode == 'timeout':
        # Shorten only the test horizon, not any product timing constant.
        monkeypatch.setattr(nt, 'STAGE_SECONDS', 3)

    def io(original, argv, in_data, *args, **kwargs):
        assert argv[0] == b'/usr/bin/ssh' and argv.count(b'-F') == 1
        assert b'ControlMaster=no' in argv and b'StrictHostKeyChecking=yes' in argv
        assert b'ConnectTimeout=15' in argv and b'ConnectionAttempts=1' in argv
        if mode == 'sssd':
            assert b'ProxyCommand=/usr/bin/sss_ssh_knownhostsproxy -p %p %h' in argv
            assert b'Ciphers=aes128-cbc' in argv
        else:
            assert b'ProxyJump=jump.example.invalid' in argv
        target = A if b'a-address.example.invalid' in argv else B
        assert b'User="dummy-group"' in argv if target == A else b'User="dummy-b"' in argv
        assert Path(os.fsdecode(argv[argv.index(b'-F')+1])).is_file()
        assert in_data and b'ANSIBALLZ' in in_data.upper()
        old = marker.read_text().splitlines() if marker.exists() else []
        stage = nt.STAGES[old.count(target)]
        with marker.open('a') as stream:
            stream.write(target + '\n')
        value = receipt if stage == 'metadata' else dict(format=1, stage=stage,
            reason_code='COMMAND_OK', rc=0, cleanup_confirmed=True, rpm_rc=1,
            payload=dict(state='ABSENT', reason='PACKAGE_ABSENT', rows=[]))
        if target == A:
            if mode == 'ordinary':
                value = dict(format=1, stage=stage, reason_code='COMMAND_FAILED', rc=7,
                             cleanup_confirmed=True, payload=None, rpm_rc=None)
            elif mode == 'unknown' or (mode == 'late-unknown' and stage == nt.STAGES[1]):
                value = dict(format=1, stage=stage, reason_code='REMOTE_CLEANUP_UNCONFIRMED', rc=None,
                             cleanup_confirmed=False, payload=None, rpm_rc=None)
            elif mode == 'bad-result':
                return 0, b'{"changed":true}', b''
            elif mode == 'timeout':
                # Local non-network child in the actual worker group.
                child = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(30)'])
                marker.with_suffix('.pid').write_text(str(child.pid))
                time.sleep(10)
        if ((mode in ('cancel', 'cancel-cleanup') and target == A)
                or (mode == 'cancel-last' and target == B)
                or (mode == 'cancel-late' and target == A and stage == nt.STAGES[1])):
            import signal
            os.kill(os.getppid(), signal.SIGTERM)
            time.sleep(10)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=value)).encode(), b''

    monkeypatch.setattr(nt, '_native_io', io)
    slots = []
    if mode == 'normal':
        original_init = nt._ResultSlot.__init__
        def observe_slot(slot, *args, **kwargs):
            original_init(slot, *args, **kwargs)
            assert kwargs['family'] == slot.family == ctx._core_api.family
            slots.append(slot)
        monkeypatch.setattr(nt._ResultSlot, '__init__', observe_slot)
    rc, result = native_batch._execute_native_platform(ctx)
    rows = result['hosts']
    if mode == 'normal':
        assert [s.name for s in slots] == [A, B]
        assert all(s.read() == receipt and s.length.value > 0 for s in slots)
    assert [r['target_id'] for r in rows] == [A, B]
    if mode in ('normal', 'rpm', 'sssd'):
        assert rc == 0, result
        assert result['run_state'] == 'COMPLETE'
        assert len(marker.read_text().splitlines()) == (6 if mode == 'rpm' else 2)
        if mode == 'rpm':
            assert all(set(r['snapshot']['rpms']) == set(nt.platform.PACKAGES) for r in rows)
    elif mode == 'ordinary':
        assert rc == 5 and rows[0]['host_state'] == 'ERROR' and rows[1]['host_state'] == 'COMPLETE'
        assert marker.read_text().splitlines() == [A, B]
    elif mode.startswith('cancel'):
        assert rc == 7 and result['reason_code'] == 'INTERRUPTED', result
        assert native_batch._remote_poisoned()
        assert result['run_state'] == ('PARTIAL' if mode in ('cancel-last', 'cancel-final-cleanup') else 'ERROR')
        if mode == 'cancel-final-cleanup':
            assert all(r['host_state'] == 'COMPLETE' and r['snapshot'] is not None for r in rows)
            assert marker.read_text().splitlines() == [A, B]
        elif mode == 'cancel-last':
            assert rows[0]['host_state'] == 'COMPLETE' and rows[0]['snapshot'] is not None
            assert rows[1]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
            assert marker.read_text().splitlines() == [A, B]
        else:
            assert rows[0]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
            assert rows[1]['host_state'] == 'NOT_ATTEMPTED' and rows[1]['reason_code'] == 'INTERRUPTED'
            assert marker.read_text().splitlines() == ([A, A] if mode == 'cancel-late' else [A])
            if mode == 'cancel-late':
                assert rows[0]['snapshot']['facts']['distribution'] == 'OracleLinux'
    else:
        assert rc == 6 and rows[0]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED', result
        assert rows[1]['host_state'] == 'NOT_ATTEMPTED'
        assert marker.read_text().splitlines() == ([A, A] if mode == 'late-unknown' else [A])
        if mode == 'late-unknown':
            assert rows[0]['snapshot']['facts']['distribution'] == 'OracleLinux'
        if mode == 'timeout':
            with pytest.raises(ProcessLookupError):
                os.kill(int(marker.with_suffix('.pid').read_text()), 0)
        assert native_batch._remote_poisoned()
    assert calls() == [['--list']]
    assert cfg.read_bytes() == original
    with pytest.raises(native_batch.Denied):
        native_batch._execute_native_platform(ctx)


@pytest.mark.parametrize('override', [
    {'ansible_connection': 'local'}, {'ansible_become': True},
    {'ansible_host_key_checking': False}, {'ansible_ssh_executable': '/tmp/not-ssh'},
    {'ansible_ssh_args': '-o StrictHostKeyChecking=no'},
    {'ansible_python_interpreter': '/bin/sh -c id'}, {'ansible_ssh_private_key': 'synthetic-denied'},
    {'ansible_remote_tmp': '/tmp/../other'}, {'ansible_shell_allow_world_readable_temp': True},
])
def test_native_transport_batch_preflight_denies(native, monkeypatch, override):
    from tools import batch_execution as native_batch, native_transport as nt
    source, calls, request, _, marker, _ = native
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    with pytest.raises(native_batch.Denied):
        ctx = native_batch._NativePlatformContext(source(overrides={B: override}), request())
        native_batch._execute_native_platform(ctx)
    assert not marker.exists() and calls() == [['--list']]


@pytest.mark.parametrize('fault', ['none', 'bad-path', 'cleanup-failed'])
def test_native_transport_normal_transfer(native, monkeypatch, fault):
    """Normal Action with pipelining off actually invokes native SFTP builder."""
    from tools import batch_execution as native_batch, native_transport as nt
    import re
    source, calls, request, cfg, marker, _ = native
    common = {'ansible_python_interpreter': '/usr/bin/python3', 'ansible_pipelining': False,
              'ansible_remote_tmp': '/tmp/pqc-test-native', 'ansible_ssh_transfer_method': 'sftp'}
    ctx = native_batch._NativePlatformContext(source(overrides={A: common, B: common}), request())
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_platform_acquire as mod
    receipt = dict(format=1, stage='metadata', reason_code='COMMAND_OK', rc=0,
                   cleanup_confirmed=True, rpm_rc=None, payload=dict(facts_state='OK',
                   facts={key: None for key in mod.FACT_NAMES},
                   tools={k: [dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)
                              for _ in paths] for k, paths in mod.TOOL_PATHS.items()}))
    frame = json.dumps(dict(changed=False, invocation={'module_args': {'stage': 'metadata'}}, receipt=receipt)).encode()
    def io(original, argv, in_data, *args, **kwargs):
        assert b'StrictHostKeyChecking=yes' in argv and b'ControlMaster=no' in argv
        assert b'ProxyJump=jump.example.invalid' in argv
        assert argv.count(b'-F') == 1
        if argv[0] == b'/usr/bin/sftp':
            assert in_data.startswith(b'put ')
            with marker.open('a') as f:
                f.write('transfer\n')
            return 0, b'', b''
        assert argv[0] == b'/usr/bin/ssh'
        command = os.fsdecode(argv[-1])
        with marker.open('a') as f:
            f.write('command\n')
        if 'mkdir' in command:
            name = re.search(r'ansible-tmp-[0-9.]+-[0-9]+-[0-9]+', command).group()
            target = '/tmp/unowned' if fault == 'bad-path' else '/tmp/pqc-test-native/' + name
            return 0, (name + '=' + target + '\n').encode(), b''
        if fault == 'cleanup-failed' and 'rm -f' in command:
            return 1, b'', b''
        if 'AnsiballZ_pqc_platform_acquire.py' in command and '/usr/bin/python3' in command:
            return 0, frame, b''
        return 0, b'', b''
    monkeypatch.setattr(nt, '_native_io', io)
    rc, result = native_batch._execute_native_platform(ctx)
    count = marker.read_text().splitlines().count('transfer')
    if fault == 'none':
        assert rc == 0, result
        assert count == 2
    else:
        assert rc == 6 and result['hosts'][0]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED', result
        assert result['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
        assert count == (0 if fault == 'bad-path' else 1)
    assert calls() == [['--list']]


@pytest.mark.parametrize('mode', ['auto', 'auto_silent', 'auto_legacy', 'auto_legacy_silent',
                                  'default', 'empty-discovery', 'explicit-env', 'inventory-over-env', 'cached',
                                  'invalid-result', 'foreign-python',
                                  'drift-worker', 'drift-after-discovery'])
def test_native_transport_interpreter_consumed(native, monkeypatch, mode):
    """Actual Task/Action/WorkerProcess, native discovery and module packing.

    Only the final SSH I/O is synthetic; no alternate interpreter is executed.
    """
    from tools import batch_execution as native_batch, native_transport as nt
    from ansible import constants as ac
    source, calls, request, cfg, marker, _ = native
    common = {'ansible_pipelining': True}
    if mode != 'default':
        common['ansible_interpreter_python_fallback'] = ['/opt/pqc/bin/python3.12', 'python3.11']
    if mode not in ('default', 'explicit-env'):
        common['ansible_python_interpreter'] = mode if mode in nt._AUTO_INTERPRETERS else 'auto'
    chosen = '/usr/bin/python3' if mode in ('default', 'empty-discovery') else '/opt/pqc/bin/python3.12'
    if mode == 'auto_silent':
        chosen = '/opt/other/bin/python3.11'  # native resolution of a bare name
    if mode == 'explicit-env':
        monkeypatch.setenv('ANSIBLE_PYTHON_INTERPRETER', chosen)
    elif mode == 'inventory-over-env':
        common['ansible_python_interpreter'] = chosen
        monkeypatch.setenv('ANSIBLE_PYTHON_INTERPRETER', '/bin/sh')
    else:
        monkeypatch.delenv('ANSIBLE_PYTHON_INTERPRETER', raising=False)
    ctx = native_batch._NativePlatformContext(source(overrides={A: common, B: common}), request())
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_platform_acquire as mod
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    if mode == 'cached':
        for name in (A, B):
            ctx._variables.set_host_facts(name, {'discovered_interpreter_python': chosen})
    parent = os.getpid()
    if mode in ('drift-worker', 'drift-after-discovery'):
        resolve = ac.config.get_config_value
        def drift(key, *args, **kwargs):
            if (key == 'INTERPRETER_PYTHON_FALLBACK' and os.getpid() != parent
                    and (mode == 'drift-worker' or marker.exists())):
                return ['python3.10']  # legal but not the preflight value
            return resolve(key, *args, **kwargs)
        monkeypatch.setattr(ac.config, 'get_config_value', drift)
    receipt = dict(format=1, stage='metadata', reason_code='COMMAND_OK', rc=0,
                   cleanup_confirmed=True, rpm_rc=None, payload=dict(facts_state='OK',
                   facts={key: None for key in mod.FACT_NAMES},
                   tools={k: [dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)
                              for _ in paths] for k, paths in mod.TOOL_PATHS.items()}))
    def io(original, argv, in_data, *args, **kwargs):
        assert argv[0] == b'/usr/bin/ssh' and b'StrictHostKeyChecking=yes' in argv
        assert b'ControlMaster=no' in argv and b'ConnectTimeout=15' in argv
        target = A if b'a-address.example.invalid' in argv else B
        command = os.fsdecode(argv[-1])
        if 'echo FOUND' in command:
            assert not in_data and 'command -v' in command
            if mode != 'default':
                assert '/opt/pqc/bin/python3.12' in command and 'python3.11' in command
            with marker.open('a') as f:
                f.write(target + ':discover\n')
            path = {'empty-discovery': '', 'invalid-result': '/opt/pqc/bin/python3.12; :',
                    'foreign-python': '/opt/unselected/bin/python3.10'}.get(mode, chosen)
            return 0, ('FOUND\n' + path + '\nENDFOUND\n').encode(), b''
        assert in_data and b'ANSIBALLZ' in in_data.upper()
        assert chosen in command
        with marker.open('a') as f:
            f.write(target + ':collector\n')
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': 'metadata'}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    rc, result = native_batch._execute_native_platform(ctx)
    seen = marker.read_text().splitlines() if marker.exists() else []
    assert calls() == [['--list']]
    if mode == 'drift-worker':
        assert rc == 6 and result['hosts'][0]['reason_code'] == 'GUARD_REJECTED', result
        assert seen == [] and result['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
    elif mode in ('invalid-result', 'foreign-python', 'drift-after-discovery'):
        assert rc == 6 and result['hosts'][0]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED', result
        assert seen == [A + ':discover'] and result['hosts'][1]['host_state'] == 'NOT_ATTEMPTED'
        assert native_batch._remote_poisoned()
    else:
        assert rc == 0 and result['run_state'] == 'COMPLETE', result
        expected = [A + ':collector', B + ':collector'] if mode in ('cached', 'explicit-env', 'inventory-over-env') else [
            A + ':discover', A + ':collector', B + ':discover', B + ':collector']
        assert seen == expected
        assert not native_batch._remote_poisoned()


@pytest.mark.parametrize('fallback', [['python3; :'], ['/bin/sh'], ['{{ unresolved }}'],
                                      ['/opt/../bin/python3'], [7], 'python3', {}, [], ['python3'] * 65])
def test_native_transport_interpreter_later_host_fallback_denied(native, monkeypatch, fallback):
    from tools import batch_execution as native_batch, native_transport as nt
    source, calls, request, _, marker, _ = native
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    ctx = native_batch._NativePlatformContext(source(overrides={A: {'ansible_python_interpreter': '/usr/bin/python3'},
        B: {'ansible_interpreter_python_fallback': fallback}}), request())
    with pytest.raises(native_batch.Denied) as denied:
        native_batch._execute_native_platform(ctx)
    assert denied.value.reason == 'CONNECTION_POLICY_DENIED'
    assert not marker.exists() and calls() == [['--list']]


@pytest.mark.parametrize('fault', ['env', 'cached', 'cached-type'])
def test_native_transport_interpreter_effective_preflight_denied(native, monkeypatch, fault):
    from tools import batch_execution as native_batch, native_transport as nt
    source, calls, request, _, marker, _ = native
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    if fault == 'env':
        monkeypatch.setenv('ANSIBLE_PYTHON_INTERPRETER', '/bin/sh')
    ctx = native_batch._NativePlatformContext(source(overrides={A: {'ansible_python_interpreter': '/usr/bin/python3'}}), request())
    if fault != 'env':
        ctx._variables.set_host_facts(B, {'discovered_interpreter_python': '/bin/sh' if fault == 'cached' else 7})
    with pytest.raises(native_batch.Denied) as denied:
        native_batch._execute_native_platform(ctx)
    assert denied.value.reason == 'CONNECTION_POLICY_DENIED'
    assert not marker.exists() and calls() == [['--list']]


# A1 uses the real native Task/normal Action/Worker/SSH builder. Only the final
# I/O boundary returns bounded synthetic receipts; no remote module is run.
def _a1_flags(*enabled):
    return {flag: flag in enabled for flag in batch._scope.FLAGS}


def _a1_packaged(in_data, nt, *, a2=False):
    import ast
    import base64
    import io
    import zipfile
    # Inspect the actual 2.19 AnsiballZ wrapper, without executing it.
    tree = ast.parse(in_data.decode('utf-8'))
    call = tree.body[-1].body[0].value
    assert isinstance(call, ast.Call) and call.func.id == '_ansiballz_main'
    fields = {k.arg: k.value for k in call.keywords}
    fqcn = ast.literal_eval(fields['ansible_module'])
    descriptors = (nt._PLATFORM, nt._OPENSSL, nt._POLICY, nt._SSH, nt._CERT) if a2 else (nt._PLATFORM, nt._OPENSSL)
    desc = next(d for d in descriptors if d.module == fqcn)
    params = json.loads(ast.literal_eval(fields['params']))['ANSIBLE_MODULE_ARGS']
    stage = params['stage']
    assert stage in desc.stages and params['_ansible_module_name'] == fqcn
    assert {k for k in params if not k.startswith('_ansible_')} == {'stage'}
    raw = base64.b64decode(ast.literal_eval(fields['zip_data']), validate=True)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for path in (desc.path, desc.helper):
            name = path.relative_to(ROOT).as_posix()
            assert archive.read(name) == path.read_bytes()
    return desc.producer, stage


def _a1_receipt(nt, producer, stage, *, gap=None, failure=None):
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_platform_acquire as pm
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_openssl_acquire as om
    common = dict(format=1, stage=stage, reason_code='COMMAND_OK', rc=0,
                  cleanup_confirmed=True, payload=None)
    if producer == nt.bridge.PLATFORM:
        common['rpm_rc'] = None
        if stage == 'metadata':
            facts = dict(distribution='OracleLinux', os_family='RedHat', distribution_version='9.9',
                         distribution_major_version='9', architecture='x86_64')
            if gap == 'unknown':
                facts = {k: None for k in facts}
            elif gap == 'outside':
                facts.update(distribution='Debian', os_family='Debian', distribution_version='12',
                             distribution_major_version='12')
            common['payload'] = dict(facts_state='OK', facts=facts,
                tools={k: [dict(state='OK', exists=True, isreg=True, islnk=False, executable=True)
                           for _ in paths] for k, paths in pm.TOOL_PATHS.items()})
        else:
            common.update(rpm_rc=1, payload=dict(state='ABSENT', reason='PACKAGE_ABSENT', rows=[]))
        validator = pm.validate_receipt
    else:
        rows = {'rpm-openssl': [['openssl', '3.5.1', '1.el9', 'x86_64']],
                'rpm-openssl-libs': [['openssl-libs', '3.5.1', '1.el9', 'x86_64']],
                'version': [['3.5.1', '3.5.1']], 'providers': [['default', '3.5.1', 'active']],
                'kem': [['ML-KEM-768', ['ML-KEM-768']]],
                'signature': [['ML-DSA-65', ['ML-DSA-65']]],
                'tls-groups': [[None, ['X25519MLKEM768']]]}
        common['payload'] = dict(state='COLLECTED', reason='OK', rc=0, rows=rows[stage])
        validator = om.validate_receipt
    if failure == 'ordinary':
        common.update(reason_code='COMMAND_FAILED', rc=7, payload=None)
        if producer == nt.bridge.PLATFORM:
            common['rpm_rc'] = None
    elif failure == 'unknown-cleanup':
        common.update(reason_code='REMOTE_CLEANUP_UNCONFIRMED', rc=None,
                      cleanup_confirmed=False, payload=None)
        if producer == nt.bridge.PLATFORM:
            common['rpm_rc'] = None
    validator(common, stage)
    return common


@pytest.mark.parametrize('mode', ['packages', 'openssl', 'both', 'disabled', 'mixed',
                                  'unknown', 'outside', 'ordinary-platform', 'ordinary-rpm',
                                  'ordinary-openssl', 'unknown-cleanup', 'inner-cleanup', 'bad-result',
                                  'source-drift', 'cancel', 'missing-platform', 'missing-openssl',
                                  'missing-openssl-cancel'])
def test_native_transport_a1_tasks(native, monkeypatch, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import signal
    source, calls, request, cfg, marker, _ = native
    enabled = {'packages': (br.PACKAGES,), 'openssl': (br.SSL,), 'disabled': ()}.get(mode, (br.PACKAGES, br.SSL))
    settings = _a1_flags(*enabled)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    a = dict(common, **(_a1_flags() if mode == 'mixed' else settings))
    b = dict(common, **settings)
    path = source(overrides={A: a, B: b})
    ctx = nb._NativeCollectorContext(path, request())
    assert ctx._decisions[A]['requested_flags'] == {k: v for k, v in a.items() if k in br.FLAGS}
    assert ctx._decisions[B]['requested_flags'] == settings
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(nb, key, value)
    original = cfg.read_bytes()
    ends = {}
    missing = ((br.PLATFORM, 'metadata') if mode == 'missing-platform' else
               (br.OPENSSL, 'providers') if mode.startswith('missing-openssl') else None)
    captured, rejected = [], []
    callback_marker = marker.with_suffix('.callback')
    if missing:
        # Observe the parent-owned shared slot and alter ONLY the fields of
        # the actual 2.19 WorkerProcess callback, after valid native I/O.
        original_init = nt._ResultSlot.__init__
        original_send = nt._ResultSlot.send_task_result

        def capture(slot, *args, **kwargs):
            original_init(slot, *args, **kwargs)
            if slot.name == A and (slot.producer, slot.stage) == missing:
                captured.append(slot)

        def send(slot, *args, **kwargs):
            if slot.name != A or (slot.producer, slot.stage) != missing:
                return original_send(slot, *args, **kwargs)
            assert len(args) == 1 and not kwargs
            raw = args[0]
            wire = raw.as_wire_task_result()
            assert slot.started.value == slot.packaged.value == 1
            assert wire.host_name == A and wire.task_uuid == slot.task_id
            assert type(wire.task_fields) is dict and wire.task_fields['action'] == slot.module
            assert nt._checked_receipt(wire.return_data, slot.stage, slot.producer) == _a1_receipt(
                nt, slot.producer, slot.stage)
            fields = dict(wire.task_fields)
            del fields['action']
            altered = type(raw)(host=raw.host, task=raw.task,
                                return_data=wire.return_data, task_fields=fields)
            check = altered.as_wire_task_result()
            assert (check.host_name, check.task_uuid, check.return_data) == (
                wire.host_name, wire.task_uuid, wire.return_data)
            assert check.task_fields == fields and 'action' not in check.task_fields
            callback_marker.write_text('missing-action')
            return original_send(slot, altered)

        monkeypatch.setattr(nt._ResultSlot, '__init__', capture)
        monkeypatch.setattr(nt._ResultSlot, 'send_task_result', send)
    original_stage = nt._stage
    def stage_call(c, run, target, stage, expected, identity, end, cancelled, **kw):
        producer = kw['producer']
        key = (target, producer)
        if key in ends:
            assert ends[key] == end
        else:
            bound = nb._platform_budget() if producer == br.PLATFORM else nb._native_a1_openssl_budget(br._native_a1_plan(settings))
            assert end <= time.monotonic() + bound
        ends[key] = end
        out = original_stage(c, run, target, stage, expected, identity, end, cancelled, **kw)
        if target == A and (producer, stage) == missing:
            assert len(captured) == 1 and captured[0].length.value == -1
            assert captured[0].started.value == captured[0].packaged.value == 1
            assert out == ('REMOTE_CLEANUP_UNCONFIRMED', None, None)
            with pytest.raises(nb.Denied):
                captured[0].read()
            assert nb._remote_poisoned() and callback_marker.read_text() == 'missing-action'
            rejected.append((producer, stage))
            if mode == 'missing-openssl-cancel':
                # Real cancellation while the rejected stage is being delivered
                # to the collector, not a fabricated terminal result or race
                # that could kill the worker before callback validation.
                os.kill(os.getpid(), signal.SIGTERM)
                assert cancelled()
        return out
    monkeypatch.setattr(nt, '_stage', stage_call)
    if mode == 'source-drift':
        identity = nt._file_identity
        def drift(path):
            value = identity(path)
            if path == nt._OPENSSL.path and marker.exists():
                return value[0], b'\x00' * 32
            return value
        monkeypatch.setattr(nt, '_file_identity', drift)

    def io(original_run, argv, in_data, *args, **kwargs):
        assert argv[0] == b'/usr/bin/ssh' and b'StrictHostKeyChecking=yes' in argv
        assert b'ControlMaster=no' in argv and b'ConnectTimeout=15' in argv
        assert b'ConnectionAttempts=1' in argv and b'ProxyJump=jump.example.invalid' in argv
        assert argv.count(b'-F') == 1 and Path(os.fsdecode(argv[argv.index(b'-F')+1])).is_file()
        target = A if b'a-address.example.invalid' in argv else B
        producer, stage = _a1_packaged(in_data, nt)
        with marker.open('a') as stream:
            stream.write(json.dumps([target, producer, stage]) + '\n')
        fail = None
        if target == A:
            if ((mode == 'ordinary-platform' and stage == 'metadata') or
                    (mode == 'ordinary-rpm' and stage == nt.STAGES[1]) or
                    (mode == 'ordinary-openssl' and stage == 'version')):
                fail = 'ordinary'
            elif mode == 'unknown-cleanup' and stage == 'version':
                fail = 'unknown-cleanup'
            elif mode == 'bad-result' and stage == 'version':
                return 0, b'{"changed":true}', b''
            elif mode == 'cancel' and stage == 'version':
                os.kill(os.getppid(), signal.SIGTERM)
                time.sleep(10)
        receipt = _a1_receipt(nt, producer, stage,
                              gap=mode if target == A and mode in ('unknown', 'outside') else None,
                              failure=fail)
        if mode == 'inner-cleanup' and target == A and stage == 'version':
            receipt['payload'] = dict(state='ERROR', reason='EXECUTION_ERROR', rc=None, rows=[])
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    rc, result = nb._execute_native_collectors(ctx)
    rows = result['hosts']
    trace = [json.loads(x) for x in marker.read_text().splitlines()] if marker.exists() else []
    assert [r['target_id'] for r in rows] == [A, B]
    assert calls() == [['--list']] and cfg.read_bytes() == original
    for row in rows:
        assert all(type(p) is nt._NativeStageReceipt and p.run_id == result['run_id']
                   and p.target_id == row['target_id'] and p.module == nt._descriptor(p.producer_id).module
                   and p.receipt['stage'] == p.stage and p.receipt['cleanup_confirmed'] is True
                   for p in row['native_receipts'])
    task_ids = [p.task_uuid for row in rows for p in row['native_receipts']]
    assert len(task_ids) == len(set(task_ids))
    full = [[name, p, stage] for name in (A, B)
            for p, stages in br._native_a1_plan(settings) for stage in stages]
    if mode == 'disabled':
        assert rc == 6 and result['reason_code'] == 'NO_EXECUTABLE_COLLECTORS' and not trace
        assert all(not r['attempted'] and not r['records'] and not r['native_receipts'] for r in rows)
    elif mode in ('packages', 'openssl', 'both'):
        assert rc == 0, result
        assert trace == full and all(r['host_state'] == 'COMPLETE' for r in rows)
    elif mode == 'mixed':
        assert rc == 5 and not rows[0]['attempted'] and rows[1]['host_state'] == 'COMPLETE'
        assert trace == [x for x in full if x[0] == B]
    elif mode in ('unknown', 'outside'):
        assert trace == [[A, br.PLATFORM, 'metadata']] + [x for x in full if x[0] == B]
        assert rows[0]['records'][1]['reason_code'] == 'PLATFORM_GAP'
        assert rows[0]['records'][1]['snapshot']['platform_status'] == ('UNKNOWN' if mode == 'unknown' else 'OUT_OF_SCOPE')
        assert rc == (5 if mode == 'unknown' else 0)
    elif mode == 'ordinary-platform':
        assert rc == 5 and rows[0]['host_state'] == 'ERROR' and rows[1]['host_state'] == 'COMPLETE'
        assert trace == [[A, br.PLATFORM, 'metadata']] + [x for x in full if x[0] == B]
    elif mode in ('ordinary-rpm', 'ordinary-openssl'):
        assert rc == 5 and rows[0]['host_state'] == 'PARTIAL' and rows[1]['host_state'] == 'COMPLETE'
        assert trace == full
    elif mode == 'source-drift':
        assert rc == 6 and trace == [[A, br.PLATFORM, 'metadata']]
        assert rows[1]['host_state'] == 'NOT_ATTEMPTED'
    elif missing:
        interrupted = mode == 'missing-openssl-cancel'
        stop = 'INTERRUPTED' if interrupted else 'REMOTE_CLEANUP_UNCONFIRMED'
        assert rc == (7 if interrupted else 6) and result['reason_code'] == stop
        assert result['run_state'] == 'ERROR' and nb._remote_poisoned()
        assert rejected == [missing]
        boundary = full.index([A, *missing])
        assert trace == full[:boundary + 1]
        assert rows[0]['attempted'] and rows[0]['host_state'] == 'ERROR'
        assert rows[0]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert [(p.target_id, p.producer_id, p.stage) for p in rows[0]['native_receipts']] == [
            tuple(x) for x in full[:boundary]]
        assert all(p.receipt == _a1_receipt(nt, p.producer_id, p.stage)
                   for p in rows[0]['native_receipts'])
        assert not rows[1]['attempted'] and rows[1]['host_state'] == 'NOT_ATTEMPTED'
        assert rows[1]['reason_code'] == stop and rows[1]['snapshot'] is None
        assert not rows[1]['records'] and not rows[1]['native_receipts']
        if missing[0] == br.PLATFORM:
            assert rows[0]['snapshot'] is None
            assert [r['producer_id'] for r in rows[0]['records']] == [br.PLATFORM]
        else:
            assert [r['producer_id'] for r in rows[0]['records']] == [br.PLATFORM, br.OPENSSL]
            assert rows[0]['records'][0]['reason_code'] == 'COMMAND_OK'
            assert rows[0]['records'][0]['snapshot'] == rows[0]['snapshot']
            assert rows[0]['snapshot']['facts']['distribution'] == 'OracleLinux'
        failure = rows[0]['records'][-1]
        assert failure['producer_id'] == missing[0] and failure['snapshot'] is None
        assert failure['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert failure['cleanup_confirmed'] is False
        # A new context must have a valid independent inventory snapshot.
        # The original synthetic provider intentionally drifts on a second
        # --list; give its identical inventory a separate call history.
        fresh_path = Path(path).with_name('fresh-provider')
        fresh_trace = Path(path).with_name('fresh-trace')
        old_trace = repr(str(Path(path).with_name('trace')))
        script = Path(path).read_text()
        assert script.count(old_trace) == 1
        fresh_path.write_text(script.replace(old_trace, repr(str(fresh_trace))))
        fresh_path.chmod(0o700)
        fresh = nb._NativeCollectorContext(str(fresh_path), request())
        assert fresh._targets == ctx._targets and fresh._decisions == ctx._decisions
        assert not fresh._batch_used
        assert [json.loads(x) for x in fresh_trace.read_text().splitlines()] == [['--list']]
        assert calls() == [['--list']]
        # A new context cannot clear the inherited remote cleanup latch.
        with pytest.raises(nb.Denied) as fresh_denied:
            nb._execute_native_collectors(fresh)
        assert fresh_denied.value.reason == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert nb._remote_poisoned() and len(captured) == 1 and rejected == [missing]
        assert [json.loads(x) for x in marker.read_text().splitlines()] == trace
    else:
        assert rc == (7 if mode == 'cancel' else 6), result
        assert rows[1]['host_state'] == 'NOT_ATTEMPTED' and nb._remote_poisoned()
        assert rows[0]['records'][0]['producer_id'] == br.PLATFORM
        assert rows[0]['records'][0]['snapshot'] == rows[0]['snapshot']
        assert trace[-1] == [A, br.OPENSSL, 'version']
        if mode == 'inner-cleanup':
            assert rows[0]['records'][1]['snapshot'] is None
            assert rows[0]['records'][1]['cleanup_confirmed'] is False
    for row in rows:
        if row['host_state'] == 'COMPLETE':
            assert [r['producer_id'] for r in row['records']] == [br.PLATFORM, br.OPENSSL]
            ssl = row['records'][1]['snapshot']
            br.openssl_runtime.validate_snapshot(ssl)
            if ssl['platform_status'] == 'UNVERIFIED':
                for stage, value in ssl['slots'].items():
                    assert (value['state'] == 'NOT_SCANNED') == (stage not in br._native_a1_plan(settings)[1][1])
    with pytest.raises(nb.Denied):
        nb._execute_native_collectors(ctx)
    assert 'NATIVE_COLLECTOR' not in repr(result) and 'NATIVE_SCAN' not in repr(result)


@pytest.mark.parametrize('fault', ['policy', 'ssh', 'cert', 'nginx', 'tls', 'bad-flag', 'bad-interpreter',
                                  'wrong-module'])
def test_native_transport_a1_full_preflight(native, monkeypatch, fault):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    source, calls, request, cfg, marker, _ = native
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **_a1_flags(br.SSL))
    later = dict(common)
    if fault in ('policy', 'ssh', 'cert', 'nginx', 'tls'):
        later[dict(policy=br.POLICY_FLAG, ssh=br.SSHD, cert=br.CERT_FLAG, nginx=br.NGINX, tls=br.TLS)[fault]] = True
    elif fault == 'bad-flag':
        later[br.SSL] = 'invalid'
    elif fault == 'bad-interpreter':
        later['ansible_python_interpreter'] = '/bin/sh -c id'
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(nb, key, value)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    with pytest.raises(nb.Denied):
        ctx = nb._NativeCollectorContext(source(overrides={A: common, B: later}), request())
        if fault == 'wrong-module':
            from ansible.plugins import loader
            from types import SimpleNamespace
            original = loader.module_loader.find_plugin_with_context
            def wrong(name, *a, **k):
                if name == nt._OPENSSL.module:
                    return SimpleNamespace(resolved=True, plugin_resolved_path=str(nt._PLATFORM.path), action_plugin=None)
                return original(name, *a, **k)
            monkeypatch.setattr(loader.module_loader, 'find_plugin_with_context', wrong)
        nb._execute_native_collectors(ctx)
    assert not marker.exists() and calls() == [['--list']]


@pytest.mark.parametrize('fault', ['none', 'foreign-host', 'foreign-task', 'wrong-stage', 'wrong-module',
                                  'wrong-producer', 'foreign-run', 'wrong-receipt', 'not-packaged',
                                  'never-started', 'denied', 'duplicate', 'wrong-frame-module',
                                  'wrong-frame-host', 'wrong-frame-task', 'wrong-frame-stage', 'bad-frame'])
def test_native_transport_a1_result_binding(monkeypatch, fault):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from ansible.plugins.loader import init_plugin_loader
    from ansible.utils.collection_loader import AnsibleCollectionConfig
    if AnsibleCollectionConfig.collection_finder is None:
        init_plugin_loader()
    monkeypatch.setattr(nb, '_REMOTE_LATCH', None)
    monkeypatch.setattr(nb, '_REMOTE_POISONED', False)
    slot = nt._ResultSlot('a1-run', A, 'task-1', 'version', br.OPENSSL, family='classic')
    slot.started.value = int(fault != 'never-started')
    slot.packaged.value = int(fault != 'not-packaged')
    slot.denied.value = int(fault == 'denied')
    receipt = _a1_receipt(nt, br.OPENSSL, 'version')
    if fault == 'wrong-receipt':
        receipt = _a1_receipt(nt, br.PLATFORM, 'metadata')
    data = dict(changed=False, receipt=receipt,
                invocation={'module_args': {'stage': 'providers' if fault == 'wrong-stage' else 'version'}})
    slot.send_task_result(B if fault == 'foreign-host' else A,
                          'task-2' if fault == 'foreign-task' else 'task-1', data,
                          task_fields={'action': nt.MODULE if fault == 'wrong-module' else nt._OPENSSL.module})
    tamper = {'wrong-producer': ('producer_id', br.PLATFORM), 'foreign-run': ('run_id', 'other-run'),
              'wrong-frame-module': ('module', nt.MODULE), 'wrong-frame-host': ('target_id', B),
              'wrong-frame-task': ('task_uuid', 'task-2'), 'wrong-frame-stage': ('stage', 'providers'),
              'bad-frame': ('unexpected', True)}
    if fault in tamper:
        # Prove the callback was accepted before changing the shared frame.
        # _stage owns the sticky cleanup transition if a joined read fails.
        assert slot.read() == receipt and not nb._remote_poisoned()
        frame = json.loads(bytes(slot.data[:slot.length.value]))
        key, value = tamper[fault]
        frame[key] = value
        raw = json.dumps(frame).encode('ascii')
        slot.data[:len(raw)] = raw
        slot.length.value = len(raw)
    if fault == 'duplicate':
        assert slot.read() == receipt and not nb._remote_poisoned()
        slot.send_task_result(A, 'task-1', data, task_fields={'action': nt._OPENSSL.module})
    if fault == 'none':
        assert slot.read() == receipt and not nb._remote_poisoned()
    else:
        with pytest.raises(nb.Denied):
            slot.read()
        if fault not in tamper:
            assert slot.length.value == -1
            assert nb._remote_poisoned() == (fault != 'never-started')


def _a1_callback_slot(monkeypatch, producer, *, family, ordinary=False):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from ansible.plugins.loader import init_plugin_loader
    from ansible.utils.collection_loader import AnsibleCollectionConfig
    if AnsibleCollectionConfig.collection_finder is None:
        init_plugin_loader()
    monkeypatch.setattr(nb, '_REMOTE_LATCH', None)
    monkeypatch.setattr(nb, '_REMOTE_POISONED', False)
    selected = br.PLATFORM if producer == 'platform' else br.OPENSSL
    stage = 'metadata' if producer == 'platform' else 'version'
    slot = nt._ResultSlot('a1-run', A, 'task-1', stage, selected, family=family)
    slot.started.value = slot.packaged.value = 1
    receipt = _a1_receipt(nt, selected, stage, failure='ordinary' if ordinary else None)
    data = dict(changed=False, receipt=receipt, invocation={'module_args': {'stage': stage}})
    return nb, nt, slot, data


def _a1_wire(slot, data, fields):
    # Direct slot tests model the 2.19 wire API, not a second runtime run.
    from types import SimpleNamespace
    from ansible.executor.task_result import _WireTaskResult
    return SimpleNamespace(as_wire_task_result=lambda: _WireTaskResult(
        host_name=slot.name, task_uuid=slot.task_id, return_data=data, task_fields=fields))


@pytest.mark.parametrize('producer', ['platform', 'openssl'])
@pytest.mark.parametrize('api', ['legacy-positional', 'legacy-keyword', 'wire'])
@pytest.mark.parametrize('fault', ['success', 'ordinary', 'missing-action', 'wrong-action',
                                  'none-action', 'int-action', 'empty-action', 'non-dict-fields',
                                  'dict-subclass', 'none-fields'])
def test_native_transport_a1_result_binding_callback_fields(monkeypatch, producer, api, fault):
    nb, nt, slot, data = _a1_callback_slot(monkeypatch, producer,
        family='tagged' if api == 'wire' else 'classic', ordinary=fault == 'ordinary')
    fields = {'action': slot.module}
    if fault == 'missing-action':
        fields = {'resolved_action': slot.module}
    elif fault == 'wrong-action':
        fields['action'] = nt._OPENSSL.module if producer == 'platform' else nt.MODULE
    elif fault in ('none-action', 'int-action', 'empty-action'):
        fields['action'] = {'none-action': None, 'int-action': 7, 'empty-action': ''}[fault]
    elif fault == 'non-dict-fields':
        from types import MappingProxyType
        fields = MappingProxyType(fields)
    elif fault == 'dict-subclass':
        fields = type('Fields', (dict,), {})(fields)
    elif fault == 'none-fields':
        fields = None
    # The legacy signatures are tested synthetically on the 2.19 runtime.
    args = (slot.name, slot.task_id, data)
    if api == 'legacy-positional':
        slot.send_task_result(*args, fields)
    elif api == 'legacy-keyword':
        slot.send_task_result(*args, task_fields=fields)
    else:
        slot.send_task_result(_a1_wire(slot, data, fields))
    if fault in ('success', 'ordinary'):
        assert slot.read() == data['receipt'] and not nb._remote_poisoned()
    else:
        assert slot.length.value == -1 and nb._remote_poisoned()
        with pytest.raises(nb.Denied):
            slot.read()
        # A later well-formed same-family result cannot resurrect a rejected slot.
        if api == 'wire':
            slot.send_task_result(_a1_wire(slot, data, {'action': slot.module}))
        else:
            slot.send_task_result(*args, task_fields={'action': slot.module})
        assert slot.length.value == -1 and nb._remote_poisoned()
        with pytest.raises(nb.Denied):
            slot.read()


@pytest.mark.parametrize('producer', ['platform', 'openssl'])
@pytest.mark.parametrize('fault', ['legacy-omitted', 'legacy-conflict', 'legacy-repeated',
                                  'legacy-unexpected-keyword', 'legacy-extra-positional',
                                  'wire-missing-fields', 'wire-extra-keyword', 'wire-bad-object'])
def test_native_transport_a1_result_binding_callback_shape(monkeypatch, producer, fault):
    from types import SimpleNamespace
    nb, nt, slot, data = _a1_callback_slot(monkeypatch, producer,
        family='tagged' if fault.startswith('wire-') else 'classic')
    args = (slot.name, slot.task_id, data)
    fields = {'action': slot.module}
    if fault == 'legacy-omitted':
        slot.send_task_result(*args)
    elif fault in ('legacy-conflict', 'legacy-repeated'):
        duplicate = {'action': 'invalid.action'} if fault == 'legacy-conflict' else fields
        slot.send_task_result(*args, fields, task_fields=duplicate)
    elif fault == 'legacy-unexpected-keyword':
        slot.send_task_result(*args, task_fields=fields, unexpected=True)
    elif fault == 'legacy-extra-positional':
        slot.send_task_result(*args, fields, fields)
    elif fault == 'wire-missing-fields':
        slot.send_task_result(SimpleNamespace(as_wire_task_result=lambda: SimpleNamespace(
            host_name=slot.name, task_uuid=slot.task_id, return_data=data)))
    elif fault == 'wire-extra-keyword':
        slot.send_task_result(_a1_wire(slot, data, fields), task_fields=fields)
    else:
        slot.send_task_result(object())
    assert slot.length.value == -1 and nb._remote_poisoned()
    with pytest.raises(nb.Denied):
        slot.read()


def test_native_transport_a1_budget_and_entry():
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    for enabled, count in (((), 0), ((br.PACKAGES,), 2), ((br.SSL,), 5), ((br.PACKAGES, br.SSL), 7)):
        plan = br._native_a1_plan(_a1_flags(*enabled))
        assert nb._native_a1_openssl_budget(plan) == (count*76+30 if count else 0)
    assert nb._native_a1_openssl_budget(br._native_a1_plan(_a1_flags(br.PACKAGES, br.SSL))) == nb._openssl_budget()
    for foreign in ({}, object(), lambda: None):
        with pytest.raises(nb.Denied):
            nb._execute_native_collectors(foreign)
    with pytest.raises(nb.Denied) as err:
        nt._descriptor(br.POLICY)
    assert err.value.reason == 'UNSUPPORTED_PRODUCER'
    with pytest.raises(nb.Denied) as err:
        nb._stop_s1()
    assert err.value.reason == 'LIVE_NOT_AVAILABLE'


def _a2_sized_ssh(size):
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_ssh_acquire as acq
    src = acq.digest('src', ['ssh-config-v1', ['etc', 'ssh'], 'sshd_config'])
    main = dict(kind='SOURCE', order=0, source_ref=src, line=0, context_ref='global-default',
                source_kind='MAIN', parent_ref=None, include_line=None, depth=0)
    rows = [main] + [dict(kind='DIRECTIVE', order=i, source_ref=src, line=i, context_ref='global-default',
                          setting='ciphers', operator='EXACT', values=['a']) for i in range(1, 10)]
    slot = acq.result('COLLECTED', 'OK', rows=rows)
    remaining = size - len(acq.canonical(slot))
    for row in rows[1:]:
        for j in range(255):
            if remaining < 4:
                rows[1]['values'][0] += 'z' * remaining
                remaining = 0
                break
            token = ('b%03d' % j) + 'x' * 124
            token = token[:min(128, remaining - 3)]
            row['values'].append(token)
            remaining -= len(token) + 3
        if remaining == 0:
            break
    assert remaining == 0 and len(acq.canonical(slot)) == size
    return slot


def _a2_sized_cert(size):
    from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_cert_acquire as acq
    import hashlib
    roots = {k: acq.empty() for k in acq.ROOTS}
    for k in roots:
        roots[k]['root_target_id'] = acq.source_id(acq.ROOTS[k])
    row = roots['system-tls-certs']
    row['entries'] = 128
    certs = []
    for i in range(128):
        blocks = []
        for j in range(2):
            c = dict(fingerprint=hashlib.sha256(('fixture-%d-%d' % (i, j)).encode()).hexdigest(),
                     public_key_algorithm='rsaEncryption', public_key_bits=2048,
                     signature_inner='sha256WithRSAEncryption', signature_outer='sha256WithRSAEncryption',
                     issuer='CN=a', subject='CN=b', not_before='2026-01-01T00:00:00Z',
                     not_after='2026-01-02T00:00:00Z', gaps=[])
            certs.append(c)
            blocks.append(dict(rc=0, reason='OK', certificate=c))
        sid = acq.source_id(acq.ROOTS['system-tls-certs'] + '/fixture-%03d.pem' % i)
        row['sources'].append(dict(source_id=sid, target_id=sid, format='PEM', gaps=[], blocks=blocks))
    row['sources'].sort(key=lambda x: x['source_id'])
    payload = dict(system_python_available=True, roots=roots)
    remaining = size - len(acq.canonical(payload))
    assert remaining >= 0
    for c in certs:
        for k in ('subject', 'issuer'):
            n = min(remaining, 512 - len(c[k]))
            c[k] += 'a' * n
            remaining -= n
    assert remaining == 0 and len(acq.canonical(payload)) == size
    return payload


def _a2_policy_payload(br, stage, large=False):
    policy = br.crypto_policy
    if stage != 'reader':
        return {'profile-show': policy.result('COLLECTED', 'OK', [['profile', 'DEFAULT']], rc=0)}
    rows = {scope: policy.result('UNKNOWN', 'SOURCE_ABSENT') for scope in br._POLICY_READER_SCOPES}
    rows.update({'profile-config': policy.result('COLLECTED', 'OK', [['profile', 'DEFAULT']]),
                 'kernel-fips': policy.result('COLLECTED', 'OK', [['fips-enabled', False]]),
                 'local-overrides': policy.result('COLLECTED', 'OK', [['entry-count', 0]])})
    fields = {'current-policy': 'key-exchange', 'backend-openssh': 'pubkey-accepted-algorithms',
              'backend-opensshserver': 'pubkey-accepted-algorithms', 'backend-openssl': 'cipher-suites',
              'backend-opensslcnf': 'cipher-suites'}
    for scope, field in fields.items():
        count = 64 if large else 1
        tokens = [('TLS_FIXTURE_%03d' % i).ljust(96, 'A') if field == 'cipher-suites'
                  else ('fixture-%03d' % i).ljust(96, 'x') for i in range(count)]
        rows[scope] = policy.result('COLLECTED', 'OK', [[field, token] for token in tokens])
    if large:
        overrides = [dict(override_id='ov-'+f'{i:064x}', backend='openssh',
                          result=policy.result('COLLECTED', 'OK', [['pubkey-accepted-algorithms',
                              ('fixture-%03d-%d' % (i,j)).ljust(96, 'x')] for j in range(2)])) for i in range(32)]
        rows['local-overrides'] = policy.result('COLLECTED', 'OK', [['entry-count', 32]], overrides=overrides)
    return rows


def _a2_receipt(nt, producer, stage, mode='all'):
    br = nt.bridge
    if producer in (br.PLATFORM, br.OPENSSL):
        receipt = _a1_receipt(nt, producer, stage, gap=mode if mode in ('unknown', 'outside') else None)
        if producer == br.PLATFORM and stage == 'metadata':
            tools = receipt['payload']['tools']
            absent = dict(state='OK', exists=False, isreg=None, islnk=None, executable=None)
            if mode == 'policy-sbin': tools['update-crypto-policies'][0] = absent
            if mode == 'policy-reader': tools['update-crypto-policies'] = [absent, absent.copy()]
            if mode == 'policy-no-timeout': tools['timeout'] = [absent]
            if mode == 'cert-gap': tools['openssl'] = [absent]
        return receipt
    common = dict(format=1, stage=stage, reason_code='COMMAND_OK', rc=0, cleanup_confirmed=True, payload=None)
    if producer == br.POLICY:
        common['payload'] = _a2_policy_payload(br, stage, mode == 'large')
        if (mode == 'policy-ordinary-reader' and stage == 'reader' or
                mode == 'policy-ordinary-show' and stage != 'reader'):
            common.update(reason_code='COMMAND_FAILED', rc=7, payload=None)
        if mode == 'inner-policy-uncertain' and stage != 'reader':
            common['payload']['profile-show'] = br.crypto_policy.result('ERROR', 'CLEANUP_FAILED')
    elif producer == br.SSH:
        if stage == 'config':
            common['payload'] = (_a2_sized_ssh(262144) if mode == 'large' else
                                 br._ssh_slot('UNKNOWN', 'SOURCE_MISSING'))
            if mode in ('ssh-halt-timeout', 'ssh-halt-execution'):
                common['payload'] = br._ssh_slot('ERROR', 'TIMEOUT' if mode.endswith('timeout') else 'EXECUTION_ERROR')
        else:
            common['payload'] = dict(state='COLLECTED', reason='OK', rc=None, gaps=[], rows=[dict(
                source_ref='key-'+'a'*64, key_type='ssh-ed25519', bits=256, fingerprint_sha256='b'*64, grammar='KNOWN')])
    else:
        from ansible_collections.security.compliance_pqc_readiness.plugins.modules import pqc_cert_acquire as acq
        if mode == 'cert-unavailable':
            common.update(reason_code='TOOL_UNAVAILABLE', rc=None, payload=acq._python_unavailable())
        elif mode == 'cert-ordinary':
            common.update(reason_code='COMMAND_FAILED', rc=7, payload=None)
        elif mode == 'large':
            common['payload'] = _a2_sized_cert(196608)
        else:
            roots = {k: acq.empty() for k in acq.ROOTS}
            for k in roots:
                roots[k]['root_target_id'] = acq.source_id(acq.ROOTS[k])
            root = roots['system-tls-certs']
            sid = acq.source_id(acq.ROOTS['system-tls-certs']+'/fixture.pem')
            metadata = dict(fingerprint='c'*64, public_key_algorithm='rsaEncryption', public_key_bits=2048,
                            signature_inner='sha256WithRSAEncryption', signature_outer='sha256WithRSAEncryption',
                            issuer='CN=fixture-ca', subject='CN=fixture-cert', not_before='2026-01-01T00:00:00Z',
                            not_after='2027-01-01T00:00:00Z', gaps=[])
            root.update(entries=1, sources=[dict(source_id=sid, target_id=sid, format='DER', gaps=[],
                         blocks=[dict(rc=0, reason='OK', certificate=metadata)])])
            common['payload'] = dict(system_python_available=True, roots=roots)
    if mode == 'unknown-cleanup':
        common.update(reason_code='REMOTE_CLEANUP_UNCONFIRMED', rc=None, cleanup_confirmed=False, payload=None)
    nt._validator(producer, a2=True)(common, stage)
    return common


def _a2_reset(monkeypatch, nb):
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(nb, key, value)


@pytest.mark.parametrize('mode', ['policy-bin', 'policy-sbin', 'policy-reader', 'policy-no-timeout',
    'policy-ordinary-reader', 'policy-ordinary-show', 'ssh-config', 'ssh-keys', 'ssh-both',
    'ssh-halt-timeout', 'ssh-halt-execution', 'cert', 'cert-gap', 'cert-unavailable', 'cert-ordinary',
    'all', 'large', 'unknown', 'outside', 'disabled', 'mixed', 'missing-policy', 'wrong-ssh',
    'missing-cert-cancel', 'unknown-cleanup', 'inner-policy-uncertain', 'source-drift', 'bad-cert'])
def test_native_transport_a2_tasks(native, monkeypatch, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import signal
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    all_flags = (br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)
    enabled = ((br.POLICY_FLAG,) if mode.startswith('policy-') else
               (br.SSHD,) if mode == 'ssh-config' else (br.KEYS,) if mode == 'ssh-keys' else
               (br.SSHD, br.KEYS) if mode == 'ssh-both' else
               (br.SSHD, br.KEYS, br.CERT_FLAG) if mode.startswith('ssh-halt') else
               (br.CERT_FLAG,) if mode.startswith('cert') else () if mode == 'disabled' else all_flags)
    settings = _a1_flags(*enabled)
    second = (_a1_flags(br.CERT_FLAG) if mode.startswith('ssh-halt') or mode in (
        'mixed', 'missing-policy', 'wrong-ssh', 'missing-cert-cancel', 'unknown-cleanup',
        'inner-policy-uncertain', 'source-drift', 'bad-cert') else _a1_flags())
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    path = source(overrides={A: dict(common, **settings), B: dict(common, **second)})
    ctx = nb._NativeCollectorA2Context(path, request())
    original = cfg.read_bytes()
    ends, preflight, observed = {}, [], []
    prepare = nt._prepare
    stage_fn = nt._stage
    target_stage = {'missing-policy': (br.POLICY, 'reader'), 'wrong-ssh': (br.SSH, 'config'),
                    'missing-cert-cancel': (br.CERT, 'system')}.get(mode)
    def prepare_call(c, name, stage, producer=br.PLATFORM):
        preflight.append((name, producer, stage))
        return prepare(c, name, stage, producer)
    def stage_call(c, run, target, stage, expected, identity, end, cancelled, **kw):
        producer = kw['producer']
        key = (target, producer)
        plan = dict(br._native_a2_plan(c._decisions[target]['requested_flags']))
        if key in ends: assert ends[key] == end
        else: assert end <= time.monotonic() + nb._native_a2_producer_budget(producer, plan[producer])
        ends[key] = end
        if not observed:
            required = {(n,p,s) for n in c._targets for p,stages in br._native_a2_plan(c._decisions[n]['requested_flags']) for s in stages}
            assert required <= set(preflight)
        observed.append((target, producer, stage))
        answer = stage_fn(c, run, target, stage, expected, identity, end, cancelled, **kw)
        if target == A and (producer,stage) == target_stage:
            assert answer == ('REMOTE_CLEANUP_UNCONFIRMED',None,None)
            assert nb._remote_poisoned()
            if mode == 'missing-cert-cancel': os.kill(os.getpid(),signal.SIGTERM)
        return answer
    monkeypatch.setattr(nt, '_prepare', prepare_call)
    monkeypatch.setattr(nt, '_stage', stage_call)
    if target_stage:
        send = nt._ResultSlot.send_task_result
        def send_changed(slot, *args, **kwargs):
            if slot.name == A and (slot.producer, slot.stage) == target_stage:
                raw = args[0]
                wire = raw.as_wire_task_result()
                assert wire.task_fields['action'] == slot.module and slot.started.value == slot.packaged.value == 1
                assert nt._checked_receipt(wire.return_data, slot.stage, slot.producer, a2=True) == wire.return_data['receipt']
                fields = dict(wire.task_fields)
                if mode == 'wrong-ssh': fields['action'] = nt._POLICY.module
                else: del fields['action']
                altered = type(raw)(host=raw.host, task=raw.task, return_data=wire.return_data, task_fields=fields)
                return send(slot, altered)
            return send(slot,*args,**kwargs)
        monkeypatch.setattr(nt._ResultSlot,'send_task_result',send_changed)
    if mode == 'source-drift':
        identity = nt._file_identity
        def drift(p):
            result = identity(p)
            if p == nt._CERT.path and marker.exists(): return result[0], b'\0'*32
            return result
        monkeypatch.setattr(nt,'_file_identity',drift)
    def io(original_run, argv, in_data, *args, **kwargs):
        assert argv[0] == b'/usr/bin/ssh' and b'StrictHostKeyChecking=yes' in argv
        assert b'ControlMaster=no' in argv and b'ConnectTimeout=15' in argv and b'ConnectionAttempts=1' in argv
        assert b'ProxyJump=jump.example.invalid' in argv and argv.count(b'-F') == 1
        assert Path(os.fsdecode(argv[argv.index(b'-F')+1])).is_file()
        target = A if b'a-address.example.invalid' in argv else B
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        with marker.open('a') as stream: stream.write(json.dumps([target, producer, stage])+'\n')
        r = _a2_receipt(nt,producer,stage,mode if target == A else 'all')
        if mode == 'bad-cert' and target == A and producer == br.CERT:
            r['payload']['unexpected'] = '-----BEGIN PRIVATE KEY-----'
        return 0, json.dumps(dict(changed=False, invocation={'module_args':{'stage':stage}}, receipt=r)).encode(), b''
    monkeypatch.setattr(nt,'_native_io',io)
    rc,result = nb._execute_native_collectors_a2(ctx)
    rows = result['hosts']
    trace = [tuple(json.loads(x)) for x in marker.read_text().splitlines()] if marker.exists() else []
    assert calls() == [['--list']] and cfg.read_bytes() == original
    assert [r['target_id'] for r in rows] == [A,B]
    proofs = [p for row in rows for p in row['native_receipts']]
    assert len({p.task_uuid for p in proofs}) == len(proofs)
    assert all(type(p) is nt._NativeStageReceipt and p.run_id == result['run_id'] and p.module == nt._descriptor(p.producer_id,a2=True).module for p in proofs)
    assert all(p.target_id == row['target_id'] for row in rows for p in row['native_receipts'])
    assert [(p.target_id,p.producer_id,p.stage) for p in proofs] == trace[:len(proofs)]
    if mode == 'disabled':
        assert rc == 6 and not trace and not observed and all(not r['attempted'] for r in rows)
        return
    failed = target_stage or mode in ('unknown-cleanup','inner-policy-uncertain','source-drift','bad-cert')
    if failed:
        assert rc == (7 if mode == 'missing-cert-cancel' else 6), result
        assert rows[0]['host_state'] == 'ERROR' and rows[1]['host_state'] == 'NOT_ATTEMPTED'
        assert not rows[1]['records'] and not rows[1]['native_receipts']
        if mode != 'source-drift':
            assert nb._remote_poisoned() and result['reason_code'] == ('INTERRUPTED' if mode == 'missing-cert-cancel' else 'REMOTE_CLEANUP_UNCONFIRMED')
            assert len(proofs) == len(trace)-1
            if target_stage: assert trace[-1] == (A,*target_stage)
            if mode != 'unknown-cleanup': assert rows[0]['records'][0]['producer_id'] == br.PLATFORM and rows[0]['records'][0]['reason_code'] == 'COMMAND_OK'
            fresh_path = Path(path).with_name('fresh-provider')
            fresh_trace = Path(path).with_name('fresh-trace')
            fresh_path.write_text(Path(path).read_text().replace(repr(str(Path(path).with_name('trace'))),repr(str(fresh_trace))))
            fresh_path.chmod(0o700)
            fresh = nb._NativeCollectorA2Context(str(fresh_path),request())
            with pytest.raises(nb.Denied) as denied: nb._execute_native_collectors_a2(fresh)
            assert denied.value.reason == 'REMOTE_CLEANUP_UNCONFIRMED'
            assert trace == [tuple(json.loads(x)) for x in marker.read_text().splitlines()]
        else: assert trace == [(A,br.PLATFORM,'metadata')]
        return
    expected = []
    for row in rows:
        name,flags = row['target_id'],row['requested_flags']
        if not any(flags.values()):
            assert not row['attempted'] and not row['records']; continue
        rmode = mode if name == A else 'all'
        snapshot = row['snapshot']
        expected.extend((name,br.PLATFORM,s) for s in (br._PLATFORM_STAGES if br._rpm_eligible(snapshot) else ('metadata',)))
        status = br._platform_status(snapshot)
        producers = [br.PLATFORM]
        for producer in br.requested(flags)[1:]:
            producers.append(producer)
            if status == 'UNVERIFIED':
                plan = {br.OPENSSL:br._openssl_plan,br.POLICY:lambda f:br._policy_plan(f,snapshot),
                        br.SSH:lambda f:br._ssh_plan(f,snapshot),br.CERT:lambda f:br._cert_plan(f,snapshot)}[producer](flags)
                if producer == br.SSH and rmode.startswith('ssh-halt'): plan = plan[:1]
                expected.extend((name,producer,s) for _,s in plan)
            if producer == br.SSH and rmode.startswith('ssh-halt'): break
        assert [r['producer_id'] for r in row['records']] == producers
        assert all(r['cleanup_confirmed'] for r in row['records'])
        records = {r['producer_id']:r for r in row['records']}
        if br.POLICY in records and status == 'UNVERIFIED':
            data = records[br.POLICY]['snapshot']
            assert data.keys() == set(br.crypto_policy.SCOPES)
            if rmode == 'policy-reader': assert data['profile-show']['reason'] == 'SHOW_TOOL_UNAVAILABLE'
            if rmode == 'policy-no-timeout': assert data == br._policy_timeout_gap()
            if rmode == 'policy-ordinary-show': assert data['profile-show']['reason'] == 'COMMAND_FAILED' and data['profile-show']['rc'] is None
            if rmode == 'policy-ordinary-reader': assert data['profile-config']['reason'] == 'COMMAND_FAILED'
        if br.SSH in records:
            slots = records[br.SSH]['snapshot']['slots']
            assert all(not slots[s]['rows'] for s in (*br.ssh_posture.CLIENTS,'native-0'))
            assert not br.ssh_posture.NATIVE_Q_QUALIFIED and not br.ssh_posture.NATIVE_T_QUALIFIED
            if rmode.startswith('ssh-halt'): assert slots['keys']['reason'] == 'ACQUISITION_STOPPED' and br.CERT not in records
        if br.CERT in records:
            rec=records[br.CERT]
            if rmode == 'cert-gap': assert rec['reason_code']=='P1_TOOL_GAP' and rec['rc'] is None
            if rmode == 'cert-unavailable': assert rec['reason_code']=='TOOL_UNAVAILABLE' and rec['rc'] is None
            if rmode == 'cert-ordinary': assert rec['reason_code']=='COMMAND_FAILED' and rec['rc']==7 and rec['snapshot'] is None
            if rmode=='cert': assert rec['snapshot']['roots']['system-tls-certs']['sources'][0]['blocks'][0]['certificate']['public_key_bits']==2048
        if status != 'UNVERIFIED': assert all(rec['reason_code']=='PLATFORM_GAP' for rec in row['records'][1:])
    assert trace == expected == [(p.target_id,p.producer_id,p.stage) for p in proofs]
    assert not nb._remote_poisoned()
    if mode.startswith('ssh-halt'): assert rows[1]['attempted'] and rows[1]['native_receipts'][-1].producer_id==br.CERT
    if mode in ('policy-no-timeout','cert-gap','cert-unavailable','cert-ordinary','unknown','outside'): assert rows[0]['host_state'] != 'COMPLETE'
    if mode == 'large':
        sizes = {p.producer_id:len(br.wire_bytes(p.receipt['payload'])) for p in proofs if (p.producer_id,p.stage) in ((br.POLICY,'reader'),(br.SSH,'config'),(br.CERT,'system'))}
        assert 32768 < sizes[br.POLICY] <= 65536 and sizes[br.SSH] == 262144 and sizes[br.CERT] == 196608
        assert len(trace)==15
        env=dict(handoff_version=br.WIRE_VERSION,run_id=result['run_id'],target_id=A,connection='CONNECTED',records=rows[0]['records'])
        payload,structure=br._cert_handoff_budget(env)
        assert payload<=1015808 and structure<=32768 and len(br.wire_bytes(env))==payload+structure<=1048576
        import copy
        over=copy.deepcopy(env)
        over['records'][-1]['snapshot']=_a2_sized_cert(196609)
        with pytest.raises(br.BridgeError):br._cert_handoff_budget(over)


@pytest.mark.parametrize('fault',['nginx','tls','active','bad-interpreter','bad-flag','wrong-module'])
def test_native_transport_a2_preflight(native, monkeypatch, fault):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    _a2_reset(monkeypatch,nb)
    source,calls,request,cfg,marker,_=native
    common=dict(ansible_python_interpreter='/usr/bin/python3',ansible_pipelining=True,**_a1_flags(br.POLICY_FLAG,br.SSHD,br.CERT_FLAG))
    later=dict(common)
    if fault in ('nginx','tls'):later[br.NGINX if fault=='nginx' else br.TLS]=True
    if fault=='bad-interpreter':later['ansible_python_interpreter']='/bin/sh -c id'
    if fault=='bad-flag':later[br.CERT_FLAG]='invalid'
    monkeypatch.setattr(nt,'_native_io',lambda *a,**k:pytest.fail('FORBIDDEN_IO'))
    with pytest.raises(nb.Denied):
        ctx=nb._NativeCollectorA2Context(source(overrides={A:common,B:later}),request(pqc_scan_profile='active', pqc_active_opt_in=True, pqc_active_endpoints=[{'source_host': A, 'protocol': 'ssh', 'address': A, 'port': 22, 'sni': None}]) if fault=='active' else request())
        if fault=='wrong-module':
            from ansible.plugins import loader
            from types import SimpleNamespace
            original=loader.module_loader.find_plugin_with_context
            def wrong(name,*a,**k):
                if name==nt._CERT.module:return SimpleNamespace(resolved=True,plugin_resolved_path=str(nt._SSH.path),action_plugin=None)
                return original(name,*a,**k)
            monkeypatch.setattr(loader.module_loader,'find_plugin_with_context',wrong)
        nb._execute_native_collectors_a2(ctx)
    assert not marker.exists()


@pytest.mark.parametrize('producer_name,stage', [('POLICY','reader'),('SSH','config'),('CERT','system')])
@pytest.mark.parametrize('fault',['none','wrong-action','foreign-host','foreign-task','foreign-run','wrong-producer','wrong-stage','oversize-frame','oversize-receipt','sensitive'])
def test_native_transport_a2_binding(monkeypatch,producer_name,stage,fault):
    from tools import batch_execution as nb,native_transport as nt,scan_collectors as br
    from ansible.plugins.loader import init_plugin_loader
    from ansible.utils.collection_loader import AnsibleCollectionConfig
    if AnsibleCollectionConfig.collection_finder is None:init_plugin_loader()
    _a2_reset(monkeypatch,nb)
    producer=getattr(br,producer_name)
    desc=nt._descriptor(producer,a2=True)
    slot=nt._ResultSlot('a2-run',A,'task-1',stage,producer,family='classic',a2=True)
    slot.started.value=slot.packaged.value=1
    r=_a2_receipt(nt,producer,stage,'large')
    raw=br.wire_bytes(r)
    assert 32768<len(raw)<=desc.receipt_bytes
    if fault=='oversize-receipt':
        if producer==br.SSH:r['payload']=_a2_sized_ssh(262145)
        elif producer==br.CERT:r['payload']=_a2_sized_cert(196609)
        else:r['payload']['profile-config']['values'][0][1]='X'*desc.receipt_bytes
    elif fault=='sensitive':
        r['payload']['raw']='-----BEGIN PRIVATE KEY-----'
    data=dict(changed=False,invocation={'module_args':{'stage':stage}},receipt=r)
    slot.send_task_result(B if fault=='foreign-host' else A,'other' if fault=='foreign-task' else 'task-1',data,
                          task_fields={'action':nt.MODULE if fault=='wrong-action' else desc.module})
    if fault in ('foreign-run','wrong-producer','wrong-stage','oversize-frame'):
        assert slot.read()==r
        frame=json.loads(bytes(slot.data[:slot.length.value]))
        if fault=='oversize-frame':slot.length.value=desc.frame_bytes+1
        else:
            key,value={'foreign-run':('run_id','other'),'wrong-producer':('producer_id',br.OPENSSL),'wrong-stage':('stage','invalid')}[fault]
            frame[key]=value; encoded=br.wire_bytes(frame);slot.data[:len(encoded)]=encoded;slot.length.value=len(encoded)
    if fault=='none':assert slot.read()==r and not nb._remote_poisoned()
    else:
        with pytest.raises(nb.Denied):slot.read()
        if fault not in ('foreign-run','wrong-producer','wrong-stage','oversize-frame'):assert nb._remote_poisoned() and slot.length.value==-1


def test_native_transport_a2_budgets_and_entry():
    from tools import batch_execution as nb,native_transport as nt,scan_collectors as br
    plan=br._native_a2_plan(_a1_flags(br.PACKAGES,br.SSL,br.POLICY_FLAG,br.SSHD,br.KEYS,br.CERT_FLAG))
    assert tuple(p for p,_ in plan)==br.PRODUCERS
    assert [nb._native_a2_producer_budget(*pair) for pair in plan]==[258,562,182,182,106]
    assert sum(nb._native_a2_producer_budget(*pair) for pair in plan)==1290
    assert sum(len(s) for _,s in plan)==16 # both policy show candidates preflight; only one executes
    assert [(nt._descriptor(p,a2=True).receipt_bytes,nt._descriptor(p,a2=True).frame_bytes) for p,_ in plan]==[(16384,32768),(16384,32768),(67584,131072),(262243,524483),(196707,393411)]
    assert nt.STAGE_SECONDS==76 and nt.CLEANUP_SECONDS==2 and nt.SSH_SECONDS==15
    for foreign in ({},object(),lambda:None):
        with pytest.raises(nb.Denied):nb._execute_native_collectors_a2(foreign)
    assert not nb._passive_adapters() and not br._producer_adapters()
    with pytest.raises(nb.Denied,match='LIVE_NOT_AVAILABLE'):nb._stop_s1()


@pytest.mark.parametrize('fault', ['producer', 'module', 'stage', 'host', 'run', 'receipt', 'reused-task'])
def test_native_transport_a2_joined_proof(native, monkeypatch, fault):
    """After real native join, reject a substitution at the private consumption seam."""
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import copy
    _a2_reset(monkeypatch, nb)
    source, calls, request, cfg, marker, _ = native
    settings = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True,
                    **_a1_flags(br.POLICY_FLAG, br.CERT_FLAG))
    ctx = nb._NativeCollectorA2Context(source(overrides={A: settings, B: settings}), request())
    stage_fn = nt._stage
    accepted = []

    def stage_call(c, run, target, stage, expected, identity, end, cancelled, **kwargs):
        reason, receipt, proof = stage_fn(c, run, target, stage, expected, identity, end, cancelled, **kwargs)
        assert target == A and receipt is not None and proof.receipt is receipt
        if kwargs['producer'] == br.POLICY:
            assert stage == 'reader' and len(accepted) == 3
            key, replacement = {
                'producer': ('producer_id', br.SSH), 'module': ('module', nt._SSH.module),
                'stage': ('stage', 'show-bin'), 'host': ('target_id', B), 'run': ('run_id', 'other'),
                'receipt': ('receipt', copy.deepcopy(receipt)), 'reused-task': ('task_uuid', accepted[0]),
            }[fault]
            return reason, receipt, proof._replace(**{key: replacement})
        accepted.append(proof.task_uuid)
        return reason, receipt, proof

    def io(original_run, argv, in_data, *args, **kwargs):
        assert b'a-address.example.invalid' in argv and b'StrictHostKeyChecking=yes' in argv
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        with marker.open('a') as stream:
            stream.write(json.dumps([producer, stage])+'\n')
        receipt = _a2_receipt(nt, producer, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}},
                                  receipt=receipt)).encode(), b''

    monkeypatch.setattr(nt, '_stage', stage_call)
    monkeypatch.setattr(nt, '_native_io', io)
    rc, result = nb._execute_native_collectors_a2(ctx)
    a, b = result['hosts']
    assert rc == 6 and result['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED' and nb._remote_poisoned()
    assert [tuple(json.loads(line)) for line in marker.read_text().splitlines()] == [
        *((br.PLATFORM, stage) for stage in nt.STAGES), (br.POLICY, 'reader')]
    assert [p.task_uuid for p in a['native_receipts']] == accepted
    assert [r['producer_id'] for r in a['records']] == [br.PLATFORM, br.POLICY]
    assert a['records'][0]['reason_code'] == 'COMMAND_OK'
    assert a['records'][1]['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED' and a['records'][1]['snapshot'] is None
    assert b['host_state'] == 'NOT_ATTEMPTED' and not b['records'] and not b['native_receipts']


@pytest.mark.parametrize('mode', ['all', 'large', 'disabled', 'unknown', 'outside', 'ssh-halt-timeout',
    'policy-ordinary-reader', 'cancel-platform', 'cancel-accepted', 'cancel-last', 'guard',
    'start-uncertain', 'no-io', 'bad-callback', 'unknown-cleanup', 'unknown-cancel', 'deadline',
    'policy-no-timeout', 'policy-sbin', 'cert-gap', 'cert-unavailable', 'cert-ordinary',
    'ordinary-platform', 'ordinary-rpm', 'mixed', 'source-drift', 'rule-file-drift'])
def test_native_transport_b1_lifecycle(native, monkeypatch, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import signal
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(*(() if mode == 'disabled' else (br.POLICY_FLAG, br.CERT_FLAG) if mode == 'mixed' else
                      (br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)))
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **flags),
        B: dict(common, **_a1_flags())}), request())
    original = cfg.read_bytes()
    sessions = []
    init = nt._B1Session.__init__
    def capture(self, *args, **kwargs):
        init(self, *args, **kwargs)
        sessions.append(self)
    monkeypatch.setattr(nt._B1Session, '__init__', capture)
    def io(original_run, argv, in_data, *args, **kwargs):
        assert argv[0] == b'/usr/bin/ssh' and b'StrictHostKeyChecking=yes' in argv
        assert b'ControlMaster=no' in argv and b'ConnectionAttempts=1' in argv
        assert b'a-address.example.invalid' in argv
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        with marker.open('a') as stream:
            stream.write(json.dumps([producer, stage])+'\n')
        selected = ('unknown-cleanup' if mode in ('unknown-cleanup', 'unknown-cancel') and producer == br.CERT
                    else mode if mode in ('large', 'unknown', 'outside', 'ssh-halt-timeout', 'policy-ordinary-reader',
                        'policy-no-timeout', 'policy-sbin', 'cert-gap', 'cert-unavailable', 'cert-ordinary') else 'all')
        if producer == br.PLATFORM and ((mode == 'ordinary-platform' and stage == 'metadata') or
                (mode == 'ordinary-rpm' and stage == nt.STAGES[1])):
            r = _a1_receipt(nt, producer, stage, failure='ordinary')
        else:
            r = _a2_receipt(nt, producer, stage, selected)
        return 0, json.dumps(dict(changed=False, invocation={'module_args':{'stage':stage}}, receipt=r)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    commit = nt._B1Session.commit
    def committed(self, name, record, cancelled):
        answer = commit(self, name, record, cancelled)
        if answer and ((mode in ('cancel-platform', 'deadline') and record['producer_id'] == br.PLATFORM)
                       or (mode == 'cancel-last' and record['producer_id'] == br.CERT)):
            if mode == 'deadline':
                raise nb._Deadline()
            os.kill(os.getpid(), signal.SIGTERM)
        return answer
    monkeypatch.setattr(nt._B1Session, 'commit', committed)
    accept = nt._B1Session.accept
    def accepted(self, name, proof, receipt):
        accept(self, name, proof, receipt)
        if mode == 'cancel-accepted' and proof.producer_id == br.PLATFORM and proof.stage == nt.STAGES[-1]:
            os.kill(os.getpid(), signal.SIGTERM)
    monkeypatch.setattr(nt._B1Session, 'accept', accepted)
    if mode == 'source-drift':
        identity = nt._file_identity
        def drift(path):
            value = identity(path)
            if path == nt._CERT.path and marker.exists():
                return value[0], b'\0' * 32
            return value
        monkeypatch.setattr(nt, '_file_identity', drift)
    if mode == 'rule-file-drift':
        # Read the one approved source once. A second read would return
        # different bytes; neither host projection may reread it.
        rules_path = nb.ROOT / 'config/assessment_rules.yml'
        original_open = Path.open
        reads = []
        def guarded_open(path, *args, **kwargs):
            if path == rules_path:
                reads.append(path)
                assert len(reads) == 1
            return original_open(path, *args, **kwargs)
        monkeypatch.setattr(Path, 'open', guarded_open)
    if mode == 'guard':
        prepare = nt._prepare
        def denied(*a, **kw):
            if sessions:
                raise nb.Denied(3, 'GUARD_REJECTED')
            return prepare(*a, **kw)
        monkeypatch.setattr(nt, '_prepare', denied)
    if mode == 'start-uncertain':
        worker = nt._worker
        def uncertain(*a, **kw):
            instance = worker(*a, **kw)
            def failed():
                raise OSError('synthetic start uncertainty')
            instance.start = failed
            return instance
        monkeypatch.setattr(nt, '_worker', uncertain)
    if mode == 'no-io':
        def denied_worker(*a, **kw):
            raise nb.Denied(3, 'GUARD_REJECTED')
        monkeypatch.setattr(nt, '_install_worker_guard', denied_worker)
    if mode == 'bad-callback':
        send = nt._ResultSlot.send_task_result
        def invalid(slot, *args, **kwargs):
            raw = args[0]
            wire = raw.as_wire_task_result()
            fields = dict(wire.task_fields)
            del fields['action']
            return send(slot, type(raw)(host=raw.host, task=raw.task, return_data=wire.return_data,
                                        task_fields=fields))
        monkeypatch.setattr(nt._ResultSlot, 'send_task_result', invalid)
    if mode == 'unknown-cancel':
        stage = nt._stage
        def cancellation(*a, **kw):
            result = stage(*a, **kw)
            if result[0] == 'REMOTE_CLEANUP_UNCONFIRMED':
                os.kill(os.getpid(), signal.SIGTERM)
            return result
        monkeypatch.setattr(nt, '_stage', cancellation)
    rc, result = nb._execute_native_collectors_b1(ctx)
    assert len(sessions) == 1 and sessions[0].finished
    sessions[0].validate(result, rc)
    assert calls() == [['--list']] and cfg.read_bytes() == original
    run = result['run_facts']; row, other = result['hosts']
    facts = row['facts']; records = row['prefix']['records']; stages = facts['stages']
    assert [r['terminal']['target_id'] for r in result['hosts']] == [A, B]
    assert not other['terminal']['attempted'] and not other['prefix']['records']
    assert not other['evidence']['collections']
    assert row['evidence']['run']['source']['source_kind'] == 'NATIVE_COLLECTOR'
    assert row['evidence']['run']['source']['origin_ref'] == 'i2-native-a2'
    assert all(c['source']['source_kind'] == 'NATIVE_COLLECTOR' for c in row['evidence']['collections'])
    trace = [tuple(json.loads(s)) for s in marker.read_text().splitlines()] if marker.exists() else []
    assert trace == [(s['producer_id'], s['stage']) for s in stages if s['io_state'] == 'ENTERED']
    if mode in ('all', 'large'):
        assert [r['producer_id'] for r in records] == list(br.PRODUCERS)
        assert len(stages) == 16 and len(trace) == 15
        assert sum(s['receipt_sha256'] is not None for s in stages) == 15
        assert all(s['record_index'] is not None for s in stages if s['receipt_sha256'])
    elif mode == 'disabled':
        assert rc == 6 and not stages and not records and not trace
        assert not row['terminal']['attempted']
    elif mode in ('cancel-platform', 'deadline'):
        assert rc == (7 if mode == 'cancel-platform' else 6)
        assert [r['producer_id'] for r in records] == [br.PLATFORM]
        assert row['evidence']['collections'] and len(trace) == 3
    elif mode == 'cancel-accepted':
        assert rc == 7 and not records and not row['evidence']['collections']
        assert sum(s['receipt_sha256'] is not None for s in stages) == 3
        assert all(s['record_index'] is None for s in stages)
    elif mode == 'cancel-last':
        assert rc == 7 and len(records) == 5 and row['terminal']['host_state'] != 'COMPLETE'
    elif mode == 'guard':
        assert rc == 6 and not trace and not records and not row['terminal']['attempted']
        assert stages[0]['start_state'] == 'NOT_STARTED'
    elif mode == 'start-uncertain':
        assert rc == 6 and not trace and not records and row['terminal']['attempted']
        assert stages[0]['start_state'] == 'START_UNCERTAIN' and run['cleanup_unconfirmed']
    elif mode == 'no-io':
        assert rc == 6 and not trace and not records and row['terminal']['attempted']
        assert stages[0]['start_state'] == 'STARTED' and stages[0]['io_state'] == 'NOT_ENTERED'
    elif mode == 'bad-callback':
        assert rc == 6 and len(trace) == 1 and not records and run['cleanup_unconfirmed']
        assert stages[0]['receipt_sha256'] is None
    elif mode in ('unknown-cleanup', 'unknown-cancel'):
        assert rc == (7 if mode == 'unknown-cancel' else 6) and run['cleanup_unconfirmed']
        assert len(records) == 4 and facts['cleanup_unconfirmed']
    elif mode == 'ssh-halt-timeout':
        assert facts['ssh_local_halt'] and not any(p == br.CERT for p, _ in trace)
    elif mode in ('unknown', 'outside'):
        assert len(records) == 5 and len(trace) == 1 and row['terminal']['host_state'] != 'COMPLETE'
    if mode == 'ordinary-platform':
        assert len(records) == 1 and records[0]['snapshot'] is None and not row['evidence']['collections']
        assert stages[0]['receipt_sha256'] and stages[0]['record_index'] == 0
    elif mode == 'ordinary-rpm':
        assert len(records) == 5 and records[0]['snapshot']['rpms'][nt.platform.PACKAGES[0]]['state'] == 'ERROR'
        assert row['terminal']['host_state'] != 'COMPLETE'
    elif mode == 'policy-no-timeout':
        assert not any(p == br.POLICY for p, _ in trace)
        assert records[2]['snapshot'] == br._policy_timeout_gap()
    elif mode == 'policy-sbin':
        assert (br.POLICY, 'show-sbin') in trace and (br.POLICY, 'show-bin') not in trace
    elif mode == 'cert-gap':
        assert not any(p == br.CERT for p, _ in trace) and records[-1]['reason_code'] == 'P1_TOOL_GAP'
    elif mode == 'cert-unavailable':
        assert records[-1]['reason_code'] == 'TOOL_UNAVAILABLE' and stages[-1]['record_index'] == 4
    elif mode == 'cert-ordinary':
        assert records[-1]['reason_code'] == 'COMMAND_FAILED' and records[-1]['snapshot'] is None
        assert stages[-1]['receipt_sha256'] and stages[-1]['record_index'] == 4
    elif mode == 'mixed':
        assert [r['producer_id'] for r in records] == [br.PLATFORM, br.POLICY, br.CERT]
    elif mode == 'source-drift':
        assert rc == 6 and not records and len(trace) == 1
        assert run['cleanup_unconfirmed'] and stages[0]['receipt_sha256'] is None
    elif mode == 'rule-file-drift':
        assert len(reads) == 1 and len(records) == 5
    if mode.startswith('cancel') or mode == 'unknown-cancel':
        assert run['interrupted'] is True and run['stop_reason'] == 'INTERRUPTED'
    with pytest.raises(nb.Denied):
        nb._execute_native_collectors_b1(ctx)


@pytest.mark.parametrize('mode', ['normal', 'last-host-cancel', 'run-final-cancel', 'run-final-cleanup'])
def test_native_transport_b1_multi_host_terminal(native, monkeypatch, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import signal
    from types import SimpleNamespace
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    # Fixed run_id makes the ordered snapshots comparable across legal stops.
    ctx = nb._NativeCollectorA2Context(source(overrides={A: common, B: common}),
                                       request(pqc_run_id='b1-two-hosts'))
    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([target, producer, stage])+'\n')
        receipt = _a2_receipt(nt, producer, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    if mode == 'last-host-cancel':
        original_commit = nt._B1Session.commit
        def commit(self, name, record, cancelled):
            result = original_commit(self, name, record, cancelled)
            if result and name == B and record['producer_id'] == br.OPENSSL:
                os.kill(os.getpid(), signal.SIGTERM)
            return result
        monkeypatch.setattr(nt._B1Session, 'commit', commit)
    if mode.startswith('run-final'):
        original = nt.ctypes.CDLL(None, use_errno=True)
        changes = []
        def prctl(op, *args):
            result = original.prctl(op, *args)
            if op == 36:
                changes.append(op)
                if len(changes) == 2:
                    assert result == 0  # actual restoration completed
                    os.kill(os.getpid(), signal.SIGTERM)
                    return -1 if mode == 'run-final-cleanup' else result
            return result
        monkeypatch.setattr(nt, 'ctypes', SimpleNamespace(CDLL=lambda *a, **k: SimpleNamespace(prctl=prctl),
            c_int=nt.ctypes.c_int, byref=nt.ctypes.byref))
    rc, result = nb._execute_native_collectors_b1(ctx)
    run, first, last = result['run_facts'], *result['hosts']
    assert calls() == [['--list']]
    assert all(len(r['prefix']['records']) == 2 and r['terminal']['attempted'] for r in (first, last))
    # Equal complete record sequences (same typed payloads, different times
    # and target bindings) still admit distinct terminal dispositions.
    assert [{k:v for k,v in r.items() if k != 'observed_at'} for r in first['prefix']['records']] == [
        {k:v for k,v in r.items() if k != 'observed_at'} for r in last['prefix']['records']]
    assert first['terminal']['host_state'] == 'COMPLETE'
    assert first['facts']['stop_reason'] is None and first['evidence']['collections']
    if mode == 'normal':
        assert rc == 0 and result['manifest']['run_state'] == 'COMPLETE'
    else:
        assert rc == 7 and run['interrupted'] and run['stop_reason'] == 'INTERRUPTED'
        assert result['manifest']['run_state'] != 'COMPLETE'
    assert run['cleanup_unconfirmed'] == (mode == 'run-final-cleanup')
    assert last['terminal']['host_state'] == ('ERROR' if mode == 'last-host-cancel' else 'COMPLETE')
    assert len(marker.read_text().splitlines()) == 2 * (len(nt.STAGES) + len(br._openssl_plan(flags)))


def test_native_transport_b1_facts_capacity_and_substitution(native, monkeypatch):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import copy
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)
    # Ten targets at the actual frozen host cap, first with the full plan;
    # nine disabled still require their own genuine empty-prefix facts.
    names = ['node-%02d.example.invalid' % i for i in range(10)]
    raw = {'all': {'vars': {'ansible_user': 'dummy', 'ansible_connection': 'ssh',
                'ansible_python_interpreter': '/usr/bin/python3', 'ansible_pipelining': True,
                'ansible_ssh_args': f'-F {cfg} -o ControlMaster=no -o ControlPath=none',
                'ansible_ssh_common_args': '-o ProxyJump=jump.example.invalid'}},
           'pqc_targets': {'hosts': names}, '_meta': {'hostvars': {n: (flags if i == 0 else _a1_flags())
                                                                  for i,n in enumerate(names)}}}
    path = cfg.with_name('ten-provider')
    path.write_text(f'#!{sys.executable}\nimport json, sys\nassert sys.argv[1:]==["--list"]\nprint(json.dumps({raw!r}))\n')
    path.chmod(0o700)
    ctx = nb._NativeCollectorA2Context(str(path), request(pqc_max_hosts=10))
    sessions = []
    init = nt._B1Session.__init__
    def capture(self, *a, **k):
        init(self, *a, **k); sessions.append(self)
    monkeypatch.setattr(nt._B1Session, '__init__', capture)
    def io(original, argv, in_data, *args, **kwargs):
        assert os.fsencode(names[0]) in argv
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        receipt = _a2_receipt(nt, producer, stage, 'large')
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    rc, result = nb._execute_native_collectors_b1(ctx)
    session, = sessions
    session.validate(result, rc)
    run, hosts = result['run_facts'], result['hosts']
    assert len(hosts) == len(run['host_facts_sha256s']) == 10
    assert [r['terminal']['target_id'] for r in hosts] == names
    host = hosts[0]; stages = host['facts']['stages']; prefix = host['prefix']
    assert len(stages) == 16 and sum(s['start_state'] == 'STARTED' for s in stages) == 15
    assert len(br.wire_bytes(run)) <= 4096
    assert all(len(br.wire_bytes(r['facts'])) <= 16384 for r in hosts)
    assert len(br.wire_bytes(run)) + sum(len(br.wire_bytes(r['facts'])) for r in hosts) <= 164*1024
    assert all(not r['terminal']['attempted'] and not r['evidence']['collections'] for r in hosts[1:])
    env = br._native_prefix_envelope(prefix, result['run_id'], names[0], flags)
    assert max(len(br.wire_bytes(prefix)), len(br.wire_bytes(env))) <= 1048576
    assert len(br.evidence._encode(host['evidence'])) <= 32*1024*1024
    assert len(br.wire_bytes(prefix['records'][-1]['snapshot'])) == 196608
    # Recomputed hashes are not authority. Compare to the parent journal
    # even if an untrusted replacement is syntactically valid.
    def rejected(change):
        value = copy.deepcopy(result)
        change(value)
        with pytest.raises((nb.Denied, br.BridgeError, br.evidence.EvidenceError)):
            session.validate(value, rc)
    rejected(lambda v: v['scope']['flags'][names[0]].update({br.PACKAGES:False}))
    rejected(lambda v: v['run_facts'].update(rules_sha256='0'*64))
    rejected(lambda v: v['run_facts'].update(finished_at=run['started_at']))
    rejected(lambda v: v['run_facts'].update(interrupted=True, stop_reason='INTERRUPTED'))
    rejected(lambda v: v['run_facts']['host_facts_sha256s'].append('0'*64))
    rejected(lambda v: v['hosts'][0]['prefix']['records'].pop())
    rejected(lambda v: v['hosts'][0]['prefix'].update(target_id=names[1]))
    rejected(lambda v: v['hosts'][0]['facts'].update(cleanup_unconfirmed=True))
    rejected(lambda v: v['hosts'][0]['facts']['stages'][0].update(receipt_sha256='0'*64))
    rejected(lambda v: v['hosts'][0]['facts']['stages'][0].update(task_uuid=stages[1]['task_uuid']))
    rejected(lambda v: v['hosts'][0]['terminal'].update(
        host_state='COMPLETE' if host['terminal']['host_state'] != 'COMPLETE' else 'ERROR'))
    rejected(lambda v: v['hosts'][0]['evidence']['run']['source'].update(source_kind='SYNTHETIC'))
    rejected(lambda v: v['hosts'][0]['companions'].clear())
    rejected(lambda v: v['hosts'][0]['outcomes'].reverse())
    rejected(lambda v: v['manifest'].update(reason_code='COMPLETE'))
    def forged(v):
        h = v['hosts'][0]
        h['prefix']['records'].pop()
        h['facts']['prefix_sha256'] = nt._b1_sha(h['prefix'])
        h['facts']['stop_reason'] = 'INTERRUPTED'
        v['run_facts']['host_facts_sha256s'][0] = nt._b1_sha(h['facts'])
    rejected(forged)
    with pytest.raises(nb.Denied):
        br._normalize_native_prefix(prefix, result['run_id'], names[0], flags, run['started_at'],
                                    session.rules, host['facts'])
    with pytest.raises(nb.Denied):
        session.begin(ctx, result['run_id'], names[0], br.PLATFORM, 'metadata')
    # Pure closed-validator negatives; core acquisition above is not mocked.
    for fault in ('extra', 'order', 'uuid', 'index', 'start', 'io', 'cleanup', 'count', 'sixteen-started'):
        altered = copy.deepcopy(stages)
        if fault == 'extra': altered[0]['argv'] = []
        elif fault == 'order': altered[0], altered[1] = altered[1], altered[0]
        elif fault == 'uuid': altered[1]['task_uuid'] = altered[0]['task_uuid']
        elif fault == 'index': altered[0]['record_index'] = -1
        elif fault == 'start': altered[0]['start_state'] = 'START_UNCERTAIN'
        elif fault == 'io': altered[0]['io_state'] = 'NOT_ENTERED'
        elif fault == 'cleanup': altered[0]['remote_cleanup'] = 'UNCONFIRMED'
        elif fault == 'count': altered.append(copy.deepcopy(altered[-1]))
        else:
            row = next(r for r in altered if r['start_state'] == 'NOT_STARTED')
            row.update(start_state='STARTED', io_state='ENTERED', local_cleanup='CONFIRMED',
                       remote_cleanup='CONFIRMED', reason_code='COMMAND_OK',
                       task_uuid='f'*8+'-'+'f'*4+'-'+'f'*4+'-'+'f'*4+'-'+'f'*12,
                       receipt_sha256='0'*64, record_index=2)
        with pytest.raises(nb.Denied):
            nt._b1_validate_stages(altered, session.plans[names[0]], prefix['records'], set())
    too_large = copy.deepcopy(prefix)
    too_large['records'][-1]['snapshot'] = _a2_sized_cert(196609)
    with pytest.raises(br.BridgeError):
        br._native_prefix_envelope(too_large, result['run_id'], names[0], flags)
    too_large['records'][-1]['snapshot'] = {'over': 'x'*1048576}
    with pytest.raises(br.BridgeError, match='HANDOFF_SIZE_LIMIT'):
        br._native_prefix_envelope(too_large, result['run_id'], names[0], flags)
    with pytest.raises(br.evidence.EvidenceError):
        br.evidence._encode({'oversize': 'x'*(32*1024*1024)})


@pytest.mark.parametrize('mode', ['cancel', 'deadline', 'ordinary', 'unknown-cleanup'])
def test_native_transport_b1_selected_later_host(native, monkeypatch, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import signal
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: common, B: common}), request())
    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        host = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([host, producer, stage])+'\n')
        if host == A and producer == br.OPENSSL and mode == 'unknown-cleanup':
            receipt = _a2_receipt(nt, producer, stage, 'all')
            receipt.update(reason_code='REMOTE_CLEANUP_UNCONFIRMED', rc=None, cleanup_confirmed=False, payload=None)
        elif host == A and mode == 'ordinary' and producer == br.PLATFORM and stage == 'metadata':
            receipt = _a1_receipt(nt, producer, stage, failure='ordinary')
        else:
            receipt = _a2_receipt(nt, producer, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    commit = nt._B1Session.commit
    def boundary(self, host, record, cancelled):
        answer = commit(self, host, record, cancelled)
        if answer and host == A and record['producer_id'] == br.PLATFORM:
            if mode == 'cancel': os.kill(os.getpid(), signal.SIGTERM)
            if mode == 'deadline': os.kill(os.getpid(), signal.SIGALRM)
        return answer
    monkeypatch.setattr(nt._B1Session, 'commit', boundary)
    rc, result = nb._execute_native_collectors_b1(ctx)
    first, later = result['hosts']
    assert calls() == [['--list']] and all(result['scope']['flags'][B][f] == flags[f] for f in br.FLAGS)
    trace = [json.loads(x) for x in marker.read_text().splitlines()]
    if mode == 'ordinary':
        assert rc == 5 and later['terminal']['host_state'] == 'COMPLETE'
        assert first['prefix']['records'][0]['snapshot'] is None and any(x[0] == B for x in trace)
    else:
        assert rc == (7 if mode == 'cancel' else 6) and first['evidence']['collections']
        assert [r['producer_id'] for r in first['prefix']['records']] == [br.PLATFORM]
        assert later['terminal']['host_state'] == 'NOT_ATTEMPTED' and not later['terminal']['attempted']
        assert not later['prefix']['records'] and not later['evidence']['collections']
        assert all(x[0] == A for x in trace)
        assert result['run_facts']['cleanup_unconfirmed'] == (mode == 'unknown-cleanup')


def test_native_transport_b1_identical_prefix_terminal_and_missing_stop(native, monkeypatch):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import copy
    import signal
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    path = Path(source(overrides={A: common, B: dict(common, **_a1_flags())}))
    fixed = '2026-12-04T00:00:00.000000Z'
    monkeypatch.setattr(br, 'stamp', lambda: fixed)
    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        receipt = _a2_receipt(nt, producer, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    project = br._normalize_native_prefix
    rejected = []
    def grammar(prefix, run_id, target, flags, started_at, rules, facts):
        if target == A and len(prefix['records']) == 2:
            # Pure validator negative in an active scheduler. Remove only a
            # real committed suffix and do not supply a legal terminal fact.
            short = copy.deepcopy(prefix); short['records'].pop()
            altered = dict(facts, stop_reason=None, prefix_sha256=nt._b1_sha(short))
            token = nt._B1_PROJECTION.set((short, altered, flags, rules, started_at))
            try:
                with pytest.raises(br.BridgeError, match='MISSING_PRODUCER_RESULT'):
                    project(short, run_id, target, flags, started_at, rules, altered)
                rejected.append(True)
            finally:
                nt._B1_PROJECTION.reset(token)
        return project(prefix, run_id, target, flags, started_at, rules, facts)
    monkeypatch.setattr(br, '_normalize_native_prefix', grammar)
    req = request(pqc_run_id='b1-identical')
    rc, first = nb._execute_native_collectors_b1(nb._NativeCollectorA2Context(str(path), req))
    assert rc == 5 and first['hosts'][0]['terminal']['host_state'] == 'COMPLETE'
    new_path = path.with_name('second-provider')
    old_trace = path.with_name('trace'); new_trace = path.with_name('second-trace')
    new_path.write_text(path.read_text().replace(repr(str(old_trace)), repr(str(new_trace))))
    new_path.chmod(0o700)
    finish = nt._B1Session.finish
    def late(self, stop, cancelled, cleanup):
        os.kill(os.getpid(), signal.SIGTERM)
        return finish(self, stop, cancelled, cleanup)
    monkeypatch.setattr(nt._B1Session, 'finish', late)
    rc, second = nb._execute_native_collectors_b1(nb._NativeCollectorA2Context(str(new_path), req))
    assert rc == 7 and second['run_facts']['interrupted'] and len(rejected) == 2
    assert br.wire_bytes(first['hosts'][0]['prefix']) == br.wire_bytes(second['hosts'][0]['prefix'])
    assert first['hosts'][0]['terminal'] == second['hosts'][0]['terminal']
    assert first['manifest']['reason_code'] != second['manifest']['reason_code'] == 'INTERRUPTED'


@pytest.mark.parametrize('mode', ['metadata', 'openssl', 'accepted-deadline',
                                  'invalid-payload', 'replaced-proof',
                                  'prior-sealed', 'final-cleanup'])
def test_native_transport_b1_remote_interruption(native, monkeypatch, mode):
    """An actual joined remote interruption is not a Controller signal."""
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    import copy
    import signal
    from types import SimpleNamespace
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: common, B: common}), request())
    original_cfg = cfg.read_bytes()
    prior = mode in ('prior-sealed', 'final-cleanup')
    negative = mode in ('invalid-payload', 'replaced-proof')
    victim = B if prior else A
    pair = ((br.PLATFORM, 'metadata') if mode in ('metadata', 'invalid-payload', 'replaced-proof')
            else (br.OPENSSL, br._openssl_plan(flags)[0][1]))
    accepted_receipt = None
    dispatches, actual_seals, final_cancelled, commit_cancelled, sessions = [], {}, [], [], []

    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        host = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([host, producer, stage])+'\n')
        receipt = _a2_receipt(nt, producer, stage)
        if (host, producer, stage) == (victim, *pair):
            receipt.update(reason_code='INTERRUPTED', rc=-15, payload=None)
            if producer == br.PLATFORM:
                receipt['rpm_rc'] = None
            # Positive control: the exact canonical validator accepts the
            # clean interruption. The negative corrupts it only afterwards.
            nt._validator(producer, a2=True)(receipt, stage)
            if mode == 'invalid-payload':
                receipt['payload'] = {'unvalidated': True}
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)

    original_stage = nt._stage
    def observe_stage(ctx, run_id, host, stage, *args, **kwargs):
        dispatches.append((host, kwargs.get('producer', br.PLATFORM), stage))
        return original_stage(ctx, run_id, host, stage, *args, **kwargs)
    monkeypatch.setattr(nt, '_stage', observe_stage)

    original_accept = nt._B1Session.accept
    def observe_accept(self, host, proof, receipt):
        nonlocal accepted_receipt
        if receipt['reason_code'] == 'INTERRUPTED':
            assert host == victim and (proof.producer_id, proof.stage) == pair
            if mode == 'replaced-proof':
                # Same receipt bytes, but not the actual joined proof object.
                substitute = proof._replace(receipt=copy.deepcopy(receipt))
                return original_accept(self, host, substitute, substitute.receipt)
        answer = original_accept(self, host, proof, receipt)
        if receipt['reason_code'] == 'INTERRUPTED':
            accepted_receipt = copy.deepcopy(receipt)
            if mode == 'accepted-deadline':
                # Real deadline handler, after the original atomic accept
                # and before any failed record can commit.
                os.kill(os.getpid(), signal.SIGALRM)
        return answer
    monkeypatch.setattr(nt._B1Session, 'accept', observe_accept)

    original_commit = nt._B1Session.commit
    def observe_commit(self, host, record, cancelled):
        if record['reason_code'] == 'INTERRUPTED':
            commit_cancelled.append(cancelled())
        return original_commit(self, host, record, cancelled)
    monkeypatch.setattr(nt._B1Session, 'commit', observe_commit)

    original_seal = nt._B1Session.seal
    def observe_seal(self, host, stop, cancelled):
        terminal = original_seal(self, host, stop, cancelled)
        actual_seals[host] = copy.deepcopy(self.sealed[host])
        return terminal
    monkeypatch.setattr(nt._B1Session, 'seal', observe_seal)

    original_finish = nt._B1Session.finish
    def observe_finish(self, stop, cancelled, cleanup):
        sessions.append(self)
        final_cancelled.append(cancelled())
        return original_finish(self, stop, cancelled, cleanup)
    monkeypatch.setattr(nt._B1Session, 'finish', observe_finish)

    if mode == 'final-cleanup':
        original = nt.ctypes.CDLL(None, use_errno=True)
        changes = []
        def prctl(op, *args):
            result = original.prctl(op, *args)
            if op == 36:
                changes.append(op)
                if len(changes) == 2:
                    assert result == 0  # actual restoration, then fault seam
                    return -1
            return result
        monkeypatch.setattr(nt, 'ctypes', SimpleNamespace(CDLL=lambda *a, **k: SimpleNamespace(prctl=prctl),
            c_int=nt.ctypes.c_int, byref=nt.ctypes.byref))

    rc, result = nb._execute_native_collectors_b1(ctx)
    assert calls() == [['--list']] and cfg.read_bytes() == original_cfg
    assert final_cancelled == [False] and len(sessions) == 1 and sessions[0].finished
    sessions[0].validate(result, rc)
    run, manifest = result['run_facts'], result['manifest']
    assert manifest['run_state'] != 'COMPLETE'
    assert [r['terminal']['target_id'] for r in result['hosts']] == [A, B]
    trace = [tuple(json.loads(line)) for line in marker.read_text().splitlines()]
    assert trace == dispatches == [(r['terminal']['target_id'], s['producer_id'], s['stage'])
                                  for r in result['hosts'] for s in r['facts']['stages']
                                  if s['io_state'] == 'ENTERED']
    assert trace[-1] == (victim, *pair)
    assert len(trace) == (15 if prior else 0) + (1 if pair[0] == br.PLATFORM else len(nt.STAGES)+1)
    assert run['host_facts_sha256s'] == [nt._b1_sha(r['facts']) for r in result['hosts']]
    for host, row in zip((A, B), result['hosts']):
        assert actual_seals[host] == (row, nt._b1_sha(row['facts']))
    row = result['hosts'][int(prior)]
    records, stages = row['prefix']['records'], row['facts']['stages']
    fact, = (s for s in stages if (s['producer_id'], s['stage']) == pair)
    assert fact['start_state'] == 'STARTED' and fact['io_state'] == 'ENTERED'
    assert fact['local_cleanup'] == 'CONFIRMED' and fact['task_uuid']
    assert all(s['start_state'] == 'NOT_STARTED' and s['task_uuid'] is None
               for s in stages[fact['ordinal']+1:])
    if not prior:
        later = result['hosts'][1]
        assert later['terminal']['host_state'] == 'NOT_ATTEMPTED' and not later['terminal']['attempted']
        assert all(s['start_state'] == 'NOT_STARTED' for s in later['facts']['stages'])
        assert not later['prefix']['records'] and not later['evidence']['collections'] and not later['companions']
    if negative:
        assert rc == 6 and run['interrupted'] is False and run['stop_reason'] != 'INTERRUPTED'
        assert manifest['reason_code'] != 'INTERRUPTED' and run['cleanup_unconfirmed']
        assert accepted_receipt is None and fact['receipt_sha256'] is None and fact['record_index'] is None
        assert fact['remote_cleanup'] == 'UNCONFIRMED' and not records and not row['evidence']['collections']
        assert row['facts']['cleanup_unconfirmed'] and row['facts']['stop_reason'] == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert row['terminal']['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert not commit_cancelled
    else:
        assert rc == 7 and run['interrupted'] is True and run['stop_reason'] == 'INTERRUPTED'
        assert manifest['reason_code'] == 'INTERRUPTED' and row['facts']['stop_reason'] == 'INTERRUPTED'
        assert run['cleanup_unconfirmed'] == (mode == 'final-cleanup')
        assert not row['facts']['cleanup_unconfirmed'] and fact['remote_cleanup'] == 'CONFIRMED'
        assert fact['reason_code'] == 'INTERRUPTED' and fact['receipt_sha256'] == nt._b1_sha(accepted_receipt)
        if mode == 'accepted-deadline':
            assert fact['record_index'] is None and not commit_cancelled
            assert [r['producer_id'] for r in records] == [br.PLATFORM]
        else:
            assert commit_cancelled == [False] and fact['record_index'] == len(records)-1
            assert records[-1]['producer_id'] == pair[0] and records[-1]['reason_code'] == 'INTERRUPTED'
            assert records[-1]['snapshot'] is None and records[-1]['cleanup_confirmed'] is True
        if pair[0] == br.PLATFORM:
            assert not row['evidence']['collections'] and not row['companions']
        else:
            assert records[0]['producer_id'] == br.PLATFORM and records[0]['snapshot'] is not None
            assert row['evidence']['collections'] and row['terminal']['platform']['collection_ids']
            assert all(c['source']['source_kind'] == 'NATIVE_COLLECTOR' for c in row['evidence']['collections'])
    if prior:
        first = result['hosts'][0]
        # The all-collector fixture has a known SSH coverage gap. A safe
        # partial seal must be preserved just as a complete seal would be.
        assert first['terminal']['host_state'] == 'PARTIAL' and first['facts']['stop_reason'] is None
        assert first['evidence']['collections'] and first['companions']
        assert first['terminal']['platform']['collection_ids']
        assert all(first['facts'][key] for key in ('prefix_sha256', 'evidence_sha256',
                                                   'companions_sha256', 'outcomes_sha256', 'terminal_sha256'))
        # The whole prior seal (including evidence, refs, companions and all
        # digests) was compared to its independent deep copy above.
    with pytest.raises(nb.Denied):
        nb._execute_native_collectors_b1(ctx)


def test_native_transport_b2a_dependency_actual_packaging(native, monkeypatch):
    """Candidate's exact module and helper in actual B1 worker packaging."""
    import ast
    import base64
    import io
    import zipfile
    from tools import scan_collectors as br
    original_packaged = _a1_packaged

    def packaged(data, transport, **kwargs):
        producer, stage = original_packaged(data, transport, **kwargs)
        if producer in (br.SSH, br.CERT):
            tree = ast.parse(data.decode('utf-8'))
            fields = {k.arg: k.value for k in tree.body[-1].body[0].value.keywords}
            with zipfile.ZipFile(io.BytesIO(base64.b64decode(ast.literal_eval(fields['zip_data']), validate=True))) as archive:
                assert 'ansible/module_utils/basic.py' in archive.namelist()
        return producer, stage

    # _a1_packaged runs inside a Worker. Assert the extra dependency in that
    # process; the original lifecycle test checks actual join/record coverage.
    monkeypatch.setitem(globals(), '_a1_packaged', packaged)
    test_native_transport_b1_lifecycle(native, monkeypatch, 'all')


def _b2a_observe_replay(monkeypatch, captures):
    import copy
    from tools import batch_execution as nb, native_transport as nt, native_replay as replay, scan_collectors as br
    rules_raw = (ROOT / 'config/assessment_rules.yml').read_bytes()
    execute = nb._execute_native_collectors_b1

    def observed(ctx):
        rc, result = execute(ctx)
        assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
        before = copy.deepcopy(result)
        def denied(*a, **kw):
            raise AssertionError('Offline replay attempted execution or data I/O')
        with monkeypatch.context() as m:
            for name in ('_prepare', '_stage', '_worker', '_run', '_b1_rules', '_native_io'):
                m.setattr(nt, name, denied)
            m.setattr(Path, 'open', denied)
            p = replay._replay_run(result, rc, rules_raw=rules_raw)
            assert list(p) == result['scope']['target_ids']
            for row in result['hosts']:
                target = row['facts']['target_id']
                kw = dict(run_id=result['run_id'], scope=result['scope'],
                          started_at=result['run_facts']['started_at'], rules_raw=rules_raw, host=row)
                q = replay._replay_host(**kw)
                assert br.evidence._encode(p[target].document) == br.evidence._encode(q.document) == br.evidence._encode(row['evidence'])
                assert p[target].companions == q.companions == row['companions']
                assert p[target].outcomes == q.outcomes == {c['collector_id']: c for c in row['outcomes']}
                assert p[target].document is not row['evidence'] and p[target].companions is not row['companions']
                with pytest.raises(nb.Denied):
                    br._normalize_native_prefix(row['prefix'], result['run_id'], target,
                        result['scope']['flags'][target], result['run_facts']['started_at'],
                        br.assessment.load_rules(rules_raw), row['facts'])
        assert result == before
        captures.append((rc, result))
        return rc, result

    monkeypatch.setattr(nb, '_execute_native_collectors_b1', observed)
    return rules_raw


@pytest.mark.parametrize('mode', ['all', 'disabled', 'unknown', 'ordinary-platform', 'ordinary-rpm',
    'policy-ordinary-reader', 'policy-no-timeout', 'ssh-halt-timeout', 'cert-gap', 'cert-unavailable',
    'cert-ordinary', 'cancel-platform', 'cancel-accepted', 'unknown-cleanup', 'unknown-cancel'])
def test_native_transport_b2a_host_replay(native, monkeypatch, mode):
    captures = []
    _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_lifecycle(native, monkeypatch, mode)
    assert len(captures) == 1


@pytest.mark.parametrize('mode', ['normal', 'last-host-cancel', 'run-final-cleanup'])
def test_native_transport_b2a_run_replay(native, monkeypatch, mode):
    captures = []
    _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_multi_host_terminal(native, monkeypatch, mode)
    assert len(captures) == 1


@pytest.mark.parametrize('mode', ['metadata', 'accepted-deadline', 'prior-sealed', 'final-cleanup'])
def test_native_transport_b2a_remote_interruption(native, monkeypatch, mode):
    captures = []
    _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_remote_interruption(native, monkeypatch, mode)
    rc, run = captures[0]
    assert rc == 7 and run['run_facts']['interrupted'] is True


def test_native_transport_b2a_identical_prefix_terminal(native, monkeypatch):
    captures = []
    _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_identical_prefix_terminal_and_missing_stop(native, monkeypatch)
    assert [rc for rc, _ in captures] == [5, 7]


def test_native_transport_b2a_capacity_replay(native, monkeypatch):
    captures = []
    _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_facts_capacity_and_substitution(native, monkeypatch)
    assert len(captures[0][1]['hosts']) == 10


def test_native_transport_b2a_rehashed_rejections(native, monkeypatch):
    import copy
    from tools import native_replay as replay, native_transport as nt, scan_collectors as br
    captures = []
    rules_raw = _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_lifecycle(native, monkeypatch, 'all')
    rc, original = captures[0]
    row = original['hosts'][0]
    assert br.evidence._encode(row['evidence']) != br.evidence._canonical_bytes(row['evidence'])

    def rejected(change, *, rehash=False, alternate_rc=rc, raw=rules_raw):
        altered = copy.deepcopy(original)
        change(altered)
        if rehash:
            for i, h in enumerate(altered['hosts']):
                h['facts']['prefix_sha256'] = nt._b1_sha(h['prefix'])
                h['facts']['evidence_sha256'] = nt._b1_hash(br.evidence._encode(h['evidence']))
                for key in ('outcomes', 'companions', 'terminal'):
                    h['facts'][key+'_sha256'] = nt._b1_sha(h[key])
                altered['run_facts']['host_facts_sha256s'][i] = nt._b1_sha(h['facts'])
        before = copy.deepcopy(altered)
        with pytest.raises(br.BridgeError, match='^INVALID_NATIVE_RESULT$'):
            replay._replay_run(altered, alternate_rc, rules_raw=raw)
        assert altered == before

    rejected(lambda r: r['scope']['flags'][A].update({br.SSL: False}))
    rejected(lambda r: r['scope']['target_ids'].reverse())
    rejected(lambda r: r['scope']['limits'].update(forks=True))
    rejected(lambda r: r['hosts'].reverse())
    rejected(lambda r: r['hosts'].pop())
    rejected(lambda r: None, raw=rules_raw+b'\n')
    rejected(lambda r: None, alternate_rc=True)
    rejected(lambda r: r['run_facts'].update(finished_at='2000-01-01T00:00:00Z'))
    rejected(lambda r: r['hosts'][0]['facts'].update(sealed_at='2000-01-01T00:00:00Z'), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts'].update(cleanup_unconfirmed=True), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts'].update(ssh_local_halt=True), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts']['stages'][0].update(record_index=None), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts']['stages'][0].update(reason_code='COMMAND_FAILED'), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts']['stages'][0].update(task_uuid=r['hosts'][0]['facts']['stages'][1]['task_uuid']), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts']['stages'][0].update(stage='keys'), rehash=True)
    rejected(lambda r: r['hosts'][0]['prefix']['records'].pop(), rehash=True)
    rejected(lambda r: r['hosts'][0]['prefix']['records'][0].update(observed_at='2000-01-01T00:00:00Z'), rehash=True)
    rejected(lambda r: r['hosts'][0]['evidence']['run']['source'].update(source_kind='SYNTHETIC'), rehash=True)
    rejected(lambda r: r['hosts'][0]['evidence']['collections'].reverse(), rehash=True)
    rejected(lambda r: r['hosts'][0]['outcomes'].reverse(), rehash=True)
    rejected(lambda r: r['hosts'][0]['companions'].clear(), rehash=True)
    rejected(lambda r: r['hosts'][0]['terminal'].update(host_state='COMPLETE'), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts'].update(evidence_sha256=nt._b1_hash(br.evidence._canonical_bytes(row['evidence']))))
    rejected(lambda r: r['manifest'].update(reason_code='COMPLETE'))
    rejected(lambda r: next(s for s in r['hosts'][0]['facts']['stages'] if s['reason_code'] == 'NOT_SELECTED').update(reason_code='NOT_DISPATCHED'), rehash=True)
    rejected(lambda r: next(s for s in r['hosts'][0]['facts']['stages'] if s['reason_code'] == 'NOT_SELECTED').update(reason_code='STOPPED'), rehash=True)
    rejected(lambda r: r['hosts'][0]['facts'].update(extra='x'*16384), rehash=True)
    rejected(lambda r: r['run_facts'].update(extra='x'*4096))
    rejected(lambda r: r['run_facts']['host_facts_sha256s'].append('0'*64))
    rejected(lambda r: r['scope']['target_ids'].extend('extra-%d.example.invalid' % i for i in range(9)))


def _b2a_r1_reject(run, rc, rules_raw, *, host=None, label):
    import copy
    from tools import native_replay as replay, scan_collectors as br, native_transport as nt
    before = copy.deepcopy(run)
    attempts = [('run', lambda: replay._replay_run(run, rc, rules_raw=rules_raw))]
    if host is not None:
        attempts.append(('host', lambda: replay._replay_host(run_id=run['run_id'], scope=run['scope'],
            started_at=run['run_facts']['started_at'], rules_raw=rules_raw, host=run['hosts'][host])))
    missed = []
    for api, invoke in attempts:
        try:
            invoke()
        except br.BridgeError as exc:
            assert str(exc) == 'INVALID_NATIVE_RESULT'
        else:
            missed.append((label, api))
        assert run == before
        assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
    return missed


def _b2a_r1_reason_mutations(run, rc, rules_raw, producer, stage, reasons):
    import copy
    from tools import native_transport as nt
    missed = []
    for reason in reasons:
        altered = copy.deepcopy(run)
        row = altered['hosts'][0]
        fact, = (f for f in row['facts']['stages'] if (f['producer_id'], f['stage']) == (producer, stage))
        assert fact['receipt_sha256'] is not None and fact['reason_code'] == 'COMMAND_OK'
        # The digest claim remains unchanged: this is a known transition
        # contradiction, not an attempt to reconstruct a lost raw receipt.
        fact['reason_code'] = reason
        altered['run_facts']['host_facts_sha256s'][0] = nt._b1_sha(row['facts'])
        missed.extend(_b2a_r1_reject(altered, rc, rules_raw, host=0, label=reason))
    assert not missed, ('accepted impossible successor', missed)


def test_native_transport_b2a_r1_metadata_successor(native, monkeypatch):
    from tools import native_transport as nt, scan_collectors as br
    captures = []
    raw = _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_lifecycle(native, monkeypatch, 'cancel-accepted')
    rc, run = captures[0]
    row = run['hosts'][0]
    assert rc == 7 and not row['prefix']['records']
    assert [s['stage'] for s in row['facts']['stages'] if s['receipt_sha256'] is not None] == list(nt.STAGES)
    _b2a_r1_reason_mutations(run, rc, raw, br.PLATFORM, nt.STAGES[0], ('COMMAND_FAILED',))


def _b2a_r1_ssh_capture(native, monkeypatch, mode):
    import signal
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    a = _a1_flags(br.SSHD, br.KEYS, br.CERT_FLAG)
    b = _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **a), B: dict(common, **b)}), request())
    captures = []
    raw = _b2a_observe_replay(monkeypatch, captures)
    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        host = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([host, producer, stage])+'\n')
        receipt = _a2_receipt(nt, producer, stage)
        if host == A and producer == br.SSH:
            if mode == 'failed-record' and stage == 'keys':
                receipt.update(reason_code='INVALID_COMMAND_CONTRACT', rc=None, payload=None)
            elif stage == 'config' and mode in ('timeout', 'execution', 'output', 'cancel-halt'):
                reason = {'timeout': 'COMMAND_TIMEOUT', 'execution': 'COMMAND_FAILED',
                          'output': 'COMMAND_OUTPUT_LIMIT', 'cancel-halt': 'COMMAND_TIMEOUT'}[mode]
                receipt.update(reason_code=reason, rc=7, payload=None)
            nt._validator(producer, a2=True)(receipt, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    if mode in ('cancel', 'cancel-halt'):
        accept = nt._B1Session.accept
        def accepted(self, host, proof, receipt):
            accept(self, host, proof, receipt)
            if host == A and proof.producer_id == br.SSH and proof.stage == ('keys' if mode == 'cancel' else 'config'):
                os.kill(os.getpid(), signal.SIGTERM)
        monkeypatch.setattr(nt._B1Session, 'accept', accepted)
    if mode == 'guard':
        prepare = nt._prepare
        def guarded(ctx, name, stage, producer=br.PLATFORM):
            if nt._B1_ACTIVE.get() is not None and name == A and (producer, stage) == (br.SSH, 'keys'):
                raise nb.Denied(3, 'GUARD_REJECTED')
            return prepare(ctx, name, stage, producer)
        monkeypatch.setattr(nt, '_prepare', guarded)
    if mode == 'no-io':
        install = nt._install_worker_guard
        def guarded(ctx, prepared, stage, snapshot, slot, end, identity):
            if stage == 'keys':
                raise nb.Denied(3, 'GUARD_REJECTED')
            return install(ctx, prepared, stage, snapshot, slot, end, identity)
        monkeypatch.setattr(nt, '_install_worker_guard', guarded)
    rc, run = nb._execute_native_collectors_b1(ctx)
    assert captures == [(rc, run)] and calls() == [['--list']]
    row, other = run['hosts']
    trace = [tuple(json.loads(line)) for line in marker.read_text().splitlines()]
    assert trace == [(r['facts']['target_id'], s['producer_id'], s['stage']) for r in run['hosts']
                     for s in r['facts']['stages'] if s['io_state'] == 'ENTERED']
    own = [s for s in row['facts']['stages'] if s['producer_id'] == br.SSH]
    assert [s['stage'] for s in own] == ['config', 'keys']
    record = next((r for r in row['prefix']['records'] if r['producer_id'] == br.SSH), None)
    return rc, run, raw, row, other, own, record, trace


@pytest.mark.parametrize('mode', ['cancel', 'failed-record', 'guard', 'no-io'])
def test_native_transport_b2a_r1_ssh_successors(native, monkeypatch, mode):
    from tools import native_transport as nt, scan_collectors as br
    rc, run, raw, row, other, own, record, trace = _b2a_r1_ssh_capture(native, monkeypatch, mode)
    assert own[0]['receipt_sha256'] and own[0]['reason_code'] == 'COMMAND_OK'
    assert own[1]['reason_code'] not in nt._B1_PENDING
    if mode == 'cancel':
        assert rc == 7 and record is None and own[1]['receipt_sha256']
        assert all(s['record_index'] is None for s in own) and not row['facts']['ssh_local_halt']
    elif mode == 'failed-record':
        assert record['snapshot'] is None and record['reason_code'] == 'INVALID_COMMAND_CONTRACT'
        assert own[1]['receipt_sha256'] and own[1]['record_index'] is not None and own[0]['record_index'] is None
    else:
        assert record is None and own[1]['receipt_sha256'] is None
        assert own[1]['start_state'] == ('NOT_STARTED' if mode == 'guard' else 'STARTED')
        assert own[1]['io_state'] == 'NOT_ENTERED'
    reasons = tuple(k for k, v in br._SSH_ORDINARY_FAILURES.items() if v in ('TIMEOUT', 'EXECUTION_ERROR'))
    assert set(reasons) == {'COMMAND_TIMEOUT', 'COMMAND_START_FAILED', 'COMMAND_FAILED', 'COMMAND_IO_FAILED', 'RESIDUAL_PROCESS'}
    _b2a_r1_reason_mutations(run, rc, raw, br.SSH, 'config', reasons)


@pytest.mark.parametrize('mode', ['timeout', 'execution', 'output', 'cancel-halt'])
def test_native_transport_b2a_r1_ssh_positive(native, monkeypatch, mode):
    from tools import native_transport as nt, scan_collectors as br
    rc, run, raw, row, other, own, record, trace = _b2a_r1_ssh_capture(native, monkeypatch, mode)
    assert own[0]['receipt_sha256']
    if mode == 'cancel-halt':
        assert rc == 7 and record is None and not row['facts']['ssh_local_halt']
        assert own[0]['record_index'] is None and own[1]['reason_code'] in nt._B1_PENDING
        assert not other['terminal']['attempted']
    elif mode == 'output':
        assert own[0]['reason_code'] == 'COMMAND_OUTPUT_LIMIT' and own[1]['receipt_sha256']
        assert record['snapshot']['slots']['config']['reason'] == 'OUTPUT_LIMIT'
        assert not row['facts']['ssh_local_halt'] and (A, br.CERT, 'system') in trace
        assert other['terminal']['attempted']
    else:
        assert row['facts']['ssh_local_halt'] and row['facts']['stop_reason'] is None
        assert record['snapshot']['slots']['config']['reason'] == ('TIMEOUT' if mode == 'timeout' else 'EXECUTION_ERROR')
        assert own[1]['reason_code'] in nt._B1_PENDING and not own[1]['receipt_sha256']
        assert not any(h == A and (p == br.CERT or (p, s) == (br.SSH, 'keys')) for h, p, s in trace)
        assert other['terminal']['attempted'] and other['terminal']['host_state'] == 'COMPLETE'
        assert not run['run_facts']['interrupted'] and run['run_facts']['stop_reason'] is None


def test_native_transport_b2a_r1_cleanup_stop(native, monkeypatch):
    import copy
    from tools import batch_execution as nb
    captures = []
    raw = _b2a_observe_replay(monkeypatch, captures)
    test_native_transport_b1_multi_host_terminal(native, monkeypatch, 'normal')
    rc, run = captures[0]
    assert rc == 0 and len(run['hosts']) == 2 and all(not r['facts']['cleanup_unconfirmed'] for r in run['hosts'])
    missed = []
    for stop in ('REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'):
        altered = copy.deepcopy(run)
        altered['run_facts'].update(stop_reason=stop, interrupted=False, cleanup_unconfirmed=False)
        new_rc, altered['manifest'] = nb._native_b1_manifest(altered['scope'], [r['terminal'] for r in altered['hosts']], stop)
        assert new_rc == 5 and altered['hosts'] == run['hosts']
        assert altered['run_facts']['host_facts_sha256s'] == run['run_facts']['host_facts_sha256s']
        missed.extend(_b2a_r1_reject(altered, new_rc, raw, label=stop))
    assert not missed, ('accepted contradictory cleanup flag', missed)


def test_native_transport_b2a_r1_final_cleanup_only(native, monkeypatch):
    import copy
    from types import SimpleNamespace
    from tools import batch_execution as nb, native_transport as nt
    captures, seals, changes = [], {}, []
    _b2a_observe_replay(monkeypatch, captures)
    seal = nt._B1Session.seal
    def sealed(self, host, stop, cancelled):
        terminal = seal(self, host, stop, cancelled)
        seals[host] = copy.deepcopy(self.sealed[host])
        return terminal
    monkeypatch.setattr(nt._B1Session, 'seal', sealed)
    original = nt.ctypes.CDLL(None, use_errno=True)
    def prctl(op, *args):
        result = original.prctl(op, *args)
        if op == 36:
            changes.append(op)
            if len(changes) == 2:
                assert result == 0  # Restore successfully before simulating failure.
                return -1
        return result
    monkeypatch.setattr(nt, 'ctypes', SimpleNamespace(CDLL=lambda *a, **k: SimpleNamespace(prctl=prctl),
        c_int=nt.ctypes.c_int, byref=nt.ctypes.byref))
    # The existing normal test asserts RC0; observe its actual execution
    # with the fault seam here, without modifying the old test or assertions.
    from tools import scan_collectors as br
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    flags = _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: common, B: common}), request(pqc_run_id='b1-two-hosts'))
    def io(original, argv, in_data, *args, **kwargs):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        receipt = _a2_receipt(nt, producer, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    rc, run = nb._execute_native_collectors_b1(ctx)
    assert captures == [(rc, run)] and calls() == [['--list']] and len(changes) == 2
    facts = run['run_facts']
    assert rc == 5 and facts['stop_reason'] == 'CONTROLLER_CLEANUP_UNCONFIRMED'
    assert facts['cleanup_unconfirmed'] is True and facts['interrupted'] is False
    assert list(seals) == [A, B] and run['hosts'] == [seals[h][0] for h in (A, B)]
    assert facts['host_facts_sha256s'] == [seals[h][1] for h in (A, B)]
    assert all(r['terminal']['host_state'] == 'COMPLETE' and not r['facts']['cleanup_unconfirmed'] for r in run['hosts'])


def _b2b_snapshot(path):
    return {str(p.relative_to(path)): p.read_bytes() for p in path.rglob('*') if p.is_file()}


def _b2b_store_hooks(monkeypatch, store, *, fault=None):
    """Exercise only the real scheduler seam; never create a session grant."""
    import copy
    from tools import native_transport as nt, run_store as rs, run_store_v3 as v3
    state = {}
    collect, seal, finish = nt._collect_a1_host, nt._B1Session.seal, nt._B1Session.finish
    def reject(call, root):
        before = _b2b_snapshot(root)
        with pytest.raises(rs.StoreError): call()
        assert _b2b_snapshot(root) == before
        state.setdefault('rejected', []).append(True)
    def reserve(session):
        if 'writer' not in state:
            state['session'] = session
            state['writer'] = store._begin_native_v3(session=session)
        assert state['session'] is session
        return state['writer']
    def collecting(ctx, run_id, name, *args, session=None, **kwargs):
        if fault == 'touched-reserve':
            value = collect(ctx, run_id, name, *args, session=session, **kwargs)
            reject(lambda: store._begin_native_v3(session=session), store_path)
            return value
        writer = reserve(session)
        if fault == 'authority' and name == session.targets[0]:
            hid = next(h['host_id'] for h in writer.scope['hosts'] if h['target_id'] == name)
            root = store_path / run_id
            for call in (lambda: store._begin_native_v3(session=session),
                         lambda: store._begin_native_v3(session=copy.copy(session)),
                         lambda: store._begin_native_v3(session=session.scope),
                         lambda: writer._native_dispatch_intent('foreign.example.invalid'),
                         lambda: writer._native_dispatch_intent(session.targets[-1]),
                         lambda: writer._native_record_host(name), lambda: writer._native_finalize({}, 0),
                         lambda: writer.dispatch_intent(hid), lambda: rs.RunWriter.dispatch_intent(writer, hid),
                         lambda: writer.record_host({}, attempted=True, terminal={}),
                         lambda: writer.finalize(batch_raw=b'{}', batch_rc=0),
                         lambda: writer._set_journal(writer._j), lambda: writer._capacity_failure('CORE')):
                reject(call, root)
            with v3.Writer(os.dup(writer._fd), os.dup(writer._lock), writer._device, writer._j) as reader:
                for call in (lambda: reader._native_dispatch_intent(name), lambda: reader._native_record_host(name),
                             lambda: reader._native_finalize({}, 0), lambda: reader._prepare(None),
                             lambda: reader._persist(reader._fd, 'unexpected.json', b'{}')):
                    reject(call, root)
            with v3.Writer(os.dup(writer._fd), os.dup(writer._lock), writer._device, writer._j,
                           recovery_guard=lambda: None) as recovery:
                reject(lambda: recovery._native_dispatch_intent(name), root)
                reject(lambda: recovery._recover_unprepared(), root)
            before = _b2b_snapshot(root)
            pid = os.fork()
            if pid == 0:
                try:
                    for call in (lambda: writer._native_dispatch_intent(name),
                                 lambda: store._begin_native_v3(session=session)):
                        try: call()
                        except rs.StoreError: pass
                        else: os._exit(91)
                    os._exit(0)
                except BaseException: os._exit(92)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 0 and _b2b_snapshot(root) == before
            state['fork_rejected'] = True
        if fault != 'no-intent':
            writer._native_dispatch_intent(name)
        if fault == 'authority' and name == session.targets[0]:
            # Duplicate must not change the durable intent.
            reject(lambda: writer._native_dispatch_intent(name), store_path/run_id)
        return collect(ctx, run_id, name, *args, session=session, **kwargs)
    def sealing(session, name, stop, cancelled):
        if fault == 'touched-reserve': return seal(session, name, stop, cancelled)
        writer = reserve(session)
        value = seal(session, name, stop, cancelled)
        if fault in ('unprepared', 'no-intent', 'altered-row', 'foreign-rules', 'foreign-scope') and name != session.targets[0]:
            return value
        if fault in ('no-intent', 'altered-row', 'foreign-rules', 'foreign-scope'):
            row = session.sealed[name][0]
            root = store_path/session.run_id
            if fault == 'no-intent':
                reject(lambda: writer._native_record_host(name), root)
            elif fault == 'altered-row':
                before = row['terminal']['reason_code']; row['terminal']['reason_code'] = 'STOPPED'
                try: reject(lambda: writer._native_record_host(name), root)
                finally: row['terminal']['reason_code'] = before
            elif fault == 'foreign-rules':
                raw = session.rules_raw; session.rules_raw = raw+b'\n'
                try: reject(lambda: writer._native_record_host(name), root)
                finally: session.rules_raw = raw
            else:
                flags = session.scope['flags'][name]
                before = flags['pqc_collect_packages']; flags['pqc_collect_packages'] = not before
                try: reject(lambda: writer._native_record_host(name), root)
                finally: flags['pqc_collect_packages'] = before
            return value
        writer._native_record_host(name)
        return value
    def finishing(session, stop, cancelled, cleanup):
        value = finish(session, stop, cancelled, cleanup)
        rc, result = value
        state.update(rc=rc, result=result)
        if fault in ('prepared', 'marker', 'capacity', 'pin'):
            writer = state['writer']; root = store_path/session.run_id
            with monkeypatch.context() as m:
                if fault == 'prepared':
                    def fail_resume(*a, **k): raise rs.StoreError('FIXTURE_PREPARED')
                    m.setattr(v3.Writer, '_resume', fail_resume)
                elif fault == 'capacity':
                    m.setattr(v3, 'RAW_BYTES', 1000)
                else:
                    write = rs._write
                    def fail_marker(fd, name, raw, device, **kw):
                        if name == 'run_manifest.json':
                            guard = kw['before_publish']
                            def interrupted():
                                if fault == 'pin':
                                    # Retained FD/lock still point at the real run, but
                                    # the named identity has drifted at the marker boundary.
                                    (root/'.writer.lock').rename(root/'.writer.lock.fixture')
                                    (root/'.writer.lock').touch(mode=0o600)
                                    try: guard()
                                    finally:
                                        (root/'.writer.lock').unlink()
                                        (root/'.writer.lock.fixture').rename(root/'.writer.lock')
                                else:
                                    guard()
                                    raise OSError('fixture crash before marker')
                            kw['before_publish'] = interrupted
                        return write(fd, name, raw, device, **kw)
                    m.setattr(rs, '_write', fail_marker)
                with pytest.raises(rs.StoreError) as exc: writer._native_finalize(result, rc)
                state['publication_error'] = exc.value.code
            assert not (root/'run_manifest.json').exists()
        elif fault not in ('unprepared', 'post-reset', 'touched-reserve', 'no-intent',
                           'altered-row', 'foreign-rules', 'foreign-scope'):
            state['published'] = state['writer']._native_finalize(result, rc)
        return value
    store_path = state['root'] = Path(os.readlink(f'/proc/self/fd/{store._fd}'))
    monkeypatch.setattr(nt, '_collect_a1_host', collecting)
    monkeypatch.setattr(nt._B1Session, 'seal', sealing)
    monkeypatch.setattr(nt._B1Session, 'finish', finishing)
    return state


@pytest.mark.parametrize('mode', ['all', 'disabled', 'guard', 'ordinary-platform', 'ordinary-rpm',
    'cancel-accepted', 'unknown-cleanup', 'unknown-cancel', 'ssh-halt-timeout', 'mixed'])
def test_native_transport_b2b_publish(native, monkeypatch, tmp_path, mode):
    from tools import run_store as rs, run_store_v3 as v3, native_transport as nt, scan_collectors as br, evidence
    root = tmp_path/'private-store'; root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        state = _b2b_store_hooks(monkeypatch, store)
        try:
            test_native_transport_b1_lifecycle(native, monkeypatch, mode)
        finally:
            if 'writer' in state: state['writer'].close()
        result, rc, published = state['result'], state['rc'], state['published']
        assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
        assert published == store.open_v3(result['run_id'])
        assert published.manifest['run_kind'] == 'NATIVE_SCAN' and published.manifest['source'] == evidence._native_v3_source()
        assert published.manifest['batch_rc'] == rc and published.manifest['finished_at'] == result['run_facts']['finished_at']
        assert published.artifacts['native-run-facts.json'] == br.wire_bytes(result['run_facts'])
        for row in result['hosts']:
            hid = row['evidence']['hosts'][0]['host_id']; base = root/result['run_id']
            cp = rs._unseal((base/'checkpoints'/(hid+'.json')).read_bytes(), v3.CHECKPOINT_BYTES)
            assert evidence._encode(cp['document']) == evidence._encode(row['evidence'])
            assert nt._b1_hash(evidence._encode(cp['document'])) == row['facts']['evidence_sha256']
            assert published.artifacts[f'details/{hid}/{v3.NATIVE_PREFIX}.json'] == br.wire_bytes(row['prefix'])
            assert published.artifacts[f'details/{hid}/{v3.NATIVE_HOST_FACTS}.json'] == br.wire_bytes(row['facts'])
            assert next(h['terminal'] for h in published.manifest['hosts'] if h['host_id']==hid) == row['terminal']
        if mode == 'all':
            doc = result['hosts'][0]['evidence']
            assert evidence._encode(doc) != evidence._canonical_bytes(doc)
        import jsonschema
        jsonschema.Draft202012Validator(v3.manifest_schema_v3()).validate(published.manifest)
        with pytest.raises(rs.StoreError): store.recover_v3(result['run_id'])


def _b2b_no_ansible(root, rid, operation):
    """Fresh local Python, not the restored Ansible runtime or a stub."""
    import subprocess
    code = '''
import importlib.util, os, pathlib, sys
assert importlib.util.find_spec('ansible') is None and os.geteuid()!=0
sys.path.insert(0, sys.argv[1])
from tools import run_store, native_transport, batch_execution

def deny(*a, **kw):
    raise AssertionError('OFFLINE_STORE_ATTEMPTED_ACQUISITION')
for name in ('_prepare', '_stage', '_worker', '_run', '_b1_rules', '_native_io'):
    setattr(native_transport, name, deny)
batch_execution._execute_native_collectors_b1 = deny
root, rid, mode = sys.argv[2:]
with run_store.RunStore(pathlib.Path(root)) as s:
    if mode == 'recover':
        result = s.recover_v3(rid)
        assert result == s.open_v3(rid)
    else:
        result = s.open_v3(rid)
    assert result.manifest['run_kind'] == 'NATIVE_SCAN'
assert importlib.util.find_spec('ansible') is None and not any(n=='ansible' or n.startswith('ansible.') for n in sys.modules)
print('NO_ANSIBLE_NATIVE_STORE_PASS', mode, result.manifest['batch_rc'])
'''
    result = subprocess.run(['/opt/pyvenv/bin/python', '-I', '-B', '-c', code, str(ROOT), str(root), rid, operation],
        env=dict(PATH='/usr/bin:/bin', HOME=os.environ['HOME'], LC_ALL='C.UTF-8'), capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert 'NO_ANSIBLE_NATIVE_STORE_PASS '+operation in result.stdout
    print(result.stdout.strip())


@pytest.mark.parametrize('mode', ['normal', 'last-host-cancel', 'run-final-cleanup', 'run-final-only', 'ten'])
def test_native_transport_b2b_order_and_capacity(native, monkeypatch, tmp_path, mode):
    from tools import run_store as rs, run_store_v3 as v3, scan_collectors as br
    root = tmp_path/'native-store'; root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        state = _b2b_store_hooks(monkeypatch, store)
        try:
            if mode == 'ten': test_native_transport_b1_facts_capacity_and_substitution(native, monkeypatch)
            elif mode == 'run-final-only': test_native_transport_b2a_r1_final_cleanup_only(native, monkeypatch)
            else: test_native_transport_b1_multi_host_terminal(native, monkeypatch, mode)
        finally:
            if 'writer' in state: state['writer'].close()
        result = state['result']; rc = state['rc']; published = state['published']
        assert published == store.open_v3(result['run_id'])
        assert published.manifest['batch_rc'] == rc
        assert br.wire_bytes(result['run_facts']) == published.artifacts['native-run-facts.json']
        assert [r['facts']['target_id'] for r in result['hosts']] == result['scope']['target_ids']
        assert len(published.manifest['hosts']) == (10 if mode=='ten' else 2)
        if mode == 'normal':
            assert rc == 0
            _b2b_no_ansible(root, result['run_id'], 'open')
        elif mode == 'run-final-only': assert rc == 5
        elif mode in ('last-host-cancel', 'run-final-cleanup'): assert rc == 7
        if mode == 'ten':
            assert all(len([d for d in published.manifest['requirements']['details'] if d['host_id']==h['host_id']]) >= 2
                       for h in published.manifest['hosts'])
            assert len(published.artifacts) <= 77
            assert sum(map(len,published.artifacts.values())) <= v3.CORE_BYTES
            print('NATIVE_STORE_TEN_HOSTS', len(published.artifacts), sum(map(len,published.artifacts.values())))


@pytest.mark.parametrize('mode', ['prepared', 'marker', 'pin', 'unprepared', 'unprepared-no-intent', 'capacity'])
def test_native_transport_b2b_recovery(native, monkeypatch, tmp_path, mode):
    from tools import run_store as rs, run_store_v3 as v3
    root = tmp_path/'native-recovery'; root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        fault = 'unprepared' if mode.startswith('unprepared') else mode
        state = _b2b_store_hooks(monkeypatch, store, fault=fault)
        try:
            if mode == 'unprepared-no-intent': test_native_transport_b1_lifecycle(native, monkeypatch, 'all')
            else: test_native_transport_b1_multi_host_terminal(native, monkeypatch, 'normal')
        finally:
            if 'writer' in state: state['writer'].close()
        result, rc = state['result'], state['rc']; rid = result['run_id']; run = root/rid
        assert not (run/'run_manifest.json').exists()
        original = _b2b_snapshot(run/'checkpoints')
        assert len(original) == (1 if mode.startswith('unprepared') else 2)
        if mode == 'capacity':
            j = rs._unseal((run/'journal.json').read_bytes(), v3.MANIFEST_BYTES)
            assert j['blocked_capacity_stage'] == 'RAW_EVIDENCE' and state['publication_error'] == 'V3_CAPACITY_LIMIT'
        if mode in ('prepared', 'marker', 'pin'):
            plan = rs._unseal((run/'prepared.json').read_bytes(), v3.MANIFEST_BYTES)
            expected = plan['manifest']
            if mode=='pin': assert state['publication_error']=='RUN_IDENTITY_CHANGED'
        else: assert not (run/'prepared.json').exists()
        if mode == 'unprepared': _b2b_no_ansible(root, rid, 'recover')
        recovered = store.open_v3(rid) if mode=='unprepared' else store.recover_v3(rid)
        assert recovered == store.open_v3(rid) and _b2b_snapshot(run/'checkpoints') == original
        if mode in ('prepared','marker','pin'):
            assert recovered.manifest == expected and recovered.manifest['batch_rc'] == rc
            assert recovered.manifest['finished_at'] == result['run_facts']['finished_at']
        else:
            m = recovered.manifest
            assert m['recovery'] is True and m['finished_at'] is None and m['batch_rc'] is None
            assert all(n not in recovered.artifacts for n in ('native-run-facts.json','batch_manifest.json',
                       'assessed_evidence.json','assessment_rules.json','cff_projection.json'))
            assert dict(path='native-run-facts.json',reason_code='REQUIRED_ARTIFACT_MISSING') in m['missing_artifacts']
            if mode.startswith('unprepared'):
                first, second = sorted(m['hosts'], key=lambda h:h['target_id'])
                assert first['terminal'] == result['hosts'][0]['terminal']
                assert second['terminal'] is None and second['checkpoint_recorded_at'] is None
                assert (second['attempted'], second['host_state'],second['reason_code']) == (
                    (None,'ERROR','OUTCOME_UNKNOWN') if mode=='unprepared' else (False,'NOT_ATTEMPTED','NOT_ATTEMPTED'))
        with pytest.raises(rs.StoreError): store.recover_v3(rid)


@pytest.mark.parametrize('fault', ['authority', 'post-reset', 'touched-reserve', 'no-intent', 'altered-row', 'foreign-rules', 'foreign-scope'])
def test_native_transport_b2b_writer_denial(native, monkeypatch, tmp_path, fault):
    import copy
    from tools import native_transport as nt, native_replay as replay, run_store as rs
    root = tmp_path/'native-authority'; root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        original = nt._B1Session.__init__
        def before_active(session,*a,**kw):
            original(session,*a,**kw)
            assert nt._B1_ACTIVE.get() is None
            with pytest.raises(rs.StoreError):store._begin_native_v3(session=session)
            assert not list(root.iterdir())
        monkeypatch.setattr(nt._B1Session,'__init__',before_active)
        state = _b2b_store_hooks(monkeypatch,store,fault=fault)
        try:
            test_native_transport_b1_lifecycle(native,monkeypatch,'all')
            result = state['result'];rc=state['rc'];before=_b2b_snapshot(root)
            assert nt._B1_ACTIVE.get() is None
            raw=(ROOT/'config/assessment_rules.yml').read_bytes()
            projection=replay._replay_run(result,rc,rules_raw=raw)
            for value in (result,projection,next(iter(projection.values())),state.get('session')):
                with pytest.raises(rs.StoreError):store._begin_native_v3(session=value)
            if 'writer' in state:
                writer=state['writer']
                for call in (lambda:writer._native_finalize(result,rc),lambda:writer._native_dispatch_intent(A),
                             lambda:writer._native_record_host(A)):
                    with pytest.raises(rs.StoreError):call()
            assert _b2b_snapshot(root)==before
            if fault=='authority': assert state['fork_rejected'] and len(state['rejected'])>=16 and 'published' in state
            elif fault=='post-reset': assert not (root/result['run_id']/'run_manifest.json').exists()
            elif fault=='touched-reserve': assert not list(root.iterdir()) and state['rejected']
            else:
                assert state['rejected'] and not list((root/result['run_id']/'checkpoints').glob('*.json'))
        finally:
            if 'writer' in state:state['writer'].close()


@pytest.mark.parametrize('mode', ['ordinary','cancel','unknown-cleanup'])
def test_native_transport_b2b_selected_later(native, monkeypatch, tmp_path, mode):
    from tools import run_store as rs
    root=tmp_path/'later-store';root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        state=_b2b_store_hooks(monkeypatch,store)
        try: test_native_transport_b1_selected_later_host(native,monkeypatch,mode)
        finally:
            if 'writer' in state: state['writer'].close()
        result=state['result'];published=store.open_v3(result['run_id']);assert published==state['published']
        first,later=sorted(published.manifest['hosts'],key=lambda h:h['target_id'])
        assert first['dispatch_intent'] is True
        assert later['dispatch_intent'] is (mode=='ordinary')
        assert later['terminal']==result['hosts'][1]['terminal']
        if mode!='ordinary':
            # Even a fully resealed journal cannot assign an intent after a
            # known stop in the durable prefix. No write on failed open.
            run=root/result['run_id'];path=run/'journal.json';raw=path.read_bytes()
            from tools import run_store_v3 as v3
            j=rs._unseal(raw,v3.MANIFEST_BYTES)
            hid=later['host_id'];j['intents']=sorted([*j['intents'],hid]);j['intent_times'][hid]=later['checkpoint_recorded_at']
            path.write_bytes(rs._seal(j,v3.MANIFEST_BYTES))
            try:
                with pytest.raises(rs.StoreError):store.open_v3(result['run_id'])
            finally:path.write_bytes(raw)
            assert store.open_v3(result['run_id'])==published


def test_native_transport_b2b_public_deny(native):
    test_no_public_live_contract(native)


def _b2b_r1_namespace(path):
    """Include empty directories and modes, not just existing file bytes."""
    import stat
    return {str(p.relative_to(path)): (stat.S_IMODE(p.stat().st_mode),
            None if p.is_dir() else p.read_bytes()) for p in path.rglob('*')}


def test_native_transport_b2b_r1_operation_authority(native, monkeypatch, tmp_path):
    import copy
    from tools import run_store as rs, run_store_v3 as v3
    root = tmp_path/'native-transition'; root.mkdir(mode=0o700)
    seen = set()
    with rs.RunStore(root) as store:
        state = _b2b_store_hooks(monkeypatch, store)
        dispatch, intent, checkpoint = (v3.Writer._native_dispatch_intent,
                    v3.Writer._write_intent, v3.Writer._write_checkpoint)
        persist, prepare, finalize, write = (v3.Writer._persist, v3.Writer._prepare,
                    v3.Writer._native_finalize, rs._write)
        directory = v3.Writer._native_slot_directory
        def reject(w, call):
            before = _b2b_r1_namespace(root/w.run_id)
            with pytest.raises(rs.StoreError): call()
            assert _b2b_r1_namespace(root/w.run_id) == before
            assert not w._poisoned and not w._native_grant.revoked
        def other(w, hid):
            return next(h['host_id'] for h in w.scope['hosts'] if h['host_id'] != hid)
        def legacy(w, hid):
            for call in (lambda: rs.RunWriter.dispatch_intent(w, hid),
                         lambda: rs.RunWriter.record_host(w, {}, attempted=True),
                         lambda: rs.RunWriter.finalize(w, {}),
                         lambda: rs.RunWriter._recover_unprepared(w),
                         lambda: rs.RunWriter._prepare(w, None),
                         lambda: rs.RunWriter._resume(w),
                         lambda: w._recover_unprepared(), lambda: w._prepare(None),
                         lambda: w._resume(), lambda: w._capacity_failure('RAW_EVIDENCE'),
                         lambda: w._persist(w._fd, 'run_manifest.json', b'{}')):
                reject(w, call)
        def dispatching(w, target):
            if target == A:
                assert w._native_grant.session.targets == (A, B)
                hid = next(h['host_id'] for h in w.scope['hosts'] if h['target_id'] == B)
                def original_h_path():
                    with w._native_operation('intent'):
                        intent(w, hid)
                reject(w, original_h_path)
                reject(w, lambda: intent(w, hid))
                reject(w, lambda: checkpoint(w, hid, b'{}', None))
                legacy(w, hid); seen.add('H-path-denied')
            return dispatch(w, target)
        def intenting(w, hid):
            if 'intent' not in seen:
                bad = other(w, hid)
                reject(w, lambda: intent(w, bad))
                j = copy.deepcopy(w._j)
                j['intents'] = [bad]; j['intent_times'] = {bad: j['scope']['reserved_at']}
                reject(w, lambda: w._set_journal(j))
                reject(w, lambda: checkpoint(w, bad, b'{}', None))
                legacy(w, bad); seen.add('intent')
            return intent(w, hid)
        def recording(w, hid, sealed, validated):
            if 'record' not in seen:
                reject(w, lambda: checkpoint(w, other(w, hid), sealed, validated))
                reject(w, lambda: checkpoint(w, hid, sealed+b'\n', validated))
                alternate = rs._unseal(sealed, v3.CHECKPOINT_BYTES)
                alternate['checkpoint_recorded_at'] = '2026-01-01T00:00:00Z'
                reject(w, lambda: checkpoint(w, hid, rs._seal(alternate, v3.CHECKPOINT_BYTES), validated))
                reject(w, lambda: checkpoint(w, hid, sealed, None))
                reject(w, lambda: intent(w, hid)); legacy(w, hid); seen.add('record')
            return checkpoint(w, hid, sealed, validated)
        def persisting(w, fd, name, raw, **kw):
            tx = w._native_transition
            if tx is not None and 'persist-'+tx.step not in seen:
                reject(w, lambda: persist(w, fd, name, raw+b'\n', **kw))
                reject(w, lambda: persist(w, fd, 'unexpected.json', raw, **kw))
                reject(w, lambda: persist(w, fd, name, raw, guard=lambda: None, **kw))
                if fd != w._fd:
                    reject(w, lambda: persist(w, w._fd, name, raw, **kw))
                seen.add('persist-'+tx.step)
            return persist(w, fd, name, raw, **kw)
        def slot_directory(w, parts, *, staged, create=False):
            step = 'directory-'+w._native_transition.step
            if step not in seen:
                def wrong_path():
                    with directory(w, ('unexpected',), staged=staged, create=True): pass
                reject(w, wrong_path)
                reject(w, lambda: persist(w, w._fd, 'run_manifest.json', b'{}'))
                seen.add(step)
            return directory(w, parts, staged=staged, create=create)
        def preparing(w, result):
            if result is None or w._native_transition is None or w._native_transition.step != 'prepare':
                return prepare(w, result)
            reject(w, lambda: prepare(w, result._replace(artifacts=dict(result.artifacts))))
            bad = dict(result.artifacts); bad[next(iter(bad))] = b'wrong'
            reject(w, lambda: prepare(w, result._replace(artifacts=bad)))
            reject(w, lambda: w._resume(verified=result))
            reject(w, lambda: w._recover_unprepared())
            seen.add('wrong-result')
            return prepare(w, result)
        def finalizing(w, result, rc):
            altered = copy.deepcopy(result); altered['run_facts']['finished_at'] = '2020-01-01T00:00:00Z'
            reject(w, lambda: finalize(w, altered, rc))
            reject(w, lambda: finalize(w, result, False))
            seen.add('wrong-finish')
            return finalize(w, result, rc)
        def writing(fd, name, raw, device, **kw):
            w = state.get('writer'); tx = w._native_transition if w else None
            if tx is not None and tx.pending is not None and 'before_publish' in kw:
                step = 'commit-'+tx.step
                if step not in seen:
                    check = kw['before_publish']; replacement = kw.get('replace_journal', False)
                    def guarded():
                        # The actual temporary inode is already durable here.
                        # Even an exact replay of the in-flight write must fail.
                        reject(w, lambda: persist(w, fd, name, raw, replace_journal=replacement))
                        reject(w, lambda: persist(w, fd, name, raw+b'\n', replace_journal=replacement))
                        reject(w, lambda: persist(w, fd, 'unexpected.json', raw))
                        seen.add(step); check()
                    kw['before_publish'] = guarded
            return write(fd, name, raw, device, **kw)
        for name, fn in (('_native_dispatch_intent', dispatching), ('_write_intent', intenting),
                         ('_write_checkpoint', recording), ('_persist', persisting),
                         ('_native_slot_directory', slot_directory),
                         ('_prepare', preparing), ('_native_finalize', finalizing)):
            monkeypatch.setattr(v3.Writer, name, fn)
        monkeypatch.setattr(rs, '_write', writing)
        try:
            test_native_transport_b1_multi_host_terminal(native, monkeypatch, 'normal')
            state['writer'].close()
            assert state['published'] == store.open_v3(state['result']['run_id'])
            assert {'directory-staging','directory-moving','H-path-denied','intent','record','wrong-finish','wrong-result',
                    'persist-intent','persist-record','persist-staging','persist-prepared','persist-marker','commit-intent','commit-record',
                    'commit-staging','commit-prepared','commit-marker'} <= seen
        finally:
            if 'writer' in state: state['writer'].close()


def test_native_transport_b2b_r1_mandatory_marker_validation(native, monkeypatch, tmp_path):
    from tools import native_transport as nt, run_store as rs, run_store_v3 as v3
    root = tmp_path/'native-final-validation'; root.mkdir(mode=0o700)
    with rs.RunStore(root) as store:
        state = _b2b_store_hooks(monkeypatch, store)
        validate, write, finalize = nt._B1Session.validate, rs._write, v3.Writer._native_finalize
        boundary = False; checks = []
        def validating(session, result, rc):
            if boundary:
                checks.append(True)
                return validate(session, result, rc+1)
            return validate(session, result, rc)
        def writing(fd, name, raw, device, **kw):
            if name == 'run_manifest.json':
                original = kw['before_publish']
                def interrupted():
                    nonlocal boundary
                    boundary = True
                    try: original()
                    finally: boundary = False
                kw['before_publish'] = interrupted
            return write(fd, name, raw, device, **kw)
        def finalizing(w, result, rc):
            # Real finish, both durable checkpoints; inject a wrong RC into
            # actual B1 validation only at the real marker commit boundary.
            with monkeypatch.context() as mp:
                mp.setattr(nt._B1Session, 'validate', validating)
                mp.setattr(rs, '_write', writing)
                with pytest.raises(rs.StoreError, match='NATIVE_CHECKPOINT_MISMATCH'):
                    finalize(w, result, rc)
            assert checks and not (root/w.run_id/'run_manifest.json').exists()
            assert (root/w.run_id/'prepared.json').is_file()
        monkeypatch.setattr(v3.Writer, '_native_finalize', finalizing)
        try:
            test_native_transport_b1_multi_host_terminal(native, monkeypatch, 'normal')
        finally:
            if 'writer' in state: state['writer'].close()
        rid = state['result']['run_id']; run = root/rid
        checkpoints = _b2b_r1_namespace(run/'checkpoints')
        plan = rs._unseal((run/'prepared.json').read_bytes(), v3.MANIFEST_BYTES)
        recovered = store.recover_v3(rid)
        assert recovered == store.open_v3(rid) and recovered.manifest == plan['manifest']
        assert _b2b_r1_namespace(run/'checkpoints') == checkpoints


@pytest.mark.parametrize('mode', ['reservation-lock', 'writer-handoff', 'reservation-inflight',
                                 'intent-temp', 'intent-inflight', 'reservation-close', 'normal'])
def test_native_transport_b3_storage_ownership(native, monkeypatch, tmp_path, mode):
    """Exercise the native Store lease in the real B1 session before dispatch.

    This is a Store-level test, not a substitute for the product B3 scheduler.
    Only the deadline at a real I/O seam is shortened.
    """
    import errno
    import fcntl
    from tools import batch_execution as nb, native_transport as nt
    from tools import run_store as rs, run_store_v3 as v3, scan_collectors as br
    source, calls, request, _, marker, _ = native
    _a2_reset(monkeypatch, nb)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    flags = _a1_flags(br.PACKAGES)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **flags),
        B: dict(common, **_a1_flags())}), request(pqc_run_id='b3-storage-ownership'))
    root = tmp_path/'private-store'; root.mkdir(mode=0o700)
    run = root/'b3-storage-ownership'
    seen = {'writes': [], 'fds': [], 'phase': 'reserve'}
    def expire():
        lease = rs._STORAGE_LEASE.get()
        assert type(lease) is v3._NativeStorageBudget and lease.end > time.monotonic()
        lease.end = time.monotonic() - 1
        seen['expired'] = True
    def capture(fd):
        st = os.fstat(fd)
        seen['fds'].append((fd, st.st_dev, st.st_ino))
    lock_file, write, new_file, replace, rename, close = (rs._lock_file, rs._write,
        rs._new_file, os.replace, rs._rename_noreplace, os.close)
    def locked(parent, name, device, **kw):
        fd = lock_file(parent, name, device, **kw)
        if name == '.reservation.lock':
            seen['reservation_fd'] = fd
            capture(fd)
            if mode == 'reservation-lock': expire()
        return fd
    def written(parent, name, raw, device, **kw):
        assert not seen.get('expired'), 'new Store write after expiry'
        seen['writes'].append(name)
        return write(parent, name, raw, device, **kw)
    def new(parent, name, device, **kw):
        fd = new_file(parent, name, device, **kw)
        if mode == 'intent-temp' and seen['phase'] == 'intent' and kw.get('temporary'):
            capture(fd[0]); seen['temp'] = name; expire()
        return fd
    def renamed(src_fd, src, dst_fd, dst):
        out = rename(src_fd, src, dst_fd, dst)
        if mode == 'reservation-inflight' and dst == v3.v2.FROZEN_FILE:
            expire()
        return out
    def replaced(src, dst, **kw):
        out = replace(src, dst, **kw)
        if mode == 'intent-inflight' and dst == 'journal.json': expire()
        return out
    def closed(fd):
        out = close(fd)
        if fd == seen.get('reservation_fd') and seen['phase'] == 'reserve' and not seen.get('root_closed'):
            seen['root_closed'] = True
            if mode == 'writer-handoff': expire()
            if mode == 'reservation-close': raise OSError(errno.EIO, 'synthetic close uncertainty')
        return out
    bind = v3._NativeGrant.bind
    def bound(grant, writer):
        out = bind(grant, writer)
        seen['writer'] = writer
        capture(writer._fd); capture(writer._lock)
        return out
    class Done(BaseException): pass
    with rs.RunStore(root) as store:
        root_st = os.fstat(store._fd)
        def at_collect(ctx, rid, name, *args, session=None, **kwargs):
            assert name == A and nt._B1_ACTIVE.get() is session
            budget = v3._NativeStorageBudget(store, session)
            with monkeypatch.context() as mp:
                mp.setattr(rs, '_lock_file', locked)
                mp.setattr(rs, '_write', written)
                mp.setattr(rs, '_new_file', new)
                mp.setattr(rs, '_rename_noreplace', renamed)
                mp.setattr(os, 'replace', replaced)
                mp.setattr(os, 'close', closed)
                mp.setattr(v3._NativeGrant, 'bind', bound)
                writer = None
                try:
                    with budget.operation(horizon=time.monotonic()+30):
                        writer = store._begin_native_v3(session=session)
                    assert budget.remaining < 1200 and not budget.failed
                    seen['before'] = (run/'journal.json').read_bytes()
                    seen['phase'] = 'intent'
                    with pytest.raises(rs.StoreError, match='NATIVE_WRITER_AUTHORITY'):
                        writer._native_dispatch_intent(name)  # No unbounded B3 path.
                    with budget.operation(horizon=time.monotonic()+30):
                        writer._native_dispatch_intent(name)
                    assert mode == 'normal'
                except rs.StoreError as exc:
                    assert mode != 'normal'
                    assert exc.code == ('STORE_CLOSE_UNCONFIRMED' if mode == 'reservation-close' else 'STORAGE_DEADLINE')
                    assert budget.failed
                finally:
                    if writer is not None: writer.close()
                assert rs._STORAGE_LEASE.get() is None and budget.end is None
            raise Done
        monkeypatch.setattr(nt, '_collect_a1_host', at_collect)
        with pytest.raises(Done): nb._execute_native_collectors_b1(ctx)
        assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
        assert os.fstat(store._fd).st_ino == root_st.st_ino
        assert calls() == [['--list']] and not marker.exists()
        for fd, dev, ino in seen['fds']:
            try: st = os.fstat(fd)
            except OSError as exc: assert exc.errno == errno.EBADF
            else: assert (st.st_dev, st.st_ino) != (dev, ino), 'owned inode still open'
        assert not list(root.rglob('.tmp-*'))
        assert not (run/'run_manifest.json').exists()
        if mode == 'reservation-lock':
            assert not run.exists() and seen['writes'] == []
        elif mode == 'reservation-inflight':
            assert seen['writes'] == [v3.v2.FROZEN_FILE] and not (run/'journal.json').exists()
        else:
            assert seen['writer']._fd is None and seen['writer']._lock is None
            assert seen['writer']._native_grant.revoked
            assert (run/'journal.json').is_file()
            fd = os.open(run/'.writer.lock', os.O_RDWR | os.O_NOFOLLOW)
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally: os.close(fd)
            if mode == 'intent-temp':
                assert (run/'journal.json').read_bytes() == seen['before']
            if mode in ('intent-inflight', 'normal'):
                assert (run/'journal.json').read_bytes() != seen['before']
                recovered = store.recover_v3('b3-storage-ownership')
                statuses = {row['target_id']: (row['attempt_status'], row['reason_code']) for row in recovered.manifest['hosts']}
                assert statuses == {A: ('UNKNOWN', 'OUTCOME_UNKNOWN'), B: ('NOT_ATTEMPTED', 'NOT_ATTEMPTED')}
                assert recovered == store.open_v3('b3-storage-ownership')


@pytest.mark.parametrize('mode', ['all', 'disabled', 'mixed', 'ordinary', 'ssh-halt',
                                 'cancel', 'reserve-cancel', 'intent-cancel', 'checkpoint-cancel',
                                 'unknown-cleanup', 'late', 'pre-admit', 'horizon'])
def test_native_transport_b3_workflow(native, monkeypatch, tmp_path, mode):
    """Call the product workflow, observing (never replacing) its real seams."""
    import errno
    import fcntl
    import signal
    import ctypes
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from tools import run_store as rs, run_store_v3 as v3, scan_workflow as sw, evidence
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    all_flags = _a1_flags(br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)
    first = _a1_flags() if mode in ('disabled', 'mixed') else all_flags
    second = _a1_flags() if mode == 'disabled' else _a1_flags(br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **first),
        B: dict(common, **second)}), request(pqc_run_id='b3-product'))
    root = tmp_path/'private-store'; root.mkdir(mode=0o700)
    run = root/'b3-product'
    journal = lambda: rs._unseal((run/'journal.json').read_bytes(), v3.MANIFEST_BYTES)
    events, observed, budgets, writer_ref, child_fds, starts = [], [], [], [], [], []
    original_cfg = cfg.read_bytes()
    def io(original, argv, in_data, *args, **kw):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([target, producer, stage])+'\n')
        if mode == 'ordinary' and target == A and producer == br.PLATFORM and stage == 'metadata':
            receipt = _a1_receipt(nt, producer, stage, failure='ordinary')
        else:
            receipt = _a2_receipt(nt, producer, stage, 'ssh-halt-timeout' if mode == 'ssh-halt' and target == A else
                                  'unknown-cleanup' if mode == 'unknown-cleanup' and target == A and producer == br.CERT else 'all')
        return 0, json.dumps(dict(changed=False, invocation={'module_args':{'stage':stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    original_reserve = rs.RunStore._begin_native_v3
    def reserve(store, *, session):
        assert nt._B1_ACTIVE.get() is session and not session.sealed and not session.uuids
        assert type(rs._STORAGE_LEASE.get()) is v3._NativeStorageBudget
        w = original_reserve(store, session=session)
        writer_ref.append(w); events.append('reserve')
        assert journal()['intents'] == []
        if mode == 'reserve-cancel': os.kill(os.getpid(), signal.SIGTERM)
        return w
    monkeypatch.setattr(rs.RunStore, '_begin_native_v3', reserve)
    original_intent = v3.Writer._native_dispatch_intent
    def intent(w, name):
        assert nt._B1_ACTIVE.get() is w._native_grant.session and w is writer_ref[0]
        assert not rs._STORAGE_LEASE.get().failed
        answer = original_intent(w, name)
        events.append('intent:'+name)
        if mode == 'intent-cancel': os.kill(os.getpid(), signal.SIGINT)
        return answer
    monkeypatch.setattr(v3.Writer, '_native_dispatch_intent', intent)
    original_record = v3.Writer._native_record_host
    def record(w, name):
        assert name in w._native_grant.session.sealed
        answer = original_record(w, name)
        hid = next(h['host_id'] for h in journal()['scope']['hosts'] if h['target_id'] == name)
        assert (run/'checkpoints'/(hid+'.json')).is_file()
        events.append('record:'+name)
        if mode == 'checkpoint-cancel' and name == A: os.kill(os.getpid(), signal.SIGTERM)
        if mode == 'horizon' and name == A:
            # Only the scheduler clock advances; storage budget is unchanged.
            from types import SimpleNamespace
            clock = nt.time
            monkeypatch.setattr(nt, 'time', SimpleNamespace(monotonic=lambda: clock.monotonic()+100000))
        return answer
    monkeypatch.setattr(v3.Writer, '_native_record_host', record)
    original_finish = nt._B1Session.finish
    def finish(session, *args):
        assert events[-1] == 'record:'+B and len(list((run/'checkpoints').glob('*.json'))) == 2
        value = original_finish(session, *args)
        observed.append(value); events.append('finish')
        if mode == 'pre-admit': os.kill(os.getpid(), signal.SIGTERM)
        return value
    monkeypatch.setattr(nt._B1Session, 'finish', finish)
    original_finalize = v3.Writer._native_finalize
    def finalize(w, result, rc):
        assert nt._B1_ACTIVE.get() is w._native_grant.session and w._native_grant.session.finished
        assert observed == [(rc, result)]
        events.append('finalize')
        if mode == 'late': os.kill(os.getpid(), signal.SIGINT)
        return original_finalize(w, result, rc)
    monkeypatch.setattr(v3.Writer, '_native_finalize', finalize)
    original_close = v3.Writer.close
    def close(w):
        if w in writer_ref: events.append('close')
        return original_close(w)
    monkeypatch.setattr(v3.Writer, 'close', close)
    import contextlib
    operation = v3._NativeStorageBudget.operation
    @contextlib.contextmanager
    def timed(budget, **kw):
        before = budget.remaining
        start = time.monotonic()
        with operation(budget, **kw):
            assert budget.end <= start + before + .02
            if kw.get('horizon') is not None:
                assert budget.end <= kw['horizon'] and budget.end <= start + 30.02
            yield
        after = budget.remaining
        assert after < before
        budgets.append((before, after))
    monkeypatch.setattr(v3._NativeStorageBudget, 'operation', timed)
    original_worker = nt._worker
    def worker(*args, **kw):
        isolation = kw['isolation']; w = writer_ref[0]
        parent, fds, ack = isolation
        assert parent == os.getpid() and ack.value == 0
        child_fds[:] = fds
        instance = original_worker(*args, **kw)
        start = instance.start
        def launched():
            name = instance._host.name
            assert events[0] == 'reserve' and 'intent:'+name in events
            if name == B: assert 'record:'+A in events
            assert len(journal()['intents']) == (2 if name == B and 'intent:'+A in events else 1)
            assert [(fd, sw._identity(os.fstat(fd))) for fd, _ in fds] == list(fds)
            probe = os.open('.writer.lock', os.O_RDWR | os.O_NOFOLLOW, dir_fd=w._fd)
            try:
                with pytest.raises(BlockingIOError): fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally: os.close(probe)
            starts.append((name, ack)); return start()
        instance.start = launched
        return instance
    monkeypatch.setattr(nt, '_worker', worker)
    original_guard = nt._install_worker_guard
    def guarded(*args, **kw):
        assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
        for fd, _ in child_fds:
            try: os.fstat(fd)
            except OSError as exc: assert exc.errno == errno.EBADF
            else: pytest.fail('inherited Store FD still open before native guard')
        return original_guard(*args, **kw)
    monkeypatch.setattr(nt, '_install_worker_guard', guarded)
    if mode == 'cancel':
        original_commit = nt._B1Session.commit
        def commit(session, name, record, cancelled):
            out = original_commit(session, name, record, cancelled)
            if out and name == A and record['producer_id'] == br.PLATFORM:
                os.kill(os.getpid(), signal.SIGTERM)
            return out
        monkeypatch.setattr(nt._B1Session, 'commit', commit)
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    libc = ctypes.CDLL(None, use_errno=True); old, new = ctypes.c_int(), ctypes.c_int()
    assert libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0
    with rs.RunStore(root) as store:
        root_id = sw._identity(os.fstat(store._fd))
        if mode == 'pre-admit':
            with pytest.raises(sw._WorkflowError) as exc:
                sw._execute_native_scan_workflow(ctx, store)
            assert exc.value.reason == 'PERSISTENCE_CANCELLED' and exc.value.batch_rc == observed[0][0]
            assert not exc.value.publication_unconfirmed and 'finalize' not in events
            assert not (run/'run_manifest.json').exists()
        else:
            answer = sw._execute_native_scan_workflow(ctx, store)
            assert type(answer) is sw._Result and type(answer.published) is rs.PublishedRun
            rc, original_result = observed[0]
            assert answer.batch_rc == rc and answer.batch_manifest == original_result['manifest']
            assert answer.published == store.open_v3('b3-product')
            assert answer.published.manifest['source'] == evidence._native_v3_source()
            assert answer.late_interrupted == (mode == 'late')
            for row in original_result['hosts']:
                hid = row['evidence']['hosts'][0]['host_id']
                assert answer.published.artifacts[f'details/{hid}/{v3.NATIVE_PREFIX}.json'] == br.wire_bytes(row['prefix'])
                assert answer.published.artifacts[f'details/{hid}/{v3.NATIVE_HOST_FACTS}.json'] == br.wire_bytes(row['facts'])
            assert answer.published.artifacts['native-run-facts.json'] == br.wire_bytes(original_result['run_facts'])
            assert events[-3:] == ['finish','finalize','close']
            if mode in ('cancel','reserve-cancel','intent-cancel','checkpoint-cancel'):
                assert rc == 7 and original_result['run_facts']['interrupted']
                assert not any(name == B for name, _ in starts)
            if mode in ('disabled','reserve-cancel','intent-cancel'):
                assert not starts and not marker.exists()
            if mode == 'all':
                assert len(original_result['hosts'][0]['prefix']['records']) == 5
                assert {name for name, _ in starts} == {A,B}
            if mode == 'horizon':
                assert original_result['run_facts']['stop_reason'] == 'CONTROLLER_TIMEOUT'
                assert 'intent:'+B not in events and all(name == A for name, _ in starts)
                assert original_result['hosts'][1]['terminal']['attempted'] is False
            if mode == 'ordinary':
                assert original_result['hosts'][0]['prefix']['records'][0]['snapshot'] is None
                assert any(name == B for name, _ in starts)
            if mode == 'unknown-cleanup':
                assert rc == 6 and original_result['run_facts']['cleanup_unconfirmed']
                assert not any(name == B for name, _ in starts)
            if mode == 'ssh-halt':
                assert original_result['hosts'][0]['facts']['ssh_local_halt']
                assert any(name == B for name, _ in starts)
        assert sw._identity(os.fstat(store._fd)) == root_id
        assert writer_ref[0]._fd is None and writer_ref[0]._lock is None
        assert writer_ref[0]._native_grant.revoked
        assert all(a.value == 1 for _, a in starts)
        assert all(a[1] == b[0] for a,b in zip(budgets,budgets[1:]))
        assert events.count('reserve') == events.count('finish') == events.count('close') == 1
        assert events.count('record:'+A) == events.count('record:'+B) == 1
        with pytest.raises(nb.Denied): sw._execute_native_scan_workflow(ctx, store)
    assert rs._STORAGE_LEASE.get() is None and nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None
    assert nt._B3_CREATED_WORKER.get() is None and signal.getitimer(signal.ITIMER_REAL) == (0.0,0.0)
    assert handlers == {s:signal.getsignal(s) for s in handlers}
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == mask
    assert libc.prctl(37, ctypes.byref(new), 0, 0, 0) == 0 and new.value == old.value
    assert calls() == [['--list']] and cfg.read_bytes() == original_cfg


@pytest.mark.parametrize('mode', ['reserve-io', 'root-alias', 'wrong-fork', 'fd-drift',
    'intent-io', 'intent-deadline', 'child-identity', 'child-no-confirm',
    'start-before', 'start-after', 'checkpoint-first', 'checkpoint-second',
    'checkpoint-deadline', 'cumulative-deadline', 'marker-before', 'marker-deadline',
    'capacity', 'close-uncertain', 'pin-drift', 'dir-dup-deadline', 'temp-ordinary-error', 'rc7-marker'])
def test_native_transport_b3_fail_closed(native, monkeypatch, tmp_path, mode):
    """Inject bounded faults into actual product operations and verify recovery."""
    import ctypes
    import errno
    import fcntl
    import signal
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from tools import run_store as rs, run_store_v3 as v3, scan_workflow as sw
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    flags = _a1_flags(br.PACKAGES)
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **flags),
        B: dict(common, **flags)}), request(pqc_run_id='b3-fail-closed'))
    root = tmp_path/'private-store'; root.mkdir(mode=0o700)
    run = root/'b3-fail-closed'
    seen = {'starts': [], 'writers': [], 'writes': [], 'finished': [], 'records': [], 'intents': [], 'workers': []}
    def io(original, argv, in_data, *args, **kw):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out: out.write(json.dumps([target, producer, stage])+'\n')
        return 0, json.dumps(dict(changed=False, invocation={'module_args':{'stage':stage}},
            receipt=_a2_receipt(nt, producer, stage, 'all'))).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    bind = v3._NativeGrant.bind
    def bound(grant, writer):
        out = bind(grant, writer)
        seen['writers'].append((writer, writer._fd, writer._lock))
        return out
    monkeypatch.setattr(v3._NativeGrant, 'bind', bound)
    def expire():
        lease = rs._STORAGE_LEASE.get()
        assert type(lease) is v3._NativeStorageBudget
        lease.end = time.monotonic()-1
        seen['expired'] = True
    write, rename, replace = rs._write, rs._rename_noreplace, os.replace
    if mode == 'dir-dup-deadline':
        dup = os.dup
        def duplicated(fd):
            out = dup(fd)
            if rs._STORAGE_LEASE.get() is not None and not seen.get('expired'):
                seen['dup_fd'] = out; expire()
            return out
        monkeypatch.setattr(os, 'dup', duplicated)
    if mode == 'temp-ordinary-error':
        chmod = os.fchmod
        def changed(fd, value):
            if rs._STORAGE_LEASE.get() is not None and seen['intents'] and not seen.get('recording'):
                seen['temp_fd'] = fd
                raise OSError(errno.EIO, 'synthetic owned temp failure')
            return chmod(fd, value)
        monkeypatch.setattr(os, 'fchmod', changed)
    def written(parent, name, raw, device, **kw):
        assert not seen.get('expired'), 'business write after expiry'
        seen['writes'].append(name)
        if ((mode == 'reserve-io' and name == v3.v2.FROZEN_FILE) or
            (mode == 'intent-io' and name == 'journal.json' and kw.get('replace_journal')) or
            (mode == 'checkpoint-first' and seen.get('recording') == A) or
            (mode == 'checkpoint-second' and seen.get('recording') == B) or
            (mode in ('marker-before','rc7-marker') and name == 'run_manifest.json')):
            raise OSError(errno.EIO, 'synthetic local persistence failure')
        if mode == 'pin-drift' and name == 'run_manifest.json':
            guard = kw['before_publish']
            def drift():
                os.rename(run/'.writer.lock', run/'.writer.lock-old')
                guard()
            kw['before_publish'] = drift
        return write(parent, name, raw, device, **kw)
    def renamed(src_fd, src, dst_fd, dst):
        out = rename(src_fd, src, dst_fd, dst)
        if ((mode == 'checkpoint-deadline' and seen.get('recording') == A) or
            (mode == 'marker-deadline' and dst == 'run_manifest.json')):
            expire()
        return out
    def replaced(src, dst, **kw):
        out = replace(src, dst, **kw)
        if mode == 'intent-deadline' and dst == 'journal.json': expire()
        return out
    monkeypatch.setattr(rs, '_write', written)
    monkeypatch.setattr(rs, '_rename_noreplace', renamed)
    monkeypatch.setattr(os, 'replace', replaced)
    intent, record, finish = v3.Writer._native_dispatch_intent, v3.Writer._native_record_host, nt._B1Session.finish
    def intended(w, name):
        seen['intents'].append(name)
        out = intent(w, name)
        if mode == 'rc7-marker': os.kill(os.getpid(), signal.SIGTERM)
        return out
    def recorded(w, name):
        seen['recording'] = name
        try:
            out = record(w, name)
            seen['records'].append(name)
            if mode == 'cumulative-deadline' and name == A:
                lease = rs._STORAGE_LEASE.get()
                # Leave a small remainder of the same storage budget, then
                # consume it on the next operation; never reset per host.
                lease.remaining = .04
            return out
        finally: seen['recording'] = None
    def finished(session, *args):
        out = finish(session, *args); seen['finished'].append(out); return out
    monkeypatch.setattr(v3.Writer, '_native_dispatch_intent', intended)
    monkeypatch.setattr(v3.Writer, '_native_record_host', recorded)
    monkeypatch.setattr(nt._B1Session, 'finish', finished)
    original_worker = nt._worker
    def worker(*args, **kw):
        instance = original_worker(*args, **kw); start = instance.start
        seen['workers'].append(instance)
        def launched():
            seen['starts'].append(instance._host.name)
            if mode == 'start-before': raise OSError(errno.EIO, 'synthetic start failure')
            out = start()
            if mode == 'start-after': raise OSError(errno.EIO, 'synthetic start uncertainty')
            return out
        instance.start = launched
        if mode == 'fd-drift':
            w = seen['writers'][0][0]
            w._lock = w._native_grant.store._fd  # Never close the caller root on drift.
        return instance
    monkeypatch.setattr(nt, '_worker', worker)
    if mode == 'wrong-fork':
        from ansible.utils.multiprocessing import context
        monkeypatch.setattr(context, 'get_start_method', lambda *a, **k: 'spawn')
    if mode in ('child-identity', 'child-no-confirm'):
        original = sw._close_inherited
        def child_close(fds):
            assert os.getpid() != parent_pid
            if mode == 'child-identity':
                fds = ((fds[0][0], (-1,-1,-1)), *fds[1:])
            original(fds)
            if mode == 'child-no-confirm': raise OSError(errno.EIO, 'synthetic unconfirmed isolation')
        monkeypatch.setattr(sw, '_close_inherited', child_close)
    if mode == 'capacity':
        finalize = v3.Writer._native_finalize
        def limited(w, result, rc):
            with monkeypatch.context() as mp:
                mp.setattr(v3, 'RAW_BYTES', 1)
                return finalize(w, result, rc)
        monkeypatch.setattr(v3.Writer, '_native_finalize', limited)
    if mode == 'close-uncertain':
        close = v3.Writer.close
        def closing(w):
            close(w)
            if w is seen['writers'][0][0]: raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(v3.Writer, 'close', closing)
    if mode == 'cumulative-deadline':
        operation = v3._NativeStorageBudget.operation
        import contextlib
        @contextlib.contextmanager
        def timed(budget, **kw):
            with operation(budget, **kw):
                if seen['records'] == [A] and kw.get('horizon') is not None:
                    assert budget.remaining < .04
                    time.sleep(.05)
                    budget.check()
                yield
        monkeypatch.setattr(v3._NativeStorageBudget, 'operation', timed)
    parent_pid = os.getpid()
    handlers = {s:signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    libc = ctypes.CDLL(None, use_errno=True); old, new = ctypes.c_int(), ctypes.c_int()
    assert libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0
    with rs.RunStore(root) as store:
        root_id = sw._identity(os.fstat(store._fd))
        alias = os.dup(store._fd) if mode == 'root-alias' else None
        try:
            with pytest.raises(sw._WorkflowError) as caught:
                sw._execute_native_scan_workflow(ctx, store)
        finally:
            if alias is not None: os.close(alias)
        failure = caught.value
        assert failure.batch_rc == (seen['finished'][0][0] if seen['finished'] else None)
        assert sw._identity(os.fstat(store._fd)) == root_id
        assert len(seen['writers']) == 1
        w, fd, lock = seen['writers'][0]
        assert w._fd is None and w._lock is None and w._native_grant.revoked
        for owned in (fd, lock):
            with pytest.raises(OSError) as closed: os.fstat(owned)
            assert closed.value.errno == errno.EBADF
        if mode == 'pin-drift':
            assert not (run/'.writer.lock').exists() and (run/'.writer.lock-old').is_file()
            os.rename(run/'.writer.lock-old', run/'.writer.lock')
        for key in ('dup_fd', 'temp_fd'):
            if key in seen:
                with pytest.raises(OSError) as closed: os.fstat(seen[key])
                assert closed.value.errno == errno.EBADF
        probe = os.open(run/'.writer.lock', os.O_RDWR | os.O_NOFOLLOW)
        try: fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally: os.close(probe)
        assert not list(root.rglob('.tmp-*'))
        assert all(not instance.is_alive() for instance in seen['workers'] if instance.pid is not None)
        if mode in ('reserve-io','root-alias','wrong-fork','fd-drift','intent-io','intent-deadline','dir-dup-deadline','temp-ordinary-error'):
            assert not seen['starts'] and not marker.exists()
        if mode in ('child-identity','child-no-confirm','start-before','start-after'):
            assert seen['starts'] == [A]
            if mode != 'start-after': assert not marker.exists()
        if mode in ('checkpoint-first','checkpoint-deadline','cumulative-deadline'):
            assert A in seen['starts'] and B not in seen['starts']
        if mode == 'checkpoint-second': assert seen['records'] == [A] and B in seen['starts']
        if mode in ('intent-deadline','checkpoint-deadline','cumulative-deadline','marker-deadline','dir-dup-deadline'):
            assert failure.reason == 'STORAGE_DEADLINE'
        if mode == 'rc7-marker': assert failure.batch_rc == 7 and not seen['starts'] and not marker.exists()
        if mode == 'capacity': assert failure.capacity_stage == 'RAW_EVIDENCE'
        if mode == 'close-uncertain': assert failure.reason == 'STORE_CLOSE_UNCONFIRMED'
        if mode == 'fd-drift': assert failure.reason == 'STORE_CLOSE_UNCONFIRMED'
        if mode in ('reserve-io','dir-dup-deadline'): assert not (run/'journal.json').exists()
        marked = (run/'run_manifest.json').exists()
        assert marked == (mode in ('marker-deadline','close-uncertain'))
        assert failure.publication_unconfirmed == (mode in ('marker-before','marker-deadline','capacity','close-uncertain','pin-drift','rc7-marker'))
        cp = {p.name:p.read_bytes() for p in (run/'checkpoints').glob('*.json')}
        journal = rs._unseal((run/'journal.json').read_bytes(), v3.MANIFEST_BYTES) if (run/'journal.json').exists() else None
        prepared = rs._unseal((run/'prepared.json').read_bytes(), v3.MANIFEST_BYTES) if (run/'prepared.json').exists() else None
        # Restore only fault injection before explicit offline recovery.
        monkeypatch.undo()
        if marked:
            result = store.open_v3('b3-fail-closed')
            assert result.manifest['batch_rc'] == failure.batch_rc
        elif journal is not None and mode != 'capacity':
            result = store.recover_v3('b3-fail-closed')
            assert result == store.open_v3('b3-fail-closed')
            if prepared is not None: assert result.manifest == prepared['manifest']
            else:
                for row in result.manifest['hosts']:
                    hid = row['host_id']
                    if hid+'.json' not in cp:
                        assert (row['attempt_status'],row['reason_code']) == (
                            ('UNKNOWN','OUTCOME_UNKNOWN') if hid in journal['intents'] else ('NOT_ATTEMPTED','NOT_ATTEMPTED'))
        assert {p.name:p.read_bytes() for p in (run/'checkpoints').glob('*.json')} == cp
    assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None and nt._B3_CREATED_WORKER.get() is None
    assert rs._STORAGE_LEASE.get() is None and signal.getitimer(signal.ITIMER_REAL) == (0.0,0.0)
    assert handlers == {s:signal.getsignal(s) for s in handlers}
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == mask
    assert libc.prctl(37, ctypes.byref(new), 0, 0, 0) == 0 and new.value == old.value


@pytest.mark.parametrize('mode', ['foreign-context','foreign-store','closed-root','collision','b1-no-store'])
def test_native_transport_b3_entry_authority(native, monkeypatch, tmp_path, mode):
    from tools import batch_execution as nb, native_transport as nt, scan_workflow as sw
    from tools import run_store as rs
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    flags = _a1_flags()
    ctx = nb._NativeCollectorA2Context(source(overrides={A: dict(common, **flags),
        B: dict(common, **flags)}), request(pqc_run_id='b3-authority'))
    root = tmp_path/'private-store'; root.mkdir(mode=0o700)
    class ForeignStore(rs.RunStore): pass
    monkeypatch.setattr(nt, '_worker', lambda *a, **k: pytest.fail('unauthorized worker'))
    store = (ForeignStore if mode == 'foreign-store' else rs.RunStore)(root)
    try:
        if mode == 'closed-root': store.close()
        if mode == 'collision': (root/'b3-authority').mkdir(mode=0o700)
        if mode == 'b1-no-store':
            monkeypatch.setattr(rs.RunStore, '_begin_native_v3', lambda *a, **k: pytest.fail('B1 used Store'))
            rc, result = nb._execute_native_collectors_b1(ctx)
            assert rc == 6 and result['manifest']['reason_code'] == 'NO_EXECUTABLE_COLLECTORS'
            assert all(not row['terminal']['attempted'] for row in result['hosts'])
        elif mode in ('foreign-context','foreign-store'):
            with pytest.raises(nb.Denied):
                sw._execute_native_scan_workflow(object() if mode == 'foreign-context' else ctx, store)
            assert not ctx._batch_used
        else:
            with pytest.raises(sw._WorkflowError) as caught:
                sw._execute_native_scan_workflow(ctx, store)
            assert caught.value.stage == 'RESERVATION' and caught.value.batch_rc is None
            assert not caught.value.publication_unconfirmed
            if mode == 'collision': assert caught.value.store_code == 'RUN_ID_COLLISION'
        assert not marker.exists() and calls() == [['--list']]
        assert not (root/'b3-authority'/'journal.json').exists()
        assert not (root/'b3-authority'/'run_manifest.json').exists()
        if mode == 'b1-no-store': assert not list(root.iterdir())
    finally: store.close()
    assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None and rs._STORAGE_LEASE.get() is None


def _b4a_actual(native, monkeypatch, tmp_path, mode, *, receipt_hook=None, run_id='b4a-product',
                inventory_authority_id=None, report_root=None, captured=None):
    """Actual B3 publication or unprepared recovery, never a fabricated snapshot."""
    import errno
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from tools import run_store as rs, run_store_v3 as v3, scan_workflow as sw
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    all_flags = _a1_flags(br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG)
    a = _a1_flags() if mode in ('mixed', 'disabled') else _a1_flags(br.KEYS) if mode == 'key-only' else all_flags
    b = _a1_flags() if mode in ('disabled', 'key-only') else all_flags
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True)
    overrides = {A: dict(common, **a), B: dict(common, **b)}
    extra = {}
    if mode == 'recovery':
        overrides[C] = dict(common, ansible_connection='ssh', **all_flags)
        extra = dict(pqc_scan_groups=['pqc_targets', 'excluded'], pqc_max_hosts=3)
    rid = run_id
    ctx = nb._NativeCollectorA2Context(source(overrides=overrides), request(pqc_run_id=rid, **extra),
                                       inventory_authority_id=inventory_authority_id)
    root = tmp_path / 'private-store' if report_root is None else report_root
    root.mkdir(mode=0o700, exist_ok=report_root is not None)
    observed = [] if captured is None else captured
    def io(original, argv, in_data, *args, **kw):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:
            out.write(json.dumps([target, producer, stage])+'\n')
        receipt = _a2_receipt(nt, producer, stage,
            'unknown-cleanup' if mode == 'stopped' and target == A and producer == br.CERT else 'all')
        if receipt_hook is not None:
            receipt = receipt_hook(nt, target, producer, stage, receipt)
            nt._validator(producer, a2=True)(receipt, stage)
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    finish = nt._B1Session.finish
    def capture(session, *args):
        value = finish(session, *args)
        observed.append(value)
        return value
    with rs.RunStore(root) as store:
        with monkeypatch.context() as mp:
            mp.setattr(nt, '_native_io', io)
            mp.setattr(nt._B1Session, 'finish', capture)
            if mode == 'recovery':
                intent = v3.Writer._native_dispatch_intent
                def interrupted(w, name):
                    intent(w, name)
                    if name == B:
                        raise OSError(errno.EIO, 'synthetic after durable intent')
                mp.setattr(v3.Writer, '_native_dispatch_intent', interrupted)
                with pytest.raises(sw._WorkflowError) as exc:
                    sw._execute_native_scan_workflow(ctx, store)
                assert exc.value.reason == 'INTENT_FAILED'
                assert not (root/rid/'run_manifest.json').exists()
                assert not (root/rid/'prepared.json').exists()
            elif mode == 'prepared':
                write = rs._write
                def interrupted(parent, name, raw, device, **kw):
                    if name == 'run_manifest.json':
                        raise OSError(errno.EIO, 'synthetic before marker')
                    return write(parent, name, raw, device, **kw)
                mp.setattr(rs, '_write', interrupted)
                with pytest.raises(sw._WorkflowError) as exc:
                    sw._execute_native_scan_workflow(ctx, store)
                assert exc.value.publication_unconfirmed
                assert not (root/rid/'run_manifest.json').exists() and (root/rid/'prepared.json').is_file()
            else:
                answer = sw._execute_native_scan_workflow(ctx, store)
        if mode == 'recovery':
            cp, = (root/rid/'checkpoints').glob('*.json')
            raw = cp.read_bytes()
            before = marker.read_bytes()
            answer = store.recover_v3(rid)
            pub = store.open_v3(rid)
            assert pub == answer and cp.read_bytes() == raw and marker.read_bytes() == before
            assert not observed
        elif mode == 'prepared':
            plan = rs._unseal((root/rid/'prepared.json').read_bytes(), v3.MANIFEST_BYTES)
            before = marker.read_bytes()
            with pytest.raises(rs.StoreError): store.open_v3(rid)
            assert not (root/rid/'run_manifest.json').exists()
            answer = store.recover_v3(rid)
            pub = store.open_v3(rid)
            assert pub == answer and pub.manifest == plan['manifest'] and not pub.manifest['recovery']
            assert marker.read_bytes() == before and len(observed) == 1
        else:
            pub = store.open_v3(rid)
            assert pub == answer.published and len(observed) == 1
            rc, original = observed[0]
            assert answer.batch_rc == pub.manifest['batch_rc'] == rc
            assert answer.batch_manifest == original['manifest']
            assert pub.artifacts['native-run-facts.json'] == br.wire_bytes(original['run_facts'])
            for row in original['hosts']:
                hid = row['evidence']['hosts'][0]['host_id']
                assert pub.artifacts[f'details/{hid}/{v3.NATIVE_PREFIX}.json'] == br.wire_bytes(row['prefix'])
                assert pub.artifacts[f'details/{hid}/{v3.NATIVE_HOST_FACTS}.json'] == br.wire_bytes(row['facts'])
    assert calls() == [['--list']]
    return pub, root


@pytest.mark.parametrize('mode', ['all', 'mixed', 'disabled', 'key-only', 'stopped', 'recovery'])
def test_native_transport_b4a_actual(native, monkeypatch, tmp_path, mode):
    import builtins
    import socket
    from copy import deepcopy
    import test_portal_v3_projections as c4
    from tools import (assessment, evidence, native_replay, scan_collectors as br,
                       run_store as rs, run_store_v3 as v3, export_summary as summary)
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, mode)
    m = pub.manifest
    assert m['run_kind'] == 'NATIVE_SCAN' and m['source'] == evidence._native_v3_source()
    assert m['recovery'] is (mode == 'recovery')
    original, before = deepcopy(pub), c4.disk_snapshot(root)
    def forbidden(*args, **kw):
        raise AssertionError('projection attempted I/O or replay')
    with monkeypatch.context() as mp:
        for obj, name in ((builtins, 'open'), (os, 'open'), (Path, 'open'),
                          (socket, 'socket'), (subprocess, 'Popen'), (rs.RunStore, 'open_v3'),
                          (rs.RunStore, 'recover_v3'), (assessment, '_evaluate_v3_raw'),
                          (br, 'normalize_handoff'), (br, '_normalize_offline_native_prefix'),
                          (native_replay, '_replay_host'), (native_replay, '_replay_run')):
            mp.setattr(obj, name, forbidden)
        values = c4.projections(pub)
        assert c4.projections(pub) == values
        for fn in c4.OLD_PROJECTORS:
            with pytest.raises(rs.StoreError):
                fn(pub)
        ci, ai, si = values
        raw_csv = summary._csv_bytes(m['run_id'], summary._SUMMARY_COLUMNS, si['metrics'])
        alg_csv = summary._csv_bytes(m['run_id'], summary._ALGORITHM_COLUMNS, si['algorithm_rows'])
        cert_csv = summary._render_certificate_projection(ai, m['run_id'])
        assert raw_csv and alg_csv and cert_csv
        assert summary._csv_text(' =1+1').startswith("'")
    assert pub == original and c4.disk_snapshot(root) == before
    c4.assert_refs(pub, values)
    expected = {'all': (21, 0, 14), 'mixed': (16, 0, 9), 'disabled': (11, 0, 4),
                'key-only': (13, 0, 6), 'stopped': (15, 6, 14), 'recovery': (9, 19, 21)}
    assert (len(m['artifacts']), len(m['missing_artifacts']), len(m['requirements']['details'])) == expected[mode]
    rows = {r['evidence_id']: r for r in pub.document['evidence']}
    for result in values:
        assert all(r['source'] == rows[eid]['source'] for eid, r in result['evidence'].items())
    metrics = {(r['dimension'], r['group_id'], r['metric'], r['state']): (r['count'], r['denominator'])
               for r in si['metrics'] if r['reason_code'] is None}
    n = len(m['hosts']) * len(rs.COLLECTORS)
    requested = sum(sum(flags.values()) for flags in m['flags'].values())
    assert metrics['collector_request', 'all', 'expected_slots', 'KNOWN'] == (n, n)
    assert metrics['collector_request', 'all', 'request', 'REQUESTED'] == (requested, n)
    assert metrics['collector_request', 'all', 'request', 'DISABLED'] == (n-requested, n)
    assert metrics['artifact', 'all', 'present', 'VERIFIED'] == (expected[mode][0], None)
    assert metrics['artifact', 'all', 'missing', 'MISSING'] == (expected[mode][1], None)
    hosts = {h['target_id']: h for h in m['hosts']}
    by_host = {h['host_id']: h for h in hosts.values()}
    assert si['run']['source'] == m['source']
    entries = {(e['host_id'], e['slot']): e for e in m['artifacts'] if e['kind'] == 'detail'}
    for hid, host in by_host.items():
        if host['terminal'] is None:
            assert not any(h == hid for h, _ in entries)
            continue
        prefix = entries[hid, v3.NATIVE_PREFIX]
        facts = entries[hid, v3.NATIVE_HOST_FACTS]
        for field, registry, key in (('collection_ids','collections','collection_id'),
                ('asset_ids','assets','asset_id'), ('evidence_ids','evidence','evidence_id')):
            assert prefix[field] == sorted(r[key] for r in pub.document[registry] if r['host_id'] == hid)
            assert facts[field] == []
    coverage = {(r['host_id'], r['slot']): r for r in ai['coverage']}
    if mode in ('all', 'mixed', 'recovery'):
        c4.assert_cert_roles(pub, ai)
        names = {name for g in ci['algorithms']['groups'] for name in g['observed_names']}
        assert {'ML-KEM-768', 'ML-DSA-65', 'X25519MLKEM768'} <= names
        libs = {(g['kind'], g['name'], g['version']) for g in ci['libraries']['groups']}
        assert {('RPM_PACKAGE', 'openssl', '3.5.1'), ('RPM_PACKAGE', 'openssl-libs', '3.5.1'),
                ('OPENSSL_CLI', 'openssl-cli', '3.5.1'), ('LINKED_LIBRARY_METADATA', 'openssl-linked-library', '3.5.1'),
                ('OPENSSL_PROVIDER', 'default', '3.5.1')} <= libs
        if mode == 'all':
            assert len(ai['occurrences']) == 2
            assert any(len(g['host_ids']) == 2 for g in ai['certificates']['groups'])
    if mode == 'recovery':
        assert [hosts[t]['attempt_status'] for t in (A, B, C)] == ['ATTEMPTED', 'UNKNOWN', 'NOT_ATTEMPTED']
        assert hosts[B]['reason_code'] == 'OUTCOME_UNKNOWN' and hosts[C]['terminal'] is None
        assert coverage[hosts[B]['host_id'], 'system_certs']['reason_code'] == 'OUTCOME_UNKNOWN'
        assert coverage[hosts[C]['host_id'], 'system_certs']['state'] == 'NOT_SCANNED'
        assert si['claims'] is None and si['findings'] is None
        assert {r['path'] for r in si['missing_artifacts']} >= {'native-run-facts.json', 'batch_manifest.json',
            'assessed_evidence.json', 'assessment_rules.json', 'cff_projection.json'}
    elif mode == 'stopped':
        assert hosts[B]['attempt_status'] == 'NOT_ATTEMPTED' and hosts[B]['terminal'] is not None
        assert hosts[B]['reason_code'] == 'STOPPED'
        assert not ai['occurrences']
    elif mode in ('disabled', 'mixed', 'key-only'):
        ssh = coverage[hosts[A]['host_id'], 'sshd']
        assert not ssh['requested'] and ssh['state'] == 'NOT_SCANNED' and ssh['detail_slot_state'] == 'NOT_REQUIRED'
        if mode == 'key-only':
            assert (hosts[A]['host_id'], v3.PRODUCER_SLOTS[br.SSH]) in entries
        else:
            assert hosts[A]['attempt_status'] == 'NOT_ATTEMPTED' and hosts[A]['terminal'] is not None
        if mode == 'disabled':
            assert not pub.document['evidence'] and not ci['algorithms']['groups'] and not ai['occurrences']
            assert len(m['artifacts']) == 11
    for fn, result in zip(c4.SERIALIZERS, values):
        raw = fn(result)
        assert b'PRIVATE KEY' not in raw and b'"snapshot"' not in raw


def test_native_transport_b4a_snapshot_rejections(native, monkeypatch, tmp_path):
    from copy import deepcopy
    import hashlib
    import test_portal_v3_projections as c4
    from tools import run_store as rs, run_store_v3 as v3, run_store_v2 as v2, scan_collectors as br
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, 'all')
    before = c4.disk_snapshot(root)
    for defect in ('source', 'kind', 'capacity', 'slot', 'path', 'size', 'hash', 'foreign-host',
                   'prefix-refs', 'facts-refs', 'run-refs', 'prefix-missing', 'facts-missing',
                   'run-missing', 'prefix-cross-host', 'facts-cross-host', 'run-order',
                   'terminal', 'missing', 'assessment', 'certificate-source'):
        bad = deepcopy(pub); m = bad.manifest
        h, other = m['hosts']
        slots = {e['slot']: e for e in m['artifacts'] if e['host_id'] == h['host_id']}
        prefix, facts = slots[v3.NATIVE_PREFIX], slots[v3.NATIVE_HOST_FACTS]
        run = next(e for e in m['artifacts'] if e['kind'] == v3.NATIVE_RUN_FACTS)
        def rehash(entry, raw):
            bad.artifacts[entry['path']] = raw
            entry.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        if defect == 'source': m['source'] = deepcopy(v2.SOURCE)
        elif defect == 'kind': m['run_kind'] = 'SYNTHETIC'
        elif defect == 'capacity': m['capacity_profile'] = 'unsupported'
        elif defect == 'slot': prefix['slot'] = v3.HANDOFF
        elif defect == 'path': prefix['path'] += '.wrong'
        elif defect == 'size': prefix['size'] = True
        elif defect == 'hash': prefix['sha256'] = '0'*64
        elif defect == 'foreign-host': prefix['host_id'] = other['host_id']
        elif defect == 'prefix-refs': prefix['evidence_ids'] = []
        elif defect == 'facts-refs': facts['evidence_ids'] = prefix['evidence_ids'][:1]
        elif defect == 'run-refs': run['collection_ids'] = prefix['collection_ids'][:1]
        elif defect in ('prefix-missing', 'facts-missing', 'run-missing'):
            entry = {'prefix-missing': prefix, 'facts-missing': facts, 'run-missing': run}[defect]
            m['artifacts'].remove(entry); bad.artifacts.pop(entry['path'])
            m['missing_artifacts'].append(dict(path=entry['path'], reason_code='REQUIRED_ARTIFACT_MISSING' if entry is run else 'REQUIRED_DETAIL_MISSING'))
            m['missing_artifacts'].sort(key=lambda x: x['path'])
        elif defect in ('prefix-cross-host', 'facts-cross-host'):
            entry = prefix if defect == 'prefix-cross-host' else facts
            foreign = next(e for e in m['artifacts'] if e['host_id'] == other['host_id'] and e['slot'] == entry['slot'])
            rehash(entry, bad.artifacts[foreign['path']])
        elif defect == 'run-order':
            value = json.loads(bad.artifacts[run['path']]); value['host_facts_sha256s'].reverse()
            rehash(run, br.wire_bytes(value))
        elif defect == 'terminal': h['terminal']['target_id'] = other['target_id']
        elif defect == 'missing': m['missing_artifacts'].append(dict(path=prefix['path'], reason_code='REQUIRED_DETAIL_MISSING'))
        elif defect == 'assessment': bad.assessed['run']['run_id'] = 'foreign'
        else:
            entry = slots[v2.CERTIFICATE]; value = json.loads(bad.artifacts[entry['path']])
            value['source']['source_kind'] = 'SYNTHETIC'; rehash(entry, br.wire_bytes(value))
        unchanged = deepcopy(bad)
        for fn in c4.PROJECTORS:
            with pytest.raises(rs.StoreError, match='INVALID_V3_PROJECTION_PUBLICATION'):
                fn(bad)
        assert bad == unchanged, defect
    assert c4.disk_snapshot(root) == before


def test_native_transport_b4a_public_deny(native):
    test_no_public_live_contract(native)


@pytest.mark.parametrize('mode', ['all', 'mixed', 'key-only', 'disabled', 'stopped', 'recovery',
                                  'partial', 'max-empty', 'unknown', 'ssh-cleanup'])
def test_native_transport_b4b_actual(native, monkeypatch, tmp_path, mode):
    from copy import deepcopy
    import socket
    import urllib.request
    import test_cbom_ssh_keys as kf
    import test_cbom_v3_generation as cf
    from tools import (cbom_generation as g, cbom_ssh_keys as sk, cbom_validation as validator,
                       portal_indexes as pi, native_replay as nr, run_store as rs,
                       run_store_v3 as v3, scan_collectors as br, evidence, assessment)
    fp = 'b' * 64

    def receipts(nt, target, producer, stage, receipt):
        if producer != br.SSH or stage != 'keys':
            return receipt
        if mode == 'ssh-cleanup' and target == A:
            return _a2_receipt(nt, producer, stage, 'unknown-cleanup')
        if mode == 'partial' and target == A:
            receipt['payload'].update(state='PARTIAL', reason='KEY_GAP', gaps=['KEY_TYPE_UNKNOWN'], rows=[
                kf.key(1, fp), kf.key(2, fp), kf.key(3, kf.FP2, 'ssh-rsa', 3072),
                kf.key(4, kf.FP_UNKNOWN, 'ssh-fixture-unknown', None, 'UNKNOWN_TYPE')])
        elif mode == 'max-empty':
            receipt['payload']['rows'] = [kf.key(i, f'{i:064x}') for i in range(32)] if target == A else []
        elif mode == 'unknown' and target == A:
            receipt['payload'] = br._ssh_slot('UNKNOWN', 'SOURCE_MISSING')
        return receipt

    variant = mode if mode in ('all', 'mixed', 'key-only', 'disabled', 'stopped', 'recovery') else 'all'
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, variant, receipt_hook=receipts, run_id='b4b-native')
    before, original = cf.disk(root), deepcopy(pub)
    rid = pub.manifest['run_id']
    hosts = {r['target_id']: r for r in pub.manifest['hosts']}
    proofs = {t: sk._project_verified_v3_keys(pub, h['host_id']) for t, h in hosts.items()}
    a, b = proofs[A], proofs[B]
    if mode in ('all', 'partial'):
        assert len(a.keys) == (2 if mode == 'partial' else 1) and len(b.keys) == 1
        ka = next(k for k in a.keys if k.fingerprint_sha256 == fp)
        assert b.keys[0].fingerprint_sha256 == fp and ka.asset_id != b.keys[0].asset_id
        assert set(ka.evidence_ids).isdisjoint(b.keys[0].evidence_ids)
        assert len(ka.evidence_ids) == (2 if mode == 'partial' else 1)
        if mode == 'partial':
            assert a.collection_state == 'PARTIAL'
            assert {o.reason for o in a.omissions} == {'KEY_COLLECTION_PARTIAL', 'UNKNOWN_KEY_TYPE'}
    elif mode == 'mixed':
        assert not a.keys and a.omissions[0].reason == 'KEYS_DISABLED' and len(b.keys) == 1
    elif mode == 'key-only':
        assert len(a.keys) == 1 and not b.keys
        assert not any(r['host_id'] == a.host_id and r['scope_key'] == 'ssh-config' and
                       r['collection_state'] in ('COLLECTED', 'PARTIAL') for r in pub.document['collections'])
    elif mode == 'disabled':
        assert not a.keys and not b.keys and a.omissions[0].reason == b.omissions[0].reason == 'KEYS_DISABLED'
    elif mode == 'recovery':
        assert len(a.keys) == 1 and a.recovery and not b.keys and b.omissions[0].reason == 'OUTCOME_UNKNOWN'
        assert not proofs[C].keys and proofs[C].omissions[0].reason == 'NOT_ATTEMPTED'
        assert pub.assessed is None and pub.manifest['finished_at'] is None
    elif mode == 'max-empty':
        assert len(a.keys) == 32 and not a.omissions and not b.keys and b.omissions[0].reason == 'NO_KEYS_OBSERVED'
    elif mode == 'unknown':
        assert not a.keys and a.collection_state == 'UNKNOWN' and a.omissions[0].reason == 'KEY_COLLECTION_UNAVAILABLE'
    elif mode == 'ssh-cleanup':
        assert not a.keys and not b.keys
        assert not any(r['host_id'] == a.host_id and r['collector_id'] == br.SSH for r in pub.document['collections'])
        assert f'details/{a.host_id}/{v3.PRODUCER_SLOTS[br.SSH]}.json' not in pub.artifacts
    else:  # committed SSH before the later CERT cleanup stop
        assert not b.keys and b.attempt_status == 'NOT_ATTEMPTED'
        if a.host_state in ('COMPLETE', 'PARTIAL'):
            assert len(a.keys) == 1

    batch = g._prepare_v3_cbom_batch(pub, retain_projections=True)
    assert batch._key_context.published is pub and batch._key_context.native is True
    def deny(*args, **kw):
        pytest.fail('unexpected I/O, producer replay, assessment or repeated fleet context')
    pairs = {}
    with monkeypatch.context() as trap:
        for obj, name in ((pi, '_v3_projection_context'), (rs.RunStore, 'open_v3'),
                          (rs.RunStore, 'recover_v3'), (nr, '_replay_host'), (nr, '_replay_run'),
                          (assessment, '_evaluate_v3_raw'), (br, '_normalize_offline_native_prefix'),
                          (socket, 'socket'), (urllib.request, 'urlopen'), (subprocess, 'Popen')):
            trap.setattr(obj, name, deny)
        for target, h in hosts.items():
            hid = h['host_id']; proof = proofs[target]
            assert sk._project_verified_v3_keys(pub, hid, _context=batch._key_context) == proof
            pair = pairs[hid] = g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
            bom, p = map(json.loads, pair)
            assert (cf.raw(bom), cf.raw(p)) == pair
            assert validator.validate_cbom_bytes(pair[0]) == validator.ValidationResult()
            assert batch.completed_pairs[hid] == tuple((len(raw), cf.digest(raw)) for raw in pair)
            assert p['bom_sha256'] == cf.digest(pair[0]) and p['evidence_sha256'] == cf.digest(pub.artifacts['evidence.json'])
            assert (p['version'], p['host_id'], p['run_id'], p['source_kind']) == (1, hid, rid, 'NATIVE_COLLECTOR')
            assert p['coverage']['certificate_key_scope'] == cf.SCOPE
            assert {'name': 'pqc:b1:scope', 'value': cf.SCOPE} in bom['metadata']['component']['properties']
            assert p['coverage']['cff_sha256'] == (cf.digest(pub.artifacts['cff_projection.json'])
                   if 'cff_projection.json' in pub.artifacts else None)
            assert p['coverage']['recovery'] is pub.manifest['recovery']
            rows = {r['evidence_id']: r for r in pub.document['evidence'] if r['host_id'] == hid}
            assets = {r['asset_id']: r for r in pub.document['assets'] if r['host_id'] == hid}
            claims = {r['claim_id']: r for r in (pub.assessed or pub.document)['claims'] if r['subject']['host_id'] == hid}
            assert set(p['observations']) == set(rows) and set(p['claims']) == set(claims)
            for n in p['nodes'].values():
                assert n['host_id'] == hid and set(n['asset_ids']) <= assets.keys() and set(n['evidence_ids']) <= rows.keys()
                assert set(n['collection_ids']) == {rows[e]['collection_id'] for e in n['evidence_ids']}
                assert set(n['claim_ids']) <= claims.keys()
            for e in p['relationships']:
                assert e['from'] in p['nodes'] and e['to'] in p['nodes'] and e['evidence_id'] in rows
            assert p['coverage']['standalone_key_coverage'] == {
                'attempt_status': proof.attempt_status, 'collection_state': proof.collection_state,
                'projected_asset_ids': sorted(k.asset_id for k in proof.keys),
                'omissions': sorted([{'reason': o.reason, 'evidence_ids': list(o.evidence_ids),
                    'collection_ids': list(o.collection_ids), 'asset_ids': list(o.asset_ids)} for o in proof.omissions], key=g._serial)}
            for o in proof.omissions:
                assert {'reason': 'STANDALONE_PUBLIC_KEY_' + o.reason, 'evidence_ids': list(o.evidence_ids),
                        'asset_ids': list(o.asset_ids), 'portal_group_id': None} in p['omitted']
            by_ref = {c['bom-ref']: c for c in bom['components']}
            standalone = {ref: n for ref, n in p['nodes'].items() if n.get('identity_basis') == cf.BASIS}
            assert len(standalone) == len(proof.keys)
            for k in proof.keys:
                ref = g._id('cbom', [rid, hid, 'standalone-public-key', k.asset_id]); n = standalone[ref]
                assert k.asset_id == evidence.asset_id(hid, 'public_key', 'sha256-' + k.fingerprint_sha256, run_id=rid)
                assert n['kind'] == 'PUBLIC_KEY' and n['asset_ids'] == [k.asset_id]
                assert n['collection_ids'] == list(k.collection_ids) and n['evidence_ids'] == list(k.evidence_ids)
                assert n['key_type'] == k.key_type and n['key_fingerprint_sha256'] == k.fingerprint_sha256
                assert n['algorithm_state'] == 'UNKNOWN' and not n['algorithm_evidence_ids']
                assert by_ref[ref]['cryptoProperties'] == {'assetType': 'related-crypto-material',
                        'relatedCryptoMaterialProperties': {'type': 'public-key', 'size': k.bits}}
                assert not any(ref in (e['from'], e['to']) for e in p['relationships'])
                assert not any(ref == d['ref'] or ref in d['dependsOn'] for d in bom['dependencies'])
            if mode in ('all', 'partial', 'max-empty'):
                certs = {ref for ref, n in p['nodes'].items() if n['kind'] == 'CERTIFICATE'}
                bound = {ref: n for ref, n in p['nodes'].items() if n.get('identity_basis') == 'CERTIFICATE_BOUND_SUBJECT_KEY'}
                assert certs and bound and not set(bound) & set(standalone)
                assert all(n['certificate_ref'] in certs and n['key_fingerprint_sha256'] is None for n in bound.values())
                assert any(e['kind'] == 'CERTIFICATE_SIGNATURE_ALGORITHM' for e in p['relationships'])
            for forbidden in (b'source_ref', b'config_evidence_ids', b'ssh-fixture-unknown', kf.FP_UNKNOWN.encode(),
                              b'a-address.example.invalid', b'CN=fixture-ca', b'private_key'):
                assert forbidden not in b''.join(pair)
            if proof.collection_state is not None:
                for r in kf.key_record(pub, hid)['observations']:
                    assert r['row']['source_ref'].encode() not in b''.join(pair)
    with rs.RunStore(root) as store:
        for hid, pair in pairs.items():
            assert g.build_cbom_v3_bytes(store, rid, hid) == pair
    assert cf.disk(root) == before and pub == original


def test_native_transport_b4b_snapshot_rejections(native, monkeypatch, tmp_path):
    from copy import deepcopy
    import hashlib
    import test_cbom_ssh_keys as kf
    import test_cbom_v3_generation as cf
    from tools import (cbom_ssh_keys as sk, cbom_generation as g, portal_indexes as pi,
                       run_store_v3 as v3, run_store_v2 as v2, scan_collectors as br, ssh_posture as ssh)
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, 'all', run_id='b4b-rejections')
    before = cf.disk(root); hid, other = pub.manifest['expected_host_ids']
    context = pi._v3_projection_context(pub)
    with pytest.raises(sk._ProjectionError, match='INVALID_V3_KEY_PROOF'):
        sk._project_verified_v3_keys(deepcopy(pub), hid, _context=context)
    with pytest.raises(sk._ProjectionError, match='UNKNOWN_EXPECTED_HOST'):
        sk._project_verified_v3_keys(pub, 'h-' + '0'*64)
    batch = g._prepare_v3_cbom_batch(pub)
    with pytest.raises(g.CBOMGenerationError, match='CBOM_SOURCE_INVALID'):
        g._build_v3_cbom_projection_bytes(deepcopy(pub), hid, batch=batch)
    for defect in ('source', 'kind', 'run', 'host', 'prefix', 'facts', 'prefix-hash',
                   'prefix-ref', 'facts-ref', 'slot', 'companion', 'companion-ref',
                   'companion-source', 'companion-time', 'key-metadata', 'key-evidence', 'raw-source'):
        bad = deepcopy(pub); m = bad.manifest
        path = f'details/{hid}/{kf.SLOT}.json'
        pp = f'details/{hid}/{v3.NATIVE_PREFIX}.json'
        fp = f'details/{hid}/{v3.NATIVE_HOST_FACTS}.json'
        e = next(r for r in m['artifacts'] if r['path'] == path)
        prefix = next(r for r in m['artifacts'] if r['path'] == pp)
        facts = next(r for r in m['artifacts'] if r['path'] == fp)
        if defect == 'source': m['source'] = deepcopy(v2.SOURCE)
        elif defect == 'kind': m['run_kind'] = 'SYNTHETIC'
        elif defect == 'run': m['run_id'] = 'foreign'
        elif defect == 'host': e['host_id'] = other
        elif defect == 'prefix': kf._set_artifact(bad, pp, bad.artifacts[f'details/{other}/{v3.NATIVE_PREFIX}.json'])
        elif defect == 'facts': kf._set_artifact(bad, fp, bad.artifacts[f'details/{other}/{v3.NATIVE_HOST_FACTS}.json'])
        elif defect == 'prefix-hash': prefix['sha256'] = '0'*64
        elif defect == 'prefix-ref': prefix['collection_ids'] = []
        elif defect == 'facts-ref': facts['asset_ids'] = prefix['asset_ids'][:1]
        elif defect == 'slot': e['slot'] = v3.HANDOFF
        elif defect == 'companion': kf._set_artifact(bad, path, bad.artifacts[f'details/{other}/{kf.SLOT}.json'])
        elif defect == 'companion-ref': e['evidence_ids'] = []
        elif defect == 'raw-source':
            row = next(r for r in bad.document['evidence'] if r['host_id'] == hid and r['source']['producer_id'] == br.SSH)
            row['source']['origin_ref'] = 'foreign'
        else:
            detail = json.loads(bad.artifacts[path]); key = next(r for r in detail['records'] if r['slot'] == 'keys')['observations'][0]
            if defect == 'companion-source': detail['source']['origin_ref'] = 'foreign'
            elif defect == 'companion-time': detail['observed_at'] = '2026-01-01T00:00:00Z'
            elif defect == 'key-metadata': key['row']['bits'] = 384
            else: key['evidence_id'] = next(r['evidence_id'] for r in bad.document['evidence'] if r['host_id'] == other)
            detail.pop('detail_sha256'); detail['detail_sha256'] = hashlib.sha256(ssh.canonical(detail)).hexdigest()
            kf._set_artifact(bad, path, ssh.canonical(detail))
        unchanged = deepcopy(bad)
        with pytest.raises(sk._ProjectionError) as err:
            sk._project_verified_v3_keys(bad, hid)
        assert str(err.value) in ('INVALID_V3_KEY_PROOF', 'UNVERIFIED_V3_SNAPSHOT'), defect
        assert bad == unchanged, defect
    assert cf.disk(root) == before


def test_native_transport_b4b_pair_validation_and_limits(native, monkeypatch, tmp_path):
    from copy import deepcopy
    import builtins
    import test_cbom_v3_generation as cf
    from tools import cbom_generation as g, cbom_ssh_keys as sk, cbom_validation as validator
    from tools import run_store as rs, portal_indexes as pi, portal_asset_indexes as ai
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, 'key-only', run_id='b4b-pair-limits')
    original, before = deepcopy(pub), cf.disk(root)
    hid = next(h['host_id'] for h in pub.manifest['hosts'] if h['target_id'] == A)
    batch = g._prepare_v3_cbom_batch(pub)
    pair = g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    assert validator.validate_cbom_bytes(pair[0]) == validator.ValidationResult()
    size = sum(map(len, pair))
    assert g._build_v3_cbom_projection_bytes(pub, hid, batch=batch, limit=size) == pair
    for limit in (size-1, 0, g.MAX_BYTES+1):
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SIZE_LIMIT$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch, limit=limit)
    p = g._V3Projection(pub, hid, include_certificates=True, batch=batch); p.finish()
    with monkeypatch.context() as mp:
        mp.setattr(g, 'MAX_MEMBERSHIPS', p.cost)
        assert g._build_v3_cbom_projection_bytes(pub, hid, batch=batch) == pair
        mp.setattr(g, 'MAX_MEMBERSHIPS', p.cost-1)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_MEMBERSHIP_LIMIT$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    with monkeypatch.context() as mp:
        mp.setattr(g, '_MAX_BATCH_MEMBERSHIPS', batch.cost)
        assert g._prepare_v3_cbom_batch(pub).cost == batch.cost
        mp.setattr(g, '_MAX_BATCH_MEMBERSHIPS', batch.cost-1)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_MEMBERSHIP_LIMIT$'):
            g._prepare_v3_cbom_batch(pub)
    for mod, code in ((pi, 'CRYPTO_INDEX_SIZE_LIMIT'), (ai, 'ASSET_INDEX_SIZE_LIMIT')):
        with monkeypatch.context() as mp:
            mp.setattr(mod, '_MAX_JSON', 64)
            with pytest.raises(g.CBOMGenerationError, match='^'+code+'$'):
                g._prepare_v3_cbom_batch(pub)
    with monkeypatch.context() as mp:
        empty = tmp_path/'missing-schema'; empty.mkdir(mode=0o700)
        mp.setattr(validator, '_SCHEMA_DIR', empty)
        with pytest.raises(g.CBOMGenerationError, match='^SCHEMA_UNAVAILABLE$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    with monkeypatch.context() as mp:
        real_import = builtins.__import__
        def no_schema_engine(name, *a, **kw):
            if name == 'jsonschema' or name.startswith('jsonschema.'):
                raise ImportError('fixture missing engine')
            return real_import(name, *a, **kw)
        mp.setattr(builtins, '__import__', no_schema_engine)
        with pytest.raises(g.CBOMGenerationError, match='^SCHEMA_ENGINE_UNAVAILABLE$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    finish = g._V3Projection.finish
    with monkeypatch.context() as mp:
        def bad_finish(self):
            b, p = finish(self)
            b['dependencies'].append({'ref': hid, 'dependsOn': ['missing-fixture-bom-ref']})
            return b, p
        mp.setattr(g._V3Projection, 'finish', bad_finish)
        with pytest.raises(g.CBOMGenerationError, match='^REFERENCE_DANGLING$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    proof_fn = sk._project_verified_v3_keys
    with monkeypatch.context() as mp:
        def bad_proof(published, host_id, *, _context=None):
            proof = proof_fn(published, host_id, _context=_context)
            return proof._replace(keys=(proof.keys[0]._replace(host_id='h-'+'0'*64),))
        mp.setattr(sk, '_project_verified_v3_keys', bad_proof)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
            g._build_v3_cbom_projection_bytes(pub, hid, batch=batch)
    assert pub == original and cf.disk(root) == before


def test_native_transport_b4b_store_tamper_and_run_isolation(native, monkeypatch, tmp_path):
    import test_cbom_ssh_keys as kf
    import test_cbom_v3_generation as cf
    from tools import cbom_generation as g, cbom_ssh_keys as sk, run_store as rs
    a, ra = _b4a_actual(native, monkeypatch, tmp_path, 'key-only', run_id='b4b-run-a')
    other = tmp_path/'other'; other.mkdir(mode=0o700)
    second_fixture = globals()['native'].__wrapped__(other)
    b, rb = _b4a_actual(second_fixture, monkeypatch, other, 'key-only', run_id='b4b-run-b')
    ids = [next(h['host_id'] for h in p.manifest['hosts'] if h['target_id'] == A) for p in (a,b)]
    ka, kb = (sk._project_verified_v3_keys(p, h).keys[0] for p,h in zip((a,b),ids))
    assert ka.fingerprint_sha256 == kb.fingerprint_sha256 and ka.asset_id != kb.asset_id
    before = cf.disk(ra), cf.disk(rb)
    with rs.RunStore(ra) as sa, rs.RunStore(rb) as sb:
        ba, bb = (json.loads(g.build_cbom_v3_bytes(s, p.manifest['run_id'], h)[1]) for s,p,h in zip((sa,sb),(a,b),ids))
        refs = [{r for r,n in p['nodes'].items() if n.get('identity_basis') == cf.BASIS} for p in (ba,bb)]
        assert refs[0] and refs[1] and refs[0].isdisjoint(refs[1])
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
            g.build_cbom_v3_bytes(sb, a.manifest['run_id'], ids[0])
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_HOST_NOT_FOUND$'):
            g.build_cbom_v3_bytes(sa, a.manifest['run_id'], 'h-'+'0'*64)
        with pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
            g.build_cbom_bytes(sa, a.manifest['run_id'], ids[0], include_certificates=True)
    assert (cf.disk(ra), cf.disk(rb)) == before
    path = f'details/{ids[0]}/{kf.SLOT}.json'
    (ra/a.manifest['run_id']/path).write_bytes(a.artifacts[path]+b' ')
    def deny(*args, **kwargs): pytest.fail('invalid Store entered projection')
    monkeypatch.setattr(g, '_prepare_v3_cbom_batch', deny)
    with rs.RunStore(ra) as sa, pytest.raises(g.CBOMGenerationError, match='^CBOM_SOURCE_INVALID$'):
        g.build_cbom_v3_bytes(sa, a.manifest['run_id'], ids[0])


def test_native_transport_b4b_public_deny(native):
    test_no_public_live_contract(native)


# B4c: actual Native published Store -> bounded offline consumer chain.
def _b4c_disk(path):
    import hashlib
    return {str(p.relative_to(path)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def _b4c_row(root, rid):
    return next(r for r in json.loads((root/'run_catalog.json').read_bytes())['rows']
                if r['run_id'] == rid)


def _b4c_catalog_bytes(root):
    return {name: (root/name).read_bytes() if (root/name).exists() else None
            for name in ('index.html', 'run_catalog.json')} | {
                'generations': _b4c_disk(root/'catalog.generations')}


def _b4c_charge_sizes(pub, run):
    from tools import run_store_v2 as v2
    sizes = [(run/n).stat().st_size for n in
             ('journal.json', 'run_manifest.json', 'prepared.json', v2.FROZEN_FILE)]
    sizes += [p.stat().st_size for p in (run/'checkpoints').glob('*.json')]
    sizes += [len(raw) for raw in pub.artifacts.values()]
    derived = [p.stat().st_size for n in ('index.html', 'portal.css')
               if (p := run/n).is_file()]
    derived += [p.stat().st_size for p in (run/'portal-v7').glob('*') if p.is_file()]
    sizes.append(sum(derived))  # original _derived_shape aggregate charge, zero if absent
    return sorted(sizes)


@pytest.mark.parametrize('mode', ['all', 'recovery'])
def test_native_transport_b4c_bounded_admission(native, monkeypatch, tmp_path, mode):
    from tools import run_store as rs, run_store_v3 as v3, run_catalog as cat
    from types import MappingProxyType
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, mode, run_id='b4c-admission')
    rid = pub.manifest['run_id']; run = root/rid
    before, trace = _b4c_disk(run), native[4].read_bytes()
    expected = _b4c_charge_sizes(pub, run)
    with rs.RunStore(root) as s, s._locked_v3_run(rid, shared=True) as (fd, lock, check):
        plain, _ = v3._read_bound(s, rid, fd, lock, check)
        assert plain == pub
        for marker_input in (False, True):
            charges=[]; budget=cat._Budget()
            def charge(n):
                charges.append(n); budget.add(n)
            marker = (run/'run_manifest.json').read_bytes()
            marker_arg = None
            if marker_input:
                charge(len(marker)); marker_arg=(marker, v3._signature(fd,'run_manifest.json',s._device))
            actual, binding = v3._read_bound(s,rid,fd,lock,check,admission=charge,marker_input=marker_arg)
            assert actual == pub and sorted(charges) == expected and budget.used == sum(expected)
            binding.recheck(s,fd,lock,check,check_derived=True)
            assert sorted(charges) == expected
    cat.build_catalog(root, with_v3=True)
    row = _b4c_row(root,rid)
    assert (row['publication_status'],row['portal_status'],row['href']) == ('PUBLISHED','NOT_GENERATED',None)
    stable = _b4c_catalog_bytes(root)
    def denied(*a,**kw): pytest.fail('replay after capacity refusal')
    with monkeypatch.context() as mp:
        mp.setattr(cat,'MAX_ADMITTED',sum(expected))
        cat.build_catalog(root,with_v3=True)
        assert _b4c_catalog_bytes(root)==stable
        mp.setattr(cat,'MAX_ADMITTED',sum(expected)-1)
        mp.setattr(v3.Writer,'_replay',denied)
        with pytest.raises(rs.StoreError,match='CATALOG_CAPACITY'):
            cat.build_catalog(root,with_v3=True)
        assert _b4c_catalog_bytes(root)==stable
    caps = [(v3,'CORE_BYTES',sum(map(len,pub.artifacts.values())),lambda n:n),
            (v3,'CHECKPOINT_BYTES',max(p.stat().st_size for p in (run/'checkpoints').glob('*.json')),lambda n:n)]
    for slot in (v3.NATIVE_PREFIX,v3.NATIVE_HOST_FACTS):
        n=max(len(raw) for name,raw in pub.artifacts.items() if name.endswith('/'+slot+'.json'))
        caps.append((v3,'NATIVE_SLOTS',n,lambda n,slot=slot:MappingProxyType({**v3.NATIVE_SLOTS,slot:n})))
    if not pub.manifest['recovery']:
        caps.append((v3,'NATIVE_FILES',len(pub.artifacts['native-run-facts.json']),
                     lambda n:MappingProxyType({**v3.NATIVE_FILES,v3.NATIVE_RUN_FACTS:('native-run-facts.json',n)})))
    for module, name, n, value in caps:
        with monkeypatch.context() as mp:
            mp.setattr(module,name,value(n)); cat.build_catalog(root,with_v3=True)
            assert _b4c_row(root,rid)['publication_status']=='PUBLISHED'
            mp.setattr(module,name,value(n-1)); mp.setattr(v3.Writer,'_replay',denied)
            with pytest.raises(rs.StoreError,match='CATALOG_CAPACITY'):
                cat.build_catalog(root,with_v3=True)
            assert _b4c_catalog_bytes(root)==stable
    assert _b4c_disk(run)==before and native[4].read_bytes()==trace


def _b4c_old_native(root, rid):
    import test_portal_overview as old
    from tools import run_store as rs
    args = old.options(('NOT_ATTEMPTED',))
    args.update(run_id=rid, run_kind='NATIVE_SCAN', batch_contract=rs.S1_BATCH_CONTRACT)
    args['source'] = dict(args['source'], source_kind='NATIVE_COLLECTOR')
    args['requested_flags'] = {t: dict.fromkeys(flags, False)
                              for t, flags in args['requested_flags'].items()}
    with rs.RunStore(root) as s:
        with s.begin(**args): pass
        pub = s.recover(rid)
        assert pub == s.open(rid)
    assert (pub.manifest['manifest_version'],pub.manifest['run_kind']) == ('1.0.0','NATIVE_SCAN')
    return pub


@pytest.mark.parametrize('mode', ['all','mixed','key-only','disabled','stopped','recovery'])
def test_native_transport_b4c_integrated_site(native, monkeypatch, tmp_path, mode):
    from collections import Counter
    from copy import deepcopy
    import hashlib
    import test_portal_v7_publication as witness
    import test_portal_generation_c as legacy
    from tools import (run_store as rs, run_store_v3 as v3, run_catalog as cat,
                       check_portal as checker, render_portal as portal, cbom_generation as cbom,
                       cbom_validation as validator, portal_generation_c as assembler,
                       portal_indexes as indexes, scan_collectors as br, evidence)
    def receipt(nt, target, producer, stage, value):
        if producer == br.CERT and mode == 'all':
            block = value['payload']['roots']['system-tls-certs']['sources'][0]['blocks'][0]
            block['certificate']['subject']='CN=Fixture <tag> & "quoted"'
        return value
    pub, root = _b4a_actual(native,monkeypatch,tmp_path,mode,receipt_hook=receipt,run_id='b4c-product')
    rid=pub.manifest['run_id'];run=root/rid;ids=pub.manifest['expected_host_ids']
    before=_b4c_disk(run); original=deepcopy(pub)
    trace=native[4].read_bytes() if native[4].exists() else None
    other=[]
    if mode=='all':
        other=[_b4c_old_native(root,'b4c-old-native'), legacy._cb2a_publication(root,tmp_path,'legacy'),
               witness.old._noncomplete(root,monkeypatch,'disabled')]
        assert {p.manifest['run_kind'] for p in other}=={'NATIVE_SCAN','LEGACY_IMPORT','SYNTHETIC'}
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    assert _b4c_row(root,rid)['publication_status']=='PUBLISHED'
    assert _b4c_row(root,rid)['portal_status']=='NOT_GENERATED'
    stable=_b4c_catalog_bytes(root)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):cat.build_catalog(root)
    assert _b4c_catalog_bytes(root)==stable
    for old in other:
        old_id=old.manifest['run_id']
        portal.render_run(root,old_id,**({'with_portal_v7':True} if old.manifest['manifest_version']==v3.VERSION else {'with_portal_search':True}))
    old_bytes={old.manifest['run_id']:_b4c_disk(root/old.manifest['run_id']) for old in other}
    calls=Counter(); trusted=[]
    def wrap(mod,name):
        original=getattr(mod,name)
        def call(*a,**kw):
            calls[name]+=1
            if name=='_assemble_v3_render_payload': assert a[0] is trusted[-1]
            result=original(*a,**kw)
            if name=='_read_bound':trusted.append(result[0])
            return result
        return call
    with monkeypatch.context() as mp:
        for mod,name in ((v3,'_read_bound'),(v3.Writer,'_replay'),(assembler,'_assemble_v3_render_payload'),
                         (indexes,'_v3_projection_context'),(validator,'validate_cbom_bytes'),(validator,'_reference_integrity')):
            mp.setattr(mod,name,wrap(mod,name))
        assert portal.main(['--report-root',str(root),'--run-id',rid,'--with-portal-v7'])==0
        assert calls['_read_bound']==calls['_replay']==calls['_assemble_v3_render_payload']==1
        assert calls['validate_cbom_bytes']==calls['_reference_integrity']==len(ids)
        # Existing crypto, asset, native key and summary contexts are per batch.
        assert calls['_v3_projection_context']==4
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    assert checker.main(['--report-root',str(root),'--with-v3'])==0
    checked=checker.check_portal(root,with_v3=True)
    assert checked['checked_runs']==1+len(other) and checked['checked_links']>0
    assert _b4c_row(root,rid)['portal_generation']=='portal-v7' and _b4c_row(root,rid)['href']==rid+'/index.html'
    pages=witness.verify_receipt(run,pub)
    index=(run/'index.html').read_bytes()
    assert b'Native run facts' in index if not pub.manifest['recovery'] else b'native-run-facts.json' in index
    if mode=='all':
        for name in ('certificates.html','search.html'):
            assert b'CN=Fixture &lt;tag&gt; &amp; &#34;quoted&#34;' in pages[name] and b'<tag>' not in pages[name]
    assert (b'href="native-run-facts.json"' in index) is not pub.manifest['recovery']
    for h in pub.manifest['hosts']:
        hid=h['host_id']; raw=pages[hid+'.html']; sealed=h['terminal'] is not None
        for slot in (v3.NATIVE_PREFIX,v3.NATIVE_HOST_FACTS):
            path=f'details/{hid}/{slot}.json'
            assert (path in pub.artifacts) is sealed
            assert (f'href="../{path}"'.encode() in raw) is sealed
    assert all(_b4c_disk(run)[n]==h for n,h in before.items()) and pub==original
    assert all(_b4c_disk(root/r)==b for r,b in old_bytes.items())
    with rs.RunStore(root) as s:
        assert s.open_v3(rid)==pub
        with pytest.raises(rs.StoreError):s.open(rid)
        with pytest.raises(rs.StoreError,match='ALREADY_PUBLISHED'):s.recover_v3(rid)
        for hid in ids:
            pair=cbom.build_cbom_v3_bytes(s,rid,hid)
            assert pair==(pages[hid+'.cbom.json'],pages[hid+'.cbom.provenance.json'])
            assert validator.validate_cbom_bytes(pair[0])==validator.ValidationResult()
            prov=json.loads(pair[1]);assert prov['source_kind']=='NATIVE_COLLECTOR'
            assert prov['bom_sha256']==hashlib.sha256(pair[0]).hexdigest()
            assert prov['coverage']['recovery'] is pub.manifest['recovery']
    after=_b4c_disk(run);stable=_b4c_catalog_bytes(root)
    for opts in ({},{'with_portal_search':True},{'with_portal_v5':True}):
        with pytest.raises(rs.StoreError):portal.render_run(root,rid,**opts)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):cat.build_catalog(root)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):checker.check_portal(root)
    portal.render_run(root,rid,with_portal_v7=True)
    assert _b4c_disk(run)==after and _b4c_catalog_bytes(root)==stable
    if mode=='all':
        moved=tmp_path/'relocated site';root.rename(moved)
        assert checker.check_portal(moved,with_v3=True)==checked
        assert _b4c_disk(moved/rid)==after
    assert native[1]()==[['--list']] and (native[4].read_bytes() if native[4].exists() else None)==trace


def test_native_transport_b4c_publication_boundary(native, monkeypatch, tmp_path):
    from tools import (run_store as rs, run_store_v3 as v3, run_catalog as cat,
                       render_portal as portal, check_portal as checker)
    import test_portal_v7_publication as witness
    pub, root = _b4a_actual(native, monkeypatch, tmp_path, 'disabled', run_id='b4c-boundary')
    rid=pub.manifest['run_id']; run=root/rid; core=_b4c_disk(run)
    cat.build_catalog(root,with_v3=True); stable=_b4c_catalog_bytes(root); hit=[]
    original=rs._write
    def interrupt(fd,name,raw,device,**kw):
        if name==portal._RECEIPT:
            hit.append(name); raise rs.StoreError('STORE_IO')
        return original(fd,name,raw,device,**kw)
    with monkeypatch.context() as mp:
        mp.setattr(rs,'_write',interrupt)
        with pytest.raises(rs.StoreError,match='STORE_IO'):portal.render_run(root,rid,with_portal_v7=True)
    assert hit==[portal._RECEIPT] and not (run/'index.html').exists()
    assert (run/'portal.css').is_file() and _b4c_catalog_bytes(root)==stable
    partial=_b4c_disk(run); assert all(partial[k]==v for k,v in core.items())
    with rs.RunStore(root) as s:assert s.open_v3(rid)==pub
    cat.build_catalog(root,with_v3=True)
    assert (_b4c_row(root,rid)['publication_status'],_b4c_row(root,rid)['portal_status'],_b4c_row(root,rid)['href'])==('PUBLISHED','INVALID',None)
    portal.render_run(root,rid,with_portal_v7=True)
    assert all(_b4c_disk(run)[k]==v for k,v in partial.items())
    cat.build_catalog(root,with_v3=True); assert checker.check_portal(root,with_v3=True)['checked_runs']==1
    witness.verify_receipt(run,pub)
    complete=_b4c_disk(run); stable=_b4c_catalog_bytes(root)
    portal.render_run(root,rid,with_portal_v7=True)
    assert _b4c_disk(run)==complete and _b4c_catalog_bytes(root)==stable
    expected=_b4c_charge_sizes(pub,run)
    with rs.RunStore(root) as s,s._locked_v3_run(rid,shared=True) as (fd,lock,check):
        charges=[]; actual,binding=v3._read_bound(s,rid,fd,lock,check,admission=charges.append)
        assert actual==pub and sorted(charges)==expected
        binding.recheck(s,fd,lock,check,check_derived=True); assert sorted(charges)==expected
    with monkeypatch.context() as mp:
        mp.setattr(cat,'MAX_ADMITTED',sum(expected));cat.build_catalog(root,with_v3=True)
        assert checker.check_portal(root,with_v3=True)['checked_runs']==1
        mp.setattr(cat,'MAX_ADMITTED',sum(expected)-1)
        mp.setattr(v3.Writer,'_replay',lambda *a,**k:pytest.fail('capacity failure replayed core'))
        with pytest.raises(rs.StoreError,match='CATALOG_CAPACITY'):cat.build_catalog(root,with_v3=True)
        with pytest.raises(rs.StoreError,match='CATALOG_CAPACITY'):checker.check_portal(root,with_v3=True)
        assert _b4c_catalog_bytes(root)==stable
    with monkeypatch.context() as mp:
        css=run/'portal.css'; limit=css.stat().st_size
        mp.setattr(portal,'_MAX_CSS',limit);cat.build_catalog(root,with_v3=True)
        mp.setattr(portal,'_MAX_CSS',limit-1)
        mp.setattr(v3.Writer,'_replay',lambda *a,**k:pytest.fail('derived capacity failure replayed core'))
        with pytest.raises(rs.StoreError,match='CATALOG_CAPACITY'):cat.build_catalog(root,with_v3=True)
        assert _b4c_catalog_bytes(root)==stable
    # A same-shape edit must not gain content authority through Store admission.
    page=run/portal._V7_GENERATION/'search.html';raw=page.read_bytes()
    with rs.RunStore(root) as s,s._locked_v3_run(rid,shared=True) as (fd,lock,check):
        actual,binding=v3._read_bound(s,rid,fd,lock,check)
        page.write_bytes(raw+b' ')
        with pytest.raises(rs.StoreError,match='ARTIFACT_CHANGED'):binding.recheck(s,fd,lock,check,check_derived=True)
    with pytest.raises(rs.StoreError):checker.check_portal(root,with_v3=True)
    with rs.RunStore(root) as s:assert s.open_v3(rid)==pub
    cat.build_catalog(root,with_v3=True)
    row=_b4c_row(root,rid);assert (row['publication_status'],row['portal_status'],row['href'])==('PUBLISHED','INVALID',None)
    altered=_b4c_disk(run)
    with pytest.raises(rs.StoreError):portal.render_run(root,rid,with_portal_v7=True)
    assert _b4c_disk(run)==altered
    page.write_bytes(raw)  # test-only restoration, never product repair
    cat.build_catalog(root,with_v3=True)
    # Fixed derived shape is mandatory; a stable index with missing files is unsafe.
    gen=page.parent;foreign=gen/'foreign.html'
    for fault in ('foreign','unsafe-mode','empty','missing','core'):
        if fault=='foreign':witness.write(foreign,b'foreign')
        elif fault=='unsafe-mode':page.chmod(0o644)
        elif fault=='empty':page.write_bytes(b'')
        elif fault=='missing':page.unlink()
        else:(run/'evidence.json').write_bytes(b'{}')
        with pytest.raises(rs.StoreError):checker.check_portal(root,with_v3=True)
        with rs.RunStore(root) as s:
            with pytest.raises(rs.StoreError):s.open_v3(rid)
        cat.build_catalog(root,with_v3=True)
        row=_b4c_row(root,rid);assert (row['publication_status'],row['portal_status'],row['href'])==('INVALID','NOT_VERIFIED',None)
        if fault=='foreign':foreign.unlink()
        elif fault=='unsafe-mode':page.chmod(0o600)
        elif fault in ('empty','missing'):witness.write(page,raw)
        else:(run/'evidence.json').write_bytes(pub.artifacts['evidence.json'])
        cat.build_catalog(root,with_v3=True)
    assert _b4c_disk(run)==complete and checker.check_portal(root,with_v3=True)['checked_runs']==1


def test_native_transport_b4c_history_two_digests(native,monkeypatch,tmp_path):
    from tools import run_store as rs,run_catalog as cat
    from contextlib import ExitStack
    import test_portal_v7_publication as witness
    pub,root=_b4a_actual(native,monkeypatch,tmp_path,'disabled',run_id='b4c-history')
    rid=pub.manifest['run_id'];run=root/rid
    cat.build_catalog(root,with_v3=True);prior=_b4c_row(root,rid)
    assert prior['run_kind']=='NATIVE_SCAN' and prior['publication_status']=='PUBLISHED' and prior['href'] is None
    original={n:(run/n).read_bytes() for n in ('run_manifest.json','prepared.json','journal.json')}
    for fault in ('missing','invalid','busy','half-json','half-html','removed'):
        # Reset each admitted history using actual explicit validation.
        cat.build_catalog(root,with_v3=True); saved={n:(root/n).read_bytes() for n in (cat.JSON,cat.HTML)}
        if fault=='removed':run.rename(tmp_path/'detached-history')
        else:
            if fault=='invalid':witness.write(run/'run_manifest.json',b'{}')
            else:(run/'run_manifest.json').unlink()
            if fault.startswith('half-'):(root/(cat.JSON if fault=='half-json' else cat.HTML)).unlink()
        before=_b4c_catalog_bytes(root)
        with ExitStack() as stack:
            if fault=='busy':
                s=stack.enter_context(rs.RunStore(root));stack.enter_context(s._locked_v3_run(rid,shared=False))
            with pytest.raises(rs.StoreError,match='^CATALOG_V3_OPT_IN_REQUIRED$'):
                cat.build_catalog(root,recover=fault.startswith('half-'))
            assert _b4c_catalog_bytes(root)==before
            cat.build_catalog(root,recover=fault.startswith('half-'),with_v3=True)
            if fault!='removed':
                row=_b4c_row(root,rid)
                assert row['publication_status']==('INVALID' if fault=='invalid' else 'BUSY' if fault=='busy' else 'UNPUBLISHED_OR_INCOMPLETE')
                assert row['href'] is None
        if fault=='removed':(tmp_path/'detached-history').rename(run)
        else:witness.write(run/'run_manifest.json',original['run_manifest.json'])
    # Both historical digests remain protected across an interrupted pair switch.
    cat.build_catalog(root,with_v3=True); prior=_b4c_row(root,rid)
    run.rename(tmp_path/'prior-v3');old=_b4c_old_native(root,rid)
    replace=cat._replace_slot
    def interrupt(fd,device,name,old,raw):
        if name==cat.HTML:raise rs.StoreError('STORE_IO')
        return replace(fd,device,name,old,raw)
    with monkeypatch.context() as mp:
        mp.setattr(cat,'_replace_slot',interrupt)
        with pytest.raises(rs.StoreError,match='STORE_IO'):cat.build_catalog(root,with_v3=True)
    current=_b4c_row(root,rid);assert current['publication_status']=='PUBLISHED' and current['manifest_sha256']!=prior['manifest_sha256']
    before=_b4c_catalog_bytes(root);damaged=_b4c_disk(run)
    with pytest.raises(rs.StoreError,match='^CATALOG_V3_OPT_IN_REQUIRED$'):cat.build_catalog(root,recover=True)
    assert _b4c_catalog_bytes(root)==before and _b4c_disk(run)==damaged
    cat.build_catalog(root,recover=True,with_v3=True);cat.build_catalog(root)
    assert _b4c_row(root,rid)==current and _b4c_disk(run)==damaged
    # Exact old Native proof remains sufficient when a marker is absent and
    # its original sealed plan identifies the same admitted digest.
    (run/'run_manifest.json').unlink();cat.build_catalog(root)
    assert _b4c_row(root,rid)['publication_status']=='UNPUBLISHED_OR_INCOMPLETE'
    # Re-admit the old snapshot, then lose both historical witnesses.
    with rs.RunStore(root) as s:assert s.recover(rid)==old
    cat.build_catalog(root);(run/'run_manifest.json').unlink();(run/'prepared.json').unlink()
    before=_b4c_catalog_bytes(root)
    with pytest.raises(rs.StoreError,match='^CATALOG_V3_OPT_IN_REQUIRED$'):cat.build_catalog(root)
    assert _b4c_catalog_bytes(root)==before
    cat.build_catalog(root,with_v3=True);assert _b4c_row(root,rid)['href'] is None


def test_native_transport_b4c_context_rejections(native,monkeypatch,tmp_path):
    from tools import (run_store as rs,run_store_v3 as v3,render_portal as portal,
                       portal_generation_c as assembler,portal_search as search,check_portal as checker)
    from copy import deepcopy
    pub,root=_b4a_actual(native,monkeypatch,tmp_path,'all',run_id='b4c-context')
    before=_b4c_disk(root);original=deepcopy(pub)
    fn=assembler._assemble_v3_buffers
    for fault in ('foreign-state','source','prefix-refs','facts-refs','run-facts-path','missing','cert-digest'):
        def inject(published):
            state=fn(published);m=published.manifest
            if fault=='foreign-state':return state._replace(published=deepcopy(published))
            if fault=='source':m['source']['producer_id']='foreign'
            if fault=='prefix-refs':
                entry=next(r for r in m['artifacts'] if r['slot']==v3.NATIVE_PREFIX and r['evidence_ids'])
                entry['evidence_ids']=[]
            if fault=='facts-refs':
                entry=next(r for r in m['artifacts'] if r['slot']==v3.NATIVE_HOST_FACTS)
                entry['evidence_ids']=['e-'+'f'*64]
            if fault=='run-facts-path':next(r for r in m['artifacts'] if r['kind']==v3.NATIVE_RUN_FACTS)['path']='foreign.json'
            if fault=='missing':m['missing_artifacts'].append(dict(path='native-run-facts.json',reason_code='REQUIRED_ARTIFACT_MISSING'))
            if fault=='cert-digest':next(iter(state.batch.asset_projection['occurrences'].values()))['detail_sha256']='f'*64
            return state
        with monkeypatch.context() as mp:
            mp.setattr(assembler,'_assemble_v3_buffers',inject)
            with pytest.raises(rs.StoreError,match='^PORTAL_PAYLOAD_INVALID$'):assembler._assemble_v3_render_payload(deepcopy(pub))
    state=fn(pub);ctx=portal._V3RenderContext(pub,state)
    for foreign in (None,{},ctx):
        with pytest.raises(rs.StoreError,match='^PORTAL_PAYLOAD_INVALID$'):
            search._render_search_page(pub,deepcopy(ctx.crypto),ctx.assets,ctx.summary,page_limit=assembler._MAX_HTML,
                html_limit=assembler._MAX_HTML_TOTAL,bundle_limit=assembler._MAX_BUNDLE,v3_context=foreign)
    # A fixed legacy empty-table span is allowed only at the renderer's
    # certificate/service page locations, not a general HTML attribute.
    for version in ('portal-v5','portal-v6','portal-v7'):
        checker._Page(b'<td colspan="3">none</td>',f'run/{version}/certificates.html')
    for raw,path in ((b'<td colspan="4">x</td>','run/portal-v7/certificates.html'),
                     (b'<a colspan="3">x</a>','run/portal-v7/certificates.html'),
                     (b'<td colspan="3">x</td>','run/portal-v7/coverage.html')):
        with pytest.raises(rs.StoreError,match='PORTAL_HTML_UNSAFE'):checker._Page(raw,path)
    assert _b4c_disk(root)==before and pub==original


@pytest.mark.parametrize('boundary',['unprepared','prepared','stage'])
def test_native_transport_b4c_strict_unpublished(native,monkeypatch,tmp_path,boundary):
    from tools import run_store as rs,run_store_v3 as v3,scan_workflow as sw,render_portal as portal
    rid='b4c-strict';root=tmp_path/'private-store';run=root/rid;injected=[]
    def write(path):
        path.write_bytes(portal._render_css());path.chmod(0o600);injected.append(path)
    with monkeypatch.context() as mp:
        if boundary=='unprepared':
            original=v3.Writer._prepare_native
            def before(w,result):
                write(run/'portal.css');return original(w,result)
            mp.setattr(v3.Writer,'_prepare_native',before)
        else:
            original=v3.Writer._native_before_marker
            def before(w,tx):
                write((run/tx.stage if boundary=='stage' else run)/'portal.css')
                return original(w,tx)
            mp.setattr(v3.Writer,'_native_before_marker',before)
        with pytest.raises(sw._WorkflowError) as exc:
            _b4a_actual(native,mp,tmp_path,'disabled',run_id=rid)
        assert exc.value.store_code=='UNINDEXED_ARTIFACT'
    assert len(injected)==1 and not (run/'run_manifest.json').exists()
    assert (run/'prepared.json').exists() is (boundary!='unprepared')
    before=_b4c_disk(run)
    with rs.RunStore(root) as s:
        with pytest.raises(rs.StoreError):s.open_v3(rid)
        with pytest.raises(rs.StoreError,match='UNINDEXED_ARTIFACT'):s.recover_v3(rid)
        assert _b4c_disk(run)==before
        injected[0].unlink()  # test removes the deliberately foreign file
        recovered=s.recover_v3(rid)
        assert s.open_v3(rid)==recovered
        assert recovered.manifest['recovery'] is (boundary=='unprepared')
        with pytest.raises(rs.StoreError,match='ALREADY_PUBLISHED'):s.recover_v3(rid)
    assert all(_b4c_disk(run)[n]==digest for n,digest in before.items() if n.startswith('checkpoints/'))
    assert native[1]()==[['--list']]


def _entry_id_duplicate_receipt(nt, target, producer, stage, receipt):
    from copy import deepcopy
    br = nt.bridge
    # Real typed receipts enter the existing Task/Action/Worker path. Identical
    # fingerprints on both hosts and multiple sources on each host are intended.
    if producer == br.SSH and stage == 'keys' and receipt['payload'] is not None:
        rows = receipt['payload']['rows']
        rows.append(dict(rows[0], source_ref='key-'+'d'*64))
        rows.sort(key=lambda r: r['source_ref'])
    if producer == br.CERT and receipt['payload'] is not None:
        root = receipt['payload']['roots']['system-tls-certs']
        other = deepcopy(root['sources'][0])
        other.update(source_id='src-'+'f'*64, target_id='src-'+'f'*64)
        root['sources'].append(other); root['sources'].sort(key=lambda r:r['source_id']); root['entries'] += 1
    return receipt


def _entry_id_assert(pub, authority):
    from tools import evidence, run_store_v3 as v3, scan_collectors as br
    import jsonschema
    schema=json.loads((ROOT/'schemas/run-manifest-1.1.0.schema.json').read_bytes())
    assert schema == v3.manifest_schema_v3()
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema).validate(pub.manifest)
    m=pub.manifest; d=pub.document; rid=m['run_id']
    expected = {}
    for h in m['hosts']:
        key=None if authority is not None else h['target_id']
        hid=evidence.host_id(authority,h['target_id'],run_id=rid,identity_key=key)
        assert h['host_id']==hid and h['identity_key']==key and h['inventory_authority_id']==authority
        assert h['identity_scope']==('STABLE' if authority is not None else 'RUN_SCOPED')
        expected[hid]=h
    assert set(m['expected_host_ids'])==set(expected)=={h['host_id'] for h in d['hosts']}
    assert all(all(h[k]==expected[h['host_id']][k] for k in h) for h in d['hosts'])
    assert all(a['identity_scope']=='RUN_SCOPED' and a['asset_id']==evidence.asset_id(a['host_id'],a['asset_kind'],a['identity_key'],run_id=rid)
               for a in d['assets'])
    for c in d['collections']:
        assert c['collection_id']==evidence.collection_id(rid,c['host_id'],c['collector_id'],c['scope_key'])
    for e in d['evidence']:
        assert e['evidence_id']==evidence.evidence_id(rid,e['host_id'],e['collection_id'],e['observation_key'])
    evidence._validate_v3_raw(d)
    return expected


@pytest.mark.parametrize('mode', ['all','disabled','stopped','recovery','prepared'])
def test_native_transport_entry_id_actual(native, monkeypatch, tmp_path, mode):
    from tools import run_store_v3 as v3, run_store as rs, native_replay as replay, native_transport as nt, scan_collectors as br
    from copy import deepcopy
    auth='fixture-authority-a'; captured=[]
    pub,root=_b4a_actual(native,monkeypatch,tmp_path,mode,run_id='entry-id-'+mode,
                        inventory_authority_id=auth,captured=captured,
                        receipt_hook=_entry_id_duplicate_receipt if mode=='all' else None)
    hosts=_entry_id_assert(pub,auth); rid=pub.manifest['run_id']; before=_b4c_disk(root/rid)
    journal=rs._unseal((root/rid/'journal.json').read_bytes(),v3.MANIFEST_BYTES); scope=v3._b1_scope(journal['scope'])
    assert scope.keys()=={'target_ids','flags','limits','profile','inventory_authority_id'} and scope['inventory_authority_id']==auth
    assert journal['scope']['hosts']==[br.host_record(rid,hosts[h]['target_id'],'NOT_ATTEMPTED','NOT_ATTEMPTED',inventory_authority_id=auth) for h in sorted(hosts)]
    for h in hosts.values():
        if h['terminal'] is not None:
            facts=json.loads(pub.artifacts[f"details/{h['host_id']}/{v3.NATIVE_HOST_FACTS}.json"])
            assert facts['scope_sha256']==nt._b1_sha(scope)
        else:
            assert not any(e['host_id']==h['host_id'] for e in pub.manifest['artifacts'])
    if mode=='recovery':
        assert [next(h['attempt_status'] for h in hosts.values() if h['target_id']==n) for n in (A,B,C)]==['ATTEMPTED','UNKNOWN','NOT_ATTEMPTED']
        assert pub.manifest['recovery'] and pub.assessed is None
    else:
        rc,result=captured[0]
        assert result['scope']==scope and result['run_facts']['scope_sha256']==nt._b1_sha(scope)
        assert rc==pub.manifest['batch_rc']
        projections=replay._replay_run(result,rc,rules_raw=pub.artifacts['producer_rules.json'])
        for n,p in projections.items():
            row=next(x for x in result['hosts'] if x['facts']['target_id']==n)
            assert p.document==row['evidence'] and p.companions==row['companions']
        if mode=='all':
            assert rc==5 and pub.manifest['run_state']=='PARTIAL'
            assert len(pub.document['assets'])==4
            for hid in hosts:
                assets=[a for a in pub.document['assets'] if a['host_id']==hid]
                assert {a['asset_kind'] for a in assets}=={'public_key','certificate'}
                assert {a['asset_kind']:len(a['evidence_ids']) for a in assets}=={'public_key':2,'certificate':6}
        if mode=='disabled':assert rc==6 and not pub.document['assets']
    with rs.RunStore(root) as store:
        assert store.open_v3(rid)==pub
        with pytest.raises(rs.StoreError,match='ALREADY_PUBLISHED'): store.recover_v3(rid)
    assert _b4c_disk(root/rid)==before


def _entry_id_compare_runs(pubs, foreign='foreign-a'):
    def hostmap(pub):return {h['target_id']:h['host_id'] for h in pub.document['hosts']}
    def assets(pub):return {a['asset_id'] for a in pub.document['assets']}
    assert hostmap(pubs['stable-a'])==hostmap(pubs['stable-b'])
    assert not set(hostmap(pubs['stable-a']).values()) & set(hostmap(pubs[foreign]).values())
    assert not set(hostmap(pubs['stable-a']).values()) & set(hostmap(pubs['run-scoped']).values())
    assert all(len(assets(p))==4 for p in pubs.values())
    for rid,p in pubs.items():
        for other,q in pubs.items():
            if rid!=other:
                assert not assets(p)&assets(q)
                for reg,key in (('collections','collection_id'),('evidence','evidence_id')):
                    assert not {r[key] for r in p.document[reg]} & {r[key] for r in q.document[reg]}


def _entry_id_compare_replay(pubs,captures):
    from tools import native_replay as replay, scan_collectors as br
    rc,result=captures['run-scoped'][0]
    assert set(result['scope'])=={'target_ids','flags','limits','profile'}
    # Cross-run substitution, even with the same stable host IDs, is not a
    # valid replay. No foreign companion or evidence is allowed to migrate.
    from copy import deepcopy
    bad=deepcopy(captures['stable-b'][0][1]);bad['hosts'][0]=deepcopy(captures['stable-a'][0][1]['hosts'][0])
    from tools import native_transport as nt
    bad['run_facts']['host_facts_sha256s'][0]=nt._b1_sha(bad['hosts'][0]['facts'])
    with pytest.raises(br.BridgeError,match='INVALID_NATIVE_RESULT'):
        replay._replay_run(bad,captures['stable-b'][0][0],rules_raw=pubs['stable-b'].artifacts['producer_rules.json'])


def _entry_id_render_one(root,rid,p):
    import hashlib
    import jsonschema
    import test_portal_v7_publication as witness
    from tools import run_store as rs, run_store_v3 as v3, render_portal as portal, cbom_generation as cbom, cbom_validation as validator
    cff_schema=json.loads((ROOT/'schemas/cff-projection-1.0.0.schema.json').read_bytes())
    cff=json.loads(p.artifacts['cff_projection.json']);jsonschema.Draft202012Validator(cff_schema).validate(cff)
    assert cff['evidence_document_sha256']==hashlib.sha256(p.artifacts['assessed_evidence.json']).hexdigest()
    assert {r['host_id'] for r in cff['per_host']}==set(p.manifest['expected_host_ids'])
    assert portal.main(['--report-root',str(root),'--run-id',rid,'--with-portal-v7'])==0
    pages=witness.verify_receipt(root/rid,p)
    with rs.RunStore(root) as s:
        assert s.open_v3(rid)==p
        for hid in p.manifest['expected_host_ids']:
            pair=cbom.build_cbom_v3_bytes(s,rid,hid)
            assert pair==(pages[hid+'.cbom.json'],pages[hid+'.cbom.provenance.json'])
            assert validator.validate_cbom_bytes(pair[0])==validator.ValidationResult()
            bom,prov=map(json.loads,pair)
            assert prov['host_id']==hid and prov['run_id']==rid and prov['source_kind']=='NATIVE_COLLECTOR'
            local={a['asset_id'] for a in p.document['assets'] if a['host_id']==hid}
            local_e={e['evidence_id'] for e in p.document['evidence'] if e['host_id']==hid}
            assert set(prov['observations'])==local_e
            assert all(n['host_id']==hid and set(n['asset_ids'])<=local and set(n['evidence_ids'])<=local_e
                       for n in prov['nodes'].values())
            assert set(prov['coverage']['standalone_key_coverage']['projected_asset_ids'])=={
                a['asset_id'] for a in p.document['assets'] if a['host_id']==hid and a['asset_kind']=='public_key'}
            page=pages[hid+'.html']
            for slot in (v3.NATIVE_PREFIX,v3.NATIVE_HOST_FACTS):
                assert f'href="../details/{hid}/{slot}.json"'.encode() in page
    print('ENTRY_ID_RENDERED',rid,flush=True)


def _entry_id_check_history(root,pubs,before,old,old_bytes):
    from tools import run_store as rs, run_catalog as cat, render_portal as portal, check_portal as checker
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    assert checker.main(['--report-root',str(root),'--with-v3'])==0
    checked=checker.check_portal(root,with_v3=True)
    assert checked['checked_runs']==3 and checked['checked_links']>0
    for rid in ('stable-a','stable-b',old):assert _b4c_row(root,rid)['portal_generation']=='portal-v7'
    assert all(_b4c_row(root,r)['portal_status']=='NOT_GENERATED' for r in pubs if r not in ('stable-a','stable-b',old))
    assert _b4c_disk(root/old)==old_bytes
    for r,files in before.items():assert all(_b4c_disk(root/r)[n]==h for n,h in files.items())
    final={r:_b4c_disk(root/r) for r in pubs}; catalog=_b4c_catalog_bytes(root)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):cat.build_catalog(root)
    portal.render_run(root,'stable-a',with_portal_v7=True)
    assert final=={r:_b4c_disk(root/r) for r in pubs} and catalog==_b4c_catalog_bytes(root)


def test_native_transport_entry_id_cross_run_consumers(monkeypatch,tmp_path):
    from tools import run_catalog as cat, render_portal as portal
    root=tmp_path/'shared-reports';root.mkdir(mode=0o700)
    pubs={}; captures={}; traces={}
    for rid,auth in (('stable-a','fixture-authority-a'),('stable-b','fixture-authority-a'),
                     ('foreign-a','fixture-authority-b'),('run-scoped',None)):
        t=tmp_path/rid;t.mkdir(mode=0o700); fixture=native.__wrapped__(t)
        captures[rid]=[]
        pub,_=_b4a_actual(fixture,monkeypatch,t,'all',run_id=rid,inventory_authority_id=auth,
            report_root=root,captured=captures[rid],receipt_hook=_entry_id_duplicate_receipt)
        assert fixture[1]()==[['--list']]
        traces[rid]=(fixture[4],fixture[4].read_bytes())
        _entry_id_assert(pub,auth); pubs[rid]=pub
        print('ENTRY_ID_ACTUAL_RUN',rid,auth, pub.manifest['batch_rc'],flush=True)
    _entry_id_compare_runs(pubs)
    _entry_id_compare_replay(pubs,captures)
    # Render original RUN_SCOPED history before either stable report. Keep its
    # published files and catalog opt-in protection exactly intact.
    old='run-scoped'; before={r:_b4c_disk(root/r) for r in pubs}
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    assert portal.main(['--report-root',str(root),'--run-id',old,'--with-portal-v7'])==0
    old_bytes=_b4c_disk(root/old)
    for rid in ('stable-a','stable-b'):
        _entry_id_render_one(root,rid,pubs[rid])
    _entry_id_check_history(root,pubs,before,old,old_bytes)
    assert all(p.read_bytes()==raw for p,raw in traces.values())


@pytest.mark.parametrize('value',['','../bad','https://fixture.invalid','a/b',True,1,'A'*129,'fixture authority'])
def test_native_transport_entry_id_invalid_authority(native,value):
    from tools import batch_execution as nb
    source,calls,request,_,marker,_=native
    with pytest.raises(nb.Denied,match='INVALID_INVENTORY_AUTHORITY'):
        nb._NativeCollectorA2Context(source(),request(),inventory_authority_id=value)
    assert calls()==[] and not marker.exists()


@pytest.mark.parametrize('mode',['a2','b1','drift','foreign-expected','scope-drift','injection'])
def test_native_transport_entry_id_authority_boundaries(native,monkeypatch,tmp_path,mode):
    from tools import batch_execution as nb, native_transport as nt, scan_workflow as sw, scan_collectors as br
    from tools import run_store as rs, run_store_v3 as v3
    source,calls,request,_,marker,_=native
    _a2_reset(monkeypatch,nb)
    flags=_a1_flags() if mode=='injection' else _a1_flags(br.KEYS)
    common=dict(ansible_python_interpreter='/usr/bin/python3',ansible_pipelining=True,**flags)
    overrides={A:dict(common),B:dict(common)}
    auth='fixture-authority-a'
    if mode=='injection':
        for h in overrides.values():h.update(inventory_authority_id='untrusted-label',pqc_inventory_authority_id='untrusted-label')
        monkeypatch.setenv('PQC_INVENTORY_AUTHORITY_ID','untrusted-environment')
        with pytest.raises(batch.Denied,match='UNSUPPORTED_SCOPE_FIELD'):request(pqc_inventory_authority_id='untrusted-scope')
        auth=None
    path=source(overrides=overrides)
    ctx=nb._NativeCollectorA2Context(path,request(pqc_run_id='entry-id-boundary'),inventory_authority_id=auth)
    root=tmp_path/'private-store';root.mkdir(mode=0o700)
    monkeypatch.setattr(nt,'_worker',lambda *a,**k:pytest.fail('unexpected managed worker'))
    if mode in ('a2','b1'):
        with pytest.raises(nb.Denied):getattr(nb,'_execute_native_collectors_'+mode)(ctx)
        assert not ctx._batch_used
    else:
        with rs.RunStore(root) as s:
            if mode=='drift':ctx._inventory_authority_id='foreign-authority'
            if mode=='foreign-expected':
                begin=v3._begin
                def foreign(store,**kw):
                    kw['expected_hosts'][0]['inventory_authority_id']='foreign-authority'
                    return begin(store,**kw)
                monkeypatch.setattr(v3,'_begin',foreign)
            if mode=='scope-drift':
                reserve=sw._NativeControl.reserve
                def drift(control,session,horizon):
                    session.scope['inventory_authority_id']='foreign-authority'
                    session.scope_sha=nt._b1_sha(session.scope)
                    return reserve(control,session,horizon)
                monkeypatch.setattr(sw._NativeControl,'reserve',drift)
            if mode=='injection':
                result=sw._execute_native_scan_workflow(ctx,s)
                assert result.batch_rc==6
                _entry_id_assert(s.open_v3('entry-id-boundary'),None)
            else:
                with pytest.raises((nb.Denied,sw._WorkflowError)):
                    sw._execute_native_scan_workflow(ctx,s)
    assert not marker.exists() and calls()==[['--list']]
    if mode!='injection':assert not (root/'entry-id-boundary').exists()
    assert nt._B1_ACTIVE.get() is None and nt._B1_PROJECTION.get() is None and rs._STORAGE_LEASE.get() is None


def test_native_transport_entry_id_schema_runtime(native,monkeypatch,tmp_path):
    from copy import deepcopy
    import jsonschema
    from tools import run_store as rs, run_store_v3 as v3, run_store_v2 as v2, scan_collectors as br, evidence
    pub,root=_b4a_actual(native,monkeypatch,tmp_path,'disabled',run_id='entry-id-schema',inventory_authority_id='fixture-authority-a')
    m=pub.manifest;rid=m['run_id']; journal=rs._unseal((root/rid/'journal.json').read_bytes(),v3.MANIFEST_BYTES)
    schema=jsonschema.Draft202012Validator(v3.manifest_schema_v3());schema.validate(m)
    def substitute(h,auth):
        h.update(br.host_record(rid,h['target_id'],h['host_state'],h['reason_code'],inventory_authority_id=auth))
    for kind in ('mixed','foreign','invalid','wrong-id','source-cross','synthetic-stable','key-not-null'):
        x=deepcopy(m); s=deepcopy(journal['scope'])
        for d in (x,s):
            if kind=='mixed':substitute(d['hosts'][0],None)
            elif kind=='foreign':substitute(d['hosts'][0],'fixture-authority-b')
            elif kind=='invalid':d['hosts'][0]['inventory_authority_id']='bad/path'
            elif kind=='wrong-id':d['hosts'][0]['host_id']='h-'+'0'*64
            elif kind=='source-cross':d['source']=deepcopy(v2.SOURCE)
            elif kind=='synthetic-stable':d.update(run_kind='SYNTHETIC',source=deepcopy(v2.SOURCE))
            else:d['hosts'][0]['identity_key']=d['hosts'][0]['target_id']
        if kind not in ('foreign','wrong-id'):assert not schema.is_valid(x),kind
        with pytest.raises(rs.StoreError):v3._scope(s)
    b=deepcopy(journal['scope']);targets=[h['target_id'] for h in b['hosts']]
    before=_b4c_disk(root)
    with rs.RunStore(root) as store:
        with pytest.raises(rs.StoreError):store._begin_v3(run_id='not-native',
            expected_hosts=[dict(target_id=n,inventory_authority_id='fixture-authority-a',identity_key=None) for n in targets],
            requested_flags=v3._b1_scope(b)['flags'],limits=b['limits'],profile=b['profile'],producer_rules_raw=pub.artifacts['producer_rules.json'])
        assert store.open_v3(rid)==pub
    assert _b4c_disk(root)==before and not (root/'not-native').exists()


def _entry_id_rehashed_rejections(pub,root,result,rc):
    from copy import deepcopy
    from tools import (assessment, evidence, native_transport as nt, native_replay as replay,
        scan_collectors as br, ssh_posture as ssh, cert_assets as cert, run_store as rs, run_store_v3 as v3)
    rid=result['run_id'];scope=result['scope'];started=result['run_facts']['started_at']
    raw=pub.artifacts['producer_rules.json'];rules=assessment.load_rules(raw)
    before=_b4c_disk(root/rid);row=result['hosts'][0];target=row['facts']['target_id'];flags=scope['flags'][target]
    identity=br._native_identity(scope,rid,target,row['facts']['scope_sha256'])
    hid=row['evidence']['hosts'][0]['host_id']; cp=root/rid/'checkpoints'/(hid+'.json'); cp_raw=cp.read_bytes()
    def reject(bad):
        with pytest.raises(br.BridgeError,match='INVALID_NATIVE_RESULT'):
            replay._replay_run(bad,rc,rules_raw=raw)
    # Rebuild the alternative with the genuine original public producer APIs,
    # not a guessed ID or invalid hash. The public Native source label alone
    # still has the old STABLE semantics, not the private Native asset policy.
    for promoted in (br.SSH,br.CERT):
        bad=deepcopy(result); altered=bad['hosts'][0];host=deepcopy(row['evidence']['hosts'][0])
        doc=br._document(rid,started,[host],evidence._native_v3_source());companions={};platform=None
        for record in row['prefix']['records']:
            producer=record['producer_id'];snapshot=deepcopy(record['snapshot']);observed=record['observed_at']
            source=dict(source_kind='NATIVE_COLLECTOR',producer_id=producer,producer_version=br.VERSIONS[producer],
                        origin_ref='i2-native-a2',input_sha256=nt._b1_sha(snapshot))
            doc,detail=br._normalize(doc,host,producer,snapshot,source,observed,rules,flags,platform,
                                    None if producer==promoted else identity)
            companions[producer]=detail
            if producer==br.PLATFORM:platform=snapshot
        doc['run']=deepcopy(row['evidence']['run'])
        evidence.validate_document(doc)
        asset,=[a for a in doc['assets'] if a['asset_kind']==('public_key' if promoted==br.SSH else 'certificate')]
        assert asset['identity_scope']=='STABLE' and asset['asset_id']==evidence.asset_id(hid,asset['asset_kind'],asset['identity_key'])
        if promoted==br.SSH:
            ssh.validate_details(doc,companions[promoted],rules)
            with pytest.raises(evidence.EvidenceError,match='SSH_DETAIL_MISMATCH'):
                ssh._validate_details(doc,companions[promoted],rules,identity=identity)
        else:
            cert.validate_cert_details(doc,companions[promoted],rules)
            with pytest.raises(evidence.EvidenceError,match='CERT_DETAILS'):
                cert._validate_cert_details(doc,companions[promoted],rules,identity=identity)
        altered.update(evidence=doc,companions=companions)
        altered['facts'].update(evidence_sha256=nt._b1_hash(evidence._encode(doc)),companions_sha256=nt._b1_sha(companions))
        bad['run_facts']['host_facts_sha256s'][0]=nt._b1_sha(altered['facts']);reject(bad)
        with pytest.raises(br.BridgeError,match='INVALID_NATIVE_RESULT'):
            replay._replay_host(run_id=rid,scope=scope,started_at=started,rules_raw=raw,host=altered)
        # Exact sealed checkpoint hash is recomputed as well. The real Store
        # must reject rather than trust an internally self-consistent forgery.
        body=rs._unseal(cp_raw,v3.CHECKPOINT_BYTES);body['document']=doc
        for d in body['details']:
            if d['slot']==v3.NATIVE_HOST_FACTS:d['value']=altered['facts']
            elif d['slot']==v3.PRODUCER_SLOTS[promoted]:d['value']=companions[promoted]
        cp.write_bytes(rs._seal(body,v3.CHECKPOINT_BYTES))
        try:
            with rs.RunStore(root) as s:
                with pytest.raises(rs.StoreError):s.open_v3(rid)
        finally:cp.write_bytes(cp_raw)
        print('ENTRY_ID_REHASHED_PROMOTION_REJECTED',promoted,flush=True)
    for mode in ('foreign-authority','missing-authority','null-authority','scope-digest','foreign-host','foreign-companion','snapshot-label'):
        bad=deepcopy(result);h=bad['hosts'][0]
        if mode=='foreign-authority':bad['scope']['inventory_authority_id']='fixture-authority-b'
        elif mode=='missing-authority':del bad['scope']['inventory_authority_id']
        elif mode=='null-authority':bad['scope']['inventory_authority_id']=None
        elif mode=='scope-digest':h['facts']['scope_sha256']='0'*64
        elif mode=='foreign-host':h['evidence']=deepcopy(bad['hosts'][1]['evidence'])
        elif mode=='foreign-companion':h['companions'][br.CERT]=deepcopy(bad['hosts'][1]['companions'][br.CERT])
        else:h['prefix']['records'][-1]['snapshot']['inventory_authority_id']='fixture-authority-b'
        if mode in ('foreign-authority','missing-authority','null-authority'):
            digest=nt._b1_sha(bad['scope']);bad['run_facts']['scope_sha256']=digest
            for item in bad['hosts']:item['facts']['scope_sha256']=digest
        h['facts'].update(evidence_sha256=nt._b1_hash(evidence._encode(h['evidence'])),
            companions_sha256=nt._b1_sha(h['companions']),prefix_sha256=nt._b1_sha(h['prefix']))
        bad['run_facts']['host_facts_sha256s']=[nt._b1_sha(x['facts']) for x in bad['hosts']];reject(bad)
    # Outside an actual active session, even the exact published prefix and
    # facts cannot obtain the live policy. Offline proof is not a Writer grant.
    with pytest.raises(nt.batch.Denied,match='INVALID_NATIVE_RESULT'):
        br._normalize_native_prefix(row['prefix'],rid,target,flags,started,rules,row['facts'])
    with rs.RunStore(root) as s:
        with pytest.raises(rs.StoreError):v3.begin_native(s,session=None)
        assert s.open_v3(rid)==pub
    assert _b4c_disk(root/rid)==before
    print('ENTRY_ID_REHASHED_SCOPE_HOST_COMPANION_AND_GRANT_REJECTED',flush=True)


def test_native_transport_entry_id_rehashed_rejections(native,monkeypatch,tmp_path):
    captured=[]
    pub,root=_b4a_actual(native,monkeypatch,tmp_path,'all',run_id='entry-id-rehashed',
                         inventory_authority_id='fixture-authority-a',captured=captured,
                         receipt_hook=_entry_id_duplicate_receipt)
    trace=native[4].read_bytes();rc,result=captured[0]
    _entry_id_rehashed_rejections(pub,root,result,rc)
    assert native[4].read_bytes()==trace


def test_native_transport_entry_id_synthetic_stable_public(tmp_path):
    import test_ssh_posture as fixture
    from tools import evidence, ssh_posture as ssh
    fixture.make_fixture(tmp_path)
    snapshot=fixture.snapshot(sshd_on=False,keys=fixture.read_fixture(tmp_path,'keys'))
    doc,detail=fixture.norm(snapshot,fixture.document())
    asset,=doc['assets'];assert doc['hosts'][0]['identity_scope']=='STABLE'
    assert asset['identity_scope']=='STABLE' and asset['asset_id']==evidence.asset_id(asset['host_id'],'public_key',asset['identity_key'])
    ssh.validate_details(doc,detail,fixture.RULES)


# ENTRY-CLI R2: use actual Controller, native scheduler, Store and typed I/O.
# Fault seams only schedule a local signal or fail an existing transition.
_ENTRY_RESULT_KEYS = frozenset(('execution_result_version', 'run_id', 'batch_rc', 'run_state',
    'reason_code', 'publication_state', 'publication_unconfirmed', 'interrupted',
    'late_interrupted', 'stage', 'store_code', 'capacity_stage'))


def _entry_cli_state():
    import ctypes
    import signal
    from tools import native_transport as nt, run_store as rs
    old = ctypes.c_int()
    assert ctypes.CDLL(None, use_errno=True).prctl(37, ctypes.byref(old), 0, 0, 0) == 0
    return (old.value, signal.pthread_sigmask(signal.SIG_BLOCK, ()),
            tuple(signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)),
            signal.getitimer(signal.ITIMER_REAL), nt._B1_ACTIVE.get(), nt._B1_PROJECTION.get(),
            nt._B3_CREATED_WORKER.get(), rs._STORAGE_LEASE.get())


def _entry_cli_fixture(native, monkeypatch, tmp_path, *, kind='key', rid='entry-cli',
                       profile='baseline', authority=None, raw_update=None, host_update=None,
                       provider_mode='inline', behavior='normal', report_parent=None):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    from tools import run_store as rs, run_store_v3 as v3
    source, calls, request, cfg, marker, _ = native
    _a2_reset(monkeypatch, nb)
    enabled = () if kind == 'disabled' else (br.KEYS, br.CERT_FLAG) if kind == 'cert' else (
        br.PACKAGES, br.SSL, br.POLICY_FLAG, br.SSHD, br.KEYS, br.CERT_FLAG) if kind == 'all' else (br.KEYS,)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **_a1_flags(*enabled))
    hosts = {A: dict(common), B: dict(common)}
    if host_update is not None:
        host_update(hosts)
    path = source(provider_mode, overrides=hosts, behavior=behavior)
    raw = dict(pqc_scan_groups=['pqc_targets'], pqc_scan_profile=profile)
    if rid is not None: raw['pqc_run_id'] = rid
    if raw_update: raw.update(raw_update)
    scope = tmp_path/'scope.json'; scope.write_text(json.dumps(raw))
    root = (tmp_path if report_parent is None else report_parent)/'private-store'; root.mkdir(mode=0o700)
    argv = ['-i', path, '--scope-file', str(scope), '--execute', '--report-root', str(root)]
    if authority is not None: argv += ['--inventory-authority-id', authority]
    def io(original, argv, in_data, *args, **kw):
        producer, stage = _a1_packaged(in_data, nt, a2=True)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as stream:
            stream.write(json.dumps([target, producer, stage])+'\n')
        receipt = (_a1_receipt(nt, producer, stage, failure='ordinary')
                   if kind == 'ordinary' and target == A and producer == br.PLATFORM and stage == 'metadata'
                   else _a2_receipt(nt, producer, stage))
        return 0, json.dumps(dict(changed=False, invocation={'module_args': {'stage': stage}}, receipt=receipt)).encode(), b''
    monkeypatch.setattr(nt, '_native_io', io)
    roots, writers = [], []
    init, reserve = rs.RunStore.__init__, rs.RunStore._begin_native_v3
    def opened(store, *args, **kw):
        init(store, *args, **kw)
        roots.append((store, store._fd))
    def reserved(store, **kw):
        w = reserve(store, **kw)
        writers.append((w, w._fd, w._lock))
        return w
    monkeypatch.setattr(rs.RunStore, '__init__', opened)
    monkeypatch.setattr(rs.RunStore, '_begin_native_v3', reserved)
    return argv, root, marker, calls, roots, writers


def _entry_cli_invoke(fixture, capsys, *, argv=None, rc=None, script=False):
    from tools import pqc_scan as cli
    args, root, marker, calls, roots, writers = fixture
    state = _entry_cli_state()
    if script:
        p = subprocess.run([sys.executable, '-I', '-B', str(ROOT/'tools/pqc_scan.py'), *(argv or args)],
                           cwd=root.parent, capture_output=True, text=True, timeout=45)
        code, stdout, stderr = p.returncode, p.stdout, p.stderr
    else:
        code = cli.main(argv or args)
        stdout, stderr = capsys.readouterr()
    assert _entry_cli_state() == state
    for obj, fd in roots:
        assert obj._fd is None
        with pytest.raises(OSError) as error: os.fstat(fd)
        assert error.value.errno == 9
    for obj, fd, lock in writers:
        assert obj._fd is None and obj._lock is None and obj._native_grant.revoked
        for owned in (fd, lock):
            with pytest.raises(OSError) as error: os.fstat(owned)
            assert error.value.errno == 9
    if rc is not None: assert code == rc, (code, stdout, stderr)
    assert all(x not in stdout+stderr for x in (A, B, str(root), 'DUMMY_PRIVATE_SENTINEL',
                                                'DUMMY_PRIVATE_CODE', 'fixture-authority', 'Traceback'))
    if code in (2, 3, 4):
        assert not stdout and len(stderr.splitlines()) == 1
        return code, stderr.strip()
    assert not stderr and len(stdout.splitlines()) == 1
    result = json.loads(stdout)
    assert result.keys() == _ENTRY_RESULT_KEYS and result['execution_result_version'] == 1
    assert result['publication_unconfirmed'] is (result['publication_state'] == 'UNCONFIRMED')
    assert result['interrupted'] is (code == 7)
    return code, result


def _entry_cli_signal_at(monkeypatch, fn, fragment, sig):
    """Schedule a real signal at one original product line, not fake state."""
    import inspect
    import signal
    lines, first = inspect.getsourcelines(fn)
    indexes = [first+i for i, line in enumerate(lines) if fragment in line]
    assert len(indexes) == 1, (fragment, indexes)
    seen = []
    def trace(frame, event, arg):
        if frame.f_code is fn.__code__ and event == 'line' and frame.f_lineno == indexes[0] and not seen:
            seen.append(sig)
            os.kill(os.getpid(), sig)
        return trace
    return trace, seen


@pytest.mark.parametrize('style', ['raise','latch'])
@pytest.mark.parametrize('signame', ['SIGINT','SIGTERM'])
def test_native_transport_entry_cli_signal_original_gap(native, monkeypatch, tmp_path, style, signame):
    import signal
    from tools import batch_execution as nb, native_transport as nt, scan_workflow as sw, run_store as rs
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    argv, root, marker, calls, roots, writers = f
    from tools import pqc_scan as cli
    args, request = cli._parse_invocation(argv)
    ctx = nb._NativeCollectorA2Context(args.i, request)
    sig = getattr(signal, signame)
    previous = signal.getsignal(sig); caller_seen = []
    def caller(*_):
        caller_seen.append(sig)
        if style == 'raise': raise KeyboardInterrupt
    signal.signal(sig, caller)
    state = _entry_cli_state()
    trace, seen = _entry_cli_signal_at(monkeypatch, nt._run, 'if (signal.sigpending().intersection(signals)', sig)
    try:
        with rs.RunStore(root) as store:
            sys.settrace(trace)
            try:
                with pytest.raises(sw._WorkflowError) as caught:
                    sw._execute_native_scan_workflow(ctx, store)
            finally: sys.settrace(None)
            err = caught.value
            assert err.interrupted and not err.late_interrupted and err.batch_rc is None
            assert err.reason == 'INTERRUPTED' and not err.publication_unconfirmed
            assert store._fd is not None
        assert seen == [sig] and not caller_seen and _entry_cli_state() == state
        assert not list(root.iterdir()) and not marker.exists() and not writers and calls() == [['--list']]
    finally:
        signal.signal(sig, previous)


@pytest.mark.parametrize('point', ['handler-first', 'handler-second', 'setup-token', 'admission',
                                   'partial-install', 'partial-install-cancel', 'provider-setup', 'mask-acquire'])
def test_native_transport_entry_cli_signal_setup(native, monkeypatch, tmp_path, capsys, point):
    import signal
    from tools import native_transport as nt, batch_execution as nb
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    seen = []
    if point.startswith('handler') or point.startswith('partial-install'):
        original = signal.signal
        def install(sig, handler):
            is_native = getattr(handler, '__name__', '') == 'cancel' and getattr(handler, '__module__', '') == nt.__name__
            if is_native and sig == signal.SIGTERM and point.startswith('partial-install'):
                seen.append(sig)
                if point.endswith('cancel'): os.kill(os.getpid(), sig)
                raise RuntimeError('DUMMY_PRIVATE_SENTINEL')
            old = original(sig, handler)
            if is_native and ((point == 'handler-first' and sig == signal.SIGINT) or
                              (point == 'handler-second' and sig == signal.SIGTERM)):
                seen.append(sig); os.kill(os.getpid(), sig)
            return old
        monkeypatch.setattr(signal, 'signal', install)
    else:
        fn, fragment = (nb._scope.bounded_command, 'deadline = time.monotonic() + timeout') if point == 'provider-setup' else (
            nt._run, 'admitted = (not interrupted' if point == 'admission' else
            'setup_masked = True' if point == 'mask-acquire' else 'if (signal.sigpending().intersection(signals)')
        trace, seen = _entry_cli_signal_at(monkeypatch, fn, fragment, signal.SIGTERM)
        sys.settrace(trace)
    try:
        code, result = _entry_cli_invoke(f, capsys, rc=8 if point == 'partial-install' else 7)
    finally: sys.settrace(None)
    assert len(seen) == 1
    assert result['batch_rc'] is None and result['run_state'] is None and not result['late_interrupted']
    assert result['publication_state'] == ('NOT_STARTED' if point == 'provider-setup' else 'NOT_PUBLISHED')
    assert not list(f[1].iterdir()) and not f[2].exists() and not f[5] and f[3]() == [['--list']]
    if point.startswith('partial-install'): assert result['reason_code'] == 'TERMINAL_UNCONFIRMED'


@pytest.mark.parametrize('kind,profile,expected,authority,auto', [
    ('key','baseline',0,'fixture-authority',False), ('key','extended',0,None,True),
    ('disabled','baseline',6,None,False), ('ordinary','baseline',5,None,False),
    ('all','baseline',5,'fixture-authority',False)])
def test_native_transport_entry_cli_actual(native, monkeypatch, tmp_path, capsys, kind, profile, expected, authority, auto):
    from tools import run_store as rs, native_replay, native_transport as nt
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, kind=kind, profile=profile,
                           authority=authority, rid=None if auto else 'entry-cli')
    captured = []
    finish = nt._B1Session.finish
    def finished(session, *args):
        result = finish(session, *args); captured.append(result); return result
    monkeypatch.setattr(nt._B1Session, 'finish', finished)
    code, result = _entry_cli_invoke(f, capsys, rc=expected)
    rid = result['run_id']
    assert (rid.startswith('native-') and len(rid)==39) if auto else rid=='entry-cli'
    assert result['batch_rc']==expected and result['publication_state']=='PUBLISHED'
    assert result['stage'] is result['store_code'] is result['capacity_stage'] is None
    assert len(f[4])==len(f[5])==len(captured)==1 and f[3]()==[['--list']]
    with rs.RunStore(f[1]) as store:
        pub=store.open_v3(rid)
    assert pub.manifest['batch_rc']==expected and pub.manifest['run_state']==result['run_state']
    assert pub.manifest['reason_code']==result['reason_code']
    _entry_id_assert(pub, authority)
    rc, actual = captured[0]
    assert rc == expected
    replayed = native_replay._replay_run(actual,rc,rules_raw=pub.artifacts['producer_rules.json'])
    for name, projection in replayed.items():
        row=next(x for x in actual['hosts'] if x['facts']['target_id']==name)
        assert projection.document==row['evidence'] and projection.companions==row['companions']
    assert not (f[1]/'run_catalog.json').exists() and not (f[1]/rid/'index.html').exists()
    if expected==0:
        stages=[json.loads(x) for x in f[2].read_text().splitlines()]
        assert len(stages)==8 and {x[0] for x in stages}=={A,B}
    elif kind=='disabled':assert not f[2].exists()


def test_native_transport_entry_cli_actual_script_disabled(native, monkeypatch, tmp_path, capsys):
    from tools import run_store as rs
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, kind='disabled')
    code, result = _entry_cli_invoke(f, capsys, rc=6, script=True)
    assert result['publication_state']=='PUBLISHED' and f[3]()==[['--list']] and not f[2].exists()
    with rs.RunStore(f[1]) as store:
        assert store.open_v3(result['run_id']).manifest['batch_rc']==6


@pytest.mark.parametrize('point', ['reserve-cancel','intent-cancel','pre-freeze','late-pre-admit',
                                   'late-post-admit','intent-fail-cancel','checkpoint-fail',
                                   'marker-fail','marker-fail-cancel','marker-after','capacity',
                                   'writer-close','writer-close-cancel','root-close',
                                   'root-close-cancel','root-close-fail-cancel','return-handoff',
                                   'after-commit','output-failure'])
def test_native_transport_entry_cli_signal_durable(native, monkeypatch, tmp_path, capsys, point):
    import errno
    import signal
    import builtins
    from tools import native_transport as nt, run_store as rs, run_store_v3 as v3
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    root, marker, run = f[1], f[2], f[1]/'entry-cli'
    fault = OSError(errno.EIO, 'DUMMY_PRIVATE_SENTINEL')
    signal_seen = []
    def cancel():
        signal_seen.append(True); os.kill(os.getpid(), signal.SIGTERM)
    if point == 'reserve-cancel':
        orig = rs.RunStore._begin_native_v3
        def reserve(*a, **kw):
            value=orig(*a, **kw); cancel(); return value
        monkeypatch.setattr(rs.RunStore,'_begin_native_v3',reserve)
    elif point in ('intent-cancel','intent-fail-cancel'):
        orig = v3.Writer._native_dispatch_intent
        def intent(w,name):
            value=orig(w,name)
            if name==A:
                cancel()
                if point.endswith('fail-cancel'): raise fault
            return value
        monkeypatch.setattr(v3.Writer,'_native_dispatch_intent',intent)
    elif point == 'pre-freeze':
        orig = nt._B1Session.finish
        def finish(session,*a):
            cancel(); return orig(session,*a)
        monkeypatch.setattr(nt._B1Session,'finish',finish)
    elif point == 'late-pre-admit':
        orig = nt._B1Session.finish
        def finish(session,*a):
            value=orig(session,*a); cancel(); return value
        monkeypatch.setattr(nt._B1Session,'finish',finish)
    elif point == 'late-post-admit':
        orig = v3.Writer._native_finalize
        def finalize(*a):
            cancel(); return orig(*a)
        monkeypatch.setattr(v3.Writer,'_native_finalize',finalize)
    elif point == 'checkpoint-fail':
        orig = v3.Writer._native_record_host
        def record(w,name):
            value=orig(w,name)
            if name==A: raise fault
            return value
        monkeypatch.setattr(v3.Writer,'_native_record_host',record)
    elif point.startswith('marker-'):
        orig = rs._write
        def write(parent,name,raw,device,**kw):
            if name=='run_manifest.json':
                if point.endswith('cancel'):cancel()
                if point=='marker-after':orig(parent,name,raw,device,**kw)
                raise fault
            return orig(parent,name,raw,device,**kw)
        monkeypatch.setattr(rs,'_write',write)
    elif point == 'capacity':
        orig=v3.Writer._native_finalize
        def finalize(w,result,rc):
            with monkeypatch.context() as mp:
                mp.setattr(v3,'RAW_BYTES',1)
                return orig(w,result,rc)
        monkeypatch.setattr(v3.Writer,'_native_finalize',finalize)
    elif point.startswith('writer-close'):
        orig = v3.Writer.close
        def close(w):
            orig(w)
            if any(w is x[0] for x in f[5]):
                if point.endswith('cancel'):cancel()
                raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(v3.Writer,'close',close)
    elif point.startswith('root-close'):
        orig = rs.RunStore.close
        def close(s):
            orig(s)
            if any(s is x[0] for x in f[4]):
                if point.endswith('cancel'):cancel()
                if point!='root-close-cancel':raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(rs.RunStore,'close',close)
    elif point == 'return-handoff':
        orig = signal.signal
        def restore(sig,handler):
            old=orig(sig,handler)
            if sig==signal.SIGINT and getattr(old,'__module__','')==nt.__name__ and getattr(old,'__name__','')=='cancel':cancel()
            return old
        monkeypatch.setattr(signal,'signal',restore)
    else:
        orig=builtins.print
        def printed(*args,**kw):
            if args and isinstance(args[0],str) and '"execution_result_version"' in args[0]:
                if point=='output-failure':raise fault
                cancel()
            return orig(*args,**kw)
        monkeypatch.setattr(builtins,'print',printed)
    if point=='output-failure':
        from tools import pqc_scan as cli
        state=_entry_cli_state(); assert cli.main(f[0])==8 and not capsys.readouterr().out
        assert _entry_cli_state()==state and f[4][0][0]._fd is None and f[5][0][0]._fd is None
        with rs.RunStore(root) as store: assert store.open_v3('entry-cli').manifest['batch_rc']==0
        return
    expected=0 if point=='after-commit' else 8 if point in ('checkpoint-fail','marker-fail','marker-after','capacity','writer-close','root-close') else 7
    # Ownership has already returned to the caller before stdout. An
    # explicit non-raising caller lets us observe the post-commit delivery
    # without the OS default SIGTERM termination; retain the RC/result oracle.
    caller_signals = []
    previous = None
    if point == 'after-commit':
        previous = signal.signal(signal.SIGTERM, lambda sig, _: caller_signals.append(sig))
    try:
        code, result = _entry_cli_invoke(f,capsys,rc=expected)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    if point == 'after-commit':
        assert caller_signals == [signal.SIGTERM] and not result['interrupted']
    batch_rc = (7 if point in ('reserve-cancel','intent-cancel','pre-freeze') else None
                if point in ('intent-fail-cancel','checkpoint-fail') else 0)
    assert result['batch_rc']==batch_rc
    pubstate=('NOT_PUBLISHED' if point in ('late-pre-admit','intent-fail-cancel','checkpoint-fail') else
              'UNCONFIRMED' if point in ('marker-fail','marker-fail-cancel','marker-after','capacity','writer-close','writer-close-cancel','root-close','root-close-fail-cancel') else 'PUBLISHED')
    assert result['publication_state']==pubstate
    assert result['late_interrupted'] is (point in ('late-pre-admit','late-post-admit','marker-fail-cancel','writer-close-cancel','root-close-cancel','root-close-fail-cancel','return-handoff'))
    assert f[3]()==[['--list']] and len(f[5])==1
    assert bool((run/'run_manifest.json').exists()) is (pubstate=='PUBLISHED' or point in ('marker-after','writer-close','writer-close-cancel','root-close','root-close-fail-cancel'))
    if point in ('reserve-cancel','intent-cancel','intent-fail-cancel'):assert not marker.exists()
    if point=='intent-fail-cancel':assert result['stage']=='DISPATCH_INTENT' and result['reason_code']=='INTENT_FAILED'
    if point=='checkpoint-fail':assert result['stage']=='CHECKPOINT' and result['reason_code']=='CHECKPOINT_FAILED'
    if point=='late-pre-admit':assert result['stage']=='FINALIZE' and result['reason_code']=='PERSISTENCE_CANCELLED'
    if point.startswith('marker-'):assert result['stage']=='FINALIZE' and result['reason_code']=='PUBLICATION_FAILED'
    if point.startswith('writer-close'):assert result['stage']=='CLEANUP' and result['reason_code']=='STORE_CLOSE_UNCONFIRMED'
    if point in ('root-close','root-close-fail-cancel'):assert result['stage']=='ROOT_CLOSE' and result['reason_code']=='ROOT_CLOSE_UNCONFIRMED'
    if point=='capacity':assert result['stage']=='FINALIZE' and result['store_code']=='V3_CAPACITY_LIMIT' and result['capacity_stage']=='RAW_EVIDENCE'
    before=marker.read_bytes() if marker.exists() else None
    # Explicit recovery only here, after the public entry has returned.
    monkeypatch.undo()
    with rs.RunStore(root) as store:
        if (run/'run_manifest.json').exists():
            pub=store.open_v3('entry-cli')
            assert pub.manifest['batch_rc']==batch_rc
            facts=json.loads(pub.artifacts['native-run-facts.json'])
            assert facts['interrupted'] is (batch_rc==7)
        else:
            pub=store.recover_v3('entry-cli')
            assert pub==store.open_v3('entry-cli')
            if point=='intent-fail-cancel':
                assert [h['attempt_status'] for h in sorted(pub.manifest['hosts'],key=lambda h:h['target_id'])]==['UNKNOWN','NOT_ATTEMPTED']
            if point=='checkpoint-fail':
                assert [h['attempt_status'] for h in sorted(pub.manifest['hosts'],key=lambda h:h['target_id'])]==['ATTEMPTED','NOT_ATTEMPTED']
    assert (marker.read_bytes() if marker.exists() else None)==before


@pytest.mark.parametrize('mode,reason', [
    ('missing-root','REPORT_ROOT_REQUIRED'), ('both','INVALID_CLI'),
    ('duplicate','DUPLICATE_OPTION'), ('authority','INVALID_INVENTORY_AUTHORITY'),
    ('limit','INVALID_CLI'), ('become','INVALID_CLI'), ('extra','CONFLICTING_SCOPE'),
    ('plan-root','INVALID_CLI'), ('plan-authority','INVALID_CLI'), ('no-mode','LIVE_NOT_AVAILABLE'),
    ('active','ACTIVE_NOT_AVAILABLE_V2_0')])
def test_native_transport_entry_cli_invalid_options(native, monkeypatch, tmp_path, capsys, mode, reason):
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    a = list(f[0])
    if mode == 'missing-root': del a[-2:]
    elif mode == 'both': a += ['--plan-only']
    elif mode == 'duplicate': a += ['--execute']
    elif mode == 'authority': a += ['--inventory-authority-id','../private']
    elif mode == 'limit': a += ['--limit',A]
    elif mode == 'become': a += ['--become']
    elif mode == 'extra': a += ['-e','untrusted=value']
    elif mode in ('plan-root','plan-authority','no-mode'):
        a.remove('--execute')
        if mode != 'no-mode': a += ['--plan-only']
        if mode != 'plan-root':
            i=a.index('--report-root');del a[i:i+2]
        if mode=='plan-authority':a += ['--inventory-authority-id','fixture-authority']
    elif mode == 'active':
        scope=Path(a[a.index('--scope-file')+1]);v=json.loads(scope.read_text())
        v.update(pqc_scan_profile='active',pqc_active_opt_in=True,
                 pqc_active_endpoints=[dict(source_host=A,protocol='ssh',address='target.example.invalid',port=22,sni=None)])
        scope.write_text(json.dumps(v))
    assert _entry_cli_invoke(f,capsys,argv=a,rc=2)==(2,reason)
    assert not f[3]() and not f[4] and not f[5] and not list(f[1].iterdir()) and not f[2].exists()


@pytest.mark.parametrize('kind,store_code', [('mode','UNSAFE_DIRECTORY'),('link','UNSAFE_DIRECTORY'),
    ('relative','INVALID_ROOT'),('missing','STORE_IO'),('filesystem','UNSUPPORTED_FILESYSTEM')])
def test_native_transport_entry_cli_root_denial(native,monkeypatch,tmp_path,capsys,kind,store_code):
    from tools import run_store as rs
    f=_entry_cli_fixture(native,monkeypatch,tmp_path);root=f[1];args=list(f[0]);i=args.index('--report-root')+1
    if kind=='mode':root.chmod(0o755)
    elif kind=='link':
        link=tmp_path/'alias';link.symlink_to(root,target_is_directory=True);args[i]=str(link)
    elif kind=='relative':args[i]='relative-root'
    elif kind=='missing':args[i]=str(root/'missing')
    else:monkeypatch.setattr(rs,'_fs_type',lambda fd: -1)
    if kind in ('mode', 'filesystem'):
        code,result=_entry_cli_invoke(f,capsys,argv=args,rc=0)
        warning = 'STORE_ROOT_PERMISSIONS' if kind=='mode' else 'STORE_FILESYSTEM_UNVERIFIED'
        assert warning in f[4][0][0].environment_warnings
        assert result['publication_state']=='PUBLISHED' and f[3]()==[['--list']] and f[2].exists()
        with rs.RunStore(root) as store:
            assert store.open_v3('entry-cli').manifest['batch_rc']==0
        return
    code,result=_entry_cli_invoke(f,capsys,argv=args,rc=8)
    assert result['reason_code']=='ROOT_OPEN_FAILED' and result['stage']=='ROOT_OPEN'
    assert result['publication_state']=='NOT_STARTED' and result['batch_rc'] is result['run_state'] is None
    assert result['store_code']==store_code
    assert not f[3]() and not f[4] and not f[5] and not f[2].exists() and not list(root.iterdir())


@pytest.mark.parametrize('mode,rc,reason', [
    ('extended-nginx',4,'ADAPTER_NOT_AVAILABLE'), ('extended-default',4,'ADAPTER_NOT_AVAILABLE'),
    ('active-tls',4,'PROFILE_CONFLICT'), ('cap',4,'HOST_LIMIT_EXCEEDED'),
    ('foreign',4,'UNKNOWN_TARGET'),('unsafe',4,'CONNECTION_POLICY_DENIED'),
    ('provider',3,'INVENTORY_PROVIDER_ERROR'),('module',4,'NATIVE_MODULE_UNVERIFIED')])
def test_native_transport_entry_cli_preconnect(native,monkeypatch,tmp_path,capsys,mode,rc,reason):
    from tools import native_transport as nt, scan_collectors as br
    def hosts(h):
        if mode=='extended-nginx':h[B]['pqc_collect_nginx_certs']=True
        if mode=='extended-default':
            for v in h.values():del v['pqc_collect_nginx_certs']
        if mode=='active-tls':h[B]['pqc_collect_tls_services']=True
        if mode=='unsafe':h[B]['ansible_become']=True
    raw={'pqc_max_hosts':1} if mode=='cap' else {'pqc_scan_hosts':['foreign.example.invalid']} if mode=='foreign' else None
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,profile='extended' if mode.startswith('extended') else 'baseline',
                         host_update=hosts,raw_update=raw,behavior='error' if mode=='provider' else 'normal')
    if mode=='module':
        from ansible.plugins import loader
        original=loader.module_loader.find_plugin_with_context
        def find(name,*args,**kw):
            value=original(name,*args,**kw)
            if name==nt._descriptor(br.PLATFORM,a2=True).module:
                from copy import copy
                value=copy(value);value.resolved=False
            return value
        monkeypatch.setattr(loader.module_loader,'find_plugin_with_context',find)
    assert _entry_cli_invoke(f,capsys,rc=rc)==(rc,reason)
    assert f[3]().count(['--list'])==1 and not f[5] and not f[2].exists() and not list(f[1].iterdir())


@pytest.mark.parametrize('auto',[False,True])
def test_native_transport_entry_cli_collision(native,monkeypatch,tmp_path,capsys,auto):
    import uuid
    rid='native-'+'a'*32 if auto else 'entry-cli'
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,rid=None if auto else rid)
    existing=f[1]/rid;existing.mkdir(mode=0o700)
    marker=existing/'private-sentinel';marker.write_bytes(b'unchanged');marker.chmod(0o600)
    calls=[]
    if auto:
        def allocate():calls.append(True);return uuid.UUID('a'*32)
        monkeypatch.setattr(uuid,'uuid4',allocate)
    code,r=_entry_cli_invoke(f,capsys,rc=8)
    assert r['run_id']==rid and r['stage']=='RESERVATION' and r['reason_code']=='RESERVATION_FAILED'
    assert r['store_code']=='RUN_ID_COLLISION' and r['publication_state']=='NOT_PUBLISHED'
    assert r['batch_rc'] is r['run_state'] is None and len(calls)==int(auto)
    # The original Store retains its root reservation lock file. It is
    # not a new Run and the failed reservation must release the lock.
    import fcntl, stat
    lock=f[1]/'.reservation.lock'
    assert not f[5] and not f[2].exists() and set(f[1].iterdir())=={existing,lock}
    assert stat.S_IMODE(lock.stat().st_mode)==0o600
    fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW)
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    finally:os.close(fd)
    assert list(existing.iterdir())==[marker] and marker.read_bytes()==b'unchanged'


def test_native_transport_entry_cli_lookup(native,monkeypatch,tmp_path,capsys):
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='disabled',provider_mode='lookup')
    a=list(f[0]);i=a.index('--scope-file');a[i:i+2]=['-e','@'+a[i+1]];a+=['--forks','1']
    _,r=_entry_cli_invoke(f,capsys,argv=a,rc=6)
    assert r['publication_state']=='PUBLISHED' and f[3]().count(['--list'])==1
    assert sorted(c[1] for c in f[3]() if c[0]=='--host')==sorted((A,B,C))
    assert not f[2].exists() and len(f[5])==1


def test_native_transport_entry_cli_offline_consumers(native,monkeypatch,tmp_path,capsys,*,report_parent=None):
    from tools import run_store as rs, run_catalog as cat, render_portal as portal, check_portal as checker
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='all',authority='fixture-authority',
                         report_parent=report_parent)
    code,result=_entry_cli_invoke(f,capsys,rc=5)
    root=f[1];rid=result['run_id'];assert result['publication_state']=='PUBLISHED'
    before=_b4c_disk(root/rid);trace=f[2].read_bytes()
    with rs.RunStore(root) as s:p=s.open_v3(rid)
    assert p.document['assets'] and {a['asset_kind'] for a in p.document['assets']} >= {'public_key','certificate'}
    _entry_id_assert(p,'fixture-authority')
    assert not (root/'run_catalog.json').exists()
    cat.build_catalog(root)
    row=_b4c_row(root,rid)
    assert row['publication_status']=='INVALID' and row['portal_status']=='NOT_VERIFIED' and row['href'] is None
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    _entry_id_render_one(root,rid,p)
    assert cat.main(['--report-root',str(root),'--with-v3'])==0
    assert checker.main(['--report-root',str(root),'--with-v3'])==0
    checked=checker.check_portal(root,with_v3=True)
    assert checked['checked_runs']==1 and checked['checked_links']>0
    assert _b4c_row(root,rid)['portal_generation']=='portal-v7'
    final=_b4c_disk(root/rid);catalog=_b4c_catalog_bytes(root)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):cat.build_catalog(root)
    with pytest.raises(rs.StoreError,match='CATALOG_V3_OPT_IN_REQUIRED'):checker.check_portal(root)
    assert all(final[n]==h for n,h in before.items())
    portal.render_run(root,rid,with_portal_v7=True)
    assert final==_b4c_disk(root/rid) and catalog==_b4c_catalog_bytes(root)
    assert f[2].read_bytes()==trace and f[3]()==[['--list']]


@pytest.mark.parametrize('point',['first','second','partial','partial-cancel'])
def test_native_transport_entry_cli_signal_caller_setup(native,monkeypatch,tmp_path,capsys,point):
    import signal
    from tools import pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path)
    seen=[];original=signal.signal
    def install(sig,handler):
        is_caller=getattr(handler,'__self__',None)
        is_caller=type(is_caller) is cli._InvocationSignals
        if is_caller and sig==signal.SIGTERM and point.startswith('partial'):
            seen.append(sig)
            if point.endswith('cancel'):os.kill(os.getpid(),sig)
            raise RuntimeError('DUMMY_PRIVATE_SENTINEL')
        old=original(sig,handler)
        if is_caller and ((point=='first' and sig==signal.SIGINT) or (point=='second' and sig==signal.SIGTERM)):
            seen.append(sig);os.kill(os.getpid(),sig)
        return old
    monkeypatch.setattr(signal,'signal',install)
    code,result=_entry_cli_invoke(f,capsys,rc=3 if point=='partial' else 7)
    assert len(seen)==1 and not f[3]() and not f[4] and not f[5] and not list(f[1].iterdir())
    if code==7:
        assert result['publication_state']=='NOT_STARTED' and result['batch_rc'] is None and not result['late_interrupted']
    else:assert result=='NATIVE_CONTEXT_UNVERIFIED'


# ENTRY-CLI R3: actual signal ownership and truthful terminal fault seams.
def _r3_cli_result(f, capsys, rc, *, primary='CONTROLLER_CLEANUP_UNCONFIRMED',
                   stage='CLEANUP', pub='NOT_STARTED', batch_rc=None, secondary=False,
                   state=None, argv=None):
    from tools import pqc_scan as cli
    if state is None:
        state = _entry_cli_state()
    actual = cli.main(f[0] if argv is None else argv)
    stdout, stderr = capsys.readouterr()
    assert actual == rc, (actual, stdout, stderr)
    assert _entry_cli_state() == state
    assert len(stdout.splitlines()) == 1 and stderr == (
        'CONTROLLER_CLEANUP_UNCONFIRMED\n' if secondary else '')
    assert not any(v in stdout+stderr for v in (A, B, str(f[1]), 'DUMMY_PRIVATE_SENTINEL',
                                               'Traceback', 'fixture-authority'))
    r = json.loads(stdout)
    assert r.keys() == _ENTRY_RESULT_KEYS and r['execution_result_version'] == 1
    assert (r['reason_code'], r['stage'], r['publication_state'], r['batch_rc']) == (
        primary, stage, pub, batch_rc)
    assert r['publication_unconfirmed'] is (pub == 'UNCONFIRMED')
    assert r['interrupted'] is (rc == 7)
    if batch_rc is None:
        assert r['run_state'] is None
    else:
        assert r['run_state'] in (None, 'COMPLETE', 'PARTIAL', 'ERROR')
    for store, fd in f[4]:
        assert store._fd is None
        with pytest.raises(OSError) as exc: os.fstat(fd)
        assert exc.value.errno == 9
    for writer, fd, lock in f[5]:
        assert writer._fd is None and writer._lock is None and writer._native_grant.revoked
        for owned in (fd, lock):
            with pytest.raises(OSError) as exc: os.fstat(owned)
            assert exc.value.errno == 9
    return r


def _r3_signal_fault(monkeypatch, f, *, owner, point, cancel=False, persistent=False):
    """Inject only an actual operation fault, never a result or scheduler."""
    import builtins
    import errno
    import signal
    from tools import pqc_scan as cli, native_transport as nt
    real_signal, real_mask = signal.signal, signal.pthread_sigmask
    real_pending, real_wait = signal.sigpending, signal.sigtimedwait
    real_print = builtins.print
    seen, terminal = [], []
    pid = os.getpid()
    caller = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    initial_mask = real_mask(signal.SIG_BLOCK, ())
    def is_owner(handler):
        if owner == 'cli':
            return type(getattr(handler, '__self__', None)) is cli._InvocationSignals
        return getattr(handler, '__module__', None) == nt.__name__ and getattr(handler, '__name__', None) == 'cancel'
    def fail():
        assert not terminal, 'required cleanup was attempted after terminal output'
        seen.append(point)
        if cancel and len(seen) == 1:
            # Actual self signal; protected phases must observe it without
            # letting an installed/restored foreign handler acquire it.
            os.kill(os.getpid(), signal.SIGINT)
        raise OSError(errno.EIO, 'DUMMY_PRIVATE_SENTINEL')
    def inject(): return persistent or not seen
    def handler(sig, value):
        if (point in ('handler','handler-after') and os.getpid() == pid
                and any(sys._getframe(n).f_code.co_name == '_restore_handler' for n in (1, 2, 3))
                and sig == signal.SIGINT and is_owner(signal.getsignal(sig)) and not is_owner(value) and inject()):
            if point == 'handler-after':
                real_signal(sig, value)
            fail()
        return real_signal(sig, value)
    def mask(how, value):
        frame = sys._getframe(1)
        obj = frame.f_locals.get('self')
        if os.getpid() == pid and frame.f_code.co_name == '_transition' and hasattr(obj, 'original'):
            returning = frame.f_locals['returning']
            handoff = any(t.f_code.co_name == 'handoff' and t.f_locals.get('self') is obj
                          for t in (frame.f_back, frame.f_back.f_back))
            owned = is_owner(obj.handler) or (obj.handler is None and (
                owner == 'cli' and type(obj).__module__ == cli.__name__ or
                owner == 'native' and type(obj).__module__ == '_pqc_scope_contract'))
            if owned and inject() and ((point in ('mask','mask-after') and returning and how == signal.SIG_SETMASK)
                    or (point == 'reverse-block' and handoff and how == signal.SIG_BLOCK and value)
                    or (point == 'acquire' and not handoff and obj.handler is None and how == signal.SIG_BLOCK and value)
                    or (point == 'release' and not returning and how == signal.SIG_SETMASK)):
                if point == 'mask-after':
                    real_mask(how, value)
                fail()
        return real_mask(how, value)
    def pending():
        frame = sys._getframe(1)
        obj = frame.f_locals.get('self')
        if (point == 'pending' and frame.f_code.co_name == 'pending' and obj is not None
                and is_owner(obj.handler) and frame.f_back.f_code.co_name == 'handoff' and inject()):
            fail()
        return real_pending()
    def wait(sigs, timeout):
        frame = sys._getframe(1)
        obj = frame.f_locals.get('self')
        if point == 'drain' and frame.f_code.co_name == 'handoff' and obj is not None and is_owner(obj.handler) and inject():
            assert timeout == 0 and real_pending().intersection(sigs)
            fail()
        return real_wait(sigs, timeout)
    def printed(*args, **kwargs):
        if args and isinstance(args[0], str) and '"execution_result_version"' in args[0]:
            terminal.append(True)
            if not persistent:
                assert real_mask(signal.SIG_BLOCK, ()) == initial_mask
                assert all(signal.getsignal(sig) is previous for sig, previous in caller.items())
            assert all(store._fd is None for store, _ in f[4])
            assert all(writer._fd is None and writer._lock is None for writer, _, _ in f[5])
        return real_print(*args, **kwargs)
    monkeypatch.setattr(signal, 'signal', handler)
    monkeypatch.setattr(signal, 'pthread_sigmask', mask)
    monkeypatch.setattr(signal, 'sigpending', pending)
    monkeypatch.setattr(signal, 'sigtimedwait', wait)
    monkeypatch.setattr(builtins, 'print', printed)
    return seen, terminal, (real_signal, real_mask, caller, initial_mask)


@pytest.mark.parametrize('point,cancel,rc', [('handler',False,8), ('handler',True,7),
    ('mask',True,7), ('mask',False,8), ('acquire',False,8), ('release',False,8),
    ('reverse-block',False,8), ('pending',True,7), ('drain',True,7),
    ('handler-after',False,8), ('mask-after',False,8)])
def test_native_transport_entry_cli_r3_preflight_handoff(native, monkeypatch, tmp_path, capsys, point, cancel, rc):
    import signal
    from tools import pqc_scan as cli
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    # As in the three reviewer probes, the actual CLI stops before native
    # Context construction. The fixture loads the native modules for state
    # and FD observations, but the private directory is never opened.
    argv = f[0][:-2]
    state = _entry_cli_state()
    seen, terminal, real = _r3_signal_fault(monkeypatch, f, owner='cli', point=point,
        cancel=cancel and point == 'pending')
    # For the reviewer cancel-handler and cancel-mask, actually interrupt
    # during caller installation (not via a manufactured cancellation bit).
    if cancel and point != 'pending':
        install = signal.signal
        delivered = []
        def setup(sig, value):
            previous = install(sig, value)
            if sig == signal.SIGINT and type(getattr(value, '__self__', None)) is cli._InvocationSignals and not delivered:
                delivered.append(sig)
                os.kill(os.getpid(), sig)
            return previous
        monkeypatch.setattr(signal, 'signal', setup)
        if point == 'drain':
            # The install signal has already been delivered by unmask. Send
            # a second real pending signal during final Handler Restore.
            def setup_or_restore(sig, value):
                previous = setup(sig, value)
                if sig == signal.SIGINT and type(getattr(previous, '__self__', None)) is cli._InvocationSignals:
                    os.kill(os.getpid(), sig)
                return previous
            monkeypatch.setattr(signal, 'signal', setup_or_restore)
    r = _r3_cli_result(f, capsys, rc, argv=argv, state=state)
    assert seen == [point] and terminal == [True]
    assert r['run_id'] is None and not r['late_interrupted']
    assert r['store_code'] is r['capacity_stage'] is None
    assert not f[3]() and not f[4] and not f[5] and not f[2].exists() and not list(f[1].iterdir())


@pytest.mark.parametrize('point,cancel', [('handler',False), ('mask',True)])
def test_native_transport_entry_cli_r3_persistent_handoff(native, monkeypatch, tmp_path, capsys, point, cancel):
    import signal
    from tools import pqc_scan as cli
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    state = _entry_cli_state()
    seen, terminal, real = _r3_signal_fault(monkeypatch, f, owner='cli', point=point,
                                           persistent=True)
    if cancel:
        install = signal.signal
        delivered = []
        def setup(sig, value):
            previous = install(sig, value)
            if sig == signal.SIGINT and type(getattr(value, '__self__', None)) is cli._InvocationSignals and not delivered:
                delivered.append(sig)
                os.kill(os.getpid(), sig)
            return previous
        monkeypatch.setattr(signal, 'signal', setup)
    real_signal, real_mask, caller, original_mask = real
    try:
        rc = cli.main(f[0][:-2]); stdout, stderr = capsys.readouterr()
        r = json.loads(stdout)
        assert rc == (7 if cancel else 8) and not stderr and len(stdout.splitlines()) == 1
        assert r.keys() == _ENTRY_RESULT_KEYS and r['reason_code'] == 'CONTROLLER_CLEANUP_UNCONFIRMED'
        assert r['stage'] == 'CLEANUP' and r['publication_state'] == 'NOT_STARTED'
        assert r['interrupted'] is cancel and r['batch_rc'] is r['run_state'] is None
        assert len(seen) == 2 and terminal == [True] and _entry_cli_state() != state
        assert not f[4] and not f[5] and not f[2].exists() and not list(f[1].iterdir())
        if point == 'handler':
            assert signal.getsignal(signal.SIGINT) is not caller[signal.SIGINT]
            assert signal.getsignal(signal.SIGTERM) is caller[signal.SIGTERM]
            assert real_mask(signal.SIG_BLOCK, ()) == original_mask
        else:
            assert all(signal.getsignal(sig) is prev for sig,prev in caller.items())
            assert real_mask(signal.SIG_BLOCK, ()) != original_mask
        print('R3_PERSISTENT_PRODUCT_CLEANUP_UNCONFIRMED', point, rc, flush=True)
    finally:
        # Test containment, after recording the product's actual state.
        # Never count this as successful product restoration.
        monkeypatch.undo()
        real_mask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
        for sig, prev in caller.items():
            if sig not in original_mask and sig in signal.sigpending(): signal.sigtimedwait({sig}, 0)
            real_signal(sig, prev)
        real_mask(signal.SIG_SETMASK, original_mask)
    assert _entry_cli_state() == state
    print('R3_TEST_ONLY_CONTAINMENT_RESTORED', point, flush=True)


@pytest.mark.parametrize('owner,point,cancel', [('cli','handler',False), ('cli','mask',False),
    ('cli','handler',True), ('cli','mask',True), ('native','handler',False), ('native','mask',False),
    ('native','reverse-block',False), ('native','handler',True)])
def test_native_transport_entry_cli_r3_published_handoff(native, monkeypatch, tmp_path, capsys, owner, point, cancel):
    from tools import run_store as rs
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, kind='key')
    seen, terminal, _ = _r3_signal_fault(monkeypatch, f, owner=owner, point=point,
                                         cancel=cancel and point != 'mask')
    if cancel and point == 'mask':
        # Observe cancellation before the final pending drain, not after
        # returning ownership to the caller at the final unmask.
        import signal
        from tools import pqc_scan as cli
        install = signal.signal
        delivered = []
        def restore(sig, value):
            previous = install(sig, value)
            if (sys._getframe(1).f_code.co_name == '_restore_handler' and sig == signal.SIGINT
                    and type(getattr(previous, '__self__', None)) is cli._InvocationSignals and not delivered):
                delivered.append(sig); os.kill(os.getpid(), sig)
            return previous
        monkeypatch.setattr(signal, 'signal', restore)
    r = _r3_cli_result(f, capsys, 7 if cancel else 8, pub='PUBLISHED' if owner=='cli' else 'UNCONFIRMED', batch_rc=0)
    assert seen == [point] and terminal == [True] and r['run_state'] == 'COMPLETE'
    assert r['late_interrupted'] is cancel and r['store_code'] is r['capacity_stage'] is None
    assert f[3]() == [['--list']] and len(f[5]) == 1
    trace = [json.loads(line) for line in f[2].read_text().splitlines()]
    assert len(trace) == 8 and {row[0] for row in trace} == {A,B}
    marker = f[1]/'entry-cli'/'run_manifest.json'; before = marker.read_bytes()
    monkeypatch.undo()
    with rs.RunStore(f[1]) as store:
        published = store.open_v3('entry-cli')
        assert published.manifest['batch_rc'] == 0 and published.manifest['run_state'] == 'COMPLETE'
        assert json.loads(published.artifacts['native-run-facts.json'])['interrupted'] is False
    assert marker.read_bytes() == before and len(f[2].read_text().splitlines()) == 8


@pytest.mark.parametrize('mode,cancel', [('checkpoint',False), ('capacity',True), ('writer-close',True), ('root-close',False)])
def test_native_transport_entry_cli_r3_primary_failure(native, monkeypatch, tmp_path, capsys, mode, cancel):
    from tools import run_store as rs, run_store_v3 as v3
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    if mode == 'checkpoint':
        original = v3.Writer._native_record_host
        def record(w, name):
            original(w, name)
            if name == A: raise rs.StoreError('STORE_IO')
        monkeypatch.setattr(v3.Writer, '_native_record_host', record)
        expected = ('CHECKPOINT_FAILED', 'CHECKPOINT', 'STORE_IO', None, None, 'NOT_PUBLISHED')
    elif mode == 'capacity':
        original = v3.Writer._native_finalize
        def finalize(w, result, rc):
            with monkeypatch.context() as mp:
                mp.setattr(v3, 'RAW_BYTES', 1)
                return original(w, result, rc)
        monkeypatch.setattr(v3.Writer, '_native_finalize', finalize)
        expected = ('PUBLICATION_FAILED','FINALIZE','V3_CAPACITY_LIMIT','RAW_EVIDENCE',0,'UNCONFIRMED')
    elif mode == 'writer-close':
        original = v3.Writer.close
        def close(w):
            original(w)
            if any(w is x[0] for x in f[5]): raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(v3.Writer,'close',close)
        expected = ('STORE_CLOSE_UNCONFIRMED','CLEANUP','STORE_CLOSE_UNCONFIRMED',None,0,'UNCONFIRMED')
    else:
        original = rs.RunStore.close
        def close(s):
            original(s)
            if any(s is x[0] for x in f[4]): raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(rs.RunStore,'close',close)
        expected = ('ROOT_CLOSE_UNCONFIRMED','ROOT_CLOSE','STORE_CLOSE_UNCONFIRMED',None,0,'UNCONFIRMED')
    seen, terminal, _ = _r3_signal_fault(monkeypatch, f, owner='cli' if mode=='root-close' else 'native',
                                         point='handler', cancel=cancel)
    reason, stage, store_code, cap, batch_rc, pub = expected
    r = _r3_cli_result(f,capsys,7 if cancel else 8,primary=reason,stage=stage,pub=pub,batch_rc=batch_rc,secondary=True)
    assert r['store_code']==store_code and r['capacity_stage']==cap and r['late_interrupted'] is cancel
    assert seen==['handler'] and terminal==[True] and f[3]()==[['--list']] and len(f[5])==1
    marker=f[1]/'entry-cli'/'run_manifest.json'
    if mode in ('checkpoint','capacity'):
        assert not marker.exists()
    else:
        before=marker.read_bytes()
    trace=f[2].read_bytes()
    monkeypatch.undo()
    with rs.RunStore(f[1]) as store:
        if mode in ('checkpoint','capacity'):
            assert store.recover_v3('entry-cli') == store.open_v3('entry-cli')
        else:
            assert store.open_v3('entry-cli').manifest['batch_rc']==0 and marker.read_bytes()==before
    assert f[2].read_bytes()==trace


@pytest.mark.parametrize('point', ['acquire','release'])
def test_native_transport_entry_cli_r3_native_setup_mask(native, monkeypatch, tmp_path, capsys, point):
    f=_entry_cli_fixture(native,monkeypatch,tmp_path)
    seen,terminal,_=_r3_signal_fault(monkeypatch,f,owner='native',point=point)
    r=_r3_cli_result(f,capsys,8,pub='NOT_PUBLISHED')
    assert seen==[point] and terminal==[True] and not r['late_interrupted']
    assert f[3]()==[['--list']] and not f[5] and not f[2].exists() and not list(f[1].iterdir())


@pytest.mark.parametrize('kind', ['platform','a1','a2'])
@pytest.mark.parametrize('signame', ['SIGINT','SIGTERM'])
def test_native_transport_entry_cli_r3_caller_pending(native, monkeypatch, kind, signame):
    import signal
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    source,calls,request,cfg,marker,_=native
    _a2_reset(monkeypatch,nb)
    flags=_a1_flags(br.KEYS if kind=='a2' else br.PACKAGES)
    common=dict(ansible_python_interpreter='/usr/bin/python3',ansible_pipelining=True,**flags)
    cls,execute={'platform':(nb._NativePlatformContext,nb._execute_native_platform),
        'a1':(nb._NativeCollectorContext,nb._execute_native_collectors),
        'a2':(nb._NativeCollectorA2Context,nb._execute_native_collectors_a2)}[kind]
    ctx=cls(source(overrides={A:dict(common),B:dict(common)}),request())
    def io(original,argv,in_data,*args,**kw):
        producer,stage=_a1_packaged(in_data,nt,a2=kind=='a2')
        target=A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out:out.write(json.dumps([target,producer,stage])+'\n')
        receipt=_a2_receipt(nt,producer,stage) if kind=='a2' else _a1_receipt(nt,producer,stage,
            gap='unknown' if kind=='platform' else None)
        return 0,json.dumps(dict(changed=False,invocation={'module_args':{'stage':stage}},receipt=receipt)).encode(),b''
    monkeypatch.setattr(nt,'_native_io',io)
    sig=getattr(signal,signame); seen=[]
    previous=signal.signal(sig,lambda s,_:seen.append(s))
    mask=signal.pthread_sigmask(signal.SIG_BLOCK,{sig})
    try:
        os.kill(os.getpid(),sig)
        assert sig in signal.sigpending() and not seen
        before=_entry_cli_state()
        rc,result=execute(ctx)
        assert rc==0 and result['run_state']=='COMPLETE' and result['reason_code']!='INTERRUPTED'
        assert _entry_cli_state()==before and sig in signal.sigpending() and not seen
        assert calls()==[['--list']] and not nb._remote_poisoned()
        trace=[json.loads(x) for x in marker.read_text().splitlines()]
        assert {r[0] for r in trace}=={A,B} and all(r['attempted'] for r in result['hosts'])
        plan = ((br.PLATFORM, ('metadata',)),) if kind == 'platform' else (
            br._native_a1_plan(flags) if kind == 'a1' else br._native_a2_plan(flags))
        assert trace == [[name, producer, stage] for name in (A,B)
                         for producer, stages in plan for stage in stages]
        signal.pthread_sigmask(signal.SIG_SETMASK,mask)
        assert seen==[sig] and sig not in signal.sigpending()
        print('R3_ACTUAL_CALLER_PENDING_PRESERVED',kind,signame,rc,len(trace),flush=True)
    finally:
        # Test-only restoration of the original caller setup.
        signal.pthread_sigmask(signal.SIG_SETMASK,mask)
        signal.signal(sig,previous)


@pytest.mark.parametrize('kind',['cli','b1','b3','partial-a2'])
@pytest.mark.parametrize('signame',['SIGINT','SIGTERM'])
def test_native_transport_entry_cli_r3_blocked_guard(native,monkeypatch,tmp_path,capsys,kind,signame):
    import signal
    from tools import batch_execution as nb,native_transport as nt,scan_workflow as sw,run_store as rs,pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path)
    args,request=cli._parse_invocation(f[0]);ctx=None
    if kind!='cli':ctx=nb._NativeCollectorA2Context(args.i,request)
    sig=getattr(signal,signame);other=signal.SIGTERM if sig==signal.SIGINT else signal.SIGINT
    seen=[];previous=signal.signal(sig,lambda s,_:seen.append(s))
    mask=signal.pthread_sigmask(signal.SIG_BLOCK,{sig})
    real_signal,real_mask,real_wait=signal.signal,signal.pthread_sigmask,signal.sigtimedwait
    try:
        os.kill(os.getpid(),sig)
        assert sig in signal.sigpending() and not seen
        state=_entry_cli_state();operations=[]
        def install(s,h):
            operations.append(('handler',s))
            assert s!=sig
            result=real_signal(s,h)
            if kind=='partial-a2' and s==other and getattr(h,'__name__','')=='cancel':
                raise RuntimeError('DUMMY_PRIVATE_SENTINEL')  # after actual modification
            return result
        def block(how,value):
            if value or how!=signal.SIG_BLOCK:operations.append(('mask',how))
            return real_mask(how,value)
        def wait(sigs,timeout):
            operations.append(('drain',tuple(sigs)))
            assert sig not in sigs
            return real_wait(sigs,timeout)
        with monkeypatch.context() as mp:
            mp.setattr(signal,'signal',install);mp.setattr(signal,'pthread_sigmask',block)
            mp.setattr(signal,'sigtimedwait',wait)
            if kind=='cli':
                assert cli.main(f[0])==3
                out,err=capsys.readouterr();assert not out and err=='NATIVE_CONTEXT_UNVERIFIED\n'
            elif kind=='b1':
                with pytest.raises(nb.Denied):nb._execute_native_collectors_b1(ctx)
            elif kind=='b3':
                with rs.RunStore(f[1]) as store:
                    with pytest.raises(nb.Denied):sw._execute_native_scan_workflow(ctx,store)
            else:
                with pytest.raises(RuntimeError,match='DUMMY_PRIVATE_SENTINEL'):nb._execute_native_collectors_a2(ctx)
            assert _entry_cli_state()==state and sig in signal.sigpending() and not seen
        if kind!='partial-a2':assert operations==[] and (ctx is None or not ctx._batch_used)
        else:assert ('handler',other) in operations
        assert not f[5] and not f[2].exists() and not list(f[1].iterdir())
        real_mask(signal.SIG_SETMASK,mask)
        assert seen==[sig] and sig not in signal.sigpending()
    finally:
        real_mask(signal.SIG_SETMASK,mask)
        real_signal(sig,previous)


def test_native_transport_entry_cli_r3_terminal_delivery(native,monkeypatch,tmp_path,capsys):
    """Observe a real cancellation at CLI handoff, without a cleanup fault."""
    import signal
    from tools import pqc_scan as cli,run_store as rs
    f=_entry_cli_fixture(native,monkeypatch,tmp_path)
    state=_entry_cli_state();install=signal.signal;seen=[]
    def restore(sig,value):
        previous=install(sig,value)
        if (sys._getframe(1).f_code.co_name=='_restore_handler' and sig==signal.SIGINT
                and type(getattr(previous,'__self__',None)) is cli._InvocationSignals and not seen):
            assert f[4] and f[5] and all(s._fd is None for s,_ in f[4])
            assert all(w._fd is None and w._lock is None for w,_,_ in f[5])
            assert sig in signal.pthread_sigmask(signal.SIG_BLOCK,())
            seen.append(sig);os.kill(os.getpid(),sig)
        return previous
    monkeypatch.setattr(signal,'signal',restore)
    r=_r3_cli_result(f,capsys,7,primary='COMPLETE',stage=None,pub='PUBLISHED',batch_rc=0,state=state)
    assert seen==[signal.SIGINT] and r['late_interrupted'] and r['run_state']=='COMPLETE'
    assert r['store_code'] is r['capacity_stage'] is None
    assert f[3]()==[['--list']] and len(f[5])==1 and len(f[2].read_text().splitlines())==8
    monkeypatch.undo()
    with rs.RunStore(f[1]) as s:
        p=s.open_v3('entry-cli');assert p.manifest['batch_rc']==0
        assert json.loads(p.artifacts['native-run-facts.json'])['interrupted'] is False


@pytest.mark.parametrize('fault',[False,True])
def test_native_transport_entry_cli_r3_help_handoff(native,monkeypatch,tmp_path,capsys,fault):
    """Informational help is also emitted only after owned cleanup."""
    from tools import pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path)
    if fault:
        seen,terminal,_=_r3_signal_fault(monkeypatch,f,owner='cli',point='handler')
        r=_r3_cli_result(f,capsys,8,argv=['--execute','--help'])
        assert seen==['handler'] and terminal==[True] and r['run_id'] is None
    else:
        state=_entry_cli_state()
        assert cli.main(['--execute','--help'])==0
        stdout,stderr=capsys.readouterr()
        assert stdout.startswith('usage:') and '--execute' in stdout and '--plan-only' in stdout and not stderr
        assert _entry_cli_state()==state
    assert not f[3]() and not f[4] and not f[5] and not f[2].exists() and not list(f[1].iterdir())


# ENTRY-CLI R4: deliver real caller-owned signals only at the reverse transfer.
def _r4_caller(monkeypatch, *, owner='cli', point='unmask', signame='SIGINT', raising=True):
    import contextlib
    import signal
    from tools import pqc_scan as cli
    @contextlib.contextmanager
    def caller_scope():
        sig = getattr(signal, signame)
        real_mask, real_signal = signal.pthread_sigmask, signal.signal
        original = real_mask(signal.SIG_BLOCK, ())
        assert sig not in original
        delivered, exceptions, injected = [], [], []
        pid = os.getpid()
        def caller(s, frame):
            delivered.append(s)
            if raising:
                try:
                    if s == signal.SIGINT:
                        signal.default_int_handler(s, frame)
                    raise KeyboardInterrupt
                except KeyboardInterrupt as exc:
                    exceptions.append(exc)
                    raise
        previous = real_signal(sig, caller)
        def mask(how, value):
            frame = sys._getframe(1)
            obj = frame.f_locals.get('self')
            returning = frame.f_locals.get('returning')
            module = cli.__name__ if owner == 'cli' else '_pqc_scope_contract'
            if (os.getpid() == pid and not injected and returning and obj is not None
                    and type(obj).__module__ == module and type(obj).__name__ == '_SignalOwnership'
                    and signal.getsignal(sig) is caller):
                current = real_mask(signal.SIG_BLOCK, ())
                at_unmask = (point == 'unmask' and frame.f_code.co_name == '_transition'
                             and how == signal.SIG_SETMASK and sig in current and sig not in value)
                at_readback = (point == 'readback' and frame.f_code.co_name == '_mask'
                               and how == signal.SIG_BLOCK and not value and sig not in current)
                if at_unmask or at_readback:
                    assert sig not in signal.sigpending()
                    injected.append(sig)
                    os.kill(os.getpid(), sig)
                    if at_unmask:
                        assert sig in signal.sigpending()
            return real_mask(how, value)
        try:
            with monkeypatch.context() as mp:
                mp.setattr(signal, 'pthread_sigmask', mask)
                yield caller, sig, delivered, exceptions, injected
        finally:
            # Test-only restoration of the caller installed for this test.
            real_mask(signal.SIG_BLOCK, {sig})
            if sig in signal.sigpending(): signal.sigtimedwait({sig}, 0)
            real_signal(sig, previous)
            real_mask(signal.SIG_SETMASK, original)
    return caller_scope()


def _r4_check_caller(observed, state, exc=None):
    import signal
    caller, sig, delivered, exceptions, injected = observed
    assert injected == delivered == [sig] and sig not in signal.sigpending()
    assert signal.getsignal(sig) is caller and _entry_cli_state() == state
    assert exceptions == ([] if exc is None else [exc])
    if exc is not None:
        assert type(exc) is KeyboardInterrupt and exceptions[0] is exc


def test_native_transport_entry_cli_r4_control(monkeypatch):
    import signal
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    original = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        os.kill(os.getpid(), signal.SIGINT)
        assert signal.SIGINT in signal.sigpending()
        with pytest.raises(KeyboardInterrupt):
            signal.pthread_sigmask(signal.SIG_SETMASK, original)
        assert signal.SIGINT not in signal.sigpending()
    finally:
        signal.signal(signal.SIGINT, previous)
        signal.pthread_sigmask(signal.SIG_SETMASK, original)


@pytest.mark.parametrize('point,signame,raising', [('unmask','SIGINT',False),
    ('unmask','SIGINT',True), ('readback','SIGINT',True), ('unmask','SIGTERM',True)])
def test_native_transport_entry_cli_r4_help(monkeypatch, capsys, point, signame, raising):
    from tools import pqc_scan as cli
    with _r4_caller(monkeypatch, point=point, signame=signame, raising=raising) as observed:
        state = _entry_cli_state()
        if raising:
            with pytest.raises(KeyboardInterrupt) as caught:
                cli.main(['--execute','--help'])
            exc = caught.value
            assert exc._pqc_execution_rc == 0
            r = exc._pqc_execution_result
            assert r.keys() == _ENTRY_RESULT_KEYS and not r['interrupted'] and r['batch_rc'] is None
        else:
            assert cli.main(['--execute','--help']) == 0
            exc = None
        _r4_check_caller(observed, state, exc)
        stdout, stderr = capsys.readouterr()
        assert not stderr
        assert (not stdout) if raising else (stdout.startswith('usage:') and '--execute' in stdout)


def test_native_transport_entry_cli_r4_output_delivery(monkeypatch, capsys):
    import builtins
    import signal
    from tools import pqc_scan as cli
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    real_print = builtins.print
    seen = []
    def output(*args, **kwargs):
        if args and isinstance(args[0], str) and args[0].startswith('usage:'):
            assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
            assert signal.SIGINT not in signal.pthread_sigmask(signal.SIG_BLOCK, ())
            prefix = args[0][:17]
            seen.append(prefix)
            real_print(prefix, end='', flush=True)
            os.kill(os.getpid(), signal.SIGINT)
        return real_print(*args, **kwargs)
    try:
        state = _entry_cli_state()
        with monkeypatch.context() as mp:
            mp.setattr(builtins, 'print', output)
            with pytest.raises(KeyboardInterrupt) as caught:
                cli.main(['--execute','--help'])
        stdout, stderr = capsys.readouterr()
        assert len(seen) == 1 and stdout == seen[0] and not stderr
        assert caught.value._pqc_execution_rc == 0 and not caught.value._pqc_execution_result['interrupted']
        assert _entry_cli_state() == state
    finally:
        signal.signal(signal.SIGINT, previous)


@pytest.mark.parametrize('signame',['SIGINT','SIGTERM'])
def test_native_transport_entry_cli_r4_script_130(tmp_path, signame):
    # Execute the actual file as __main__ in an isolated Python process. The
    # test-only runpy bootstrap injects a real self signal at the actual last
    # unmask; the original script (not the bootstrap) determines exit status.
    script = ROOT/'tools/pqc_scan.py'
    probe = r'''
import os, runpy, signal, sys
path, name = sys.argv[1:]
sig = getattr(signal, name)
real = signal.pthread_sigmask
seen = []
def mask(how, value):
    f = sys._getframe(1)
    obj = f.f_locals.get('self')
    if (not seen and f.f_code.co_name == '_transition' and f.f_locals.get('returning')
            and obj is not None and type(obj).__module__ == '__main__'
            and how == signal.SIG_SETMASK and sig not in value):
        h = signal.getsignal(sig)
        assert h is signal.default_int_handler if sig == signal.SIGINT else h.__name__ == 'terminate'
        assert sig in real(signal.SIG_BLOCK, ()) and sig not in signal.sigpending()
        seen.append(sig); os.kill(os.getpid(), sig)
        assert sig in signal.sigpending()
    return real(how, value)
signal.pthread_sigmask = mask
sys.argv = [path, '--execute', '--help']
runpy.run_path(path, run_name='__main__')
raise AssertionError('script did not terminate')
'''
    result = subprocess.run([sys.executable, '-I', '-B', '-c', probe, str(script), signame],
                            cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert result.returncode == 130 and result.stdout == result.stderr == '', (
        result.returncode, result.stdout, result.stderr)
    print('R4_ACTUAL_SCRIPT_PROCESS_STATUS', signame, result.returncode, flush=True)


def _r4_finalize_witness(monkeypatch):
    from tools import run_store_v3 as v3
    real = v3.Writer._native_finalize
    witnessed = []
    def finalize(writer, result, rc):
        published = real(writer, result, rc)
        witnessed.append(published)
        return published
    monkeypatch.setattr(v3.Writer, '_native_finalize', finalize)
    return witnessed


def _r4_assert_published(f, witnessed, *, check_root=True):
    from tools import run_store as rs
    assert f[3]() == [['--list']] and len(f[5]) == 1
    assert len(f[2].read_text().splitlines()) == 8 and len(witnessed) == 1
    for writer, fd, lock in f[5]:
        assert writer._fd is None and writer._lock is None and writer._native_grant.revoked
        for owned in (fd, lock):
            with pytest.raises(OSError) as error: os.fstat(owned)
            assert error.value.errno == 9
    if check_root:
        assert len(f[4]) == 1
        for root, fd in f[4]:
            assert root._fd is None
            with pytest.raises(OSError) as error: os.fstat(fd)
            assert error.value.errno == 9
    with rs.RunStore(f[1]) as store:
        actual = store.open_v3('entry-cli')
        assert actual == witnessed[0] and actual.manifest['batch_rc'] == 0
        assert actual.manifest['run_state'] == 'COMPLETE'
        assert json.loads(actual.artifacts['native-run-facts.json'])['interrupted'] is False
    assert len(f[2].read_text().splitlines()) == 8 and len(witnessed) == 1


@pytest.mark.parametrize('signame',['SIGINT','SIGTERM'])
def test_native_transport_entry_cli_r4_published_caller(native, monkeypatch, tmp_path, capsys, signame):
    from tools import pqc_scan as cli
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, kind='key')
    witnessed = _r4_finalize_witness(monkeypatch)
    with _r4_caller(monkeypatch, signame=signame) as observed:
        state = _entry_cli_state()
        with pytest.raises(KeyboardInterrupt) as caught:
            cli.main(f[0])
        exc = caught.value
        _r4_check_caller(observed, state, exc)
        r = exc._pqc_execution_result
        assert r.keys() == _ENTRY_RESULT_KEYS and exc._pqc_execution_rc == 0
        assert (r['batch_rc'],r['run_state'],r['publication_state']) == (0,'COMPLETE','PUBLISHED')
        assert not r['interrupted'] and not r['late_interrupted'] and not exc._pqc_signal_cleanup_failed
        assert capsys.readouterr() == ('','')
    _r4_assert_published(f, witnessed)


@pytest.mark.parametrize('kind',['platform','a1','a2','b1'])
def test_native_transport_entry_cli_r4_private_caller(native, monkeypatch, kind):
    from tools import batch_execution as nb, native_transport as nt, scan_collectors as br
    source,calls,request,cfg,marker,_ = native
    _a2_reset(monkeypatch, nb)
    a2 = kind in ('a2','b1')
    flags = _a1_flags(br.KEYS if a2 else br.PACKAGES)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **flags)
    cls, execute = {'platform':(nb._NativePlatformContext,nb._execute_native_platform),
        'a1':(nb._NativeCollectorContext,nb._execute_native_collectors),
        'a2':(nb._NativeCollectorA2Context,nb._execute_native_collectors_a2),
        'b1':(nb._NativeCollectorA2Context,nb._execute_native_collectors_b1)}[kind]
    ctx = cls(source(overrides={A:dict(common), B:dict(common)}), request())
    def io(original,argv,in_data,*args,**kw):
        producer,stage = _a1_packaged(in_data,nt,a2=a2)
        target = A if b'a-address.example.invalid' in argv else B
        with marker.open('a') as out: out.write(json.dumps([target,producer,stage])+'\n')
        receipt = _a2_receipt(nt,producer,stage) if a2 else _a1_receipt(nt,producer,stage,
            gap='unknown' if kind=='platform' else None)
        return 0,json.dumps(dict(changed=False,invocation={'module_args':{'stage':stage}},receipt=receipt)).encode(),b''
    monkeypatch.setattr(nt,'_native_io',io)
    with _r4_caller(monkeypatch, owner='native') as observed:
        state = _entry_cli_state()
        with pytest.raises(KeyboardInterrupt) as caught:
            execute(ctx)
        exc = caught.value
        _r4_check_caller(observed, state, exc)
        assert not exc._pqc_signal_cleanup_failed
        if kind == 'b1':
            assert exc._pqc_native_result[0] == 0
            assert not exc._pqc_native_result[1]['run_facts']['interrupted']
    assert calls() == [['--list']] and not nb._remote_poisoned()
    trace = [json.loads(x) for x in marker.read_text().splitlines()]
    plan = ((br.PLATFORM,('metadata',)),) if kind=='platform' else (
        br._native_a2_plan(flags) if a2 else br._native_a1_plan(flags))
    assert trace == [[name,producer,stage] for name in (A,B)
                     for producer,stages in plan for stage in stages]


def _r4_restore_fault(monkeypatch, *, owner, cancel=False):
    import errno
    import signal
    from tools import pqc_scan as cli, native_transport as nt
    original = signal.signal
    seen = []
    pid = os.getpid()
    def handler(sig, value):
        active = signal.getsignal(sig)
        owns = (type(getattr(active,'__self__',None)) is cli._InvocationSignals if owner=='cli'
                else getattr(active,'__module__',None)==nt.__name__ and getattr(active,'__name__',None)=='cancel')
        if (os.getpid()==pid and not seen and sig==signal.SIGINT and owns and value is not active
                and sys._getframe(1).f_code.co_name=='_restore_handler'):
            seen.append(sig)
            if cancel:
                assert sig in signal.pthread_sigmask(signal.SIG_BLOCK,())
                os.kill(os.getpid(),sig)
            raise OSError(errno.EIO,'DUMMY_PRIVATE_SENTINEL')
        return original(sig,value)
    monkeypatch.setattr(signal,'signal',handler)
    return seen


@pytest.mark.parametrize('mode',['published','checkpoint','cleanup','checkpoint-cleanup'])
def test_native_transport_entry_cli_r4_b3_caller(native, monkeypatch, tmp_path, mode):
    from tools import batch_execution as nb, pqc_scan as cli, run_store as rs, run_store_v3 as v3, scan_workflow as sw
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, kind='key')
    args,request = cli._parse_invocation(f[0])
    ctx = nb._NativeCollectorA2Context(args.i,request)
    witnessed = _r4_finalize_witness(monkeypatch)
    if 'checkpoint' in mode:
        original = v3.Writer._native_record_host
        def record(w,name):
            original(w,name)
            if name==A: raise rs.StoreError('STORE_IO')
        monkeypatch.setattr(v3.Writer,'_native_record_host',record)
    with rs.RunStore(f[1]) as store:
        fd = store._fd
        with _r4_caller(monkeypatch, owner='native') as observed:
            state = _entry_cli_state()
            with monkeypatch.context() as mp:
                faults = _r4_restore_fault(mp, owner='native') if 'cleanup' in mode else []
                with pytest.raises(KeyboardInterrupt) as caught:
                    sw._execute_native_scan_workflow(ctx,store)
            exc = caught.value
            _r4_check_caller(observed,state,exc)
            d = exc._pqc_native_handoff
            assert d.caller_exception is exc and not d.interrupted and not d.late_interrupted
            assert len(faults) == int('cleanup' in mode)
            assert store._fd == fd and os.fstat(fd)  # root still caller-owned
            if 'checkpoint' in mode:
                assert d.caller_result is None and not d.finished and not witnessed
                error = d.caller_failure
                assert type(error) is sw._WorkflowError
                assert (error.stage,error.reason,error.store_code,error.capacity_stage,error.batch_rc,error.publication_unconfirmed)==(
                    'CHECKPOINT','CHECKPOINT_FAILED','STORE_IO',None,None,False)
                assert error.signal_cleanup_failed is ('cleanup' in mode) and not error.interrupted
                assert not (f[1]/'entry-cli'/'run_manifest.json').exists()
            else:
                assert d.finished and type(d.caller_result) is sw._Result
                assert d.caller_result.batch_rc==0 and d.caller_result.published==witnessed[0]
                if 'cleanup' in mode:
                    error=d.caller_failure
                    assert (error.stage,error.reason,error.batch_rc,error.publication_unconfirmed,error.signal_cleanup_failed)==(
                        'CLEANUP','CONTROLLER_CLEANUP_UNCONFIRMED',0,True,True)
                else:
                    assert d.caller_failure is None
    if 'checkpoint' in mode:
        assert f[3]()==[['--list']] and len(f[5])==1
        assert not (f[1]/'entry-cli'/'run_manifest.json').exists()
        trace=f[2].read_bytes()
        with rs.RunStore(f[1]) as store:
            assert store.recover_v3('entry-cli') == store.open_v3('entry-cli')
        assert f[2].read_bytes()==trace and not witnessed
    else:
        _r4_assert_published(f,witnessed)


@pytest.mark.parametrize('mode',['checkpoint','root-close','cleanup','checkpoint-cleanup','cleanup-cancel'])
def test_native_transport_entry_cli_r4_failure_caller(native, monkeypatch, tmp_path, capsys, mode):
    from tools import pqc_scan as cli,run_store as rs,run_store_v3 as v3
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    witnessed=_r4_finalize_witness(monkeypatch)
    if 'checkpoint' in mode:
        original=v3.Writer._native_record_host
        def record(w,name):
            original(w,name)
            if name==A:raise rs.StoreError('STORE_IO')
        monkeypatch.setattr(v3.Writer,'_native_record_host',record)
        expected=('CHECKPOINT_FAILED','CHECKPOINT','STORE_IO',None,None,'NOT_PUBLISHED')
    elif mode=='root-close':
        original=rs.RunStore.close
        def close(s):
            original(s)
            if any(s is x[0] for x in f[4]): raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(rs.RunStore,'close',close)
        expected=('ROOT_CLOSE_UNCONFIRMED','ROOT_CLOSE','STORE_CLOSE_UNCONFIRMED',None,0,'UNCONFIRMED')
    else:
        expected=('CONTROLLER_CLEANUP_UNCONFIRMED','CLEANUP',None,None,0,'PUBLISHED')
    with _r4_caller(monkeypatch) as observed:
        state=_entry_cli_state()
        with monkeypatch.context() as mp:
            faults=_r4_restore_fault(mp,owner='cli',cancel=mode=='cleanup-cancel') if 'cleanup' in mode else []
            with pytest.raises(KeyboardInterrupt) as caught:cli.main(f[0])
        exc=caught.value
        _r4_check_caller(observed,state,exc)
        assert len(faults)==int('cleanup' in mode)
        r=exc._pqc_execution_result
        assert r.keys()==_ENTRY_RESULT_KEYS
        assert tuple(r[k] for k in ('reason_code','stage','store_code','capacity_stage','batch_rc','publication_state'))==expected
        assert r['publication_unconfirmed'] is (expected[-1]=='UNCONFIRMED')
        assert r['interrupted'] is r['late_interrupted'] is (mode=='cleanup-cancel')
        assert exc._pqc_execution_rc==(7 if mode=='cleanup-cancel' else 8)
        assert exc._pqc_signal_cleanup_failed is ('cleanup' in mode)
        stdout,stderr=capsys.readouterr()
        assert not stdout and stderr==('CONTROLLER_CLEANUP_UNCONFIRMED\n' if mode=='checkpoint-cleanup' else '')
    assert all(s._fd is None for s,_ in f[4])
    if 'checkpoint' in mode:
        assert not witnessed and not (f[1]/'entry-cli'/'run_manifest.json').exists()
        trace=f[2].read_bytes()
        with rs.RunStore(f[1]) as store:
            assert store.recover_v3('entry-cli')==store.open_v3('entry-cli')
        assert f[2].read_bytes()==trace and len(f[5])==1
    else:
        if mode=='root-close':monkeypatch.undo()
        _r4_assert_published(f,witnessed)


def test_native_transport_entry_cli_r4_native_to_cli_delivery(native,monkeypatch,tmp_path,capsys):
    import signal
    from tools import pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    witnessed=_r4_finalize_witness(monkeypatch)
    original=signal.pthread_sigmask
    seen=[];pid=os.getpid()
    def mask(how,value):
        frame=sys._getframe(1);obj=frame.f_locals.get('self')
        if (os.getpid()==pid and not seen and frame.f_code.co_name=='_transition'
                and obj is not None and type(obj).__module__=='_pqc_scope_contract'
                and frame.f_locals.get('returning') and how==signal.SIG_SETMASK):
            h=signal.getsignal(signal.SIGINT)
            assert type(getattr(h,'__self__',None)) is cli._InvocationSignals
            assert signal.SIGINT in original(signal.SIG_BLOCK,())
            seen.append(True);os.kill(os.getpid(),signal.SIGINT)
        return original(how,value)
    monkeypatch.setattr(signal,'pthread_sigmask',mask)
    code,result=_entry_cli_invoke(f,capsys,rc=7)
    assert seen==[True] and result['batch_rc']==0 and result['publication_state']=='PUBLISHED'
    assert result['late_interrupted'] and result['interrupted'] and result['reason_code']=='COMPLETE'
    _r4_assert_published(f,witnessed)


@pytest.mark.parametrize('point',['transport-return','workflow-return'])
def test_native_transport_entry_cli_r4_outer_native_return(native,monkeypatch,tmp_path,point):
    import signal
    from tools import batch_execution as nb,native_transport as nt,pqc_scan as cli,run_store as rs,scan_workflow as sw
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    witnessed=_r4_finalize_witness(monkeypatch)
    fn,fragment=(nt._run,"_require(result is not None, 'INVALID_NATIVE_RESULT')") if point=='transport-return' else (
        sw._execute_native_scan_workflow,'return result._replace(late_interrupted=')
    with rs.RunStore(f[1]) as store:
        with _r4_caller(monkeypatch,owner='native',point='external') as observed:
            state=_entry_cli_state()
            trace,seen=_entry_cli_signal_at(monkeypatch,fn,fragment,signal.SIGINT)
            sys.settrace(lambda frame,event,arg: trace if frame.f_code is fn.__code__ else None)
            try:
                with pytest.raises(KeyboardInterrupt) as caught:sw._execute_native_scan_workflow(ctx,store)
            finally:sys.settrace(None)
            observed[4].extend(seen)
            _r4_check_caller(observed,state,caught.value)
            d=caught.value._pqc_native_handoff
            assert d.caller_exception is caught.value and not d.interrupted and d.finished
            assert d.caller_failure is None and d.caller_result.published==witnessed[0]
            assert d.caller_result.batch_rc==0 and not d.late_interrupted
    _r4_assert_published(f,witnessed)


@pytest.mark.parametrize('point',['terminal','output'])
def test_native_transport_entry_cli_r4_outer_cli_return(native,monkeypatch,tmp_path,capsys,point):
    import builtins
    import signal
    from tools import pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    witnessed=_r4_finalize_witness(monkeypatch)
    with _r4_caller(monkeypatch,point='external') as observed:
        state=_entry_cli_state();prefixes=[]
        if point=='terminal':
            trace,seen=_entry_cli_signal_at(monkeypatch,cli._terminal_disposition,'out = dict(out)',signal.SIGINT)
            sys.settrace(lambda frame,event,arg: trace if frame.f_code is cli._terminal_disposition.__code__ else None)
        else:
            real_print=builtins.print;seen=[]
            def output(*args,**kw):
                if args and isinstance(args[0],str) and '"execution_result_version"' in args[0]:
                    assert not seen and signal.getsignal(signal.SIGINT) is observed[0]
                    assert signal.SIGINT not in signal.pthread_sigmask(signal.SIG_BLOCK,())
                    prefixes.append(args[0][:25]);real_print(prefixes[0],end='',flush=True)
                    seen.append(signal.SIGINT);os.kill(os.getpid(),signal.SIGINT)
                return real_print(*args,**kw)
            monkeypatch.setattr(builtins,'print',output)
        try:
            with pytest.raises(KeyboardInterrupt) as caught:cli.main(f[0])
        finally:sys.settrace(None)
        observed[4].extend(seen)
        _r4_check_caller(observed,state,caught.value)
        r=caught.value._pqc_execution_result
        assert caught.value._pqc_execution_rc==0 and r['batch_rc']==0 and r['publication_state']=='PUBLISHED'
        assert not r['interrupted'] and not r['late_interrupted']
        assert capsys.readouterr()==(''.join(prefixes),'')
    _r4_assert_published(f,witnessed)


def test_native_transport_entry_cli_r4_partial_return_caller(monkeypatch,capsys):
    import errno
    import signal
    from tools import pqc_scan as cli
    with _r4_caller(monkeypatch,point='external') as observed:
        state=_entry_cli_state();real_mask=signal.pthread_sigmask;real_signal=signal.signal
        faults=[];restored=[]
        def mask(how,value):
            frame=sys._getframe(1);obj=frame.f_locals.get('self')
            if (frame.f_code.co_name=='_transition' and obj is not None
                    and type(obj) is cli._SignalOwnership and how==signal.SIG_BLOCK and value
                    and frame.f_back.f_back.f_code.co_name=='handoff'):
                faults.append(True);raise OSError(errno.EIO,'DUMMY_PRIVATE_SENTINEL')
            return real_mask(how,value)
        def install(sig,value):
            previous=real_signal(sig,value)
            if (sys._getframe(1).f_code.co_name=='_restore_handler'
                    and sig==signal.SIGINT and value is observed[0]):
                assert sig not in real_mask(signal.SIG_BLOCK,())
                observed[4].append(sig);os.kill(os.getpid(),sig)
            if (sys._getframe(1).f_code.co_name=='_restore_handler'
                    and sig==signal.SIGTERM):restored.append(sig)
            return previous
        # Do not stack the mask seam from _r4_caller: this case has no final
        # unmask injection and the fault must see the actual transition frame.
        monkeypatch.setattr(signal,'pthread_sigmask',mask)
        monkeypatch.setattr(signal,'signal',install)
        with pytest.raises(KeyboardInterrupt) as caught:cli.main(['--execute','--help'])
        _r4_check_caller(observed,state,caught.value)
        assert faults==[True,True] and restored==[signal.SIGTERM]
        assert caught.value._pqc_execution_rc==8 and caught.value._pqc_signal_cleanup_failed
        r=caught.value._pqc_execution_result
        assert r['reason_code']=='CONTROLLER_CLEANUP_UNCONFIRMED' and r['stage']=='CLEANUP'
        assert not r['interrupted'] and r['publication_state']=='NOT_STARTED'
        assert capsys.readouterr()==('','')


def test_native_transport_entry_cli_r4_direct_script_output_130(tmp_path):
    """Actual direct -I -B script process, no product-code injection."""
    import fcntl
    import signal
    rfd,wfd=os.pipe()
    p=None
    try:
        size=fcntl.fcntl(wfd,fcntl.F_GETPIPE_SZ)
        filler=b'x'*size
        assert os.write(wfd,filler)==size
        p=subprocess.Popen([sys.executable,'-I','-B',str(ROOT/'tools/pqc_scan.py'),'--execute','--help'],
                           cwd=tmp_path,stdout=wfd,stderr=subprocess.PIPE)
        os.close(wfd);wfd=-1
        deadline=time.monotonic()+10
        while time.monotonic()<deadline and p.poll() is None:
            # Only the private test child; full pipe proves real output has
            # begun and the invocation has already returned ownership.
            try:waiting=(Path('/proc')/str(p.pid)/'wchan').read_text().strip()
            except FileNotFoundError:break
            if waiting in ('pipe_write','anon_pipe_write'):
                break
            time.sleep(0.01)
        else:waiting=''
        assert p.poll() is None and waiting in ('pipe_write','anon_pipe_write')
        p.send_signal(signal.SIGINT)
        _,stderr=p.communicate(timeout=5)
        chunks=[]
        while True:
            chunk=os.read(rfd,8192)
            if not chunk:break
            chunks.append(chunk)
        assert p.returncode==130 and stderr==b'' and b''.join(chunks)==filler
        print('R4_DIRECT_SCRIPT_OUTPUT_PROCESS_STATUS',p.returncode,flush=True)
    finally:
        if p is not None and p.poll() is None:
            p.kill();p.wait(timeout=5)
        os.close(rfd)
        if wfd>=0:os.close(wfd)


# ENTRY-CLI R5: exercise the complete reverse transaction, not a syscall seam.
def _r5_reverse_seam(monkeypatch, *, owner, point='between', persistent=False,
                     fail_block=True, caller=None, before_signal=None):
    import contextlib
    import errno
    import inspect
    import signal
    from tools import pqc_scan as cli, batch_execution as nb
    cls = cli._SignalOwnership if owner == 'cli' else nb._scope._SignalOwnership
    real_mask, real_signal = signal.pthread_sigmask, signal.signal
    lines, first = inspect.getsourcelines(cls.handoff)
    fragment = 'self.returning = True' if point == 'after' else (
        'pending = self.pending()' if point == 'pending' else 'self._restore_handler(sig, previous)')
    target, = [first+i for i,line in enumerate(lines) if fragment in line]
    faults, restored, injected, objects, restore_faults = [], [], [], [], []
    pid = os.getpid()
    def mask(how, value):
        frame = sys._getframe(1)
        obj = frame.f_locals.get('self')
        if (os.getpid() == pid and fail_block and type(obj) is cls
                and frame.f_code is cls._transition.__code__ and how == signal.SIG_BLOCK and value
                and frame.f_back.f_back.f_code is cls.handoff.__code__):
            faults.append(True)
            raise OSError(errno.EIO, 'DUMMY_PRIVATE_SENTINEL')
        return real_mask(how, value)
    def handler(sig, value):
        frame = sys._getframe(1)
        obj = frame.f_locals.get('self')
        if os.getpid()==pid and frame.f_code is cls._restore_handler.__code__ and type(obj) is cls:
            assert signal.getsignal(sig) is obj.handler
            if persistent and sig == signal.SIGTERM:
                restore_faults.append(sig)
                raise OSError(errno.EIO, 'DUMMY_PRIVATE_SENTINEL')
            restored.append(sig)
        return real_signal(sig, value)
    def trace(frame, event, arg):
        if (event == 'line' and frame.f_code is cls.handoff.__code__
                and frame.f_lineno == target and not injected):
            sig = frame.f_locals.get('sig')
            if point=='between' and sig!=signal.SIGTERM or point=='before' and sig!=signal.SIGINT:
                return trace
            obj = frame.f_locals['self'];objects.append(obj)
            if point in ('between','after','pending'):
                if caller is not None: assert signal.getsignal(signal.SIGINT) is caller
                else: assert signal.getsignal(signal.SIGINT) is obj.previous[signal.SIGINT]
                assert signal.getsignal(signal.SIGINT) is not obj.handler
            else:
                assert signal.getsignal(signal.SIGINT) is obj.handler
            if point=='between':
                assert signal.getsignal(signal.SIGTERM) is obj.handler
            elif point in ('after','pending'):
                assert signal.getsignal(signal.SIGTERM) is obj.previous[signal.SIGTERM]
            assert (signal.SIGINT in real_mask(signal.SIG_BLOCK,())) is (point=='pending')
            if before_signal is not None: before_signal()
            injected.append(signal.SIGINT)
            os.kill(os.getpid(),signal.SIGINT)
        return trace
    @contextlib.contextmanager
    def run():
        with monkeypatch.context() as mp:
            mp.setattr(signal,'pthread_sigmask',mask)
            mp.setattr(signal,'signal',handler)
            sys.settrace(lambda frame,event,arg: trace if frame.f_code is cls.handoff.__code__ else None)
            try:yield
            finally:sys.settrace(None)
    return run(), faults, restored, injected, objects, restore_faults


def _r5_check_reverse(seam, *, persistent=False, fault=True):
    import signal
    _, faults, restored, injected, objects, restore_faults = seam
    assert len(faults)==(2 if fault else 0) and injected==[signal.SIGINT] and len(objects)==1
    obj=objects[0]
    assert restored==([signal.SIGINT] if persistent else [signal.SIGINT,signal.SIGTERM])
    assert restore_faults==([signal.SIGTERM]*2 if persistent else [])
    assert obj.handoff_complete and obj.failed is (fault or persistent)
    assert obj.handler_states=={signal.SIGINT:'RETURNED',signal.SIGTERM:'UNCONFIRMED' if persistent else 'RETURNED'}
    assert obj.mask_state=='RETURNED'
    assert obj._reverse_steps[True]==(2 if fault else 1)
    assert obj._reverse_steps[False]==(0 if fault else 1)
    print('R5_REVERSE_DISPOSITION',obj.handler_states,obj.mask_state,
          obj._reverse_steps, obj._restore_steps, 'failure=',obj.failed,flush=True)


@pytest.mark.parametrize('point,persistent',[('between',False),('after',False),('between',True)])
def test_native_transport_entry_cli_r5_partial_reverse_cli(monkeypatch,capsys,point,persistent):
    import signal
    from tools import pqc_scan as cli
    real_signal=signal.signal;real_mask=signal.pthread_sigmask
    with _r4_caller(monkeypatch,point='external') as observed:
        state=_entry_cli_state(); original_term=signal.getsignal(signal.SIGTERM)
        seam=_r5_reverse_seam(monkeypatch,owner='cli',point=point,persistent=persistent,caller=observed[0])
        try:
            with seam[0], pytest.raises(KeyboardInterrupt) as caught:
                cli.main(['--execute','--help'])
            exc=caught.value; observed[4].extend(seam[3]);r=exc._pqc_execution_result
            assert observed[2]==observed[4]==[signal.SIGINT] and observed[3][0] is exc
            assert signal.getsignal(signal.SIGINT) is observed[0] and not signal.sigpending()
            after=_entry_cli_state()
            assert after[:2]==state[:2] and after[3:]==state[3:]
            assert after[2][0]==state[2][0] and after[2][2]==state[2][2]
            if persistent:
                assert signal.getsignal(signal.SIGTERM) is seam[4][0].handler
            else:
                assert signal.getsignal(signal.SIGTERM) is original_term and after==state
            assert exc._pqc_execution_rc==8 and exc._pqc_signal_cleanup_failed
            assert r.keys()==_ENTRY_RESULT_KEYS and (r['stage'],r['reason_code'],r['publication_state'],r['batch_rc'])==(
                'CLEANUP','CONTROLLER_CLEANUP_UNCONFIRMED','NOT_STARTED',None)
            assert not r['interrupted'] and not r['late_interrupted'] and not r['publication_unconfirmed']
            assert capsys.readouterr()==('','')
            _r5_check_reverse(seam,persistent=persistent)
            print('R5_ACTUAL_CLI_CALLER_IDENTITY',point,'term_restored=',not persistent,flush=True)
        finally:
            if persistent:
                # Test-only containment AFTER the real product state oracle.
                real_mask(signal.SIG_BLOCK,{signal.SIGTERM})
                real_signal(signal.SIGTERM,original_term)
                real_mask(signal.SIG_SETMASK,state[1])


@pytest.mark.parametrize('point,fail_block',[('before',True),('pending',False)])
def test_native_transport_entry_cli_r5_owned_boundary(monkeypatch,capsys,point,fail_block):
    import signal
    from tools import pqc_scan as cli
    with _r4_caller(monkeypatch,point='external') as observed:
        state=_entry_cli_state()
        seam=_r5_reverse_seam(monkeypatch,owner='cli',point=point,fail_block=fail_block,caller=observed[0])
        with seam[0]:rc=cli.main(['--execute','--help'])
        assert rc==7 and not observed[2] and not observed[3] and _entry_cli_state()==state
        assert not signal.sigpending()
        out,err=capsys.readouterr();r=json.loads(out)
        assert not err and r.keys()==_ENTRY_RESULT_KEYS and r['interrupted'] and r['batch_rc'] is None
        assert r['publication_state']=='NOT_STARTED' and not r['late_interrupted']
        assert r['reason_code']==('CONTROLLER_CLEANUP_UNCONFIRMED' if fail_block else 'INTERRUPTED')
        _r5_check_reverse(seam,fault=fail_block)


def test_native_transport_entry_cli_r5_partial_reverse_private(native,monkeypatch,tmp_path):
    from tools import batch_execution as nb,pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    with _r4_caller(monkeypatch,owner='native',point='external') as observed:
        state=_entry_cli_state();seam=_r5_reverse_seam(monkeypatch,owner='native',caller=observed[0])
        with seam[0],pytest.raises(KeyboardInterrupt) as caught:nb._execute_native_collectors_b1(ctx)
        exc=caught.value;observed[4].extend(seam[3]);_r4_check_caller(observed,state,exc)
        _r5_check_reverse(seam)
        assert exc._pqc_signal_cleanup_failed and exc._pqc_native_result[0]==0
        assert not exc._pqc_native_result[1]['run_facts']['interrupted']
    assert f[3]()==[['--list']] and len(f[2].read_text().splitlines())==8 and not f[4] and not f[5]
    assert not list(f[1].iterdir())


@pytest.mark.parametrize('mode',['published','checkpoint'])
def test_native_transport_entry_cli_r5_partial_reverse_b3(native,monkeypatch,tmp_path,mode):
    from tools import batch_execution as nb,pqc_scan as cli,run_store as rs,run_store_v3 as v3,scan_workflow as sw
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    witnessed=_r4_finalize_witness(monkeypatch); before=[]
    if mode=='checkpoint':
        real=v3.Writer._native_record_host
        def record(w,name):
            real(w,name)
            if name==A:raise rs.StoreError('STORE_IO')
        monkeypatch.setattr(v3.Writer,'_native_record_host',record)
    with rs.RunStore(f[1]) as store:
        fd=store._fd
        with _r4_caller(monkeypatch,owner='native',point='external') as observed:
            state=_entry_cli_state()
            def snapshot():
                before.append(_b4c_disk(f[1]/'entry-cli'))
            seam=_r5_reverse_seam(monkeypatch,owner='native',caller=observed[0],before_signal=snapshot)
            with seam[0],pytest.raises(KeyboardInterrupt) as caught:sw._execute_native_scan_workflow(ctx,store)
            exc=caught.value;observed[4].extend(seam[3]);_r4_check_caller(observed,state,exc);_r5_check_reverse(seam)
            d=exc._pqc_native_handoff;error=d.caller_failure
            assert d.caller_exception is exc and not d.interrupted and not d.late_interrupted
            assert type(error) is sw._WorkflowError and error.signal_cleanup_failed and not error.interrupted
            assert store._fd==fd and os.fstat(fd) and len(f[5])==1
            for writer,wfd,lock in f[5]:
                assert writer._fd is None and writer._lock is None and writer._native_grant.revoked
                for owned in (wfd,lock):
                    with pytest.raises(OSError) as closed:os.fstat(owned)
                    assert closed.value.errno==9
            if mode=='published':
                assert d.finished and d.caller_result.batch_rc==0 and d.caller_result.published==witnessed[0]
                assert (error.stage,error.reason,error.store_code,error.capacity_stage,error.batch_rc,error.publication_unconfirmed)==(
                    'CLEANUP','CONTROLLER_CLEANUP_UNCONFIRMED',None,None,0,True)
            else:
                assert d.caller_result is None and not d.finished and not witnessed
                assert (error.stage,error.reason,error.store_code,error.capacity_stage,error.batch_rc,error.publication_unconfirmed)==(
                    'CHECKPOINT','CHECKPOINT_FAILED','STORE_IO',None,None,False)
            assert before==[_b4c_disk(f[1]/'entry-cli')]
    if mode=='published':_r4_assert_published(f,witnessed)
    else:
        assert f[3]()==[['--list']] and len(f[2].read_text().splitlines())==4
        assert not (f[1]/'entry-cli'/'run_manifest.json').exists()
    assert before==[_b4c_disk(f[1]/'entry-cli')]


def test_native_transport_entry_cli_r5_native_to_cli_partial(native,monkeypatch,tmp_path,capsys):
    from tools import pqc_scan as cli,run_store as rs
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key');witnessed=_r4_finalize_witness(monkeypatch)
    seam=_r5_reverse_seam(monkeypatch,owner='native')
    with seam[0]:
        code,result=_entry_cli_invoke(f,capsys,rc=7)
    _r5_check_reverse(seam)
    assert result['batch_rc']==0 and result['publication_state']=='UNCONFIRMED' and result['run_state']=='COMPLETE'
    assert result['late_interrupted'] and result['interrupted'] and result['reason_code']=='CONTROLLER_CLEANUP_UNCONFIRMED'
    assert result['stage']=='CLEANUP'
    _r4_assert_published(f,witnessed)


def test_native_transport_entry_cli_r5_partial_reverse_script(tmp_path):
    script=ROOT/'tools/pqc_scan.py';witness=tmp_path/'before-exit.json'
    probe=r"""
import os, runpy, signal, sys, errno, json
from pathlib import Path
path, witness = sys.argv[1:]
real_mask, real_exit = signal.pthread_sigmask, os._exit
initial = real_mask(signal.SIG_BLOCK,())
term=[]; faults=[]; seen=[]; objects=[]
line, = [i for i,s in enumerate(Path(path).read_text().splitlines(),1) if 'self._restore_handler(sig, previous)' in s]
def mask(how,value):
    f=sys._getframe(1);obj=f.f_locals.get('self')
    if (obj is not None and type(obj).__module__=='__main__' and f.f_code.co_name=='_transition'
            and how==signal.SIG_BLOCK and value and f.f_back.f_back.f_code.co_name=='handoff'):
        faults.append(True);term[:]=[obj.previous[signal.SIGTERM]]
        raise OSError(errno.EIO,'DUMMY_PRIVATE_SENTINEL')
    return real_mask(how,value)
def trace(f,event,arg):
    if event=='line' and f.f_code.co_name=='handoff' and f.f_lineno==line and f.f_locals.get('sig')==signal.SIGTERM and not seen:
        obj=f.f_locals['self'];objects.append(obj)
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler and signal.getsignal(signal.SIGTERM) is obj.handler
        assert signal.SIGINT not in real_mask(signal.SIG_BLOCK,())
        seen.append(True);os.kill(os.getpid(),signal.SIGINT)
    return trace
def terminate(rc):
    assert rc==130 and faults==[True,True] and seen==[True] and len(objects)==1
    obj=objects[0];exc=obj.caller_exception
    assert obj.handoff_complete and obj.failed and obj.mask_state=='RETURNED'
    assert 'tools.native_transport' not in sys.modules
    assert all(state=='RETURNED' for state in obj.handler_states.values())
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler and signal.getsignal(signal.SIGTERM) is term[0]
    assert real_mask(signal.SIG_BLOCK,())==initial and not signal.sigpending()
    assert exc._pqc_execution_rc==8 and exc._pqc_signal_cleanup_failed and not exc._pqc_execution_result['interrupted']
    Path(witness).write_text(json.dumps(dict(rc=rc,cleanup=True,private_rc=exc._pqc_execution_rc)))
    real_exit(rc)
signal.pthread_sigmask=mask;os._exit=terminate
sys.settrace(lambda f,e,a:trace if f.f_code.co_name=='handoff' and f.f_code.co_filename==path else None)
sys.argv=[path,'--execute','--help'];runpy.run_path(path,run_name='__main__')
raise AssertionError('script did not terminate')
"""
    proc=subprocess.run([sys.executable,'-I','-B','-c',probe,str(script),str(witness)],
                        cwd=tmp_path,capture_output=True,text=True,timeout=15)
    assert (proc.returncode,proc.stdout,proc.stderr)==(130,'','CONTROLLER_CLEANUP_UNCONFIRMED\n')
    assert json.loads(witness.read_text())==dict(rc=130,cleanup=True,private_rc=8)
    print('R5_ACTUAL_PARTIAL_REVERSE_SCRIPT',proc.returncode,flush=True)



def test_native_transport_entry_cli_r5_private_return(native,monkeypatch,tmp_path):
    import signal
    from tools import batch_execution as nb,native_transport as nt,pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    with _r4_caller(monkeypatch,owner='native',point='external') as observed:
        state=_entry_cli_state()
        trace,seen=_entry_cli_signal_at(monkeypatch,nt._run,"_require(result is not None, 'INVALID_NATIVE_RESULT')",signal.SIGINT)
        sys.settrace(lambda frame,event,arg:trace if frame.f_code is nt._run.__code__ else None)
        try:
            with pytest.raises(KeyboardInterrupt) as caught:nb._execute_native_collectors_b1(ctx)
        finally:sys.settrace(None)
        observed[4].extend(seen);_r4_check_caller(observed,state,caught.value)
        assert caught.value._pqc_native_result[0]==0 and not caught.value._pqc_signal_cleanup_failed
        assert not caught.value._pqc_native_result[1]['run_facts']['interrupted']
    assert f[3]()==[['--list']] and len(f[2].read_text().splitlines())==8
    assert not f[4] and not f[5] and not list(f[1].iterdir())


@pytest.mark.parametrize('resource',['handler','mask'])
def test_native_transport_entry_cli_r5_foreign_readback(monkeypatch,capsys,resource):
    import errno
    import signal
    from tools import pqc_scan as cli
    real_mask,real_signal=signal.pthread_sigmask,signal.signal
    state=_entry_cli_state();oldmask=state[1];oldint,oldterm=state[2][:2]
    assert signal.SIGUSR1 not in oldmask
    objects=[];faults=[];operations=[]
    def foreign(*_):raise AssertionError('unexpected delivery')
    def mask(how,value):
        f=sys._getframe(1);obj=f.f_locals.get('self')
        if type(obj) is cli._SignalOwnership and f.f_code is cli._SignalOwnership._transition.__code__:
            if resource=='mask' and how==signal.SIG_BLOCK and value and f.f_back.f_back.f_code is cli._SignalOwnership.handoff.__code__:
                assert not faults;objects.append(obj);faults.append(True)
                # Simulate an after-change fault with a foreign mask bit.
                real_mask(how,set(value)|{signal.SIGUSR1})
                raise OSError(errno.EIO,'DUMMY_PRIVATE_SENTINEL')
            if faults and (how!=signal.SIG_BLOCK or value):operations.append(('mask',how))
        return real_mask(how,value)
    def handler(sig,value):
        f=sys._getframe(1);obj=f.f_locals.get('self')
        if type(obj) is cli._SignalOwnership and f.f_code is cli._SignalOwnership._restore_handler.__code__:
            if resource=='handler' and sig==signal.SIGINT:
                assert not faults;objects.append(obj);faults.append(True)
                # A real changed foreign handler cannot authorize a retry.
                real_signal(sig,foreign)
                raise OSError(errno.EIO,'DUMMY_PRIVATE_SENTINEL')
            if faults:operations.append(('handler',sig))
        return real_signal(sig,value)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(signal,'pthread_sigmask',mask);mp.setattr(signal,'signal',handler)
            assert cli.main(['--execute','--help'])==8
        out,err=capsys.readouterr();r=json.loads(out)
        assert not err and r.keys()==_ENTRY_RESULT_KEYS and r['reason_code']=='CONTROLLER_CLEANUP_UNCONFIRMED'
        assert r['stage']=='CLEANUP' and r['publication_state']=='NOT_STARTED' and not r['interrupted']
        assert faults==[True] and len(objects)==1 and objects[0].handoff_complete and objects[0].failed
        assert signal.getsignal(signal.SIGTERM) is oldterm and not signal.sigpending()
        if resource=='handler':
            assert signal.getsignal(signal.SIGINT) is foreign and real_mask(signal.SIG_BLOCK,())==oldmask
            assert objects[0].handler_states=={signal.SIGINT:'UNCONFIRMED',signal.SIGTERM:'RETURNED'}
            assert operations==[('handler',signal.SIGTERM),('mask',signal.SIG_SETMASK)]
        else:
            assert signal.getsignal(signal.SIGINT) is oldint
            assert real_mask(signal.SIG_BLOCK,())==oldmask|{signal.SIGINT,signal.SIGTERM,signal.SIGUSR1}
            assert objects[0].mask_state=='UNCONFIRMED' and objects[0]._reverse_steps=={True:1,False:0}
            assert operations==[('handler',signal.SIGINT),('handler',signal.SIGTERM)]
        print('R5_FOREIGN_STATE_PRESERVED',resource,flush=True)
    finally:
        # Test-only containment after product state/operations were observed.
        real_mask(signal.SIG_BLOCK,{signal.SIGINT,signal.SIGTERM})
        real_signal(signal.SIGINT,oldint);real_signal(signal.SIGTERM,oldterm)
        real_mask(signal.SIG_SETMASK,oldmask)
    assert _entry_cli_state()==state


# ENTRY-CLI R6: record actual exceptions crossing this invocation's own
# execution/cleanup boundaries, not sys.exception() inherited from a caller.
@pytest.mark.parametrize('outer,point', [
    (False,'success'), (True,'success'), (False,'first-seal'),
    (True,'first-seal'), (False,'last-seal'), (True,'last-seal'),
    (True,'same-last-seal'), (True,'finish')], ids=[
    'control-success','ambient-success','local-only','ambient-local',
    'result-local','ambient-result-local','same-object-rethrow','local-finish'])
def test_native_transport_entry_cli_r6_private_provenance(native,monkeypatch,tmp_path,outer,point):
    from tools import batch_execution as nb, native_transport as nt, pqc_scan as cli
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    ambient=ValueError('unrelated caller handled exception') if outer else None
    local=(ambient if point=='same-last-seal' else RuntimeError('invocation-local fault'))
    failure=None if point=='success' else local
    real_seal,real_finish=nt._B1Session.seal,nt._B1Session.finish
    sealed,finishes,results,injected=[],[],[],[]
    def seal(session,name,*a,**kw):
        answer=real_seal(session,name,*a,**kw)
        sealed.append(name)
        if (point=='first-seal' and name==A or point in ('last-seal','same-last-seal') and name==B):
            assert tuple(session.sealed)==tuple(sealed)
            injected.append(local)
            raise local
        return answer
    def finish(session,*a,**kw):
        finishes.append(session)
        result=real_finish(session,*a,**kw)
        results.append(result)
        assert session.finished and result[0]==0
        if point=='finish':
            injected.append(local)
            raise local
        return result
    monkeypatch.setattr(nt._B1Session,'seal',seal)
    monkeypatch.setattr(nt._B1Session,'finish',finish)
    def invoke():
        assert sys.exception() is ambient
        with _r4_caller(monkeypatch,owner='native',point='external') as observed:
            state=_entry_cli_state()
            seam=_r5_reverse_seam(monkeypatch,owner='native',caller=observed[0])
            with seam[0],pytest.raises(KeyboardInterrupt) as caught:
                nb._execute_native_collectors_b1(ctx)
            exc=caught.value;observed[4].extend(seam[3])
            _r4_check_caller(observed,state,exc);_r5_check_reverse(seam)
            assert sys.exception() is ambient
            assert exc._pqc_signal_cleanup_failed and not nb._remote_poisoned()
            assert f[3]()==[['--list']] and not f[4] and not f[5] and not list(f[1].iterdir())
            first=point=='first-seal'
            assert sealed==([A] if first else [A,B])
            assert len(f[2].read_text().splitlines())==(4 if first else 8)
            assert len(finishes)==len(results)==(0 if first else 1)
            assert injected==([] if failure is None else [local])
            if first or point=='finish':
                assert not hasattr(exc,'_pqc_native_result')
            else:
                assert exc._pqc_native_result is results[0]
                assert results[0][0]==0 and results[0][1]['manifest']['run_state']=='COMPLETE'
                assert not results[0][1]['run_facts']['interrupted']
            # This final oracle alone is expected to fail on H4 ambient-success.
            if failure is None:
                assert not hasattr(exc,'_pqc_native_failure'), 'ambient exception leaked into Native failure provenance'
            else:
                assert exc._pqc_native_failure is failure
            print('R6_ACTUAL_PRIVATE_PROVENANCE',point,'outer=',outer,
                  'real_result=',hasattr(exc,'_pqc_native_result'),'local_failure=',failure is not None,flush=True)
    if outer:
        try:
            raise ambient
        except ValueError as handled:
            assert handled is ambient and sys.exception() is ambient
            invoke()
            assert sys.exception() is ambient
    else:
        invoke()
    assert sys.exception() is None


@pytest.mark.parametrize('mode',['published','checkpoint','close'])
def test_native_transport_entry_cli_r6_shared_transfer(native,monkeypatch,tmp_path,mode):
    from tools import batch_execution as nb, native_transport as nt, pqc_scan as cli
    from tools import run_store as rs, run_store_v3 as v3, scan_workflow as sw
    f=_entry_cli_fixture(native,monkeypatch,tmp_path,kind='key')
    args,request=cli._parse_invocation(f[0]);ctx=nb._NativeCollectorA2Context(args.i,request)
    witnessed=_r4_finalize_witness(monkeypatch);before=[];local_errors=[];transfers=[];finishes=[]
    real_finish=nt._B1Session.finish
    def finish(session,*a,**kw):
        result=real_finish(session,*a,**kw);finishes.append(result);return result
    monkeypatch.setattr(nt._B1Session,'finish',finish)
    if mode=='checkpoint':
        real=v3.Writer._native_record_host
        def record(w,name):
            real(w,name)
            if name==A:raise rs.StoreError('STORE_IO')
        monkeypatch.setattr(v3.Writer,'_native_record_host',record)
    elif mode=='close':
        real=v3.Writer.close
        def close(w):
            real(w)
            if any(w is x[0] for x in f[5]):raise rs.StoreError('STORE_CLOSE_UNCONFIRMED')
        monkeypatch.setattr(v3.Writer,'close',close)
    # Observe original workflow failures at their actual raising boundary;
    # the existing reject() constructs the real safe Failure Tuple.
    real_reject=sw._NativeControl.reject
    def reject(control,stage,reason,exc=None):
        try:return real_reject(control,stage,reason,exc)
        except sw._WorkflowError as error:
            if reason in ('CHECKPOINT_FAILED','STORE_CLOSE_UNCONFIRMED'):local_errors.append(error)
            raise
    monkeypatch.setattr(sw._NativeControl,'reject',reject)
    real_handoff=sw._NativeControl.caller_handoff
    def handoff(control,exc):
        if control._caller_transfer is not None:transfers.append(control._caller_transfer)
        return real_handoff(control,exc)
    monkeypatch.setattr(sw._NativeControl,'caller_handoff',handoff)
    ambient=ValueError('unrelated caller handled exception')
    with rs.RunStore(f[1]) as store:
        fd=store._fd
        with _r4_caller(monkeypatch,owner='native',point='external') as observed:
            state=_entry_cli_state()
            def snapshot():before.append(_b4c_disk(f[1]/'entry-cli'))
            seam=_r5_reverse_seam(monkeypatch,owner='native',caller=observed[0],before_signal=snapshot)
            try:
                raise ambient
            except ValueError as handled:
                with seam[0],pytest.raises(KeyboardInterrupt) as caught:
                    sw._execute_native_scan_workflow(ctx,store)
                assert sys.exception() is handled is ambient
            exc=caught.value;observed[4].extend(seam[3])
            _r4_check_caller(observed,state,exc);_r5_check_reverse(seam)
            assert transfers and all(t is transfers[0] for t in transfers)
            ownership,result,failed,active_error=transfers[0]
            assert ownership is seam[4][0] and ownership.caller_exception is exc
            assert active_error is not ambient
            d=exc._pqc_native_handoff;error=d.caller_failure
            assert d.caller_exception is exc and not d.interrupted and not d.late_interrupted
            assert type(error) is sw._WorkflowError and error.signal_cleanup_failed and not error.interrupted
            assert store._fd==fd and os.fstat(fd) and len(f[5])==1
            for writer,wfd,lock in f[5]:
                assert writer._fd is None and writer._lock is None and writer._native_grant.revoked
                for owned in (wfd,lock):
                    with pytest.raises(OSError) as closed:os.fstat(owned)
                    assert closed.value.errno==9
            if mode=='published':
                assert active_error is None and not local_errors
                assert d.finished and d.caller_result is result and result.batch_rc==0 and result.published is witnessed[0]
                expected=('CLEANUP','CONTROLLER_CLEANUP_UNCONFIRMED',None,None,0,True)
            elif mode=='checkpoint':
                assert len(local_errors)==1 and active_error is error is local_errors[0]
                assert d.caller_result is result is None and not d.finished and not witnessed and not finishes
                expected=('CHECKPOINT','CHECKPOINT_FAILED','STORE_IO',None,None,False)
            else:
                assert len(local_errors)==1 and active_error is error is local_errors[0]
                assert d.finished and d.caller_result is result and result.batch_rc==0 and result.published is witnessed[0]
                expected=('CLEANUP','STORE_CLOSE_UNCONFIRMED','STORE_CLOSE_UNCONFIRMED',None,0,True)
            assert (error.stage,error.reason,error.store_code,error.capacity_stage,error.batch_rc,error.publication_unconfirmed)==expected
            assert before==[_b4c_disk(f[1]/'entry-cli')]
            print('R6_ACTUAL_SHARED_TRANSFER',mode,'active_local=',active_error is not None,flush=True)
    if mode=='checkpoint':
        assert f[3]()==[['--list']] and len(f[2].read_text().splitlines())==4
        assert not (f[1]/'entry-cli'/'run_manifest.json').exists()
    else:
        assert len(finishes)==1
        _r4_assert_published(f,witnessed)
    assert before==[_b4c_disk(f[1]/'entry-cli')]


# Core eligibility and capability are independent of the installed patch.
@pytest.mark.parametrize('version,eligible', [
    ('2.18.2', False), ('2.18.3', True), ('2.18.10', True), ('2.19.0', True),
    ('2.19.11', True), ('2.20.0', True), ('3.0.0', True), ('2.9.99', False),
    ('2.18.3rc1', False), ('2.20.0.dev1', False), ('3.0.0a1', False),
    ('2.18.3.post1', True), ('2.18.3+vendor.1', True), ('1!2.18.3', False),
    ('unknown', False), (' 2.19.11', False), ('', False), (None, False), (True, False),
])
def test_core_compat_version_eligibility(version, eligible):
    assert batch._core_version(version) is eligible


@pytest.mark.parametrize('family,native,accepted', [
    ('classic', True, True), ('tagged', True, True), ('tagged', False, True),
    ('classic', False, False), ('future', True, False), (None, True, False),
])
def test_core_compat_api_family(family, native, accepted):
    # Pure branch-selection tests: not an installed Ansible version witness.
    args = (family,) * 5
    if accepted:
        assert batch._core_family(*args, native_transport=native) == family
    else:
        with pytest.raises(batch.Denied, match='NATIVE_CONTEXT_UNVERIFIED'):
            batch._core_family(*args, native_transport=native)
    for position in range(5):
        mixed = list(args)
        mixed[position] = 'unknown'
        with pytest.raises(batch.Denied, match='NATIVE_CONTEXT_UNVERIFIED'):
            batch._core_family(*mixed, native_transport=native)


def test_core_compat_classic_bounded_hook():
    # Exercise only the classic adapter contract; no classic runtime claim.
    from types import SimpleNamespace
    calls = []
    original = SimpleNamespace(PIPE=-1, Popen=lambda *a, **k: pytest.fail('RAW_PROVIDER'))
    script = SimpleNamespace(subprocess=original)
    def provider(path, options):
        calls.append((path, options))
        return b'{}'
    with batch._inventory_api_hook(script, 'classic', provider):
        proc = script.subprocess.Popen(['synthetic', '--host', A], stdout=-1, stderr=-1)
        assert proc.returncode == 0 and proc.communicate() == (b'{}', b'')
        with pytest.raises(batch.Denied):
            script.subprocess.Popen(['synthetic', '--list'], stdout=-2, stderr=-1)
    assert script.subprocess is original and calls == [('synthetic', ['--host', A])]


@pytest.mark.parametrize('fault', ['low', 'pre', 'invalid', 'inventory', 'precedence',
                                  'loader', 'worker', 'future-mixed', 'fork', 'queue', 'discovery', 'packaging',
                                  'wire-missing', 'wire-signature', 'wire-not-callable'])
def test_core_compat_detectable_failure_precedes_provider(native, monkeypatch, fault):
    import ansible
    from ansible.executor import interpreter_discovery
    from ansible.executor.process.worker import WorkerProcess
    from ansible.executor.task_queue_manager import FinalQueue
    from ansible.plugins import action, loader
    from ansible.plugins.inventory import script
    from ansible.utils.multiprocessing import context as mp_context
    from ansible.vars.manager import VariableManager
    from tools import batch_execution as nb, native_transport as nt
    source, calls, request, _, marker, _ = native
    api = nb._core_capabilities(native_transport=True)
    assert api.version == ansible.__version__
    if fault in ('low', 'pre', 'invalid'):
        monkeypatch.setattr(ansible, '__version__', {'low': '2.18.2', 'pre': '2.20.0rc1', 'invalid': 'unknown'}[fault])
    elif fault == 'inventory':
        # Compatible-looking parse signature, but no proved bounded hook.
        def parse(self, inventory, loader, path, cache=False):
            pytest.fail('UNQUALIFIED_PARSE')
        monkeypatch.setattr(script.InventoryModule, 'parse', parse)
    elif fault == 'precedence':
        original = VariableManager.get_vars
        def get_vars(self, *args, **kwargs):
            result = original(self, *args, **kwargs)
            if 'pqc_core_probe_value' in result:
                result['pqc_core_probe_value'] = 'group'
            return result
        monkeypatch.setattr(VariableManager, 'get_vars', get_vars)
    elif fault == 'loader':
        monkeypatch.setattr(loader.inventory_loader, 'get', lambda *a, **k: object())
    elif fault in ('worker', 'future-mixed'):
        if fault == 'future-mixed':
            # Negative capability control only, not a future-version PASS.
            monkeypatch.setattr(ansible, '__version__', '3.0.0')
        monkeypatch.setattr(WorkerProcess, '__init__', lambda self, unknown: None)
    elif fault == 'fork':
        monkeypatch.setattr(mp_context, 'get_start_method', lambda: 'spawn')
    elif fault == 'queue':
        monkeypatch.setattr(FinalQueue, 'send_task_result', lambda self, *args: None)
    elif fault == 'discovery':
        monkeypatch.setattr(interpreter_discovery, 'discover_interpreter', lambda *a, **k: '/bin/sh')
    elif fault.startswith('wire-'):
        from ansible.executor.task_result import _RawTaskResult
        if fault == 'wire-missing':
            monkeypatch.delattr(_RawTaskResult, 'as_wire_task_result')
        elif fault == 'wire-signature':
            monkeypatch.setattr(_RawTaskResult, 'as_wire_task_result', lambda self, required: None)
        else:
            monkeypatch.setattr(_RawTaskResult, 'as_wire_task_result', None)
    else:
        def configure(self, module_name, module_args, task_vars):
            return ('unsupported',)
        monkeypatch.setattr(action.ActionBase, '_configure_module', configure)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    from multiprocessing.process import BaseProcess
    monkeypatch.setattr(BaseProcess, 'start', lambda *a, **k: pytest.fail('FORBIDDEN_DISPATCH'))
    path = source()
    for cls in (nb._NativePlatformContext, nb._Context):
        with pytest.raises(nb.Denied) as denied:
            cls(path, request())
        assert denied.value.reason == 'NATIVE_CONTEXT_UNVERIFIED'
    assert calls() == [] and not marker.exists()


@pytest.mark.parametrize('strict', [False, True])
def test_core_compat_runtime_pin_and_drift(native, monkeypatch, strict):
    import ansible
    from ansible.executor.process.worker import WorkerProcess
    from tools import batch_execution as nb, native_transport as nt
    source, calls, request, _, marker, _ = native
    api = nb._core_capabilities(native_transport=True)
    if strict and api.family == 'classic':
        with pytest.raises(nb.Denied, match='NATIVE_CONTEXT_UNVERIFIED'):
            nb._Context(source('lookup'), request())
        assert calls() == []
        return
    cls = nb._Context if strict else nb._NativePlatformContext
    ctx = cls(source('lookup'), request())
    assert ctx._core_api.version == ansible.__version__
    assert ctx._core_api.family in ('classic', 'tagged')
    assert nb._check_core_context(ctx, native_transport=not strict) == ctx._core_api
    assert calls()[0] == ['--list'] and calls().count(['--list']) == 1
    assert ['--host', A] in calls() and ['--host', B] in calls()
    before = calls()
    monkeypatch.setattr(WorkerProcess, 'run', lambda self: None)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    with pytest.raises(nb.Denied) as denied:
        (nb.execute_batch if strict else nb._execute_native_platform)(ctx)
    assert denied.value.reason == 'NATIVE_CONTEXT_UNVERIFIED'
    assert not ctx._batch_used and calls() == before and not marker.exists()


def test_core_compat_classic_does_not_require_tagged_wire(monkeypatch):
    # Control only the coherent-family selection seam on the real tagged
    # runtime. This does not assert that an installed classic core was tested.
    from tools import batch_execution as nb
    from ansible.executor.task_result import _RawTaskResult
    original = nb._core_family
    def select_classic(*args, **kwargs):
        assert original(*args, **kwargs) == 'tagged'
        return original(*(['classic'] * 5), **kwargs)
    monkeypatch.setattr(nb, '_core_family', select_classic)
    monkeypatch.delattr(_RawTaskResult, 'as_wire_task_result')
    assert nb._core_capabilities(native_transport=True).family == 'classic'
    with pytest.raises(nb.Denied, match='NATIVE_CONTEXT_UNVERIFIED'):
        nb._core_capabilities(native_transport=False)


@pytest.mark.parametrize('family', ['tagged', 'classic'])
@pytest.mark.parametrize('started', [False, True])
def test_core_compat_result_slot_cross_family_sticky(monkeypatch, family, started):
    nb, nt, slot, data = _a1_callback_slot(monkeypatch, 'platform', family=family)
    slot.started.value = int(started)
    fields = {'action': slot.module}
    args = (slot.name, slot.task_id, data)
    def classic(target):
        target.send_task_result(*args, task_fields=fields)
    def tagged(target):
        target.send_task_result(_a1_wire(target, data, fields))
    same, other = (tagged, classic) if family == 'tagged' else (classic, tagged)
    # Positive control: both callback payloads really are admissible under
    # their own protocol, with the identical target/task/action/receipt.
    control = nt._ResultSlot(slot.run_id, slot.name, slot.task_id, slot.stage,
                            slot.producer, family='classic' if family == 'tagged' else 'tagged')
    control.started.value = control.packaged.value = 1
    other(control)
    assert control.read() == data['receipt'] and not nb._remote_poisoned()
    other(slot)
    assert slot.length.value == -1 and nb._remote_poisoned() is started
    with pytest.raises(nb.Denied):
        slot.read()
    # Even after a real start and a valid pinned-family callback, rejection
    # cannot be reversed; only the existing started latch semantics apply.
    slot.started.value = 1
    same(slot)
    assert slot.length.value == -1 and nb._remote_poisoned()
    with pytest.raises(nb.Denied):
        slot.read()


@pytest.mark.parametrize('family', [None, 'future', True])
def test_core_compat_result_slot_unqualified_family(monkeypatch, family):
    from tools import batch_execution as nb, native_transport as nt
    with pytest.raises(nb.Denied, match='INVALID_NATIVE_RESULT'):
        nt._ResultSlot('a1-run', A, 'task-1', 'metadata', family=family)


@pytest.mark.parametrize('strict', [False, True], ids=['native', 'strict'])
@pytest.mark.parametrize('point', ['recheck', 'projection'])
def test_core_compat_initial_guard_real_timer(native, monkeypatch, tmp_path, strict, point):
    import signal
    from multiprocessing.process import BaseProcess
    from tools import batch_execution as nb, native_transport as nt, scan_workflow as sw, run_store as rs
    source, calls, request, _, marker, _ = native
    _a2_reset(monkeypatch, nb)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **_a1_flags())
    cls = nb._Context if strict else nb._NativeCollectorA2Context
    ctx = cls(source(overrides={A: common, B: common}), request(pqc_run_id='core-guard'))
    before, state = calls(), _entry_cli_state()
    root = tmp_path / 'private-store'; root.mkdir(mode=0o700)
    rules = (ROOT / 'config/assessment_rules.yml').read_bytes()
    original = nb._check_core_context
    seen = []
    budget = .8
    def recheck(c, **kwargs):
        assert c is ctx and kwargs == {'native_transport': not strict}
        timer = signal.getitimer(signal.ITIMER_REAL)[0]
        assert 0 < timer <= budget
        seen.append(('recheck', time.monotonic() + timer))
        if point == 'recheck':
            time.sleep(2)
            pytest.fail('RECHECK_NOT_INTERRUPTED')
        answer = original(c, **kwargs)
        time.sleep(.25)
        return answer
    def projection(*args, **kwargs):
        timer = signal.getitimer(signal.ITIMER_REAL)[0]
        assert 0 < timer <= budget - .20
        end = time.monotonic() + timer
        assert abs(end - seen[0][1]) < .05
        seen.append(('projection', end))
        time.sleep(2)
        pytest.fail('PROJECTION_NOT_INTERRUPTED')
    def forbidden(*args, **kwargs):
        pytest.fail('FORBIDDEN_RESERVATION_OR_DISPATCH')
    with monkeypatch.context() as m:
        m.setattr(nb, '_GUARD_SECONDS', budget)
        m.setattr(nb, '_check_core_context', recheck)
        m.setattr(nb, '_project', projection)
        m.setattr(sw._Control, 'reserve', forbidden)
        m.setattr(sw._NativeControl, 'reserve', forbidden)
        m.setattr(BaseProcess, 'start', forbidden)
        m.setattr(nt, '_native_io', forbidden)
        with rs.RunStore(root) as store:
            start = time.monotonic()
            if strict:
                with pytest.raises(nb.Denied, match='BATCH_GUARD_TIMEOUT'):
                    sw._execute_scan_workflow(ctx, store, rules)
            else:
                with pytest.raises(nb._Deadline):
                    sw._execute_native_scan_workflow(ctx, store)
            assert time.monotonic() - start < 1.8
    assert [x[0] for x in seen] == (['recheck'] if point == 'recheck' else ['recheck', 'projection'])
    assert ctx._batch_used is (point == 'projection')
    assert _entry_cli_state() == state and calls() == before
    assert not marker.exists() and not list(root.iterdir()) and not nb._remote_poisoned()
    if point == 'recheck':
        # The same unconsumed context can re-enter the actual native path;
        # disabled collectors ensure no managed I/O on recovery.
        answer = nb.execute_batch(ctx) if strict else nb._execute_native_collectors_a2(ctx)
        assert answer[0] == 6 and ctx._batch_used
        assert _entry_cli_state() == state and calls() == before and not marker.exists()


@pytest.mark.parametrize('strict', [False, True], ids=['native', 'strict'])
def test_core_compat_initial_guard_remaining_and_horizon(native, monkeypatch, tmp_path, strict):
    import signal
    from tools import batch_execution as nb, native_transport as nt, scan_workflow as sw, run_store as rs
    source, calls, request, _, marker, _ = native
    _a2_reset(monkeypatch, nb)
    common = dict(ansible_python_interpreter='/usr/bin/python3', ansible_pipelining=True, **_a1_flags())
    cls = nb._Context if strict else nb._NativeCollectorA2Context
    ctx = cls(source(overrides={A: common, B: common}), request(pqc_run_id='core-guard-ok'))
    before, state = calls(), _entry_cli_state()
    root = tmp_path / 'private-store'; root.mkdir(mode=0o700)
    rules = (ROOT / 'config/assessment_rules.yml').read_bytes()
    recheck, project = nb._check_core_context, nb._project
    ends, projected, reserved = [], [], []
    def deadline():
        timer = signal.getitimer(signal.ITIMER_REAL)[0]
        assert timer > 0
        return time.monotonic() + timer
    def check(c, **kwargs):
        ends.append(deadline())
        answer = recheck(c, **kwargs)
        time.sleep(.10)
        return answer
    def projection(*args, **kwargs):
        end = deadline()
        assert abs(end - ends[0]) < .05
        assert end - time.monotonic() < nb._GUARD_SECONDS - .08
        projected.append(end)
        return project(*args, **kwargs)
    if strict:
        reserve = sw._Control.reserve
        def observe(control, ledger):
            assert abs(deadline() - ends[0]) < .05
            reserved.append(True)
            return reserve(control, ledger)
        monkeypatch.setattr(sw._Control, 'reserve', observe)
    else:
        reserve = sw._NativeControl.reserve
        def observe(control, session, horizon):
            # No eligible hosts: the unchanged absolute run budget is
            # started + 2 * GUARD + 5, not restarted after recheck.
            assert abs(horizon - (ends[0] + nb._GUARD_SECONDS + 5)) < .05
            reserved.append(True)
            return reserve(control, session, horizon)
        monkeypatch.setattr(sw._NativeControl, 'reserve', observe)
    monkeypatch.setattr(nb, '_check_core_context', check)
    monkeypatch.setattr(nb, '_project', projection)
    monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
    with rs.RunStore(root) as store:
        answer = (sw._execute_scan_workflow(ctx, store, rules) if strict else
                  sw._execute_native_scan_workflow(ctx, store))
    assert answer.batch_rc == 6 and ctx._batch_used and ends and projected and reserved == [True]
    assert _entry_cli_state() == state and calls() == before and not marker.exists()


def test_core_compat_entry_cli_recheck_timeout(native, monkeypatch, tmp_path, capsys):
    import signal
    from multiprocessing.process import BaseProcess
    from tools import batch_execution as nb
    f = _entry_cli_fixture(native, monkeypatch, tmp_path)
    seen = []
    def recheck(ctx, **kwargs):
        assert kwargs == {'native_transport': True}
        assert 0 < signal.getitimer(signal.ITIMER_REAL)[0] <= .6
        seen.append(ctx)
        time.sleep(2)
        pytest.fail('RECHECK_NOT_INTERRUPTED')
    monkeypatch.setattr(nb, '_GUARD_SECONDS', .6)
    monkeypatch.setattr(nb, '_check_core_context', recheck)
    monkeypatch.setattr(BaseProcess, 'start', lambda *a, **k: pytest.fail('FORBIDDEN_DISPATCH'))
    assert _entry_cli_invoke(f, capsys, rc=3) == (3, 'CONTROLLER_TIMEOUT')
    assert len(seen) == 1 and not seen[0]._batch_used
    assert f[3]() == [['--list']] and not f[5] and not f[2].exists() and not list(f[1].iterdir())


@pytest.mark.parametrize('strict', [False, True], ids=['native', 'strict'])
def test_core_compat_initial_guard_caller_interrupt(native, monkeypatch, strict):
    import signal
    from tools import batch_execution as nb, native_transport as nt
    source, calls, request, _, marker, _ = native
    cls = nb._Context if strict else nb._NativePlatformContext
    ctx = cls(source(), request())
    before = calls()
    caller_error = KeyboardInterrupt('caller-owned interruption')
    def caller(*args):
        raise caller_error
    def recheck(c, **kwargs):
        assert c is ctx and signal.getitimer(signal.ITIMER_REAL)[0] > 0
        os.kill(os.getpid(), signal.SIGINT)
        pytest.fail('CALLER_INTERRUPT_NOT_DELIVERED')
    previous = signal.signal(signal.SIGINT, caller)
    try:
        state = _entry_cli_state()
        monkeypatch.setattr(nb, '_check_core_context', recheck)
        monkeypatch.setattr(nt, '_native_io', lambda *a, **k: pytest.fail('FORBIDDEN_IO'))
        with pytest.raises(KeyboardInterrupt) as caught:
            (nb.execute_batch if strict else nb._execute_native_platform)(ctx)
        assert caught.value is caller_error
        assert _entry_cli_state() == state and not ctx._batch_used
        assert calls() == before and not marker.exists()
    finally:
        signal.signal(signal.SIGINT, previous)


@pytest.mark.parametrize('kind', ['missing', 'empty', 'uid', 'gid', 'invalid', 'acl'])
def test_store_path_c1_native_root_denial(native, monkeypatch, tmp_path, capsys, kind):
    import errno
    import stat
    from tools import run_store as rs
    env = 'PQC_STORE_TRUSTED_ANCESTORS'
    # Keep the unrelated SSH config/provider under their original private
    # ancestor; only the report parent is part of this policy scenario.
    parent = tmp_path/'store-parent'; parent.mkdir(mode=0o700)
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, report_parent=parent)
    root = f[1]; parent.chmod(0o775)
    entry = dict(path=str(parent), uid=parent.stat().st_uid, gid=parent.stat().st_gid)
    monkeypatch.delenv(env, raising=False)
    if kind == 'empty': monkeypatch.setenv(env, '[]')
    elif kind == 'invalid': monkeypatch.setenv(env, '[synthetic-policy-sentinel')
    elif kind != 'missing':
        if kind == 'uid': entry['uid'] = 0
        elif kind == 'gid': entry['gid'] ^= 1
        elif kind == 'acl':
            actual = os.getxattr; target = parent.stat().st_ino
            def lookup(fd, attr):
                assert type(fd) is int
                if os.fstat(fd).st_ino == target: raise OSError(errno.EIO, 'synthetic-policy-sentinel')
                return actual(fd, attr)
            monkeypatch.setattr(os, 'getxattr', lookup)
        monkeypatch.setenv(env, json.dumps([entry]))
    count = len(os.listdir('/proc/self/fd')); before = parent.stat()
    code, result = _entry_cli_invoke(f, capsys, rc=0)
    warnings = f[4][0][0].environment_warnings
    assert 'STORE_ANCESTOR_PERMISSIONS' in warnings
    assert result['publication_state']=='PUBLISHED' and f[3]()==[['--list']] and f[2].exists()
    assert 'synthetic-policy-sentinel' not in json.dumps(result) and str(parent) not in json.dumps(result)
    after = parent.stat()
    assert (before.st_mode,before.st_uid,before.st_gid,before.st_ino,before.st_ctime_ns) == (
            after.st_mode,after.st_uid,after.st_gid,after.st_ino,after.st_ctime_ns)
    assert stat.S_IMODE(after.st_mode) == 0o775 and len(os.listdir('/proc/self/fd')) == count


def test_store_path_c1_native_offline_consumers(native, monkeypatch, tmp_path, capsys):
    # Reuse all original real CLI/V3/Catalog/Portal/Checker/no-op assertions.
    from tools import run_store as rs
    import stat
    # Report policy must not relax the independent SSH configuration proof.
    parent = tmp_path/'store-parent'; parent.mkdir(mode=0o700); parent.chmod(0o775)
    s = parent.stat()
    assert s.st_uid == os.geteuid() != 0 and stat.S_IMODE(s.st_mode) == 0o775
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([
        dict(path=str(parent),uid=s.st_uid,gid=s.st_gid)]))
    test_native_transport_entry_cli_offline_consumers(native, monkeypatch, tmp_path, capsys, report_parent=parent)
    now = parent.stat()
    assert (now.st_mode,now.st_uid,now.st_gid,now.st_ino) == (s.st_mode,s.st_uid,s.st_gid,s.st_ino)
    # The same bytes remain protected if the next invocation opts out.
    root = parent/'private-store'; before = _b4c_disk(root/'entry-cli')
    monkeypatch.delenv('PQC_STORE_TRUSTED_ANCESTORS')
    with rs.RunStore(root) as store:
        assert 'STORE_ANCESTOR_PERMISSIONS' in store.environment_warnings
        assert store.open_v3('entry-cli').manifest['run_id']=='entry-cli'
    assert _b4c_disk(root/'entry-cli') == before


def _c2_report_acl(parent):
    """Install a real access ACL on the synthetic report ancestor only."""
    import struct
    writer = 42421
    raw = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *row) for row in (
        (1,7,0xffffffff),(4,7,0xffffffff),(8,7,writer),(16,7,0xffffffff),(32,5,0xffffffff)))
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.setxattr(fd, 'system.posix_acl_access', raw)
        assert os.getxattr(fd, 'system.posix_acl_access') == raw
    finally: os.close(fd)
    s = parent.stat()
    assert s.st_uid == os.geteuid() != 0
    return dict(path=str(parent),uid=s.st_uid,gid=s.st_gid,
                acl_writers=dict(uids=[],gids=[writer])), raw


def test_store_path_c2_native_acl_writer_denial(native, monkeypatch, tmp_path, capsys):
    parent = tmp_path/'store-parent'; parent.mkdir(mode=0o700)
    entry, acl = _c2_report_acl(parent)
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, report_parent=parent)
    # Explicit ACL opt-in but omit the actual effective group writer.
    entry['acl_writers']['gids'] = []
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([entry]))
    before = parent.stat(); root_before = f[1].stat(); count = len(os.listdir('/proc/self/fd'))
    code, result = _entry_cli_invoke(f, capsys, rc=0)
    assert 'STORE_ANCESTOR_POLICY_UNVERIFIED' in f[4][0][0].environment_warnings
    assert result['publication_state']=='PUBLISHED' and f[3]()==[['--list']] and f[2].exists()
    assert str(parent) not in json.dumps(result) and '42421' not in json.dumps(result)
    def identity(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_ctime_ns)
    assert identity(parent.stat()) == identity(before) and identity(f[1].stat())[:-1] == identity(root_before)[:-1]
    assert os.getxattr(parent, 'system.posix_acl_access') == acl
    assert len(os.listdir('/proc/self/fd')) == count


def test_store_path_c2_native_acl_offline_consumers(native, monkeypatch, tmp_path, capsys):
    from tools import run_store as rs, run_catalog as cat, render_portal as portal, check_portal as checker
    parent = tmp_path/'store-parent'; parent.mkdir(mode=0o700)
    entry, acl = _c2_report_acl(parent)
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([entry]))
    s = parent.stat()
    # Keep every original real native consumer assertion, including opt-in,
    # core immutability, the V7 checker, no-op and single provider load.
    test_native_transport_entry_cli_offline_consumers(native, monkeypatch, tmp_path, capsys, report_parent=parent)
    now = parent.stat()
    assert (now.st_mode,now.st_uid,now.st_gid,now.st_ino) == (s.st_mode,s.st_uid,s.st_gid,s.st_ino)
    assert os.getxattr(parent, 'system.posix_acl_access') == acl
    root = parent/'private-store'; before = _b4c_disk(root/'entry-cli'); catalog = _b4c_catalog_bytes(root)
    entry['acl_writers']['gids'] = []
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([entry]))
    with rs.RunStore(root) as store:
        assert 'STORE_ANCESTOR_POLICY_UNVERIFIED' in store.environment_warnings
        assert store.open_v3('entry-cli').manifest['run_id']=='entry-cli'
    cat.build_catalog(root,with_v3=True)
    portal.render_run(root,'entry-cli',with_portal_v7=True)
    assert checker.check_portal(root,with_v3=True)['checked_runs']==1
    assert before == _b4c_disk(root/'entry-cli') and catalog == _b4c_catalog_bytes(root)


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
@pytest.mark.parametrize('native_transport', [False, True])
def test_inventory_g_native_context_names(native, tmp_path, mode, native_transport):
    from ansible.inventory.group import to_safe_group_name
    source, calls, _, _, marker, _ = native
    path = Path(source(mode))
    group, odd = '\u7ba1\u7406/Zone:*', '\u672a\u9078/alias'
    text = path.read_text().replace(repr('pqc_targets'), repr(group)).replace(repr(C), repr(odd))
    path.write_text(text)
    group_vars = tmp_path / 'group_vars'; group_vars.mkdir()
    (group_vars / 'nested.yml').write_text('pqc_collect_openssl: false\n')
    host_vars = tmp_path / 'host_vars'; host_vars.mkdir()
    (host_vars / (B + '.yml')).write_text('pqc_collect_openssl: true\n')
    actual = str(to_safe_group_name(group))
    req = batch._scope.parse_scope({'pqc_scan_groups': [actual], 'pqc_scan_hosts': [A]})
    cls = batch._NativePlatformContext if native_transport else batch._Context
    ctx = cls(str(path), req)
    assert actual in ctx._inventory.groups and odd in ctx._inventory.hosts
    assert ctx._targets == (A, B)
    assert ctx._flags[A][PKG] is False and ctx._flags[B][PKG] is True
    assert ctx._flags[A]['pqc_collect_openssl'] is False and ctx._flags[B]['pqc_collect_openssl'] is True
    assert ctx._variables._inventory is ctx._inventory
    assert calls().count(['--list']) == 1
    assert sorted(c[1] for c in calls() if c[0] == '--host') == (sorted((A, B, odd)) if mode == 'lookup' else [])
    assert not marker.exists() and path.read_text() == text


@pytest.mark.parametrize('mode', ['inline', 'lookup'])
def test_inventory_g_selected_alias_entry_denied(native, monkeypatch, tmp_path, capsys, mode):
    f = _entry_cli_fixture(native, monkeypatch, tmp_path, provider_mode=mode)
    path = Path(f[0][1]); odd = '\u9078\u5b9a/alias'
    path.write_text(path.read_text().replace(repr(A), repr(odd)))
    assert _entry_cli_invoke(f, capsys, rc=4) == (4, 'UNSAFE_TARGET_NAME')
    assert f[3]().count(['--list']) == 1
    assert not f[5] and not f[2].exists() and not list(f[1].iterdir())
