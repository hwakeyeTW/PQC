"""Native S2 synthetic scheduling and independent remote-surrogate tests.

No real SSH, endpoint, inventory, adapter registration or live entry point.
The only substituted production decision is the unavailable real -G proof;
the test-only registry and connection outcomes are fixed trusted Python code.
"""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


batch = load('batch_execution_s2', ROOT / 'tools/batch_execution.py')
helper = load('bounded_execution', ROOT / 'plugins/module_utils/pqc_bounded_execution.py')
PKG, SSL = 'pqc_collect_packages', 'pqc_collect_openssl'
_TEST_NATIVE_CLIENT = Path('/usr/bin/ssh')


def cmd(code):
    return (sys.executable, '-I', '-B', '-c', code)


def selected_flags(*names):
    return {f: f in names for f in batch._COLLECTORS}


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    cfg = tmp_path / 'ssh_config'
    cfg.write_text('Host *\n StrictHostKeyChecking yes\n ControlMaster no\n ConnectTimeout 10\n BatchMode yes\n')
    trace, trap = tmp_path / 'trace', tmp_path / 'ssh-triggered'
    fake = tmp_path / 'ssh'
    fake.write_text(f'#!{sys.executable}\nfrom pathlib import Path\nPath({str(trap)!r}).write_text("FORBIDDEN")\nraise SystemExit(97)\n')
    fake.chmod(0o700)
    assert subprocess.run([str(fake)], timeout=5, capture_output=True).returncode == 97
    assert trap.read_text() == 'FORBIDDEN'
    trap.unlink()
    monkeypatch.setenv('PATH', str(tmp_path) + ':' + os.environ['PATH'])
    # The prior synthetic-only tuple predates Same-Proved/Same-Consumed.
    # Keep the fake PATH executable trap, but use the approved isolated
    # native -G client for the actual complete proof and final snapshot.
    assert _TEST_NATIVE_CLIENT.is_file()
    monkeypatch.setattr(batch, '_fixed_ssh', lambda argv: _TEST_NATIVE_CLIENT)

    def make(count=3, forks=2, flags=None, overrides=None, lookup=False, profile='baseline'):
        names = [f'h{i:02d}.example.invalid' for i in range(count)]
        hv = {n: {'ansible_host': n, 'ansible_user': 'dummy'} for n in names}
        hv['excluded.example.invalid'] = {'ansible_connection': 'local'}
        for n, values in (overrides or {}).items():
            hv[n].update(values)
        raw = {'all': {'vars': {'ansible_user': 'dummy', 'ansible_connection': 'ssh',
                               'ansible_ssh_args': f'-F {cfg} -o ControlMaster=no -o ControlPath=none',
                               'ansible_ssh_common_args': '-o ProxyJump=jump.example.invalid'}},
               'selected': {'hosts': names}, 'excluded': {'hosts': ['excluded.example.invalid']}}
        if not lookup:
            raw['_meta'] = {'hostvars': hv}
        provider = tmp_path / 'provider'
        provider.write_text(f'''#!{sys.executable}
import json,sys,pathlib
p=pathlib.Path({str(trace)!r})
old=p.read_text().splitlines() if p.exists() else []
with p.open('a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')
if sys.argv[1:]==['--list']:
    print(json.dumps({{'drift':{{'hosts':['drift.example.invalid']}}}} if '["--list"]' in old else {raw!r}))
elif len(sys.argv)==3 and sys.argv[1]=='--host': print(json.dumps({hv!r}[sys.argv[2]]))
else: sys.exit(8)
''')
        provider.chmod(0o700)
        request = batch._scope.parse_scope({'pqc_scan_groups': ['selected'], 'pqc_scan_profile': profile,
                                           **(selected_flags(PKG) if flags is None else flags)}, forks)
        return batch._Context(str(provider), request), names

    def register(slots=(PKG,), modes=None, delay=0.35, connection=None):
        modes = modes or {}
        def invoke(name, slot):
            mode = modes.get((name, slot), modes.get(name, 'ok'))
            marker = tmp_path / (name + '.' + slot + '.json')
            if mode == 'missing':
                os._exit(12)
            if mode == 'bad':
                return {'state': 'COLLECTED', 'reason_code': 'COLLECTED', 'rc': False, 'collection_ids': []}
            if mode == 'unknown-cleanup':
                return {'state': 'ERROR', 'reason_code': 'REMOTE_CLEANUP_UNCONFIRMED',
                        'rc': None, 'collection_ids': []}
            code = f'''import json, pathlib, time, os
p=pathlib.Path({str(marker)!r})
start=time.monotonic_ns()
p.write_text(json.dumps([start,None,os.getpid()]))
time.sleep({delay!r})
p.write_text(json.dumps([start,time.monotonic_ns(),os.getpid()]))
raise SystemExit({7 if mode == 'error' else 0})
'''
            result = helper.run_bounded(cmd(code), timeout_s=3)
            if result.reason_code == 'COMMAND_OK':
                return {'state': 'NOT_APPLICABLE' if mode == 'na' else 'COLLECTED',
                        'reason_code': 'NOT_APPLICABLE' if mode == 'na' else 'COLLECTED',
                        'rc': result.rc, 'collection_ids': []}
            return {'state': 'ERROR', 'reason_code': result.reason_code,
                    'rc': result.rc, 'collection_ids': []}
        monkeypatch.setattr(batch, '_passive_adapters', lambda: {
            f: (lambda name, f=f: invoke(name, f)) for f in slots})
        monkeypatch.setattr(batch, '_restricted_connection', batch._LegacySyntheticConnection(connection or (lambda name: 'CONNECTED')))

    return make, register, trace, trap, cfg


def checked(ctx):
    rc, manifest = batch.execute_batch(ctx)
    assert batch.validate_terminal_manifest(manifest, rc) is None
    assert 'DUMMY_PRIVATE_SENTINEL' not in json.dumps(manifest)
    return rc, manifest


def states(manifest):
    return [h['host_state'] for h in manifest['hosts']]


def test_native_smoke(fixture):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2)
    register()
    rc, out = checked(ctx)
    assert rc == 0, out
    assert states(out) == ['COMPLETE', 'COMPLETE']
    assert trace.read_text().splitlines() == ['["--list"]']
    assert not trap.exists()


def _markers(root, names, slot=PKG):
    return [json.loads((root / (n + '.' + slot + '.json')).read_text()) for n in names]


def _peak(intervals):
    events = sorted([(a, 1) for a, b, pid in intervals] + [(b, -1) for a, b, pid in intervals])
    live = peak = 0
    for _, change in events:
        live += change
        peak = max(peak, live)
    assert live == 0
    return peak


@pytest.mark.parametrize('forks,count', [(1, 3), (2, 4), (2, 10)])
def test_native_resource_limits(fixture, forks, count):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=count, forks=forks, lookup=count == 4)
    register(delay=0.8 if count == 4 else 0.4)
    rc, out = checked(ctx)
    assert rc == 0 and out['target_ids'] == names and out['target_count'] == count
    assert states(out) == ['COMPLETE'] * count
    intervals = _markers(trace.parent, names)
    assert len({p for _, _, p in intervals}) == count
    assert _peak(intervals) <= forks
    if count == 4:
        assert _peak(intervals) == 2  # observed overlap, not configuration-only
    for i in range(forks, count, forks):
        assert max(x[1] for x in intervals[i-forks:i]) <= min(x[0] for x in intervals[i:i+forks])
    assert trace.read_text().splitlines().count('["--list"]') == 1
    assert len(list(trace.parent.glob('*.pqc_collect_packages.json'))) == count
    assert not trap.exists()


def test_native_host_limit_rejected(fixture):
    make, register, trace, trap, _ = fixture
    register()
    with pytest.raises(batch.Denied) as error:
        make(count=11)
    assert error.value.code == 4
    assert not list(trace.parent.glob('*.pqc_collect_packages.json')) and not trap.exists()


@pytest.mark.parametrize('forks', [0, 3, True])
def test_forks_invalid(fixture, forks):
    make, register, trace, trap, _ = fixture
    register()
    with pytest.raises(batch.Denied) as error:
        make(forks=forks)
    assert error.value.code == 2 and not trace.exists() and not trap.exists()


@pytest.mark.parametrize('disabled', [False, True])
def test_no_adapter_or_all_disabled(fixture, disabled, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, names = make(flags=selected_flags() if disabled else selected_flags(PKG))
    if disabled:
        register()
    def forbidden(*args):
        pytest.fail('no native dispatch is permitted')
    monkeypatch.setattr(batch._Context, '_preflight', forbidden)
    rc, out = checked(ctx)
    assert rc == 6 and out['reason_code'] == 'NO_EXECUTABLE_COLLECTORS'
    assert states(out) == ['NOT_ATTEMPTED'] * len(names)
    assert all(not h['attempted'] for h in out['hosts'])
    assert not trap.exists()


def test_partial_and_ordinary_failure_continue(fixture):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=1, flags=selected_flags(PKG, SSL))
    register(slots=(PKG, SSL), modes={(names[0], SSL): 'error', names[1]: 'error', names[2]: 'na'})
    rc, out = checked(ctx)
    assert rc == 5 and states(out) == ['PARTIAL', 'ERROR', 'COMPLETE']
    assert all(h['attempted'] for h in out['hosts'])
    assert len(list(trace.parent.glob('*.pqc_collect_packages.json'))) == 3
    assert not trap.exists()


def test_unavailable_requested_slot_is_gap(fixture):
    make, register, _, trap, _ = fixture
    ctx, names = make(count=1, flags=selected_flags(PKG, SSL))
    register()
    rc, out = checked(ctx)
    assert rc == 5 and states(out) == ['PARTIAL']
    assert any(r['collector_id'] == SSL and r['state'] == 'NOT_SCANNED'
               and r['reason_code'] == 'ADAPTER_NOT_AVAILABLE' for r in out['hosts'][0]['collectors'])
    assert not trap.exists()


def test_zero_success(fixture):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3)
    register(modes={n: 'error' for n in names})
    rc, out = checked(ctx)
    assert rc == 6 and states(out) == ['ERROR'] * 3 and all(h['attempted'] for h in out['hosts'])
    assert not trap.exists()


def test_confirmed_synthetic_connection_failure(fixture):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1)
    def connect(name):
        if name != names[0]:
            return 'CONNECTED'
        result = helper.run_bounded(cmd('raise SystemExit(7)'), timeout_s=2)
        assert result.rc == 7 and result.cleanup_confirmed
        return 'CONNECTION_FAILED'
    register(connection=connect)
    rc, out = checked(ctx)
    assert rc == 5 and states(out) == ['UNREACHABLE', 'COMPLETE']
    assert out['hosts'][0]['reason_code'] == 'CONNECTION_FAILED'
    assert not (trace.parent / (names[0] + '.' + PKG + '.json')).exists()
    assert not trap.exists()


def test_preflight_guard_rejects_before_dispatch(fixture):
    make, register, trace, trap, cfg = fixture
    ctx, names = make(count=2)
    register()
    cfg.write_text(cfg.read_text() + 'Include /tmp/dummy.conf\n')
    with pytest.raises(batch.Denied) as error:
        checked(ctx)
    assert error.value.code == 4
    assert not list(trace.parent.glob('*.pqc_collect_packages.json')) and not trap.exists()


def test_late_guard_drift_stops_new_dispatch(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=1)
    register()
    original = batch._guard
    def drift(c, n):
        if n == names[1]:
            c._inventory.hosts[n].set_variable('ansible_user', 'changed')
        return original(c, n)
    monkeypatch.setattr(batch, '_guard', drift)
    rc, out = checked(ctx)
    assert rc == 5 and out['reason_code'] == 'GUARD_REJECTED'
    assert states(out) == ['COMPLETE', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert len(list(trace.parent.glob('*.pqc_collect_packages.json'))) == 1 and not trap.exists()


def test_actual_worker_argv_drift_denies_adapter(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1)
    register()
    original = batch._task
    def changed(c, names):
        c._inventory.hosts[names[0]].set_variable('ansible_user', 'changed')
        return original(c, names)
    monkeypatch.setattr(batch, '_task', changed)
    rc, out = checked(ctx)
    assert rc == 6 and states(out) == ['ERROR', 'NOT_ATTEMPTED']
    assert out['reason_code'] == 'INVALID_NATIVE_RESULT'
    assert not list(trace.parent.glob('*.pqc_collect_packages.json')) and not trap.exists()


@pytest.mark.parametrize('mode,reason', [('missing', 'OUTCOME_UNKNOWN'), ('bad', 'INVALID_ADAPTER_RESULT'),
                                         ('unknown-cleanup', 'REMOTE_CLEANUP_UNCONFIRMED')])
def test_severe_failure_stops_dispatch(fixture, mode, reason):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=1)
    register(modes={names[0]: mode})
    rc, out = checked(ctx)
    assert rc == 6 and out['reason_code'] == reason, out
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert out['hosts'][0]['attempted'] is True
    assert not list(trace.parent.glob('*.pqc_collect_packages.json')) and not trap.exists()


def test_cleanup_uncertain_after_valid_slot_not_complete(fixture):
    make, register, _, trap, _ = fixture
    ctx, names = make(count=2, forks=1, flags=selected_flags(PKG, SSL))
    register(slots=(PKG, SSL), modes={(names[0], PKG): 'unknown-cleanup'})
    rc, out = checked(ctx)
    assert rc == 6 and states(out) == ['ERROR', 'NOT_ATTEMPTED']
    assert out['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
    assert any(r['state'] == 'COLLECTED' for r in out['hosts'][0]['collectors'])
    assert not trap.exists()


@pytest.mark.parametrize('mutation', ['foreign', 'duplicate', 'wrong-task', 'invalid-payload'])
def test_actual_native_callback_rejected(fixture, monkeypatch, mutation):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=1)
    register()
    original = batch._make_queue
    def queue():
        q = original()
        put = q.put
        def corrupt(data):
            value = json.loads(data)
            if mutation == 'duplicate':
                put(data)
            elif mutation == 'foreign':
                value['target_id'] = 'excluded.example.invalid'
            elif mutation == 'wrong-task':
                value['task_uuid'] = 'foreign-task'
            else:
                value['row']['collectors'][0]['rc'] = 'DUMMY_PRIVATE_SENTINEL'
            put(json.dumps(value, separators=(',', ':')).encode())
        q.put = corrupt
        return q
    monkeypatch.setattr(batch, '_make_queue', queue)
    rc, out = checked(ctx)
    assert rc in (5, 6) and out['reason_code'] == 'INVALID_NATIVE_RESULT'
    assert states(out)[1:] == ['NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert len(list(trace.parent.glob('*.pqc_collect_packages.json'))) == 1 and not trap.exists()


def test_manifest_semantic_rejection(fixture):
    import copy
    make, register, _, trap, _ = fixture
    ctx, names = make(count=2)
    register()
    rc, out = checked(ctx)
    assert rc == 0
    mutations = [
        lambda x: x.update(target_count=True), lambda x: x.update(batch_manifest_version=True),
        lambda x: x.update(target_ids=list(reversed(x['target_ids']))),
        lambda x: x['hosts'].append(x['hosts'][0]), lambda x: x['hosts'][1].update(target_id=names[0]),
        lambda x: x['limits'].update(forks=3), lambda x: x.update(profile='active'),
        lambda x: x['hosts'][0].update(attempted=False), lambda x: x.update(run_state='PARTIAL'),
        lambda x: x['hosts'][0]['collectors'][0].update(rc=9),
        lambda x: x['hosts'][0]['collectors'][0].update(collection_ids=['../secret']),
        lambda x: x['hosts'][0]['collectors'][1].update(collector_id=x['hosts'][0]['collectors'][0]['collector_id']),
        lambda x: x.update(raw_hostvars='DUMMY_PRIVATE_SENTINEL'),
    ]
    for mutate in mutations:
        altered = copy.deepcopy(out)
        mutate(altered)
        with pytest.raises(batch.Denied) as error:
            batch.validate_terminal_manifest(altered, rc)
        assert error.value.reason == 'INVALID_TERMINAL_MANIFEST'
    with pytest.raises(batch.Denied):
        batch.validate_terminal_manifest(out, 7)
    with pytest.raises(batch.Denied):
        batch.execute_batch(ctx)  # cannot reuse an invocation
    with pytest.raises(batch.Denied):
        batch.execute_batch(out)  # public/serialized output is no grant
    assert not trap.exists()


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def wait_file(p, seconds=5):
    end = time.monotonic() + seconds
    while not p.exists() and time.monotonic() < end:
        time.sleep(0.02)
    assert p.exists()


@pytest.mark.parametrize('sig', [signal.SIGINT, signal.SIGTERM])
def test_caught_interrupt_native_worker(fixture, sig):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=1)
    register(delay=2)
    marker = trace.parent / (names[0] + '.' + PKG + '.json')
    sender = subprocess.Popen(cmd(f'''import os,time,pathlib
p=pathlib.Path({str(marker)!r});end=time.monotonic()+8
while not p.exists() and time.monotonic()<end:time.sleep(.02)
if not p.exists(): raise SystemExit(8)
os.kill({os.getpid()},{int(sig)})'''), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        rc, out = checked(ctx)
        assert sender.wait(timeout=10) == 0
        assert rc == 7 and out['reason_code'] == 'INTERRUPTED' and out['run_state'] != 'COMPLETE'
        assert states(out)[1:] == ['NOT_ATTEMPTED', 'NOT_ATTEMPTED']
        assert not alive(json.loads(marker.read_text())[2]) and not trap.exists()
    finally:
        if sender.poll() is None:
            sender.kill(); sender.wait(timeout=5)


def test_interrupt_after_worker_result_not_complete(fixture, monkeypatch):
    make, register, _, trap, _ = fixture
    ctx, _ = make(count=1)
    register()
    original = batch._stop_workers
    def stop(workers):
        result = original(workers)
        os.kill(os.getpid(), signal.SIGTERM)
        return result
    monkeypatch.setattr(batch, '_stop_workers', stop)
    rc, out = checked(ctx)
    assert rc == 7 and out['run_state'] == 'PARTIAL' and out['reason_code'] == 'INTERRUPTED'
    assert states(out) == ['COMPLETE'] and not trap.exists()


@pytest.mark.parametrize('extra', [0, 1, 100000])
def test_remote_combined_output_cap(extra):
    result = helper.run_bounded(cmd(f'import os;os.write(1,b"a"*8192);os.write(2,b"b"*{8192+extra})'), timeout_s=3)
    assert result.cleanup_confirmed
    if extra == 0:
        assert result.reason_code == 'COMMAND_OK' and len(result.stdout) + len(result.stderr) == 16384
    else:
        assert result.reason_code == 'COMMAND_OUTPUT_LIMIT' and not result.stdout and not result.stderr


def test_remote_timeout_term_kill(tmp_path):
    marker = tmp_path / 'pid'
    code = f'import os,time,signal,pathlib;signal.signal(signal.SIGTERM,signal.SIG_IGN);pathlib.Path({str(marker)!r}).write_text(str(os.getpid()));time.sleep(20)'
    started = time.monotonic()
    result = helper.run_bounded(cmd(code), timeout_s=1.2)
    elapsed = time.monotonic() - started
    assert result.reason_code == 'COMMAND_TIMEOUT' and result.rc == -signal.SIGKILL
    assert result.cleanup_confirmed and elapsed <= 1.7 and not alive(int(marker.read_text()))


def _tree_code(marker, leader_exits):
    return f'''import os,time,signal,pathlib
signal.signal(signal.SIGTERM,signal.SIG_IGN)
pid=os.fork()
if pid==0:
    grand=os.fork()
    if grand==0:
        os.close(1);os.close(2);time.sleep(90);os._exit(0)
    pathlib.Path({str(marker)!r}).write_text(f"{{os.getppid()}} {{os.getpid()}} {{grand}}")
    os.close(1);os.close(2);time.sleep(90);os._exit(0)
p=pathlib.Path({str(marker)!r})
end=time.monotonic()+3
while not p.exists() and time.monotonic()<end:time.sleep(.01)
if {leader_exits!r}:os._exit(0)
time.sleep(90)
'''


def test_remote_residual_child_grandchild(tmp_path):
    marker = tmp_path / 'pids'
    result = helper.run_bounded(cmd(_tree_code(marker, True)), timeout_s=3)
    assert result.reason_code == 'RESIDUAL_PROCESS' and result.rc == 0 and result.cleanup_confirmed
    assert all(not alive(int(p)) for p in marker.read_text().split())


@pytest.mark.parametrize('argv,timeout', [(('relative',), 30), (('/bin/true',), 31), (('/bin/true',), True), ((), 30)])
def test_remote_contract_rejects(argv, timeout):
    assert helper.run_bounded(argv, timeout_s=timeout).reason_code == 'INVALID_COMMAND_CONTRACT'


def test_native_loader_both_paths(tmp_path):
    # Generate the test-only modules and playbook in private scratch. The
    # actual loader/AnsiballZ packaging must resolve both helper imports.
    import shutil
    coll = tmp_path / 'ansible_collections/security/compliance_pqc_readiness/plugins'
    (coll / 'modules').mkdir(parents=True)
    (coll / 'module_utils').mkdir()
    shutil.copyfile(ROOT / 'ansible_collections/security/compliance_pqc_readiness/plugins/module_utils/pqc_bounded_execution.py',
                    coll / 'module_utils/pqc_bounded_execution.py')
    library = tmp_path / 'library'; library.mkdir()
    for module, prefix in [(library / 'pqc_synthetic_short.py', 'ansible.module_utils'),
                           (coll / 'modules/pqc_synthetic_fqcn.py', 'ansible_collections.security.compliance_pqc_readiness.plugins.module_utils')]:
        module.write_text(f'''from ansible.module_utils.basic import AnsibleModule
from {prefix}.pqc_bounded_execution import run_bounded
import sys
m=AnsibleModule(argument_spec={{}})
r=run_bounded((sys.executable,'-I','-B','-c','print("SYNTHETIC_LOADER_OK")'),timeout_s=2)
m.exit_json(changed=False,reason=r.reason_code,rc=r.rc,clean=r.cleanup_confirmed,output=r.stdout.decode())
''')
    play = tmp_path / 'test.yml'
    play.write_text(f'''- hosts: localhost
  connection: local
  gather_facts: false
  become: false
  vars:
    ansible_python_interpreter: {sys.executable}
  tasks:
    - pqc_synthetic_short:
      register: short_result
    - security.compliance_pqc_readiness.pqc_synthetic_fqcn:
      register: fqcn_result
    - ansible.builtin.assert:
        that:
          - short_result.reason == 'COMMAND_OK'
          - fqcn_result.reason == 'COMMAND_OK'
          - short_result.clean and fqcn_result.clean
          - short_result.rc == 0 and fqcn_result.rc == 0
          - short_result.output.strip() == 'SYNTHETIC_LOADER_OK'
          - fqcn_result.output.strip() == 'SYNTHETIC_LOADER_OK'
''')
    cfg = tmp_path / 'ansible.cfg'; cfg.write_text('[defaults]\nretry_files_enabled = False\n')
    env = dict(os.environ, ANSIBLE_CONFIG=str(cfg), ANSIBLE_INVENTORY_ENABLED='host_list',
               ANSIBLE_COLLECTIONS_PATH=str(tmp_path), ANSIBLE_LIBRARY=str(library),
               ANSIBLE_MODULE_UTILS=str(ROOT / 'plugins/module_utils'),
               ANSIBLE_REMOTE_TEMP=str(tmp_path / 'remote'))
    argv = [str(Path(sys.executable).parent / 'ansible-playbook'), '-i', 'localhost,', str(play)]
    syntax = subprocess.run(argv + ['--syntax-check'], env=env, capture_output=True, timeout=30)
    assert syntax.returncode == 0, syntax.stderr.decode(errors='replace')
    run = subprocess.run(argv, env=env, capture_output=True, timeout=45)
    assert run.returncode == 0, run.stdout.decode(errors='replace') + run.stderr.decode(errors='replace')
    assert b'All assertions passed' in run.stdout


def test_full_synthetic_connection_deadline(fixture):
    # Two sequential handshake stages: each is below 15 s, their sum is not.
    # Use the actual one-session budget and a positive first-stage witness.
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1)
    marker, receipt = trace.parent / 'chain-stage', trace.parent / 'chain-receipt'
    def connect(name):
        if name != names[0]:
            return 'CONNECTED'
        code = f'''import os,time,pathlib
p=pathlib.Path({str(marker)!r});p.write_text("stage1:"+str(os.getpid()))
time.sleep(8);p.write_text("stage2:"+str(os.getpid()));time.sleep(8)
'''
        start = time.monotonic()
        result = helper.run_bounded(cmd(code), timeout_s=batch._SSH_SECONDS)
        elapsed = time.monotonic() - start
        receipt.write_text(json.dumps([result.reason_code, result.cleanup_confirmed, elapsed]))
        assert result.reason_code == 'COMMAND_TIMEOUT' and result.cleanup_confirmed
        return 'CONNECTION_TIMEOUT'
    register(connection=connect)
    rc, out = checked(ctx)
    reason, clean, elapsed = json.loads(receipt.read_text())
    assert reason == 'COMMAND_TIMEOUT' and clean and 13 <= elapsed <= 15.5
    stage, pid = marker.read_text().split(':')
    assert stage == 'stage2' and not alive(int(pid))
    assert rc == 5 and states(out) == ['ERROR', 'COMPLETE']
    assert out['hosts'][0]['reason_code'] == 'CONNECTION_TIMEOUT'
    assert not (trace.parent / (names[0] + '.' + PKG + '.json')).exists() and not trap.exists()


def test_connection_missing_cleanup_stops(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, _ = make(count=3, forks=1)
    monkeypatch.setattr(batch, '_SSH_SECONDS', .5)  # narrow test deadline only
    register(connection=lambda name: time.sleep(5))
    rc, out = checked(ctx)
    assert rc == 6 and out['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED'
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert not list(trace.parent.glob('*.pqc_collect_packages.json')) and not trap.exists()


def test_callback_does_not_prove_worker_exit(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, _ = make(count=3, forks=1)
    register()
    original = batch._make_queue
    def queue():
        q = original()
        send = q.send_task_result
        def crash(result):
            send(result)
            os._exit(12)
        q.send_task_result = crash
        return q
    monkeypatch.setattr(batch, '_make_queue', queue)
    rc, out = checked(ctx)
    assert rc == 6 and out['reason_code'] == 'CONTROLLER_WORKER_FAILED'
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert any(r['state'] == 'COLLECTED' for r in out['hosts'][0]['collectors'])
    assert len(list(trace.parent.glob('*.pqc_collect_packages.json'))) == 1 and not trap.exists()


def test_controller_worker_deadline(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, _ = make(count=2, forks=1)
    register()
    # Narrow trusted constants in this test only, and withhold the native
    # worker result entirely. Full 15/30 s budgets are tested separately.
    monkeypatch.setattr(batch, '_GUARD_SECONDS', 2)
    monkeypatch.setattr(batch, '_SSH_SECONDS', .5)
    monkeypatch.setattr(batch, '_COMMAND_SECONDS', .5)
    monkeypatch.setattr(batch, '_WORKER_GRACE', .5)
    marker = trace.parent / 'hung-worker'
    def hang(*args):
        marker.write_text(str(os.getpid()))
        time.sleep(60)
    monkeypatch.setattr(batch, '_collect', hang)
    start = time.monotonic()
    rc, out = checked(ctx)
    assert time.monotonic() - start < 15
    assert rc == 6 and out['reason_code'] == 'CONTROLLER_TIMEOUT'
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED']
    assert not alive(int(marker.read_text())) and not trap.exists()


def test_remote_30s_deadline_survives_transport_loss(tmp_path):
    # Separate, trusted remote surrogate. Kill only the transport process;
    # the remote worker has no controller heartbeat or timeout dependency.
    marker, receipt = tmp_path / 'remote-pids', tmp_path / 'remote-receipt'
    read_fd, write_fd = os.pipe()
    remote = transport = None
    try:
        code = f'''import importlib.util,sys,time,pathlib,json
s=importlib.util.spec_from_file_location('remote_helper',{str(ROOT / 'plugins/module_utils/pqc_bounded_execution.py')!r})
h=importlib.util.module_from_spec(s);s.loader.exec_module(h)
assert sys.stdin.readline() == 'GO\\n'
start=time.monotonic();r=h.run_bounded({cmd(_tree_code(marker, False))!r})
pathlib.Path({str(receipt)!r}).write_text(json.dumps([r.reason_code,r.rc,r.cleanup_confirmed,time.monotonic()-start,sys.stdin.read()]))
'''
        remote = subprocess.Popen(cmd(code), stdin=read_fd, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        transport = subprocess.Popen(cmd('import sys,time;print("GO",flush=True);time.sleep(60)'),
                                     stdout=write_fd, stderr=subprocess.DEVNULL, start_new_session=True)
    finally:
        os.close(read_fd); os.close(write_fd)
    try:
        wait_file(marker)
        transport.kill()
        assert transport.wait(timeout=5) == -signal.SIGKILL
        assert remote.poll() is None  # remote deadline still active
        assert remote.wait(timeout=35) == 0
        reason, rc, clean, elapsed, eof = json.loads(receipt.read_text())
        assert reason == 'COMMAND_TIMEOUT' and rc == -signal.SIGKILL and clean
        assert 28 <= elapsed <= 30.5 and eof == ''
        pids = list(map(int, marker.read_text().split()))
        assert len(set(pids)) == 3 and all(not alive(p) for p in pids)
    finally:
        for p in (transport, remote):
            if p is not None and p.poll() is None:
                p.terminate()
                p.wait(timeout=5)


# R1 lifecycle regressions: real native scheduler/worker and closed callbacks;
# fault injection is limited to trusted tests and never exposes transport.
def _signal_state():
    return (tuple(signal.getsignal(s) for s in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM)),
            signal.pthread_sigmask(signal.SIG_BLOCK, ()), signal.getitimer(signal.ITIMER_REAL))


def _observe_native_queue(monkeypatch, before=None, after=None):
    original = batch._queue_strategy
    launches = []
    def strategy(tqm):
        native = original(tqm)
        queue = native._queue_task
        def observed(host, task, vals, pc):
            if before:
                before(tqm, host.name)
            slot = native._cur_worker
            try:
                return queue(host, task, vals, pc)
            finally:
                worker = tqm._workers[slot]
                if worker is not None and worker.pid is not None:
                    launches.append((host.name, worker.pid))
                    if after:
                        after(tqm, host.name)
        native._queue_task = observed
        return native
    monkeypatch.setattr(batch, '_queue_strategy', strategy)
    return launches


@pytest.mark.parametrize('mode', ['missing', 'callback', 'connection'])
def test_r1_observed_exit_stops_second_native_fork(fixture, monkeypatch, mode):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=2, flags=selected_flags(PKG, SSL))
    if mode == 'missing':
        register(modes={names[0]: 'missing'})
    else:
        register(connection=(lambda n: 'CONNECTION_FAILED' if n == names[0] else 'CONNECTED')
                 if mode == 'connection' else None)
        original = batch._make_queue
        def queue():
            q = original()
            send = q.send_task_result
            def crash(result):
                send(result)
                os._exit(12)
            q.send_task_result = crash
            return q
        monkeypatch.setattr(batch, '_make_queue', queue)
    gate = trace.parent / 'r1-release-first'
    collect = batch._collect
    def gated_collect(name, flags, registry):
        if name == names[0]:
            wait_file(gate, 5)
        return collect(name, flags, registry)
    monkeypatch.setattr(batch, '_collect', gated_collect)
    observed = []
    def before(tqm, name):
        if name == names[1]:
            gate.write_text('release')
            # Fault becomes observable inside native queuing, after guard and
            # vars; this barrier forces the last pre-fork check to matter.
            worker = tqm._workers[0]
            worker.join(5)
            assert worker.exitcode == 12 and not worker.is_alive()
            observed.append(worker.pid)
    launches = _observe_native_queue(monkeypatch, before=before)
    signals = _signal_state()
    rc, out = checked(ctx)
    reason = 'OUTCOME_UNKNOWN' if mode == 'missing' else 'CONTROLLER_WORKER_FAILED'
    assert rc == 6 and out['reason_code'] == reason
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert len(observed) == 1 and launches == [(names[0], observed[0])]
    assert not alive(observed[0]) and _signal_state() == signals
    row = out['hosts'][0]
    assert row['reason_code'] == reason and row['attempted']
    if mode == 'connection':
        assert all(c['state'] == 'ERROR' and c['reason_code'] == 'OUTCOME_UNKNOWN'
                   and c['rc'] is None and not c['collection_ids']
                   for c in row['collectors'] if c['requested'])
    elif mode == 'callback':
        assert any(c['state'] == 'COLLECTED' for c in row['collectors'])
    assert all(c['state'] == 'NOT_SCANNED' and c['reason_code'] == 'DISABLED'
               for c in row['collectors'] if not c['requested'])
    assert not list(trace.parent.glob(names[1] + '.*.json')) and not trap.exists()


@pytest.mark.parametrize('limit_kind', ['individual', 'exit_grace'])
def test_r1_callback_hang_keeps_earlier_worker_limit(fixture, monkeypatch, limit_kind):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=4, forks=2)
    register(delay=.05)
    root = trace.parent
    marker = root / 'r1-second-start'
    receipt = root / 'r1-first-callback'
    finished = root / 'r1-second-finished'
    original = batch._collect
    def collect(name, flags, registry):
        if name == names[1]:
            marker.write_text(str(os.getpid()))
            time.sleep(6)
            finished.write_text('completed')
        return original(name, flags, registry)
    monkeypatch.setattr(batch, '_collect', collect)
    original_queue = batch._make_queue
    def queue():
        q = original_queue()
        send = q.send_task_result
        def hang(result):
            # Both workers are genuinely started before the first callback.
            if not receipt.exists():
                wait_file(marker, 3)
                send(result)
                receipt.write_text(str(os.getpid()))
                time.sleep(60)
            else:
                send(result)
        q.send_task_result = hang
        return q
    monkeypatch.setattr(batch, '_make_queue', queue)
    # Narrow the trusted test's per-worker absolute deadlines only. The
    # production calculation and native scheduling remain unchanged.
    monkeypatch.setattr(batch, '_WORKER_GRACE', 3 if limit_kind == 'individual' else .5)
    real_track = batch._WorkerWave.track
    limits = {}
    def track(wave, name, worker, task_uuid, end):
        cap = time.monotonic() + (2 if name == names[0] and limit_kind == 'individual' else 12)
        end = min(end, cap)
        limits[name] = (worker.pid, end)
        return real_track(wave, name, worker, task_uuid, end)
    monkeypatch.setattr(batch._WorkerWave, 'track', track)
    started = time.monotonic()
    rc, out = checked(ctx)
    elapsed = time.monotonic() - started
    assert rc == 6 and out['reason_code'] == 'CONTROLLER_TIMEOUT'
    assert states(out) == ['ERROR', 'ERROR', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert receipt.exists() and marker.exists() and not finished.exists()
    assert set(limits) == set(names[:2]) and limits[names[0]][1] <= limits[names[1]][1]
    assert int(receipt.read_text()) == limits[names[0]][0]
    assert int(marker.read_text()) == limits[names[1]][0]
    assert elapsed < 5.5 and all(not alive(pid) for pid, _ in limits.values())
    assert out['hosts'][0]['reason_code'] == 'CONTROLLER_TIMEOUT'
    assert any(c['state'] == 'COLLECTED' for c in out['hosts'][0]['collectors'])
    assert not trap.exists()


@pytest.mark.parametrize('enabled', [False, True])
@pytest.mark.parametrize('fault', ['deadline', 'SIGINT', 'SIGTERM'])
def test_r1_initial_native_projection_is_bounded(fixture, monkeypatch, enabled, fault):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=2)
    if enabled:
        register()
    original = ctx._variables.get_vars
    calls = []
    def get_vars(*args, **kwargs):
        calls.append(kwargs.get('use_cache'))
        if fault != 'deadline':
            os.kill(os.getpid(), getattr(signal, fault))
        time.sleep(2)
        return original(*args, **kwargs)
    monkeypatch.setattr(ctx._variables, 'get_vars', get_vars)
    monkeypatch.setattr(batch, '_GUARD_SECONDS', .15)
    signals = _signal_state()
    started = time.monotonic()
    if fault == 'deadline':
        with pytest.raises(batch.Denied) as error:
            checked(ctx)
        assert error.value.code == 3 and error.value.reason == 'BATCH_GUARD_TIMEOUT'
    else:
        rc, out = checked(ctx)
        assert rc == 7 and out['reason_code'] == 'INTERRUPTED'
        assert states(out) == ['NOT_ATTEMPTED'] * len(names)
        assert all(not h['attempted'] for h in out['hosts'])
    assert calls == [False] and time.monotonic() - started < 1.2
    assert _signal_state() == signals and not trap.exists()
    assert trace.read_text().splitlines().count('["--list"]') == 1
    assert not list(trace.parent.glob('*.pqc_collect_packages.json'))


@pytest.mark.parametrize('fault', ['setup_deadline', 'queue_deadline', 'started_deadline', 'started_cancel'])
def test_r1_native_scheduler_bounds_and_partial_start(fixture, monkeypatch, fault):
    from ansible.executor.task_queue_manager import TaskQueueManager
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=3, forks=2)
    register(delay=.05)
    if fault.startswith('started_'):
        # Keep the actual native worker in flight after the fork receipt.
        def hang(*args):
            time.sleep(60)
        monkeypatch.setattr(batch, '_collect', hang)
    monkeypatch.setattr(batch, '_GUARD_SECONDS', 1.5)
    signals = _signal_state()
    owned = []
    original = TaskQueueManager.__init__
    def initialize(tqm, *args, **kwargs):
        original(tqm, *args, **kwargs)
        owned.append((tqm._final_q, tqm._connection_lockfile))
        if fault == 'setup_deadline':
            time.sleep(5)
    monkeypatch.setattr(TaskQueueManager, '__init__', initialize)
    def before(tqm, name):
        if fault == 'queue_deadline':
            time.sleep(5)
    def after(tqm, name):
        if fault == 'started_cancel':
            os.kill(os.getpid(), signal.SIGTERM)
        elif fault == 'started_deadline':
            time.sleep(5)
    launches = _observe_native_queue(monkeypatch, before, after)
    rc, out = checked(ctx)
    attempted = fault.startswith('started_')
    assert rc == (7 if fault == 'started_cancel' else 6)
    assert out['reason_code'] == ('INTERRUPTED' if fault == 'started_cancel' else 'CONTROLLER_TIMEOUT')
    assert [h['attempted'] for h in out['hosts']] == [attempted, False, False]
    assert states(out)[1:] == ['NOT_ATTEMPTED', 'NOT_ATTEMPTED']
    assert len(launches) == int(attempted) and all(not alive(pid) for _, pid in launches)
    assert len(owned) == 1 and owned[0][0]._reader.closed and owned[0][1].closed
    assert _signal_state() == signals and not trap.exists()


def test_r1_external_timer_is_not_replaced(fixture):
    make, _, _, trap, _ = fixture
    ctx, _ = make(count=1)
    old = signal.getsignal(signal.SIGALRM)
    signal.setitimer(signal.ITIMER_REAL, 20)
    try:
        with pytest.raises(batch.Denied) as error:
            checked(ctx)
        assert error.value.code == 3 and error.value.reason == 'NATIVE_CONTEXT_UNVERIFIED'
        assert signal.getitimer(signal.ITIMER_REAL)[0] > 10
        assert signal.getsignal(signal.SIGALRM) == old and not trap.exists()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


def test_r1_unconfirmed_cleanup_downgrades_connection_callback(fixture, monkeypatch):
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1, flags=selected_flags(PKG, SSL))
    register(connection=lambda name: 'CONNECTION_FAILED' if name == names[0] else 'CONNECTED')
    original = batch._stop_workers
    pids = []
    def uncertain(workers):
        owned = [w.pid for w in workers if w is not None and w.pid is not None]
        assert original(workers)
        if owned and not pids:
            pids.extend(owned)
            # Inject uncertainty only AFTER real cleanup so no leaked child.
            return False
        return True
    monkeypatch.setattr(batch, '_stop_workers', uncertain)
    rc, out = checked(ctx)
    assert rc == 6 and out['reason_code'] == 'CONTROLLER_CLEANUP_UNCONFIRMED'
    assert states(out) == ['ERROR', 'NOT_ATTEMPTED']
    row = out['hosts'][0]
    assert row['reason_code'] == 'CONTROLLER_CLEANUP_UNCONFIRMED' and row['attempted']
    for c in row['collectors']:
        assert (c['state'], c['reason_code'], c['rc'], c['collection_ids']) == (
            ('ERROR', 'OUTCOME_UNKNOWN', None, []) if c['requested'] else
            ('NOT_SCANNED', 'DISABLED', None, []))
    assert len(pids) == 1 and not alive(pids[0]) and not trap.exists()
    assert not list(trace.parent.glob('*.pqc_collect_packages.json'))


@pytest.fixture
def transport_t2c_isolated(monkeypatch):
    # Explicit test isolation only; no product reset API.
    monkeypatch.setattr(batch, '_REMOTE_POISONED', False)
    monkeypatch.setattr(batch, '_REMOTE_LATCH', None)


def _t2c_local_receipt(module, root, label, code, value=None, *, timeout=2., loss=False, no_start=False):
    """Fixed test-only independent supervisor using the unchanged runner.

    This helper is not installed in the product. The target surrogate owns
    its deadline even if the native worker disappears. Only its supervisor's
    actual typed result plus observed group absence can supply a receipt.
    """
    from ansible_collections.security.compliance_pqc_readiness.plugins.module_utils import pqc_bounded_execution as canonical
    op = module._ACTIVE_OPERATION.get()
    assert type(op) is module._TransportOperation and op.host.lease.strict_pending(op.host.name)
    root = Path(root); marker = root / (label + '-child')
    launch = root / (label + '-supervisor.json'); done = root / (label + '-receipt.json')
    child = _tree_code(marker, False) if loss else (
        f'import os,pathlib\npathlib.Path({str(marker)!r}).write_text(str(os.getpid()))\n' + code)
    source = ROOT / 'plugins/module_utils/pqc_bounded_execution.py'
    argv = (str(root / 'fixed-absent-fixture-command'),) if no_start else cmd(child)
    if no_start:
        assert not Path(argv[0]).exists() and not loss
    supervisor = f'''import json,runpy,pathlib,time,os
h=runpy.run_path({str(source)!r})
r=h['run_bounded']({argv!r},timeout_s={timeout!r})
pathlib.Path({str(done)!r}).write_text(json.dumps([r.reason_code,r.rc,r.stdout.hex(),r.stderr.hex(),r.cleanup_confirmed,time.monotonic()]))
'''
    start = time.monotonic()
    proc = subprocess.Popen(cmd(supervisor), stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'})
    launch.write_text(json.dumps(dict(pid=proc.pid, start=start, worker=os.getpid(), kind=op.kind,
                                      deadline=op.end, allowance=op.host.ssh_left)))
    if loss:
        end = min(op.end, time.monotonic()+1.5)
        while not marker.exists() and time.monotonic()<end: time.sleep(.01)
        assert marker.exists() and proc.poll() is None
        os._exit(17)  # no callback or unwind; parent must see pending
    assert proc.wait(timeout=min(timeout+1, op.remaining())) == 0
    assert not module._scope.group_exists(proc.pid)
    reason, rc, out, err, clean, ended = json.loads(done.read_text())
    assert clean is True and ended-start <= timeout+1
    if no_start:
        assert not marker.exists() and (reason, rc, out, err)==('COMMAND_START_FAILED', None, '', '')
    else:
        assert marker.exists() and all(not alive(int(pid)) for pid in marker.read_text().split())
    result = canonical.CommandResult(reason, rc, bytes.fromhex(out), bytes.fromhex(err), clean)
    return module._TransportCompletion(op, not no_start, True, result, value(result) if value else None)


def _t2c_fresh_rejected(make, trace):
    trace.unlink()
    fresh, _ = make(count=2, forks=1)
    for action in (fresh._preflight, lambda: batch.execute_batch(fresh)):
        with pytest.raises(batch.Denied) as exc:
            action()
        assert exc.value.reason == 'REMOTE_CLEANUP_UNCONFIRMED'
        assert not fresh._proofs and not fresh._bound and not fresh._batch_used


@pytest.mark.parametrize('mode', ['normal','direct','connection-failed','connection-timeout','command-failed','command-timeout',
                                  'missing','foreign','invalid','unknown-start','replay','local-exit','loss'])
def test_transport_t2c_v1_native_lifecycle(fixture, monkeypatch, transport_t2c_isolated, mode):
    import ctypes
    from ansible.executor.process.worker import WorkerProcess
    make, register, trace, trap, _ = fixture
    overrides={f'h{i:02d}.example.invalid':{'ansible_ssh_common_args':'-o ProxyJump=none'} for i in range(2)} if mode=='direct' else None
    ctx, names = make(count=2, forks=1,overrides=overrides)
    a,b = names; root=trace.parent; parent=os.getpid()
    register()
    launches = _observe_native_queue(monkeypatch)
    track=batch._WorkerWave.track
    def observed(self,name,worker,task_uuid,end):
        assert isinstance(worker,WorkerProcess) and worker.pid != parent
        return track(self,name,worker,task_uuid,end)
    monkeypatch.setattr(batch._WorkerWave,'track',observed)
    previous=[]
    def connection(name):
        assert os.getpid()!=parent
        op=batch._ACTIVE_OPERATION.get()
        assert op.kind==2 and op.host.name==name and op.host.lease.strict_pending(name)
        assert len(op.host.plan)==(1 if mode=='direct' else 2)
        if name==a and mode=='unknown-start': raise RuntimeError('synthetic unknown start')
        if name==a and mode=='local-exit':
            proc=subprocess.Popen(cmd('pass'),start_new_session=True)
            assert proc.wait(timeout=2)==0 and not batch._scope.group_exists(proc.pid)
            return True  # a local reap does not establish remote cleanup
        receipt=_t2c_local_receipt(batch,root,name+'-connect',
            'raise SystemExit(7)' if name==a and mode=='connection-failed' else
            'import time; time.sleep(10)' if name==a and mode=='connection-timeout' else 'pass',
            timeout=.8 if name==a and mode=='connection-timeout' else 2.,loss=name==a and mode=='loss')
        previous.append(receipt)
        if name==a and mode=='missing': return None
        if name==a and mode=='foreign': return receipt._replace(operation=object())
        if name==a and mode=='invalid': return receipt._replace(result=receipt.result._replace(cleanup_confirmed=False))
        return receipt
    def command(name):
        op=batch._ACTIVE_OPERATION.get()
        assert op.kind==3 and op.begun and op.host.lease.strict_pending(name)
        assert op.end-op.started_at <= 31.01
        if name==a and mode=='replay': return previous[-1]
        return _t2c_local_receipt(batch,root,name+'-command',
            'raise SystemExit(7)' if name==a and mode=='command-failed' else
            'import time; time.sleep(10)' if name==a and mode=='command-timeout' else 'pass',
            lambda r:dict(state='COLLECTED' if r.reason_code=='COMMAND_OK' else 'ERROR',
                reason_code='COLLECTED' if r.reason_code=='COMMAND_OK' else r.reason_code,rc=r.rc,collection_ids=[]),
            timeout=.8 if name==a and mode=='command-timeout' else 2.)
    monkeypatch.setattr(batch,'_restricted_connection',connection)
    monkeypatch.setattr(batch,'_passive_adapters',lambda:{PKG:command})
    libc=ctypes.CDLL(None,use_errno=True); old=ctypes.c_int()
    assert libc.prctl(37,ctypes.byref(old),0,0,0)==0 and libc.prctl(36,1,0,0,0)==0
    try:
        rc,out=checked(ctx)
        if mode=='loss':
            info=json.loads((root/(a+'-connect-supervisor.json')).read_text()); pid=info['pid']
            deadline=info['start']+4
            while alive(pid) and time.monotonic()<deadline:
                try:
                    got,status=os.waitpid(pid,os.WNOHANG)
                    if got:
                        assert os.waitstatus_to_exitcode(status)==0
                        break
                except ChildProcessError: pass
                time.sleep(.01)
            assert not alive(pid) and not batch._scope.group_exists(pid)
            reason,_,_,_,clean,ended=json.loads((root/(a+'-connect-receipt.json')).read_text())
            assert reason=='COMMAND_TIMEOUT' and clean is True and ended<=info['start']+3
            assert all(not alive(int(p)) for p in (root/(a+'-connect-child')).read_text().split())
    finally:
        assert libc.prctl(36,old.value,0,0,0)==0
    ordinary={'normal':(0,['COMPLETE','COMPLETE']), 'direct':(0,['COMPLETE','COMPLETE']),
              'connection-failed':(5,['UNREACHABLE','COMPLETE']), 'connection-timeout':(5,['ERROR','COMPLETE']),
              'command-failed':(5,['ERROR','COMPLETE']), 'command-timeout':(5,['ERROR','COMPLETE'])}
    if mode in ordinary:
        assert (rc,states(out))==ordinary[mode],out
        assert [n for n,_ in launches]==names and not batch._remote_poisoned()
        if mode.startswith('connection-'):
            assert not (root/(a+'-command-supervisor.json')).exists()
            assert out['hosts'][0]['reason_code']==mode.replace('-','_').upper()
        elif mode.startswith('command-'):
            assert next(r for r in out['hosts'][0]['collectors'] if r['collector_id']==PKG)['reason_code']==mode.replace('-','_').upper()
    else:
        assert rc==6 and out['reason_code']=='REMOTE_CLEANUP_UNCONFIRMED',out
        assert states(out)==['ERROR','NOT_ATTEMPTED'] and [n for n,_ in launches]==[a]
        assert batch._remote_poisoned() and batch._REMOTE_LATCH.value==1
        _t2c_fresh_rejected(make,trace)
    assert not (root/(b+'-connect-supervisor.json')).exists() if mode not in ordinary else True
    assert not trap.exists()


@pytest.mark.parametrize('mode', ['bad-value', 'bad-status', 'no-start', 'ordinary', 'normal'])
def test_transport_t2c_fix_v1_connection_receipt(fixture, monkeypatch, transport_t2c_isolated, mode):
    from ansible.executor.process.worker import WorkerProcess
    make, register, trace, trap, _ = fixture
    ctx, names = make(count=2, forks=1)
    a, b = names; root = trace.parent; parent = os.getpid()
    register()
    launches = _observe_native_queue(monkeypatch)
    track = batch._WorkerWave.track
    def tracked(self, name, worker, task_uuid, end):
        assert isinstance(worker, WorkerProcess) and worker.pid != parent
        return track(self, name, worker, task_uuid, end)
    monkeypatch.setattr(batch._WorkerWave, 'track', tracked)
    close = batch._TransportOperation.close
    def observe_close(op):
        if op.kind == 2 and op.host.name == a:
            # Record pending BEFORE publishing poison; the parent may then
            # immediately stop this child, so no post-latch I/O is required.
            (root/'fix-connection-close').write_text(json.dumps([
                os.getpid(), op.completed, op.host.lease.strict_pending(a)]))
        close(op)
    monkeypatch.setattr(batch._TransportOperation, 'close', observe_close)
    def connect(name):
        assert os.getpid() != parent
        r = _t2c_local_receipt(batch, root, name+'-connect',
            'print("x"*20000)' if name == a and mode == 'bad-status' else
            'raise SystemExit(7)' if name == a and mode == 'ordinary' else 'pass',
            no_start=name == a and mode == 'no-start')
        if name == a and mode == 'bad-status':
            assert r.result.reason_code == 'COMMAND_OUTPUT_LIMIT' and r.result.cleanup_confirmed is True
        if name == a and mode == 'bad-value':
            assert r.result.reason_code == 'COMMAND_OK' and r.result.cleanup_confirmed is True
            return r._replace(value={'unexpected': True})
        return r
    def command(name):
        return _t2c_local_receipt(batch, root, name+'-command', 'pass',
            lambda r: dict(state='COLLECTED', reason_code='COLLECTED', rc=r.rc,
                           collection_ids=['c-'+'a'*64] if name == a else ['c-'+'b'*64]))
    monkeypatch.setattr(batch, '_restricted_connection', connect)
    monkeypatch.setattr(batch, '_passive_adapters', lambda: {PKG: command})
    rc, out = checked(ctx)
    observed = json.loads((root/'fix-connection-close').read_text())
    assert observed[0] == launches[0][1] != parent
    if mode.startswith('bad-'):
        assert observed[1:] == [False, True]
        assert rc == 6 and out['reason_code'] == 'REMOTE_CLEANUP_UNCONFIRMED', out
        assert states(out) == ['ERROR', 'NOT_ATTEMPTED'] and [n for n,_ in launches] == [a]
        assert all(c['state'] != 'COLLECTED' and not c['collection_ids'] for h in out['hosts'] for c in h['collectors'])
        assert batch._REMOTE_LATCH.value == 1 and batch._remote_poisoned()
        assert not (root/(b+'-connect-supervisor.json')).exists()
        assert not (root/(a+'-command-supervisor.json')).exists()
        monkeypatch.setattr(batch, '_effective_ssh_proof', lambda *a,**k: pytest.fail('fresh proof started'))
        _t2c_fresh_rejected(make, trace)
        assert len(launches) == 1
    else:
        assert observed[1:] == [True, False]
        assert [n for n,_ in launches] == names and not batch._remote_poisoned()
        if mode == 'normal':
            assert rc == 0 and states(out) == ['COMPLETE']*2
            assert next(c for c in out['hosts'][0]['collectors'] if c['collector_id']==PKG)['collection_ids'] == ['c-'+'a'*64]
        else:
            assert rc == 5 and states(out) == ['UNREACHABLE','COMPLETE']
            assert not (root/(a+'-command-supervisor.json')).exists()
    assert not trap.exists()


@pytest.mark.parametrize('fault', ['remote', 'snapshot', 'unreadable', 'deadline', 'interrupt', 'none'])
def test_transport_t2c_fix_v1_acceptance_rollback(monkeypatch, transport_t2c_isolated, fault):
    from types import SimpleNamespace
    a, b = 'first.example.invalid', 'second.example.invalid'
    flags = selected_flags(PKG)
    ctx = SimpleNamespace(_targets=(a,b), _decisions={n: {'requested_flags': flags} for n in (a,b)})
    monkeypatch.setattr(batch, '_SNAPSHOT_POISONED', False)
    monkeypatch.setattr(batch, '_SNAPSHOT_LATCH', None)
    batch._prepare_snapshot_latch(); batch._prepare_remote_latch()
    injected = []
    class Ledger(batch._Ledger):
        def __setattr__(self, key, value):
            super().__setattr__(key, value)
            # At the actual last provisional assignment, not before normalize.
            if key == 'rows' and b in value and not injected:
                injected.append(True)
                if fault == 'remote': batch._latch_remote_cleanup()
                elif fault == 'snapshot': batch._latch_snapshot_cleanup()
                elif fault == 'unreadable':
                    class Unreadable:
                        @property
                        def value(self):
                            raise OSError('synthetic deny read failure')
                    monkeypatch.setattr(batch, '_REMOTE_LATCH', Unreadable())
                elif fault == 'deadline': self._accept_end = time.monotonic()-1
                elif fault == 'interrupt': self.fail('INTERRUPTED')
    ledger = Ledger(ctx, {PKG: object()})
    def message(n, c):
        task = 'task-'+n; ledger.start(n, task)
        row = batch._host(n, True, [batch._outcome(f, True, 'COLLECTED', 'COLLECTED', 0, ['c-'+c*64])
                                  if flags[f] else batch._outcome(f, False, 'NOT_SCANNED', 'DISABLED')
                                  for f in batch._COLLECTORS])
        return dict(target_id=n, task_uuid=task, row=row)
    ledger.accept(message(a,'a'))
    old_ids, old_rows = ledger.ids, ledger.rows
    incoming = message(b,'b')
    if fault == 'none':
        ledger.accept(incoming)
        assert ledger.ids == {'c-'+'a'*64,'c-'+'b'*64} and set(ledger.rows) == {a,b}
        assert ledger.stop is None
    else:
        reason = dict(remote='REMOTE_CLEANUP_UNCONFIRMED', snapshot='INVALID_NATIVE_RESULT',
                      unreadable='REMOTE_CLEANUP_UNCONFIRMED', deadline='CONTROLLER_TIMEOUT', interrupt='INTERRUPTED')[fault]
        with pytest.raises(batch.Denied) as exc:
            ledger.accept(incoming)
        assert exc.value.reason == reason and ledger.stop == reason
        assert ledger.ids is old_ids and ledger.ids == {'c-'+'a'*64}
        assert ledger.rows is old_rows and set(ledger.rows) == {a}
        assert ledger.finish()[0]['host_state'] == 'COMPLETE' and ledger.finish()[1]['host_state'] == 'ERROR'
    assert injected == [True]


def test_native_transport_legacy_gate_separation(fixture):
    from tools import batch_execution as native_batch, native_transport as nt
    make, *_ = fixture
    ctx, _ = make()
    with pytest.raises(native_batch.Denied):
        native_batch._execute_native_platform(ctx)
    assert native_batch._passive_adapters() == {}
    with pytest.raises(native_batch.Denied) as denied:
        native_batch._restricted_connection('example.invalid')
    assert denied.value.reason == 'LIVE_NOT_AVAILABLE'
    assert nt.STAGE_SECONDS == 76 and nt.CLEANUP_SECONDS == 2 and nt.SSH_SECONDS == 15
    assert batch._SSH_SECONDS == 15 and batch._COMMAND_SECONDS == 30


@pytest.mark.parametrize('fault', ['none', 'foreign-host', 'foreign-task', 'wrong-stage', 'never-started'])
def test_native_transport_result_binding(fault, monkeypatch):
    from tools import batch_execution as native_batch, native_transport as nt
    from ansible.plugins.loader import init_plugin_loader
    from ansible.utils.collection_loader import AnsibleCollectionConfig
    if AnsibleCollectionConfig.collection_finder is None:
        init_plugin_loader()
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False)):
        monkeypatch.setattr(native_batch, key, value)
    slot = nt._ResultSlot('synthetic-run', 'host.example.invalid', 'task-1', 'metadata', family='classic')
    slot.started.value = int(fault != 'never-started')
    slot.packaged.value = 1
    host = 'other.example.invalid' if fault == 'foreign-host' else slot.name
    task = 'task-2' if fault == 'foreign-task' else slot.task_id
    data = dict(changed=False, invocation={'module_args': {'stage': nt.STAGES[1] if fault == 'wrong-stage' else 'metadata'}},
                receipt=dict(format=1, stage='metadata', reason_code='COMMAND_FAILED', rc=7,
                             cleanup_confirmed=True, payload=None, rpm_rc=None))
    slot.send_task_result(host, task, data, task_fields={'action': nt.MODULE})
    if fault == 'none':
        assert slot.read() == data['receipt'] and not native_batch._remote_poisoned()
    else:
        assert slot.length.value == -1
        with pytest.raises(native_batch.Denied):
            slot.read()
        assert native_batch._remote_poisoned() == (fault != 'never-started')


@pytest.mark.parametrize('fault', ['none', 'foreign-host', 'failure', 'diagnostic'])
def test_core_compat_strict_native_wire(fault, monkeypatch):
    # Exercise the actual tagged Ansible wire protocol, not a hand-built
    # callback or a synthetic version string. Classic lacks this strict API.
    from ansible.inventory.host import Host
    from ansible.parsing.dataloader import DataLoader
    from ansible.playbook.task import Task
    import ansible
    api = batch._core_capabilities(native_transport=True)
    if api.family == 'classic':
        with pytest.raises(batch.Denied, match='NATIVE_CONTEXT_UNVERIFIED'):
            batch._core_capabilities(native_transport=False)
        pytest.skip('NOT_TESTED: classic runtime has no strict tagged wire API')
    from ansible.executor.task_result import _RawTaskResult
    assert batch._core_capabilities(native_transport=False) == api
    assert api.version == ansible.__version__
    for key, value in (('_REMOTE_LATCH', None), ('_REMOTE_POISONED', False),
                       ('_SNAPSHOT_LATCH', None), ('_SNAPSHOT_POISONED', False)):
        monkeypatch.setattr(batch, key, value)
    target = 'wire.example.invalid'
    host = Host('foreign.example.invalid' if fault == 'foreign-host' else target)
    task = Task.load({'ansible.builtin.raw': ':', 'no_log': True}, loader=DataLoader())
    row = {'receipt': 'synthetic'}
    result = _RawTaskResult(host, task, {'rc': 0 if fault != 'failure' else 7,
        'stdout': json.dumps(row), 'stderr': 'PRIVATE_DIAGNOSTIC' if fault == 'diagnostic' else ''}, {})
    queue = batch._make_queue(lambda value, name: value == row and name == target)
    try:
        queue.send_task_result(result)
        assert queue._reader.poll(1)
        raw = queue.get()
        assert b'PRIVATE_DIAGNOSTIC' not in raw and len(raw) <= batch._QUEUE_BYTES
        assert json.loads(raw) == {'target_id': host.name, 'task_uuid': task._uuid,
                                   'row': row if fault == 'none' else None}
    finally:
        queue.close()
    assert queue._reader.closed and queue._writer.closed
