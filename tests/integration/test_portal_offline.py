"""M5-09: actual published site, read-only offline check and relocation.

Only anonymous saved fixtures. No Ansible execution, remote host or browser.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

import test_portal_overview as overview
import test_portal_crypto_index as crypto_fixture
import test_run_store_v2_certificate as c1
import test_run_catalog as history_fixture
import test_portal_v3_payload as v3_payload
import test_portal_v3_projections as v3_fixture
import test_run_store_v3_native as native
from tools import check_portal as checker, import_reports, render_portal as portal
from tools import run_catalog as cat, run_store as rs, run_store_v3 as v3


ROOT = Path(__file__).resolve().parents[2]
FLAGS = {1: {}, 2: {}, 3: {'with_history': True}, 4: {'with_crypto_indexes': True},
         5: {'with_portal_v5': True}, 6: {'with_portal_search': True},
         7: {'with_portal_v7': True}}


def snapshot(root, *, inode=True):
    # Test-only traversal of the complete anonymous fixture, never the checker.
    out = {}
    for p in (root, *sorted(root.rglob('*'))):
        s = p.lstat()
        content = (hashlib.sha256(p.read_bytes()).hexdigest() if stat.S_ISREG(s.st_mode)
                   else os.readlink(p) if stat.S_ISLNK(s.st_mode) else None)
        out[str(p.relative_to(root))] = (s.st_mode, content, s.st_size if content is not None else None,
                                        (s.st_ino, s.st_mtime_ns, s.st_ctime_ns) if inode else None)
    return out


def put(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


@contextmanager
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('network or subprocess called by offline product')
    with monkeypatch.context() as m:
        m.setattr(socket, 'socket', forbidden)
        m.setattr(subprocess, 'Popen', forbidden)
        yield m


SENTINEL = 'SYNTHETIC_OFFLINE_SECRET_DO_NOT_DISPLAY'


def legacy(root, parent, rid):
    source = parent / 'legacy-input.json'
    fixture = json.loads((ROOT / 'tests/fixtures/legacy_report.json').read_bytes())['legacy-per-host']
    fixture['system_certificates'][0]['path'] = '/fixture/' + SENTINEL + '.pem'
    fixture['system_certificates'][0]['subject'] = '<img src=x onerror=alert(1)>' + SENTINEL
    fixture['crypto_policy']['fips_output'] = SENTINEL
    fixture['crypto_policy']['local_overrides'] = ['../'+SENTINEL]
    raw = json.dumps(fixture, ensure_ascii=True).encode('ascii')
    put(source, raw)
    assert import_reports.main(['--input', str(source), '--format', 'legacy-per-host',
            '--run-id', rid, '--recorded-at', overview.END, '--origin-ref', 'anonymous-fixture',
            '--report-root', str(root)]) == 0
    assert source.read_bytes() == raw
    with rs.RunStore(root) as s:
        pub = s.open(rid)
    assert pub.manifest['run_kind'] == 'LEGACY_IMPORT'
    assert pub.manifest['source']['input_sha256'] == hashlib.sha256(raw).hexdigest()
    assert all(h['attempt_status'] == 'NOT_APPLICABLE' for h in pub.manifest['hosts'])
    assert all(SENTINEL.encode() not in b for b in pub.artifacts.values())
    return pub


@pytest.fixture(scope='module')
def site(tmp_path_factory):
    parent = tmp_path_factory.mktemp('actual-offline')
    root = parent / 'reports'; root.mkdir(mode=0o700)
    saved = parent / 'saved'; saved.mkdir(mode=0o700)
    pubs = []
    with pytest.MonkeyPatch.context() as mp:
        with offline(mp):
            pubs.append(legacy(root, parent, 'offline-v1'))
            for version in (2, 3, 4):
                rid = 'offline-v' + str(version)
                mp.setattr(overview, 'RID', rid)
                mp.setattr(crypto_fixture, 'RID', rid)
                if version == 3:
                    pub = crypto_fixture.publish_crypto(root)
                else:
                    pub = overview.publish(root, states=('COMPLETE', 'PARTIAL', 'UNREACHABLE'),
                                           native=True, assessed=True, details=True, cff=True)
                pubs.append(pub)
            for version in (5, 6):
                mp.setattr(c1, 'RID', 'offline-v' + str(version))
                if version == 5:
                    # Actual C1 typed metadata via original envelope/normalizer.
                    original = c1.envelope
                    def varied(target, mode='complete', *, large=False):
                        env = original(target, mode, large=large)
                        for value in env['records'][1]['snapshot']['roots'].values():
                            for src in value['sources']:
                                for block in src['blocks']:
                                    c = block['certificate']
                                    c.update(issuer='=1+1', subject='CN=<img src=x onerror=alert(1)>')
                                    c['gaps'] = c1.ca.metadata_gaps(c)
                                    block['reason'] = 'METADATA_GAP' if c['gaps'] else 'OK'
                        return env
                    with mp.context() as local:
                        local.setattr(c1, 'envelope', varied)
                        pubs.append(c1._c2_open(root, ('complete','complete'), assessed=True))
                else:
                    pubs.append(c1._c2_open(root, ('complete', 'partial', 'connection'), assessed=True))
            pubs.append(v3_fixture.publish(root, v3_payload.combined(), mp))
            # An unlinked published core and an actual incomplete run remain
            # diagnostic rows, never new HTML read authorities.
            mp.setattr(overview, 'RID', 'offline-unlinked')
            overview.publish(root, states=('ERROR',), native=True)
            (root / 'offline-incomplete').mkdir(mode=0o700)
            for pub in pubs:
                rid = pub.manifest['run_id']
                shutil.copytree(root/rid, saved/rid)
            cat.build_catalog(root, with_v3=True)
            initial_json = (root / cat.JSON).read_bytes()
            for version, pub in enumerate(pubs, 1):
                rid = pub.manifest['run_id']
                if version == 1:
                    # Original exact V1 helper, not a relabeled V2 page.
                    history_fixture.v1(root, rid, pub)
                else:
                    portal.render_run(root, rid, **FLAGS[version])
            cat.build_catalog(root, with_v3=True)
            cat.check_catalog(root)
    rows = json.loads((root/cat.JSON).read_bytes())['rows']
    assert {r['portal_generation'] for r in rows if r['href']} == {'portal-v'+str(i) for i in FLAGS}
    assert len([r for r in rows if not r['href']]) == 2
    for p in (root/'offline-v1').rglob('*'):
        if p.is_file(): assert SENTINEL.encode() not in p.read_bytes()
    cert_csv = (root/'offline-v5/portal-v5/certificates.csv').read_bytes()
    assert b"'=1+1" in cert_csv
    for p in (root/'offline-v5/portal-v5').glob('*.html'):
        assert b'<img src=x onerror=alert(1)>' not in p.read_bytes()
    for pub in pubs:
        rid = pub.manifest['run_id']
        before = snapshot(saved/rid, inode=False)
        after = snapshot(root/rid, inode=False)
        assert all(after[k] == v for k, v in before.items())
    return root, saved, pubs, initial_json


def test_actual_mixed_versions_readonly(site, monkeypatch, capsys):
    root, _, pubs, _ = site
    before = snapshot(root)
    with offline(monkeypatch):
        with pytest.raises(rs.StoreError, match='CATALOG_V3_OPT_IN_REQUIRED'):
            checker.check_portal(root)
        result = checker.check_portal(root, with_v3=True)
        assert result['status'] == 'PORTAL_CHECKED' and result['checked_runs'] == 7
        assert result['checked_html'] >= 40 and result['checked_links'] > 1000
        assert result['checked_assets'] > 20 and result['unlinked_rows'] == 2
        assert result['coverage_scope'] == 'ACTIVE_PUBLISHED_SITE_ONLY'
        # Actual unchanged active publications remain exact no-ops.
        for version, pub in enumerate(pubs, 1):
            if version > 1:
                portal.render_run(root, pub.manifest['run_id'], **FLAGS[version])
        cat.check_catalog(root)
        assert checker.check_portal(root, with_v3=True) == result
    assert snapshot(root) == before
    assert checker.main(['--report-root', str(root), '--with-v3']) == 0
    out = capsys.readouterr()
    assert json.loads(out.out.splitlines()[-1]) == result and not out.err
    assert SENTINEL not in out.out + out.err


def test_actual_safe_archive_relocation_and_saved_core_rebuild(site, tmp_path, monkeypatch):
    root, saved, pubs, _ = site
    expected = snapshot(root, inode=False)
    result = checker.check_portal(root, with_v3=True)
    # Only synthetic fixture. Preserve the complete reports (including old
    # catalog generations) and validate every archive member before extraction.
    archive = tmp_path/'fixture.tar'
    with tarfile.open(archive, 'w') as tar:
        tar.add(root, arcname='reports')
    moved = tmp_path/'different-location'; moved.mkdir(mode=0o700)
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        assert len(set(names)) == len(names)
        for member in members:
            path = PurePosixPath(member.name)
            assert path.parts[0] == 'reports' and not path.is_absolute() and '..' not in path.parts
            assert member.isdir() or member.isfile()
            assert member.mode == (0o700 if member.isdir() else 0o600)
        def private_filter(member, destination):
            # data_filter intentionally drops directory mode; restore only
            # the already validated 0700/0600 private mode, never owner bits.
            return tarfile.data_filter(member, destination).replace(mode=member.mode)
        tar.extractall(moved, members=members, filter=private_filter)
    copied = moved/'reports'
    assert snapshot(copied, inode=False) == expected
    with offline(monkeypatch):
        before = snapshot(copied)
        assert checker.check_portal(copied, with_v3=True) == result
        assert snapshot(copied) == before
        # Recreate an offline report from one exact saved verified core.
        rebuilt = tmp_path/'rebuilt'; rebuilt.mkdir(mode=0o700)
        rid = pubs[-1].manifest['run_id']
        shutil.copytree(saved/rid, rebuilt/rid)
        core = snapshot(rebuilt/rid, inode=False)
        cat.build_catalog(rebuilt, with_v3=True)
        portal.render_run(rebuilt, rid, with_portal_v7=True)
        cat.build_catalog(rebuilt, with_v3=True)
        cat.check_catalog(rebuilt)
        assert checker.check_portal(rebuilt, with_v3=True)['checked_runs'] == 1
        after = snapshot(rebuilt/rid, inode=False)
        assert all(after[k] == v for k, v in core.items())
        assert after == snapshot(root/rid, inode=False)
    assert snapshot(root, inode=False) == expected


def test_actual_recovery_and_unknown(tmp_path, monkeypatch):
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    items = [v3_fixture.cert_item(0), native.blank(1, 'connection'), native.blank(2, 'connection')]
    with offline(monkeypatch), rs.RunStore(root) as s:
        with native.start(s, items, monkeypatch) as w:
            for x in items[:2]:
                w.dispatch_intent(x[2]['hosts'][0]['host_id'])
            monkeypatch.setattr(v3, '_clock', lambda: native.f.FIN)
            _, row, doc, details, _ = items[0]
            w.record_host(doc, attempted=True, terminal=row, details=details)
        monkeypatch.setattr(v3, '_clock', lambda: native.RECOVER)
        pub = s.recover_v3(native.RID)
        assert {h['attempt_status'] for h in pub.manifest['hosts']} == {'ATTEMPTED','UNKNOWN','NOT_ATTEMPTED'}
        assert pub.assessed is None
        cat.build_catalog(root, with_v3=True)
        portal.render_run(root, native.RID, with_portal_v7=True)
        cat.build_catalog(root, with_v3=True)
        before = snapshot(root)
        assert checker.check_portal(root, with_v3=True)['checked_runs'] == 1
        assert snapshot(root) == before


@pytest.fixture
def small(site, tmp_path):
    # Isolate mutations to a small real publication, retaining coherent
    # original Catalog proof rather than relabeling arbitrary input.
    _, saved, pubs, _ = site
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    rid = pubs[1].manifest['run_id']
    shutil.copytree(saved/rid, root/rid)
    portal.render_run(root, rid)
    cat.build_catalog(root)
    return root, rid


@pytest.mark.parametrize('fault', ['missing','tamper','symlink','hardlink','mode','manifest','half','busy','case'])
def test_actual_unsafe_site(small, tmp_path, fault, monkeypatch):
    root, rid = small
    index = root/rid/'index.html'
    marker = root/rid/'run_manifest.json'
    outside = tmp_path/'outside'; put(outside, b'SYNTHETIC_OUTSIDE_NEVER_READ')
    if fault == 'missing': index.unlink()
    elif fault == 'tamper': put(index, b'<a href="../outside">bad</a>')
    elif fault == 'symlink': index.unlink(); index.symlink_to(outside)
    elif fault == 'hardlink': index.unlink(); os.link(outside, index)
    elif fault == 'mode': index.chmod(0o644)
    elif fault == 'manifest': put(marker, marker.read_bytes()+b' ')
    elif fault == 'half': (root/cat.JSON).unlink()
    elif fault == 'case': put(root/rid/'INDEX.HTML', b'foreign alias')
    original = rs._read
    def read(fd, name, *args, **kwargs):
        assert name != 'outside'
        return original(fd, name, *args, **kwargs)
    monkeypatch.setattr(rs, '_read', read)
    before = snapshot(root)
    with (root/rid/'.writer.lock').open('rb') as lock:
        if fault == 'busy': fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(rs.StoreError) as exc:
            checker.check_portal(root)
        assert str(outside) not in str(exc.value) and 'SYNTHETIC_OUTSIDE' not in str(exc.value)
        if fault == 'busy': assert exc.value.code == 'RUN_BUSY'
    assert snapshot(root) == before


def test_mixed_catalog_pair(site, tmp_path):
    source, _, _, initial = site
    root = tmp_path/'reports'; shutil.copytree(source, root)
    put(root/cat.JSON, initial)
    before = snapshot(root)
    with pytest.raises(rs.StoreError, match='CATALOG_RECOVERY_REQUIRED'):
        checker.check_portal(root, with_v3=True)
    assert snapshot(root) == before


@pytest.mark.parametrize('kind', ['file','content','catalog','lock','run','root'])
def test_active_file_drift(small, monkeypatch, kind):
    root, rid = small
    original = checker._walk_pages
    def drift(*args, **kwargs):
        original(*args, **kwargs)
        if kind in ('run','root'):
            path = root/rid if kind == 'run' else root
            detached = path.with_name(path.name+'-detached')
            path.rename(detached); shutil.copytree(detached, path)
        else:
            path = (root/cat.HTML if kind == 'catalog' else
                    root/rid/'.writer.lock' if kind == 'lock' else root/rid/'portal.css')
            value = path.read_bytes()
            if kind != 'content': path.unlink()
            put(path, value + (b' ' if kind == 'content' else b''))
    monkeypatch.setattr(checker, '_walk_pages', drift)
    with pytest.raises(rs.StoreError) as exc:
        checker.check_portal(root)
    assert exc.value.code in ('ARTIFACT_CHANGED','UNSAFE_FILE','RUN_IDENTITY_CHANGED')


@pytest.mark.parametrize('kind', ['owner','device'])
def test_unsafe_stat_metadata(small, kind):
    root, rid = small
    info = (root/rid/'index.html').stat()
    fields = {k: getattr(info, k) for k in ('st_mode','st_dev','st_uid','st_nlink')}
    fields['st_uid' if kind == 'owner' else 'st_dev'] += 1
    with pytest.raises(rs.StoreError, match='UNSAFE_FILE'):
        rs._check_file_stat(SimpleNamespace(**fields), info.st_dev)


def test_actual_capacity_exact_plus_one(small, monkeypatch):
    root, _ = small
    original = cat._Budget
    budget = original()
    monkeypatch.setattr(cat, '_Budget', lambda: budget)
    before = snapshot(root)
    result = checker.check_portal(root)
    assert budget.used > 0
    monkeypatch.setattr(cat, 'MAX_ADMITTED', budget.used)
    monkeypatch.setattr(cat, '_Budget', original)
    assert checker.check_portal(root) == result
    monkeypatch.setattr(cat, 'MAX_ADMITTED', budget.used-1)
    with pytest.raises(rs.StoreError, match='CATALOG_CAPACITY'):
        checker.check_portal(root)
    assert snapshot(root) == before


@pytest.mark.parametrize('url', ['https://x.invalid/a','//x.invalid/a','file:///tmp/a','javascript:alert(1)',
    'data:text/html,x','/a','C:/a','\\\\host\\share','%2e%2e/a','%252e/a','%2f','a?x','a#',
    'a/../b','../../../../a','a\\b','a&#10;b','a\x00b',''])
def test_parser_unsafe_urls(url):
    with pytest.raises(rs.StoreError):
        checker._Page(('<a href="'+url+'">text</a>').encode(), 'run/portal-v7/hosts.html')


@pytest.mark.parametrize('html', ['<base href="x">','<meta http-equiv="refresh" content="0;url=x">',
    '<a href="x" href="y">x</a>','<a id="x"></a><a id="X"></a>',
    '<a id=""></a>','<a onclick="x" href="x">x</a>','<img src="x">',
    '<script src="x"></script>','<style>@import "x";</style>','<iframe src="x"></iframe>',
    '<form action="x"></form>','<a href="x" srcset="x">x</a>'])
def test_parser_unsafe_html(html):
    with pytest.raises(rs.StoreError): checker._Page(html.encode(), 'index.html')


def test_parser_valid_text_and_fragments():
    targets = []
    page = checker._Page(b'<a id="here" href="#here">https://fixture.invalid</a>'
        b'<a name="old" href="../../index.html">&lt;script&gt;</a>', 'run/portal-v7/hosts.html',
        on_link=lambda *a: targets.append(a))
    assert page.ids == {'here','old'} and targets == [('a','run/portal-v7/hosts.html','here'),
                                                       ('a','index.html','')]


def test_empty_and_cli(tmp_path, capsys):
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    cat.build_catalog(root)
    before = snapshot(root)
    assert checker.check_portal(root)['checked_runs'] == 0
    with pytest.raises(rs.StoreError, match='INVALID_V3_FLAG'): checker.check_portal(root, with_v3=1)
    with pytest.raises(SystemExit) as exc: checker.main(['--bad-secret=DO_NOT_ECHO'])
    assert exc.value.code == 2 and capsys.readouterr().err == 'INVALID_ARGUMENTS\n'
    assert checker.main(['--report-root','/nonexistent-secret-fixture']) == 1
    assert 'nonexistent-secret' not in capsys.readouterr().err
    assert snapshot(root) == before


@pytest.mark.parametrize('href,code', [
    ('absent.html','PORTAL_TARGET_INVALID'), ('other.html#missing','PORTAL_ANCHOR_MISSING'),
    ('data.json#anchor','PORTAL_ANCHOR_MISSING'), ('Other.html','PORTAL_TARGET_INVALID'),
    ('../foreign/index.html','PORTAL_TARGET_INVALID')])
def test_closed_graph_negative(tmp_path, href, code):
    # Private graph unit negative only. Public positive admission always uses
    # real Store/renderer proof. This reaches link/anchor checks that ordinary
    # output tampering must fail before parsing.
    root = tmp_path/'run'; root.mkdir(mode=0o700)
    caps = {'index.html':4096,'other.html':4096,'data.json':4096,'portal.css':portal._MAX_CSS}
    put(root/'index.html', ('<a href="'+href+'">bad</a><a href="other.html">other</a>').encode())
    put(root/'other.html', b'<a href="index.html" id="anchor">return</a>')
    put(root/'data.json', b'{}')
    put(root/'portal.css', portal._render_css())
    with rs.RunStore(root) as s:
        sig = checker._capture(s._fd,s._device,caps)
        before = snapshot(root)
        with pytest.raises(rs.StoreError, match='^'+code+'$'):
            checker._walk_pages(s._fd,s._device,'run','portal-v2',caps,sig,set(),
                                dict(checked_runs=0,checked_assets=0,checked_html=0,checked_links=0))
        assert snapshot(root) == before


@contextmanager
def _forbid_catalog_generation_open(monkeypatch, *names):
    # The verifier uses dirfd-relative os.open. Enumeration may see a foreign
    # name, but no open (including a no-follow open) may be attempted on it.
    original = os.open
    def checked_open(path, *args, **kwargs):
        assert not set(Path(os.fsdecode(path)).parts).intersection(names), 'foreign generation open'
        return original(path, *args, **kwargs)
    with offline(monkeypatch) as mp:
        mp.setattr(os, 'open', checked_open)
        yield


def _catalog_case_site(tmp_path):
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    cat.build_catalog(root)
    generation = cat.check_catalog(root)
    assert len(generation) == 64 and generation == generation.lower()
    assert generation != generation.upper()
    parent = root/cat.GENERATIONS
    active = parent/generation
    assert active.is_dir()
    return root, parent, active


def test_catalog_generation_case_alias_valid_inactive(tmp_path, monkeypatch):
    root, parent, first = _catalog_case_site(tmp_path)
    before = snapshot(root)
    with offline(monkeypatch):
        assert checker.check_portal(root)['checked_runs'] == 0
    assert snapshot(root) == before
    # Actual different catalog publication, leaving the first immutable
    # generation present but no longer active. Neither is fabricated.
    (root/'offline-incomplete').mkdir(mode=0o700)
    cat.build_catalog(root)
    generation = cat.check_catalog(root)
    assert first.name.casefold() != generation.casefold()
    assert (parent/generation).is_dir() and first.is_dir()
    before = snapshot(root)
    with _forbid_catalog_generation_open(monkeypatch, first.name):
        result = checker.check_portal(root)
    assert result['status'] == 'PORTAL_CHECKED' and result['checked_runs'] == 0
    assert result['unlinked_rows'] == 1
    assert snapshot(root) == before


@pytest.mark.parametrize('kind', ['directory', 'file', 'symlink'])
def test_catalog_generation_case_alias_rejected(tmp_path, monkeypatch, kind):
    root, parent, active = _catalog_case_site(tmp_path)
    alias = parent/active.name.upper()
    if kind == 'directory':
        alias.mkdir(mode=0o700)
        put(alias/'foreign.json', b'SYNTHETIC_ALIAS_NEVER_READ')
    elif kind == 'file':
        put(alias, b'SYNTHETIC_ALIAS_NEVER_READ')
    else:
        alias.symlink_to(active, target_is_directory=True)
    assert alias.lstat().st_ino != active.lstat().st_ino
    # Stable slots and selected immutable snapshot are still coherent.
    assert cat.check_catalog(root) == active.name
    before = snapshot(root)
    with _forbid_catalog_generation_open(monkeypatch, alias.name):
        try:
            result = checker.check_portal(root)
        except rs.StoreError as exc:
            code = exc.code
        else:
            code = result['status']
    assert snapshot(root) == before
    assert code == 'PORTAL_PATH_COLLISION'


@pytest.mark.parametrize('fault', ['alias', 'parent_replaced'])
def test_catalog_generation_case_alias_late(tmp_path, monkeypatch, fault):
    root, parent, active = _catalog_case_site(tmp_path)
    alias = parent/active.name.upper()
    first_pass = []
    injected = []
    original_case = checker._case_names
    original_page = checker._Page
    identity = (parent.stat().st_dev, parent.stat().st_ino)

    def case_names(fd, expected, limit):
        original_case(fd, expected, limit)
        if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == identity:
            assert expected == {active.name} and limit == rs.MAX_ROOT_ENTRIES
            first_pass.append(True)

    def page(*args, **kwargs):
        result = original_page(*args, **kwargs)
        if not injected:
            assert first_pass == [True], 'injection must follow the initial generation check'
            if fault == 'alias':
                alias.mkdir(mode=0o700)
                put(alias/'foreign.json', b'SYNTHETIC_LATE_ALIAS_NEVER_READ')
            else:
                detached = parent.with_name('detached-generations')
                parent.rename(detached)
                shutil.copytree(detached, parent)
                assert (parent.stat().st_dev, parent.stat().st_ino) != identity
            # Only the test modifies the fixture. Compare with its post-fault
            # state, not the clean tree, to detect any checker mutation.
            injected.append(snapshot(root))
        return result

    # Copying the synthetic fixture uses os.open internally on some Python
    # versions; only the foreign alias name itself is forbidden.
    with _forbid_catalog_generation_open(monkeypatch, alias.name):
        monkeypatch.setattr(checker, '_case_names', case_names)
        monkeypatch.setattr(checker, '_Page', page)
        with pytest.raises(rs.StoreError) as exc:
            checker.check_portal(root)
    assert len(injected) == 1 and first_pass == [True]
    assert exc.value.code == ('PORTAL_PATH_COLLISION' if fault == 'alias' else 'ARTIFACT_CHANGED')
    assert snapshot(root) == injected[0]


def test_store_path_c1_legacy_import_subprocess(tmp_path, monkeypatch, capsys):
    env = 'PQC_STORE_TRUSTED_ANCESTORS'; root = tmp_path/'reports'; root.mkdir(mode=0o700)
    tmp_path.chmod(0o775); s = tmp_path.stat()
    policy = [dict(path=str(tmp_path), uid=s.st_uid, gid=s.st_gid)]
    monkeypatch.setenv(env, json.dumps(policy))
    with offline(monkeypatch):
        pub = legacy(root, tmp_path, 'c1-legacy')
        portal.render_run(root, 'c1-legacy')
        cat.build_catalog(root, with_v3=True)
        with rs.RunStore(root) as store: assert store.open('c1-legacy') == pub
    before = snapshot(root)
    # A real offline CLI subprocess inherits the trusted Controller env. It
    # cannot open the store without it. Kernel offline guard is inherited.
    import jsonschema
    cmd = [sys.executable, '-B', '-m', 'tools.check_portal', '--report-root', str(root), '--with-v3']
    child_env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        (str(ROOT), str(Path(jsonschema.__file__).resolve().parents[1]))))
    good = subprocess.run(cmd, cwd=tmp_path, env=child_env, capture_output=True, timeout=30)
    assert good.returncode == 0, (good.stdout, good.stderr)
    strict = dict(child_env); strict.pop(env)
    bad = subprocess.run(cmd, cwd=tmp_path, env=strict, capture_output=True, timeout=30)
    assert bad.returncode != 0 and b'UNSAFE_ANCESTOR' in bad.stderr+bad.stdout
    wrong = dict(child_env); wrong[env] = json.dumps([policy[0] | {'gid':s.st_gid ^ 1}])
    rejected = subprocess.run(cmd, cwd=tmp_path, env=wrong, capture_output=True, timeout=30)
    assert rejected.returncode != 0 and b'UNSAFE_ANCESTOR' in rejected.stderr+rejected.stdout
    assert all(str(tmp_path).encode() not in p.stdout+p.stderr for p in (good,bad,rejected))
    capsys.readouterr()
    monkeypatch.setenv(env, wrong[env])
    source = tmp_path/'legacy-input.json'; source_before = source.read_bytes()
    with offline(monkeypatch):
        assert import_reports.main(['--input', str(source), '--format', 'legacy-per-host',
            '--run-id', 'c1-refused', '--recorded-at', overview.END, '--origin-ref',
            'anonymous-fixture', '--report-root', str(root)]) == 3
    assert json.loads(capsys.readouterr().err) == {'reason_code': 'UNSAFE_ANCESTOR'}
    assert source.read_bytes() == source_before and snapshot(root) == before
    now = tmp_path.stat(); assert (now.st_uid,now.st_gid,now.st_mode) == (s.st_uid,s.st_gid,s.st_mode)


def test_store_path_c1_v3_recovery(tmp_path, monkeypatch):
    tmp_path.chmod(0o775); s = tmp_path.stat()
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([
        dict(path=str(tmp_path),uid=s.st_uid,gid=s.st_gid)]))
    # Original real unprepared recovery and UNKNOWN/NOT_ATTEMPTED oracle.
    test_actual_recovery_and_unknown(tmp_path, monkeypatch)
    root = tmp_path/'reports'; before = snapshot(root)
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', '[]')
    with offline(monkeypatch):
        for call in (lambda: rs.RunStore(root), lambda: cat.build_catalog(root,with_v3=True),
                     lambda: portal.render_run(root,native.RID,with_portal_v7=True),
                     lambda: checker.check_portal(root,with_v3=True)):
            with pytest.raises(rs.StoreError,match='^UNSAFE_ANCESTOR$'): call()
    assert snapshot(root) == before


@pytest.mark.parametrize('operation', ['pinned', 'store-identity', 'portal-identity'])
def test_store_path_c1_retains_root_identity(tmp_path, monkeypatch, operation):
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    tmp_path.chmod(0o775); s = tmp_path.stat()
    monkeypatch.setenv('PQC_STORE_TRUSTED_ANCESTORS', json.dumps([
        dict(path=str(tmp_path),uid=s.st_uid,gid=s.st_gid)]))
    with offline(monkeypatch):
        if operation == 'pinned': native.test_c4a_pinned_root_not_reopened(root, monkeypatch)
        elif operation == 'store-identity': native.test_c4a_identity_after_lock(root, monkeypatch, 'open', 'root')
        else: history_fixture.test_history_v3_identity_drift_before_output(root, monkeypatch, 'root')


def test_store_path_c2_legacy_acl_consumer(tmp_path, monkeypatch, capsys):
    import struct
    env = 'PQC_STORE_TRUSTED_ANCESTORS'
    root = tmp_path/'reports'; root.mkdir(mode=0o700)
    writer = 42420
    acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *row) for row in (
        (1,7,0xffffffff),(2,7,writer),(4,5,0xffffffff),(16,7,0xffffffff),(32,5,0xffffffff)))
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.setxattr(fd, 'system.posix_acl_access', acl)
        assert os.getxattr(fd, 'system.posix_acl_access') == acl
    finally: os.close(fd)
    s = tmp_path.stat(); assert s.st_uid == os.geteuid() != 0
    policy = dict(path=str(tmp_path),uid=s.st_uid,gid=s.st_gid,acl_writers=dict(uids=[writer],gids=[]))
    monkeypatch.setenv(env, json.dumps([policy]))
    with offline(monkeypatch):
        pub = legacy(root, tmp_path, 'c2-legacy')
        portal.render_run(root, 'c2-legacy')
        cat.build_catalog(root, with_v3=True)
        with rs.RunStore(root) as store: assert store.open('c2-legacy') == pub
        result = checker.check_portal(root,with_v3=True)
        assert result['checked_runs'] == 1 and result['checked_links'] > 0
    before = snapshot(root)
    # Actual offline child inherits the approved policy and syscall guard.
    import jsonschema
    cmd = [sys.executable, '-B', '-m', 'tools.check_portal', '--report-root', str(root), '--with-v3']
    child_env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        (str(ROOT), str(Path(jsonschema.__file__).resolve().parents[1]))))
    good = subprocess.run(cmd, cwd=tmp_path, env=child_env, capture_output=True, timeout=30)
    assert good.returncode == 0, (good.stdout, good.stderr)
    wrong = policy | {'acl_writers': {'uids': [], 'gids': [writer]}}
    denied = subprocess.run(cmd, cwd=tmp_path, env=child_env | {env:json.dumps([wrong])},
                            capture_output=True, timeout=30)
    assert denied.returncode != 0 and b'UNSAFE_ANCESTOR' in denied.stdout+denied.stderr
    assert str(tmp_path).encode() not in good.stdout+good.stderr+denied.stdout+denied.stderr
    monkeypatch.setenv(env, json.dumps([wrong])); capsys.readouterr()
    source = tmp_path/'legacy-input.json'; source_before = source.read_bytes()
    with offline(monkeypatch):
        assert import_reports.main(['--input', str(source), '--format', 'legacy-per-host',
            '--run-id', 'c2-refused', '--recorded-at', overview.END, '--origin-ref',
            'anonymous-fixture', '--report-root', str(root)]) == 3
        for call in (lambda: rs.RunStore(root), lambda: cat.build_catalog(root,with_v3=True),
                     lambda: portal.render_run(root,'c2-legacy'), lambda: checker.check_portal(root,with_v3=True)):
            with pytest.raises(rs.StoreError,match='^UNSAFE_ANCESTOR$'): call()
    assert json.loads(capsys.readouterr().err) == {'reason_code': 'UNSAFE_ANCESTOR'}
    assert source.read_bytes() == source_before and snapshot(root) == before
    now = tmp_path.stat(); assert (now.st_uid,now.st_gid,now.st_mode,now.st_ino) == (s.st_uid,s.st_gid,s.st_mode,s.st_ino)
    assert os.getxattr(tmp_path, 'system.posix_acl_access') == acl
