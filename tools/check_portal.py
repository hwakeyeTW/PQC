"""Read-only integrity check of the currently published offline Portal.

Trust the installed renderer and the actual Store/catalog verifiers, not a
report's URLs, receipt declarations or arbitrary HTML/JavaScript.  No browser
is launched.  Historical generations outside the active site are not checked.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
from html.parser import HTMLParser
import hashlib
import json
import os
import re
import sys

from tools import render_portal as portal, run_catalog as cat, run_store as rs
from tools import run_store_v3 as v3

# Closed vocabulary of the installed Portal templates.  Text and data-* values
# are not URLs.  Executable content is admitted only through exact renderer
# binding, and only in the existing inline script/style slots.
_TAGS = frozenset('a body br button code dd div dl dt fieldset footer h1 h2 h3 head '
                  'header html input label legend li link main meta nav noscript '
                  'option p script section select small span strong style table '
                  'tbody td th thead title tr ul'.split())
_ATTRS = frozenset('aria-current aria-label aria-labelledby aria-live autocomplete '
                   'charset class content hidden href id lang name rel role scope '
                   'type value'.split())
_TOKEN = re.compile(r'[A-Za-z0-9_.-]+\Z')
# Fixed, audited inline blocks and common stylesheet of the current renderer.
# A future executable/style change requires an explicit checker update. Hashes
# establish equality to these known bytes, not general JS/CSS safety.
_INLINE_SHA = {
    'style': '177333b4ed76fc37a51d1e823330a317393d29d44dfd295af895cb001beeb0ad',
    'script': '1ff8a01513e962b46e0e1daca8d1ea43a7f604ebde6bcfa2f4204b1945a87771',
}
_CSS_SHA = 'f4d7737a3f86617d69542b477a2e4b3775ad113e75d34677a2dc01eb9e24089f'
_GENERATIONS = {f'portal-v{i}': i for i in range(1, 8)}


def _require(ok, code='PORTAL_LINK_INVALID'):
    rs.require(ok, code)


def _target(page, url):
    # Reject percent entirely: all current fixed slots/anchors use the ASCII
    # grammar.  No browser-specific percent decoding or query interpretation.
    _require(type(url) is str and bool(url) and not any(c in url for c in '\\:%?')
             and all(33 <= ord(c) <= 126 for c in url), 'PORTAL_URL_UNSAFE')
    path, mark, anchor = url.partition('#')
    _require(not path.startswith('/') and (not mark or _TOKEN.fullmatch(anchor)),
             'PORTAL_URL_UNSAFE')
    if not path:
        _require(bool(mark), 'PORTAL_URL_UNSAFE')
        return page, anchor
    parts = page.split('/')[:-1]
    descending = True
    for part in path.split('/'):
        _require(_TOKEN.fullmatch(part) is not None, 'PORTAL_URL_UNSAFE')
        if part == '..':
            _require(descending and bool(parts), 'PORTAL_PATH_ESCAPE')
            parts.pop()
        else:
            _require(part != '.', 'PORTAL_URL_UNSAFE')
            descending = False
            parts.append(part)
    _require(bool(parts), 'PORTAL_URL_UNSAFE')
    return '/'.join(parts), anchor


class _Page(HTMLParser):
    def __init__(self, raw, page, *, on_link=None, anchors=True):
        super().__init__(convert_charrefs=True)
        self.page = page
        self.ids = set()
        self.folded = set()
        self.anchors = anchors
        self.on_link = on_link
        self.script = self.style = 0
        self.links = 0
        self.inline = None
        try:
            self.feed(raw.decode('utf-8', errors='strict'))
            self.close()
            _require(self.inline is None, 'PORTAL_HTML_UNSAFE')
        except (UnicodeError, AssertionError):
            raise rs.StoreError('PORTAL_HTML_INVALID') from None

    def handle_starttag(self, tag, attrs):
        _require(tag in _TAGS, 'PORTAL_HTML_UNSAFE')
        a = dict(attrs)
        _require(len(a) == len(attrs), 'PORTAL_HTML_UNSAFE')
        # The installed certificate/service templates have one fixed empty
        # table cell spanning three columns (including old Legacy pages).
        # This is not a general attribute/URL exception.
        span = (tag == 'td' and a.get('colspan') == '3' and
                self.page.split('/')[-1] in ('certificates.html', 'services.html') and
                self.page.split('/')[-2:-1] in (['portal-v5'], ['portal-v6'], ['portal-v7']))
        _require(all(k in _ATTRS or re.fullmatch(r'data-[a-z][a-z0-9-]*', k)
                     or (k == 'colspan' and span) for k in a), 'PORTAL_HTML_UNSAFE')
        if tag == 'meta':
            _require(a == {'charset': 'utf-8'} or
                     a == {'name': 'viewport', 'content': 'width=device-width, initial-scale=1'},
                     'PORTAL_HTML_UNSAFE')
        if tag in ('script', 'style'):
            # _Page is called on exact renderer-verified bytes, never an
            # arbitrary HTML security scanner or an executable-content oracle.
            _require(not a and self.inline is None, 'PORTAL_HTML_UNSAFE')
            self.inline = tag, hashlib.sha256()
            if tag == 'script':
                self.script += 1
                _require(self.script == 1 and self.page.split('/')[-2:] in
                         (['portal-v6', 'search.html'], ['portal-v7', 'search.html']),
                         'PORTAL_HTML_UNSAFE')
            else:
                self.style += 1
                _require(self.style == 1 and self.page == 'index.html', 'PORTAL_HTML_UNSAFE')
        if 'name' in a and tag != 'meta':
            _require(tag == 'a', 'PORTAL_HTML_UNSAFE')
        for key in ('id', 'name'):
            if key not in a or (key == 'name' and tag != 'a'):
                continue
            value = a[key]
            _require(type(value) is str and _TOKEN.fullmatch(value), 'PORTAL_ANCHOR_INVALID')
            if self.anchors:
                _require(value.casefold() not in self.folded, 'PORTAL_ANCHOR_COLLISION')
                self.ids.add(value)
                self.folded.add(value.casefold())
        if tag == 'link':
            _require(a.get('rel') == 'stylesheet' and 'href' in a, 'PORTAL_HTML_UNSAFE')
        if 'href' in a:
            _require(tag in ('a', 'link'), 'PORTAL_HTML_UNSAFE')
            dest, anchor = _target(self.page, a['href'])
            self.links += 1
            if self.on_link is not None:
                self.on_link(tag, dest, anchor)

    def handle_startendtag(self, tag, attrs):
        _require(tag not in ('script', 'style'), 'PORTAL_HTML_UNSAFE')
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self.inline is not None:
            self.inline[1].update(data.encode('utf-8'))

    def handle_endtag(self, tag):
        _require(tag in _TAGS, 'PORTAL_HTML_UNSAFE')
        if tag in _INLINE_SHA:
            _require(self.inline is not None and self.inline[0] == tag and
                     self.inline[1].hexdigest() == _INLINE_SHA[tag], 'PORTAL_INLINE_UNSAFE')
            self.inline = None

    def handle_decl(self, decl):
        _require(decl.lower() == 'doctype html', 'PORTAL_HTML_UNSAFE')

    def unknown_decl(self, data):
        raise rs.StoreError('PORTAL_HTML_UNSAFE')

    def handle_pi(self, data):
        raise rs.StoreError('PORTAL_HTML_UNSAFE')


def _sig(fd, path, device):
    # Capture directory identity along the complete fixed-slot chain, never
    # via a path extracted from a link.  _open_dir/_signature reject symlinks,
    # unsafe owner/mode, foreign devices and hardlinked files before reads.
    parts = path.split('/')
    parent = os.dup(fd)
    chain = []
    try:
        for part in parts[:-1]:
            nxt = rs._open_dir(parent, part, device)
            os.close(parent)
            parent = nxt
            s = rs._check_dir(parent, device)
            chain.append((s.st_dev, s.st_ino, s.st_mode, s.st_uid))
        return tuple(chain), cat._signature(parent, parts[-1], device)
    finally:
        os.close(parent)


def _read_fixed(fd, device, path, limit, sig):
    _require(_sig(fd, path, device) == sig, 'ARTIFACT_CHANGED')
    parts = path.split('/')
    with rs._directory(fd, parts[:-1], device) as parent:
        _require(cat._signature(parent, parts[-1], device) == sig[1], 'ARTIFACT_CHANGED')
        raw = rs._read(parent, parts[-1], device, limit, sig[1][5])
    _require(_sig(fd, path, device) == sig, 'ARTIFACT_CHANGED')
    return raw


def _layout(ids, generation):
    version = _GENERATIONS[generation]
    caps = {'index.html': portal._MAX_HTML, 'portal.css': portal._MAX_CSS}
    if version == 1:
        return caps
    if version >= 5:
        # _v6_layout delegates to the same V5 ID layout plus search slot;
        # use the installed V7 layout only for V3's 10-host contract.
        if version == 7:
            inner = portal._v7_layout(ids)[0]
        else:
            inner = portal._v5_layout_ids(ids)[0]
            if version == 6:
                from tools import portal_generation_c as assembler
                inner['search.html'] = min(portal._MAX_HTML, assembler._MAX_HTML)
        caps = {n: inner[n] for n in ('index.html', 'portal.css')}
        caps.update({generation + '/' + n: c for n, c in inner.items() if n not in caps})
        return caps
    names = {'hosts.html', *(h + '.html' for h in ids), portal._RECEIPT}
    if version == 4:
        names.update((*portal._CRYPTO_PAGES, portal._CRYPTO_JSON))
    caps.update({generation + '/' + n: portal._page_cap(n) for n in names})
    return caps


def _core_layout(header, entries=None):
    if entries is None:  # only after actual V3 bound replay
        native = v3._native_pair(header)
        return {'/'.join(v3._slot(r['kind'], r['host_id'], r['slot'], native=native)[0]):
                v3._slot(r['kind'], r['host_id'], r['slot'], native=native)[1] for r in header['artifacts']}
    return {'/'.join(cat._core_slot(key, header['run_kind'],
                                  producer_v2=rs._is_producer_v2(header))[0]):
            cat._core_slot(key, header['run_kind'], producer_v2=rs._is_producer_v2(header))[1]
            for key in entries}


def _case_names(fd, expected, limit):
    # Bounded directory metadata only. Detect a physical case alias of an
    # admitted name (important when the site is moved to a casefolding FS).
    # Do not follow or read foreign entries or inactive generation contents.
    names = {n.casefold(): n for n in expected}
    _require(len(names) == len(expected), 'PORTAL_PATH_COLLISION')
    for actual in rs._entries(fd, limit):
        if actual.casefold() in names:
            _require(names[actual.casefold()] == actual, 'PORTAL_PATH_COLLISION')


def _capture(fd, device, caps):
    _case_names(fd, {p.split('/')[0] for p in caps}, rs.MAX_SLOTS)
    result = {}
    for path, cap in caps.items():
        sig = _sig(fd, path, device)
        cat._capacity_if(sig[1][5] > cap)
        result[path] = sig
    return result


def _c1_checkpoint_signatures(fd, device, ids):
    # C1 Store.open replays these exact checkpoints. Capture their metadata,
    # including directory identity, without another content read or admission
    # charge; no stage or unrelated temporary-file contents are opened.
    allowed = {h + '.json' for h in ids}
    with rs._directory(fd, ('checkpoints',), device) as d:
        st = rs._check_dir(d, device)
        result = {'directory': (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)}
        _case_names(d, allowed, 3000)
        for name in rs._entries(d, 3000):
            if name in allowed:
                sig = cat._signature(d, name, device)
                _require(sig[5] <= rs.MAX_CHECKPOINT, 'ARTIFACT_SIZE')
                result[name] = sig
        cat._same_entry(fd, 'checkpoints', d)
    return result


def _walk_pages(fd, device, rid, generation, caps, signatures, history_ids, totals):
    # Parse every fixed HTML page, not only reachable pages. Keep only one
    # run's anchor index; a second pass streams links without a site-wide graph.
    prefix = rid + '/'
    pages = {}
    names = {prefix + path for path in caps if not path.endswith('/' + portal._RECEIPT)}
    _require(len({n.casefold() for n in names}) == len(names), 'PORTAL_PATH_COLLISION')
    _require(rs._digest(_read_fixed(fd, device, 'portal.css', caps['portal.css'],
                                   signatures['portal.css'])) == _CSS_SHA, 'PORTAL_STYLE_UNSAFE')
    for path in sorted(caps):
        if path.endswith('.html'):
            name = prefix + path
            p = _Page(_read_fixed(fd, device, path, caps[path], signatures[path]), name)
            pages[name] = p.ids
    for name, ids in pages.items():
        path = name[len(prefix):]
        nav = set()
        def link(tag, dest, anchor):
            _require(dest in names or dest == 'index.html', 'PORTAL_TARGET_INVALID')
            if tag == 'link':
                _require(dest == prefix + 'portal.css' and not anchor, 'PORTAL_TARGET_INVALID')
            else:
                _require(not dest.endswith('.css'), 'PORTAL_TARGET_INVALID')
            if anchor:
                _require(anchor in (history_ids if dest == 'index.html' else pages.get(dest, ())),
                         'PORTAL_ANCHOR_MISSING')
            if dest == 'index.html' or dest in pages:
                nav.add(dest)
        p = _Page(_read_fixed(fd, device, path, caps[path], signatures[path]), name,
                  anchors=False, on_link=link)
        _require(generation in ('portal-v1', 'portal-v2') or 'index.html' in nav,
                 'PORTAL_NAVIGATION_MISSING')
        if path != 'index.html':
            _require(prefix + 'index.html' in nav, 'PORTAL_NAVIGATION_MISSING')
        else:
            _require((pages.keys() - {name}) <= nav, 'PORTAL_NAVIGATION_MISSING')
        totals['checked_html'] += 1
        totals['checked_links'] += p.links
    totals['checked_assets'] += len(names) - len(pages)
    totals['checked_runs'] += 1


@contextmanager
def _lease(store, rid, version):
    if version == 7:
        with store._locked_v3_run(rid, shared=True) as (fd, lock, recheck):
            yield fd, lock, recheck
    else:
        with store._locked_run(rid, shared=True) as (fd, lock):
            def recheck():
                store._check()
                rs._check_dir(fd, store._device)
                rs._stat_file(lock, store._device)
                cat._same_entry(store._fd, rid, fd)
                cat._same_entry(fd, '.writer.lock', lock)
            recheck()
            yield fd, lock, recheck
            recheck()


def _check_run(store, row, budget, catalog_check, history_ids, totals, *, with_v3):
    rid, generation = row['run_id'], row['portal_generation']
    version = _GENERATIONS[generation]
    device = store._device
    with _lease(store, rid, version) as (fd, lock, lease_check):
        def check():
            catalog_check()
            lease_check()
        check()
        if version == 7:
            # Same actual verifier/admission and active V7 proof as Catalog,
            # keep the binding alive across HTML reads and final recheck.
            pub, binding = v3._read_bound(store, rid, fd, lock, check, admission=budget.add)
            marker = binding.raw['run_manifest.json']
            state, active = cat._v7_status(store, fd, lock, pub, binding, check)
            _require(cat._row(pub, marker, state, active) == row, 'PORTAL_ROW_CHANGED')
            caps = _layout(pub.manifest['expected_host_ids'], generation)
            caps.update(_core_layout(pub.manifest))
            signatures = _capture(fd, device, caps)
            binding.recheck(store, fd, lock, check, check_derived=True)
            _walk_pages(fd, device, rid, generation, caps, signatures, history_ids, totals)
            binding.recheck(store, fd, lock, check, check_derived=True)
            _require(_capture(fd, device, caps) == signatures, 'ARTIFACT_CHANGED')
        else:
            marker_sig = _sig(fd, 'run_manifest.json', device)
            marker = _read_fixed(fd, device, 'run_manifest.json', rs.MAX_MANIFEST, marker_sig)
            _require(rs._digest(marker) == row['manifest_sha256'], 'PORTAL_ROW_CHANGED')
            header = rs._loads(marker)
            if type(header) is dict and header.get('manifest_version') == '1.1.0':
                _require(with_v3, 'CATALOG_V3_OPT_IN_REQUIRED')
                raise rs.StoreError('PORTAL_ROW_CHANGED')
            # Only fixed, structurally admitted slot metadata is used before
            # the actual Store/renderer proof, not as authority to parse HTML.
            entries = cat._admitted_entries(header, rid)
            caps = _layout(header['expected_host_ids'], generation)
            caps.update(_core_layout(header, entries))
            fixed = dict(caps, **{'run_manifest.json': rs.MAX_MANIFEST,
                                  'journal.json': rs.MAX_MANIFEST})
            c1 = rs._is_producer_v2(header)
            if c1:
                fixed[rs._PRODUCER_RULES_FROZEN] = rs._MAX_PRODUCER_RULES
            checkpoints = _c1_checkpoint_signatures(fd, device, header['expected_host_ids']) if c1 else None
            signatures = _capture(fd, device, fixed)
            _require(signatures['run_manifest.json'] == marker_sig, 'ARTIFACT_CHANGED')
            actual = cat._published_row(store, rid, fd, lock, budget, with_v3=False,
                                        prior_hashes=(row['manifest_sha256'],), recheck=check)
            _require(actual == row, 'PORTAL_ROW_CHANGED')
            _require(_capture(fd, device, fixed) == signatures, 'ARTIFACT_CHANGED')
            _walk_pages(fd, device, rid, generation, caps, signatures, history_ids, totals)
            _require(_capture(fd, device, fixed) == signatures, 'ARTIFACT_CHANGED')
            if c1:
                _require(_c1_checkpoint_signatures(fd, device, header['expected_host_ids']) == checkpoints,
                         'ARTIFACT_CHANGED')
        check()


@rs._public
def check_portal(report_root, *, with_v3=False):
    """Verify the active published site, not all historical archive bytes."""
    _require(type(with_v3) is bool, 'INVALID_V3_FLAG')
    totals = dict(status='PORTAL_CHECKED', checked_runs=0, checked_html=1,
                  checked_links=0, checked_assets=0, unlinked_rows=0,
                  coverage_scope='ACTIVE_PUBLISHED_SITE_ONLY')
    with cat._history_root(report_root) as (store, check):
        with cat._generations(store._fd, store._device) as gen:
            slots = cat._slots(store._fd, store._device, gen)
            _require(cat._coherent(slots), 'CATALOG_RECOVERY_REQUIRED')
            check()
            generation, raw, _ = slots[cat.JSON]
            # The active immutable download has one more path component
            # below the pinned generation parent. Only its sibling names
            # are inspected; inactive archive contents are never opened.
            def check_generation_name():
                cat._same_entry(store._fd, cat.GENERATIONS, gen)
                _case_names(gen, {generation}, rs.MAX_ROOT_ENTRIES)
                cat._same_entry(store._fd, cat.GENERATIONS, gen)
            check_generation_name()
            rows = rs._loads(raw, cat.MAX_OUTPUT)['rows']
            active = {r['href']: r for r in rows if r['portal_status'] == 'AVAILABLE'}
            _require(with_v3 or all(r['portal_generation'] != 'portal-v7' for r in active.values()),
                     'CATALOG_V3_OPT_IN_REQUIRED')
            totals['unlinked_rows'] = len(rows) - len(active)
            root_names = {cat.HTML, cat.JSON, cat.LOCK, cat.GENERATIONS,
                          *(r['run_id'] for r in active.values())}
            _case_names(store._fd, root_names, rs.MAX_ROOT_ENTRIES)
            history = _Page(slots[cat.HTML][1], 'index.html')
            json_target = cat.GENERATIONS + '/' + generation + '/' + cat.JSON
            seen = Counter()
            def link(tag, dest, anchor):
                _require(tag == 'a' and (dest in active or dest == json_target or dest == 'index.html'),
                         'PORTAL_TARGET_INVALID')
                _require(not anchor or (dest == 'index.html' and anchor in history.ids),
                         'PORTAL_ANCHOR_MISSING')
                if dest != 'index.html':
                    seen[dest] += 1
            totals['checked_links'] += _Page(slots[cat.HTML][1], 'index.html',
                                             anchors=False, on_link=link).links
            _require(seen == Counter({n: 1 for n in (*active, json_target)}), 'PORTAL_NAVIGATION_MISSING')
            totals['checked_assets'] += 1
            budget = cat._Budget()
            for row in active.values():
                _check_run(store, row, budget, check, history.ids, totals, with_v3=with_v3)
            _case_names(store._fd, root_names, rs.MAX_ROOT_ENTRIES)
            check()
            check_generation_name()
    return totals


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error echoes caller arguments and paths.
        self.exit(2, 'INVALID_ARGUMENTS\n')


def main(argv=None):
    parser = _Parser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument('--report-root', required=True)
    parser.add_argument('--with-v3', action='store_true')
    args = parser.parse_args(argv)
    try:
        result = check_portal(args.report_root, with_v3=args.with_v3)
    except rs.StoreError as exc:
        # Only fixed diagnostics from the existing verifier contracts.
        code = exc.code
        if not re.fullmatch(r'[A-Z][A-Z0-9_]{0,79}', code):
            code = 'PORTAL_CHECK_FAILED'
        print(code, file=sys.stderr)
        return 1
    except Exception:
        print('PORTAL_CHECK_FAILED', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
