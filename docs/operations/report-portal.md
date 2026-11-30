# Check and move an offline Report Portal (V1-V7)

## What this checker certifies

The checker is a read-only Controller-side integrity check of the **currently
published, linked site**. It checks the stable history HTML/JSON pair and its
matching immutable catalog snapshot, every `AVAILABLE` catalog row, and the
actual Store and renderer proof for that run's active generation. All fixed
HTML pages are checked, including pages not discovered by following links.
It checks the closed artifact/download namespace, relative paths, exact-case
anchors and CSS/inline code against the approved renderer. The operation uses
shared locks and bounded reads; it does not repair, publish, reassess, scan,
contact a host, execute scripts, or use an external resource.

`INVALID`, `BUSY`, incomplete and other unlinked catalog rows are counted,
not silently turned into reachable sites. A verified PARTIAL or recovered run
can have a perfectly intact portal; that does not indicate PQC readiness.
Old V1/V2 pages legitimately have no History return link. V3-V7 have the
history and batch navigation contract. V1-V4 do not acquire newer CBOM or
search capabilities just because they are viewed by this checker.

Only the active published site is in scope. Inactive portal generations,
older catalog snapshots, unreferenced staging data and unlinked runs are not
revalidated. The shared catalog lock and each run's shared lease protect the
read of that run; no claim of an atomic snapshot of all files against arbitrary
concurrent same-UID modifications is made. Stop writers while checking or
making an archival copy. This is not a browser test, malware scanner, general
HTML sanitizer or archive-wide forensic checker.

## Controller requirements and commands

Use the approved existing local POSIX Store root (absolute path, safe
ancestors, same device, private `0700` directories and `0600` regular files,
correct owner, single link per file). Run as the report owner, not as a more
privileged account. Do not relax permissions to make an invalid site pass.
The checker uses only the existing Python/Store/renderer dependencies and the
installed local schemas/templates; no new package or web server is needed.

For old V1-V6 publications:

```sh
python -B -m tools.check_portal --report-root APPROVED_ROOT
```

For a mixed catalog containing V7 (verified V3 Store):

```sh
python -B -m tools.check_portal --report-root APPROVED_ROOT --with-v3
```

Replace `APPROVED_ROOT` with the approved absolute reports directory, not a
run subdirectory or URL. `--with-v3` is an explicit read opt-in only; it does
not enable live V3 scanning or change any catalog policy.

Exit 0 returns a compact JSON result with `status=PORTAL_CHECKED`,
`checked_runs`, `checked_html` (including history), `checked_links` (href
occurrences), `checked_assets` (distinct fixed non-HTML readable targets per
run plus active catalog JSON), `unlinked_rows`, and
`coverage_scope=ACTIVE_PUBLISHED_SITE_ONLY`. Zero checked runs means no linked
run was checked, not a successful scan. Exit 1 returns only a fixed diagnostic
(e.g. `CATALOG_V3_OPT_IN_REQUIRED`, `CATALOG_RECOVERY_REQUIRED`, `RUN_BUSY`,
`CATALOG_CAPACITY`, `ARTIFACT_CHANGED`, `PORTAL_ROW_CHANGED`,
`PORTAL_TARGET_INVALID`, `PORTAL_ANCHOR_MISSING`, or an original Store code).
Exit 2 means invalid arguments. Do not publish or share report contents when
reporting a diagnostic. Resolve the condition with the owner using the
existing Store/catalog procedures; the checker never automatically repairs it.

Limits retain the original Store/core, active renderer, 1000 catalog row,
16 MiB catalog/HTML and 4 GiB aggregate catalog admission contracts. Capacity
failure does not mean corrupt saved evidence. No partial success or silent
truncation is reported. URL syntax is the current fixed relative POSIX ASCII
slot grammar, including necessary `../` navigation; external schemes,
absolute paths, percent-encoded aliases, query strings, ambiguous case and
non-HTML fragments are refused. No URL is used as a filesystem read authority.
Installed renderer equality and the reviewed fixed CSS/inline-script/style
hashes are both required; changes to those executable/style bytes need a
corresponding explicit checker update and validation.

## Generate or rebuild offline

Use only authorized saved evidence in the approved private root. The existing
commands own all write operations. See [run-catalog.md](run-catalog.md) for
publication, recovery and version flags and [import-legacy.md](import-legacy.md)
for the supported import formats, source identity and frozen rules.

Example for an existing verified V3 saved run, with explicit V3 catalog opt-in:

```sh
python -B -m tools.run_catalog --report-root APPROVED_ROOT --with-v3
python -B -m tools.render_portal --report-root APPROVED_ROOT --run-id RID --with-portal-v7
python -B -m tools.run_catalog --report-root APPROVED_ROOT --with-v3
python -B -m tools.run_catalog --report-root APPROVED_ROOT --check
python -B -m tools.check_portal --report-root APPROVED_ROOT --with-v3
```

For older verified Store publications use the documented existing render flags
(`--with-history`, `--with-crypto-indexes`, `--with-portal-v5`,
`--with-portal-search`) appropriate to the desired generation. Default rendering
is V2. Do not downgrade, relabel a generation, remove files in place, or use
`--refresh-portal` as a repair operation. A missing or inconsistent catalog
requires the original explicit owner-approved recovery procedure, not the
checker. Exact already-published pages remain no-ops under existing renderer
rules. For offline reconstruction at another approved private root, copy the
complete original verified Store publication (including frozen rules, sealed
journal/checkpoints and any required stage/core artifacts), not just selected
JSON. Use the original read/renderer/catalog APIs there. Preserve the original.

Example of the existing offline legacy importer (replace placeholders with
approved values):

```sh
python -B -m tools.import_reports --input APPROVED_INPUT --format legacy-per-host --run-id RID --recorded-at UTC --origin-ref ANON_REF --report-root APPROVED_ROOT
```

Import preserves original source identity and gaps/unknown observations; it
is not evidence of a native scan. The original legacy input remains unchanged.
Build the catalog and render using the original supported mode, then rebuild
and check the catalog before using this checker.

## Move an entire history site

1. Quiesce publishers, run the checker, and record its diagnostic/counts.
2. Copy or archive the whole `reports` tree, including stable catalog slots,
   `catalog.generations`, run directories, core/derived files and receipts.
   Preserve permissions and all relative paths. Do not include unrelated
   inventory, credentials or production secrets in a shared archive.
3. Validate archive entries before extraction (no absolute paths, traversal,
   duplicates, symlinks, hardlinks or special files). Extract into a new
   approved private root, with correct owner and private modes; do not
   overwrite another history tree. Verify the archive/source digest separately.
4. Check the relocated POSIX root with the same command and opt-in; compare
   the file identities by relative path and byte hashes using your approved
   local archival process. Open its `index.html` locally in a supported
   browser for browsing. Do not serve it publicly or enable network access.

The Controller-side checker is not a Windows-native reader. Formal Windows
and Linux `file://` browser interaction, actual zero-request verification,
large-site load, supported real Controller/OL versions and full release
regression are part of #28 release QA, not established by this check.
