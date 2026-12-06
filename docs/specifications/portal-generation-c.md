# Portal Generation C-A: verified payload assembler

C-A implements the internal, in-memory part of the shared C generation
contract for issues #22, #23 and #26. It is not a publication API, a receipt,
a new Store version, a catalog entry, or activation of portal-v5. C-B and
C-C own navigation, publication, receipt and admission in later slices.

## Verified call chain and compatibility

The future renderer/catalog caller must supply the **unmodified result of
its pinned actual Store.open call** to the private `_assemble_payload` helper
in `tools/portal_generation_c.py`. A NamedTuple is not an authentication
mechanism. Neither this helper nor the private shared projection helpers
are public input APIs, and none accepts a path, URI, raw report, or caller
claim of authority. No new Store subclass, trust marker or open override is
introduced. Do not expose these helpers as a public or CLI entry point.

Existing `render_certificate_csv` and `build_cbom_bytes` retain their exact
RunStore type, actual open, run/host input checks and errors. The latter
retains default B1 and explicit boolean B2 selection. A summary preview
retains its existing verified-publication contract. The shared serializers
and original C2, A, B and B2 semantics are not copied or reinterpreted.
A artifact-slot verification uses the actual V2 producer contract when
present, so the existing C1 detail slots and producer rules are accepted
without relaxing V1 validation or changing already successful A bytes.

## Fixed payload

`_Payload` contains the run ID, a name-sorted mapping of immutable byte
buffers and a name-sorted tuple of name/size/SHA256 records. There are nine
fixed batch-level entries and two entries per expected host:

- certificates.html, services.html, findings.html, coverage.html;
- asset_indexes.json, scan_summary.json;
- summary.csv, algorithms.csv, certificates.csv;
- h-<64 lowercase hex>.cbom.json and h-<64 lowercase hex>.cbom.provenance.json.

All are preview bytes; relative links are not yet a complete site. The
expected hosts include unreachable, not-attempted and zero-evidence hosts.
The verified manifest determines run/host identity and coverage. Missing
or empty evidence is not proof of absence, a complete inventory or success.
Each BOM is explicit B2, uses the existing pinned CycloneDX 1.6 validator
(schema and typed references), and retains its paired provenance/hash.
Unproved standalone public keys and fingerprints remain omitted with their
original B2 reason codes and evidence references; full standalone support
remains OPEN. Only proven certificate-bound subject keys can be emitted.
No new acquisition, classification, assessment or certificate parsing is
performed. No raw certificate, key material or diagnostic dump is added.

C2 performs its original crypto pivot validation once. One additional shared
crypto projection feeds A and every CBOM. The private batch inputs partition
registry and membership references by host, preserve the original global
identity and metadata qualification, and reuse verified taxonomy, CFF and
artifact digests. They do not replicate a full document or re-run a batch
projection or Store.open for each host. Each individual BOM still undergoes
actual validation. All projection membership and output limits remain.

## Capacity and error boundary

Byte limits count the actual UTF-8/CSV/BOM buffers, not row estimates:

| Payload category | Individual limit | Aggregate limit |
| --- | ---: | ---: |
| HTML | 16 MiB | 128 MiB |
| Asset and summary JSON | 32 MiB each | bundle limit |
| CSV | 16 MiB | 32 MiB |
| CBOM and provenance pair | 32 MiB per host | 256 MiB |
| C-A payload | | 512 MiB |

The original 1000 expected host bound remains. The shared CBOM membership
partition also charges retained registry and membership references against
256 MiB / 66 entries; per-host and original projection limits still apply.
New CSV and per-host pair serialization uses the remaining applicable byte
budgets. CSV quoting, BOM, CRLF and formula/control protections are unchanged.
No partial mapping escapes an error. Capacity failures raise the fixed
StoreError `PORTAL_PAYLOAD_SIZE_LIMIT`; invalid projection, validation or
source failures raise `PORTAL_PAYLOAD_INVALID` without raw diagnostics.
These are internal errors; old public preview errors are unchanged.

The 512 MiB final generation budget must also account for the later index,
CSS and receipt. The final 128 MiB HTML aggregate, 32 MiB crypto JSON,
1 MiB v5 receipt and unchanged 4 GiB / 1000-row catalog admission limit are
C-B/C-C responsibilities, not additional outputs or features of C-A.
No report files are written or published. Formal environment and maximum
capacity/load acceptance remains in release QA #28.

## C-B1: private four-page V5 mode

C-B1a integrated the Certificate and Service pages; C-B1b integrates the
Findings and Coverage pages. The private `_assemble_payload(published, *,
portal_v5=False)` parameter accepts an exact boolean only. The original
public previews and the omitted/False mode retain their successful bytes,
fixed errors and signatures. The True mode changes only the four fixed HTML
buffers and their size/hash records; in particular, the C-B1a V5 asset
pages are byte-identical across C-B1b. The file set, projection JSON, CSV,
per-host B2 CBOM/provenance pairs and membership limits are unchanged.

The fixed relative run-section navigation is Hosts, Algorithms, Libraries,
Certificates, Services, Findings and Coverage. Existing breadcrumbs,
styles, skip links, section IDs and evidence/asset/claim references remain.
Each saved finding links to the Coverage row for its own validated subject
host. The expected host IDs and registry must agree, and Coverage renders
one row for every expected ID. No new finding or inferred binding is created.
Unknown and missing data, absent assessments and saved empty findings retain
their original meaning. Required missing artifact paths remain status text,
not downloadable links. The templates remain fixed, strictly undefined and
autoescaped; no extra projection, evaluation, Store.open or preview render
is introduced.

In True mode the two asset pages first consume their actual HTML and bundle
bytes. The summary renderer consumes the actual summary JSON and two CSV
export sizes from the remaining bundle budget, then streams each of its two
HTML pages against the minimum of the original page limit, the private page
cap and remaining HTML/bundle bytes. Each completed page reduces both
remaining budgets. The original final `_Buffers` checks still apply to
all files; no partial payload is returned. These caps are private, bounded
caller inputs, not new configuration or public authority.

Focused tests retain the fixed Q-to-R historical two-page oracle, using
independently hash-checked old assemblers, asset and summary renderers and
templates. They additionally check R-to-candidate summary-only differences,
all four V5 changes relative to default, actual Store inputs, saved finding
ownership, coverage anchors, safe markup and capacity boundaries, plus the
original actual per-host official schema and typed reference validators.

C-B1 is only the internal page integration. C-B2 still owns the actual C1
V2 run/host/crypto Renderer: its producer-rules label and three `_slot()`
call sites, complete navigation, downloads and reverse links. C-C owns
publication, receipt, catalog admission and CLI integration. No portal-v5
activation, new publication API, Store change or complete standalone key
support is provided here. Formal browser, capacity and deployment acceptance
remains in #28.

## C-B2a: private complete render buffers

The B1 entry point and its default, explicit false and true payloads remain
unchanged. `_assemble_v5_render_payload` is an additional **private** entry
for the same unmodified verified publication. It does not open Store again.
The B1 work path retains its one asset projection, two crypto projections
(including C2 membership validation), one summary projection and the actual
per-host B2 schema/reference validation. The same second crypto projection
feeds the two core crypto pages, crypto JSON and explicit backlinks; there
is no third crypto projection or new assessment.

Only the private V5 renderer derives the Producer V2 slot grammar from the
verified manifest. The run and host views link only present verified slots,
with detail ownership confined to its expected host; producer rules are
batch-wide and have their own label, saved version and SHA-256. Required
missing artifacts stay status text. The private signature branch pins the
closed slot directory chain and file identity, checks the verified bytes,
and includes the manifest and journal signatures. It is not a new public
trust witness or a publication lock/recheck protocol.

The fixed result contains run ID, root index and CSS buffers, sorted nested
file mapping and sorted size/SHA-256 entries. Root entry names are `index.html`
and `portal.css`; nested entry names have the fixed `portal-v5/` prefix. The
nested mapping uses basenames only: the original 9+2*h B1 files plus
`hosts.html`, `algorithms.html`, `libraries.html`, `crypto_indexes.json` and
one `h-<64 lowercase hex>.html` for each expected host (13+3*h nested files,
15+3*h total). The original B1 bytes remain exact. The root index targets
these actual buffers, not a V4 generation. No marker, receipt, catalog,
write or publication is produced. History remains an external prerequisite.
The unchanged host/crypto templates retain existing links and anchors;
reverse/download pivots and seven-section navigation are B2b responsibilities.

After charging the B1 actual bytes, the bounded canonical crypto JSON and
CSS read (256 KiB maximum) consume the remaining bundle budget. The crypto
pages and root/host pages stream UTF-8 against the minimum of page, remaining
HTML and remaining bundle limits before extending each output buffer. Each
page charges actual bytes, including root index. The final fixed set and
category/total checks remain; no partial result, truncation or raw diagnostic
escapes. Original 16/128 MiB HTML, 32 MiB each JSON, 16/32 MiB CSV,
32/256 MiB CBOM pair, 512 MiB total and 1000 expected host limits are unchanged.
Old public rendering, CSS, receipts, errors and publication are not extended
to Producer V2 or V5 by this private branch. C-C owns formal marker/receipt,
lock/recheck, catalog admission and atomic publication. Formal environment,
full capacity and browser acceptance remain #28.

## C-B2b-1 private navigation and verified downloads

Only `_assemble_v5_render_payload(published, navigation=True)` opts in to
this intermediate private view. The flag must be an exact bool. Omission or
False keeps all C-B2a buffers and error contracts; public V1 through V4 and
B1 payload modes are unchanged. Root, Hosts and Host Detail share the seven
fixed Run sections (Hosts, Algorithms, Libraries, Certificates, Services,
Findings, Coverage); existing breadcrumbs, History entrance, local anchors,
host previous/next, and explicit crypto backlinks remain. The current Hosts
section stays linkable. Crypto-page navigation and reverse pivots remain
C-B2b-2; publication, receipt and catalog admission remain C-C.

Metadata is derived from the same bounded actual B1/B2 buffers, not paths or
external metadata. Each expected host's strict BOM/provenance pair is checked
against its fixed name, host ID, run ID, actual BOM SHA-256 and the existing
batch Evidence SHA-256. Host state and B2 coverage remain bound; the original
schema and typed-reference validator is not rerun. The sixth batch-wide
export is the actual canonical crypto JSON buffer. Each row records the fixed
name, run ID, host owner (none for batch-wide), size and SHA-256. The root
lists all six batch exports and all expected-host pairs; a host page lists
only its pair and the same six explicitly batch-wide exports. Missing core
artifacts remain text only; generated downloads are not published artifacts,
and empty/unattempted BOMs do not imply complete inventory. No new files,
public mode, Store.open, projection, raw log, secret or receipt is introduced.

Private metadata is bounded by the existing host count; one host pair is
decoded at a time. All original buffer membership, per-category and aggregate
limits remain, with new HTML charged before each UTF-8 chunk extension.
Fixed invalid/size-limit errors return no partial result. Focused engineering
uses real Store publications, an independent fixed M byte oracle, actual
links/fragments/metadata, pair binding faults and exact/+1 streaming caps.
Formal file://, full-load and production environment QA remain #28.

## C-B2b-2 private reverse pivots and crypto navigation

The exact bool `reverse_pivots=True` requires the complete private V5 buffer
path with `navigation=True`. Omitting it or passing False retains the fixed
F modes, bytes and errors. Algorithms and Libraries share the seven Run
sections, preserving existing breadcrumbs, anchors and cross-index links.
Only those two pages and host pages with new recorded backlinks may change.
Root, Hosts, the B1 asset/summary pages, CSS, JSON, CSV and CBOM/provenance
pairs retain their bytes. No new files, publication marker or receipt exist.

The assembler reuses the actual crypto, asset and summary projections and
verified publication. A private render-only inverted index checks their
run/host/record identity, ownership and explicit membership. Certificate and
service pivots use exact shared evidence IDs, consistent with C2 algorithm
links; library pivots independently use shared evidence IDs. Occurrence
pivots require the matching recorded role evidence, not all occurrences of
that fingerprint. Saved Finding pivots use explicit claim/evidence references
or an exact subject asset ID. Collection pivots identify the member evidence
and its recorded collection. Host coverage is host coverage, not a group
coverage verdict. Host collection and Finding rows link back to precisely
those crypto groups; existing B1 host/evidence/claim links provide the return
path. Unresolved or missing references do not imply a match, use or readiness.
Neither same host, same name, same fingerprint nor transitive relations imply
membership. No additional assessment, Store open or CBOM validation occurs.

The render-only index charges input memberships, candidate visits, accepted
references, edges and backlinks before retaining them, under the existing
32 MiB / 66 membership limit. Rows are deterministic and deduplicated; no
caller-selected URLs, raw diagnostics or new serialized fields are retained.
The original HTML/bundle limits apply before each encoded chunk extension.
Invalid or oversized private assembly returns the fixed invalid/size-limit
error, never partial output. Focused tests use actual synthetic Store runs,
fixed F and prior M/K oracles, precise reverse href/fragment checks, recorded
occurrence subsets, binding defects and exact/+1 capacity boundaries. Formal
browser, filesystem, target OS and full-load acceptance remain #28; C-C still
owns activation and publication.

## C-C coherent publication and explicit activation

`render_run(..., with_portal_v5=False)` and `--with-portal-v5` activate the
complete private navigation/reverse-pivot buffer from one actual pinned Store
open. The option includes history and crypto indexes; the older flags remain
valid together. A new default portal is still v2. An exact prior v1-v4 may
be upgraded only with refresh and proof of its complete original output.
Exact existing v5 is verified, not downgraded or rewritten, for every valid
flag combination even without a catalog. No public intermediate V5 modes,
raw fallback, V3 Store manifest reader or new assessment are introduced.

Stable `index.html` is the private full buffer prefixed with the fixed V5
marker. CSS and all nested payloads retain the assembler's exact bytes.
Format 5 `portal-v5/portal_receipt.json` binds run ID, original manifest,
marked index, CSS, and sorted fixed nested names, byte sizes and SHA-256s.
The verified host set determines the closed 16 + 3h slots including receipt,
index and CSS. HTML: 16 MiB/page and 128 MiB aggregate (marker included); JSON:
32 MiB each; CSV: 16 MiB/file, 32 MiB aggregate; CBOM and provenance: 32 MiB
per host pair, 256 MiB aggregate; CSS: 256 KiB; receipt: 1 MiB. The full
publication including receipt and marker is bounded to 512 MiB, at most 1,000
hosts under the existing Store limits. Preflight precedes output mutation.

Use the existing pinned same-device private directory/file checks, exclusive
writer lock and no-replace writes. An exact subset of staging files can be
resumed; the sealed receipt requires the full closed generation. Recheck the
root, run and lock identities, coherent shared-locked catalog, frozen scope,
manifest, journal, core, previous generation, CSS and target bytes/identities
before switching the stable index last. Never overwrite core or old generation
files. Sync failure is not success or proof of rollback. The existing exact
V5 no-op verifies and reconfirms durability without a catalog dependency.

Catalog format 1 admits V5 only from the active stable marker and complete
fixed-byte generation. Unreferenced stages do not authorize reads or charges.
Safe admitted fixed slots are counted once under original catalog limits;
size/aggregate overflow is fatal to the entire rebuild before stable changes.
Malformed or unsafe ordinary rows are invalid and unlinked, not a capacity
proof. Original C1 V2 producer scope, exact typed details and producer rules
use the actual Store header/slot validators and the producer-v2 selector only
for the supported 1.0.0 contract. No arbitrary producer marker, new Store
version, or automatic catalog recovery. Catalog lock precedes run lock;
release the run-only probe first. Explicit catalog rebuild is required after
publication. Formal filesystem/power-loss/load, Windows/Linux file:// browser,
production target and release acceptance remain #28.

## I2-C4b-3a: private verified V3 payload assembly

Only the trusted caller owning an unmodified result of actual
`RunStore.open_v3` may use `_assemble_v3_payload(published)`. The V3
1.1.0 / B04_PRODUCER_V3 / B04_V3_CAPACITY_R2 SYNTHETIC admission and
1--10 expected hosts remain the original C4b-1 contract. This is neither a
public Store/path/JSON reader nor an authenticator. No implicit mode switch,
reopening, recovery, reassessment, acquisition or publication is performed.
Older private assemblers and public V1--V6 readers retain their own contracts.

The private completed `_assemble_v3_buffers` work state shares the actual
snapshot and original retained crypto and asset projection references from
one `_prepare_v3_cbom_batch(..., retain_projections=True)` call. The default
C4b-2 single-host path does not retain these full projections. Retention and
completed-pair bindings charge the original batch membership budget. C2 keeps
its internal crypto membership check; the named shared crypto projection is
also evaluated once (two crypto projections total). Asset and summary
projections, batch partitioning and verified taxonomy are each performed once.
Summary reuses the same retained batch, never caller-provided indexes; asset
pages use the existing render-only projection path. The crypto host registry
may omit hosts without crypto references; coverage and asset registries and
per-host pairs retain all expected hosts, including missing and failed hosts.

The private payload consists of exactly 9 + 2h nonempty immutable byte
buffers, with sorted fixed names and size/SHA-256 entries: four HTML pages
(certificates, services, findings, coverage), asset_indexes.json and
scan_summary.json, algorithms.csv, certificates.csv, summary.csv, and the
CBOM/provenance pair for each expected host. The same C4b-2 generator and
actual pinned CycloneDX 1.6 schema/reference validation produce every pair.
Its internal same-call size/hash binding, canonical decode and V3-only
metadata checks bind device/host, run, source, scope, saved CFF and evidence,
coverage, local observations, claims, definitions and references. Unknown
standalone key algorithms remain unknown; no invented algorithmRef or
foreign-host links. The completed work state supplies five batch-wide download
entries and each host's own pair only. These bindings are not a new receipt
or public proof. HTML rendering and CSV escaping keep the original contracts.

Source, membership and row caps are unchanged. Every new serialization uses
actual remaining budgets: HTML 16 MiB/page and 128 MiB total; JSON 32 MiB each;
CSV 16 MiB/file and 32 MiB total; CBOM/provenance 32 MiB/pair and 256 MiB total;
512 MiB payload aggregate. No truncation or partial return. Derived limits
map to PORTAL_PAYLOAD_SIZE_LIMIT; invalid source, proof, schema, reference or
pair to PORTAL_PAYLOAD_INVALID. Local pinned schema/template reads are allowed;
no network, subprocess, filesystem mutation or publication. Root/index, CSS,
search, receipt, catalog and public V3 Portal activation are not part of this
slice. Full V3 render buffers and actual safe publication require later
separately authorized work; formal capacity and browser QA remain #28.

## I2-C4b-3b: complete private V7 render buffers

`_assemble_v3_render_payload(published)` extends one completed private 3a
assembly from the same unmodified actual `RunStore.open_v3` snapshot. It
retains the exact existing 9 + 2h buffers and five batch/per-host download
metadata bindings; it neither repeats Store admission/replay or assessment
nor treats a caller-provided context as authorization. The renderer and
search share the retained crypto, asset and summary objects and one closed
registry of the original typed manifest entries. Each registry key is a
fixed V3 core or host detail slot, and its immutable present bytes, version,
size, owner and already verified digest come from the same validated
snapshot. Missing required slots remain missing and never gain links.
Producer rules and saved assessment rules are distinct labels and bindings;
recovery and unassessed coverage are not inferred to be complete.

Use the existing reverse pivots, host views, certificate occurrence checks,
owner-checked evidence and claim anchors and the original seven-category
search with explicit private V3 context (never a V2 producer alias). Search
row and membership caps, literal NFKC filtering, AND semantics, ordering,
static Vanilla JavaScript and no-JS tables are unchanged. The sixth batch
export metadata describes the actual crypto_indexes.json bytes. A host page
links to its own CBOM/provenance pair and typed details, plus batch-wide
exports; provenance references remain bound to that host's actual IDs.

The result is the existing private `_RenderPayload` with root index and CSS
and exactly 14 + 3h nested buffers: the original 9 + 2h, hosts.html,
algorithms.html, libraries.html, crypto_indexes.json, search.html and one
host page per expected host. Entries are sorted fixed names, sizes and
actual SHA-256: index.html, portal.css and portal-v7/ plus each nested name
(16 + 3h total). The V7 root alone uses the fixed portal-v7/ prefix; nested
links keep their existing relative layout. History refers to a future
separately published catalog; the root does not assert active publication.
No marker or receipt is included in these private bytes.

Preserve all 3a capacity limits and charge actual existing buffers before
any additional serialization. Reserve the exact length of the fixed
`<!-- PQC portal-v7 -->` marker (including its trailing newline) once in
HTML total and bundle total, and separately in the root page limit. Use the
minimum applicable assembler/renderer caps, and actual remaining budgets
for core JSON, CSS (256 KiB), HTML and then search. No truncation or partial
return. Size excess is PORTAL_PAYLOAD_SIZE_LIMIT; other invalid inputs,
proof/slot/reference/template errors are PORTAL_PAYLOAD_INVALID. Only local
fixed template, CSS and pinned schema reads are permitted; no filesystem
mutation or network. V1--V6, original 3a and single-host CBOM behavior and
public V3 rejection remain unchanged. C4b-4 must separately implement and
validate publication, actual marker/receipt admission, catalog and public
opt-in; browser/file-system and formal maximum-load QA remain #28.

### C4b-4: explicit V3 coherent Portal V7 publication

V7 is an offline derived publication of the existing synthetic V3 Store
contract (manifest 1.1.0, B04_PRODUCER_V3, B04_V3_CAPACITY_R2). It neither
introduces a producer nor authorizes native scanning. Explicit exact-boolean
`render_run(..., with_portal_v7=True)` selects V7; older flags alone retain
V3 rejection. V7 rejects other Store versions rather than falling back.
`build_catalog(..., with_v3=True)` explicitly admits this V3 contract alongside
existing 1.0.0 history. The default catalog must not downgrade an already
admitted V3 row or V7 generation (`CATALOG_V3_OPT_IN_REQUIRED`).

The actual published V3 verifier retains the sealed journal, prepared plan,
canonical marker, frozen rules, original checkpoint seals, indexed artifact
bytes and pinned stat identities under the same lease. The private binding
is constructed only by that verifier. Catalog charges the fixed safe replay
inputs and logical indexed slots before replay; a declared/actual size is
charged once using its safe upper bound. No receipt-supplied paths or
unreferenced stage traversal are admitted. The reader permits only the fixed
V7 derived namespace after core publication. No stable index permits a safe
nonempty bounded subset; a stable index requires the complete fixed generation
and CSS. An unsafe shape is not a verified run. A safe shape does not prove
publication: only the exact deterministic renderer output and receipt qualify.
Unpublished writers and explicit Store recovery retain the original strict
namespace. Core and derived bytes remain independent.

The V7 assembler is invoked once per actual verification, retaining the
original V3 projections and per-host validated CBOM/provenance pairs. The
stable index is prefixed exactly once by the V7 marker. The fixed
`portal-v7/` generation contains 14 + 3 per expected host payload files and
one receipt; the entire run-derived publication has 17 + 3 per host slots.
Receipt format 7 binds the original manifest, marked index, CSS and sorted
nested file names, sizes and SHA-256 hashes. The existing class/aggregate
caps include marker and receipt: HTML 16 MiB per page / 128 MiB total, JSON
32 MiB, CSV 16 / 32 MiB, CBOM/provenance 32 MiB per pair / 256 MiB total,
CSS 256 KiB, receipt 1 MiB and bundle 512 MiB. Original V3 core/replay limits
and search/member limits are not enlarged.

Fresh publication requires a coherent catalog and holds its shared lock
before the run shared/exclusive leases. Recheck root/run/lock, core/private
replay input identities and exact existing derived bytes at lease transfer
and before the stable switch. Write only missing matching fixed files,
receipt last, sync the complete generation, and publish the stable index
last, no-replace. A verified exact V7 is a no-op independent of catalog
availability. Safe exact partial output may resume on explicit retry; refuse
foreign/mismatched/unsafe data. Do not repair or overwrite a stable index,
modify core, auto-recover, or clean staging. Durability uncertainty is not
success. The root and host text is neutral about separately verified
publication. Catalog is read-only over runs, charges admitted private replay
inputs plus active V7 bytes within its original 4 GiB/1000 row/16 MiB limits,
and links only exact available V7. Ordinary corruption remains unlinked;
proven capacity excess refuses the entire catalog build. Existing V1-V6 and
legacy contracts remain unchanged. Browser and persistent filesystem/load
qualification are separate release QA.

### V7 historical admission: versionless snapshot protection (Option A)

The catalog retains its existing version 1 / render format 1 wire format,
row keys, receipts and public API. For an ordinary rebuild or catalog-pair
recovery without `with_v3`, inspect only the verified immutable snapshots
referenced by the current stable slots (both sides of a valid mixed pair).
An admitted `portal-v7` row requires explicit V3 opt-in. For every prior
PUBLISHED / SYNTHETIC row with no portal generation, preserve its exact
run ID and manifest SHA-256 independently of all other rows and digests.

A historical 1.0.0 manifest can discharge this protection only if its
canonical bytes match the prior digest and its original typed manifest
header and run identity validate. A safe canonical marker or original
sealed prepared plan may provide this evidence. Prepared-plan validation
uses the original sealed shape; V3 prepared evidence uses the existing
sealed journal and plan validators. These checks classify historical type,
not current publication. A proven V3 digest and an unresolved digest both
require `CATALOG_V3_OPT_IN_REQUIRED`. Another run or a different digest
(even a valid old manifest for the same run ID) cannot discharge the
protection. Missing, unsafe, colliding or busy entries cannot bypass it.

This is the approved narrow old-version compatibility exception: an
ambiguous prior synthetic unlinked publication with insufficient historical
version evidence requires explicit opt-in even if it originally was 1.0.0.
Proven old generations, non-synthetic rows, previously unadmitted V3 runs
and provable old historical types retain their previous semantics. The
protection probe uses fixed safe private metadata, original metadata caps,
logical-slot admission charged once, and pinned identity/signature checks;
it does not replay core, read receipt-selected paths or repair a run.
Refusal preserves the current stable slots and immutable generation set,
including a missing stable slot during pair recovery.

Explicit `with_v3=True` authorizes current actual mixed-run revalidation,
not reuse of a historical proof as current evidence. Invalid, busy or
incomplete runs remain unlinked, removed runs follow ordinary enumeration,
and successful explicit rebuilding may retire obsolete rows without deleting
immutable snapshots. `check_catalog` remains a snapshot-consistency check.
No new durable admission metadata, schema, wire field or live scan is added.

### B4c - Native published V7 consumer integration

The existing offline V7 consumer contract also accepts an actual Native V3
PublishedRun (`NATIVE_SCAN`, exact native source pair). The same bound Store
read, assembly and trusted projection context are retained. Native inventory
uses its closed slot grammar (77 artifacts, 70 detail requirements, 75 missing
entries); the seventh normal core slot is `native-run-facts.json`, labelled
**Native run facts**. Native prefix and host facts are fixed host-local slots;
only present, validated files receive links. Prefix references are the exact
host registry, host/run facts have empty references. Recovery missing slots
are not invented or replaced. Synthetic inventory and limits are unchanged.
Native certificate occurrences use the Native detail slot grammar; Search
retains its existing seven categories, 20,000-row limit, escaping and offline
relative links. No new raw evidence, observation or readiness claim is added.

Native and Synthetic published reads share the existing bounded, pre-replay
Catalog/Checker admission: each logical metadata/core/checkpoint/frozen-rules
slot and fixed derived bundle is charged once, including existing marker-input
accounting. A safely proven capacity overflow rejects the entire Catalog build
before replay. Published-read-only acceptance of the existing closed V7
namespace applies after sealed plan/marker validation, including both index
checks and replay; strict unpublished Writer and recovery paths do not receive
this exception. Core/derived binding, signatures, transfer, fixed capacities,
immutable no-replace publication, exact no-op and matching partial retry remain
unchanged. Safe partial/invalid derived content is not authority to link a
Portal; unsafe/foreign/unbounded shape and invalid core are not admitted.

Catalog's existing Option A history protection also covers unlinked published
Native rows: independently protect every exact prior Run ID/manifest digest
from both surviving stable slots. Only the same exact canonical typed 1.0.0
manifest or existing valid sealed plan proves a historical record is old.
Missing, invalid, busy, removed, ambiguous or foreign-digest records cannot
authorize default downgrade. Explicit V3 rebuild validates current reality;
linked V7 always requires opt-in. Proven old Native, Legacy, Synthetic and
linked V1-V6 records retain their existing behavior. Checker retains exact
render/receipt/closed graph verification; the fixed empty-table `td colspan="3"`
of existing certificate/service templates is accepted at those fixed V5-V7
page locations only. No public scan entry, new wire field or archive scan is
introduced by this offline consumer contract.
