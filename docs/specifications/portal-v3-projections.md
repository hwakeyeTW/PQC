# Verified V3 projections (I2-C4b-1)

## Scope and trust

The private `_project_v3_crypto_indexes`, `_project_v3_asset_indexes` and
`_project_v3_scan_summary` entry points consume the original, unmodified
`PublishedRun` from a trusted, explicit `RunStore.open_v3` chain. They do not
open the Store again, select a version from a caller's header, authenticate an
arbitrary NamedTuple, replay a collector, reassess evidence, or publish files.
Caller-owned mutable snapshots must not be changed or used concurrently during
projection. A consistency check or a recomputed digest is not provenance.

The shared private context checks the fixed 1.1.0 / `B04_PRODUCER_V3` /
`B04_V3_CAPACITY_R2` synthetic contract, frozen scope and typed host/terminal
membership, exact canonical document bytes, required/present/missing slot
partition, fixed slot paths and caps, reference sets and size/hash bindings.
The verified Store owns replay, original evidence validation, assessment,
checkpoint authenticity within the pinned Store, and core-only namespace
checks. The context is not a new Store or a public validation API.

## Outputs and bounds

The original projection-version-1 grouping, recorded IDs, membership,
observation/claim roles, source states, counts and denominators are reused.
V3 asset and summary projections calculate crypto membership using the same
verified snapshot; no caller-supplied crypto dictionary is accepted by the
new entries. The original V1/V2/legacy entries and limits remain unchanged;
V3 requires the explicit private entry and never falls back to legacy.

Input raw/assessed evidence may use the Store's fixed 64/96 MiB caps, with
10 hosts, 32 MiB per host, original registry limits, typed slots and 256 MiB
core. No legacy aggregate 32 MiB admission is used. The internal V3 membership
construction budget is `(256 * 1024 * 1024) // 66`; it is not a public option.
Each existing derived JSON cap remains 32 MiB. `CRYPTO_INDEX_SIZE_LIMIT`,
`ASSET_INDEX_SIZE_LIMIT` and `SUMMARY_SIZE_LIMIT` identify derived limits
(including a dependent crypto projection). Invalid V3 snapshot consistency
fails with `INVALID_V3_PROJECTION_PUBLICATION`. No truncation, partial result,
implicit format downgrade or change to a valid source core is performed.
A valid large core need not fit every derived output budget.

## Typed companions and gaps

The certificate projection uses the fixed V3 `certificate-assets-v1` slot and
V3 parser, then the existing C2 root/source/block/occurrence/hash/role and
host-local back-reference checks. Public-key and signature evidence remain
separate. It does not infer algorithms or expose raw key/source material.
Coverage distinguishes verified companions, missing required slots and disabled
slots. SSH coverage identifies the Store-verified typed companion, not proof
of effective configuration or service negotiation; a disabled sshd flag is
not made successful by a key-only companion. Summary retains the original
closed artifact status fields for all six typed slots, the exact missing list,
and frozen request/terminal membership. Recovery retains committed evidence;
unknown and never-attempted hosts remain distinct. Missing assessment/CFF is
not converted to an empty successful assessment.

## Boundary

No public V3 CBOM, renderer, catalog or search consumer, generation marker,
CLI option, schema, Store namespace change, or live acquisition is added.
C4b-2/3/4 are separate authorized slices. Engineering fixtures are synthetic;
formal Controller/OL, full capacity/load, filesystem durability and browser
file:// acceptance remain release QA (#28).

## B4a native verified projections

The same private entries now accept the exact Native V3 source pair from an
actual Store open/recovery. Synthetic remains separately bounded (66 artifacts,
60 detail requirements, 64 missing); Native uses 77/70/75 with the existing
per-slot, per-host and core limits. Each sealed host, including disabled hosts,
retains its native prefix and host facts. Prefix refs cover the host registry;
host and run facts have empty refs and supply no observations. The context
checks retained target order, source/slot/hash/reference/terminal bindings and
native batch consistency without re-running producer replay. The original
ordered host evidence digest belongs to the Store replay, not a hash of the
sorted aggregate registry. Unprepared recovery retains durable seals, unknown
intent and never-attempted states, with missing final run facts, assessment and
CFF explicitly retained as missing.

Crypto, certificate, coverage and summary use the original version-1 grouping,
roles, IDs, denominators and derived budgets. Native certificate source and
root/occurrence/hash bindings remain exact; SSH key-only is not configuration
success. Native CBOM, integrated Portal/catalog/search and public execution are
not enabled by this slice.
