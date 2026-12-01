# SSH posture: internal acquisition and Evidence 1.1.0 (S01-S03)

Approved contract: Issue #17, proposal #7138840806, dispatch #7138943919,
R2 dispatch #7141561283 and latest Owner clarification #7141633127.
**V2.0 release scope: Passive File-only SSH Inventory.** Owner-approved
scope decision: [Issue #17 proposal #7299684975](https://github.com/hwakeyeTW/PQC/issues/17#issuecomment-7299684975),
option B, sections 2–4 and AC-PASSIVE-1–3; [Owner approval #7299766580](https://github.com/hwakeyeTW/PQC/issues/17#issuecomment-7299766580).
This supersedes the V2.0 requirement to qualify native Q/T acquisition,
not the safety requirements of those deferred candidates. This is not a live
entry point or a release acceptance. S02a shared effective-result projection
and the S02b restricted T candidate remain for future work. Native Q and T
qualification gates remain false; G/G-C is not a product execution mode.
The historical T candidate has no G fallback. Private binary and synthetic
controls are development evidence only, not native safety or public-only
parity proof. #8 owns before-connect/remote termination, #9 owns private
storage, #57 owns trusted live integration, and #28 owns actual
target/controller release verification.

## V2.0 scoped acceptance (AC-PASSIVE-1–3)

- **AC-PASSIVE-1 — bounded passive sources.** The released SSH collection
  scope is only the existing fixed `config` and `keys` file stages. Retain
  the exact allowlisted sources, lexical Include/Match and crypto declarations,
  public-key structural parsing, opaque source links, trust/descriptor checks,
  limits, flags, no-log and cleanup rules below. No private keys, arbitrary
  paths, SSH/SSHD/ssh-keygen commands, configuration-directed external
  commands, service probes, NSS or network evaluation are authorized by this
  collector. The fixed bounded Python file-stage runner is unchanged.
  Unsupported layouts (including unadmitted policy-backend symlinks), unknown
  key formats and inaccessible/unsafe sources remain explicit typed gaps.
  A complete observation scope does not mean complete OpenSSH configuration
  coverage.
- **AC-PASSIVE-2 — evidence and coverage.** Preserve all existing slot IDs,
  reason enums, schemas, paired details, asset identities and flags. The
  trusted staged bridge emits `UNKNOWN/NATIVE_SAFETY_UNPROVEN` for enabled,
  eligible, unqualified native slots, with null rc and empty rows/gaps;
  retain the existing disabled/platform/key-flag/halt precedence, including
  `NOT_SCANNED/DISABLED_BY_USER` only where the flag is disabled.
  Static declarations and public keys yield ASSET_METADATA, not runtime
  support (L2), effective permission (L3), negotiation or observed use.
  Do not substitute package versions, lexical lists, historical qualification
  observations or synthetic rows for real native evidence; do not interpret
  absent native rows as unsupported algorithms. Preserve explicit collection
  coverage gaps in Evidence/details, saved reports, Portal/CSV and CBOM
  associations. Other collectors' separately supported evidence is unchanged.
- **AC-PASSIVE-3 — trusted integration.** Retain the canonical/mirror file
  module, closed staged bridge, receipt and cleanup validation, capacity
  limits, normalizer and paired Evidence/details/RunStore/report contract.
  No caller-selected stage beyond config/keys, fabricated success, mixed
  synthetic/native positives, or cleanup uncertainty may bypass the existing
  authority boundaries. #57 may integrate only the approved file stages for
  V2.0; #8 transport qualification and #57 live denial remain independent
  requirements. No live or gate activation is authorized by this decision.

AC-SQ-1 and AC-SQ-2 of #7213328179 are DEFERRED_NOT_QUALIFIED for V2.0,
not PASS. AC-SQ-3 is scoped to the trusted file-only end-to-end path for
V2.0. Future native acquisition still requires separately approved safety,
capability and coverage qualification; no later release or Active scope is
authorized here. Historical observations remain recorded in #17: the Q2-A
five Q queries had 70 functional rows but unproven safety; the two public-only
T/T-C cases failed; G/G-C remains NOT_TESTED on the actual lab. S1-F0 closed
with prior artifacts MISSING and isolation UNKNOWN (#7299684975). Preserve
these limits; do not restart isolation-platform development.

R4 development acceptance requires the scoped contract, necessary existing
or focused engineering evidence, independent basic review and Owner-approved
integration. #28 remains responsible for actual Controller and OL9.7/9.8/9.9
release verification, approved Inventory/SSH/ProxyJump, permissions, load,
before/after, offline operation, real file-source coverage, absence of native
SSH acquisition commands, paired reports/CBOM/Portal/CSV and necessary
product regression. Native qualification deferral is not a claim of
platform support, a release QA pass or permission to weaken transport safety.

## Internal request and acquisition

Use `pqc_platform_crypto`, `tasks_from: ssh_posture`, by short name or
`security.compliance_pqc_readiness.pqc_platform_crypto`. The trusted caller
supplies `pqc_ssh_request` with exactly `flags`, `platform_status` and optional
`context_refs`, and optional `context_specs` only together with `context_refs`.
Flags must be exact booleans `pqc_collect_sshd` and
`pqc_collect_ssh_host_keys` from the existing per-host profile decision.
`platform_status` is the same host's trusted #14 `UNVERIFIED` (eligible OL9,
not supported-platform proof), `OUT_OF_SCOPE` or `UNKNOWN`. The role does not
re-authenticate an arbitrary inventory's assertion of eligibility; the caller
must own that binding, without inventory/report overrides of internal facts.

`context_refs` defaults to `["global-default"]`; if supplied, it is a unique
list of one or two opaque references (`global-default` or `ctx-` plus 64
lowercase hex digits). For the future qualified T path, `context_specs` is a
closed mapping keyed only by supplied non-default context refs. Each value is
exactly `{user, host, addr, laddr, lport}`: bounded ASCII account and hostname,
canonical literal IP addresses (no zone), integer port 1..65535. Its ref is
`ctx-` plus SHA-256 of compact ASCII JSON array
`["ssh-native-context-v1", user, host, addr, laddr, lport]`. No guessed/default
context for an unresolved ref, no comma/flag injection, no user/group lookup by
this validator. The trusted caller must authorize the actual values; they
travel only in the no-log helper input and are never projected. A ref alone
is not authority. Actual native NSS/DNS behavior remains unqualified.

The role is `become: false`, `no_log: true`, non-cacheable. It emits only
`pqc_ssh_snapshot` with `flags`, `platform_status`, `context_refs`, `slots`.
Each fixed slot is `{state, reason, rc, rows, gaps}`. `rc` is null or an exact
integer in [-255,255] (not a bool); file and blocked native slots have null rc.
`gaps` is a sorted unique array of closed constant reason codes. The snapshot
validator rejects unknown fields, invalid rows, cross-slot reason misuse,
disabled/ineligible results with acquired data, malformed effective rows,
mixed modes and unqualified native-source positives.

| Slot | Flag | Scope and bounded source |
|---|---|---|
| `client-kex`, `client-cipher`, `client-key`, `client-sig`, `client-mac` | sshd | fixed `/usr/bin/ssh -Q kex/cipher/key/sig/mac`, hard-disabled pending qualification |
| `config` | sshd | fixed main, allowlisted Include closure, lexical metadata only |
| `keys` | ssh_host_keys | fixed single-level public-key candidates, not private files |
| `native-0`, optional `native-1` | sshd AND ssh_host_keys | context-bound T candidate; **hard-disabled pending qualification** |

Disabled flags acquire nothing for that family. Reliable out-of-scope platform
is `NOT_APPLICABLE`; unknown eligibility remains `UNKNOWN`. With sshd enabled
but keys disabled, native slots are `UNKNOWN/KEY_FLAG_REQUIRED`, with zero
native helper calls. With both enabled, the native helper only checks the
fixed `/usr/sbin/sshd` executable and returns a tool gap or
`UNKNOWN/NATIVE_SAFETY_UNPROVEN`. No Inventory/CLI/env/role parameter can
enable native evaluation. G is never a production execution mode.

The outer command uses the fixed system `env -i`, `timeout` and Python
(`-I -B`); the system Python's normal installation symlink is trusted, not a
caller-selectable executable. Fixed env/timeout paths must be regular,
non-link, executable. A client command uses fixed argv, no shell, no endpoint,
closed stdin, and an exact minimal environment (C locale, fixed PATH, dummy
nonexistent HOME, no agent or askpass variables). The helper first requires the code-only `NATIVE_Q_QUALIFIED` gate (false),
otherwise returns UNKNOWN/NATIVE_SAFETY_UNPROVEN with no child or rc. A
qualified path would also verify the fixed executable regular/non-link/
executable status, never fall back to PATH. The controller rejects unqualified
NATIVE_COLLECTOR positive Q rows; SYNTHETIC parser results remain supported. Per slot: 23 s internal monotonic deadline, direct child kill/reap up to
1 s; outer GNU timeout 27 s plus 2 s kill grace. Combined raw stdout/stderr
cap 16 KiB, 256 client lines; overflow discards the entire result, not a
truncated success. Unknown flag, absent/unexecutable/unsafe executable,
permission failure, malformed or empty output and nonzero rc retain gaps.
There is no automatic retry. The fixed slot order is sequential command then
projection, not an acquisition loop followed by delayed inspection. A cleanup
failure, outer deadline, helper error (including malformed projection),
execution error or timeout latches a host-local stop before any later command.
Previously confirmed slots survive. Subsequent otherwise eligible slots are
UNKNOWN/ACQUISITION_STOPPED with null rc, no rows/gaps and no acquisition;
disabled, ineligible and key-flag conditions retain their original precedence.
The validator rejects positives or invented attempts after this stop. This is
direct-child/local process evidence;
remote process group lifetime and the trusted system runtime/connection
boundary are not solved here.

## Static configuration-source reader (not effective settings)

Linux descriptor-anchored, bounded traversal starts at `/`. It opens only
`etc/ssh/sshd_config`, allowlisted `sshd_config.d/*.conf` (exact relative or
absolute approved expression), and the named
`/etc/crypto-policies/back-ends/opensshserver.config`. Includes are expanded in
sorted order of eligible names, with recorded source/parent/line/ordinal and
lexical Match context. Arbitrary paths, quoting, other globs, repeated or
cyclic sources, unsupported syntax, empty or inaccessible Includes are gaps;
no shell or glob evaluation of arbitrary input. Unknown non-crypto lines are
not copied. A Match condition's raw user/group/address predicates are never
returned or evaluated. `Match all` is a distinct lexical context, not proof
of daemon semantics. `+`, `-`, `^`, wildcard lists remain declarations. Known
risky dependency directives are represented only by constant hazards, not
commands or paths. A declared fixed `HostKey` candidate maps only to the
corresponding `.pub` source reference; the private path is never opened.

Directory traversal uses fixed components, directory FDs and `O_NOFOLLOW`.
The allowed regular inode is pinned with Linux `O_PATH|O_NOFOLLOW` before any
read, checked for single link and size, then reopened only through the helper's
own `/proc/self/fd/<n>`; identity is checked before and after the read. Parent
and source identities, size, mode, owner, mtime/ctime/link count are rechecked
after the closure. Reject symlink, hardlink, nonregular, missing, permission
and drift cases; all limit/drift failures discard the entire affected slot.
No real private key, arbitrary HostKey, certificate, authorized-key file or
command is read by this reader. A disguised private-format marker encountered
in a fixed allowed input is rejected; no raw bytes are exported. The trusted
OS mount topology, executable integrity and caller remain prerequisites; this
is not isolation against a compromised privileged host or a claim of complete
OpenSSH parser equivalence.

Bounds: at most 32 distinct source attempts, depth <= 4, <= 256 entries per
listed directory, 16 KiB/file, 64 KiB aggregate, 512 projected records, at most
256 declared tokens/record (128 ASCII characters/token), 23 s internal deadline
plus outer 27+2 s; 256 KiB serialized slot projection cap. A successful
source row is actual source acquisition, not proof that all possible config
syntax is understood or that a running daemon has loaded these values.

Config rows share `kind`, `order` (zero-based contiguous traversal ordinal),
`source_ref`, `line` (0 for SOURCE, otherwise one-based), `context_ref`.
All refs are full SHA-256 opaque IDs. Variant fields are exact:

| kind | Additional fields |
|---|---|
| SOURCE | `source_kind` MAIN/DROPIN/POLICY_BACKEND; nullable `parent_ref`, `include_line`; `depth` 0..4 |
| MATCH | `match_kind` ALL/CONDITIONAL; context ID is derived from source ref and line |
| INCLUDE | `outcome` ALLOWLISTED/REJECTED (not a claim of full expansion) |
| DIRECTIVE | fixed recognized `setting`, `operator` EXACT/+/-/^, `values` unique bounded lexical tokens |
| KEY_REFERENCE | `key_source_ref` (fixed candidate .pub reference, not loaded key) |
| HAZARD | `hazard` NATIVE_DEPENDENCY/HOSTKEY_PATH_REJECTED |

The controller verifies source/Include parent/depth/order and context linkage,
no duplicate source/line observations, correct fixed main/backend references,
and mandatory gaps for conditional Match/rejected Include/hazards. Source refs
are `src-` plus SHA-256 of compact ASCII JSON
`["ssh-config-v1", path_components, basename]`; lexical context refs hash
`[source_ref, line]`. The actual names/predicates/raw config are not part of the
projection. Unknown source syntax is not reinterpreted as an effective value.

## Host public-key scope

Only fixed single-level `ssh_host_<safe token>_key.pub` candidates under
`/etc/ssh` are read, with the same descriptor checks and limits (<=256 directory
entries, <=32 candidates, <=16 KiB/file, <=512 KiB aggregate, 23 s internal +
outer deadline). No ssh-keygen invocation is necessary: the bounded stdlib
parser checks a single OpenSSH public-key line, strict canonical base64, SSH
wire string length and matching first wire type. Known structural layouts are
RSA, DSS, Ed25519 and ECDSA NIST P-256/P-384/P-521. Canonical positive mpints,
field lengths and trailing bytes are checked. This is structural parsing, not
mathematical validation of a point, signature or proof of possession. Comments
and raw key bytes are never returned or saved. A candidate with an unknown
wire layout is an explicitly partial type-envelope observation; its size is
null and it does not become a confirmed public_key asset or count. Certificates,
hardware-backed or other unknown layouts are not guessed. A valid known
layout is a syntactic public-key observation, not a claim of loaded host key.

Rows are exactly `source_ref`, `key_type`, `bits` (integer 1..16384 or null),
`fingerprint_sha256` (lowercase 64-hex SHA-256 of actual decoded wire blob),
`grammar` (`KNOWN`/`UNKNOWN_TYPE`). Source ref is `key-` + SHA-256 of
`["ssh-host-public-source-v1", basename]`. Full fingerprint is independent of
file name and comment. Repeated fingerprint on distinct sources maps to one
host-scoped asset, with distinct evidence refs. Conflicting type/size/grammar
for the same fingerprint, duplicated source ref or invalid row rejects input.
A known key candidate may link to observed config `KEY_REFERENCE` evidence
only by exact corresponding opaque source ref in the same host/run. This
means the configuration declared a corresponding path, not cryptographic
matching to a private key or that a running service loaded it. The count is
known public-key source observations; unique assets are separate. Complete
zero is allowed only after a successful bounded candidate enumeration with no
gaps. Unknown layout or bad input never creates a complete zero assertion.

## I1b SSH S1: fixed native file-stage module (restricted acquisition)

Owner-approved S1 contract: #57 proposal #7181940265 and dispatch
#7182097900. `pqc_ssh_acquire` (short name or collection FQCN) accepts only
`stage: config | keys`, supports check mode, uses no-log, and returns
`changed: false`. It performs exactly one read-only file stage. It is not a
scan entry point or an authorization decision; the future trusted S2 caller
must bind eligibility, host, flags, ordering and cleanup. The original role,
normalizer, Q/T false gates, registries and live denial remain unchanged.

S1 retains the #17 parser/row/gap grammar above, with root-owned and not
group/other-writable fixed directories and single-link regular source inodes
checked before reading and at closure. (The trusted UID is code-only root.)
A permission failure is a gap; symlink, hardlink, special inode, untrusted
owner/mode and drift do not yield successful source rows. Only fixed `.pub`
files, the fixed main config, and the exact Include allowlist are opened.
Private filenames, arbitrary HostKey paths, external commands, NSS and
network/service evaluation are excluded. A private-format marker encountered
inside a permitted input is rejected, never projected. No `-Q`, `-T` or `-G`
command exists in this module. The existing static coverage limitations in
S02 remain; no effective-setting, L2/L3 or daemon-use assertion is added.

The fixed child is imported from the same private AnsiballZ archive with
isolated Python (`-I -S -B`), a closed stage enum and no caller-selectable
path/argv/environment. It uses the existing bounded-execution process-group
primitive, with a dedicated fixed S1 stdout+stderr allocation of 262145 bytes
(the canonical 262144-byte slot plus one LF); existing public 16 KiB and CP1
64 KiB+1 runner entries and bridge frames are unchanged. The 23-second inner
monotonic deadline and alarm bound acquisition/projection; the shared runner
has work <=27 seconds and total <=28 seconds including its cleanup reserve
(no increase over the original 27+2 outer window). Nonzero exit, overflow,
interruption or uncertain cleanup yields no payload. A typed inner TIMEOUT
has no rows/gaps; S2 must stop on that or any existing halt/uncertain outcome.
No later stage is dispatched by S1 itself.

The closed receipt is `{format: 1, stage, reason_code, rc,
cleanup_confirmed, payload}`. `COMMAND_OK` means only the fixed child exited
cleanly and delivered one original file-slot object (`state`, `reason`, `rc`,
`rows`, `gaps`); its inner rc is always null. The actual slot state is not
inferred from the outer rc. Other outer reasons have null payload. Child JSON
is canonical ASCII, exact single LF, rejects duplicates, nonfinite numbers,
floats and extra fields. The original row validator semantics are repeated
for the two permitted file slots; invalid payload/receipt fails closed.

The slot cap is measured on the full canonical slot object, not just rows.
Receipt capacity adds the maximum exact compact success-envelope overhead
(with the four-byte `null` placeholder subtracted). The normal Ansible frame
adds `changed`, `receipt`, `invocation.module_args.stage`, default JSON
separator whitespace and two LFs. Its exact byte length is checked before
return; a conservative upper allocation of twice the slot cap plus the
maximum fixed frame overhead remains below 1 MiB. Over-cap slots are discarded
in full as `ERROR/OUTPUT_LIMIT`, never truncated as success. Native short/FQCN
packaging tests check actual emitted frame lengths, including a >64 KiB real
synthetic file projection and the exact 256 KiB validator-legal serializer
boundary. S1 does not widen or allocate the existing 1 MiB aggregate handoff;
S2 must separately validate its actual frame/aggregate budget before joining
this stage. No bridge/registry/eligibility changes or release qualification
are implied by S1.

## S02: shared parser, restricted T candidate and remaining HOLD

The test-only G and production T output use the same `parse_effective` and
closed typed snapshot. Successful rows have exactly `{mode, setting, token}`,
mode G or T, lowercase canonical setting, original exact algorithm token.
Required lists: kexalgorithms, ciphers, macs, hostkeyalgorithms,
pubkeyacceptedalgorithms, hostbasedacceptedalgorithms, casignaturealgorithms;
gssapikexalgorithms is optional. Old `*acceptedkeytypes` names normalize to
`*acceptedalgorithms`; duplicate aliases are contradictions even if equal.
No raw unrelated output (accounts, addresses, path values, commands) is
returned. Nonzero rc or stderr, missing list, malformed/duplicate token,
modifier, wildcard, `none`, invalid encoding, absent final newline, over
16 KiB combined output or over 256 tokens rejects the entire result. A valid
list is explicit permission in that context only, not negotiation, loaded
host key, daemon reload or denial of any absent algorithm. Synthetic fixtures
are SYNTHETIC, not an actual G/T native result. Mode and context are in the
observation identity and mandatory companion; mixed mode slots are rejected.
Actual T positives are additionally refused by the controller qualification
gate; G can never be a NATIVE_COLLECTOR positive. G has no product command path.

The internal candidate `evaluate_native_t` is wired from the native slot but
requires the code-only `NATIVE_T_QUALIFIED` gate (false here), non-root and a
validated context. It constructs fixed `/usr/sbin/sshd -T -f <private config>`
and adds `-C <validated spec>` only for a named context. No shell, fixed
minimal env, closed child stdin, 23 s shared deadline plus outer bound, no
retry. The helper uses the existing descriptor-anchored readers to create a
fresh 0700 private directory with exclusive 0600 files. It requires explicit
fixed HostKey declarations in the main file before Include/Match, reads only
the matching validated public keys, removes comments, rewrites HostKey paths
to the copied public representation and preserves the approved Include
boundaries and sorted order. It rejects arbitrary paths, cycles/repeated or
empty Includes, unknown directives, user/group/host/exec predicates, agent,
external commands, unsafe or missing keys. The candidate subset permits the
recognized crypto directives, `Match all` or one Address/LocalAddress/
LocalPort condition and yes/no PasswordAuthentication/PubkeyAuthentication.
It does not accept a general OL configuration; any excluded directive means
UNKNOWN rather than silently removing it. The stage is cleaned before output
parsing; cleanup failure discards the result. Crash/outer hard-kill cleanup
and native execution containment are not yet proven.

This source transformation is a candidate, NOT proof of identical effective
settings or safety. `-T` additionally performs key checks; even `-G` cannot
be assumed safe across distributions, defaults, Includes, NSS and helpers.
QA #7141119955 failed general outside-file/exec isolation controls. Per
#7142316288 these do not require rebuilding a generic sandbox for a fixed
non-daemon development probe. Actual private-binary results are tracked in the
engineering report separately from the fixed product entry points; do not
infer -G/-C compatibility from -G alone. Actual T/-C public-only parity and
native dependency restrictions (private keys, agent, NSS/DNS, external files,
programs, network, child/temporary cleanup) remain unqualified. Neither the
Q nor T product gate may be enabled on parser/fixture/private-path results.
Synthetic FS and unit capture-boundary tests prove preparation/rejection and
cleanup logic, not the behavior of the native binary. No runtime restore or
new isolation platform is proposed. The historical T/-C requirement remains
a future qualification contract, deferred from V2.0 by the Owner-approved
scope above. Actual OL file-only source coverage and remaining required
safety/feature checks stay in the scoped #28 release verification; deferred
native acquisition stays unqualified and disabled.

## Mandatory paired Evidence and details (format 1.0.0)

`normalize_ssh(document, host_id, snapshot, source, observed_at, rules)` is pure
and returns `(new_document, details)`; existing Evidence 1.1.0, host, caller
source/time and the fixed #11 rules are required. No implicit version upgrade,
new run/host/time, endpoint, service, claim, finding, dispatch or persistence.
Producer `pqc-ssh-posture`, version `1.0.0`. Source kind NATIVE_COLLECTOR or
SYNTHETIC, with trusted origin_ref/input_sha256; no raw origin path. Existing
colliding asset or collection ID rejects instead of silently changing an
existing asset's backrefs. Future multi-collector asset merging requires an
explicit backref-preserving integration contract.

Each slot has a distinct ID-V1 collection scope. Native scope incorporates a
hash of its opaque context identity; slot order alone is not a context.
Actual recognizable client tokens give `RUNTIME_CAPABILITY supported=true`
within that client-query scope only. `client-kex`, `client-cipher`, `client-sig`
use exact #11 SSH_KEX, SSH_CIPHER and SIGNATURE classification. `client-key`
and `client-mac` have UNKNOWN taxonomy here: no certificate-key, signature,
cipher or KEM substitution. Missing lists never give supported=false. Static
config rows use ASSET_METADATA (observed source/setting name, version null,
asset/algorithm null); never an effective allow/deny. Shared effective rows
use EFFECTIVE_CONFIGURATION with setting, original token as effective_value,
and allowed=true for the exact context. KEX/cipher/CA signature use the
existing SSH_KEX/SSH_CIPHER/SIGNATURE taxonomy. MAC, host-key and public-key
authentication lists and unknown tokens retain UNKNOWN taxonomy; no inferred
negative, service asset or L4/L5. In this candidate the only accepted effective
positives are SYNTHETIC and cannot mix into a native run. Known key assets use
`asset_kind=public_key`, identity `sha256-<wire digest>`, stable only for a
stable host, otherwise run-scoped per ID-V1. ASSET_METADATA name is this
observed identity, version null, algorithm observation conservatively UNKNOWN
with original key type; key presence is not L1 package, L2 server, L3 allowed,
L4 negotiation or L5 usage. No fabricated service asset. Summary counts apply
to the exact scope. PARTIAL includes actual observations and a named gap;
NOT_SCANNED has no evidence, N/A has explicit applicability evidence.

The required private companion is an exact JSON object (no extras):
`detail_format`=`pqc-ssh-posture-details`, `detail_version`=`1.0.0`, `run_id`,
`host_id`, `source`, `observed_at`, `flags`, `platform_status`, `context_refs`,
`records`, `detail_sha256`. `records` (8 or 9) are in fixed slot order. Each
has `run_id`, `host_id`, `collection_id`, `slot`, nullable `context_ref`,
`state`, `reason`, nullable `rc`, `gaps`, `evidence_ids` (<=513), `evidence_ref`,
`observations` (<=512, slot-specific bounds above). An observation has exact
`evidence_id`, nullable `asset_id`, `evidence_ref`, typed `row` from the slot,
and `config_evidence_ids` (only for known public key, <=512; exact config
links). Summary evidence is included in collection-level IDs. The opaque
refs hash the compact JSON tuple of run, host, collection and evidence ID or
collection's ordered ID list, prefixed `ref-`. These refs are correlation
identities, not external file locators. All IDs must match actual Evidence.

`canonical(details)` is ASCII JSON (`ensure_ascii`, sorted object keys,
compact separators, no NaN); array order is preserved. `detail_sha256` is the
SHA-256 of those bytes with only that field removed. The unhashed body is
limited to 2 MiB; enforce the complete wire bound before loading from storage
(and reject duplicate JSON keys). `validate_details(document, details, rules)`
reconstructs the entire typed projection, identities, assets, evidence and
companion using the same rules. It verifies the hash and exact closed details,
all host/run/collection/evidence/asset associations, coverage and linked
config declarations against the validated document, allowing only the set
ordering canonicalization of Evidence. Recomputed hashes alone cannot repair
mismatched or cross-host evidence. Hashing ensures consistency, not source
authentication; the caller/storage trust boundary still applies. Do not treat
this companion as optional diagnostic text.

#9 must retain paired canonical Evidence+details with private 0600 files/0700
directories, manifest/hash and atomic publication. Portal/exports must rebuild
from the saved pair without reconnecting or guessing relations; formal
persistence and integration are outside this package. The existing legacy
roles/defaults/launcher/stubs/API/schema/taxonomy remain unchanged.
