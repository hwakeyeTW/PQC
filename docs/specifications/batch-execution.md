# Private native execution context and bounded batch (M0-07 S1/S2)

Issue #8 / proposal 7137701807 / dispatch 7138019670. This slice supplies an
internal controller context and a guarded native SSH command-construction
boundary. It is **not a live scanner or production release**. The reviewed S1 layer has
no command-line entry, production adapter, collector registry, report,
remote command runner or task scheduler. The existing launcher and its
12-field plan-only contract, fixed profile resolver, policy and rejecting
playbook stubs are unchanged. The S1 terminal boundary always rejects with
`LIVE_NOT_AVAILABLE`; a test-only instrument may observe the guarded boundary.

## Context and input boundary

The trusted internal caller selects the approved executable Inventory script
and supplies the same normalized request shape produced by `pqc_scan.py`.
The request is revalidated against the original scope parser, including
literal host/group selection, deduplication, limits and collector flags.
Public plan JSON, invented target lists, extra-vars and Active are not an
execution grant. There is no new supported invocation or user-configurable
adapter. All-disabled remains a valid passive decision, not scan success.

The exclusive worker uses the native InventoryManager, DataLoader and
VariableManager. It requires script-only/fatal parse settings to be in
place before importing Ansible, memory fact cache, trusted fixed plugins,
no extra-vars and no SSH agent in the S1 worker. The native script plugin's
command boundary is replaced only during the single inventory load with the
existing bounded command primitive: aggregate 30-second provider deadline,
32 MiB stdout budget and per-command bounded stderr, strict JSON and fixed
error reasons. Native `--host` fallback is allowed only once per host after
`--list`. The same native inventory/variable objects are retained. The
provider must be trusted not to detach; same-group child cleanup is checked.

The native graph is projected only into literal groups/hosts and relevant
flag/reserved fields; native effective variables retain precedence. The
original `resolve_targets` and `profile_plan` establish the fixed scope and
per-host decisions. Full hostvars, credentials, raw diagnostics, SSH options,
addresses and file paths must not be serialized or exposed to callers. The
private context stores only internal objects and returns no public grant.

## Native binding and guard

This candidate uses private Ansible APIs pinned to the development runtime
2.19.11. It constructs fixed native Play/Task objects, resolves a PlayContext,
and calls the native TaskExecutor option resolver on a built-in SSH
connection. No arbitrary play/task/role/collector can come from Inventory
or the request; no facts, delegation, local connection or become is allowed.
The fixed raw-task witness is never executed on a managed host in S1. Native
connection plugin `_build_command` constructs the actual SSH argv, and the
same connection object's `exec_command` enters the guarded `_run` boundary.
Preflight checks the whole target set before any boundary can be reached.
At the boundary, the native graph/flags/decisions, provider identity,
connection argv and effective SSH proof must agree with preflight. Any
missing proof, unexpected host or change is denied; S1's terminal stop does
not call the original native `_run`.

### B compatibility candidate (Draft PR #70, R2 review pending)

The B candidate retains native SSH only, trusted `/usr/bin/ssh` (or the
same executable found via PATH), the private Ansible context and the hard
transport stop. It validates the raw option vectors and native control-path
options before the actual builder, binds them separately from the consumed
argv, and makes a private per-Connection normalization to
`ControlMaster=no`, `ControlPersist=no`, `ControlPath=none`. Normalization
precedes `_build_command` on the retained connection and actual native
worker; raw drift is denied even when normalized argv would be unchanged.
The temporary private connection options are restored after the builder.
This does not inspect, connect to, remove or create a mux socket or directory
or change the operator's Ansible/SSH configuration.

An explicit absolute `-F` keeps its native root-selection semantics. The
candidate closure reads only bounded regular files using directory-relative
no-follow opens, validates literal nonexecuting syntax before native
parsing, and fingerprints file identity and bytes, ordered Include edges,
absence and glob enumeration. Limits are 32 regular files, depth 8,
256 KiB aggregate and 64 KiB per file. The local conservative implementation
also bounds expansions to 32 and enumerated directory entries to 256;
accepted literal ControlPersist durations, including compound literals
validated against the native parser, are at most seven days. The latter
are provisional conservative implementation choices, not broader
compatibility guarantees. Safe absolute Include paths and relative Include
source roots are restricted; lexical globs are evaluated in verified C-like
locale, and `Match final all` is the only admitted Match form. Unknown
syntax, arbitrary links, unsafe owners/modes, commands and host-key
downgrades remain denied. No source bytes or native output enter the
terminal manifest.

Each proof uses a new 0700 private `/tmp` directory and exclusive 0600
regular files. The simple explicit source remains byte-exact; the closed
Include graph uses private filenames preserving order and source scope.
The implicit composition uses ordered user then system sources. The
qualified-client synthetic source-selection oracle retains native first-set
precedence, Include roots and Match final reparse semantics. A no-mux prelude applies to every
snapshot consumer when needed. Bounded `ssh -G` checks destination and
successive literal ProxyJump children with the same snapshot, including
child port/user and remaining jump prefix. Every consumer checks the
original closure fingerprint, and the proof checks it again before return.
Restored transient changes cannot change the private consumer bytes and
now also deny on changed source identity. Creation, drift or reported
cleanup failure denies; this retains the existing trusted UID assumptions.
The per-consumer timeout is at most five seconds and remaining guard time.

Implicit source qualification uses private, explicit client-source
contracts. The development contract is the exact Debian amd64
`openssh-client` package `1:10.0p1-7+deb13u4` (package SHA-256
`8fff343654f86c3b3266f94cd338c7b4da2e386da029327815118ea00bce03b9`;
original signed-package evidence in Issue #8, comment 7140990021).
The 1,047,584-byte ELF has SHA-256
`af3b04ec5653755032fc18ad02445e4e51170e75d8bac4265647d423caa9a83e`.
The same package supplies `/etc/ssh/ssh_config`, `ssh(1)` and
`ssh_config(5)`. Its shipped manuals identify the passwd-home user
configuration, the system configuration and first-set order; the shipped
configuration is part of that package evidence. This is a build identity
contract, not a version-string or OS-minor-version inference. The fixed
client must pass owner/mode, no-follow identity, exact-size and digest
checks; the qualified build, binary identity and native passwd-home
source selection enter the closure fingerprint. Unknown or changed
clients fail closed (`SSH_IMPLICIT_ROOT_UNQUALIFIED`). There is no product
binary or root override.

For Oracle Linux 9, the installed-package contract uses the trusted local
OS/admin and RPM database rather than a per-release ELF allowlist. Oracle's
client configuration documentation identifies the system and per-user
configuration entries. Oracle ELSA-2026-13381 (8.7p1) and ELSA-2026-19219
(9.9p1) identify the official package families; Oracle Linux 9 documents
RPM 4.16 with SQLite. This is not an inference from the managed host OS or
an assertion that every Oracle package has been independently verified.
The controller's fixed `/etc/os-release` (regular or stock link to
`/usr/lib/os-release`) must identify `ol` major 9. The fixed `/usr/bin/ssh`
and `/usr/bin/rpm`, standard system `rpmrc` and macros, and `/var/lib/rpm`
SQLite database and known sidecars must have trusted ownership, no-follow
identity and non-writable-by-other-users modes. A fixed, sanitized, bounded
`rpm -qf` query of `/usr/bin/ssh` uses the fixed DB path, explicit system
macro inputs, SQLite backend and no plugins; no verify scripts, package
inventory dump, installation, network, user macro or caller-controlled
path is used. The query returns one package's typed file metadata, not
contents of its other files. Exactly one `openssh-clients` package must
match Oracle America, the 8.7p1 or 9.9p1 version family, EL9 release,
controller architecture, valid epoch and matching `openssh` source RPM.
The package must record the system config and exactly one SSH binary,
whose size and SHA-256/384/512 file digest must match the selected bytes.
Executable reads are bounded to 16 MiB, OS identity to 16 KiB, system
macro input files to 256 KiB each; query output is bounded to 64 KiB per
stream and at most 256 file rows. One query has at most five seconds
within the existing remaining guard, reserving cleanup time. The actual
OS, tool, DB/sidecar and binary identities and validated package metadata
enter the original closure fingerprint. A destination/jump proof reuses
only the metadata for the same freshly rechecked state; each new proof
and dispatch qualifies afresh, without a TTL or per-hop RPM process.
Unknown, changed, unsupported or ambiguous state fails closed. The local
RPM database is trusted OS inventory, not independent package-signature
attestation. Actual installed OL9 binary, RPM/DB and complete stock
configuration qualification remain formal-environment NOT_TESTED.
Public source references:
- https://linux.oracle.com/errata/ELSA-2026-13381.html
- https://linux.oracle.com/errata/ELSA-2026-19219.html
- https://docs.oracle.com/en/operating-systems/oracle-linux/openssh/openssh-ModifyingOpenSSHServerConfigurationFiles.html

Only the OS-managed SSH and crypto-policy roots (`/etc/ssh`,
`/etc/crypto-policies`, `/usr/share/crypto-policies`) may supply a
qualified file symlink. Production traversals require root-owned,
non-group/world-writable directories and final regular files; links
require trusted owner, single link and pinned parent, and include their
identity and literal target in the graph. Crypto-policy link targets
are restricted to client `openssh.config` and `openssh.txt` names.
Absolute targets or unambiguous relative targets with leading parent
components must remain in the same closed set of managed roots. Directory
symlinks, cycles, dangling or foreign targets, unsafe owner/mode and
secret-name paths are rejected before any native parser. Link traversal
is bounded to eight hops and 32 total link traversals per closure without
increasing the existing Include expansion, bytes, files or guard limits.
The native consumer receives the validated regular-file bytes in the
same private snapshot, not the original link. Link and target identity
or byte drift invalidates the proof, including retarget-and-restore.

Stock configuration qualification admits `SendEnv` solely as a syntax
and effective-pattern proof. The same validator checks the entire closure,
raw option groups and actual consumed `-o` argv. Literal names are LANG,
LANGUAGE, LC_ALL, LC_CTYPE, LC_NUMERIC, LC_TIME, LC_COLLATE, LC_MONETARY,
LC_MESSAGES, LC_PAPER, LC_NAME, LC_ADDRESS, LC_TELEPHONE, LC_MEASUREMENT,
LC_IDENTIFICATION, COLORTERM, NO_COLOR and XMODIFIERS, plus exactly the
LC_* pattern. The same allowed names/patterns may have a leading `-`
for native removal semantics. Preserve order, duplicates, Host/Include
and Match final behavior; do not expand patterns or consult local values.
At most 32 tokens per directive, 128 per expanded closure and 128 across
consumed option groups; unknown names/wildcards, interpolation, assignment,
SetEnv and malformed syntax remain denied. `HashKnownHosts` admits only
native yes/no. Both settings are included in the actual destination and
jump effective proof and raw/source drift detection. The `-G` proof child
has a fixed minimal environment, does not inherit the caller's environment,
does not send any variables and does not read or write known_hosts contents.
HashKnownHosts does not authorize a host-key policy downgrade or any write.
The earlier B blanket rejection of `GSSAPIAuthentication` is superseded
only by the restricted T1 contract below; unsupported values and all
unqualified transport modes remain denied.
The two prior same-package stock defects are covered by real `-G` comparison
with the validated snapshot. The OL9 engineering route is tested using
synthetic typed RPM metadata through a real bounded local process and the
approved actual native client; this does not claim an OL9 ELF/RPM execution
or full stock configuration coverage. The fixed product client entry and
actual Controller configuration remain NOT_TESTED pending release QA.

Arbitrary symlinks, unsafe Includes, Match exec, external commands,
forwarding, unknown directives and unsupported syntax remain denied.
No adapter/live grant is added. A future real transport must consume the
same private closure while its files remain alive, prove a safe exact
minimal environment for the destination and every jump (the LC_* pattern
is not an arbitrary environment transmission grant), and validate
known_hosts/host-key verification and write side effects independently.
The earlier B proof-only lifetime is superseded by the T2a contract below.
T2a retains `LIVE_NOT_AVAILABLE`. Engineering delivery is not independent review,
formal OL support or release acceptance.

The S1 layer alone does not assert a 15-second complete
handshake/chain deadline or 30-second remote command termination. S2 below
implements and exercises those bounds on the restricted synthetic path. It also cannot guarantee DNS aliases are never local,
configuration files cannot be changed by the trusted controller administrator,
or arbitrary plugins/provider code cannot bypass the trust boundary.

## Development verification and current limitation

Use the approved isolated R1 development runtime, no network, test-only
synthetic inventory, no real SSH or production credentials:

```
python -I -B -m pytest -q -rs -p no:cacheprovider tests/integration/test_batch_context.py
python -m py_compile tools/batch_execution.py tests/integration/test_batch_context.py
```

The focused tests include inline/lookup native context, native group/host
vars, change-on-second-load trap, literal scope and profile precedence,
provider error/duplicate/output/timeout/residual process rejection, forged
request, native option rejection, actual fake SSH subprocess positive
control and a test-only instrumented native `_run` boundary. The latter
uses a bounded synthetic `-G` snapshot reader; it is not a proof of actual
OpenSSH option consumption. A separate required test must
exercise real `ssh -G` on the synthetic configuration and then the guarded
native boundary. If OpenSSH is absent, the test confirms fail-closed and
records NOT_TESTED; this is an S1-02 HOLD, not a successful S1 acceptance.
The validated-snapshot cases use actual bounded synthetic child file reads
at each destination/jump consumer, test permanent and transient edits and
verify byte-for-byte input, mode, unchanged argv options/order, cleanup and
fail-closed behavior. The native guard case retains the actual Ansible
context/argv and terminal `_run` stop while substituting synthetic `-G`
records and the fixed-binary availability check in the test only. These
cases do not replace the required real OpenSSH effective-config proof.
The B tests additionally exercise native parser field equivalence (except mux),
ordered closure, caps and denials, retained connection and native synthetic
worker consumption, and raw-option drift. The source-qualification tests
exercise the real digest/identity resolver with the approved native ELF,
unknown/changed builds, passwd-home selection, absent-root and late
binary drift; managed-link fixtures exercise the same bounded resolver
with controlled owner and roots, including native worker consumers and
retarget/target drift. A private verified client path is a test-only seam,
not a product fixed-path proof. The two identified SendEnv/HashKnownHosts
stock defects are resolved at the engineering level. The B candidate is
pending R2 review; complete official OL9 stock configurations, the installed
client path and actual Controller qualification remain NOT_TESTED.
The existing plan-only CLI gets one directly relevant synthetic check; no
historical full-suite rerun is required. Any release/production validation
remains Issue #28. Owner-approved restricted development (A/B/C, 7143603231)
and fixed-N S1 R2 PASS allow the separately dispatched S2 work (7148366223).
They do not close the original real SSH proof or compatibility gap.

## S2 private execution API (B04-B06)

The supported internal integration seam is deliberately small:

```python
# Existing trusted, normalized S1 request; never a serialized READY plan.
ctx = _Context(approved_inventory_script, normalized_request)
rc, manifest = execute_batch(ctx)
validate_terminal_manifest(manifest, rc)  # returns None or raises Denied
```

A context is single-use for execution. The caller must be the exclusive
trusted Linux controller worker, not an arbitrary thread or external JSON
consumer. Reuse the original InventoryManager, DataLoader and VariableManager;
never reload the inventory or derive targets from a callback. The target
set, request, flags, resolver decision and source identity are rechecked.
Preflight Denied(2/3/4) is a rejection, not a successful or partial run.
The fixed `_passive_adapters()` registry is empty in the shipped S2 core;
`_restricted_connection()` always rejects live execution. With no eligible
adapter, the invocation returns rc 6, all hosts NOT_ATTEMPTED, and
NO_EXECUTABLE_COLLECTORS. No environment, Inventory, CLI or manifest field
can register a callable, choose an arbitrary command, or authorize SSH.
The public plan-only launcher and both playbook rejection stubs are unchanged.

The isolated tests replace those two private functions with fixed synthetic
implementations, and substitute the unavailable real OpenSSH proof with a
synthetic proof. This does not create a production adapter, a real transport
or a supported override. There is no attempt to turn S1's fixed stop into
an SSH authorization. S1 `_boundary()` and `_stop_s1()` are retained. The
actual native argv consumer is guarded again before the restricted witness
can enter the private adapter bridge. The original SSH `_run` is never
called. An invalid connection/task/host, altered argv, source, flags or
proof rejects the dispatch. There is no localhost transport fallback.

### Native scheduling and resource contract

The private fixed-task driver uses core 2.19.11 TaskQueueManager and the
actual StrategyBase `_queue_task`, native WorkerProcess and TaskExecutor,
with a fixed raw witness `:` and the built-in SSH command constructor.
It does not run a general PlaybookExecutor, arbitrary playbook or strategy
result thread. The driver owns the bounded waves and closed native result
queue. Each wave has at most `min(forks, 2)` selected eligible targets;
workers are joined/reaped before the next wave. Frozen manifest targets
include every expected host, even if no adapter is eligible for it. The
native task/variable resolution and guards do not use a second Inventory.
The worker's connection guard checks the consumed task and instance as
well as the actual command argv; the only successful restricted witness
returns a typed host result from the synthetic adapter bridge.

- At most 10 targets, forks 1 or 2, serial 2. Provider cap: 30 s, original
  bounded S1 output and cleanup. The initial native projection (including
  no-adapter/all-disabled cases) and whole-context preflight each have a
  30 s cap. Parent guard, task variable construction, native scheduler
  setup and queueing each use a bounded phase capped by the remaining
  aggregate and outstanding worker deadlines. Actual child guard: 30 s.
  Before-dispatch projection/preflight expiry is a Denied(3) rejection;
  caught cancellation produces rc 7 without inventing a host attempt.
- One restricted connection phase per attempted host, 15 s aggregate,
  not 15 s per stage or jump. A timeout reported by a trusted synthetic
  connection with confirmed cleanup is CONNECTION_TIMEOUT; a controller
  deadline without that receipt is REMOTE_CLEANUP_UNCONFIRMED.
- Each eligible passive collector is called at most once (no retries).
  Command deadline 30 s, including remote-side termination grace. The
  trusted adapter must use the bounded runner; controller return is
  additionally limited to 31 s. A missing return is not remote proof.
- Per-worker budget is `30 + 15 + 31 * eligible_slots + 2 + 5` seconds.
  The absolute invocation budget is anchored before initial projection:
  60 s plus the sum over eligible hosts of `60 + worker_budget`, plus 5 s.
  Each scheduler phase and poll is also constrained by the earliest
  outstanding worker deadline. A callback never cancels that deadline;
  the exit grace is at most 2 s and cannot extend it. The deliberately
  conservative aggregate sum is independent of observed parallelism.
  Local TERM/KILL/join is bounded to 2 s per cleanup attempt; a final
  cleanup attempt may follow an uncertain receipt. Owned queue/lockfile
  closure is separately bounded. Native fork receipt publication is a
  narrow trusted critical section: cancel/expiry is latched until the
  receipt can be recorded, then no more work is dispatched. These are
  engineering limits for the trusted runtime, not hard real-time OS
  guarantees or proof of remote termination.
- Native worker result IPC is closed and limited to 3500 bytes per
  message, including the target/task identity. Only the fixed typed result
  may cross it; arbitrary callback diagnostics, prompts, raw stdout/stderr,
  hostvars and task objects are not serialized as batch results. Queue
  input is checked again on receipt. Foreign, duplicate, out-of-order,
  malformed, missing or inconsistent results stop new dispatch. A valid
  callback is provisional until normal exit, join/reap and absence of
  residual process groups are observed within its limits. One lifecycle
  check drains callbacks and checks worker exits, grace and deadlines
  before new dispatch, after guard/vars and at the actual native fork
  boundary, and while waiting. Already observable faults prevent further
  forks. Native queue errors after a real fork retain ownership and the
  actual attempted host; a queue failure before fork is not an attempt.
- SIGINT/SIGTERM stop new dispatch and trigger bounded controller cleanup.
  Install cancellation before the first projection; restore signal
  handlers, timer, mask and subreaper state on exit. Do not replace an
  externally installed interval timer.
  Major guard, unknown remote cleanup, invalid result and controller
  worker/deadline/cleanup faults also stop new dispatch. Ordinary confirmed
  per-host collection or connection failure does not stop remaining hosts.
  No claim is made that killing the controller or its transport terminates
  a remote command.

### Independent remote-side primitive

`pqc_bounded_execution.run_bounded(argv, *, timeout_s=30)` is a private
module_utils helper, not a module or public command service. Its canonical
Collection and standalone mirror are identical. A trusted adapter uses
fixed installed absolute argv, no shell, no Inventory-derived command,
no daemon/detach, no privilege elevation. The runner is foreground,
dedicated, Linux, single-threaded main process. It rejects malformed argv,
more than 32 arguments or 8192 encoded bytes, non-finite/unapproved budgets,
and limits narrowed by trusted code only (0.5 to 30 seconds).

It measures its own monotonic deadline without a heartbeat; a child starts
in its own process group with minimal environment and no input. A selector
reads combined stdout/stderr at a hard 16 KiB total limit (overflow fails,
never returns truncated success). Reserve up to one second within the
budget for TERM, a maximum 0.25 s TERM grace, KILL, and direct/adopted
same-group descendant reap. A Linux subreaper verifies leader exit and
absence of the group. Residual descendants after leader exit fail even
if rc was zero. A cleanup failure returns REMOTE_CLEANUP_UNCONFIRMED,
`cleanup_confirmed=False`; no output is accepted as success. Only
COMMAND_OK has usable stdout/stderr, and its rc must be zero. The returned
`CommandResult` has `reason_code`, `rc`, `stdout`, `stderr`,
`cleanup_confirmed`. The trusted collector converts that receipt to a
closed typed result, not raw data in the terminal manifest. There is no
retry, install, modification or general-purpose sandbox. A malicious
program that detaches/moves groups, a killed worker, inaccessible OS or
machine failure is not proven safe by this primitive. Actual SSH chain,
remote worker survivability and termination on OL must still qualify
before any real transport/adapter becomes available.

### Terminal manifest v1

A successful preflight yields a single in-process `(rc, manifest)` result;
the fixed top-level keys are exactly:

| Key | Contract |
| --- | --- |
| batch_manifest_version | integer 1 |
| target_ids | sorted unique literal selected names (1..10) |
| target_count | exact length of target_ids |
| limits | max_hosts, forks, serial=2, ssh_timeout_s=15, command_timeout_s=30 |
| profile | baseline or extended |
| run_state | COMPLETE, PARTIAL, ERROR |
| reason_code | fixed run outcome or stop reason |
| hosts | one terminal row per target in target_ids order |

Each host has exactly `target_id`, `host_state`, `attempted`, `reason_code`,
`collectors`. The eight collector rows are sorted by fixed legacy flag ID;
each has exactly `collector_id`, `requested`, `state`, `reason_code`, `rc`,
`collection_ids`. `requested` is the frozen effective Boolean, not a
claim of execution. rc is null or a bounded signed process result; collection
references are sorted distinct `c-` + 64 lower-case hex, at most 8 per slot
and 16 per host, globally nonduplicate and subject to the message bound.
The synthetic adapters have empty references. Store/Evidence integration
must verify actual source documents and refs; this shape validator alone
cannot establish authenticity or scan authorization.

Host COMPLETE requires all requested slots to be COLLECTED or evidenced
NOT_APPLICABLE. A valid acquisition plus a gap is PARTIAL. Attempted without
valid acquisition is ERROR, and unconfirmed cleanup overrides partial data
and remains ERROR. Only a confirmed connection failure yields UNREACHABLE.
No dispatch is NOT_ATTEMPTED. Disabled slots are NOT_SCANNED/DISABLED;
requested unavailable/stopped slots remain NOT_SCANNED with a fixed gap.
There is no active TLS dispatch. Native result association uses the exact
started host and task UUID. A started worker with no acceptable terminal
result is ERROR/OUTCOME_UNKNOWN (or a more specific fixed stop reason),
never inferred UNREACHABLE or COMPLETE. If a worker reports then exits
abnormally, validated slot observations may be retained but not its
provisional successful host state. In particular, a provisional connection
failure becomes an attempted ERROR with the controller fault reason if
normal worker exit or cleanup is unconfirmed. Its requested UNREACHABLE
rows become ERROR/OUTCOME_UNKNOWN with null rc and no references; disabled
rows and genuine other observations retain their typed semantics. No raw
collector data, stderr, transport
addresses, credentials or exceptions are part of this manifest.

| rc | Result |
| --- | --- |
| 0 | Normal completion, nonempty and all hosts COMPLETE |
| 5 | PARTIAL (one or more COMPLETE/PARTIAL hosts, not complete) |
| 6 | ERROR, no COMPLETE/PARTIAL host (including zero dispatch) |
| 7 | Caught SIGINT/SIGTERM, priority over 5/6; never run COMPLETE |

All summaries derive from actual terminal rows. The validator recomputes
run state/rc and checks the closed shape, flags, counts and unique refs.
A stop reason is independent of host coverage. This is a synthetic batch
result contract, not Evidence, scan readiness, report storage, a recovery
journal, a release QA verdict or an alternative live entry point. #9 S2
and #57 I1 may consume the actual API only after the required Planner/Owner
integration decision. No storage is implemented in this module. The
separately approved I1a private producer-aware path is described below;
it does not change the V1 contract.

### Focused S2 verification and limits

```
python -I -B -m pytest -q -rs -p no:cacheprovider tests/integration/test_batch_context.py tests/integration/test_batch.py
```

The original S1 test file is unchanged. New tests exercise the actual
native worker queue, short/FQCN loader and syntax/isolated execution, observed
fork overlap and waves, 10/11 host limit, confirmed synthetic connection
failure, all-disabled/unavailable adapters, callback/worker failures, caught
signals, and a separate remote surrogate whose command survives transport
loss until its own 30-second deadline and reaps child/grandchild processes.
The R1 lifecycle regressions retain all original tests and exercise native
fork barriers, abnormal exit with/without a callback, callback followed by
an earlier individual deadline or exit grace, initial native projection
timeout/cancellation with or without eligible adapters, scheduler setup
and partial-start failure, timer/handler restoration, and uncertain cleanup
of a connection-failure callback. Faults are injected only in trusted
synthetic tests, including reported cleanup uncertainty after actual safe
reaping. The two-stage connection surrogate exercises the full 15-second budget.
Both are synthetic proof, not real SSH transport qualification. The B
candidate has controlled-source native parser/builder evidence and the two
identified stock directive corrections; R2 review remains pending. Complete
official OL9 stock configuration, installed-path and actual Controller
qualification remain NOT_TESTED.
Actual fixed-path `ssh -G` and real SSH transport remain unqualified; live
execution remains hard closed. Actual
Controller/OL9.7-9.9, legitimate native SSH/ProxyJump, remote lifetime,
performance and offline deployment are required release QA (#28).


## I1a private Producer-aware V2 (R2)

The separate `execute_producer_batch(ctx, rules)` entry point uses the
same frozen context and native scheduler/guard/worker lifecycle. The real
producer registry and real transport remain closed. It returns
`(rc, manifest, bundle)` for the restricted synthetic path only. The V1
`execute_batch(ctx)` path and its V1 validator/8-per-slot/16-per-host
reference limits remain unchanged; V1 never consumes a V2 receipt.

See [collector integration](collector-integration.md) for the closed V2
outcomes, exact producer-scope/Evidence association, R2 5+P/38+P capacity,
and private typed-handoff contract. The native IPC is still at most 3500
bytes per message; it carries a small length/hash/identity receipt rather
than collection references or typed projection bytes. The private
0700/0600 per-host slot has a hard 1 MiB cap and ten hosts have a hard 10 MiB
aggregate cap. The original 16 KiB raw command output limit is independent.
No raw output, arbitrary paths, snapshot, or assessment is added to IPC.

Only confirmed normal worker reap and validated receipts establish a safe
terminal. Duplicate receipts invalidate that host terminal while preserving
validated observations, and stop subsequent dispatch; a malformed receipt
never becomes Evidence. The V2 close/final normalization phases remain
bounded, including caught interrupt handling. Platform prerequisite is
separate from the eight flags and is not counted as requested-scan success.
V2 is not a public CLI, a V1 fallback or a persistent store interface.
The restricted Platform P2 extension is below; other I1b/I2 work and
formal compatibility/security/release qualification remain separate,
with no live opening.


### I1b Platform P2: bounded stage execution

The fixed private Platform stage type extends only the restricted V2
native worker path (#7169477310, #7169696850). The original native raw
COMMAND witness still intercepts `_run` exactly once and never invokes
original SSH. No public driver, path, host, argv, command, timeout or
transport selector; no new requested flag. V1, its manifest validator and
old single-call synthetic producers keep their original budgets and
reference limits. Both real registries are empty and
`_restricted_connection` remains a hard deny. See [collector integration](collector-integration.md) for exact order, gating and bound receipt shape.

Before every fixed stage, use the same actual native host/task UUID,
no-log/no-become context, frozen Inventory projection/source identity,
preflight native bindings and effective SSH proof, and recheck the actual
consumed connection/raw argv. Packaging and these checks share one guard
budget; after the bounded synthetic connection witness, recheck immediately
before the one-use launch gate. Do not call a second raw witness, reload
Inventory, change SSH settings, enable mux, or run original SSH `_run`.
Any observed identity/guard drift denies subsequent launch.

Fixed seconds: G=30 guard (including packaging), S=15 connection,
C=30 independent target command (including cleanup), return=1,
worker exit grace=2. Each stage has at most G+S+C+1=76 seconds. Three
stages plus one cumulative 30-second Platform validation allowance give
258 seconds for the explicit staged Platform producer, not for an
individual command. Metadata operations share one P1 stage deadline;
inner RPM27s and independent outer30s stay unchanged. All other producer
budgets, including the legacy single-call Platform, remain 31 seconds.
The host budget remains G+S+sum(producer budgets)+grace+5; at all five
producers the staged maximum is 434 seconds. The absolute invocation
budget remains 2G+sum(2G+host budget)+5 (5005 seconds for ten such hosts).
These are conservative scheduling bounds, not elapsed-time guarantees;
the existing bounded teardown/final validation is separate.

Per-stage and cumulative validation deadlines take the minimum of their
own fixed end, host and producer end, invocation end and current wave
limit. A launch must have room for the complete independent 30s plus 1s
return. The private shared-memory wave lease has bounded lock acquisition,
controller-owned stop and per-active-worker deadline slots and a pending
stage marker. It is not external configuration or a new persistent wire.
Controller synchronizes the earliest outstanding worker and exit grace,
including immediately after a validated receipt, before further receipt
normalization. Active worker slots only decrease until confirmed normal
exit; removing a confirmed peer never extends an already started phase
or command deadline. A worker checks the current lease before every
stage and at its one-use launch gate, then checks completion before the
original command end. The controller enforces the earliest outstanding
limit even while a peer is blocked in a stage. Insufficient time denies
launch rather than granting a new interval. The existing fork barrier,
active phase shortening, external/nested timer rejection, SIGINT/SIGTERM
priority, RC5/6/7 and signal restoration remain. A stop does not authorize
late normalization or a subsequent successful terminal.

P1 `start_new_session` creates a separate target command group; a normal
Controller WorkerProcess exit or `_stop_workers` cannot certify its cleanup.
The trusted local engineering launcher uses actual native AnsiballZ
packaging and an independent supervisor in a separate session with P1's
unchanged bounded helper. On consumer loss, controller cancellation or
peer stop, do not kill the only target cleanup supervisor. The pending
marker is cleared only on independently verified matching completion and
cleanup; a missing, foreign or uncertain completion remains fatal, even
when the Controller group has exited. The controller does not wait for a
late receipt to turn that host into success. Tests independently reap all
owned local supervisors and verify descendant group disappearance, including
shortened test-only timeout, actual WorkerProcess loss, caught interrupt
and peer fatal stop. Local surrogate cleanup is not proof of real remote
SSH transport or crash/power-loss cleanup. Real transport and formal
Controller/OL9.x safety, performance and offline qualification remain
closed/NOT_TESTED (#8/#17/#28).


### I1b O2 — private native worker lifecycle and bounds

A worker's original Platform lifecycle may transition only once to the
OpenSSL staged lifecycle after validated Platform completion with the
same snapshot object, confirmed lease cleanup, frozen flag plan and
numeric UNVERIFIED platform status. The task UUID, target, run, host
deadline and shared wave lease are never renewed. Only the fixed next
producer deadline, canonical ordinal cursor and cumulative validation
reserve are initialized anew. A disabled or noneligible OpenSSL family
never causes an O1 stage. The existing raw native witness, actual consumed
connection proof, pre/post packaging guard, independent synthetic
connection witness, one-use launch gate and no-log/no-become boundaries
are retained; original SSH execution is not enabled.

Per stage: G=30 s shared packaging/guard budget, S=15 s independent
connection witness, C=30 s command including cleanup, and 1 s return
reserve, total 76 s. Launch still requires at least C+1 s under the
remaining stage, producer, host, wave-earliest and absolute deadlines.
A clean completion does not authorize a late result or extend a phase
already begun. Platform-only budget remains 3*76+30=258 s. Requested
staged OpenSSL uses the fixed conservative 7*76+30=562 s even for
package-only or runtime-only selection. Other producers remain 31 s.
Legacy callable and V1 budgets are unchanged.

The maximum five-producer host budget is
30+15+258+562+3*31+2+5=965 s; for ten eligible hosts the absolute
invocation bound is 60+10*(60+965)+5=10,315 s. These are upper accounting
bounds, not an SLA, expanded command timeout or production qualification.
Fork/serial remains at most two. Fatal stops and cleanup uncertainty
prevent further stage/host dispatch under the existing shared lease and
worker ownership rules. Wrapper, outer and inner return codes are not
interchangeable. V2 accepts the new guarded staged OpenSSL fatal outcome
only with no OpenSSL collection references; legacy producer records and
V1 shape stay closed. Real transport and OL9 release verification remain
outside this slice.



### I1b CP2 — private native Policy stage lifecycle and bounds

CP2 is an exact private staged producer, not a public adapter or a live
transport. It requires the actual native P1 worker, original run/target/task
UUID, same validated and independently clean Platform snapshot object, and
frozen Policy flag. If OpenSSL is selected on that eligible host, the actual
staged O2 lifecycle must have completed cleanly (including a legal confirmed
ordinary failure) before Policy. A generic Platform or mixed generic OpenSSL
cannot authorize CP2. Disabled Policy, fatal earlier producer, wrong binding,
replay or incorrect ordinal cannot start an additional stage. The validated
Platform/tool evidence determines the fixed reader/show plan; no caller can
supply a path, argv or alternative plan.

The existing guard and ownership protocol is retained. The 30 s guard
includes packaging and both guard checks, the independent connection
witness is at most 15 s, and the independent CP1 stage including cleanup is
at most 30 s plus 1 s return reserve. Each stage has a 76 s upper bound.
The worker admits at most reader and one mutually exclusive show stage;
the Policy producer budget is 2*76+30=182 s including one cumulative
30 s validation allowance. Only explicitly staged Policy substitutes
182 s for its original single-call 31 s budget. P1 remains 258 s,
O2 562 s, SSH and Cert 31 s each. With all five staged/legacy producers,
the producer total is 1064 s, the host bound is 30+15+1064+2+5=1116 s,
and the ten-host invocation bound is 60+10*(60+1116)+5=11825 s.
These are conservative internal bounds, not expected execution time or a
new per-command allowance. Original V1 and legacy callable budgets remain.

The existing host, wave-earliest and absolute invocation limits only
shorten a begun phase. Check room for the full 31 s before the one-use
begin, recheck the actual native binding and remaining deadlines, and
retain the pending marker until matching independent completion/cleanup
is verified. A launcher exception cannot assert clean completion; an
uncertain inner cleanup does not clear pending even with a clean outer
receipt. A confirmed ordinary failure also checks its command deadline
before permitting the next fixed stage. Any observed fatal stops further
stage/producer and new-host dispatch; existing worker/supervisor cleanup
and signal/RC semantics remain. Completed producer data is retained only
through a valid handoff; worker loss does not authenticate partial memory.
The closed Policy-specific frame limit is not a larger native queue or
handoff. V2 accepts its private staged fatal context with no Policy refs;
the default offline/legacy normalizer and C1 contract remain unchanged.
See [collector integration](collector-integration.md).

The proposed focused tests use private synthetic fixtures, not real managed
hosts or SSH transport. Engineering acceptance requires actual native
worker/AnsiballZ/guard/cleanup evidence; source implementation alone is not
a PASS. Formal Controller/OL9.x qualification remains separate under #28.
Both registries remain empty and LIVE_NOT_AVAILABLE is unchanged.

### I1b SSH S2: fixed private native worker extension

A selected staged SSH adapter requires the actual same-worker P1 validated
snapshot and completed legal staged O2 and CP2 results whenever selected.
The registry denies a generic selected prior producer before connection.
An eligible SSH worker issues only config ordinal 0 and keys ordinal 1,
from the frozen flags, in that order (keys-only still uses ordinal 1).
An unknown or out-of-scope Platform produces the original exact typed gap,
not an SSH launch. Empty plans and clean ordinary prior outcomes preserve
their existing staged grammar. Every stage is bound to the same run, target,
Task UUID and exact issued binding object. No supplied path, argv, root,
context or alternate executable is admitted. Both registries remain empty.

The existing 30 s guard, 15 s synthetic connection witness, 30 s command
and 1 s return reserve give 76 s per stage. SSH has at most two stages and
one cumulative 30 s validation allowance: 182 s only for the explicit
staged adapter. P1/O2/CP2 remain 258/562/182 s, and Cert remains the 31 s
legacy surrogate. The all-five producer/host/ten-host invocation bounds
are 1215/1267/13335 s; without Cert they are 1184/1236/13025 s. The original
legacy and CP2-only budgets are unchanged. These are conservative internal
bounds, not execution duration estimates or additional per-command time.
A new producer cannot extend the host, wave-earliest or invocation deadline.
The one-use gate requires room for the full command before launch, and
checks the elapsed deadline after clean completion, including ordinary
failure. Only independently verified matching completion clears pending.
A launcher exception cannot supply its own cleanup proof.

The SSH-specific frame is 524483 bytes (combined stdout and stderr), with
the fixed S1 slot/child/compact receipt limits 262144/262145/262243 bytes.
Earlier P1/O2 32768-byte and CP2 131072-byte frame limits stay unchanged.
Raw frames are not queued or retained as handoff data. The canonical host
handoff still has a hard 1048576-byte limit, ten-host cumulative 10 MiB,
3500-byte IPC receipt, fixed depth/nodes, private FD/hash and single-consume
validation. No increased cap, truncation or partial success on overflow.
The four staged payload allocation is 819200 bytes plus 16384 structure
reserve, 835584 bytes total (816 KiB); remaining 212992 bytes are not a
Certificate acquisition budget. See collector-integration for the exact
serializer proof and the distinction from legacy Cert snapshots.

Only an independently confirmed, validated staged SSH TIMEOUT or
EXECUTION_ERROR snapshot may stop subsequent SSH and Cert on that host
without a global fatal, retaining earlier validated slots. Clean OUTPUT_LIMIT
permits the next planned stage while the lease allows it. Fatal guard,
receipt, cleanup, worker, deadline or interrupt failure discards the incomplete
SSH snapshot and stops new host/producer dispatch; existing peer cleanup and
RC 0/5/6/7 rules remain. The V2 SSH guard/deadline terminal extension requires
retained validated prior projections (or original coherent O2 ordinary
failure), no SSH references and no later Cert references. This is terminal
shape validation, not an independent cleanup witness. The trusted parent
revalidates the same staged rules and actual evidence binding. The default
V1/legacy and offline Store normalization contracts are unchanged.

This is restricted synthetic/offline engineering only. No actual managed
root, native Q/T query, real SSH transport, C3, Certificate native bridge or
persistent SSH companion is enabled. Actual Controller, OL9.7/9.8/9.9,
transport, remote lifetime, permissions and load remain formal QA under #28;
#8/#17 mandatory transport and Q/T qualifications remain HOLD.

### I1b Cert S2: fixed private native worker extension

A selected staged Cert adapter requires the same worker's validated P1
snapshot and legal completed selected O2, CP2 and SSH producers, in order.
Mixed generic selected prior adapters are denied before connection. An SSH
host-local halt stops Cert for that host. Cert has exactly one system stage,
ordinal 0, bound to the run, target, task UUID and exact issued binding object.
Only eligible OL9 (UNVERIFIED) with P1 openssl and timeout available true can
launch. The private P1 tool gap is not a native Python-unavailable receipt.
No caller-supplied root, path, argv, executable, UID or context is accepted.
Both live registries stay empty and LIVE_NOT_AVAILABLE is unchanged.

The existing two guards and earliest wave lease bound packaging and the
synthetic connection witness. The one-use gate bounds the stage to 76 s
(30 guard + 15 connection + 30 command + 1 return) and cumulative producer
validation to 30 s, hence 106 s for the explicit staged adapter. P1/O2/CP2/SSH
remain 258/562/182/182 s. All-five producer/host/ten-host invocation bounds
are 1290/1342/14085 s. The legacy Cert surrogate stays 31 s. These are
conservative internal bounds, not runtime predictions or increased resource
limits. Expired leases cannot authorize dispatch or successful completion.
Only matching independent clean lifecycle evidence may clear an active slot.
A validated inner cleanup uncertainty, including rc70, remains fatal; a
launcher exception cannot attest cleanup. Clean ordinary S1 errors retain
the actual reason and rc and allow other authorized hosts to continue.

The Controller validates the private Cert stage context again before accepting
any V2 terminal projection. Guard/deadline terminal outcomes require the
actual ordered retained prior evidence; there are no Cert refs for a whole
producer error. A shape-only manifest is not cleanup proof. The original V1
and default legacy grammar, bounded host/wave cancellation, peer cleanup,
receipt queue and exclusive handoff slots are unchanged. No production or
active dispatch is authorized. Formal Controller/OL9.7-9.9/transport/load and
remote lifetime verification remain in #28.

## I2 C3b: private Controller persistence boundary

The private C3b invocation uses an exact one-shot native Context and a trusted
pinned RunStore held by its caller. The Controller is exclusive, Linux fork,
main-thread and single-thread, with no other Store writer/extra Store FD.
It owns only this invocation's V3 writer and closes it on every exit; the
caller owns the root Store. The original rules loader and V3 frozen-rules
validation use the same bytes. Original scope, expected host identities,
effective flags, limits and preflight are frozen before durable reservation
and before TQM or a worker starts. Neither reservation nor dispatch-intent
failure may authorize a fork. The reservation ownership-transfer window
latches an expired alarm without granting a new worker budget; expiry still
fails the reservation. No storage I/O is placed in the native fork critical
section.

At the original BaseProcess.start boundary, after the actual worker identity
is checked, the parent durably commits the host's intent using the V3 writer.
The original timer is not renewed. Poll/stop/cancel, exact worker/task/slot,
original guard, active phase, lease and earliest remaining deadline are
checked before the original fork. A failed or expired intent stops subsequent
starts and uses original owned-worker cleanup; no normal checkpoint/finalize
is attempted. A committed intent with a known unstarted worker is distinct
from an attempted host. An ambiguous start receipt without a known PID is
not converted into NOT_ATTEMPTED; recovery retains UNKNOWN. A known PID is
tracked and cleaned even if the native start reports an error afterwards.

C3b validates the distinct root, run and writer-lock descriptors and pins
their identities; aliases or extra descriptors under that Store root reject.
The scoped original WorkerProcess.run hook is limited to actual fork and the
expected WorkerProcess. Its child raw-closes just those three inherited FDs
and verifies closure before the original run/TaskExecutor/adapter, never
calling writer.close or LOCK_UN and never sweeping unrelated descriptors.
Failure exits the child before acquisition. Parent methods, signal handlers,
masks and owned lifecycle are restored; the parent retains Store authority
and its lock. This is not a sandbox for malicious same-UID Python.

The masked final-terminal freeze follows owned-worker and Handoff cleanup
and the original ledger decision/validation. Acquisition cancellation already
observed at this boundary participates in the original rc7 decision; later
SIGINT/SIGTERM only latch persistence cancellation. Every immutable checkpoint
uses the same final decision; late signals never rewrite that terminal. The
post-cleanup persistence phase has one fixed 1200 s monotonic deadline, not
per-host timers or a renewed worker/lease allowance. Stop at the next safe
checkpoint boundary or before finalize if interrupted; preserve committed
checkpoints. After admission of the single atomic finalize, allow it to
complete or fail closed. A returned, confirmed PublishedRun retains the
original native rc and sets late_interrupted when applicable. A failure after
admission may have committed a marker and reports publication unconfirmed;
no blind retry, rollback or re-dispatch. A blocked capacity stage is reported
with the original code/stage. Poison and close on failed persistence. An
uninterruptible filesystem operation is not promised a hard real-time bound.

Recovery is explicit through the existing private V3 API: prepared commit
resumes exact bytes; an intent without final checkpoint is UNKNOWN, a host
with neither is NOT_ATTEMPTED, and submitted checkpoints retain their exact
terminal/bytes. No per-wave crash-durable observation guarantee is made.
This restricted private synthetic workflow changes no legacy V1/V2/default
entry or public API, transport or CLI, and does not qualify live dispatch.
Actual Controller, OL versions, real transport/FS/load and offline deployment
verification remain in #28.

## T1: restricted enterprise SSH configuration compatibility (#8)

Owner-approved specification: Issue #8, comment 7273445382, sections 2-6
(AC-T1-1 through AC-T1-3). This is recognition and effective-configuration
validation only, not a transport or authentication qualification.

- For all existing raw SSH argument groups and validated explicit/implicit
  configuration sources (including Includes and inactive Host blocks),
  `GSSAPIAuthentication` admits only native yes/no;
  `GSSAPIDelegateCredentials`, `ForwardAgent` and `UpdateHostKeys` admit
  only no. The native destination and each jump dump must contain exactly
  one value for each of these four fields; yes/true and no/false are the
  admitted effective boolean forms, with the last three required false.
  Missing, unknown, duplicate or unsafe fields deny. No directive is
  stripped or overridden to obtain a successful proof; native first-set,
  Host and Match final semantics, original limits and scan-only no-mux
  normalization are retained. No tickets or authentication data are read.
- `ProxyCommand` admits only literal `none` or the exact ASCII tokens
  `/usr/bin/sss_ssh_knownhostsproxy -p %p %h` (space normalization only;
  the existing config token whitespace handling is retained). No shell,
  expansion, quoting within the command, escaping, alternative binary,
  extra arguments or caller-supplied qualification. Raw outer argument
  grouping is not part of the command value. Source and raw/consumed argv
  declarations are checked before proof. Conflicting proxy declarations,
  or a ProxyCommand/ProxyJump mixture other than all-none, deny even in
  inactive blocks; this conservative rule makes no unproved first-set or
  hop inference. Existing standalone ProxyJump proof is unchanged.
- A matching SSSD shape is inspected only at the fixed binary path, with
  trusted OL9 directory/file ownership, no symlink or additional hardlink,
  exact 0755 mode, no file capability, and a nonempty file of at most
  16 MiB. Reuse the fixed read-only RPM owner query and trusted OS/RPM/DB
  identity checks; for this helper alone admit `sssd-common`, Oracle
  America, matching architecture, bounded numeric version, EL9 release,
  matching SSSD source RPM and supported SHA-256/384/512 file digest and
  exact size. Bound metadata to 128 KiB/1025 lines and the existing five
  second/remaining guard budget. Verify binary, RPM/DB and config source
  identities again; there is no cached SSSD qualification. These are local
  metadata checks, not package-signature/remote attestation or runtime
  safety evidence. Untrusted inputs deny `SSSD_PROXY_UNVERIFIED`; matched
  and metadata-verified shapes still deny `SSSD_PROXY_UNQUALIFIED` (rc4)
  before native SSH proof or helper execution. Drift denies. No direct
  fallback, known_hosts/cache/ticket acquisition, SSSD invocation or IPC
  qualification. See the upstream [SSSD helper manual](https://manpages.debian.org/testing/sssd-common/sss_ssh_knownhostsproxy.1.en.html)
  for possible connection and known-host cache side effects.
- Static validation of the entire batch precedes native proof; retained
  bindings and source drift are checked before proof at the S1 and staged
  worker recheck boundaries. Effective output may not admit any proxy
  command other than none, or a conflicting jump when none is declared.
  A failed effective proof forbids subsequent proof/transport; it is not
  claimed to be a zero-child preflight rejection. Independent bounded
  trusted metadata acquisition is not a native proof or transport child.
  Scope, host/port/hop validation, host-key checks, Include and no-mux
  safeguards, public --execute and all original live hard-denial gates
  remain. Error reasons do not disclose source or raw command data.

Engineering tests use synthetic sources/RPM records and the approved
isolated native client `-G` only. No actual OL9 helper execution, installed
Controller configuration, GSSAPI authentication, NSS/SSSD IPC, transport,
known-host write safety or remote cleanup is qualified. T2 and Q2-B remain
separately authorized work; real transport and #28 remain HOLD/NOT_READY.

### T2a — Same-proved / same-consumed restricted configuration

T2a supersedes B's proof-only snapshot lifetime, not its admitted source
syntax or live-transport restrictions. See Issue #8 approved T2a AC-T2A-1–3
and the T1 contract above. Raw Ansible option groups, native builder argv,
original root selection, closure fingerprint and entire batch scope remain
separate comparison evidence. All targets' static checks, including fixed
client resolution, precede native `-G`; the final guard rechecks the frozen
scope, original source and raw/native bindings before the witness.

- Use the same ordered, bounded closure, including explicit or ordered
  user/system roots, Host and Match final, first-set, literal Include/glob
  edges and qualified managed OS links. Render Includes only to generated
  private filenames. Preserve the existing scan-only no-mux precedence and
  all T1 host-key, forwarding, credential and SSSD rejection rules.
- The private 0700 directory and exclusive 0600 single-link regular files
  have a pinned directory descriptor, exact directory membership, per-file
  no-follow identity and bounded byte checks. Check these before/after the
  native parser and immediately at the final synthetic witness; source and
  fixed client identity/content also remain bound. The comparison evidence
  hashes the deterministic logical closure render and full effective output
  with the executable identity. It does not compare randomly allocated
  private pathnames as stable identities or discard effective fields.
- The final binding retains the actual raw builder argv and derives exactly
  one absolute `/usr/bin/ssh` argv with the validated `-F` replaced by, or
  one `-F` prepended for, the same still-live snapshot. Keep all other
  admitted options, their order, the destination and fixed command. The
  destination `-G` consumes that exact option vector and destination (not
  the raw command); explicit user/port and destination must match. Every
  synthetic hop check uses the same snapshot, literal remaining prefix,
  host and any explicit user/port. There is no original-config reopen by
  the final synthetic consumer or ambient config fallback.
- Only the private active binding may reach the one-use restricted final
  witness, after comparison with preflight. Its origin, proof and live
  snapshot are checked; an equivalent digest, another snapshot or a retired
  binding is not authority. S1 then retains `_stop_s1`; S2 keeps the
  binding through the synthetic worker bridge, and staged rechecks use the
  same live binding for the selected target. No original SSH `_run` is
  called. The private hop status `SSH_PROXYJUMP_CONSUMPTION_UNQUALIFIED`
  means the actual automatic ProxyJump subprocess/config consumption is
  not proved: all real transport remains denied. SSSD remains denied even
  with matched metadata. GSSAPI syntax is not authentication qualification.
- Retire the binding and clean the owned directory on exit, error or
  timeout. A reported or unconfirmed snapshot cleanup failure latches a
  private deny-only byte inherited by the actual native fork workers before
  exception conversion or result delivery. The surviving controller retains
  the poison across Contexts, sessions, ledgers and waves; null/lost results
  and worker termination cannot clear an already latched failure. Subsequent
  proof/dispatch guards reject it. Controller polling and final worker cleanup
  observe it, stop the existing fatal ledger and staged lease, and retain the
  original owned-worker termination path. No new stage starts on a stopped
  lease; previously confirmed observations remain under the original contract.
  Ordinary host errors and normal cleanup do not set the byte. Allocation or
  read uncertainty denies; no public receipt field, raw error, persistent
  state, reset or success authority is introduced. Do not delete a substituted
  directory. The original guard/worker deadlines remain;
  a native `-G` uses at most five seconds and the remaining guard budget.
  This remains a trusted-UID restricted engineering contract, not proof
  against an arbitrary privileged/same-UID process or of actual SSH child
  reopening, termination, cache side effects or remote cleanup.

No change to plan-only, public flags, Inventory, adapters, RunStore or live
gates is authorized by T2a. Tests use anonymous synthetic sources, the
approved isolated native client `-G`, and a fake terminal/collector consumer.
Actual Controller/OL9, authentication, SSSD/NSS, genuine jump subprocess
consumption, known-host writes and bounded real transport are NOT_TESTED or
HOLD for T2b/T2c/Q2-B and release QA as separately authorized. Engineering
evidence and independent review remain distinct from release acceptance.

### T2b - Enterprise SSH dependency and side-effect contract

Issue #8 AC-T2B-1-3 extends the private T2a binding, not the public
manifest, receipts, failure codes or live authorization. All T2a raw,
closure, source/binary identity, whole-batch static-before-proof, sticky
cleanup, guarded/staged recheck and worker/lease limits remain mandatory.

- Validate original admitted raw option groups, native builder, selected
  original roots and all closure directives before introducing any scan
  overlay. Reject unsafe original host-key, password, keyboard-interactive,
  forwarding, delegation, update, arbitrary command, proxy or trust-file
  settings even in an inactive block; the overlay is not a sanitization
  escape hatch. Keep original first-set selection of non-profile options.
- The only new private first-set profile is `StrictHostKeyChecking=yes`
  (original yes/ask admitted), `BatchMode=yes`, `PasswordAuthentication=no`,
  `KbdInteractiveAuthentication=no`, `UpdateHostKeys=no`, `ForwardAgent=no`,
  `ForwardX11=no`, `GSSAPIDelegateCredentials=no`, `PermitLocalCommand=no`
  plus existing `ControlMaster=no`, `ControlPersist=no`, `ControlPath=none`.
  Prepend it to the private snapshot root (including ordered implicit
  roots), and prepend its exact options to the bound destination and each
  synthetic hop argv before original admitted options. The original raw
  bytes/selection/fingerprint remain independently bound; apart from this
  profile and the already approved `-F` replacement/no-mux, preserve their
  order and intent. Never modify original configuration, authentication or
  trust material. Unknown/changed host keys must fail without a prompt or
  automatic trust on a future qualified transport. Do not read key,
  ticket, credential or known-host contents, create trust files or allow
  UpdateHostKeys. Preserve GSSAPI yes/no intent, approved IdentityFile and
  known-host paths, SendEnv order and HashKnownHosts. Reject /dev/null,
  none and invalid trust paths. HashKnownHosts is not evidence of no writes.
- Each native `-G` result must establish the unique effective profile,
  destination and explicit user/port, and safe forwarding/command/proxy
  constraints. For ControlPath=none the existing native representation may
  omit the pathname: only the explicit forced first-set none plus absent or
  unique none is accepted, never an ambient/default control pathname.
  Missing, duplicate, conflicting or unsupported required fields deny.
  Explicit CLI first-set GSSAPI and HashKnownHosts intent must also match
  the unique effective value; syntactically valid opposite values deny.
- Build an immutable bounded ordered projection of the exact selected
  ProxyJump prefix sequence (first jump through destination), with each
  selected literal, effective host/user/port, prefix, original raw argv
  and closure fingerprint, pinned binary identity, logical snapshot,
  full effective proof digest, effective safe profile, GSSAPI intent,
  dependency disposition, logical proof argv and independent selected-source
  evidence. The actual private plan pins each consumer argv to the same
  live SnapshotPath object. A flat list of admitted ProxyJump declarations
  is only a whole-closure safety check, never selected authority.
- F-T2B-R1-01: derive ProxyJump-only first-set evidence from the original
  admitted argv and the immutable ordered closure captured when rendering
  the private snapshot. No reread by the selector and no inference from
  the effective `-G` proxyjump field. The only selection states are
  SELECTED_CHAIN, PROVED_NONE (explicit none or no applicable declaration),
  and UNPROVED (deny). In the previously admitted all-none proxy mixture,
  ProxyCommand none also occupies the first-set slot. Keep the selected
  declaration's CLI position or
  root/Include occurrence/part and pass, without a live source-path grant.
  The closed language is the existing literal Host patterns with `*`, `?`
  and negation, plus `Match final all` and ordered Include edges. Match
  admitted ASCII Host patterns case-sensitively; a matching negation vetoes
  positives. Each Include inherits the caller state, suppresses all matches
  under inactive callers, and restores the caller after each child. Repeated
  occurrences are not deduplicated. The explicit root or implicit user then
  system roots start active; final pass retains an already selected first
  value and otherwise uses the native lowercased hostname with canonicalization
  disabled. This limited selector does not replace OpenSSH, change the
  admitted grammar, or extend the existing file/expansion/depth/byte caps.
  The whole closure remains statically admitted, including inactive unsafe
  directives, mixed-proxy and SSSD denial. If selection cannot be proved,
  fail closed before native proof; do not reinterpret unproved as none.
- Before the first native proof, close the destination and each generated
  hop argv against that captured graph and its own CLI first-set. Require
  every effective `proxyjump` result to match the independently selected
  literal chain exactly; missing or unique none is permitted only for
  PROVED_NONE. The first hop has no generated CLI prefix and must itself
  prove none; do not inject ProxyJump=none to conceal an extra source-selected
  hop. Reject selected repeated/cyclic literal hosts before native proof and
  reject duplicate, malformed, omitted-required or inactive-substituted
  effective chains before accepting a projection. No arbitrary inventory
  host, ambient proxy fallback, or replacement chain is authorized;
  literal aliases/DNS equivalence are not claimed proven.
  The native proof order remains destination then reverse prefixes, within
  existing caps and deadlines. The one-use synthetic witness and staged
  reproof check the full ordered plan, independent selection evidence and
  same live snapshot, not merely a digest or an internally self-consistent
  effective prefix. Re-derive the selected sequence from the captured graph
  and each actual proof argv; staged reproof cannot replace the original plan. No
  caller-supplied plan, retired binding, extra command or alternate snapshot
  may authorize consumption. There is no new SSH chain or ProxyCommand
  executor. `SSH_PROXYJUMP_CONSUMPTION_UNQUALIFIED` remains in force.
- The private dependency disposition is deny-only: NOT_APPLICABLE,
  UNQUALIFIED or DENIED, never a qualification grant. Fixed client and
  identity source checks establish only bounded configuration identity.
  NSS/SSSD/NSCD, existing local authentication, known-host reads, service
  cache effects and possible IPC/internal-network dependencies remain
  unqualified even with GSSAPI=no. GSSAPI=yes adds unqualified Kerberos
  dependency; no is not proof of no NSS/IPC. ProxyJump adds unqualified
  real child consumption. Exact SSSD helper grammar and local metadata
  are recognized but remain `SSSD_PROXY_UNQUALIFIED` before native `-G`;
  never invoke the helper or fall back to direct/other proxy. Unknown
  effective dependency mechanisms (including arbitrary agent/socket,
  external providers, commands and cache-changing options) deny; omission
  of a default field is not proof of absence of a service dependency.
  Keep the fixed minimal `-G` environment and time/output limits, no new
  DNS, service IPC, agent/ticket access or cache allowance. Do not expose
  private argv/hops/paths/credential material in public errors, accept a
  caller/env/hostvar qualification override, or create persistent grants.
  The empty registry and hard live rejection remain unchanged.

Q2-B requires separate Owner authorization after T2c, with fixed actual
OL client and approved Controller/Lab endpoints and existing authentication:
prove before-connect exact scope, every genuine ProxyJump child (argv0,
shell/PATH, config source, same validated snapshot or separately approved
mechanism) and necessary forwarding; actual direct, SSSD/NSS/NSCD and
GSSAPI/Kerberos/local authentication dependencies; known/unknown/changed
host-key controls and no prompt, unauthorized writes/cache changes,
credential forwarding or arbitrary IPC. Collect only anonymous bounded
evidence and compare before/after. Observed traces alone do not authorize
before-connect behavior. Any unavoidable agent/ticket/service dependency
requires exact approved purpose, authority, effects and limits; any service
cache write or unobservable side effect remains HOLD without Owner decision.
No Q2-A rerun, original SSH _run, real transport, service execution or
production changes are authorized by T2b. Focused tests use isolated native
-G and synthetic consumer/worker evidence; actual qualification and #28
release QA remain distinct, NOT_TESTED/HOLD until their approved work.

### T2c restricted transport operation and cleanup contract

T2c extends the existing native WorkerProcess boundary, not the live
transport registry. Both adapter registries remain empty and the original
SSH `_run` remains prohibited. An operation is private to the actual consumed
live snapshot, its ordered hop plan and source/binary identities, frozen
host/task/run and (for stages) the exact stage binding object. The driver
seam is internal trusted synthetic code, not an Inventory, environment,
CLI, wire, arbitrary command, PID, or qualification interface. The explicitly
marked legacy synthetic string witness remains an offline fixture only; it
is not a T2c lifecycle receipt, is never a fallback after a strict failure,
and cannot grant transport. No new public schema, reason, or wire field.

- Each strict attempted host starts with 15 seconds of monotonic connection
  establishment allowance, including all necessary hops in a single phase.
  The earliest possible launch arms pending and fixes the phase end at the
  minimum of remaining allowance, original host/producer/stage/wave/absolute
  bounds. Reproof and local G validation do not consume connection allowance
  or refresh it. Actual elapsed connection time is deducted on phase exit;
  subsequent stages consume the remainder, with no reattempt after an
  ordinary connection failure. The existing scheduler starts a host once.
  The old 76-second staged accounting ceiling, G30 and per-G5, host limits,
  forks/serial and invocation bounds are unchanged; that accounting is not
  extra actual SSH authority. No session reuse or actual hop executor is
  implied. A later shorter peer deadline is pinned before peer removal and
  cannot extend an already started operation.
- The unchanged canonical remote helper owns the independent monotonic
  30-second command ceiling including its TERM/KILL/reap work. Before a
  command begins, the original earlier bounds must leave 30+1 seconds;
  begin fixes the Controller return/receipt end at 31 seconds or less as
  earlier bounds tighten. It is single use, with no fresh timeout on return,
  including ordinary failure. No launch if the original reserve is absent.
  The existing separate two-second Controller teardown is for owned local
  cleanup, not extra acquisition time. These are bounded cooperative Linux
  engineering contracts, not hard real-time OS guarantees.
- Strict connection and command pending are shared with the parent before
  any potentially launching driver call, including a staged launch before
  its begin callback. The only successful retirement is a timely matching
  operation receipt. The existing typed `CommandResult` and independently
  observed owned supervisor lifecycle must agree; staged work additionally
  uses the unchanged `_StageCompletion` / `_stage_receipt` exact stage
  identity, outer lifecycle, canonical inner frame and cleanup checks.
  A local exit, arbitrary cleanup Boolean, missing return, unknown start,
  foreign/replayed/duplicate/malformed receipt or expired operation does
  not establish remote cleanup. A confirmed no-start is distinct from an
  uncertain one. A late receipt is not permission to restore success.
  For strict connections, the complete connection envelope is checked before
  retiring pending: value is exactly None and the typed reason is one of
  COMMAND_OK/COMMAND_FAILED/COMMAND_START_FAILED/COMMAND_TIMEOUT, with the
  existing started/rc/output/independent cleanup grammar. The matching
  reason maps to the existing connection state. A command-only reason or
  non-None connection value leaves pending active and publishes the sticky
  remote deny on unwind; there is no clear-and-rearm window. This does not
  poison a separate command whose lifecycle has already been established
  solely because its subsequent data projection is invalid.
- A separate controller-lifetime remote-cleanup deny indication is inherited
  across native fork workers; shared pending also lets the Controller deny
  when a worker dies before unwind/send. Unavailable shared state fails
  closed. The parent observes the stop at the original poll/dispatch/drain/
  finish and lease boundaries, preventing subsequent stages/hosts and new
  Context proofs. Already active peers are stopped using existing owned
  Controller teardown; do not kill the independently bounded target-side
  supervisor to make a local reap appear clean. Distinguish original
  snapshot poison from remote-cleanup uncertainty. Earlier independently
  accepted Controller projections remain intact; an unaccepted worker
  envelope cannot become trustworthy after poison. The single Controller
  writer prepares V1 IDs/row and V2 IDs/projection/metrics/retained wires/
  wire total/row outside the short signal-masked acceptance section. It
  checks stop, inherited deny and the applicable original wave/phase bounds,
  assigns only provisional replacement containers, then repeats the check
  before any document, companion, handoff metric or retained wire publication.
  The final paired remote/snapshot deny check is the logical acceptance
  boundary: since both indications are one-way, a zero snapshot read after
  the remote read proves both clear at that remote read; subsequent timer
  and pending-signal checks must still pass. Failure or unreadable shared
  state restores every previous container without reverting sticky stop or
  interrupt. Later faults do not retract earlier accepted observations.
  This is not cross-fork synchronization by signal masking; no shared lock
  spans normalization, I/O, waits or termination. Existing terminal reasons,
  connection failure provisional status, ERROR vs NOT_ATTEMPTED, ordinary
  failure isolation, host-local halt and RC 0/5/6/7 remain in force. A
  confirmed connection failure in a later stage prevents further commands
  for that host and uses the existing typed no-start outcome, rather than
  replacing earlier validated data with a false initial connection failure.

T2c focused engineering uses the approved isolated `-G` client, actual
Ansible WorkerProcess and independent local surrogate supervisors. The
fixed helper and its canonical/standalone mirror remain byte-identical.
Tests cover normal and failed connections/commands, lost and malformed
receipts, stage binding, cumulative/earliest deadlines, actual process
termination and same-wave/fresh-context stops, with shorter fixture-only
supervisor bounds where applicable. A later staged producer's confirmed
no-start path exercises the same `invoke` boundary without acquiring its
remote module or running a new command. Synthetic evidence is not real
SSH/ProxyJump/SSSD/GSSAPI/NSS/authentication/IPC/cache/remote termination
qualification. Q2-B requires separate Owner authorization and actual vendor
before-connect, independent termination, exact scope and side-effect evidence;
no Live Gate, Production, original `_run`, Cache exemption or release QA PASS
is implied by this engineering slice.

## AC-TQ-R2 / NATIVE-TRANSPORT (Issue #8)

The approved native path is separate from the strict synthetic T1-T2c path.
`_NativePlatformContext` uses the same one-time native Inventory/Variable
Manager and frozen scope/flag projection. Its private, one-use
`_execute_native_platform` entry dispatches only the canonical collection's
`pqc_platform_acquire` module (metadata and, when the existing Platform
eligibility predicate permits, the two fixed release RPM stages). No public
execution switch, external task/registry, arbitrary argument, new evidence
source kind, or Store/CLI change is introduced. The legacy restricted
connection and producer registry remain hard-denied/empty.

- The native option resolver, normal Action, SSH Connection and native
  WorkerProcess perform task setup, packaging, module transfer and execution.
  Controller-side code binds the selected task/host, canonical module and
  helper source, effective connection/shell options, source closure and
  fixed stage before dispatch. A private bounded result slot accepts only
  the matching native task completion and validated typed module receipt;
  it does not synthesize an independent legacy `_StageCompletion`.
- Whole-batch preflight resolves effective `INTERPRETER_PYTHON` and
  `INTERPRETER_PYTHON_FALLBACK` with Ansible's ConfigManager, preserving its
  inventory/config/environment/default precedence. Every host's interpreter,
  ordered fallback and cached interpreter fact are bound to the worker and
  rechecked at actual native discovery/module packaging. The four native auto
  modes and explicit literal absolute Python paths remain supported. Fallback
  is a nonempty list of at most 64 literal Python executable paths or names
  (4096 characters per candidate, 16384 total); relative paths, traversal,
  non-Python executables, templates, shell syntax and non-string items fail
  before dispatch. Bare candidate names may resolve to matching absolute
  basenames. The actual native bootstrap response and selected interpreter
  are checked before consumption, including 2.18's intermediate Python distro
  probe and the final module shebang. A valid empty discovery retains Ansible's
  own `/usr/bin/python3` fallback; invalid or drifted discovery is not used.
  Discovery already started is not a no-dispatch or clean-remote receipt;
  rejected post-start results retain cleanup uncertainty and sticky stop.
- Installed, administrator-approved SSH configuration, legal enterprise
  authentication (including the admitted SSSD proxy form), and approved
  hops are trusted according to AC-TQ-R2. Vendor/ELF/RPM qualification and
  independent proof of every SSSD operation are not prerequisites for this
  new path. Existing supported literal/config closure restrictions and
  the private config snapshot still apply. Unknown/changed host keys must
  fail, prompts/extra privilege/agent/general forwarding and mux reuse are
  forbidden, and no original configuration is modified. Legitimate service
  IPC/cache updates and normal private module transfer are not asserted to
  be independently qualified. SSH/SFTP/SCP use fixed installed executable
  paths and the same checked snapshot/route. The native transport explicitly
  chooses SFTP for the default smart transfer setting (no fallback retries);
  explicit sftp/scp/piped settings are retained when their arguments fit the
  fixed connection contract. Incompatible subsystem-specific arguments are
  rejected rather than silently sent to a different destination. Existing
  admin-managed paths and key references are not read as credential data.
- Native SSH timeout is 15 seconds, reconnect retries zero, one native
  connection attempt per operation. It is not an aggregate 15-second SSH
  chain guarantee. Each module stage has a 76-second absolute controller
  wall-clock bound, including preparation, transfer, authentication, result
  handling and local cleanup, reserving the final two seconds. The earlier
  host/run horizon wins. The module's existing bounded remote helper retains
  its 30-second limit, including cleanup. The former strict fixture's
  15/30/31-second contract and independent cleanup proof remain unchanged.
  The new path conservatively dispatches one native worker at a time within
  the existing 10-host, forks<=2, serial=2 cap and original host/run budgets.
  Worker-local result size is bounded; native child subprocesses must remain
  within the owned worker group (no new session or arbitrary shell launch).
- A returned, validated clean module receipt may record an ordinary failure
  and allow the next selected host; no worker exit alone or remote Boolean
  supplies a successful native result. Invalid/missing results after a
  possible dispatch, uncertain cleanup, and cancellation/timeout after
  dispatch stop further unsafe dispatch; accepted earlier snapshots remain.
  Observed cancellation takes run-level priority (`reason_code=INTERRUPTED`,
  exit 7) even if another host is not attempted or final local cleanup fails.
  The existing ERROR/PARTIAL coverage state, affected host cleanup reason,
  shared cleanup-denial latch and accepted snapshots remain independent of
  that exit code; an interruption is never proof of cleanup.
  The native internal return carries a run identity and per-target bounded
  Platform snapshot/terminal result, not a public legacy manifest or a
  completed full scan. Only the actual selected worker/stage may populate
  its one-time result slot. Raw native diagnostics, connection vars, and
  private paths are not returned.
- The 2.19.11 native runtime and the 2.18.3 script inventory/WorkerProcess
  adapter branches are explicit. 2.18.3 is not claimed verified merely by
  code inspection. Actual controller, installation, enterprise SSH,
  credentials, remote execution/termination and OL9.7/9.8/9.9 support are
  NOT_TESTED until the fixed candidate receives authorized #28 release QA.
  The new engineering tests substitute only isolated synthetic I/O, not
  the native executor. Historical Q2-B NOT_RUN/BLOCKED is not changed to PASS.

### Core Compatibility R1 (V2.0 integrated entry; supersedes exact core gates)

The historical implementation/runtime version statements above describe the
original engineering witnesses. The integrated V2.0 native scan now has three
separate qualification levels:

- `MIN_VERSION_ELIGIBLE`: a valid stable ansible-core version at or above
  2.18.3, compared using the existing packaging version API. Invalid,
  below-minimum, epoch-changing, prerelease and development versions are
  rejected. Patch releases are not individually allowlisted.
- `CAPABILITY_COMPATIBLE`: the installed runtime must exhibit a coherent
  classic or tagged API contract, including the bounded script inventory
  hook, native loader and host variable precedence, actual worker constructor
  and fork/session/result protocol, interpreter discovery and module packaging.
  Selection is by callable signatures, the native hook/protocol structure and
  an in-memory real script-plugin list/host/precedence witness, not a version
  branch or an attribute-existence check. The witness does not load the
  operator inventory or contact a host. A missing, ambiguous or mixed
  capability is denied before the actual provider when detectable there.
  A later mismatch is denied at the guarded execution boundary. The context
  pins the observed version and API family and rechecks them for execution
  and native worker admission. No caller or inventory flag grants a family.
- `ACTUALLY_VERIFIED`: actual named guarded runtime tests and their observed
  results, distinct from the two preceding eligibility checks. Engineering
  evidence is specific to the tested bytes and installed runtime. A new
  compatible-looking patch or future version is not thereby formally supported.

The native integrated path can select either coherent protocol. The retained
strict synthetic scheduler still requires the tagged native wire result and
StrategyBase ownership contract; a classic runtime without those APIs is
rejected on that path rather than supplied a fabricated strict receipt. This
is not a claim that the original strict final-case oracle can be substituted
or relaxed. The original Collection legacy load floor is independent and is
not changed by this integrated entry policy.

The R1 engineering runtime is ansible-core 2.19.11 (tagged), using the existing
approved isolated runtime and synthetic I/O; the classic branch and version
eligibility have separate contract tests, not actual 2.18 runtime acceptance.
Other runtime versions, the Owner's actual Controller and Oracle Linux
9.7/9.8/9.9, authorized Inventory/SSH/ProxyJump, deployment and full release
behavior remain NOT_TESTED pending actual #28 qualification. The historical
strict final case remains subject to the separate approved local QA contract.

The original scope, host-key policy, bounded provider, 10/2/2 resource cap,
15-second SSH timeout/zero retries, 30-second remote helper and 76-second
native controller stage including cleanup are unchanged. Strict 15/30/31,
independent receipts, IPC/result binding, owned FD/fork lifecycle, earlier
deadline priority, failure isolation and cancellation/cleanup semantics also
remain unchanged. A capability failure never enables an alternate connection,
command, provider, privilege, retry or execution authority.
