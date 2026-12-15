# Execution scope, plan-only preflight and native execution (V2.0)

Issue #6 / PQC-M0-05, approved specification R1 and Owner dispatch
7131072762 / 7131941041, with Issue #7 S3 integration (7133748151 /
7134089219), with Issue #57 ENTRY-CLI (#7454937995 and the approved
F-ENTRY-CLI-SIGNAL-01 correction). Plan-only is not an authorization token.
The explicit restricted native entry is a development integration contract,
not release acceptance or an Oracle Linux support assertion.
See [scan profiles](scan-profiles.md) for the profile decision contract. No existing Inventory, configuration, Collection, standalone
mirror or deployment setting is modified.

## Entry point and migration

Run in the trusted controller environment (existing Python/Ansible/PyYAML).
Select an explicitly approved existing executable dynamic Inventory script.
The required `-i` selects exactly one script, not an inline host list,
directory, multiple sources or shell expression. Relative paths resolve to
an existing regular executable file with a shebang. Spaces are supported
by argv, not shell interpolation. Keep existing Ansible configuration,
DB-backed `--list`/`--host` provider, host/group vars, SSH, ProxyJump and
approved internal authentication unchanged. The caller must trust installed
Ansible executables, configuration/variable plugins and the chosen provider;
this launcher is not a sandbox for hostile controller programs. It does not
discover which scripts are approved for an organization. No public network
access or installation is needed.

```sh
python3 tools/pqc_scan.py -i /approved/inventory-script \
  --scope-file /private/scope.yml --plan-only --forks 2
python3 tools/pqc_scan.py -i /approved/inventory-script \
  -e @/private/scope.yml --plan-only --forks 2
python3 tools/pqc_scan.py -i /approved/inventory-script \
  --host host-a.example.invalid --group fixture_a --plan-only
```

`-e` is only the single `@scope-file` compatibility alias, never forwarded
as Ansible extra-vars. Use a scope file OR CLI selectors. Repeated exact
`--host` and `--group` select their union. Single-use options cannot repeat.
`--forks` defaults to 2 and accepts 1 or 2. Exactly one of `--plan-only`
and `--execute` must be explicit; both are rejected, and neither gives
RC2 `LIVE_NOT_AVAILABLE`. Single-use options reject duplicates. The execute
entry has the additional requirements below; no plan is a live token.
`--help` is informational, not a plan. Unknown/abbreviated options,
`--limit`/`-l` (including equals forms), arbitrary `-e`/`--extra-vars`, tags,
start-at-task, check, step, connection, become, SSH overrides and other
passthrough options are rejected before Inventory execution. No `add_host`
or alternate target route exists.

`playbooks/scan_ol9.yml` retains the historical path but only imports
`preflight.yml`, a localhost-only static fail task with facts and become
disabled. Direct `ansible-playbook` is not a supported scan invocation.
Even if localhost is excluded or the task is skipped, there are no managed
plays, roles, collectors or dispatch tasks. Arbitrary direct Ansible CLI
options are outside the supported entry point. The historical PoC command
is not unchanged CLI compatibility; migrate to the launcher. Do not run
historical anonymized or original scan/pipeline playbooks for #6 testing.

## Scope file

One UTF-8 YAML/JSON mapping (maximum 256 KiB, depth 16, 8192 nodes). No
duplicate keys, explicit tags, anchors, aliases, merges or template
expressions. Decimal integer and true/false scalar semantics are explicit;
YAML 1.1 yes/no/on/off are not implicit booleans. Unknown or reserved fields
are errors. Synthetic example:

```yaml
pqc_scan_hosts: [host-a.example.invalid]
pqc_scan_groups: [fixture_a]
pqc_max_hosts: 10
pqc_run_id: example_run_1
pqc_scan_profile: baseline
pqc_collect_packages: true
pqc_collect_openssl: "false"
pqc_active_opt_in: false
pqc_active_endpoints: []
```

- `pqc_scan_hosts`, `pqc_scan_groups`: string arrays, default empty; at least
  one selector, only literal case-preserving names.
- `pqc_max_hosts`: integer 1..10, default 10; bool is not an integer.
- `pqc_run_id`: optional ASCII `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`; no storage
  is reserved or created in plan-only. Execute allocates `native-` followed
  by 32 UUID4 hex digits once when omitted; collisions never cause a retry.
- Eight optional legacy booleans: `pqc_collect_packages`,
  `pqc_collect_openssl`, `pqc_collect_sshd`, `pqc_collect_ssh_host_keys`,
  `pqc_collect_system_certs`, `pqc_collect_crypto_policy`,
  `pqc_collect_nginx_certs`, `pqc_collect_tls_services`. Boolean or exact
  case-insensitive true/false strings normalize to bool. Missing is not
  false. Unknown collector keys are rejected.
- `pqc_scan_profile`: optional exact baseline/extended/active; only absence
  selects baseline. No profile name or collector request grants execution.
- `pqc_active_opt_in`: bool or exact case-insensitive true/false string;
  default false. `pqc_active_endpoints`: list, default empty, at most 200
  rows. Passive profiles reject true opt-in or a nonempty list. Active
  requires explicit true opt-in and nonempty valid endpoint intent; the
  launcher supports Active only in plan-only and never probes. Full validation
  uses the fixed resolver after the target set is known.
- Report paths, `pqc_write_*`, probe controls, internal decision fields and
  all other scope keys are unsupported; never silently broaden permissions.

## Native resolution and safety boundary (N1 plan-only, S1)

Issue #137 Owner-approved Architecture Simplification R1
(#7744884363, #7745139527) replaces the diagnostic-only admission oracle
for the new native entry. It does not change the existing live entry,
its worker/transport, or the historical NEF helper.

Validate CLI and scope before native setup. The trusted installed Python
runtime invokes the actual InventoryCLI in one bounded child process.
The child uses the explicit approved executable script as its sole source,
and the existing invocation-only FATAL_ENV controls below. Check native
script-only and fatal configuration, actual loader/InventoryManager/
VariableManager identity and the single processed source. Check source
identity before and after native setup and output. Preserve original
configuration, environment, native naming and vars precedence; no
replacement loader, provider subprocess hook, manual provider parsing,
export, second Inventory load or external configuration-dump dependency.
Native script lookup owns any necessary host requests. Deny extra vars,
Vault credential acquisition and cache flush at this entry. Plan-only
does not start a managed connection, SSH agent, collector or Run.

The existing owned-invocation limits remain: 30 seconds including cleanup
reserve, 32 MiB stdout, 1 MiB stderr, closed stdin, separate process group
and confirmed cleanup. Do not weaken the existing trusted-provider and
containment boundary. Reject nonzero native outcome, actual parse/source/
configuration failure, invalid effective structure or unauthorized scope.
PQC consumes strict effective UTF-8 JSON; duplicate keys, nonfinite values
and output limits remain enforced. Native normalization may discard raw
provider evidence. An outer diagnostic label (including ERROR around a
successful script) is not proof of native parsing failure. Do not suppress
native diagnostics, classify raw stderr by an allowlist, or claim raw
provider JSON/stderr parity. S1 uses only the anonymous internal diagnostic
OPERATIONAL_DIAGNOSTIC_UNKNOWN with warning_count null; it does not invent
a warning count, raw receipt or PASS. Raw vars/stderr are never published.
The existing 12 public plan fields and refusal/exit semantics remain.

### Exact scope binding capability (internal N1, no live entry)

For the future fixed PlaybookCLI, project the graph and only consumed
selected variables from the same native InventoryManager and
VariableManager after normal setup. Reuse the existing typed resolver and
profile policy. Bind only the approved literal alias set, intersecting any
applicable external native limit without shrinking the expected target
denominator. Reject empty intersection, empty limit, extra vars, unsafe
alias, unexpected native set or unverified context. The private limit file
contains aliases only, with file mode 0600 and directory mode 0700.
Use native subset/CLI.get_host_list and verify exact set equality and
identity of every returned native Host in the same Inventory. Keep the
binding context and file alive across the native invocation so its normal
later get_host_list applies the same limit; restore CLI arguments and
remove the private file on exit. No add_host, refresh, second load or
replacement Inventory. This capability is tested with real native
PlaybookCLI list-hosts only, without managed tasks or connection startup.
It is not a public live interface or an authorization to execute a plan.
N2 owns the fixed playbook, pre-task guard, result adapter and managed
safety evidence; N4 owns the eventual live entry switch. Do not route
existing incompatible live execution through this unfinished path.

## Historical NEF resolution (retained helper, not N1 plan-only)

The following records the earlier external-CLI and NEF diagnostic
contract retained for the historical helper and regression witnesses.
It does not define admission for the new N1 plan-only entry.

Validate CLI and scope before any Inventory tool. Use installed sibling
`ansible-config` and `ansible-inventory` executables from trusted PATH, never
a shell. Preserve environment/config origin (explicit `ANSIBLE_CONFIG`
must exist as a file), except these child-process-only fatal controls:

```
ANSIBLE_INVENTORY_ENABLED=script
ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=true
ANSIBLE_INVENTORY_UNPARSED_FAILED=true
```

`ansible-config dump --format json` must confirm effective values. Exactly
one `ansible-inventory -i <resolved-script> --list` follows, not `--export`,
a manual provider call or second Inventory load. Native plugin may call
`--host` in lookup mode. Configured sources cannot supplement explicit
`-i`. If script-only/fatal controls conflict with a legitimate environment,
stop for Owner review rather than fallback. Existing approved internal DB
access is permitted; launcher invokes no managed SSH, DNS resolution,
remote facts, service probes or collectors.

Each subprocess has a 30-second deadline including cleanup reserve, 32 MiB
stdout, 1 MiB stderr, closed stdin and separate process group. Linux
child-subreaper reaps adopted same-group descendants; timeout/output limit,
residual process or unconfirmed cleanup fails closed. Trusted tools/providers
must not detach. External containment is necessary for hostile programs,
detached descendants, SIGKILL or host failure. This is a single-invocation,
single-threaded controller, not a general process-isolation framework.
No raw command output is printed or saved by the launcher.

Only rc 0 with acceptable diagnostics and strict effective UTF-8 JSON can
proceed. Duplicate JSON keys, nonfinite numbers, malformed/unknown
structure and identifiable parser/plugin failures are refused.
Ansible Native Error First (NEF) supersedes the earlier DSA startup and
lookup-deprecation content allowlists, including the historical no-DSA
arbitrary continuation exception. Ansible owns warning messages, categories
and origin data; PQC checks the complete original strict UTF-8 stderr for
explicit errors, traceback/fatal diagnostics and substantive parse, load,
read, execute, decode or Inventory/provider failures before admitting warning
records. A warning or deprecation label cannot hide a real failure, including
no parsed Inventory, implicit localhost, nonzero provider status, or an
ignored/skipped/declined source. Nonzero tool RC retains precedence.
Ordinary native warning/deprecation records and standard Python warning
records are not restricted by a warning-family, message, version or path
allowlist. One immediately attached native `Origin:` context line or the
standard two-space Python warning source line is opaque context, never opened
or interpreted. Blank lines close records; orphan or extra context and unknown
non-warning lines still fail closed. This applies with or without DSA startup
warnings. PQC does not change native warning settings, filter away diagnostic
bytes before the failure check, or expose raw stderr through the public CLI.
Warning admission does not establish effective JSON, fatal configuration,
Inventory structure, target authorization or permission to dispatch.
Direct native provider stderr rejection is unchanged. The native parser may
normalize provider output; strict JSON checking applies to the effective
result, not a second raw-provider parse. Provider integrity is a trusted
input prerequisite.

## Common effective graph and typed scope

Validate `_meta.hostvars`, `all`, group hosts/children/vars, reachability and
cycles. Hostvars entries must belong to graph members. Native formatter
omits empty group objects while retaining child references, and omits
hostvars entries for hosts with no variables. These represent empty groups
or empty mappings, not invented hosts. Unknown selector is rejected; a
selected empty group alone is `EMPTY_SCOPE`.

Ansible owns effective Inventory names and variables, including its configured
name transformation and native vars precedence. Group names and unselected
host aliases are opaque, nonempty UTF-8 keys without control characters or
unpaired surrogates; no additional naming alphabet or per-name length cap
is imposed. Preserve exact codepoints and case. Select by typed literal lookup,
not pattern, glob, range, intersection, negation or untyped fallback; even a
pattern-like spelling denotes only an exact existing name. Recursively union
children, deduplicate and sort. Native script `--host` fallback passes only
its native name as the fixed argument, without a second provider load.
The selected host ID must still match the existing product identity contract
`[A-Za-z0-9][A-Za-z0-9_.-]{0,254}` for execution, IPC, Evidence and Store.
Otherwise refuse `UNSAFE_TARGET_NAME` before any managed dispatch or Run
creation; this is a selected product identity limit, not an Inventory naming
policy. A plan does not promise arbitrary host-alias execution support.
A host and group of the same name are separate typed selectors. `all`,
`ungrouped` and `pqc_runtime_targets` cannot be selected (including as
selected-group descendants). Reject local/loopback identities, explicit
local connection, loopback/local `ansible_host` or legacy `ansible_ssh_host`,
unspecified addresses and unresolved templated connection values. Do not
resolve DNS to infer host identity; existing IPv6 literals may be supplied
by hostvars using safe aliases. Missing connection is `UNKNOWN`, not an
assumed SSH connection or live authorization. Unknown, unsafe, zero-target
or over-cap scope is refused as a whole.

## Plan-only controller contract and stdout

`parse_scope`, `resolve_targets`, `build_plan` are controller helpers.
`build_plan` consumes the same effective Inventory and normalized request;
no exported plan is a live token. Private in-memory result has
`scope_plan_version=1`, `plan_status=READY`, `reason_code=TARGET_PLAN_READY`,
`plan_only=true`, `execution_allowed=false`, `active_dispatch_allowed=false`,
sorted unique `target_ids`, `target_count`,
`limits={max_hosts, forks, serial:2, ssh_timeout_s:15, command_timeout_s:30}`,
optional run_id, separate `run_flags`, per-target `inventory_flags`,
`inventory_flags_source=INVENTORY_EFFECTIVE`, `connection_status`, and
normalized `active_opt_in`. S3 adds `profile_decision_version=1`, `profile`,
`profile_status` and `profile_decisions`; the raw endpoint list is not
retained in the plan. See [scan profiles](scan-profiles.md). Serial and timing values are planned #8 limits,
not executed operations. Inventory flags are projected only from the eight
keys; missing values remain absent. Run-only/reserved decision fields and
unknown collector/write flags in selected effective hostvars fail closed.
No Inventory variable authorizes dispatch. No template evaluation, arbitrary
hostvars or connection values are returned in the plan. Caller must not
retain raw effective Inventory or publish it; use only necessary projection.

CLI emits the original eight fields (version, status, reason, plan-only,
both dispatch booleans, target aliases and count) plus the four S3 profile
fields above. Every host has a closed resolver decision with eight
NOT_SCANNED rows and false dispatch booleans. The separate raw run and
inventory flags, endpoint list, run_id, addresses, credentials, paths,
raw stderr and config are not output. Existing exact-key consumers must
accept the four additive fields. A denial emits no partial plan and only
a constant reason on stderr. Exit codes (help excepted):

| Code | Meaning |
|---|---|
| 0 | READY target plan, profile VALIDATED or Active DEFERRED; never a successful scan |
| 2 | Invalid CLI/scope syntax/fields/limits or run-level profile/endpoint conflict |
| 3 | Tool/config/provider, timeout/output/cleanup, JSON/structure, fixed policy or resolver failure |
| 4 | Unsafe/untrusted source, unknown/empty/over-cap/unsafe scope, foreign endpoint source or effective host conflict |

Keep target aliases private to Owner. Do not upload real stdout, logs,
Inventory, reports or credentials. No report or run directory is generated.
Plan data is not a public evidence schema.

## Restricted native execute entry (Issue #57)

Use the same trusted Controller, fixed installed product sources and one
Owner-approved existing Inventory script; authorize the scope separately
before selecting `--execute`. Do not forward saved plans to execute, run
other playbooks, or use private Python APIs as alternative entry points.

```sh
python3 tools/pqc_scan.py -i /approved/inventory-script \
  --scope-file /private/scope.yml --execute \
  --report-root /private/reports --inventory-authority-id inventory-a --forks 2
```

`--report-root` is required for execute and must be an existing absolute,
Owner-approved private local directory (0700, original RunStore ownership,
ancestor, no-symlink and filesystem checks). It is never auto-created,
repaired or taken from Scope/Inventory/environment. `--inventory-authority-id`
is optional, trusted and explicitly provided by the caller (opaque REF,
1-128 ASCII letters/digits/underscore/dot/hyphen, starting with alphanumeric).
Do not derive it from addresses, paths, Inventory variables or untrusted
labels. Explicit authority produces STABLE host identity; omission produces
RUN_SCOPED host identity. Native SSH and certificate assets remain
RUN_SCOPED. Both additional options are invalid in plan-only. The exact
existing `-e @scope-file`, literal selectors, flags and forks contracts
remain unchanged.

Execute loads one native `_NativeCollectorA2Context` with the original
Inventory/VariableManager and original bounded lookup fallback. The fatal
script-only settings are applied in the execute invocation before loading
the native runtime; no plan subprocess or second provider load is performed.
All effective selected-host flags and fixed adapter/module/SSH/connection
guards are checked before managed dispatch. Baseline is passive; Extended
is restricted to the existing passive adapters and requires every selected
host's effective NGINX and TLS collection flags to be false. If either is
requested, fail the whole batch with RC4 `ADAPTER_NOT_AVAILABLE`; do not
silently disable a collector. Active execute is RC2
`ACTIVE_NOT_AVAILABLE_V2_0`, before loading Inventory or opening storage.
No service probe or privilege escalation is authorized.

The actual B3 workflow owns reservation, durable intent, Worker, checkpoint,
Finish and Finalize; execute owns only its pinned root handle and invocation
cancellation disposition. Limits remain max 10 hosts, forks <=2, serial <=2,
SSH timeout 15s, remote stage 30s, Controller stage 76s (last 2s cleanup),
original acquisition horizon and cumulative storage budget 1200s. Existing
safe local read/cleanup/FD isolation rules are unchanged. A collision fails
closed; execute never reassigns a colliding ID, automatically recovers,
retries a scan, overwrites history or generates a Portal.

### Execute result and exit codes

Preflight rejection (2, 3, 4) emits only its fixed stderr reason and no
partial plan or result. Accepted execution, cancellation or storage/workflow
failure (0, 5, 6, 7, 8) emits one sorted JSON line with exactly these twelve
fields. The execution-result version is independent of scope-plan version.

| Field | Meaning |
|---|---|
| execution_result_version | 1 |
| run_id | safe explicit or once-allocated ID, or null before allocation |
| batch_rc | actual Finish 0/5/6/7, or null if no Finish |
| run_state | actual verified COMPLETE/PARTIAL/ERROR, or null |
| reason_code | original batch reason or fixed safe failure reason |
| publication_state | NOT_STARTED / NOT_PUBLISHED / PUBLISHED / UNCONFIRMED |
| publication_unconfirmed | true exactly for UNCONFIRMED |
| interrupted | observed cancellation, including an actual interrupted batch |
| late_interrupted | cancellation observed after the actual Finish freeze |
| stage | fixed workflow/CLI stage, or null on normal publication |
| store_code | closed Store code or null |
| capacity_stage | fixed Store capacity stage or null |

| CLI exit | Meaning |
|---|---|
| 0 | actual complete batch, verified publication and owned closes confirmed |
| 2 / 3 / 4 | original syntax/profile, runtime/config, or scope/guard/adapter rejection |
| 5 | actual partial batch with confirmed publication |
| 6 | actual error/no executable collectors batch with confirmed publication |
| 7 | interruption observed before Terminal Commit; preserves actual batch_rc and all failure disposition |
| 8 | Storage/Workflow/cleanup/publication failure or output failure without observed interruption |

NOT_STARTED means the workflow was not entered. NOT_PUBLISHED means this
invocation did not admit Finalize; it is not a claim that a pre-existing
run does not exist. PUBLISHED requires an actual verified result, original
Writer Close and invocation-owned Root Close confirmation; a marker alone
is not proof. UNCONFIRMED preserves uncertainty after Finalize admission or
when necessary close/verification cannot be confirmed. Neither an RC7 nor an
RC8 implies absence of durable state. Do not interpret RC0 as PQC readiness.

SIGINT/SIGTERM use one private invocation disposition, with short masked
ownership transfer only. Cancellation before Reservation Admission creates
no new run, intent or Worker. After admission, the existing durable
transition completes and later dispatch stops. Pre-freeze cancellation
uses actual interrupted Finish. After freeze but before Finalize Admission,
return RC7, preserve the real batch RC and do not finalize. After admission,
retain the original single publication and frozen facts, recording late
cancellation. Storage/cleanup failure still retains its reason, stage and
certainty even when RC7 takes priority over RC8. Restore owned descriptors,
Writer, ContextVar, Subreaper, handlers and signal mask before handing the
result back to the CLI. Private Platform/A1/A2 callers retain their original
blocked cancellation signals and their pending state; only originally
unblocked SIGINT/SIGTERM are acquired by the Native invocation. The B1/B3
and public Execute blocked-mask refusal is unchanged. A refusal before
acquisition does not alter or drain the caller's signals.

The invocation closes its Root, completes the short signal handoff, and
integrates cleanup and cancellation before the Terminal Result Commit and
single stdout result. Pending observations/drains apply only to actually
owned blocked signals; a drain is nonblocking and bounded. A single safe
restoration remedy is allowed only with matching ownership readback. A
restoration fault remains a failure even if the remedy restores state.
After the final owned pending observation and handler handoff, subsequent
signals belong to the caller; they do not rewrite committed output or repeat
work. A genuine raising caller (KeyboardInterrupt) is preserved through
remaining owned cleanup and propagated, including through the private Native
workflow boundary. Reverse handoff is one bounded transaction, including
intervals between independent handler restorations. Each attempted handler
and changed mask has a private readback-based ownership disposition; a
returned resource is not acquired or restored again by this transaction.
One remaining-cleanup continuation preserves the first actual caller exception
and the existing per-operation remedy budgets. Persistent uncertainty is a
sticky cleanup failure, not successful restoration. No caller-owned pending
signal is consumed or re-sent. It is neither an invocation cancellation nor a storage or
stdout I/O failure. The Native-to-CLI non-raising latch still observes
invocation cancellation. Python main(argv) propagates the original caller
exception; the direct Execute script ends with process status 130, not a new
Scan Result Code. No new successful result is emitted after caller termination;
already emitted bytes are not repeated or rolled back, and the direct script
must not retry a blocked stdout flush during interpreter shutdown. Preserve genuine batch
facts and the original failure disposition in private exception context, with
any distinct signal cleanup fault retained. A short mask is never deliberately
retained across stdout or Storage I/O. Persistent inability to restore it is
a cleanup failure, not proof of normal ownership. Informational Execute help is also deferred until cleanup;
OS-forced termination is not a promise of a JSON result. Output failure is
not success and must not cause a retry. The original plan-only signal
semantics are unchanged.

A necessary signal cleanup failure is RC8 (RC7 if cancellation was already
observed), with stage CLEANUP and reason CONTROLLER_CLEANUP_UNCONFIRMED.
A preflight refusal plus cleanup failure uses the closed Execute result,
NOT_STARTED, and no fabricated batch RC/state. If an actual Storage or
Workflow failure already exists, keep its original reason, stage, store
code and capacity stage and emit the one fixed secondary stderr line
CONTROLLER_CLEANUP_UNCONFIRMED. Do not overwrite that tuple or change the
original Writer/Root close priority. PUBLISHED can coexist with RC7 or RC8
when actual verified publication and both Store closes were confirmed and
only the CLI signal handoff failed. A failed Native handoff without a
verified returned publication is UNCONFIRMED after Finalize admission;
NOT_PUBLISHED still means this invocation did not admit Finalize. Preserve
the genuine frozen Batch RC and facts in either case. Persistent restoration
failure is explicitly unconfirmed, never successful cleanup or a new scan.

### Offline reporting and recovery

Inspect the Execute result and the verified Store using the original
explicit offline tools. If needed, authorize explicit recovery separately;
never auto-recover or assume that an uncertain run is missing. Generate
reports only after verifying a published run, using the original opt-in
sequence (substitute its actual safe ID):

```sh
python3 -m tools.run_catalog --report-root /private/reports --with-v3
python3 -m tools.render_portal --report-root /private/reports --run-id native-0123456789abcdef0123456789abcdef --with-portal-v7
python3 -m tools.run_catalog --report-root /private/reports --with-v3
python3 -m tools.check_portal --report-root /private/reports --with-v3
```

Keep all results private. The execute JSON contains no raw exception,
traceback, paths, hostvars, authority label, targets, SSH argv or credentials.
Formal Controller, Oracle Linux 9.7/9.8/9.9, actual approved Inventory/SSH,
namespace, resource/durability/cleanup/load/Before-After, deployment and
browser acceptance remain #28; development integration does not authorize
Production execution or claim release acceptance.

## Downstream handoff and verification

#7 S3 now constructs its request (`profile`, `plan_only`, `run_flags`,
`inventory_flags`, `target_ids`, `active_opt_in`, `active_endpoints`) from
a trusted invocation and applies the existing canonical pure resolver,
first for run-level policy and then once per fixed target. Any denial
rejects the whole plan. It does not launch another Ansible play or reload
the Inventory. #8 must fix the
same native Inventory/Variable context (or proven equivalent snapshot)
with exact identities and effective connection context, revalidate scope/
profile before managed connection and use the expected target manifest
for COMPLETE/PARTIAL/ERROR/UNREACHABLE/NOT_ATTEMPTED, not just successful
reports. A saved plan or second drifted provider is not a safe dispatch
contract. These earlier scope requirements remain prerequisites of the
existing ENTRY-CLI path. The new native path uses the same actual native
context with the N1 exact binding capability, not a replacement snapshot;
its managed guard and result integration remain N2/N4 responsibilities. #9 owns private run_id/storage; #10 stable
namespace/target_id to host_id (never substitute address/path for literal
identity). No report, collector or active service validation is part of the
plan-only mode.

R4 focused development checks (trusted isolated synthetic source and
prepared runtime, no production data):

```sh
python3 -m py_compile tools/pqc_scan.py tools/ansible_entry.py tests/integration/test_scope.py tests/integration/test_native_playbook.py
PQC_SYNTHETIC_INVENTORY_MODE=inline ansible-inventory -i tests/fixtures/inventory_synthetic.py --list
PQC_SYNTHETIC_INVENTORY_MODE=lookup ansible-inventory -i tests/fixtures/inventory_synthetic.py --list
ansible-playbook -i localhost, --syntax-check playbooks/scan_ol9.yml
ansible-playbook -i localhost, --syntax-check playbooks/preflight.yml
python3 -m pytest -q -rs -p no:cacheprovider tests/integration/test_native_playbook.py
# Run directly affected test_scope.py nodeids for the N1 change.
```

The N1 suite witnesses actual native Inventory and PlaybookCLI listing;
the existing external-CLI and syntax commands above are historical
synthetic checks, not an alternative N1 admission or live interface.
Historical diagnostic-only test oracles exercise the retained NEF helper.
The suites trace actual native tools and provider invocations, retain
fixture/config bytes and modes, checks literal scope/precedence/flag
projection, input/source/diagnostic/process failures, fixed policy and
per-host decisions, whole-batch profile refusals and tripwire controls for
forbidden execution. Synthetic tests require no actual SSH. Use a
disposable offline environment without production credentials/agent/mounts;
do not impose universal socket denial on the legitimate DB provider.
Actual Controller ansible-core 2.18.3/Python 3.12.15, OL9.7/9.8/9.9, actual
Inventory DB/SSH/ProxyJump/config/permissions, load and integrated offline
release behavior are NOT_TESTED here and belong to #28. Development runtime
is not formal Controller or OL acceptance. Independent review and Owner
merge are separate; no release acceptance is implied.
