"""Private B1 offline consistency verification, not acquisition authorization.

A receipt digest is a retained fact, not a substitute for its lost bytes.
Neither a consistent archive nor the projections returned here grant native
acquisition or persistence authority.
"""
import copy

from tools import batch_execution as batch, native_transport as native, scan_collectors as bridge

_HOST_ROW = {'prefix', 'facts', 'evidence', 'companions', 'outcomes', 'terminal'}
_RUN_ROW = {'run_id', 'scope', 'run_facts', 'hosts', 'manifest'}
_SCOPE = {'target_ids', 'flags', 'limits', 'profile'}
_LIMITS = {'max_hosts', 'forks', 'serial', 'ssh_timeout_s', 'command_timeout_s'}
_CLEANUP_STOPS = {'REMOTE_CLEANUP_UNCONFIRMED', 'CONTROLLER_CLEANUP_UNCONFIRMED'}
_RECEIPT_REASONS = {'COMMAND_OK', 'INVALID_COMMAND_CONTRACT', 'PROCESS_CONTROL_UNAVAILABLE',
    'COMMAND_START_FAILED', 'COMMAND_FAILED', 'COMMAND_TIMEOUT', 'COMMAND_OUTPUT_LIMIT',
    'COMMAND_IO_FAILED', 'RESIDUAL_PROCESS', 'INTERRUPTED'}


def _require(ok):
    bridge.require(ok, 'INVALID_NATIVE_RESULT')


def _stamp(value):
    bridge.evidence.STAMP.check(value, '$lifecycle.timestamp')
    return bridge.evidence._timestamp_key(value)


def _same(value, expected):
    # Canonical bytes distinguish bool/int and preserve array order.
    _require(bridge.wire_bytes(value) == bridge.wire_bytes(expected))


def _scope(run_id, scope, started_at, rules_raw):
    _require(type(run_id) is str and bridge.RUN.fullmatch(run_id))
    bridge._native_scope_authority(scope)
    targets, flags, limits = scope['target_ids'], scope['flags'], scope['limits']
    bridge.shape(limits, _LIMITS)
    _require(type(targets) is list and 1 <= len(targets) <= 10
             and all(type(n) is str and batch._scope.HOST.fullmatch(n)
                     and n.lower() not in batch._scope.RESERVED and not batch._scope.loopback(n)
                     for n in targets) and targets == sorted(set(targets))
             and type(flags) is dict and flags.keys() == set(targets)
             and all(type(v) is int for v in limits.values())
             and len(targets) <= limits['max_hosts'] <= 10 and limits['forks'] in (1, 2)
             and limits['serial'] == 2 and limits['ssh_timeout_s'] == 15
             and limits['command_timeout_s'] == 30 and scope['profile'] in ('baseline', 'extended'))
    for name in targets:
        bridge.requested(flags[name])
    _stamp(started_at)
    rules = bridge.assessment.load_rules(rules_raw)
    return rules, native._b1_hash(rules_raw), native._b1_sha(scope)


def _selected(producer, possible, flags, platform_snapshot, record):
    # A missing/uncommitted Platform snapshot cannot establish RPM eligibility.
    # Only the actually recorded ordered prefix of possible stages is checked.
    if producer == bridge.PLATFORM:
        if platform_snapshot is None:
            return possible
        return possible if bridge._rpm_eligible(platform_snapshot) else possible[:1]
    if platform_snapshot is None or bridge._platform_status(platform_snapshot) != 'UNVERIFIED':
        return ()
    if producer == bridge.OPENSSL:
        return tuple(s for _, s in bridge._openssl_plan(flags))
    if producer == bridge.POLICY:
        return tuple(s for _, s in bridge._policy_plan(flags, platform_snapshot))
    if producer == bridge.CERT:
        return tuple(s for _, s in bridge._cert_plan(flags, platform_snapshot))
    _require(producer == bridge.SSH)
    selected = tuple(s for _, s in bridge._ssh_plan(flags, platform_snapshot))
    if record is not None and record['snapshot'] is not None:
        # Only a validated, confirmed local halt shortens a selected plan.
        for i, stage in enumerate(selected):
            if record['snapshot']['slots'][stage]['reason'] in ('TIMEOUT', 'EXECUTION_ERROR'):
                return selected[:i+1]
    return selected


def _receipt_record(producer, record, stages, selected):
    """Check the retained stage/record correspondence, not raw receipts."""
    accepted = [s for s in stages if s['receipt_sha256'] is not None]
    used = [s for s in stages if s['record_index'] is not None]
    snapshot, reason = record['snapshot'], record['reason_code']
    if snapshot is None:
        _require(bool(accepted) and used == accepted[-1:]
                 and used[0]['reason_code'] == reason and record['cleanup_confirmed'] is True)
        # Earlier accepted slots are not committed observations on a failed
        # producer. Their known reasons still cannot hide a prior fatal stop.
        _require(all(s['reason_code'] in ({'COMMAND_OK'} | set(bridge._STAGE_RPM_FAILURES))
                     for s in accepted[:-1]))
        return
    _require(used == accepted and tuple(s['stage'] for s in used) == selected)
    if not selected:
        _require(producer != bridge.PLATFORM and (reason in ('PLATFORM_GAP', 'P1_TOOL_GAP')
                 or producer == bridge.POLICY and reason == 'COMMAND_OK'))
        return
    if producer == bridge.CERT:
        _require(len(used) == 1 and used[0]['reason_code'] == reason)
        return
    _require(reason == 'COMMAND_OK')
    for s in used:
        stage, why = s['stage'], s['reason_code']
        if why == 'COMMAND_OK':
            continue
        if producer == bridge.SSH:
            _require(why in bridge._SSH_ORDINARY_FAILURES)
            _same(snapshot['slots'][stage], bridge._ssh_slot('ERROR', bridge._SSH_ORDINARY_FAILURES[why]))
        else:
            _require(why in bridge._STAGE_RPM_FAILURES)
            gap = bridge._STAGE_RPM_FAILURES[why]
            if producer == bridge.PLATFORM:
                _require(stage != native.STAGES[0])
                _same(snapshot['rpms'][bridge.platform.PACKAGES[native.STAGES.index(stage)-1]],
                      dict(state='ERROR', reason=gap, rows=[]))
            elif producer == bridge.OPENSSL:
                _same(snapshot['slots'][stage], dict(state='ERROR', reason=gap, rc=None, rows=[]))
            else:
                _require(producer == bridge.POLICY)
                for name in bridge._POLICY_READER_SCOPES if stage == 'reader' else ('profile-show',):
                    _same(snapshot[name], bridge.crypto_policy.result('ERROR', gap))


def _stage_semantics(facts, plan, records, flags):
    stages, stop = facts['stages'], facts['stop_reason']
    platform_snapshot = records[0]['snapshot'] if records else None
    by_producer = {r['producer_id']: r for r in records}
    # At most one uncommitted producer may have a touched slot. The B1
    # journal cannot start a later producer before committing the predecessor.
    prior_open = True
    last_touched = max((s['ordinal'] for s in stages if s['reason_code'] not in native._B1_PENDING), default=-1)
    for producer, possible in plan:
        own = [s for s in stages if s['producer_id'] == producer]
        touched = [s for s in own if s['reason_code'] not in native._B1_PENDING]
        accepted = [s for s in touched if s['receipt_sha256'] is not None]
        record = by_producer.get(producer)
        selected = _selected(producer, possible, flags, platform_snapshot, record)
        # The sealed journal no longer contains NOT_DISPATCHED stage rows.
        # The prerequisite establishes known exclusions; a late interrupt
        # can change the host stop after the pending rows were labelled.
        eligible = _selected(producer, possible, flags, platform_snapshot, None)
        for s in own:
            if s['reason_code'] in native._B1_PENDING:
                known = platform_snapshot is not None and s['stage'] not in eligible
                skipped = known or s['ordinal'] < last_touched
                expected = ('NOT_SELECTED' if skipped or (stop is None and not facts['ssh_local_halt'])
                            else 'STOPPED')
                _require(s['reason_code'] == expected or (not skipped and stop == 'INTERRUPTED'
                         and not facts['ssh_local_halt'] and s['reason_code'] == 'NOT_SELECTED'))
        _require(tuple(s['stage'] for s in touched) == selected[:len(touched)]
                 and (prior_open or not touched and record is None)
                 and tuple(accepted) == tuple(touched[:len(accepted)]))
        for i, s in enumerate(accepted):
            _require(s['reason_code'] in _RECEIPT_REASONS
                     or producer == bridge.CERT and s['reason_code'] == 'TOOL_UNAVAILABLE')
            if i + 1 < len(touched):
                # An accepted predecessor constrains any later touched slot,
                # even before commit or before the next receipt is accepted.
                # Do not infer an uncommitted payload or a global stop.
                if producer == bridge.PLATFORM and s['stage'] == native.STAGES[0]:
                    _require(s['reason_code'] == 'COMMAND_OK')
                if producer == bridge.SSH:
                    _require(bridge._SSH_ORDINARY_FAILURES.get(s['reason_code']) not in
                             ('TIMEOUT', 'EXECUTION_ERROR'))
        if record is None:
            _require(not any(s['record_index'] is not None for s in own))
            prior_open = False
            if touched:
                _require(stop is not None)
        else:
            _require(prior_open)
            _receipt_record(producer, record, own, selected)
            # Committed records end their producer; no unaccepted extra
            # task can follow the actual record's last accepted stage.
            _require(touched == accepted)
            if (record['snapshot'] is None and producer == bridge.PLATFORM
                    or bridge.record_stop(record, staged_ssh=True)
                    or bridge._host_local_stop(record, staged_ssh=True)):
                prior_open = False
    # These flags are independently derived, never trusted just because the
    # hashes match. An accepted interrupted receipt requires a host stop.
    _require(facts['cleanup_unconfirmed'] == any('UNCONFIRMED' in (s['local_cleanup'], s['remote_cleanup']) for s in stages)
             and facts['ssh_local_halt'] == any(bridge._host_local_stop(r, staged_ssh=True) for r in records))
    if any(s['receipt_sha256'] is not None and s['reason_code'] == 'INTERRUPTED' for s in stages):
        _require(stop in _CLEANUP_STOPS | {'INTERRUPTED'})


def _host(run_id, scope, started_at, rules, rules_sha, scope_sha, row, uuids):
    bridge.shape(row, _HOST_ROW)
    facts, prefix = row['facts'], row['prefix']
    bridge.shape(facts, native._B1_HOST_KEYS)
    name = facts['target_id']
    _require(type(name) is str and name in scope['flags']
             and type(facts['lifecycle_version']) is int and facts['lifecycle_version'] == 1
             and (facts['run_id'], facts['scope_sha256'], facts['rules_sha256']) == (run_id, scope_sha, rules_sha)
             and type(facts['ssh_local_halt']) is bool and type(facts['cleanup_unconfirmed']) is bool
             and (facts['stop_reason'] is None or facts['stop_reason'] in native._B1_HOST_STOPS)
             and all(native._b1_digest(facts[k]) for k in ('prefix_sha256', 'evidence_sha256',
                     'companions_sha256', 'outcomes_sha256', 'terminal_sha256'))
             and len(bridge.wire_bytes(facts)) <= 16*1024
             and _stamp(started_at) <= _stamp(facts['sealed_at']))
    flags = scope['flags'][name]
    bridge._native_prefix_envelope(prefix, run_id, name, flags)
    _require(native._b1_sha(prefix) == facts['prefix_sha256'])
    # Normalizers receive private copies of bounded input; never mutate or
    # return aliases of the archived projection/typed snapshots.
    projection = bridge._normalize_offline_native_prefix(copy.deepcopy(prefix), run_id, name,
                                                          flags, started_at, rules, facts, scope=scope)
    records = prefix['records']
    plan = bridge._native_a2_plan(flags)
    native._b1_validate_stages(facts['stages'], plan, records, uuids)
    _stage_semantics(facts, plan, records, flags)
    terminal = batch._native_b1_host(name, flags, projection, facts)
    outcomes = [terminal['platform'], *terminal['collectors']]
    doc = projection.document
    doc['hosts'][0].update(host_state=terminal['host_state'], reason_code=terminal['reason_code'])
    state = terminal['host_state'] if terminal['host_state'] in ('COMPLETE', 'PARTIAL') else 'ERROR'
    doc['run'].update(run_state=state, recorded_at=facts['sealed_at'], finished_at=facts['sealed_at'])
    bridge.evidence.validate_document(doc)
    bridge.evidence.validate_document(row['evidence'])
    raw = bridge.evidence._encode(doc)
    _require(raw == bridge.evidence._encode(row['evidence'])
             and native._b1_hash(raw) == facts['evidence_sha256']
             and not doc['claims'] and not doc['findings'])
    for key, value in (('companions', projection.companions), ('outcomes', outcomes), ('terminal', terminal)):
        _same(row[key], value)
        _require(native._b1_sha(value) == facts[key+'_sha256'])
    return bridge.HostProjection(doc, {c['collector_id']: c for c in outcomes},
                                 projection.companions, projection.provider_count, projection.special)


def _replay_host(*, run_id, scope, started_at, rules_raw, host):
    """Recompute one sealed host; no partial result or native authority."""
    try:
        rules, rules_sha, scope_sha = _scope(run_id, scope, started_at, rules_raw)
        return _host(run_id, scope, started_at, rules, rules_sha, scope_sha, host, set())
    except Exception:
        raise bridge.BridgeError('INVALID_NATIVE_RESULT') from None


def _replay_run(result, rc, *, rules_raw):
    """Validate all expected hosts in frozen target order, or return nothing."""
    try:
        bridge.shape(result, _RUN_ROW)
        run_id, scope, run, hosts = (result[k] for k in ('run_id', 'scope', 'run_facts', 'hosts'))
        bridge.shape(run, native._B1_RUN_KEYS)
        started_at = run['started_at']
        rules, rules_sha, scope_sha = _scope(run_id, scope, started_at, rules_raw)
        targets = scope['target_ids']
        stop = run['stop_reason']
        _require(type(rc) is int and rc in (0, 5, 6, 7)
                 and type(run['lifecycle_version']) is int and run['lifecycle_version'] == 1
                 and (run['run_id'], run['scope_sha256'], run['rules_sha256'], run['rules_version']) ==
                     (run_id, scope_sha, rules_sha, rules['rule_version'])
                 and type(run['interrupted']) is bool and run['interrupted'] == (stop == 'INTERRUPTED')
                 and type(run['cleanup_unconfirmed']) is bool and (stop is None or stop in batch._FATAL)
                 and (not run['cleanup_unconfirmed'] or stop in _CLEANUP_STOPS | {'INTERRUPTED'})
                 and (stop not in _CLEANUP_STOPS or run['cleanup_unconfirmed'] is True)
                 and type(hosts) is list and len(hosts) == len(targets)
                 and type(run['host_facts_sha256s']) is list and len(run['host_facts_sha256s']) == len(targets)
                 and all(native._b1_digest(h) for h in run['host_facts_sha256s'])
                 and _stamp(started_at) <= _stamp(run['finished_at']))
        size = len(bridge.wire_bytes(run))
        _require(size <= 4*1024)
        uuids, projections, terminals, stopped = set(), {}, [], False
        previous = _stamp(started_at)
        for i, (target, row) in enumerate(zip(targets, hosts)):
            projection = _host(run_id, scope, started_at, rules, rules_sha, scope_sha, row, uuids)
            facts, terminal = row['facts'], row['terminal']
            _require(facts['target_id'] == target and native._b1_sha(facts) == run['host_facts_sha256s'][i]
                     and previous <= _stamp(facts['sealed_at']) <= _stamp(run['finished_at'])
                     and (not stopped or not terminal['attempted'])
                     and (not facts['cleanup_unconfirmed'] or run['cleanup_unconfirmed']))
            previous = _stamp(facts['sealed_at'])
            interrupted = facts['stop_reason'] == 'INTERRUPTED' or any(s['receipt_sha256'] is not None
                            and s['reason_code'] == 'INTERRUPTED' for s in facts['stages'])
            _require(not interrupted or run['interrupted'])
            if facts['stop_reason'] in batch._FATAL or facts['cleanup_unconfirmed'] or interrupted:
                stopped = True
                _require(stop is not None and (stop in _CLEANUP_STOPS | {'INTERRUPTED'}
                         or stop == facts['stop_reason']))
            size += len(bridge.wire_bytes(facts))
            projections[target] = projection
            terminals.append(terminal)
        _require(size <= 164*1024)
        expected_rc, manifest = batch._native_b1_manifest(scope, terminals, stop)
        _require(expected_rc == rc)
        _same(result['manifest'], manifest)
        return projections
    except Exception:
        raise bridge.BridgeError('INVALID_NATIVE_RESULT') from None
