"""Controller-only scope planner and explicitly admitted native V2.0 scan."""
import argparse
import ctypes
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

try:
    import yaml
except ImportError:
    if __name__ == '__main__':
        print('INVENTORY_TOOL_MISSING', file=sys.stderr)
        sys.exit(3)
    raise

FLAGS = frozenset('pqc_collect_' + name for name in (
    'packages', 'openssl', 'sshd', 'ssh_host_keys', 'system_certs',
    'crypto_policy', 'nginx_certs', 'tls_services',
))
RUN_FIELDS = frozenset({
    'pqc_scan_hosts', 'pqc_scan_groups', 'pqc_max_hosts', 'pqc_run_id',
    'pqc_scan_profile', 'pqc_active_opt_in', 'pqc_active_endpoints',
})
RESERVED = frozenset({'all', 'ungrouped', 'pqc_runtime_targets'})
INTERNAL_FIELDS = frozenset({
    'scope_plan_version', 'plan_status', 'reason_code', 'target_ids', 'target_count',
    'plan_only', 'execution_allowed', 'active_dispatch_allowed', 'limits', 'run_id',
    'profile', 'run_flags', 'inventory_flags', 'active_opt_in', 'active_endpoints',
    'pqc_plan_only', 'pqc_execution_allowed', 'pqc_active_dispatch_allowed',
    'pqc_target_ids', 'pqc_runtime_targets', 'pqc_scope_plan', 'pqc_guard',
    'report_root', 'report_dir',
    'pqc_profile_policy', 'pqc_profile_request', 'pqc_profile_result',
    'profile_decision_version', 'profile_status', 'profile_decisions',
    'decision', 'requested_flags', 'per_collector', 'active_intent_validated',
    'inventory_flags_source', 'connection_status',
})
HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}\Z')
RUN_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z')
SCOPE_BYTES = 256 * 1024
OUT_BYTES = 32 * 1024 * 1024
ERR_BYTES = 1024 * 1024
FATAL_ENV = {
    'ANSIBLE_INVENTORY_ENABLED': 'script',
    'ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED': 'true',
    'ANSIBLE_INVENTORY_UNPARSED_FAILED': 'true',
}


class Denied(Exception):
    """Only constant, non-sensitive reason codes may cross the CLI boundary."""

    def __init__(self, code, reason):
        super().__init__(reason)
        self.code, self.reason = code, reason


def require(condition, code, reason):
    if not condition:
        raise Denied(code, reason)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Denied(2, 'INVALID_CLI')


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise Denied(2, 'DUPLICATE_OPTION')
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def _parse_invocation(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('-i', required=True, action=Once)
    parser.add_argument('--scope-file', action=Once)
    parser.add_argument('-e', action=Once)
    parser.add_argument('--host', action='append', default=[])
    parser.add_argument('--group', action='append', default=[])
    parser.add_argument('--plan-only', action=Once, nargs=0)
    parser.add_argument('--execute', action=Once, nargs=0)
    parser.add_argument('--report-root', action=Once)
    parser.add_argument('--inventory-authority-id', action=Once)
    parser.add_argument('--forks', action=Once)
    args = parser.parse_args(argv)
    require(args.plan_only or args.execute, 2, 'LIVE_NOT_AVAILABLE')
    require(not (args.plan_only and args.execute), 2, 'INVALID_CLI')
    if args.execute:
        require(args.report_root is not None, 2, 'REPORT_ROOT_REQUIRED')
        require(args.inventory_authority_id is None or re.fullmatch(
            r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', args.inventory_authority_id),
            2, 'INVALID_INVENTORY_AUTHORITY')
    else:
        require(args.report_root is None and args.inventory_authority_id is None, 2, 'INVALID_CLI')
    require(args.forks in (None, '1', '2'), 2, 'INVALID_FORKS')
    require(not (args.scope_file is not None and args.e is not None), 2, 'CONFLICTING_SCOPE')
    if args.e is not None:
        require(args.e.startswith('@') and len(args.e) > 1, 2, 'INVALID_EXTRA_VARS')
        args.scope_file = args.e[1:]
    require(not (args.scope_file is not None and (args.host or args.group)), 2, 'CONFLICTING_SCOPE')
    raw = read_scope(args.scope_file) if args.scope_file is not None else {
        'pqc_scan_hosts': args.host, 'pqc_scan_groups': args.group,
    }
    request = parse_scope(raw, int(args.forks or '2'))
    require(not args.execute or request['profile'] != 'active', 2, 'ACTIVE_NOT_AVAILABLE_V2_0')
    return args, request


def parse_cli(argv):
    args, request = _parse_invocation(argv)
    return args.i, request


class ScopeLoader(yaml.SafeLoader):
    """Safe YAML, no aliases/anchors/tags/merge, with bounded composition."""
    yaml_implicit_resolvers = {
        key: [(tag, rx) for tag, rx in values
              if tag not in ('tag:yaml.org,2002:bool', 'tag:yaml.org,2002:int')]
        for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.nodes = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        require(not isinstance(event, yaml.AliasEvent) and event.anchor is None
                and event.tag is None, 2, 'UNSAFE_SCOPE_YAML')
        self.depth += 1
        self.nodes += 1
        require(self.depth <= 16 and self.nodes <= 8192, 2, 'SCOPE_COMPLEXITY')
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            require(type(key) is str and key != '<<', 2, 'INVALID_SCOPE_KEY')
            require(key not in result, 2, 'DUPLICATE_SCOPE_KEY')
            result[key] = self.construct_object(value_node, deep=deep)
        return result


ScopeLoader.add_implicit_resolver('tag:yaml.org,2002:bool',
                                  re.compile(r'^(?:true|false)$', re.I), list('tTfF'))
ScopeLoader.add_implicit_resolver('tag:yaml.org,2002:int',
                                  re.compile(r'^(?:0|-?[1-9][0-9]*)$'), list('-0123456789'))


def read_scope(path):
    try:
        # Nonblocking open avoids hanging on a FIFO; only a regular file is read.
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), 'rb') as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 2, 'INVALID_SCOPE_FILE')
            data = stream.read(SCOPE_BYTES + 1)
        require(len(data) <= SCOPE_BYTES, 2, 'SCOPE_TOO_LARGE')
        text = data.decode('utf-8', errors='strict')
        require(not any(mark in text for mark in ('{{', '{%', '{#')), 2, 'UNSAFE_SCOPE_YAML')
        return yaml.load(text, Loader=ScopeLoader)
    except Denied:
        raise
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        raise Denied(2, 'INVALID_SCOPE_FILE') from None


def flag(value, code=2):
    if type(value) is bool:
        return value
    if type(value) is str and value.lower() in ('true', 'false'):
        return value.lower() == 'true'
    raise Denied(code, 'INVALID_COLLECTOR_FLAG')


def inventory_name(value):
    # Native Inventory owns names. Only validate the data boundary here:
    # nonempty UTF-8 text, without control characters or unpaired surrogates.
    # Never normalize, interpret a pattern or construct a path from a name.
    return (type(value) is str and bool(value)
            and re.search(r'[\x00-\x1f\x7f-\x9f\ud800-\udfff]', value) is None)


def names(value, code, reason):
    require(type(value) is list and all(inventory_name(x) for x in value), code, reason)
    return value


def parse_scope(raw, forks=2):
    require(type(raw) is dict and all(type(k) is str for k in raw), 2, 'INVALID_SCOPE')
    require(raw.keys() <= RUN_FIELDS | FLAGS, 2, 'UNSUPPORTED_SCOPE_FIELD')
    hosts = names(raw.get('pqc_scan_hosts', []), 4, 'UNSAFE_TARGET_NAME')
    groups = names(raw.get('pqc_scan_groups', []), 4, 'UNSAFE_TARGET_NAME')
    require(hosts or groups, 4, 'EMPTY_SCOPE')
    require(not any(x.lower() in RESERVED for x in hosts + groups), 4, 'RESERVED_TARGET')
    require(not any(loopback(x) for x in hosts + groups), 4, 'LOCAL_TARGET')
    cap = raw.get('pqc_max_hosts', 10)
    require(type(cap) is int and 1 <= cap <= 10, 2, 'INVALID_MAX_HOSTS')
    require(type(forks) is int and 1 <= forks <= 2, 2, 'INVALID_FORKS')
    run_id = raw.get('pqc_run_id')
    require('pqc_run_id' not in raw or type(run_id) is str and RUN_ID.fullmatch(run_id),
            2, 'INVALID_RUN_ID')
    profile = raw.get('pqc_scan_profile', 'baseline')
    require(type(profile) is str and profile in ('baseline', 'extended', 'active'),
            2, 'INVALID_PROFILE')
    opt_in = raw.get('pqc_active_opt_in', False)
    if type(opt_in) is str and opt_in.lower() in ('true', 'false'):
        opt_in = opt_in.lower() == 'true'
    endpoints = raw.get('pqc_active_endpoints', [])
    require(type(opt_in) is bool and type(endpoints) is list, 2, 'INVALID_ACTIVE_INTENT')
    require(len(endpoints) <= 200, 2, 'ENDPOINT_INVALID')
    if profile == 'active':
        require(opt_in, 2, 'ACTIVE_OPT_IN_REQUIRED')
        require(endpoints, 2, 'ENDPOINT_INVALID')
    else:
        require(not opt_in and not endpoints, 2, 'PROFILE_CONFLICT')
    return {'hosts': hosts, 'groups': groups, 'max_hosts': cap, 'forks': forks,
            'run_id': run_id, 'profile': profile, 'plan_only': True,
            'run_flags': {k: flag(raw[k]) for k in sorted(FLAGS & raw.keys())},
            'active_opt_in': opt_in, 'active_endpoints': endpoints}


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 3, 'DUPLICATE_INVENTORY_KEY')
            result[key] = value
        return result

    def nonfinite(_value):
        raise Denied(3, 'INVALID_INVENTORY_JSON')

    try:
        # parse_float also rejects finite syntax which overflows to infinity.
        def finite_float(value):
            number = float(value)
            if not -float('inf') < number < float('inf'):
                nonfinite(value)
            return number
        return json.loads(data.decode('utf-8', errors='strict'), object_pairs_hook=pairs,
                          parse_constant=nonfinite, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise Denied(3, 'INVALID_INVENTORY_JSON') from None


def loopback(value):
    value = value.lower().rstrip('.')
    if value in {'localhost', 'localhost.localdomain', 'localhost4', 'localhost6',
                 'localhost4.localdomain4', 'localhost6.localdomain6', 'ip6-localhost', 'ip6-loopback'}:
        return True
    address = value.strip('[]').split('%', 1)[0]
    try:
        ip = ipaddress.ip_address(address)
        return ip.is_loopback or ip.is_unspecified or bool(
            getattr(ip, 'ipv4_mapped', None) and (ip.ipv4_mapped.is_loopback or ip.ipv4_mapped.is_unspecified))
    except ValueError:
        # Recognize alternate numeric IPv4 spellings without DNS or sockets.
        try:
            packed = socket.inet_aton(address)
            return packed[0] == 127 or packed == b'\0' * 4
        except OSError:
            return False


def resolve_targets(inventory, request):
    """Validate one native, non-exported effective inventory and fix literal scope."""
    require(type(inventory) is dict, 3, 'INVALID_INVENTORY_STRUCTURE')
    meta = inventory.get('_meta')
    require(type(meta) is dict and meta.keys() <= {'hostvars', 'profile'}
            and ('profile' not in meta or meta['profile'] == 'inventory_legacy'),
            3, 'INVALID_INVENTORY_STRUCTURE')
    hostvars = meta.get('hostvars')
    require(type(hostvars) is dict and all(type(v) is dict for v in hostvars.values()),
            3, 'INVALID_INVENTORY_STRUCTURE')
    require(all(inventory_name(h) for h in hostvars), 3, 'INVALID_INVENTORY_STRUCTURE')
    graph, members = {}, {}
    for group, value in inventory.items():
        if group == '_meta':
            continue
        require(inventory_name(group), 3, 'INVALID_INVENTORY_STRUCTURE')
        require(type(value) is dict and value.keys() <= {'hosts', 'children', 'vars'}
                and type(value.get('vars', {})) is dict, 3, 'INVALID_INVENTORY_STRUCTURE')
        children = names(value.get('children', []), 3, 'INVALID_INVENTORY_STRUCTURE')
        hosts = names(value.get('hosts', []), 3, 'INVALID_INVENTORY_STRUCTURE')
        require(len(set(children)) == len(children) and len(set(hosts)) == len(hosts),
                3, 'INVALID_INVENTORY_STRUCTURE')
        graph[group], members[group] = children, hosts
    require('all' in graph, 3, 'INVALID_INVENTORY_STRUCTURE')
    # Native --list omits empty group objects but retains their parent references.
    # Referenced-only groups are known empty; they can never contribute a host.
    for child in {c for children in graph.values() for c in children} - graph.keys():
        graph[child], members[child] = [], []
    known_hosts = {h for hosts in members.values() for h in hosts}
    # The native formatter also omits hostvars entries for hosts with no vars.
    require(hostvars.keys() <= known_hosts, 3, 'INCONSISTENT_INVENTORY_HOSTS')
    # Iterative DFS: reject cycles and groups not reachable from native all.
    done, visiting = set(), set()
    stack = [('all', False)]
    while stack:
        group, leaving = stack.pop()
        if leaving:
            visiting.remove(group)
            done.add(group)
        elif group not in done:
            require(group not in visiting, 3, 'INVENTORY_CYCLE')
            visiting.add(group)
            stack.append((group, True))
            stack.extend((child, False) for child in reversed(graph[group]))
    require(done == graph.keys(), 3, 'ORPHAN_INVENTORY_GROUP')
    ungrouped = set(members.get('ungrouped', []))
    require(not graph.get('ungrouped') and not ungrouped.intersection(
        h for g, hs in members.items() if g not in ('all', 'ungrouped') for h in hs),
        3, 'INCONSISTENT_INVENTORY_HOSTS')
    require(all(h in known_hosts for h in request['hosts'])
            and all(g in graph for g in request['groups']), 4, 'UNKNOWN_TARGET')
    selected = set(request['hosts'])
    seen, pending = set(), list(request['groups'])
    while pending:
        group = pending.pop()
        if group not in seen:
            require(group.lower() not in RESERVED, 4, 'RESERVED_TARGET')
            seen.add(group)
            selected.update(members[group])
            pending.extend(graph[group])
    require(selected, 4, 'EMPTY_SCOPE')
    require(len(selected) <= request['max_hosts'], 4, 'HOST_LIMIT_EXCEEDED')
    targets, inventory_flags, connection_status = sorted(selected), {}, {}
    for host in targets:
        require(host.lower() not in RESERVED and not loopback(host), 4, 'LOCAL_TARGET')
        # The selected target ID is consumed by execution/IPC/Store, unlike
        # an unselected native alias or an opaque group lookup key.
        require(HOST.fullmatch(host) is not None, 4, 'UNSAFE_TARGET_NAME')
        values = hostvars.get(host, {})
        for key in ('ansible_connection', 'ansible_host', 'ansible_ssh_host'):
            if key in values:
                value = values[key]
                require(type(value) is str and value.strip() == value and bool(value)
                        and not re.search(r'[\x00-\x20\x7f{}]', value), 4, 'UNRESOLVED_CONNECTION')
                if key == 'ansible_connection':
                    require(value.lower().rsplit('.', 1)[-1] != 'local', 4, 'LOCAL_TARGET')
                else:
                    require(not loopback(value), 4, 'LOCAL_TARGET')
        require(not values.keys() & (RUN_FIELDS | INTERNAL_FIELDS)
                and not any(k.startswith('pqc_write_') or k.startswith('pqc_collect_') and k not in FLAGS
                            for k in values), 4, 'INVENTORY_SCOPE_CONFLICT')
        inventory_flags[host] = {k: flag(values[k], 4) for k in sorted(FLAGS & values.keys())}
        connection_status[host] = 'DECLARED' if 'ansible_connection' in values else 'UNKNOWN'
    return targets, inventory_flags, connection_status


# Fixed installation-relative sources. Neither scope nor inventory can select
# a policy, module, loader path or an alternative resolver implementation.
PROFILE_MODULE = ('ansible_collections/security/compliance_pqc_readiness/'
                  'plugins/modules/resolve_scan_profile.py')
PROFILE_POLICY = 'config/scan_profiles.yml'
PROFILE_FIELDS = frozenset({
    'profile_decision_version', 'profile', 'decision', 'reason_code', 'plan_only',
    'requested_flags', 'per_collector', 'active_intent_validated',
    'active_dispatch_allowed', 'execution_allowed',
})
ROW_FIELDS = frozenset({'id', 'requested', 'allowed_by_profile', 'planned_scope',
                        'request_source', 'collection_state', 'reason_code'})
DENIAL_REASONS = frozenset({'INVALID_INPUT', 'INVALID_POLICY', 'PROFILE_CONFLICT',
                            'ACTIVE_OPT_IN_REQUIRED', 'ENDPOINT_INVALID',
                            'TARGET_NOT_AUTHORIZED', 'ACTIVE_NOT_AVAILABLE_V2_0'})
ROW_REASONS = frozenset({'DISABLED_BY_USER', 'DISABLED_BY_PROFILE',
                         'NARROWED_BY_INVENTORY', 'PLAN_ONLY',
                         'ADAPTER_NOT_AVAILABLE', 'ACTIVE_NOT_AVAILABLE_V2_0'})


def fixed_source(root, relative, limit, reason):
    path = root / relative
    try:
        # The trusted repository root is resolved from this launcher, not cwd.
        # Refuse redirected/nonregular sources and bound reads even on failure.
        require(path.resolve(strict=True) == path, 3, reason)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 3, reason)
            raw = stream.read(limit + 1)
        require(len(raw) <= limit, 3, reason)
        return path, raw.decode('utf-8', errors='strict')
    except (OSError, ValueError, RuntimeError):
        raise Denied(3, reason) from None


def load_profile_contract():
    root = Path(__file__).resolve().parents[1]
    path, source = fixed_source(root, PROFILE_MODULE, 65536, 'PROFILE_RESOLVER_ERROR')
    try:
        spec = importlib.util.spec_from_file_location('_pqc_profile_resolver', path)
        module = importlib.util.module_from_spec(spec)
        # Import the fixed trusted source, without module search or cached pyc.
        # This is never evaluation of scope, inventory or endpoint data.
        exec(compile(source, str(path), 'exec'), module.__dict__)
        resolver, loader = module.resolve_scan_profile, module.load_policy
        if not callable(resolver) or not callable(loader):
            raise TypeError
    except (Exception, SystemExit):
        raise Denied(3, 'PROFILE_RESOLVER_ERROR') from None
    _, raw = fixed_source(root, PROFILE_POLICY, 16384, 'PROFILE_POLICY_ERROR')
    try:
        policy = loader(raw)
    except (Exception, SystemExit):
        raise Denied(3, 'PROFILE_POLICY_ERROR') from None
    return policy, resolver


def checked_profile(resolver, policy, request, inventory_layer):
    """Check the closed V1 output boundary, not a second policy engine."""
    reason = 'PROFILE_RESOLVER_ERROR'
    try:
        decision = resolver(policy, request)
    except (Exception, SystemExit):
        raise Denied(3, reason) from None
    try:
        require(type(decision) is dict and decision.keys() == PROFILE_FIELDS, 3, reason)
        profile = request['profile']
        status, code = decision['decision'], decision['reason_code']
        require(type(status) is str and status in ('VALIDATED', 'DEFERRED', 'DENIED')
                and type(code) is str, 3, reason)
        require(type(decision['profile_decision_version']) is int
                and decision['profile_decision_version'] == 1
                and type(decision['profile']) is str and decision['profile'] == profile
                and decision['plan_only'] is True
                and decision['execution_allowed'] is False
                and decision['active_dispatch_allowed'] is False
                and type(decision['active_intent_validated']) is bool, 3, reason)
        denied = status == 'DENIED'
        if denied:
            require(code in DENIAL_REASONS and not decision['active_intent_validated'], 3, reason)
        else:
            expected = ('DEFERRED', 'ACTIVE_NOT_AVAILABLE_V2_0') if profile == 'active' else (
                'VALIDATED', 'PLAN_ONLY')
            require((status, code) == expected
                    and decision['active_intent_validated'] is (profile == 'active'), 3, reason)
        flags, rows = decision['requested_flags'], decision['per_collector']
        require(type(flags) is dict and flags.keys() == FLAGS
                and all(type(value) is bool for value in flags.values())
                and type(rows) is list and len(rows) == len(FLAGS), 3, reason)
        seen = set()
        for row in rows:
            require(type(row) is dict and row.keys() == ROW_FIELDS, 3, reason)
            key = row['id']
            require(type(key) is str and key in FLAGS and key not in seen, 3, reason)
            seen.add(key)
            require(row['requested'] is flags[key] and type(row['allowed_by_profile']) is bool
                    and (not row['requested'] or row['allowed_by_profile'])
                    and type(row['planned_scope']) is str
                    and row['planned_scope'] in ('baseline', 'extended', 'active')
                    and type(row['request_source']) is str
                    and row['request_source'] in ('PROFILE_DEFAULT', 'RUN', 'INVENTORY_EFFECTIVE', 'NARROWED')
                    and row['collection_state'] == 'NOT_SCANNED'
                    and type(row['collection_state']) is str
                    and type(row['reason_code']) is str, 3, reason)
            if denied:
                require(not row['requested'] and not row['allowed_by_profile']
                        and row['reason_code'] == code, 3, reason)
            else:
                require(row['reason_code'] in ROW_REASONS, 3, reason)
        require(seen == FLAGS, 3, reason)
    except Denied:
        raise
    except (Exception, SystemExit):
        raise Denied(3, reason) from None
    if denied:
        if code == 'INVALID_POLICY':
            raise Denied(3, 'PROFILE_POLICY_ERROR')
        raise Denied(4 if inventory_layer or code == 'TARGET_NOT_AUTHORIZED' else 2, code)
    return decision


def profile_plan(targets, flags, request):
    policy, resolver = load_profile_contract()
    # Always pass the complete fixed manifest and run-level intent, but only
    # the current host's effective eight flags. No cross-host borrowing.
    common = {'profile': request['profile'], 'plan_only': True,
              'run_flags': request['run_flags'], 'target_ids': targets,
              'active_opt_in': request['active_opt_in'],
              'active_endpoints': request['active_endpoints']}
    run = checked_profile(resolver, policy, dict(common, inventory_flags={}), False)
    decisions = {}
    for host in targets:
        decision = checked_profile(resolver, policy, dict(common, inventory_flags=flags[host]), True)
        require(decision['decision'] == run['decision'], 3, 'PROFILE_RESOLVER_ERROR')
        decisions[host] = decision
    require(set(decisions) == set(targets) and len(decisions) == len(targets),
            3, 'PROFILE_RESOLVER_ERROR')
    return {'profile_decision_version': 1, 'profile': run['profile'],
            'profile_status': run['decision'], 'profile_decisions': decisions}


def build_plan(inventory, request):
    targets, flags, connection_status = resolve_targets(inventory, request)
    profiles = profile_plan(targets, flags, request)
    plan = {'scope_plan_version': 1, 'plan_status': 'READY', 'reason_code': 'TARGET_PLAN_READY',
            'plan_only': True, 'execution_allowed': False, 'active_dispatch_allowed': False,
            'target_ids': targets, 'target_count': len(targets),
            'limits': {'max_hosts': request['max_hosts'], 'forks': request['forks'],
                       'serial': 2, 'ssh_timeout_s': 15, 'command_timeout_s': 30},
            'run_flags': request['run_flags'], 'inventory_flags': flags,
            'inventory_flags_source': 'INVENTORY_EFFECTIVE', 'connection_status': connection_status,
            'active_opt_in': request['active_opt_in']}
    if request['run_id'] is not None:
        plan['run_id'] = request['run_id']
    # No endpoint tuple is retained in the plan, even in the internal result.
    plan.update(profiles)
    return plan


def inventory_source(raw):
    try:
        require(bool(raw) and not re.search(r'[\x00-\x1f\x7f,{}\[\]*?$`;&|<>\\]', raw),
                4, 'UNSAFE_INVENTORY_SOURCE')
        path = Path(raw).resolve(strict=True)
        require(not re.search(r'[\x00-\x1f\x7f,{}\[\]*?$`;&|<>\\]', str(path))
                and path.is_file() and os.access(path, os.X_OK), 4, 'UNSAFE_INVENTORY_SOURCE')
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), 'rb') as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode) and stream.read(2) == b'#!',
                    4, 'UNSAFE_INVENTORY_SOURCE')
        return str(path)
    except (OSError, RuntimeError, ValueError):
        raise Denied(4, 'UNSAFE_INVENTORY_SOURCE') from None


def reap_group(pgid):
    while True:
        try:
            pid, _ = os.waitpid(-pgid, os.WNOHANG)
            if not pid:
                return
        except ChildProcessError:
            return


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        raise Denied(3, 'INVENTORY_CLEANUP_UNCONFIRMED') from None


def bounded_command(argv, env, timeout=30, out_cap=OUT_BYTES, err_cap=ERR_BYTES):
    """Bound pipes and time; Linux controller reaps adopted same-group children.

    Trusted installed tools/provider must not detach. Not an OS sandbox.
    Reserve cleanup time within the command deadline, never dispatch on failure.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    old = ctypes.c_int()
    require(sys.platform.startswith('linux') and libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0
            and libc.prctl(36, 1, 0, 0, 0) == 0, 3, 'INVENTORY_PROCESS_CONTROL')
    deadline = time.monotonic() + timeout
    work_end = deadline - min(1.0, timeout / 2)
    proc = None
    quiescent = False
    try:
        proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        buffers = [bytearray(), bytearray()]
        with selectors.DefaultSelector() as sel:
            for i, stream in enumerate((proc.stdout, proc.stderr)):
                sel.register(stream, selectors.EVENT_READ, i)
            while sel.get_map():
                remaining = work_end - time.monotonic()
                require(remaining > 0, 3, 'INVENTORY_TIMEOUT')
                for key, _ in sel.select(remaining):
                    data = os.read(key.fd, 65536)
                    if not data:
                        sel.unregister(key.fileobj)
                        continue
                    i = key.data
                    require(len(buffers[i]) + len(data) <= (out_cap, err_cap)[i],
                            3, 'INVENTORY_OUTPUT_LIMIT')
                    buffers[i].extend(data)
        rc = proc.wait(timeout=max(0, work_end - time.monotonic()))
        reap_group(proc.pid)
        require(not group_exists(proc.pid), 3, 'INVENTORY_RESIDUAL_PROCESS')
        quiescent = True
        return rc, bytes(buffers[0]), bytes(buffers[1])
    except subprocess.TimeoutExpired:
        raise Denied(3, 'INVENTORY_TIMEOUT') from None
    except OSError:
        raise Denied(3, 'INVENTORY_TOOL_ERROR') from None
    finally:
        try:
            if proc is not None:
                # Reap the direct child with Popen; adopted descendants with waitpid.
                # A leader which is still alive keeps the group identity pinned.
                if not quiescent and (proc.poll() is None or group_exists(proc.pid)):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=max(0, deadline - time.monotonic()))
                    except subprocess.TimeoutExpired:
                        raise Denied(3, 'INVENTORY_CLEANUP_UNCONFIRMED') from None
                    while True:
                        reap_group(proc.pid)
                        if not group_exists(proc.pid):
                            break
                        require(time.monotonic() < deadline, 3, 'INVENTORY_CLEANUP_UNCONFIRMED')
                        time.sleep(0.01)
                proc.stdout.close()
                proc.stderr.close()
        finally:
            require(libc.prctl(36, old.value, 0, 0, 0) == 0, 3, 'INVENTORY_PROCESS_CONTROL')


# Recognize record boundaries, not warning families, messages or source paths.
_NATIVE_WARNING = re.compile(r'^[ \t]*(?:\[(?:deprecation )?warning\]:?|(?:deprecation )?warning:)', re.I)
_PYTHON_WARNING = re.compile(r'^[^\r\n]+:[0-9]+:[ \t]+(?:[^\W\d]\w*)?Warning:')
_WARNING_ORIGIN = re.compile(r'^[ \t]*Origin:[ \t]+\S[^\r\n]*$')
_PYTHON_SOURCE_LINE = re.compile(r'^  \S[^\r\n]*$')


def check_diagnostics(stderr):
    try:
        raw = stderr.decode('utf-8', errors='strict')
    except UnicodeError:
        raise Denied(3, 'INVALID_INVENTORY_DIAGNOSTIC') from None

    # Error first: inspect the entire original stream, including every warning
    # and context line. Explicit failure phrases may span whitespace. Do not
    # infer a failure from an Inventory-related word near an unrelated warning.
    text = ' '.join(raw.lower().split())
    failure = re.search(
        r'\btraceback\s*\(most recent call last\):|(?:^|\s)(?:error[!:]|fatal[!:])|\[(?:error|fatal)\]|'
        r'(?:failed|unable|could not|cannot|can not)\s+(?:(?:to|be)\s+)?'
        r'(?:pars(?:e|ed|ing)|load(?:ed|ing)?|read(?:ing)?|execut(?:e|ed|ing)|decod(?:e|ed|ing))\b|'
        r'\b(?:parse|parsing|load|loading|read|reading|execute|execution|decode|decoding)\s+failed\b|'
        r'no inventory (?:was )?parsed|only implicit localhost|no hosts matched|'
        r'declined parsing|not a valid inventory|skipping.{0,100}inventory source|'
        r'value could not be parsed as json|unable to get json decoder|completely failed to parse', text)
    # Subject/predicate failures are line-bound so independent warning records
    # cannot be joined by a broad keyword-distance rule.
    source_failure = re.search(
        r'\b(?:inventory(?: source| script| plugin)?|script|plugin|json|parser|source)'
        r'(?:[ \t]+(?:\'[^\'\r\n]*\'|"[^"\r\n]*"|<[^>\r\n]*>|[^\s]+))?'
        r'[ \t]+(?:(?:was|is|has been)[ \t]+)?'
        r'(?:ignored|skipped|declined|failed|not (?:parsed|found|loaded)|invalid json|'
        r'could[ \t]+not[ \t]+be[ \t]+opened|'
        r'failure(?=[ \t]*(?:[.:!]|\r?$))|'
        r'(?:returned|exited with|had|encountered|reported|produced)[ \t]+'
        r'(?:(?:a|an)[ \t]+)?(?:non[- ]?zero\b|execution error\b|invalid json\b))\b', raw, re.I | re.M)
    # An unquoted source path may contain spaces. Keep this extension to
    # the confirmed predicates, within one line, without interpreting the path.
    path_failure = re.search(
        r'\b(?:inventory (?:source|script|provider)|source|script|provider)[ \t]+'
        r'(?:[^\s\'"<>]*/)[^\r\n]*?[ \t]+'
        r'(?:returned[ \t]+non[- ]?zero[ \t]+exit[ \t]+code\b|'
        r'was[ \t]+skipped\b|could[ \t]+not[ \t]+be[ \t]+opened\b)', raw, re.I)
    require(not (failure or source_failure or path_failure
                 or re.search(r'(?im)^[ \t]*traceback\b', raw)),
            3, 'INVENTORY_PARSE_FAILURE')

    # Only one immediately attached, structurally identifiable context line
    # may follow a warning. Blank lines close the record. Neither the Origin
    # field nor Python's two-space source line is interpreted or executed.
    context = None
    for line in raw.splitlines():
        if not line.strip():
            context = None
        elif _NATIVE_WARNING.match(line):
            context = 'native'
        elif _PYTHON_WARNING.match(line):
            context = 'python'
        elif ((context == 'native' and _WARNING_ORIGIN.fullmatch(line))
              or (context == 'python' and _PYTHON_SOURCE_LINE.fullmatch(line))):
            context = None
        else:
            raise Denied(3, 'UNKNOWN_INVENTORY_DIAGNOSTIC')


def load_effective_inventory(source):
    source = inventory_source(source)
    inv = shutil.which('ansible-inventory')
    cfg = shutil.which('ansible-config')
    require(inv and cfg and Path(inv).absolute().parent == Path(cfg).absolute().parent,
            3, 'INVENTORY_TOOL_MISSING')
    env = dict(os.environ, **FATAL_ENV)
    if 'ANSIBLE_CONFIG' in env:
        require(bool(env['ANSIBLE_CONFIG']) and Path(env['ANSIBLE_CONFIG']).is_file(),
                3, 'INVENTORY_CONFIG_MISSING')
    rc, output, diagnostics = bounded_command([os.path.abspath(cfg), 'dump', '--format', 'json'], env)
    require(rc == 0, 3, 'INVENTORY_CONFIG_ERROR')
    check_diagnostics(diagnostics)
    config = strict_json(output)
    require(type(config) is list and all(type(x) is dict and (type(x.get('name')) is str
                                             or x.keys() == {'GALAXY_SERVERS'})
                                         for x in config), 3, 'INVENTORY_CONFIG_ERROR')
    settings = {}
    for item in config:
        if 'name' not in item:  # Native ansible-config includes a GALAXY_SERVERS record.
            continue
        name = item['name']
        require(name not in settings, 3, 'INVENTORY_CONFIG_ERROR')
        settings[name] = item.get('value')
    require(settings.get('INVENTORY_ENABLED') == ['script']
            and settings.get('INVENTORY_ANY_UNPARSED_IS_FAILED') is True
            and settings.get('INVENTORY_UNPARSED_IS_FAILED') is True, 3, 'INVENTORY_CONFIG_UNVERIFIED')
    rc, output, diagnostics = bounded_command([os.path.abspath(inv), '-i', source, '--list'], env)
    require(rc == 0, 3, 'INVENTORY_PROVIDER_ERROR')
    check_diagnostics(diagnostics)
    return strict_json(output)


def load_native_inventory(source):
    """N1: actual native InventoryCLI setup in one owned, bounded invocation."""
    source = inventory_source(source)
    env = dict(os.environ, **FATAL_ENV)
    if 'ANSIBLE_CONFIG' in env:
        require(bool(env['ANSIBLE_CONFIG']) and Path(env['ANSIBLE_CONFIG']).is_file(),
                3, 'INVENTORY_CONFIG_MISSING')
    entry = Path(__file__).resolve().with_name('ansible_entry.py')
    require(entry.is_file() and entry.resolve() == entry, 3, 'INVENTORY_TOOL_MISSING')
    rc, output, _diagnostics = bounded_command([sys.executable, '-B', str(entry), source], env)
    if rc != 0:
        reason = 'INVENTORY_PROVIDER_ERROR'
        try:
            failure = strict_json(output)
            if type(failure) is dict and set(failure) == {'pqc_entry_failure'}:
                reason = _closed(failure['pqc_entry_failure'], _PREFLIGHT_CODES, reason)
        except Denied:
            pass
        raise Denied(rc if rc in (2, 3, 4) else 3, reason)
    # S1: the original provider stream is not observable here. Never infer
    # warning/failure from an outer native label or expose the raw diagnostics.
    diagnostic = {'reason_code': 'OPERATIONAL_DIAGNOSTIC_UNKNOWN', 'warning_count': None}
    return strict_json(output), diagnostic


PUBLIC_FIELDS = ('scope_plan_version', 'plan_status', 'reason_code', 'plan_only',
                 'execution_allowed', 'active_dispatch_allowed', 'target_ids', 'target_count',
                 'profile_decision_version', 'profile', 'profile_status', 'profile_decisions')


# Execute's public diagnostics are closed. In particular, an arbitrary
# uppercase exception string is not a reason or store code.
_PREFLIGHT_CODES = frozenset('''
ACTIVE_NOT_AVAILABLE_V2_0 ACTIVE_OPT_IN_REQUIRED ADAPTER_NOT_AVAILABLE BATCH_GUARD_DENIED
BATCH_GUARD_TIMEOUT COMMAND_START_FAILED CONFLICTING_SCOPE CONNECTION_CONTEXT_DRIFT
CONNECTION_POLICY_DENIED CONTROLLER_CLEANUP_UNCONFIRMED CONTROLLER_TIMEOUT DUPLICATE_INVENTORY_KEY
DUPLICATE_OPTION DUPLICATE_SCOPE_KEY EMPTY_SCOPE ENDPOINT_INVALID HANDOFF_SIZE_LIMIT
HOST_KEY_CHECKING_REQUIRED HOST_LIMIT_EXCEEDED INCONSISTENT_INVENTORY_HOSTS INTERRUPTED
INVALID_ACTIVE_INTENT INVALID_ADAPTER_REGISTRY INVALID_ADAPTER_RESULT INVALID_BATCH_REQUEST
INVALID_CLI INVALID_COLLECTOR_FLAG INVALID_EXTRA_VARS INVALID_FORKS INVALID_INVENTORY_AUTHORITY
INVALID_INVENTORY_DIAGNOSTIC INVALID_INVENTORY_JSON INVALID_INVENTORY_STRUCTURE INVALID_MAX_HOSTS
INVALID_NATIVE_RESULT INVALID_PROFILE INVALID_RUN_ID INVALID_SCOPE INVALID_SCOPE_FILE
INVALID_SCOPE_KEY INVALID_TERMINAL_MANIFEST INVENTORY_CLEANUP_UNCONFIRMED INVENTORY_CONFIG_ERROR
INVENTORY_CONFIG_MISSING INVENTORY_CONFIG_UNVERIFIED INVENTORY_CYCLE INVENTORY_OUTPUT_LIMIT
INVENTORY_PARSE_FAILURE INVENTORY_PROCESS_CONTROL INVENTORY_PROVIDER_ERROR
INVENTORY_RESIDUAL_PROCESS INVENTORY_SCOPE_CONFLICT INVENTORY_SOURCE_DRIFT INVENTORY_TIMEOUT
INVENTORY_TOOL_ERROR INVENTORY_TOOL_MISSING LIVE_NOT_AVAILABLE LOCAL_OR_UNSAFE_CONNECTION
LOCAL_TARGET NATIVE_CONTEXT_ERROR NATIVE_CONTEXT_UNVERIFIED NATIVE_MODULE_UNVERIFIED
OPENSSH_EFFECTIVE_CONFIG_UNAVAILABLE ORPHAN_INVENTORY_GROUP PLATFORM_LEASE_UNAVAILABLE
PRODUCER_ADAPTER_NOT_AVAILABLE PRODUCER_VALIDATION_TIMEOUT PROFILE_CONFLICT PROFILE_POLICY_ERROR
PROFILE_RESOLVER_ERROR REMOTE_CLEANUP_UNCONFIRMED REPORT_ROOT_REQUIRED RESERVED_TARGET
SCOPE_COMPLEXITY SCOPE_TOO_LARGE SSH_CONFIG_GLOB_ORDER_UNVERIFIED SSH_CONFIG_INCLUDE_UNVERIFIED
SSH_CONFIG_LIMIT SSH_CONFIG_LIMIT_OR_CYCLE SSH_CONFIG_LIMIT_OR_DRIFT SSH_CONFIG_OS_LINK_UNQUALIFIED
SSH_CONFIG_SNAPSHOT_CLEANUP_FAILED SSH_CONFIG_SNAPSHOT_DRIFT SSH_CONFIG_SNAPSHOT_ERROR
SSH_CONFIG_SNAPSHOT_UNAVAILABLE SSH_CONFIG_UNVERIFIED SSH_IMPLICIT_ROOT_UNQUALIFIED
SSH_PROXY_CONFLICT SSSD_PROXY_UNQUALIFIED SSSD_PROXY_UNVERIFIED UNKNOWN_INVENTORY_DIAGNOSTIC
TARGET_NOT_AUTHORIZED UNKNOWN_TARGET UNRESOLVED_CONNECTION UNSAFE_INVENTORY_SOURCE UNSAFE_SCOPE_YAML UNSAFE_TARGET_NAME
UNSUPPORTED_PRODUCER UNSUPPORTED_SCOPE_FIELD UNSUPPORTED_SSH_EFFECTIVE_CONFIG
UNSUPPORTED_SSH_EXECUTABLE UNSUPPORTED_SSH_OPTION
'''.split())
_STORE_CODES = frozenset('''
ALREADY_EXISTS ALREADY_PUBLISHED ARTIFACT_CHANGED ARTIFACT_HASH ARTIFACT_SIZE ASSESSMENT_MISMATCH
ATTEMPT_STATE BATCH_COLLECTORS BATCH_CONTRACT BATCH_COVERAGE BATCH_HOSTS BATCH_HOST_STATE BATCH_RC
BATCH_RUN_REASON BATCH_RUN_STATE BATCH_SCOPE BATCH_TARGETS CFF_COUNTS CFF_EVIDENCE_HASH CFF_HOSTS
CFF_PAIR CFF_PROJECTION_LIMIT CFF_PROJECTION_MISMATCH CHECKPOINT_MISMATCH CHECKPOINT_SIZE_LIMIT
CHECKPOINT_TIME CORE_SIZE_LIMIT CORRUPT_CHECKPOINT DETAIL_COVERAGE DETAIL_STATE DIRECTORY_LIMIT
DUPLICATE_ARTIFACT DUPLICATE_INTENT DUPLICATE_KEY DUPLICATE_REF DUPLICATE_SLOT DUPLICATE_TARGET
DURABILITY_UNCONFIRMED EVIDENCE_SCOPE FORBIDDEN_FIELD FOREIGN_CHECKPOINT FOREIGN_COLLECTOR
FOREIGN_HOST FOREIGN_REF FROZEN_HOST FROZEN_SCOPE_MISMATCH HANDOFF_SIZE_LIMIT HOST_COVERAGE
HOST_IDENTITY HOST_LIMIT HOST_MANIFEST HOST_ORDER INCOMPLETE_PREPARED_ARTIFACT INCOMPLETE_RUN
INVALID_CAPACITY_STAGE INVALID_DETAIL INVALID_DETAIL_REQUIREMENT INVALID_ENUM INVALID_EVIDENCE
INVALID_ID INVALID_INTEGER INVALID_JSON INVALID_LEGACY_PROVENANCE INVALID_NATIVE_RESULT
INVALID_PRODUCER_BINDING INVALID_PRODUCER_DETAIL INVALID_REASON INVALID_REFS INVALID_ROOT
INVALID_RUN_ID INVALID_SHAPE INVALID_SLOT INVALID_SLOT_PATH INVALID_STAGE INVALID_STORE_DATA
INVALID_TARGET INVALID_TERMINAL_MANIFEST INVALID_TYPE JSON_LIMIT LEGACY_ATTEMPT LEGACY_BATCH
LEGACY_INPUT_HASH LEGACY_OUTCOME LEGACY_SCOPE LEGACY_SOURCE MANIFEST_IDENTITY MANIFEST_MISMATCH
MISSING_ARTIFACT MISSING_ASSESSMENT_PAIR MISSING_BATCH MISSING_EVIDENCE MISSING_TERMINAL_CHECKPOINT
NATIVE_BATCH_UNAVAILABLE NATIVE_CHECKPOINT_MISMATCH NATIVE_CHECKPOINT_ORDER NATIVE_INTENT_ORDER
NATIVE_INTENT_REQUIRED NATIVE_RUN_FACTS_MISMATCH NATIVE_TASK_REUSE NATIVE_WRITER_AUTHORITY
NONCANONICAL_EVIDENCE NONCANONICAL_MANIFEST NONCANONICAL_PRODUCER_DETAIL NO_EXECUTABLE_COLLECTORS
PRODUCER_DETAIL_MISMATCH PRODUCER_HANDOFF_MISSING PRODUCER_OUTCOME_MISMATCH
PRODUCER_REFERENCE_LIMIT PRODUCER_REFERENCE_MISMATCH PRODUCER_RULES_LIMIT PRODUCER_RULES_MISMATCH
PRODUCER_RULES_MISSING PRODUCER_TIME_MISMATCH PRODUCER_V2_UNAVAILABLE PROFILE_FLAGS
PUBLICATION_PREPARED RECOVERY_STAGE_LIMIT RECOVERY_STATE REQUIRED_ARTIFACT_MISSING
REQUIRED_DETAIL_MISSING RUN_BUSY RUN_IDENTITY_CHANGED RUN_ID_COLLISION RUN_NOT_FOUND RUN_STATE
SIZE_LIMIT SLOT_LIMIT SOURCE_KIND STORAGE_DEADLINE STORE_CLOSED STORE_CLOSE_UNCONFIRMED
STORE_IDENTITY_CHANGED STORE_IO TERMINAL_EXISTS TERMINAL_MISMATCH UNINDEXED_ARTIFACT
UNKNOWN_ATTEMPT UNPREPARED_CORE_ARTIFACT UNSAFE_ANCESTOR UNSAFE_DIRECTORY UNSAFE_FILE
UNSUPPORTED_ATOMIC_PUBLISH UNSUPPORTED_CHECKPOINT_VERSION UNSUPPORTED_FILESYSTEM
UNSUPPORTED_JOURNAL_VERSION UNSUPPORTED_LOCK UNSUPPORTED_MANIFEST_VERSION UNSUPPORTED_PLATFORM
UNVERIFIED_PRODUCER_FORMAT V3_ADMISSION_CAPACITY V3_CAPACITY_LIMIT WRITER_CLOSED_OR_FAILED
'''.split())

_WORKFLOW_STAGES = frozenset(('PREFLIGHT', 'RESERVATION', 'DISPATCH_INTENT',
    'DISPATCH', 'CHECKPOINT', 'FINALIZE', 'CLEANUP', 'TERMINAL'))
_WORKFLOW_REASONS = frozenset(('INTERRUPTED', 'RESERVATION_FAILED', 'INTENT_FAILED',
    'CHECKPOINT_FAILED', 'STORE_FD_IDENTITY', 'WORKER_IDENTITY_UNVERIFIED',
    'PERSISTENCE_CANCELLED', 'PUBLICATION_FAILED', 'STORE_CLOSE_UNCONFIRMED',
    'TERMINAL_UNCONFIRMED', 'STORAGE_DEADLINE', 'CONTROLLER_CLEANUP_UNCONFIRMED'))


def _closed(value, choices, fallback=None):
    return value if type(value) is str and value in choices else fallback


class _SignalOwnership:
    """One exclusive Controller's short, private signal ownership transfer.

    Only originally unblocked cancellation signals belong to this transfer.
    Readbacks qualify bounded restoration; a fault remains sticky even if
    the remedy succeeds. No mask spans acquisition or I/O. State and retry
    budgets belong to this invocation, not to a cleanup attempt.
    """
    def __init__(self, mask, observe):
        self.original = frozenset(mask)
        self.signals = tuple(sig for sig in (signal.SIGINT, signal.SIGTERM)
                             if sig not in self.original)
        self.blocked = self.original.union(self.signals)
        self.observe = observe
        self.attempted = self.acquired = self.failed = False
        self.handler = None
        self.previous = {}
        self.handler_states = {}
        self.mask_state = None  # no confirmed modification
        self._mask_may_own = False
        self._restore_steps = {}
        self._restore_done = set()
        self._reverse_steps = {True: 0, False: 0}
        self._reverse = False
        self.caller_exception = None
        self.returning = self.handoff_complete = False

    def _caller_interrupt(self, exc):
        # The installed invocation handlers do not raise. Require a real
        # restored/unchanged callable caller handler and an unblocked signal,
        # including the partial reverse phase, not merely a returning flag.
        restored = set()
        for sig in self.signals:
            try:
                current = signal.getsignal(sig)
            except (OSError, ValueError, RuntimeError):
                self.failed = True
                # Only a previous confirmed handoff can stand in for a
                # failed subsequent observation; never infer a foreign one.
                if self.handler_states.get(sig) != 'RETURNED':
                    continue
                current = self.previous.get(sig)
            if (callable(current) and current is not self.handler and
                    (sig not in self.previous or current is self.previous[sig])):
                restored.add(sig)
        if not restored:
            return False
        try:
            current = signal.pthread_sigmask(signal.SIG_BLOCK, ())
        except (OSError, ValueError, RuntimeError, KeyboardInterrupt):
            self.failed = True
        else:
            if not restored.difference(current):
                return False
        if self.caller_exception is None:
            self.caller_exception = exc
        return True

    def _interrupt(self, exc):
        if not (self._reverse and self._caller_interrupt(exc)):
            self.observe()

    def _mask(self, *, returning=False):
        for _ in range(2):
            try:
                return frozenset(signal.pthread_sigmask(signal.SIG_BLOCK, ()))
            except KeyboardInterrupt as exc:
                self._interrupt(exc)
            except Exception:
                break
        self.failed = True
        return None

    def _mask_readback(self, current):
        if current == self.original:
            self._mask_may_own = False
            if self.mask_state is not None or self.attempted:
                self.mask_state = 'RETURNED'
        elif current == self.blocked and self.signals and self._mask_may_own:
            self.acquired = True
            self.mask_state = 'OWNED'
        else:
            # An unknown readback may follow our own mutation. A proved
            # foreign value, however, cannot authorize a later overwrite.
            if current is not None:
                self._mask_may_own = False
            if self.attempted or current is not None:
                self.mask_state = 'UNCONFIRMED'
                self.failed = True

    def _transition(self, block, *, returning=False, remedy=False):
        if not self.signals:
            return True
        # Never re-acquire a mask returned by the final reverse transfer.
        if self._reverse and self.returning and block:
            self.failed = True
            return False
        if self._reverse and self.returning and self.mask_state == 'RETURNED':
            # Confirmation only. A caller that has already taken back its
            # mask may modify it; no readback can authorize another write.
            self._mask(returning=returning)
            return not block
        target = self.blocked if block else self.original
        before = self._mask(returning=returning)
        if before not in (self.original, self.blocked) or (
                not self.attempted and before != self.original):
            self._mask_readback(before)
            self.failed = True
            return False
        self._mask_readback(before)
        if before == target:
            return not block or self.mask_state == 'OWNED'
        # An unmask can only undo a confirmed modification by this invocation.
        if not block and self.mask_state != 'OWNED':
            self.failed = True
            return False
        self.attempted = True
        attempts = 2 if remedy else 1
        if self._reverse:
            attempts = max(0, attempts - self._reverse_steps[block])
        for _ in range(attempts):
            if self._reverse:
                self._reverse_steps[block] += 1
            # A fault can occur after the kernel changed the mask but before
            # Python observes the return. Reconcile before any remedy.
            self.mask_state = 'UNCONFIRMED'
            if block:
                self._mask_may_own = True
            try:
                signal.pthread_sigmask(signal.SIG_BLOCK if block else signal.SIG_SETMASK,
                                       self.signals if block else self.original)
            except KeyboardInterrupt as exc:
                self._interrupt(exc)
            except Exception:
                self.failed = True
            after = self._mask(returning=returning)
            self._mask_readback(after)
            if after == target:
                return True
            self.failed = True
            if after != before:
                break  # never restore over foreign/unknown ownership
        return False

    def block(self, *, remedy=False):
        return self._transition(True, remedy=remedy)

    def unmask(self, *, returning=False):
        return self._transition(False, returning=returning, remedy=True)

    def install(self, handler):
        self.handler = handler
        for sig in self.signals:
            # Record a possibly changed resource before the syscall. A
            # failed-before-change install will not become an owned restore.
            self.previous[sig] = signal.getsignal(sig)
            self.handler_states[sig] = 'UNCONFIRMED'
            signal.signal(sig, handler)
            if signal.getsignal(sig) is not handler:
                self.failed = True
                raise RuntimeError('CONTROLLER_CLEANUP_UNCONFIRMED')
            self.handler_states[sig] = 'OWNED'

    def pending(self):
        try:
            return signal.sigpending().intersection(self.signals)
        except Exception:
            self.failed = True
            return None

    def _restore_handler(self, sig, previous):
        if sig in self._restore_done or self.handler_states.get(sig) == 'RETURNED':
            return
        for _ in range(2 - self._restore_steps.get(sig, 0)):
            self._restore_steps[sig] = self._restore_steps.get(sig, 0) + 1
            try:
                current = signal.getsignal(sig)
                if current is previous:
                    self.handler_states[sig] = 'RETURNED'
                    self._restore_done.add(sig)
                    return
                if current is not self.handler:
                    break
                self.handler_states[sig] = 'OWNED'
                signal.signal(sig, previous)
                if signal.getsignal(sig) is previous:
                    self.handler_states[sig] = 'RETURNED'
                    self._restore_done.add(sig)
                    return
            except KeyboardInterrupt as exc:
                if not self._caller_interrupt(exc):
                    self.failed = True
            except Exception:
                self.failed = True
            # Restoration was interrupted or faulted. The next bounded step
            # starts with readback, not another unconditional signal.signal.
            self.failed = True
        # A last after-change fault may have returned the resource even
        # though the operation raised. This is readback only, no new remedy.
        try:
            current = signal.getsignal(sig)
        except (OSError, ValueError, RuntimeError):
            self.handler_states[sig] = 'UNCONFIRMED'
        else:
            self.handler_states[sig] = 'RETURNED' if current is previous else 'UNCONFIRMED'
        self._restore_done.add(sig)
        self.failed = True

    def handoff(self):
        if self.handoff_complete:
            return
        if not self.attempted and not self.previous:
            self.handoff_complete = True
            return
        self._reverse = True
        reverse_ready = False
        pending = None
        observations = 0
        drained, drain_steps = set(), {}
        # Protect the whole reverse transaction, including *between* calls.
        # A single real raising caller can interrupt an unprotected reverse
        # (e.g. two failed block attempts). Resume only outstanding work,
        # once, with the same per-operation budgets and original exception.
        for continuation in range(2):
            try:
                if not reverse_ready:
                    current = self._mask()
                    if not self.acquired and not self.previous:
                        if current is None:
                            current = self._mask()
                        if current != self.blocked or not self.signals:
                            # No proved change: never acquire unrelated state
                            # just to clean up a failed initial attempt.
                            self._mask_readback(current)
                            if self.mask_state == 'UNCONFIRMED':
                                self.failed = True
                            self.handoff_complete = True
                            return
                    self.block(remedy=True)
                    reverse_ready = True
                if not self.returning:
                    for sig, previous in self.previous.items():
                        if sig not in self._restore_done and self.handler_states.get(sig) != 'RETURNED':
                            self._restore_handler(sig, previous)
                    # Do not consume caller-owned blocked/pending signals.
                    # Only a confirmed owned short mask permits this drain.
                    current = self._mask()
                    if self.mask_state != 'RETURNED':
                        self._mask_readback(current)
                    if self.mask_state == 'OWNED' and current == self.blocked:
                        while pending is None and observations < 2:
                            observations += 1
                            pending = self.pending()
                        if pending:
                            self.observe()
                            for sig in pending:
                                if sig in drained:
                                    continue
                                for _ in range(2 - drain_steps.get(sig, 0)):
                                    drain_steps[sig] = drain_steps.get(sig, 0) + 1
                                    try:
                                        if signal.sigtimedwait({sig}, 0) is not None:
                                            drained.add(sig)
                                            break
                                    except Exception:
                                        pass
                                    self.failed = True
                                    if self._mask() != self.blocked or sig not in (self.pending() or ()):
                                        break
                    # Pending observation is the boundary. Later delivery is
                    # caller-owned. The continuation cannot block again.
                    self.returning = True
                self.unmask(returning=True)
                # All attempted resources now have a disposition, even if a
                # persistent OS failure prevented a safe restoration.
                for sig, state in self.handler_states.items():
                    if state != 'RETURNED':
                        self.handler_states[sig] = 'UNCONFIRMED'
                        self.failed = True
                if self.mask_state not in (None, 'RETURNED'):
                    self.mask_state = 'UNCONFIRMED'
                    self.failed = True
                self.handoff_complete = True
                return
            except KeyboardInterrupt as exc:
                self._interrupt(exc)
                if continuation:
                    self.failed = True
        # Beyond the single continuation guarantee, do not restart cleanup
        # or claim confirmation for anything still outstanding.
        for sig, state in self.handler_states.items():
            if state != 'RETURNED':
                self.handler_states[sig] = 'UNCONFIRMED'
        if self.mask_state != 'RETURNED':
            self.mask_state = 'UNCONFIRMED'
        self.failed = self.handoff_complete = True


class _InvocationSignals:
    """Caller-owned, non-raising latch through preflight and root close.

    The native workflow receives the explicit private disposition, not a
    module-global flag (batch_execution loads another Scope module instance).
    """
    def __init__(self):
        self.observed = self.committed = False
        self.native = None
        self.signal_cleanup_failed = False
        self.help_text = None
        self.caller_exception = None

    def observe(self, *_):
        if not self.committed:
            self.observed = True
            if self.native is not None:
                self.native.observe()

    def attach(self, native):
        self.native = native
        if self.observed:
            native.observe()

    def check(self):
        if self.observed:
            raise _InvocationCancelled()


class _InvocationCancelled(Exception):
    pass


def _execute_request(argv, out, latch):
    """One trusted invocation. Only the original B3 owns durable transitions."""
    import uuid
    from contextlib import redirect_stdout, redirect_stderr
    from io import StringIO
    store, verified, entered = None, False, False
    denied, deadlines, workflow_errors, store_errors = (Denied,), (), (), ()
    code = 8
    phase = 'PREFLIGHT'
    env = {}
    added_root = None
    try:
        # Argparse help is informational, not an execution result. Defer
        # its output too, so a necessary handoff fault cannot exit as success.
        with redirect_stdout(StringIO()) as information:
            try:
                args, request = _parse_invocation(argv)
            except SystemExit as exc:
                if exc.code != 0:
                    raise
                latch.help_text = information.getvalue()
                return 0
        latch.check()
        request['run_id'] = request['run_id'] or 'native-' + uuid.uuid4().hex
        out['run_id'] = request['run_id']
        # Fixed installed source, including script -I -B from another CWD.
        # Imports are lazy: Scope loading and plan-only never enter B3.
        root = Path(__file__).resolve().parents[1]
        if not sys.path or sys.path[0] != str(root):
            added_root = str(root)
            sys.path.insert(0, added_root)
        env = {k: os.environ.get(k) for k in FATAL_ENV}
        os.environ.update(FATAL_ENV)
        with open(os.devnull, 'w', encoding='utf-8') as sink, redirect_stdout(sink), redirect_stderr(sink):
            from tools import batch_execution as nb, run_store as rs, scan_workflow as sw
            from tools import run_store_v3 as v3, evidence
            require(all(Path(mod.__file__).resolve() == root/'tools'/name for mod, name in (
                (nb, 'batch_execution.py'), (rs, 'run_store.py'), (sw, 'scan_workflow.py'),
                (v3, 'run_store_v3.py'), (evidence, 'evidence.py'))), 3, 'NATIVE_CONTEXT_UNVERIFIED')
            denied, deadlines, workflow_errors, store_errors = (Denied, nb.Denied), (nb._Deadline,), (sw._WorkflowError,), (rs.StoreError,)
            latch.attach(sw._CancellationDisposition())
            latch.check()
            phase = 'ROOT_OPEN'
            store = rs.RunStore(args.report_root)
            latch.check()
            phase = 'PREFLIGHT'
            ctx = nb._NativeCollectorA2Context(args.i, request, inventory_authority_id=args.inventory_authority_id)
            latch.check()
            require(not any(ctx._decisions[n]['requested_flags'][f] for n in ctx._targets
                for f in ('pqc_collect_nginx_certs', 'pqc_collect_tls_services')), 4, 'ADAPTER_NOT_AVAILABLE')
            latch.check()
            phase = 'TERMINAL'
            entered = True
            out['publication_state'] = 'NOT_PUBLISHED'
            try:
                answer = sw._execute_native_scan_workflow(ctx, store, cancellation=latch.native)
            except KeyboardInterrupt as exc:
                # Exact invocation-local object identity, not an exception
                # class from a separately loaded Scope module or caller label.
                if latch.native.caller_exception is not exc:
                    raise
                latch.caller_exception = exc
                if latch.native.caller_failure is not None:
                    raise latch.native.caller_failure
                answer = latch.native.caller_result
            # A returned but inconsistent result cannot prove publication.
            out['publication_state'] = 'UNCONFIRMED'
            if not (type(answer) is sw._Result and type(answer.published) is rs.PublishedRun
                    and type(answer.batch_rc) is int and answer.batch_rc in (0, 5, 6, 7)):
                raise ValueError('INVALID_RESULT')
            manifest, batch = answer.published.manifest, answer.batch_manifest
            if not (manifest['run_id'] == request['run_id'] and manifest['publication_state'] == 'PUBLISHED'
                    and manifest['run_kind'] == 'NATIVE_SCAN' and manifest['source'] == evidence._native_v3_source()
                    and manifest['batch_rc'] == answer.batch_rc and manifest['run_state'] == batch['run_state']
                    and manifest['reason_code'] == batch['reason_code']
                    and batch['run_state'] in ('COMPLETE', 'PARTIAL', 'ERROR') and batch['reason_code'] in nb._RUN_REASONS):
                raise ValueError('INVALID_RESULT')
            code = answer.batch_rc
            out.update(batch_rc=code, run_state=batch['run_state'], reason_code=batch['reason_code'], stage=None)
            verified = True
    except denied as exc:
        code = exc.code if type(exc.code) is int and exc.code in (2, 3, 4) else 3
        out.update(stage='PREFLIGHT', reason_code=_closed(exc.reason, _PREFLIGHT_CODES, 'NATIVE_CONTEXT_ERROR'))
    except deadlines:
        code = 3
        out.update(stage='PREFLIGHT', reason_code='CONTROLLER_TIMEOUT')
    except workflow_errors as exc:
        latch.signal_cleanup_failed = exc.signal_cleanup_failed
        out.update(stage=_closed(exc.stage, _WORKFLOW_STAGES, 'TERMINAL'),
            reason_code=_closed(exc.reason, _WORKFLOW_REASONS, 'TERMINAL_UNCONFIRMED'),
            store_code=_closed(exc.store_code, _STORE_CODES),
            capacity_stage=_closed(exc.capacity_stage, v3.STAGES),
            batch_rc=exc.batch_rc if type(exc.batch_rc) is int and exc.batch_rc in (0, 5, 6, 7) else None,
            run_state=_closed(exc.run_state, ('COMPLETE', 'PARTIAL', 'ERROR')),
            publication_state='UNCONFIRMED' if exc.publication_unconfirmed else 'NOT_PUBLISHED')
        code = 7 if exc.interrupted or exc.late_interrupted or exc.batch_rc == 7 or exc.reason == 'PERSISTENCE_CANCELLED' else 8
    except store_errors as exc:
        out.update(stage=phase, reason_code='ROOT_OPEN_FAILED' if phase == 'ROOT_OPEN' else 'TERMINAL_UNCONFIRMED',
                   store_code=_closed(exc.code, _STORE_CODES))
        if entered:
            out['publication_state'] = 'UNCONFIRMED'
    except _InvocationCancelled:
        code = 7
        out.update(stage=phase, reason_code='INTERRUPTED')
    except KeyboardInterrupt:
        latch.observe()
        code = 7
        out.update(stage=phase, reason_code='INTERRUPTED')
        if entered:
            out['publication_state'] = 'UNCONFIRMED'
    except SystemExit as exc:
        code = 3 if phase == 'PREFLIGHT' and not entered else 8
        out.update(stage=phase, reason_code='NATIVE_CONTEXT_ERROR' if code == 3 else 'TERMINAL_UNCONFIRMED')
        if entered:
            out['publication_state'] = 'UNCONFIRMED'
    except Exception:
        # Last-resort safe failure, never a successful or partial publication.
        code = 3 if phase == 'PREFLIGHT' and not entered else 8
        out.update(stage=phase, reason_code='NATIVE_CONTEXT_ERROR' if code == 3 else
            'ROOT_OPEN_FAILED' if phase == 'ROOT_OPEN' else 'TERMINAL_UNCONFIRMED')
        if entered:
            out['publication_state'] = 'UNCONFIRMED'
    finally:
        if store is not None:
            try:
                store.close()
                if store._fd is not None:
                    raise ValueError('ROOT_CLOSE_UNCONFIRMED')
            except KeyboardInterrupt:
                latch.observe()
                code = 8
                out.update(stage='ROOT_CLOSE', reason_code='ROOT_CLOSE_UNCONFIRMED')
                verified = False
            except Exception as exc:
                code = 8
                out.update(stage='ROOT_CLOSE', reason_code='ROOT_CLOSE_UNCONFIRMED',
                    store_code=_closed(exc.code, _STORE_CODES) if isinstance(exc, store_errors) else None,
                    capacity_stage=None)
                verified = False
            if verified:
                out['publication_state'] = 'PUBLISHED'
        for key, previous in env.items():
            if previous is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = previous
        if added_root is not None:
            sys.path.remove(added_root)
    return code


def _terminal_disposition(out, code, latch):
    # All necessary ownership cleanup and the invocation-owned Root Close
    # precede the terminal disposition. Preserve any original workflow/store
    # failure tuple; the extra fixed diagnostic is only for coexisting faults.
    out = dict(out)
    supplemental = False
    interrupted_rc = code == 7
    if latch.signal_cleanup_failed:
        if code in (7, 8) and out['stage'] is not None and out['reason_code'] not in (
                'INTERRUPTED', 'CONTROLLER_CLEANUP_UNCONFIRMED'):
            supplemental = True
        else:
            out.update(stage='CLEANUP', reason_code='CONTROLLER_CLEANUP_UNCONFIRMED',
                       store_code=None, capacity_stage=None)
        code = 8
    out['late_interrupted'] = bool(latch.native and latch.native.late_interrupted)
    out['interrupted'] = bool(latch.observed or latch.native and latch.native.interrupted
        or interrupted_rc or out['batch_rc'] == 7)
    if out['interrupted']:
        code = 7
        if latch.help_text is not None and not latch.signal_cleanup_failed:
            out['reason_code'] = 'INTERRUPTED'
    out['publication_unconfirmed'] = out['publication_state'] == 'UNCONFIRMED'
    return code, out, supplemental


def _execute_main(argv):
    import threading
    out = dict(execution_result_version=1, run_id=None, batch_rc=None, run_state=None,
        reason_code='NATIVE_CONTEXT_ERROR', publication_state='NOT_STARTED',
        publication_unconfirmed=False, interrupted=False, late_interrupted=False,
        stage='PREFLIGHT', store_code=None, capacity_stage=None)
    if (threading.current_thread() is not threading.main_thread() or threading.active_count() != 1
            or signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0)):
        print('NATIVE_CONTEXT_UNVERIFIED', file=sys.stderr)
        return 3
    latch = _InvocationSignals()
    ownership = None
    code = 3
    terminal = None
    diagnostic_attempted = False
    try:
        try:
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
        except KeyboardInterrupt:
            latch.observe()
            out['reason_code'] = 'INTERRUPTED'
        except Exception:
            latch.signal_cleanup_failed = True
        else:
            if mask.intersection((signal.SIGINT, signal.SIGTERM)):
                # No ownership was acquired: leave the caller's handlers, mask
                # and pending signals entirely alone.
                print('NATIVE_CONTEXT_UNVERIFIED', file=sys.stderr)
                return 3
            ownership = _SignalOwnership(mask, latch.observe)
            out['reason_code'] = 'NATIVE_CONTEXT_UNVERIFIED'
            try:
                ready = False
                try:
                    if ownership.block() and not ownership.failed:
                        ownership.install(latch.observe)
                        pending = ownership.pending()
                        if pending:
                            latch.observe()
                        ready = (not ownership.failed and ownership.unmask()
                                 and not ownership.failed)
                except KeyboardInterrupt:
                    latch.observe()
                    out['reason_code'] = 'INTERRUPTED'
                except Exception:
                    # A partial install without a cleanup fault remains the original
                    # fixed preflight denial. No Context/Store is opened on setup failure.
                    out['reason_code'] = 'NATIVE_CONTEXT_UNVERIFIED'
                if ready:
                    code = _execute_request(argv, out, latch)
            finally:
                ownership.handoff()
                latch.signal_cleanup_failed |= ownership.failed
                if latch.caller_exception is None:
                    latch.caller_exception = ownership.caller_exception
        terminal = _terminal_disposition(out, code, latch)
        latch.committed = True
        if latch.caller_exception is not None:
            raise latch.caller_exception
        code, result, supplemental = terminal
        # No required cleanup after stdout. A later caller delivery cannot
        # restart the scan or rewrite bytes that were already emitted.
        try:
            if code == 0 and latch.help_text is not None:
                print(latch.help_text, end='', flush=True)
            elif code in (2, 3, 4):
                print(result['reason_code'], file=sys.stderr)
            else:
                if supplemental:
                    diagnostic_attempted = True
                    print('CONTROLLER_CLEANUP_UNCONFIRMED', file=sys.stderr)
                print(json.dumps(result, sort_keys=True), flush=True)
        except (OSError, ValueError):
            code = 7 if code == 7 else 8
        return code
    except KeyboardInterrupt as exc:
        # The original caller may raise just after the final unmask/readback
        # or during terminal assembly/output. Only the actual returned
        # ownership (or exact recorded cross-layer exception) qualifies.
        if latch.caller_exception is not exc:
            if ownership is None or not (ownership.caller_exception is exc or (
                    ownership.handoff_complete and ownership._caller_interrupt(exc))):
                raise
        if ownership is not None:
            latch.signal_cleanup_failed |= ownership.failed
        if terminal is None:
            terminal = _terminal_disposition(out, code, latch)
        code, result, supplemental = terminal
        latch.committed = True
        # Preserve genuine scan facts privately, not as a replacement for
        # the caller exception or as an execution authority.
        exc._pqc_execution_result = result
        exc._pqc_execution_rc = code
        exc._pqc_signal_cleanup_failed = latch.signal_cleanup_failed
        if supplemental and not diagnostic_attempted:
            try:
                print('CONTROLLER_CLEANUP_UNCONFIRMED', file=sys.stderr)
            except (OSError, ValueError):
                pass
        raise


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if '--execute' in argv:
        return _execute_main(argv)
    try:
        source, request = parse_cli(argv)
        inventory, diagnostic = load_native_inventory(source)
        plan = build_plan(inventory, request)
        # Internal only; the stable PUBLIC_FIELDS deliberately omit diagnostics.
        plan['inventory_diagnostic'] = diagnostic
        print(json.dumps({k: plan[k] for k in PUBLIC_FIELDS}, sort_keys=True))
        return 0
    except Denied as exc:
        print(exc.reason, file=sys.stderr)
        return exc.code
    except (OSError, ValueError, RecursionError, KeyboardInterrupt):
        print('INVENTORY_TOOL_ERROR', file=sys.stderr)
        return 3


if __name__ == '__main__':
    # Make a supported termination follow the same subprocess cleanup path.
    def terminate(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    try:
        sys.exit(main())
    except KeyboardInterrupt as exc:
        if '--execute' not in sys.argv[1:]:
            raise
        # A returned caller's termination is a process status, not Scan RC.
        # Keep a genuine prior failure visible using only closed safe codes;
        # never re-emit the result or expose the exception/traceback.
        result = getattr(exc, '_pqc_execution_result', None)
        if type(result) is dict and getattr(exc, '_pqc_execution_rc', None) in (2, 3, 4, 7, 8):
            reason = _closed(result.get('reason_code'), _PREFLIGHT_CODES | _WORKFLOW_REASONS | {
                'INTERRUPTED', 'ROOT_OPEN_FAILED', 'ROOT_CLOSE_UNCONFIRMED'})
            if reason is not None:
                try:
                    print(reason, file=sys.stderr, flush=True)
                except (OSError, ValueError, KeyboardInterrupt):
                    pass
        # The owned invocation is already unwound. Interpreter shutdown
        # must not retry a blocked/interrupted stdout flush or emit buffered
        # bytes after the caller's termination request.
        os._exit(130)
