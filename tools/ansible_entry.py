"""N1 internal native Inventory setup and exact scope binding; no live entry."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from contextlib import contextmanager

# The trusted sibling launcher supplies the existing pure scope/profile rules.
# No Ansible import is made in the outer launcher or during legacy execution.
if __package__:
    from . import pqc_scan as scope
else:
    import pqc_scan as scope


def _source_stamp(source):
    scope.require(scope.inventory_source(source) == source, 3, 'INVENTORY_SOURCE_DRIFT')
    s = os.stat(source, follow_symlinks=False)
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def check_native_options(source, *, plan_only):
    from ansible import constants as C, context

    options = context.CLIARGS
    scope.require(tuple(options.get('inventory') or ()) == (source,)
                  and tuple(C.INVENTORY_ENABLED) == ('script',)
                  and C.INVENTORY_ANY_UNPARSED_IS_FAILED is True
                  and C.INVENTORY_UNPARSED_IS_FAILED is True
                  and all(os.environ.get(k) == v for k, v in scope.FATAL_ENV.items()),
                  3, 'INVENTORY_CONFIG_UNVERIFIED')
    scope.require(not options.get('extra_vars'), 2, 'INVALID_EXTRA_VARS')
    # No Vault/password acquisition or cache flush is a PQC plan operation.
    scope.require(not (options.get('flush_cache') or options.get('vault_ids')
                      or options.get('vault_password_files') or options.get('ask_vault_pass')
                      or C.DEFAULT_VAULT_IDENTITY_LIST or C.DEFAULT_VAULT_PASSWORD_FILE),
                  3, 'INVENTORY_CONFIG_UNVERIFIED')
    if plan_only:
        scope.require(options.get('list') is True and not options.get('export')
                      and not options.get('subset') and not options.get('output_file'),
                      3, 'INVENTORY_CONFIG_UNVERIFIED')


def check_native_context(source, loader, inventory, variables, *, plan_only):
    from ansible.inventory.manager import InventoryManager
    from ansible.parsing.dataloader import DataLoader
    from ansible.vars.manager import VariableManager

    check_native_options(source, plan_only=plan_only)
    scope.require(isinstance(loader, DataLoader) and isinstance(inventory, InventoryManager)
                  and isinstance(variables, VariableManager)
                  and inventory._loader is loader and variables._loader is loader
                  and variables._inventory is inventory
                  and tuple(inventory._sources) == (source,)
                  and tuple(inventory._inventory.processed_sources) == (source,),
                  3, 'NATIVE_CONTEXT_UNVERIFIED')
    scope.require(not variables.extra_vars, 2, 'INVALID_EXTRA_VARS')


def _scalar(value):
    # Ansible's native tags can subclass str/int. Never template or stringify
    # arbitrary objects, coerce bools into ints, or copy unconsumed hostvars.
    if isinstance(value, str):
        return str(value)
    if type(value) is bool or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    return value


def _bounded_projection(value):
    try:
        data = json.dumps(value, allow_nan=False, ensure_ascii=True).encode('ascii')
    except (TypeError, ValueError, RecursionError):
        raise scope.Denied(3, 'INVALID_INVENTORY_STRUCTURE') from None
    scope.require(len(data) <= scope.OUT_BYTES, 3, 'INVENTORY_OUTPUT_LIMIT')
    return scope.strict_json(data)


def project_native_scope(inventory, variables, request):
    """Project only consumed fields from the actual native objects, not a loader."""
    graph = {'_meta': {'hostvars': {}}}
    for name, group in inventory.groups.items():
        scope.require(isinstance(name, str) and str(name) != '_meta'
                      and str(name) not in graph and isinstance(group.name, str)
                      and str(group.name) == str(name), 3, 'INVALID_INVENTORY_STRUCTURE')
        graph[str(name)] = {'hosts': [_scalar(h.name) for h in group.hosts],
                            'children': [_scalar(g.name) for g in group.child_groups]}
    graph = _bounded_projection(graph)
    members = {h for g, row in graph.items() if g != '_meta' for h in row['hosts']}
    scope.require(members == set(inventory.hosts), 3, 'INCONSISTENT_INVENTORY_HOSTS')
    targets, _, _ = scope.resolve_targets(graph, request)
    consumed = scope.FLAGS | scope.RUN_FIELDS | scope.INTERNAL_FIELDS | {
        'ansible_connection', 'ansible_host', 'ansible_ssh_host'}
    for name in targets:
        host = inventory.hosts[name]
        scope.require(isinstance(host.name, str) and str(host.name) == name,
                      3, 'INCONSISTENT_INVENTORY_HOSTS')
        values = variables.get_vars(host=host, include_hostvars=False, stage='all')
        scope.require(isinstance(values, dict), 3, 'INVALID_INVENTORY_STRUCTURE')
        selected = {}
        for key, value in values.items():
            if not isinstance(key, str):
                continue
            key = str(key)
            if key in consumed or key.startswith(('pqc_write_', 'pqc_collect_')):
                scope.require(key not in selected, 3, 'INVALID_INVENTORY_STRUCTURE')
                # Keep the presence of forbidden inputs, not their contents.
                if key in scope.RUN_FIELDS | scope.INTERNAL_FIELDS or key.startswith('pqc_write_') or (
                        key.startswith('pqc_collect_') and key not in scope.FLAGS):
                    selected[key] = None
                else:
                    selected[key] = _scalar(value)
        graph['_meta']['hostvars'][name] = selected
    # The same existing typed scope, flags and profile resolver as plan-only.
    return scope.build_plan(_bounded_projection(graph), request)


def _native_aliases(inventory, hosts):
    # Native InventoryManager.list_hosts / CLI.get_host_list return Host
    # objects. Bind each result to the same actual inventory, not str(host).
    aliases = set()
    for host in hosts:
        name = getattr(host, 'name', None)
        scope.require(isinstance(name, str) and inventory.hosts.get(name) is host
                      and name not in aliases, 4, 'TARGET_NOT_AUTHORIZED')
        aliases.add(str(name))
    return aliases


@contextmanager
def bind_exact_scope(source, loader, inventory, variables, request):
    """Keep this context open across the native invocation. N1 does not execute.

    The native CLI's later get_host_list() must consume the same private limit.
    No replacement inventory, provider call, worker or executor is created.
    """
    from ansible import context
    from ansible.cli import CLI
    from ansible.errors import AnsibleError
    from ansible.utils.context_objects import CLIArgs

    check_native_context(source, loader, inventory, variables, plan_only=False)
    scope.require(inventory._subset is None and inventory._restriction is None,
                  3, 'NATIVE_CONTEXT_UNVERIFIED')
    plan = project_native_scope(inventory, variables, request)
    expected = set(plan['target_ids'])
    original = context.CLIARGS
    external = original.get('subset')
    permitted = expected
    if external is not None:
        scope.require(bool(external), 4, 'EMPTY_SCOPE')
        try:
            inventory.subset(external)
            scope.require(inventory._subset and any(str(p).strip() for p in inventory._subset),
                          4, 'EMPTY_SCOPE')
            permitted = expected & _native_aliases(inventory, inventory.list_hosts('all'))
        except AnsibleError:
            raise scope.Denied(4, 'TARGET_NOT_AUTHORIZED') from None
    scope.require(permitted, 4, 'EMPTY_SCOPE')
    aliases = sorted(permitted)
    scope.require(all(scope.HOST.fullmatch(a) and a.lower() not in scope.RESERVED
                      for a in aliases), 4, 'UNSAFE_TARGET_NAME')
    # This is only an alias limit, never a copy of Inventory/vars/config.
    with tempfile.TemporaryDirectory(prefix='pqc-limit-') as directory:
        root = Path(directory)
        scope.require(stat.S_IMODE(root.stat().st_mode) == 0o700,
                      3, 'NATIVE_CONTEXT_UNVERIFIED')
        path = root / 'targets'
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              0o600), 'w', encoding='ascii') as stream:
            stream.write(''.join(a + '\n' for a in aliases))
        scope.require(stat.S_IMODE(path.stat().st_mode) == 0o600,
                      3, 'NATIVE_CONTEXT_UNVERIFIED')
        limit = '@' + str(path)
        try:
            # CLIARGS is immutable. Use the native CLIArgs type and change only
            # subset, so the subsequent normal PlaybookCLI.get_host_list call
            # cannot overwrite the binding with the earlier external limit.
            context.CLIARGS = CLIArgs(dict(original, subset=limit))
            try:
                actual = CLI.get_host_list(inventory, context.CLIARGS['subset'])
            except AnsibleError:
                raise scope.Denied(4, 'TARGET_NOT_AUTHORIZED') from None
            scope.require(len(actual) == len(aliases) and _native_aliases(inventory, actual) == permitted,
                          4, 'TARGET_NOT_AUTHORIZED')
            yield plan, tuple(aliases), path
        finally:
            context.CLIARGS = original


def _inventory_cli(source):
    # Import native CLI only inside the bounded child, after FATAL_ENV is set.
    try:
        from ansible.cli.inventory import InventoryCLI
    except ModuleNotFoundError as exc:
        raise scope.Denied(3, 'INVENTORY_TOOL_MISSING' if exc.name == 'ansible'
                           else 'INVENTORY_CONFIG_ERROR') from None
    except (Exception, SystemExit):
        raise scope.Denied(3, 'INVENTORY_CONFIG_ERROR') from None

    class CheckedInventoryCLI(InventoryCLI):
        checked = False

        def _play_prereqs(self):
            scope.require(not self.checked and not self.USES_CONNECTION,
                          3, 'NATIVE_CONTEXT_UNVERIFIED')
            check_native_options(source, plan_only=True)
            self.source_stamp = _source_stamp(source)
            loader, inventory, variables = super()._play_prereqs()
            check_native_context(source, loader, inventory, variables, plan_only=True)
            scope.require(_source_stamp(source) == self.source_stamp, 3, 'INVENTORY_SOURCE_DRIFT')
            self.checked = True
            return loader, inventory, variables

    cli = CheckedInventoryCLI(['ansible-inventory', '-i', source, '--list'])
    try:
        cli.run()
    except SystemExit as exc:
        scope.require(exc.code == 0, 3, 'INVENTORY_PROVIDER_ERROR')
    except scope.Denied:
        raise
    except Exception:
        raise scope.Denied(3, 'INVENTORY_PROVIDER_ERROR') from None
    scope.require(cli.checked, 3, 'NATIVE_CONTEXT_UNVERIFIED')
    scope.require(_source_stamp(source) == cli.source_stamp, 3, 'INVENTORY_SOURCE_DRIFT')


def _child_main():
    # Internal bounded subprocess, not an additional product/live CLI. Native
    # effective --list stdout and diagnostics go only to the launcher's pipes.
    try:
        scope.require(len(sys.argv) == 2, 2, 'INVALID_CLI')
        source = scope.inventory_source(sys.argv[1])
        _inventory_cli(source)
        return 0
    except scope.Denied as exc:
        print(json.dumps({'pqc_entry_failure': exc.reason}))
        return exc.code
    except (Exception, SystemExit, KeyboardInterrupt):
        print(json.dumps({'pqc_entry_failure': 'INVENTORY_TOOL_ERROR'}))
        return 3


if __name__ == '__main__':
    sys.exit(_child_main())
