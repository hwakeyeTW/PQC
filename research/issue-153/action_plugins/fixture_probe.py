"""Test-only Ansible action. No connection, module, shell, or I/O."""
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        case = self._task.args["case"]
        alias = task_vars["inventory_hostname"]
        if case not in ("mixed", "all_down") or alias not in ("fx_first", "fx_second"):
            return {"failed": True, "msg": "unexpected fixture input"}
        if case == "all_down" or alias == "fx_first":
            return {"unreachable": True, "msg": "PRIVATE_FIXTURE_CANARY_153"}
        return {"changed": False, "fixture_ok": True, "msg": "PRIVATE_FIXTURE_CANARY_153"}
