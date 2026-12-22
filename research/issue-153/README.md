# Issue 153: controller-side aggregation probe

Research fixture only. It uses one stock `ansible-playbook` invocation per case, the same inventory, and `--limit fx_first,fx_second`; `fx_excluded` stays in that inventory as a negative control. Nothing calls SSH or a remote module. The in-process test action returns Ansible's unreachable result or a synthetic success, not proof of a real connection failure. There are no custom callbacks.

Run with an **already installed** stock runtime:

```sh
umask 077
python3 check.py /absolute/path/to/ansible-playbook
```

The driver uses a fresh private directory under local `/tmp` and a clean Ansible environment. Keep its outputs outside Git. Only the Playbook writes reports. JSON lists selected aliases and allowlisted states; the HTML table reads that same JSON. The driver checks both artifacts against expected rows and checks that a raw-result canary is absent from reports and console output.

| Collection task | Selected fixture outcomes | Native RC observed | Coverage in JSON and HTML | Artifacts |
|---|---|---:|---|---|
| Default | First unreachable, second collected | 4 | PARTIAL | Both |
| Default | Both unreachable | 4 | Not reported | Neither |
| Task-local `ignore_unreachable` | First unreachable, second collected | 0 | PARTIAL | Both |
| Task-local `ignore_unreachable` | Both unreachable | 0 | NONE | Both |

Observed on ansible-core 2.19.11 with the linear strategy, one unsplit batch, and no fact gathering. With default handling, a surviving host can delegate aggregation to the controller. If every host is removed, neither delegated task executes. Retaining the hosts **only on the fixture collection task** leaves the registered result available; the Ansible recap counts it as ignored, even though the report states UNREACHABLE. RC 0 therefore does not mean complete coverage. Errors in the local report tasks are not ignored.

This is not a production collector, publication implementation, lab/SSH test, non-default strategy test, or a general availability guarantee; the local delegate and scratch destination must work. It does not test interrupts, other core versions, multiple collection tasks, or the product report schema.
