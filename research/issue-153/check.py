"""Offline synthetic test driver. It verifies, but never writes, the reports."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser

HERE = Path(__file__).resolve().parent
ROWS = ["fx_first", "fx_second"]
CANARY = b"PRIVATE_FIXTURE_CANARY_153"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class TableView(HTMLParser):
    def __init__(self):
        super().__init__()
        self.key = None
        self.values = {"run": [], "coverage": [], "td": []}

    def handle_starttag(self, tag, attrs):
        if tag == "td":
            self.key = "td"
        elif tag == "p":
            self.key = dict(attrs).get("id")

    def handle_endtag(self, tag):
        if tag in ("td", "p"):
            self.key = None

    def handle_data(self, data):
        if self.key in self.values:
            self.values[self.key].append(data)


def main():
    require(len(sys.argv) == 2, "usage: python3 check.py /existing/bin/ansible-playbook")
    binary = shutil.which(sys.argv[1])
    require(binary, "ansible-playbook was not found")
    binary = str(Path(binary).absolute())
    root = Path(tempfile.mkdtemp(prefix="pqc153-run-", dir="/tmp"))
    cfg = root / "ansible.cfg"
    cfg.write_text("[defaults]\nretry_files_enabled = False\nstdout_callback = default\n")
    env = {"PATH": os.defpath, "HOME": str(root), "ANSIBLE_CONFIG": str(cfg),
           "ANSIBLE_NOCOLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"}
    version = subprocess.run([binary, "--version"], env=env, cwd=HERE,
                             check=True, timeout=30, capture_output=True, text=True)
    print(version.stdout.splitlines()[0], flush=True)
    print(f"Scratch evidence: {root}", flush=True)
    for retain in (False, True):
        for case in ("mixed", "all_down"):
            run_id = ("retain-" if retain else "default-") + case
            dest = root / run_id
            dest.mkdir(mode=0o700)
            args = [binary, "-i", str(HERE / "inventory.yml"), str(HERE / "probe.yml"),
                    "--limit", ",".join(ROWS), "-e", json.dumps(
                        {"fixture_case": case, "retain_unreachable": retain,
                         "fixture_run": run_id, "output_dir": str(dest)})]
            p = subprocess.run(args, env=env, cwd=HERE, capture_output=True, timeout=90)
            (dest / "stdout.txt").write_bytes(p.stdout)
            (dest / "stderr.txt").write_bytes(p.stderr)
            print(run_id, "ansible_rc=", p.returncode,
                  "json=", (dest / "result.json").is_file(),
                  "html=", (dest / "result.html").is_file(), flush=True)
            require(CANARY not in p.stdout + p.stderr, f"{run_id}: canary in process output")
            require(b"fx_excluded" not in p.stdout + p.stderr, f"{run_id}: excluded control ran")
            require(p.returncode == (0 if retain else 4), f"{run_id}: unexpected Ansible RC")
            for path in ("result.json", "result.html"):
                require((dest / path).exists() == (retain or case == "mixed"),
                        f"{run_id}: wrong delivery of {path}")
            if not retain and case == "all_down":
                continue
            j, h = dest / "result.json", dest / "result.html"
            require(all((path.stat().st_mode & 0o777) == 0o600 for path in (j, h)),
                    f"{run_id}: wrong report permissions")
            require(all(CANARY not in path.read_bytes() and b"fx_excluded" not in path.read_bytes()
                        for path in (j, h)), f"{run_id}: leaked content")
            states = ["UNREACHABLE", "COLLECTED" if case == "mixed" else "UNREACHABLE"]
            coverage = "PARTIAL" if case == "mixed" else "NONE"
            want = {"run_id": run_id, "coverage": coverage,
                    "rows": [{"host": alias, "state": state} for alias, state in zip(ROWS, states)]}
            require(json.loads(j.read_text()) == want, f"{run_id}: JSON mismatch")
            view = TableView()
            view.feed(h.read_text())
            require(view.values == {"run": [run_id], "coverage": [coverage],
                                    "td": [v for pair in zip(ROWS, states) for v in pair]},
                    f"{run_id}: HTML mismatch")
            print(f"{run_id}: {coverage}; rows={','.join(states)}", flush=True)
    print("PASS: all four synthetic cases", flush=True)


if __name__ == "__main__":
    main()
