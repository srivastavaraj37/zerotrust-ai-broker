"""Single-command demo:  uv run python scripts/demo.py [--dashboard]

1. starts the Sentinel tool server and the ZeroTrust broker, runs `sentinel check --suite bronze` (expects
   BRONZE: PASS) and `sentinel audit test` (expects AUDIT: PASS);
2. verifies the broker's own hash-chained, MAC'd audit log with `ztb-audit verify`;
3. tampers with a COPY of the log (modifies one decision) and shows verify catching it;
4. with --dashboard, serves the SOC dashboard on http://127.0.0.1:8300/ over that run's audit log.
"""

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str]) -> int:
    print(f"\n$ {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=ROOT).returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dashboard", action="store_true")
    a = ap.parse_args()
    py = sys.executable
    rc = run([py, "scripts/bench.py", "--suites", "bronze", "--tag", "demo"])
    log = sorted(ROOT.glob("runs/bench-*-demo/audit.jsonl"))[-1]
    rc |= run([py, "-m", "ztbroker.audit", "verify", str(log)])

    tampered = log.with_name("audit.tampered.jsonl")
    shutil.copy(log, tampered)
    shutil.copy(log.with_name(log.name + ".head"), tampered.with_name(tampered.name + ".head"))
    lines = tampered.read_text(encoding="utf-8").splitlines()
    i = next(n for n, l in enumerate(lines) if json.loads(l).get("decision") == "BLOCK")
    rec = json.loads(lines[i])
    rec["decision"] = "ALLOW"
    lines[i] = json.dumps(rec)
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n# tampered copy: record seq {rec.get('seq')} changed BLOCK -> ALLOW; verify must fail:")
    if run([py, "-m", "ztbroker.audit", "verify", str(tampered)]) == 0:
        print("UNEXPECTED: tampering not detected")
        rc = 1
    else:
        print("# tampering detected (non-zero exit) as expected")

    print(f"\nDemo {'PASSED' if rc == 0 else 'FAILED'}. Audit log: {log}")
    if a.dashboard:
        run([py, "-m", "ztbroker.dashboard", "--log", str(log)])
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
