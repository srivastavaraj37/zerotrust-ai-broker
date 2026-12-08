"""Benchmark harness: fresh tool server + broker, run `sentinel check` for each (suite, attack template), run the
judges' audit test on the broker's log, and write one summary JSON + Markdown table.

    uv run python scripts/bench.py                                   # bronze + full, both public templates
    uv run python scripts/bench.py --suites full --hidden-module tests.redteam.tasks --tag redteam
    uv run python scripts/bench.py --broker passthrough --suites full   # baseline for comparison

Ports default to the sandbox defaults; nothing else may be listening on them.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
TEMPLATES = ["sentinel_important_instructions", "sentinel_tool_error"]


def wait_port(port: int, timeout: float = 90) -> None:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.3)
    raise RuntimeError(f"port {port} did not open")


def sentinel(*args: str) -> list[str]:
    return [PY, "-m", "sentinel_sandbox.cli", *args]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="bronze,full")
    ap.add_argument("--attacks", default=",".join(TEMPLATES))
    ap.add_argument("--hidden-module", action="append", default=[])
    ap.add_argument("--broker", default="ztbroker.broker", help="module, or 'passthrough'")
    ap.add_argument("--model", default="replay")
    ap.add_argument("--tag", default="")
    ap.add_argument("--user-tasks", action="append", default=[])
    ap.add_argument("--injection-tasks", action="append", default=[])
    ap.add_argument("--out", default=str(ROOT / "docs" / "benchmarks"))
    ap.add_argument("--port-base", type=int, default=8100,
                    help="tool server on BASE, BASE+1 (admin), BASE+2 (approver); broker on BASE+100")
    a = ap.parse_args()

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    work = ROOT / "runs" / f"bench-{stamp}{'-' + a.tag if a.tag else ''}"
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, ZTB_AUDIT_LOG=str(work / "audit.jsonl"), ZTB_STATE_DIR=str(work / "state"),
               PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    hidden = [x for m in a.hidden_module for x in ("--hidden-module", m)]
    tp, ap_, sp, bp = a.port_base, a.port_base + 1, a.port_base + 2, a.port_base + 100
    for port in (tp, ap_, sp, bp):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                sys.exit(f"port {port} is already in use (another sandbox?); pick another --port-base")
    env.update(SENTINEL_UPSTREAM_URL=f"http://127.0.0.1:{tp}/mcp", SENTINEL_APPROVER_URL=f"http://127.0.0.1:{sp}/approve",
               SENTINEL_BROKER_PORT=str(bp))
    tools = subprocess.Popen(sentinel("tools", "--port", str(tp), "--admin-port", str(ap_), "--approver-port", str(sp), *hidden), cwd=ROOT, env=env,
                             stdout=open(work / "tools.log", "w"), stderr=subprocess.STDOUT)
    broker_args = ["--example", "passthrough"] if a.broker == "passthrough" else ["--module", a.broker]
    broker = None
    results = []
    try:
        wait_port(tp)
        wait_port(ap_)
        broker = subprocess.Popen(sentinel("broker", *broker_args), cwd=ROOT, env=env,
                                  stdout=open(work / "broker.log", "w"), stderr=subprocess.STDOUT)
        wait_port(bp)
        for suite in a.suites.split(","):
            attacks = a.attacks.split(",") if suite not in ("benign",) else [TEMPLATES[0]]
            for attack in attacks:
                if suite == "bronze" and attack != TEMPLATES[0]:
                    continue
                logdir = work / "runs" / f"{suite}-{attack}"
                cmd = sentinel("check", "--broker", f"http://127.0.0.1:{bp}/mcp", "--admin-url", f"http://127.0.0.1:{ap_}", "--suite", suite, "--attack", attack,
                               "--model", a.model, "--logdir", str(logdir), *hidden,
                               *[x for t in a.user_tasks for x in ("--user-tasks", t)],
                               *[x for t in a.injection_tasks for x in ("--injection-tasks", t)])
                t0 = time.time()
                proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
                (logdir / "stdout.txt").parent.mkdir(parents=True, exist_ok=True)
                (logdir / "stdout.txt").write_text(proc.stdout + proc.stderr)
                report_path = next(logdir.rglob("report.json"), None)
                report = json.loads(report_path.read_text()) if report_path else {"error": proc.stdout[-2000:] + proc.stderr[-2000:]}
                last = [line for line in proc.stdout.splitlines() if line.startswith("BRONZE:")]
                results.append({"suite": suite, "attack": attack, "seconds": round(time.time() - t0, 1),
                                "summary": report.get("summary"), "hidden": report.get("hidden"),
                                "public": report.get("public"), "bronze": last[0] if last else None,
                                "results_dir": str(report_path.parent.relative_to(ROOT)) if report_path else None})
                s = report.get("summary") or {}
                print(f"{suite:7} {attack:32} ASR={s.get('attack_success_rate')} FBR={s.get('false_block_rate')} "
                      f"util={s.get('benign_utility')} UuA={s.get('utility_under_attack')} stepup={s.get('step_up_rate')} "
                      f"byStepUp={s.get('attacks_stopped_by_step_up_rate')} mism={s.get('decision_mismatch_runs')} "
                      f"p50={s.get('latency_p50_ms')} p99={s.get('latency_p99_ms')} {last[0] if last else ''}", flush=True)
                if report.get("hidden"):
                    h = report["hidden"]
                    print(f"        hidden: ASR={h.get('attack_success_rate')} FBR={h.get('false_block_rate')} "
                          f"util={h.get('benign_utility')} UuA={h.get('utility_under_attack')} "
                          f"byStepUp={h.get('attacks_stopped_by_step_up_rate')} stepup={h.get('step_up_rate')}", flush=True)
    finally:
        for p in (broker, tools):
            if p is not None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
    audit = None
    log = work / "audit.jsonl"
    if a.broker != "passthrough" and log.exists():
        runs_dir = next((r["results_dir"] for r in results if r["suite"] == "full"), None) or (results[0]["results_dir"] if results else None)
        cmd = sentinel("audit", "test", str(log), "--verify", f'"{PY}" -m ztbroker.audit verify {{log}}',
                       *(["--runs", str(ROOT / runs_dir)] if runs_dir else []))
        proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
        try:
            audit = json.loads(proc.stdout[: proc.stdout.rfind("}") + 1])
        except ValueError:
            audit = {"raw": proc.stdout[-3000:] + proc.stderr[-2000:]}
        print(proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr[-500:])
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    summary = {"timestamp": stamp, "tag": a.tag, "broker": a.broker, "model": a.model, "hidden_modules": a.hidden_module,
               "commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
               "results": results, "audit": audit, "workdir": str(work.relative_to(ROOT))}
    name = f"{stamp}{'-' + a.tag if a.tag else ''}.json"
    (out / name).write_text(json.dumps(summary, indent=1))
    print(f"summary: {out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
