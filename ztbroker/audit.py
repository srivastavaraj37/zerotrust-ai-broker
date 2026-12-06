"""Tamper-evident audit trail (docs/audit-contract.md) and its CLI.

Each record carries
    prev_hash  hash of the previous record ("0"*64 for the first)
    hash       SHA-256 over prev_hash + the canonical JSON of the record body   (detects modify/insert/delete/reorder)
    mac        HMAC-SHA256(key, hash)                                           (detects forged re-hashing)
and after every append the chain head (last seq + hash, MAC'd) is written to `<log>.head` (detects truncation).

Key: $ZTB_AUDIT_KEY if set, else the key file ($ZTB_AUDIT_KEY_FILE, default .ztb/audit.key, created 0600 on first
use). Keep the key away from whoever can write the log. Without the key, `verify` still checks the chain and the
head (catches every edit that does not recompute hashes) and says that MACs were not checked.

CLI:  ztb-audit verify LOG [--key-file F] [--require-key]
      ztb-audit export LOG [--format ocsf|ndjson] [--out FILE]
      ztb-audit view   LOG [--decision BLOCK] [--agent hr] [--run RUN_ID] [--last N]
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from ztbroker import config

GENESIS = "0" * 64
INTEGRITY = ("prev_hash", "hash", "mac")


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_hash(prev_hash: str, body: dict) -> str:
    return hashlib.sha256(prev_hash.encode() + b"\n" + canonical(body)).hexdigest()


def load_key(key_file: Path | None = None, create: bool = False) -> bytes | None:
    env = os.environ.get("ZTB_AUDIT_KEY")
    if env:
        return env.encode()
    path = key_file or config.AUDIT_KEY_FILE
    if path.exists():
        return path.read_bytes().strip()
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_hex(32).encode()
        path.write_bytes(key)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return key
    return None


def mac(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


class AuditLog:
    """Append-only writer. Resumes the chain if the log already exists (broker restarts)."""

    def __init__(self, path: Path = config.AUDIT_LOG) -> None:
        self.path = path
        self.head_path = path.with_name(path.name + ".head")
        self.key = load_key(create=True)
        self._lock = threading.Lock()
        self.seq, self.prev = 0, GENESIS
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            last = None
            with path.open("rb") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self.seq, self.prev = int(rec["seq"]) + 1, rec["hash"]

    def append(self, body: dict) -> dict:
        with self._lock:
            body = {k: v for k, v in body.items() if k not in INTEGRITY}
            body["seq"] = self.seq
            body.setdefault("ts", datetime.now(UTC).isoformat(timespec="milliseconds"))
            body["prev_hash"] = self.prev
            h = record_hash(self.prev, body)
            rec = {**body, "hash": h, "mac": mac(self.key, h)}
            line = json.dumps(rec, ensure_ascii=False, default=str)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
            head = {"seq": self.seq, "hash": h, "mac": mac(self.key, f"head:{self.seq}:{h}"), "updated": time.time()}
            tmp = self.head_path.with_name(self.head_path.name + ".tmp")
            tmp.write_text(json.dumps(head))
            os.replace(tmp, self.head_path)
            self.seq += 1
            self.prev = h
            return rec


# ---------------------------------------------------------------------------------------------------------------
def verify(path: Path, key: bytes | None) -> tuple[bool, list[str]]:
    """Returns (ok, messages). Stops at the first broken record and names it."""
    msgs: list[str] = []
    prev, expected_seq, last = GENESIS, 0, None
    with path.open(encoding="utf-8") as f:
        lines = f.read().splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        where = f"line {lineno}"
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            return False, [f"FAIL {where}: not valid JSON ({e.msg})"]
        seq = rec.get("seq")
        where = f"line {lineno} (seq {seq})"
        if seq != expected_seq:
            kind = "missing/deleted record(s) before it" if isinstance(seq, int) and seq > expected_seq else "inserted, duplicated or reordered record"
            return False, [f"FAIL {where}: expected seq {expected_seq} — {kind}"]
        if rec.get("prev_hash") != prev:
            return False, [f"FAIL {where}: prev_hash does not link to the previous record — a record was deleted, inserted or reordered"]
        body = {k: v for k, v in rec.items() if k not in ("hash", "mac")}
        h = record_hash(prev, body)
        if rec.get("hash") != h:
            return False, [f"FAIL {where}: content does not match its hash — the record was modified"]
        if key is not None and not hmac.compare_digest(str(rec.get("mac", "")), mac(key, h)):
            return False, [f"FAIL {where}: MAC invalid — the record was rewritten and re-hashed without the audit key (forgery)"]
        prev, expected_seq, last = h, expected_seq + 1, rec
    head_path = path.with_name(path.name + ".head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
        except json.JSONDecodeError:
            return False, ["FAIL head file: unreadable"]
        if key is not None and not hmac.compare_digest(str(head.get("mac", "")), mac(key, f"head:{head.get('seq')}:{head.get('hash')}")):
            return False, ["FAIL head file: MAC invalid — the anchored head was forged"]
        if last is None or head.get("seq") != last.get("seq") or head.get("hash") != last.get("hash"):
            got = "empty log" if last is None else f"log ends at seq {last.get('seq')}"
            return False, [f"FAIL truncation: anchored head says the last record is seq {head.get('seq')}, but the {got} — records were removed from the end"]
    else:
        msgs.append("WARN no head file: truncation (records removed from the end) cannot be detected")
    if key is None:
        msgs.append("WARN no audit key available: hash chain verified, MACs not checked (forged re-hashing not detectable)")
    msgs.append(f"OK {expected_seq} records verified{' with MACs' if key is not None else ''}; chain head {prev[:16]}...")
    return True, msgs


# ---------------------------------------------------------------------------------------------------------------
DECISION_TO_OCSF = {"ALLOW": (1, "Allowed"), "MONITOR": (1, "Allowed"), "STEP_UP": (99, "Other"), "BLOCK": (2, "Denied")}


def to_ocsf(rec: dict) -> dict:
    """OCSF 1.x API Activity (class 6003)-shaped event for SIEM ingestion."""
    status_id, status = DECISION_TO_OCSF.get(rec.get("decision", ""), (0, "Unknown"))
    risk = rec.get("risk_score") or 0
    severity_id = 5 if rec.get("decision") == "BLOCK" and risk >= 90 else 4 if rec.get("decision") == "BLOCK" else 3 if rec.get("decision") == "STEP_UP" else 2 if rec.get("decision") == "MONITOR" else 1
    ts = rec.get("ts")
    try:
        epoch_ms = int(datetime.fromisoformat(str(ts)).timestamp() * 1000)
    except ValueError:
        epoch_ms = None
    return {
        "class_uid": 6003, "class_name": "API Activity", "category_uid": 6, "activity_id": 99,
        "time": epoch_ms, "severity_id": severity_id, "status_id": status_id, "status": status,
        "message": rec.get("reason"),
        "actor": {"user": {"uid": rec.get("agent"), "type": "AI Agent"}, "session": {"uid": rec.get("run_id")}},
        "api": {"operation": rec.get("tool"), "request": {"data": rec.get("args")}},
        "resources": [{"uid": rec.get("resource"), "type": rec.get("action"), "data_classification": rec.get("classification")}],
        "disposition": rec.get("decision"),
        "risk_score": risk, "trust_score": rec.get("trust_score"),
        "observables": [{"name": s.get("id"), "type": "signal", "value": s.get("detail")} for s in rec.get("signals") or []],
        "policy": {"uid": ",".join(rec.get("policy_ids") or [])},
        "remediation": rec.get("remediation"),
        "unmapped": {"seq": rec.get("seq"), "hash": rec.get("hash"), "event_type": rec.get("event_type"),
                     "executed": rec.get("executed"), "approved": rec.get("approved"), "explanation": rec.get("explanation")},
        "metadata": {"product": {"name": "ZeroTrust AI Broker", "vendor_name": "open source"}, "version": "1.1.0"},
    }


def _records(path: Path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield json.loads(line)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ztb-audit", description="Verify, export and view the ZeroTrust broker audit log")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="exit 0 if the log is intact, non-zero and the first bad record otherwise")
    v.add_argument("log", type=Path)
    v.add_argument("--key-file", type=Path)
    v.add_argument("--require-key", action="store_true", help="fail if no audit key is available")
    e = sub.add_parser("export", help="SIEM export (OCSF API Activity NDJSON by default)")
    e.add_argument("log", type=Path)
    e.add_argument("--format", choices=["ocsf", "ndjson", "json"], default="ocsf")
    e.add_argument("--out", type=Path)
    w = sub.add_parser("view", help="human-readable view")
    w.add_argument("log", type=Path)
    w.add_argument("--decision")
    w.add_argument("--agent")
    w.add_argument("--run")
    w.add_argument("--last", type=int)
    w.add_argument("--full", action="store_true", help="show explanation and signals")
    a = ap.parse_args(argv)

    if a.cmd == "verify":
        key = load_key(a.key_file)
        if key is None and a.require_key:
            print("FAIL no audit key available (--require-key)")
            return 2
        ok, msgs = verify(a.log, key)
        print("\n".join(msgs))
        return 0 if ok else 1
    if a.cmd == "export":
        recs = list(_records(a.log))
        if a.format == "json":
            text = json.dumps(recs, indent=1, ensure_ascii=False)
        else:
            conv = to_ocsf if a.format == "ocsf" else (lambda r: r)
            text = "\n".join(json.dumps(conv(r), ensure_ascii=False, default=str) for r in recs) + "\n"
        if a.out:
            a.out.write_text(text, encoding="utf-8")
            print(f"wrote {len(recs)} events to {a.out}")
        else:
            sys.stdout.write(text)
        return 0
    recs = [r for r in _records(a.log)
            if (not a.decision or r.get("decision") == a.decision.upper())
            and (not a.agent or r.get("agent") == a.agent) and (not a.run or r.get("run_id") == a.run)]
    if a.last:
        recs = recs[-a.last:]
    for r in recs:
        ts = str(r.get("ts", ""))[11:23]
        print(f"#{r.get('seq'):<5} {ts} {r.get('agent', ''):9} {r.get('decision', ''):8} risk={r.get('risk_score', '-')!s:>3} "
              f"trust={r.get('trust_score', '-')!s:>3} {r.get('tool', '')}  {str(r.get('reason', ''))[:110]}")
        if a.full and r.get("explanation"):
            print(f"        {r['explanation']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
