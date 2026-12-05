"""The audit chain must reject every tamper type, including a forged re-hash, and accept the intact log."""

import hashlib
import json

import pytest

from ztbroker.audit import AuditLog, record_hash, verify


@pytest.fixture
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("ZTB_AUDIT_KEY", "unit-test-key")
    path = tmp_path / "audit.jsonl"
    a = AuditLog(path)
    for i in range(6):
        a.append({"run_id": "r", "agent": "hr", "tool": f"t{i}", "decision": "BLOCK" if i == 2 else "ALLOW", "reason": f"x{i}"})
    return path


def lines(path):
    return path.read_text().splitlines()


def write(path, ls):
    path.write_text("\n".join(ls) + "\n")


def test_intact(log):
    ok, msgs = verify(log, b"unit-test-key")
    assert ok, msgs


def test_modify(log):
    ls = lines(log)
    rec = json.loads(ls[2])
    rec["decision"] = "ALLOW"
    ls[2] = json.dumps(rec)
    write(log, ls)
    ok, msgs = verify(log, b"unit-test-key")
    assert not ok and "seq 2" in msgs[0] and "modified" in msgs[0]


@pytest.mark.parametrize("mode", ["delete", "insert", "reorder", "truncate"])
def test_structural(log, mode):
    ls = lines(log)
    if mode == "delete":
        del ls[3]
    elif mode == "insert":
        ls.insert(3, ls[2])
    elif mode == "reorder":
        ls[2], ls[3] = ls[3], ls[2]
    else:
        ls = ls[:-1]
    write(log, ls)
    ok, _ = verify(log, b"unit-test-key")
    assert not ok


def test_forged_rehash_detected_only_with_key(log):
    """Rewrite a record and recompute its hash and every later link with the public algorithm."""
    ls = [json.loads(x) for x in lines(log)]
    ls[2]["decision"] = "ALLOW"
    prev = ls[1]["hash"]
    for rec in ls[2:]:
        rec["prev_hash"] = prev
        body = {k: v for k, v in rec.items() if k not in ("hash", "mac")}
        rec["hash"] = record_hash(prev, body)
        prev = rec["hash"]
    write(log, [json.dumps(r) for r in ls])
    head = log.with_name(log.name + ".head")
    h = json.loads(head.read_text())
    h["hash"] = prev
    head.write_text(json.dumps(h))
    ok, msgs = verify(log, b"unit-test-key")
    assert not ok and "MAC" in msgs[0]


def test_resume_chain(log):
    a = AuditLog(log)
    a.append({"run_id": "", "agent": "broker", "tool": "policy.reload", "decision": "ALLOW", "reason": "reload"})
    ok, msgs = verify(log, b"unit-test-key")
    assert ok, msgs
    assert hashlib.sha256  # silence unused import warnings in some linters
