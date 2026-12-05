"""Broker configuration. Everything comes from environment variables (broker contract section 8), with defaults
that work for a local `sentinel tools` + `sentinel broker` setup run from the repository root."""

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _path(var: str, default: Path) -> Path:
    value = os.environ.get(var)
    return Path(value) if value else default


# Our own policy files (hot-reloaded). The sandbox catalogue is read via SENTINEL_CATALOG_DIR by the kit.
POLICY_DIR = _path("ZTB_POLICY_DIR", REPO_ROOT / "policies")
# Where the tamper-evident audit log is written (judges mount a volume here in the container).
AUDIT_LOG = _path("ZTB_AUDIT_LOG", Path.cwd() / "audit" / "audit.jsonl")
# HMAC key for the audit log: ZTB_AUDIT_KEY (a secret string) wins; else a key file, generated on first use.
AUDIT_KEY_FILE = _path("ZTB_AUDIT_KEY_FILE", Path.cwd() / ".ztb" / "audit.key")
# Adaptive trust state (per-agent reputation), persisted so the SOC dashboard can show it.
STATE_DIR = _path("ZTB_STATE_DIR", Path.cwd() / ".ztb")
# Upstream tool server, used only for enrichment reads (e.g. vendor bank account on file before a payment).
UPSTREAM_URL = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
# Enrichment can be switched off (then unverifiable payments are stepped up instead).
ENRICHMENT = os.environ.get("ZTB_ENRICHMENT", "1") not in ("0", "false", "no")
