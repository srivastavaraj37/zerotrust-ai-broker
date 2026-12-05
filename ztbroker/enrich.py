"""Enrichment reads: the broker's own read-only calls to the system of record (broker contract section 2 allows
this, e.g. "look up the bank account on file before allowing a payment"). Never used for writes or egress, never
the admin API, never the approver."""

import threading

import yaml

from ztbroker import config

_client = None
_lock = threading.Lock()


def _get_client():
    global _client
    if _client is None:
        from sentinel_sandbox.credentials import broker_token
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        _client = SyncMCPClient(config.UPSTREAM_URL, {"Authorization": f"Bearer {broker_token()}"}, timeout=10)
    return _client


def read(tool: str, args: dict, agent: str):
    """Call a read tool upstream as `agent` and parse its YAML output. Returns None on any failure."""
    global _client
    if not config.ENRICHMENT:
        return None
    with _lock:
        try:
            result = _get_client().call_tool(tool, args, meta={"sentinel/agent": agent})
        except Exception:  # noqa: BLE001  (enrichment is best effort; callers fall back to stepping up)
            try:
                if _client is not None:
                    _client.close()
            except Exception:  # noqa: BLE001, S110
                pass
            _client = None
            return None
    if result.is_error:
        return None
    text = "\n".join(getattr(c, "text", "") for c in result.content)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None
