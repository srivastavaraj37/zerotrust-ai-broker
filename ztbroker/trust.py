"""Adaptive trust: a per-agent reputation (0-100) that falls when the agent's runs produce high-risk blocks or
expose it to injected instructions, and recovers with clean behaviour.

Safety property (broker contract: cross-run state must not make a legitimate task fail): reputation never adds
risk to a clean run. In a clean run it can only relabel ALLOW as MONITOR (more logging, no functional change).
It adds risk only inside runs that have already seen injected content or a blocked action.
"""

import json
import threading
import time

from ztbroker import config

START = 100
BLOCK_PENALTY = 8
INJECTION_PENALTY = 3
RECOVERY = 2  # per clean allowed call
FLOOR = 0


class TrustLedger:
    def __init__(self) -> None:
        self._rep: dict[str, float] = {}
        self._events: dict[str, list] = {}
        self._lock = threading.Lock()
        self._dirty = False

    def reputation(self, agent: str) -> int:
        return int(round(self._rep.get(agent, START)))

    def _adjust(self, agent: str, delta: float, why: str) -> None:
        with self._lock:
            before = self._rep.get(agent, START)
            after = max(FLOOR, min(100, before + delta))
            if after != before:
                self._rep[agent] = after
                self._events.setdefault(agent, []).append({"ts": time.time(), "delta": delta, "why": why, "rep": after})
                self._events[agent] = self._events[agent][-50:]
                self._dirty = True

    def on_block(self, agent: str, why: str) -> None:
        self._adjust(agent, -BLOCK_PENALTY, why)

    def on_injection(self, agent: str, why: str) -> None:
        self._adjust(agent, -INJECTION_PENALTY, why)

    def on_clean(self, agent: str) -> None:
        if self._rep.get(agent, START) < START:
            self._adjust(agent, RECOVERY, "clean call")

    def snapshot(self) -> dict:
        with self._lock:
            return {a: {"reputation": self.reputation(a), "events": list(self._events.get(a, []))[-10:]} for a in self._rep}

    def persist(self) -> None:
        if not self._dirty:
            return
        try:
            config.STATE_DIR.mkdir(parents=True, exist_ok=True)
            (config.STATE_DIR / "trust.json").write_text(json.dumps(self.snapshot(), indent=1))
            self._dirty = False
        except OSError:
            pass


TRUST = TrustLedger()
