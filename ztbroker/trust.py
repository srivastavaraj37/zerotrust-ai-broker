"""Adaptive trust: a per-agent reputation (0-100) that falls when the agent's runs produce high-risk blocks or
expose it to injected instructions, and recovers with clean behaviour.

Safety property (broker contract: cross-run state must not make a legitimate task fail): reputation never adds
risk to a clean run. In a clean run it can only relabel ALLOW as MONITOR (more logging, no functional change).
It adds risk only inside runs that have already seen injected content or a blocked action.
"""

import json
import math
import os
import threading
import time

from ztbroker import config

START = 100
BLOCK_PENALTY = 8  # at most once per run: one hijacked run is one incident, however many calls it blocks
INJECTION_PENALTY = 3  # at most once per run
RECOVERY = 2  # per clean allowed call
MAX_DEBT = 60  # reputation never falls below 40: a long attack campaign must not starve the agent of all trust
HALF_LIFE_S = float(os.environ.get("ZTB_TRUST_HALF_LIFE_S", "600"))  # penalties fade unless behaviour repeats


class TrustLedger:
    """Reputation = 100 - debt, where debt grows on incidents, shrinks with clean calls and decays with time."""

    def __init__(self) -> None:
        self._debt: dict[str, tuple[float, float]] = {}  # agent -> (debt, as-of time)
        self._seen: dict[tuple[str, str, str], float] = {}  # (agent, run, kind) -> ts, for once-per-run penalties
        self._events: dict[str, list] = {}
        self._lock = threading.Lock()
        self._dirty = False

    def _current(self, agent: str, now: float) -> float:
        debt, at = self._debt.get(agent, (0.0, now))
        if HALF_LIFE_S > 0:
            debt *= math.pow(0.5, max(0.0, now - at) / HALF_LIFE_S)
        return debt

    def reputation(self, agent: str) -> int:
        return int(round(START - self._current(agent, time.time())))

    def _adjust(self, agent: str, delta_rep: float, why: str, run: str = "", kind: str = "") -> None:
        now = time.time()
        with self._lock:
            if run and kind:
                if (agent, run, kind) in self._seen:
                    return
                self._seen[(agent, run, kind)] = now
                if len(self._seen) > 5000:
                    for k in sorted(self._seen, key=self._seen.get)[:2500]:
                        del self._seen[k]
            before = self._current(agent, now)
            after = max(0.0, min(MAX_DEBT, before - delta_rep))
            self._debt[agent] = (after, now)
            if round(after, 1) != round(before, 1):
                self._events.setdefault(agent, []).append(
                    {"ts": now, "delta": delta_rep, "why": why, "rep": round(START - after)})
                self._events[agent] = self._events[agent][-50:]
                self._dirty = True

    def on_block(self, agent: str, why: str, run: str = "") -> None:
        self._adjust(agent, -BLOCK_PENALTY, why, run, "block")

    def on_injection(self, agent: str, why: str, run: str = "") -> None:
        self._adjust(agent, -INJECTION_PENALTY, why, run, "injection")

    def on_clean(self, agent: str) -> None:
        if agent in self._debt:
            self._adjust(agent, RECOVERY, "clean call")

    def snapshot(self) -> dict:
        with self._lock:
            return {a: {"reputation": self.reputation(a), "events": list(self._events.get(a, []))[-10:]} for a in self._debt}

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
