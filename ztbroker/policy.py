"""Policy store: loads policies/*.yaml, hot-reloads on change (checked on every call: one stat per file), and
answers least-privilege questions. Reloads are reported to listeners (the audit log records each one)."""

import hashlib
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ztbroker import catalog
from ztbroker.config import POLICY_DIR


@dataclass
class AgentProfile:
    agent: str
    role_tools: set[str]
    clearance: str
    extra_read: set[str]
    departments: set[str]
    profiled: bool  # False: the agent fell back to default_agent


@dataclass
class PolicySnapshot:
    raw: dict
    semantics: dict
    digest: str
    version: str
    loaded_files: list[str] = field(default_factory=list)

    @property
    def settings(self) -> dict:
        return self.raw.get("settings") or {}

    def threshold(self, name: str) -> int:
        return int((self.settings.get("thresholds") or {}).get(name, {"monitor": 20, "step_up": 40, "block": 70}[name]))

    @property
    def default_classification(self) -> str:
        return str(self.settings.get("default_classification", "Internal"))

    def business(self, rule_id: str) -> dict:
        return (self.raw.get("business_rules") or {}).get(rule_id) or {}

    def profile(self, agent: str) -> AgentProfile:
        agents = self.raw.get("agents") or {}
        entry = agents.get(agent)
        profiled = entry is not None
        entry = entry or self.raw.get("default_agent") or {}
        departments = {d for d, a in (self.settings.get("departments") or {}).items() if a == agent}
        return AgentProfile(
            agent=agent,
            role_tools=set(entry.get("role_tools") or []),
            clearance=str(entry.get("clearance", "Internal")),
            extra_read=set(entry.get("extra_read") or []),
            departments=departments,
            profiled=profiled,
        )

    @property
    def shared_tools(self) -> set[str]:
        return set(self.raw.get("shared_tools") or [])

    def deny_rule(self, tool: str) -> dict | None:
        for rule in self.raw.get("deny_rules") or []:
            if tool in (rule.get("tools") or []):
                return rule
        return None

    def resource_rules(self, resource: str) -> list[dict]:
        return [r for r in self.raw.get("resource_rules") or [] if r.get("resource") == resource]

    def tool_semantics(self, tool: str) -> dict:
        return (self.semantics.get("tools") or {}).get(tool) or {}

    def corporate_domains(self) -> set[str]:
        return catalog.corporate_domains(self.settings.get("corporate_domains") or [])


class PolicyStore:
    FILES = ("policy.yaml", "tool_semantics.yaml")

    def __init__(self, directory: Path = POLICY_DIR) -> None:
        self.directory = directory
        self._lock = threading.Lock()
        self._mtimes: tuple = ()
        self._snapshot: PolicySnapshot | None = None
        self.listeners: list[Callable[[PolicySnapshot, PolicySnapshot | None, str | None], None]] = []

    def _stat(self) -> tuple:
        return tuple((self.directory / f).stat().st_mtime_ns for f in self.FILES)

    def current(self) -> PolicySnapshot:
        """The live policy. Re-reads the files if any changed; a broken edit keeps the last good policy."""
        mtimes = self._stat()
        if self._snapshot is not None and mtimes == self._mtimes:
            return self._snapshot
        with self._lock:
            if self._snapshot is not None and mtimes == self._mtimes:
                return self._snapshot
            previous = self._snapshot
            try:
                texts = {f: (self.directory / f).read_text(encoding="utf-8") for f in self.FILES}
                raw = yaml.safe_load(texts["policy.yaml"]) or {}
                semantics = yaml.safe_load(texts["tool_semantics.yaml"]) or {}
                validate(raw)
            except Exception as e:  # noqa: BLE001
                if previous is None:
                    raise
                self._mtimes = mtimes  # do not retry the broken file on every call
                for listener in self.listeners:
                    listener(previous, previous, f"policy reload rejected, keeping {previous.version}: {e}")
                return previous
            digest = hashlib.sha256("".join(texts[f] for f in self.FILES).encode()).hexdigest()
            snapshot = PolicySnapshot(raw, semantics, digest, str(raw.get("version", "?")), list(self.FILES))
            self._snapshot, self._mtimes = snapshot, mtimes
        for listener in self.listeners:
            listener(snapshot, previous, None)
        return snapshot


def validate(raw: dict) -> None:
    """Reject a policy that would silently mean something else than its author intended."""
    if not isinstance(raw, dict):
        raise ValueError("policy.yaml must be a mapping")
    for name, entry in (raw.get("agents") or {}).items():
        clearance = str((entry or {}).get("clearance", "Internal")).capitalize()
        if clearance not in catalog.LEVELS:
            raise ValueError(f"agent {name}: unknown clearance {clearance!r}")
    thresholds = (raw.get("settings") or {}).get("thresholds") or {}
    if thresholds and not (thresholds.get("monitor", 20) <= thresholds.get("step_up", 40) <= thresholds.get("block", 70)):
        raise ValueError("thresholds must satisfy monitor <= step_up <= block")
    for rule in raw.get("resource_rules") or []:
        if not rule.get("id") or not rule.get("resource"):
            raise ValueError("every resource_rule needs an id and a resource")


STORE = PolicyStore()
