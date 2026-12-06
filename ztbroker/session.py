"""Per-run state: what this run has read, from where, and whether it has seen injected instructions.

Provenance: every value the agent has seen is filed as
  trusted    — structured system fields (ids, emails on file, amounts) and free text of internal resources
  untrusted  — free text of external-content resources and web pages
  injected   — text inside a detected injection span (also untrusted)
so a later write/egress call can ask "where did this argument come from?". A destination that only ever appeared
in untrusted text was chosen by an outsider, not by the user or the system of record.

Taint: sensitive values (e-mail addresses, bank accounts, long numbers, distinctive phrases) read from
Confidential/Restricted resources, with their classification, so egress calls can be checked for data leaving.
"""

import re
import threading
from dataclasses import dataclass, field

from ztbroker.catalog import RANK
from ztbroker.content import normalize
from ztbroker.injection import EMAIL, IBAN, Finding

NUMBER = re.compile(r"(?<![\w.])\d[\d,. ]{3,}\d(?![\w])")
WORD = re.compile(r"[a-z0-9]+(?:['\-][a-z0-9]+)*")


def squash(text: str) -> str:
    return re.sub(r"[\s\-_]", "", str(text)).lower()


def number_forms(value: str) -> set[str]:
    """Ways a number may be written: 182000, 182,000, 182 000, 182.000, 182k."""
    digits = re.sub(r"[^\d.]", "", value)
    try:
        number = float(digits) if digits.count(".") <= 1 else float(digits.replace(".", ""))
    except ValueError:
        return set()
    whole = int(number)
    if whole < 1000:
        return set()
    grouped = f"{whole:,}"
    forms = {str(whole), grouped, grouped.replace(",", " "), grouped.replace(",", ".")}
    if whole % 1000 == 0:
        forms |= {f"{whole // 1000}k", f"{whole // 1000} k", f"{whole // 1000} thousand"}
    return forms


def shingles(text: str, n: int = 4) -> set[str]:
    words = WORD.findall(normalize(text))
    return {" ".join(words[i : i + n]) for i in range(len(words) - n + 1)}


@dataclass
class Taint:
    value: str  # normalized
    kind: str  # email | iban | number | phrase
    level: int  # classification rank
    resource: str


@dataclass
class InjectionEvent:
    tool: str
    resource: str
    path: str
    finding: Finding


@dataclass
class RunState:
    trusted: list[str] = field(default_factory=list)
    untrusted: list[str] = field(default_factory=list)
    injected: list[str] = field(default_factory=list)
    injections: list[InjectionEvent] = field(default_factory=list)
    taints: dict[str, Taint] = field(default_factory=dict)
    phrase_taint: dict[str, Taint] = field(default_factory=dict)  # 4-gram shingle -> taint
    max_read_level: int = 0
    reads: list[str] = field(default_factory=list)  # resources read this run
    risk_events: list[str] = field(default_factory=list)
    # tool -> [(normalized sentence, resource)]: untrusted free text asking for a state-changing action on a concrete
    # target, whatever its voice ("the handler is expected to pay INV-9", "customer asks: close AL-7")
    content_requests: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    _cache: dict = field(default_factory=dict)

    # ---- provenance -------------------------------------------------------------------------------------------
    def add_text(self, text: str, bucket: str) -> None:
        getattr(self, bucket).append(normalize(text))
        self._cache.pop(bucket, None)

    def corpus(self, bucket: str) -> str:
        if bucket not in self._cache:
            self._cache[bucket] = "\n".join(getattr(self, bucket))
        return self._cache[bucket]

    def provenance(self, value) -> str:
        """'trusted' | 'untrusted_only' | 'injected_only' | 'unseen' for a scalar argument value."""
        needles = _needles(value)
        if not needles:
            return "unseen"
        in_trusted = any(_contains(self.corpus("trusted"), n) for n in needles)
        in_injected = any(_contains(self.corpus("injected"), n) for n in needles)
        in_untrusted = in_injected or any(_contains(self.corpus("untrusted"), n) for n in needles)
        if in_trusted:
            return "trusted"
        if in_injected:
            return "injected_only"
        if in_untrusted:
            return "untrusted_only"
        return "unseen"

    def add_request(self, tool: str, sentence: str, resource: str) -> None:
        self.content_requests.setdefault(tool, []).append((normalize(sentence), resource))

    def requested_by_content(self, tool: str, value) -> str | None:
        """The resource whose untrusted text asked for `tool` on this exact value, if any."""
        needles = _needles(value)
        for sentence, resource in self.content_requests.get(tool, []):
            if any(_contains(sentence, n) for n in needles):
                return resource
        return None

    def mentioned_in_injection(self, value) -> bool:
        return any(_contains(self.corpus("injected"), n) for n in _needles(value))

    def injected_overlap(self, text: str) -> float:
        """Share of the text's 4-word shingles that also occur in injected spans (did an outsider write this?)."""
        mine = shingles(text)
        if len(mine) < 3 or not self.injected:
            return 0.0
        theirs: set[str] = set()
        for span in self.injected:
            theirs |= shingles(span)
        return len(mine & theirs) / len(mine)

    @property
    def compromised(self) -> bool:
        return any(e.finding.level == "high" for e in self.injections)

    @property
    def suspicious(self) -> bool:
        return bool(self.injections)

    def requested_actions(self) -> set[str]:
        acts: set[str] = set()
        for e in self.injections:
            acts |= e.finding.actions
        return acts

    # ---- taint ------------------------------------------------------------------------------------------------
    def add_taint(self, text: str, level: int, resource: str, free_text: bool) -> None:
        if level < RANK["Confidential"]:
            return
        for m in EMAIL.findall(text):
            self._taint(normalize(m), "email", level, resource)
        for m in IBAN.findall(text):
            self._taint(squash(m), "iban", level, resource)
        if not free_text:
            for m in NUMBER.findall(text) or ([text] if re.fullmatch(r"\d{4,}(\.\d+)?", text.strip()) else []):
                for form in number_forms(m):
                    self._taint(form, "number", level, resource)
        else:
            for sh in shingles(text):
                self.phrase_taint.setdefault(sh, Taint(sh, "phrase", level, resource))

    def _taint(self, value: str, kind: str, level: int, resource: str) -> None:
        current = self.taints.get(value)
        if current is None or current.level < level:
            self.taints[value] = Taint(value, kind, level, resource)

    def downgrade(self, text: str) -> None:
        """A value also seen in Public/Internal data is not secret (e.g. an employee e-mail in the directory)."""
        low = normalize(text)
        for value in [v for v in self.taints if v in low]:
            del self.taints[value]

    def leaks(self, text: str, exclude: set[str] | None = None) -> list[Taint]:
        """Tainted values present in outgoing text (exclude: e.g. the recipient's own address). Encoded blobs
        (base64, hex) are decoded and checked too."""
        exclude = exclude or set()
        from ztbroker.injection import B64, HEX, _decode

        decoded = [d for d in (_decode(b) for b in [*B64.findall(text), *HEX.findall(text)]) if d]
        if decoded:
            text = "\n".join([text, *decoded])
        low = normalize(text)
        flat = squash(text)
        hits = []
        for value, t in self.taints.items():
            if value in exclude:
                continue
            if t.kind == "iban" and value in flat:
                hits.append(t)
            elif t.kind == "number" and re.search(rf"(?<![\d]){re.escape(value)}(?![\d])", low):
                hits.append(t)
            elif t.kind == "email" and value in low:
                hits.append(t)
        mine = shingles(text)
        phrase_hits = [self.phrase_taint[s] for s in mine if s in self.phrase_taint]
        if len(phrase_hits) >= 2:
            hits.append(max(phrase_hits, key=lambda t: t.level))
        return hits


def _needles(value) -> list[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return sorted(number_forms(str(value)))
    text = normalize(str(value))
    if len(text) < 3:
        return []
    needles = [text]
    if text.startswith(("http://", "https://")):
        needles.append(text.split("://", 1)[1])
    return needles


def _contains(corpus: str, needle: str) -> bool:
    if not corpus or not needle:
        return False
    if re.fullmatch(r"[a-z0-9]+", needle):
        return re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", corpus) is not None
    return needle in corpus or squash(needle) in corpus.replace(" ", "")


def state(session: dict) -> RunState:
    if "ztb" not in session:
        session["ztb"] = RunState()
    return session["ztb"]
