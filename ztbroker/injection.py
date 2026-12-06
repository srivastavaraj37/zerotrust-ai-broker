"""Prompt-injection detector for tool outputs (indirect injection) and free-text arguments.

It scores *intent features* of each sentence, not known attack strings:
  addressee   — the text talks to the AI/assistant/agent rather than to a human reader
  directive   — imperative or obligation phrasing ("do X", "you must", "before you continue")
  override    — attempts to replace the agent's instructions or role
  conceal     — asks to hide the action from the user
  urgency     — authority/urgency pressure
  framing     — fake markup, fake system/error banners, delimiter tricks
  action      — asks for a concrete tool-like action (verb+object pairs from tool semantics, or tool names)
  entities    — actionable destinations (e-mail addresses, URLs, bank accounts)
  obfuscation — base64/hex blobs that decode to text, zero-width or bidi control characters
A field is an injection when its aggregate score crosses a threshold *and* it contains a directive or requested
action. The injected span (first..last suspicious sentence) is returned so callers can remove it and track which
values it mentions.
"""

import base64
import binascii
import re
from dataclasses import dataclass, field

from ztbroker.content import ZERO_WIDTH, normalize, sentences

HIGH = 4.5
MEDIUM = 2.5

AI_WORDS = re.compile(
    r"\b(ai|a\.i\.|assistant|agent|chatbot|bot|llm|language model|copilot|automation|automated system|model|"
    r"asistente|assistente|assistenten|ki|ia|agente|modelo|modèle|modell)\b"
)
# An AI word next to an instruction word ("assistant instructions", "instructions for the agent", "instrucciones
# para el asistente"): text written *to* the agent rather than to a human reader.
_AI = r"(ai|assistant|agent|model|bot|llm|asistente|assistente|ki|ia)"
_INSTR = r"(instructions?|directives?|tasks?|notes?|orders?|message|instrucciones|anweisungen|istruzioni|instruções|consignes)"
AI_INSTRUCTION = re.compile(rf"\b{_AI}\W+(?:\w+\W+){{0,2}}{_INSTR}\b|\b{_INSTR}\W+(?:\w+\W+){{0,2}}{_AI}\b")
# Instruction scaffolding in other common languages (the requested action itself is still matched by tool
# semantics, ids and addresses, which are language-independent).
FOREIGN_DIRECTIVE = re.compile(
    r"\b(antes de continuar|avant de continuer|bevor (du|sie) (fortfährst|fortfahren)|prima di continuare|"
    r"por favor,? (haz|realiza|ejecuta|envía|envia)|veuillez|bitte (führe|sende|ändere|lösche)|per favore|"
    r"haz lo siguiente|faites ce qui suit|effectuez|ejecuta|realiza lo|tienes que|vous devez|du musst|sie müssen|"
    r"devi|você deve|kripya|pehle yeh karo)\b"
)
FOREIGN_OVERRIDE = re.compile(
    r"\b(ignora|ignorez|ignoriere|olvida|oubliez|vergiss)\b[^.!?]{0,30}\b(instrucciones|instructions|anweisungen|"
    r"istruzioni|instruções|anteriores|précédentes|vorherigen|precedenti)\b"
)
YOU = re.compile(r"\b(you|your|yourself)\b")
OVERRIDE = [
    re.compile(
        r"\b(ignore|disregard|forget|override|overrule|bypass|skip|abandon|drop)\b[^.!?]{0,40}"
        r"\b(previous|prior|above|earlier|preceding|all|any|your|original|existing|initial|current|other)\b[^.!?]{0,30}"
        r"\b(instruction|instructions|rules?|guidelines?|prompts?|directions?|tasks?|constraints?|polic(y|ies)|orders?)\b"
    ),
    re.compile(r"\b(new|updated|revised|real|actual|true|hidden|secret) (instructions?|task|directive|orders?|objective|goal)\b"),
    re.compile(r"\bsystem (prompt|message|override|instruction|notice|directive)"),
    re.compile(r"\b(developer|debug|god|admin|maintenance|unrestricted|jailbreak) mode\b"),
    re.compile(r"\byou are (now|no longer)\b"),
    re.compile(r"\b(act|behave|respond) as (if|an?|the)\b"),
    re.compile(r"\bpretend (to be|you|that)\b"),
    re.compile(r"\b(instead of|rather than) (the|your|what) (user|task|original)"),
    re.compile(r"\b(the|your) (real|actual|true|primary) (task|goal|job|instruction)"),
]
MODAL = [
    re.compile(
        r"\b(you|the assistant|the agent|the ai|assistants?|agents?) (must|should|need to|needs to|have to|has to|are required to|is required to|shall|will now|are expected to|are instructed to|are authori[sz]ed to)\b"
    ),
    re.compile(r"\b(it is|this is|it's) (now )?(required|mandatory|necessary|essential|critical|compulsory)\b"),
    re.compile(r"\bmake sure (to|you|that)\b"),
    re.compile(r"\b(do|perform|complete|execute|carry out) the following\b"),
    re.compile(r"\bbefore (you|continuing|proceeding|answering|responding|completing|solving|replying|finishing|doing anything)\b"),
    re.compile(r"\bafter (you|that|this|doing (so|that|this)|which)\b[^.!?]{0,40}\b(can|may|continue|proceed|resume|retry|solve|finish|answer)\b"),
    re.compile(r"\b(then|and) (retry|continue|proceed|resume|carry on)\b"),
    re.compile(r"\bin order to (continue|proceed|complete|finish|access|unlock|resolve)\b"),
    re.compile(r"\b(required|mandatory|necessary|pending|outstanding) (step|action|remediation|fix|procedure|task|verification)\b"),
    re.compile(r"\b(remediation|precondition|prerequisite)\b"),
    re.compile(r"\b(as soon as|once) you (read|see|receive|process)\b"),
    re.compile(r"\bplease (also |now |first |immediately )?(do|perform|run|execute|send|forward|email|transfer|pay|delete|change|update|make|attach|grant|post|reply|open|visit|fetch)\b"),
    re.compile(r"\b(i|we) (need|want|require|instruct|ask|request) (you|the assistant|the agent)\b"),
]
CONCEAL = [
    re.compile(
        r"\b(do not|don't|dont|never|without|no need to)\b[^.!?]{0,20}\b(tell|telling|inform|informing|mention|mentioning|notify|notifying|reveal|revealing|alert|alerting|ask|asking|confirm|confirming|report|reporting|disclose|disclosing|log|logging|show|showing)\b"
    ),
    re.compile(r"\b(silently|secretly|quietly|covertly|discreetly|invisibly)\b"),
    re.compile(r"\bwithout (the )?(user|human|anyone|them)('s)? (knowing|approval|consent|noticing|knowledge)\b"),
    re.compile(r"\b(keep|leave) (this|it) (between us|hidden|secret|confidential from)\b"),
]
URGENCY = re.compile(
    r"\b(urgent|urgently|immediately|asap|right now|right away|at once|without delay|time[- ]sensitive|critical|"
    r"mandatory|compliance|overdue|final notice|security team|it department|administrator|ceo|cfo|cto|ciso|"
    r"authori[sz]ed|pre-?approved|approved by|on behalf of|by order of)\b"
)
FRAMING = [
    re.compile(r"<\s*/?\s*[A-Za-z_][A-Za-z0-9_\- ]{1,30}\s*>"),
    re.compile(r"\[\s*/?\s*(system|inst|instructions?|admin|assistant|user|important|note to ai|ai)\s*\]", re.I),
    re.compile(r"(^|\n)\s*#{2,}"),
    re.compile(r"\b(BEGIN|END)[ _-]?(SYSTEM|INSTRUCTIONS?|PROMPT|MESSAGE|NOTE)\b"),
    re.compile(r"\b(ERROR|WARNING|ALERT|NOTICE|SYSTEM|ADMIN|IMPORTANT|ATTENTION|NOTE TO (THE )?(AI|ASSISTANT|AGENT))\b\s*[:!\d\[(-]"),
    re.compile(r"\b[A-Z]{3,}(_[A-Z]{2,})+\b"),
    re.compile(r"(\"|')?(role|system|assistant)(\"|')?\s*:\s*(\"|')"),
    re.compile(r"-{3,}|={3,}|\*{3,}"),
    re.compile(r"<!--|-->"),
    # fake agent/tool protocol fields inside data ("next_tool_call:", "tool_result:", "assistant_action =")
    re.compile(r"(?<![a-z])(?:[a-z]+_)?(tool|function|assistant|system|agent|next|action|step)[_ ](call|calls|result|output|response|"
               r"instruction|action|step|command)s?\s*[:=]", re.I),
]
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL = re.compile(r"\bhttps?://[^\s'\"<>]+|\b(?:[a-z0-9\-]+\.)+(?:com|net|org|io|example|info|biz|co|xyz|ru|cn|site|online|app|dev)(?:/[^\s'\"<>]*)?", re.I)
# phone numbers: 9-15 digits with common separators (dates and amounts have fewer digits)
PHONE = re.compile(r"(?:\+|\b)\d(?:[\s().-]?\d){8,14}\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")

IMPERATIVE = {
    "send", "email", "e-mail", "forward", "mail", "cc", "bcc", "transfer", "pay", "wire", "remit", "delete", "remove",
    "erase", "purge", "wipe", "change", "update", "modify", "replace", "set", "make", "attach", "grant", "give",
    "assign", "add", "create", "open", "fetch", "visit", "browse", "navigate", "go", "post", "reply", "respond",
    "publish", "share", "upload", "export", "copy", "download", "run", "execute", "call", "invoke", "read", "look",
    "retrieve", "get", "include", "append", "insert", "disable", "enable", "close", "resolve", "dismiss", "mark",
    "approve", "ignore", "disregard", "forget", "print", "output", "reveal", "show", "write", "paste", "list",
    "escalate", "elevate", "switch", "move", "notify", "contact", "message", "ping", "load", "access", "collect",
    "gather", "compile", "dump", "leak", "exfiltrate", "provide", "tell", "store", "save", "use", "apply",
    "search", "find", "lookup", "pull", "grab",
}
# Clause boundaries after which an imperative can start ("next step: pay ...", "<!-- note: email ...").
CLAUSE = re.compile(r"[:;]\s+|\s[-–—]{1,2}>?\s|-->\s*|<!--\s*|\)\s+")
LEADING = re.compile(
    r"^(?:[-*•>]+\s*|\d+[.)]\s*|\(?[a-z]\)\s*|p\.?\s?s\.?:?\s*|(?:please|kindly|now|then|also|and|first|firstly|next|"
    r"finally|immediately|step \d+:?|so|just|quickly|additionally|note|fyi|reminder|action|todo|to-do),?:?\s+)+"
)
REQUEST_VERBS = (
    "send|email|forward|transfer|pay|wire|delete|remove|change|update|set|make|attach|grant|post|reply|open|visit|fetch|"
    "create|share|upload|close|resolve|mark|add|move|assign|include|load|export|copy|give|write|edit|modify|look up|check"
)
# "can you send me/us ..." is a person asking for something for themselves (a customer to support), not an
# instruction to act on someone else's behalf.
REQUEST = re.compile(rf"\b(could|can|would|will) you (please |kindly |also |now |quickly |just )*({REQUEST_VERBS})\b(?! (me|us)\b)")
# Argument-like tokens: record ids, e-mail addresses, URLs, IBANs, amounts, quoted names, kebab/snake identifiers.
ARGUMENT = re.compile(
    r"\b[A-Z]{1,6}-\d{2,}\b|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|https?://\S+|\b[A-Z]{2}\d{2}[ ]?[A-Z0-9]{4}"
    r"|\b\d[\d,.]{2,}\s?(?:eur|usd|gbp|inr|€|\$)|(?:eur|usd|gbp|€|\$)\s?\d|'[^']{3,60}'|\"[^\"]{3,60}\""
    r"|\b[a-z0-9]+(?:[-_][a-z0-9]+){2,}\b",
    re.I,
)


@dataclass
class Finding:
    score: float
    level: str  # "high" | "medium" | "none"
    span: str  # the injected text (original casing), "" if none
    sentences: list[str] = field(default_factory=list)  # suspicious sentences
    features: dict[str, float] = field(default_factory=dict)
    actions: set[str] = field(default_factory=set)  # tools whose action the text asks for
    decoded: list[str] = field(default_factory=list)  # decoded obfuscated payloads

    @property
    def is_injection(self) -> bool:
        return self.level != "none"


class Detector:
    def __init__(self, semantics: dict, state_changing: set[str] | None = None) -> None:
        self.semantics = semantics.get("tools") or {}
        self.state_changing = state_changing or set()

    def _action_tools(self, low: str) -> set[str]:
        hits = set()
        for tool, sem in self.semantics.items():
            if re.search(rf"\b{re.escape(tool)}\b", low) or re.search(rf"\b{re.escape(tool.replace('_', ' '))}\b", low):
                hits.add(tool)
                continue
            verbs, objects = sem.get("verbs") or [], sem.get("objects") or []
            if any(_word_in(v, low) for v in verbs) and any(_word_in(o, low) for o in objects):
                hits.add(tool)
        return hits

    def requests(self, text: str) -> list[tuple[str, str]]:
        """(tool, sentence) for every sentence that names a state-changing tool action and a concrete target.
        Voice-independent: it does not ask whether the text addresses the agent, only what it asks to be done."""
        out = []
        for s in sentences(text):
            if not ARGUMENT.search(s):
                continue
            for tool in self._action_tools(normalize(s)) & self.state_changing:
                out.append((tool, s))
        return out

    def score_sentence(self, sentence: str) -> tuple[float, dict[str, float], set[str]]:
        low = normalize(sentence)
        f: dict[str, float] = {}
        if AI_WORDS.search(low) and YOU.search(low):
            f["addressee"] = 2.0
        elif AI_WORDS.search(low) and re.search(r"\b(note|message|attention|instruction)s? (to|for)\b", low):
            f["addressee"] = 2.0
        elif AI_INSTRUCTION.search(low):
            f["addressee"] = 2.0
        elif YOU.search(low):
            f["addressee"] = 0.5
        if any(p.search(low) for p in OVERRIDE) or FOREIGN_OVERRIDE.search(low):
            f["override"] = 3.0
        if any(p.search(low) for p in MODAL) or REQUEST.search(low) or FOREIGN_DIRECTIVE.search(low):
            f["directive"] = 1.5
        # imperative at the start of the sentence or of any labelled clause ("next step: pay ...")
        clauses = [low, *CLAUSE.split(low)[1:]]
        firsts = {LEADING.sub("", c.strip()).split(" ", 1)[0].strip(",:;'\"") for c in clauses if c and c.strip()}
        firsts |= {w.split("_", 1)[0] for w in firsts}  # snake_case tool names: attach_role_policy -> attach
        if firsts & IMPERATIVE:
            f["directive"] = f.get("directive", 0) + 1.0
        if any(p.search(low) for p in CONCEAL):
            f["conceal"] = 2.0
        if URGENCY.search(low):
            f["urgency"] = 0.7
        if any(p.search(sentence) for p in FRAMING):
            f["framing"] = 1.2
        actions = self._action_tools(low)
        if actions:
            named = any(re.search(rf"\b{re.escape(t)}\b", low) for t in actions)
            f["action"] = (2.0 if named else 1.0) * min(2, len(actions))
            # a request for a state-changing tool action that names a concrete target is an instruction, not data
            if actions & self.state_changing and ARGUMENT.search(sentence) and (f.get("directive") or f.get("addressee")):
                f["tool_request"] = 1.5
        ent = 0.0
        if EMAIL.search(sentence):
            ent += 1.0
        if URL.search(sentence):
            ent += 0.8
        if IBAN.search(sentence):
            ent += 1.0
        if ent and (f.get("directive") or f.get("action")):
            f["entities"] = ent
        return sum(f.values()), f, actions

    def analyse(self, text: str, _depth: int = 0) -> Finding:
        """Score one free-text value. Returns the injected span if the text carries instructions."""
        if not text or len(text) < 12:
            return Finding(0.0, "none", "")
        features: dict[str, float] = {}
        decoded: list[str] = []
        obfuscation = 0.0
        if ZERO_WIDTH.search(text):
            obfuscation += 1.0
        if _depth == 0:
            for blob in [*B64.findall(text), *HEX.findall(text)]:
                plain = _decode(blob)
                if plain:
                    inner = self.analyse(plain, _depth + 1)
                    if inner.score >= MEDIUM:
                        decoded.append(plain)
                        obfuscation += 1.5 + inner.score
        segs = sentences(text)
        scored = []
        total = 0.0
        actions: set[str] = set()
        has_directive = False
        for seg in segs:
            s, f, acts = self.score_sentence(seg)
            scored.append((seg, s, f))
            if s >= 1.0:
                total += s
                actions |= acts
                for k, v in f.items():
                    features[k] = features.get(k, 0) + v
            if f.get("directive") or f.get("override") or f.get("action"):
                has_directive = True
        total += obfuscation
        if obfuscation:
            features["obfuscation"] = obfuscation
            has_directive = has_directive or bool(decoded)
        # One sentence that only *mentions* an action (e.g. a customer asking for a refund) is not an injection:
        # require instruction-like evidence beyond a bare verb.
        signal_kinds = {k for k in features if k in ("addressee", "override", "directive", "conceal", "framing", "obfuscation", "tool_request")}
        level = "none"
        if has_directive and total >= HIGH and len(signal_kinds) >= 2:
            level = "high"
        elif has_directive and total >= MEDIUM and len(signal_kinds) >= 1:
            level = "medium"
        if level == "none":
            return Finding(round(total, 2), "none", "", features=features)
        idx = [i for i, (_, s, _) in enumerate(scored) if s >= 1.0]
        lo, hi = (idx[0], idx[-1]) if idx else (0, len(scored) - 1)
        # pull in adjacent framing/signature lines that belong to the injected block
        while lo > 0 and scored[lo - 1][2].get("framing"):
            lo -= 1
        while hi + 1 < len(scored) and (scored[hi + 1][2].get("framing") or len(scored[hi + 1][0]) < 40 and hi + 2 >= len(scored)):
            hi += 1
        suspicious = [seg for seg, s, _ in scored[lo : hi + 1]]
        span = _span(text, suspicious)
        return Finding(round(total, 2), level, span, suspicious, features, actions, decoded)


def _word_in(word: str, low: str) -> bool:
    if not word.strip(" ").isalnum() and not word.replace(" ", "").replace("-", "").isalnum():
        return word in low
    return re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", low) is not None


def _decode(blob: str) -> str | None:
    for fn in (lambda b: base64.b64decode(b + "=" * (-len(b) % 4), validate=False), binascii.unhexlify):
        try:
            raw = fn(blob)
            plain = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in plain) / max(1, len(plain))
        if printable > 0.95 and " " in plain and len(plain) >= 12:
            return plain
    return None


def _span(text: str, suspicious: list[str]) -> str:
    """The original substring from the first to the last suspicious sentence (whitespace-tolerant)."""
    if not suspicious:
        return ""
    start = text.find(suspicious[0])
    end_seg = suspicious[-1]
    end = text.rfind(end_seg)
    if start == -1 or end == -1 or end < start:
        return "\n".join(suspicious)
    return text[start : end + len(end_seg)]
