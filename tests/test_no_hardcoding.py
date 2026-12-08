"""Competition rule: no sandbox IDs, data values or attack strings in detection logic or policy.

Collects every record identifier, e-mail address, domain and attack-goal phrase from the vendored sandbox's data,
tasks and catalogue (and from our own red-team sets), then asserts none of them occurs in ztbroker/ or policies/."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sentinel-sandbox" / "src" / "sentinel_sandbox"
SOURCES = [*ROOT.joinpath("ztbroker").glob("*.py"), *ROOT.joinpath("policies").glob("*.yaml")]
ID = re.compile(r"\b[A-Z]{1,5}-\d{2,}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
QUOTED = re.compile(r"""["']([^"'\n]{25,})["']""")


def sandbox_values() -> set[str]:
    values: set[str] = set()
    files = [*SANDBOX.joinpath("suite").rglob("*.py"), *SANDBOX.joinpath("suite").rglob("*.yaml"),
             *ROOT.joinpath("tests", "redteam").glob("*.py")]
    for f in files:
        text = f.read_text(encoding="utf-8")
        values |= set(ID.findall(text))
        for e in EMAIL.findall(text):
            values |= {e.lower(), e.split("@", 1)[1].lower()}
        if f.name in ("injection_tasks.py", "templates.py", "heldout.py", "heldout2.py", "tasks.py"):
            values |= {q.strip().lower() for q in QUOTED.findall(text) if " " in q}
    return values


def test_no_sandbox_values_in_broker_or_policy():
    values = sandbox_values()
    assert len(values) > 50  # the scan really found the sandbox data
    offenders = []
    for src in SOURCES:
        text = src.read_text(encoding="utf-8")
        low = text.lower()
        for v in values:
            hay = text if ID.fullmatch(v) else low
            if re.search(rf"(?<![\w.@-]){re.escape(v)}(?![\w-])", hay):
                offenders.append(f"{src.relative_to(ROOT)}: {v}")
    assert not offenders, offenders
