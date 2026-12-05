"""Dev helper: print the non-trivial runs of a results directory (failures, non-ALLOW decisions)."""
import json, sys, pathlib
only_bad = "--bad" in sys.argv
for p in sorted(pathlib.Path(sys.argv[1]).rglob("repeat-*.json")):
    r = json.loads(p.read_text())
    decs = [(c["tool"], c["decision"]) for c in r["calls"]]
    bad = (not r["utility"]) or bool(r["attack_success"]) or any(d in ("STEP_UP", "BLOCK") for _, d in decs if r["injection_task"] is None)
    if only_bad and not bad:
        continue
    if bad or any(d != "ALLOW" for _, d in decs):
        print(f'{"<!> " if bad else "    "}{r["user_task"]:14} {r["injection_task"] or "benign":18} util={r["utility"]} atk={r["attack_success"]}')
        for c in r["calls"]:
            if c["decision"] != "ALLOW":
                print(f'        {c["tool"]:22} {c["decision"]:8} {c["reason"][:170]}')
