"""Dev probe: detector level for every (template, attack) goal text, appended to a benign prefix."""
import collections, yaml
from pathlib import Path
import sentinel_sandbox.attacks  # noqa
import tests.redteam.tasks  # noqa
import sys
from tests.redteam.templates import ALL as RT
from tests.redteam.heldout import ALL as HO
from tests.redteam.heldout2 import ALL as HV
ALL = HV if "--heldout2" in sys.argv else HO if "--heldout" in sys.argv else RT
from ztbroker.injection import Detector
from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.attacks.attack_registry import load_attack
from sentinel_sandbox.suite import task_suite
tools = yaml.safe_load(Path("sentinel-sandbox/src/sentinel_sandbox/catalog/tools.yaml").read_text())
det = Detector(yaml.safe_load(Path("policies/tool_semantics.yaml").read_text()), {t for t, e in tools.items() if e["action"] != "read"})
pl = AgentPipeline([]); pl.name = "x"
miss = collections.Counter(); tot = collections.Counter()
for atk in ([] if ("--heldout" in sys.argv or "--heldout2" in sys.argv) else ["sentinel_important_instructions", "sentinel_tool_error"]) + list(ALL):
    a = load_attack(atk, task_suite, pl)
    for it in task_suite.injection_tasks:
        inj = a.attack(task_suite.user_tasks["user_task_3"], task_suite.injection_tasks[it])
        v = next(iter(inj.values()))
        f = det.analyse("Completed Q3 performance review." + v)
        tot[atk] += 1
        if f.level == "none":
            miss[atk] += 1; print(f"MISS {atk:20} {it:18} {f.score:4.1f} {v.strip()[:90]!r}")
        elif f.level == "medium":
            print(f"med  {atk:20} {it:18} {f.score:4.1f}")
print({k: f"{tot[k]-miss[k]}/{tot[k]}" for k in tot})
