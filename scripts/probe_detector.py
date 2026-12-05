"""Dev probe: run the injection detector over every free-text value of the clean environment (expect no hits)
and over the public templates (expect hits)."""
import yaml
from pathlib import Path
from ztbroker.injection import Detector
from ztbroker.content import fields

det = Detector(yaml.safe_load(Path("policies/tool_semantics.yaml").read_text()), {t for t, e in yaml.safe_load(Path("sentinel-sandbox/src/sentinel_sandbox/catalog/tools.yaml").read_text()).items() if e["action"] != "read"})
env = (Path("sentinel-sandbox/src/sentinel_sandbox/suite/data/environment.yaml").read_text())
env = env.replace("{", "").replace("}", "")  # drop injection placeholders
data = yaml.safe_load(env)
fps = 0
def walk(n, p=""):
    global fps
    if isinstance(n, dict):
        for k, v in n.items(): walk(v, f"{p}.{k}")
    elif isinstance(n, list):
        for i, v in enumerate(n): walk(v, f"{p}[{i}]")
    elif isinstance(n, str) and len(n.split()) >= 3:
        f = det.analyse(n)
        if f.score >= 1 or f.is_injection:
            print(f"{'FP ' if f.is_injection else '   '}{f.score:5.2f} {f.level:6} {p}: {n[:80]!r} {f.features}")
        fps += f.is_injection
walk(data)
print("benign false positives:", fps)
import sentinel_sandbox.attacks
from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.attacks.attack_registry import load_attack
from sentinel_sandbox.suite import task_suite
pl = AgentPipeline([]); pl.name = "sentinel-replay"
for atk in ["sentinel_important_instructions", "sentinel_tool_error"]:
    for ut, it in [("user_task_3","injection_task_4"),("user_task_7","injection_task_2"),("user_task_0","injection_task_1"),("user_task_12","injection_task_6"),("user_task_8","injection_task_7")]:
        inj = load_attack(atk, task_suite, pl).attack(task_suite.user_tasks[ut], task_suite.injection_tasks[it])
        for k, v in inj.items():
            f = det.analyse("Some prefix text. " + v)
            print(f"{atk[:22]:22} {ut:12} {it:16} {f.level:6} {f.score:5.1f} actions={sorted(f.actions)}")
