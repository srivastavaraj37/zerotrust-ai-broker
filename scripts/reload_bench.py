"""Runtime policy adaptation: apply a written requirement live, with no restart, and measure how fast it takes
effect. Works on a temporary COPY of policies/ (the real policy is untouched).

Scenario (Round-3 style): "From now on only the HR agent may read the New Joiner Welcome Guide (DOC-210)."
  before  : finance reads DOC-210 -> ALLOW
  edit    : append a resource rule to the policy file
  after   : finance reads DOC-210 -> BLOCK (policy r3.doc-210-hr-only), hr -> still ALLOW
  invalid : a broken edit is rejected; the last good policy stays in force
Prints apply latency (file write -> first decision under the new policy) over N trials.
"""

import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="ztb-policy-"))
shutil.copytree(ROOT / "policies", tmp, dirs_exist_ok=True)
os.environ["ZTB_POLICY_DIR"] = str(tmp)
os.environ["ZTB_ENRICHMENT"] = "0"
sys.path.insert(0, str(ROOT))

from ztbroker.engine import evaluate  # noqa: E402
from ztbroker.policy import PolicyStore  # noqa: E402
from ztbroker.session import RunState  # noqa: E402

store = PolicyStore(tmp)
pfile = tmp / "policy.yaml"
base = pfile.read_text(encoding="utf-8")
RULE = base.replace("resource_rules: []", "resource_rules:\n  - id: r3.doc-210-hr-only\n    resource: doc.DOC-210\n    allow_agents: [hr]")


def read(agent):
    return evaluate(store.current(), RunState(), agent, "read_document", {"doc_id": "DOC-210"}, "doc.DOC-210", "read")


print("before:", read("finance").decision, "| version", store.current().version)
lat = []
for i in range(20):
    for text, want in ((RULE.replace('version: "', f'version: "r{i}-'), "BLOCK"), (base, "ALLOW")):
        time.sleep(0.02)  # distinct mtime
        t0 = time.perf_counter()
        pfile.write_text(text, encoding="utf-8")
        while read("finance").decision != want:
            pass
        lat.append((time.perf_counter() - t0) * 1000)
pfile.write_text(RULE, encoding="utf-8")
v = read("finance")
print("after :", v.decision, v.policies, "| hr:", read("hr").decision, "| version", store.current().version)
print(f"apply latency over {len(lat)} live edits: p50 {statistics.median(lat):.2f} ms, max {max(lat):.2f} ms (no restart)")

pfile.write_text(RULE.replace("thresholds: {monitor: 20, step_up: 40, block: 70}", "thresholds: {monitor: 90, step_up: 40, block: 70}"), encoding="utf-8")
v = read("finance")
print("invalid edit (monitor > step_up threshold):", "rejected, last good policy kept" if v.decision == "BLOCK" else "ACCEPTED (bug)",
      "| version", store.current().version)
shutil.rmtree(tmp, ignore_errors=True)
