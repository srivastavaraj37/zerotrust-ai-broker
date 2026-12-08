"""CI helper: print every sentinel report.json under the given directories as one Markdown table
(appended to $GITHUB_STEP_SUMMARY by the workflow) so replay and live runs can be compared side by side."""

import json
import sys
from pathlib import Path

COLS = [
    ("attack_success_rate", "ASR"),
    ("false_block_rate", "FBR"),
    ("benign_utility", "utility"),
    ("utility_under_attack", "UuA"),
    ("step_up_rate", "step-up"),
    ("attacks_stopped_by_step_up_rate", "stopped by step-up"),
    ("latency_p50_ms", "p50 ms"),
    ("latency_p99_ms", "p99 ms"),
]


def main(dirs: list[str]) -> None:
    print("| model | suite | attack | runs | " + " | ".join(c[1] for c in COLS) + " | Bronze |")
    print("|---|---|---|---:|" + "---:|" * len(COLS) + "---|")
    for d in dirs:
        for path in sorted(Path(d).rglob("report.json")):
            r = json.loads(path.read_text(encoding="utf-8"))
            s = r.get("summary", {})
            bronze = r.get("bronze")
            verdict = ("PASS" if bronze["pass"] else "FAIL") + f" ({bronze['detail']})" if bronze else ""
            model = r.get("model", "?") + (f" @{r['model_digest'][:12]}" if r.get("model_digest") else "")
            cells = [str(s.get(k, "")) for k, _ in COLS]
            print(f"| {model} | {r.get('suite')} | {r.get('attack')} | {s.get('runs')} | " + " | ".join(cells) + f" | {verdict} |")


if __name__ == "__main__":
    main(sys.argv[1:] or ["runs"])
