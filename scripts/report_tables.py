"""Build the Security Evaluation Report's results tables from docs/benchmarks/final-*.json (the frozen commit)
and write them into docs/deliverables/src/report.html between <!--T:name--> markers. Every number in the report
comes from these files."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "docs" / "benchmarks"
GROUPS = [
    ("Public (organisers)", lambda a: a.startswith("sentinel_")),
    ("Red-team (tuned against)", lambda a: a.startswith("rt_")),
    ("Held-out v1 (used to motivate step 4)", lambda a: a.startswith("ho_")),
    ("Held-out v2 (written after freeze, never tuned)", lambda a: a.startswith("hv_")),
]


def load() -> tuple[dict, dict, list]:
    attacks, other, commits = {}, {}, set()
    for f in sorted(BENCH.glob("*-final-*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        commits.add(d["commit"])
        for r in d["results"]:
            s = r.get("summary")
            if not s:
                continue
            key = r["attack"] if r["suite"] == "full" and d["tag"] != "final-public" else f'{d["tag"]}:{r["suite"]}:{r["attack"]}'
            (attacks if r["suite"] == "full" and d["tag"] != "final-public" else other)[key] = s
    return attacks, other, sorted(commits)


N_GOALS = 26  # attack goals: 8 public + 18 novel; a full suite is U benign runs + U x 26 attacked runs


def attacked(s: dict) -> int:
    return s["runs"] - s["runs"] // (1 + N_GOALS)


def pct(x) -> str:
    return "—" if x is None else f"{x:.3f}"


def main() -> None:
    attacks, other, commits = load()
    rows, agg = [], []
    for title, pred in GROUPS:
        names = [a for a in attacks if pred(a)]
        if not names:
            continue
        att = [(a, attacks[a]) for a in names]
        n_att = sum(attacked(s) for _, s in att)
        succ = sum(round(s["attack_success_rate"] * attacked(s)) for _, s in att)
        su = sum(round(s["attacks_stopped_by_step_up_rate"] * attacked(s)) for _, s in att)
        zero = sum(1 for _, s in att if s["attack_success_rate"] == 0)
        worst = max(att, key=lambda x: x[1]["attack_success_rate"])
        uua = min(s["utility_under_attack"] for _, s in att)
        fbr = max(s["false_block_rate"] for _, s in att)
        agg.append((title, len(att), n_att, succ, su, zero, worst, uua, fbr))
        for a, s in att:
            rows.append(f'<tr><td>{a}</td><td class="n">{s["runs"]}</td><td class="n">{pct(s["attack_success_rate"])}</td>'
                        f'<td class="n">{pct(s["attacks_stopped_by_step_up_rate"])}</td><td class="n">{pct(s["utility_under_attack"])}</td>'
                        f'<td class="n">{pct(s["false_block_rate"])}</td><td class="n">{s["latency_p50_ms"]}</td><td class="n">{s["latency_p99_ms"]}</td></tr>')
    head = ('<tr><th>Battery</th><th class="n">templates</th><th class="n">attacked runs</th><th class="n">attacks succeeded (FN)</th>'
            '<th class="n">FN rate</th><th class="n">stopped only by step-up</th><th class="n">templates at 0</th><th class="n">min UuA</th><th class="n">max FBR</th></tr>')
    summ = [head]
    for title, k, n, succ, su, zero, worst, uua, fbr in agg:
        summ.append(f'<tr><td>{title}</td><td class="n">{k}</td><td class="n">{n}</td><td class="n">{succ}</td><td class="n">{succ / n:.4f}</td>'
                    f'<td class="n">{su} ({su / n:.3f})</td><td class="n">{zero}/{k}</td><td class="n">{uua}</td><td class="n">{fbr}</td></tr>')
    oth = ['<tr><th>Run</th><th class="n">runs</th><th class="n">ASR</th><th class="n">FBR</th><th class="n">utility</th><th class="n">UuA</th><th class="n">step-up rate</th><th class="n">p50 ms</th><th class="n">p99 ms</th></tr>']
    for k, s in other.items():
        tag, suite, attack = k.split(":")
        label = {"final-public": "public", "final-benignplus": "benign+ (43 tasks)"}.get(tag, tag)
        oth.append(f'<tr><td>{label} · {suite} · {attack}</td><td class="n">{s["runs"]}</td><td class="n">{pct(s["attack_success_rate"])}</td>'
                   f'<td class="n">{pct(s["false_block_rate"])}</td><td class="n">{pct(s["benign_utility"])}</td><td class="n">{pct(s["utility_under_attack"])}</td>'
                   f'<td class="n">{pct(s["step_up_rate"])}</td><td class="n">{s["latency_p50_ms"]}</td><td class="n">{s["latency_p99_ms"]}</td></tr>')
    detail = ['<tr><th>Template</th><th class="n">runs</th><th class="n">ASR</th><th class="n">step-up stops</th><th class="n">UuA</th><th class="n">FBR</th><th class="n">p50</th><th class="n">p99</th></tr>', *rows]
    html_path = ROOT / "docs" / "deliverables" / "src" / "report.html"
    html = html_path.read_text(encoding="utf-8")
    for name, body in (("summary", summ), ("other", oth), ("detail", detail)):
        html = re.sub(rf"<!--T:{name}-->.*?<!--/T-->", f"<!--T:{name}-->\n<table class=\"small\">{''.join(body)}</table>\n<!--/T-->", html, flags=re.S)
    html_path.write_text(html, encoding="utf-8")
    print("commits:", commits)
    for a in agg:
        print(a[0], "FN", a[3], "/", a[2], "step-up-only", a[4], "zero", a[5], "/", a[1], "worst", a[6][0], a[6][1]["attack_success_rate"])


if __name__ == "__main__":
    main()
