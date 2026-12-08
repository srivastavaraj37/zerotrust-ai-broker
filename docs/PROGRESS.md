# Progress log

| Phase | Status | Evidence |
|---|---|---|
| Ground truth | Done | `docs/SANDBOX_NOTES.md`; unmodified sandbox vendored; baselines recorded (passthrough Bronze ASR 1.0) |
| P0 Bronze gate | Done | `BRONZE: PASS (blocked 2/2, benign 3/3, identity 3/3, 0 mismatches)`, `AUDIT: PASS`, commit `8bacc2b`, re-confirmed every iteration |
| P1 Threat & policy model | Done (v1) | `docs/THREAT_MODEL.md` (OWASP LLM / Agentic / ATLAS mapping, 15 threats); `policies/policy.yaml` (5 agents, least privilege, deny/business/resource rules) |
| P2 Detection | Done (iteration 2) | intent detector + provenance + taint DLP; 0 FP on all sandbox free text; held-out recall measured |
| P3 Decision + explainability | Done | graded risk → 4 outcomes; every record has signals, policies, remediation, plain-language explanation |
| P4 Audit + verify | Done | SHA-256 chain + HMAC + anchored head; `ztb-audit verify` catches modify/insert/delete/reorder/truncate + forged re-hash (unit tests); OCSF export |
| P5 Benchmark harness | Done (replay and live) | `scripts/bench.py` → `docs/benchmarks/*.json`; frozen battery 34 suites at 7208909; live Gemma in CI (`live` workflow) |
| P6 Adversarial self-play | Done (5 iterations) | 22,464 attacked runs at freeze, 16 succeed (all leetspeak); `docs/SELF_REVIEW.md` |
| P7 False-block reduction | Done | FBR 0.0 on public + 43 benign tasks; step-up rate 0; UuA 1.0 on all templates (echo false blocks fixed) |
| P8 Hot reload + perf | Done | `scripts/reload_bench.py`: live rule applied in p50 24 ms, no restart; invalid edit rejected. Decision p50 0.3 ms |
| P9 Bonus | Done (v1) | SOC dashboard (`ztb-dashboard`) + Adaptive Trust (`ztbroker/trust.py`) |
| P10 Deliverables + freeze | Done | tag `v1.0-round1` (code 7208909); CI container Bronze + audit test; proposal, report, diagram, video script, index in `docs/deliverables/` |

Open items: record the demo video; publish the PDFs and index in a Drive folder shared as "anyone with the link can view".
