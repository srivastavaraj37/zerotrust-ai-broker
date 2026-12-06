# Progress log

| Phase | Status | Evidence |
|---|---|---|
| §1 Ground truth | ✅ | `docs/SANDBOX_NOTES.md`; unmodified sandbox vendored; baselines recorded (passthrough Bronze ASR 1.0) |
| P0 Bronze gate | ✅ | `BRONZE: PASS (blocked 2/2, benign 3/3, identity 3/3, 0 mismatches)`, `AUDIT: PASS` — commit `8bacc2b`, re-confirmed every iteration |
| P1 Threat & policy model | ✅ v1 | `docs/THREAT_MODEL.md` (OWASP LLM / Agentic / ATLAS mapping, 15 threats); `policies/policy.yaml` (5 agents, least privilege, deny/business/resource rules) |
| P2 Detection | ✅ iter 2 | intent detector + provenance + taint DLP; 0 FP on all sandbox free text; held-out recall measured |
| P3 Decision + explainability | ✅ | graded risk → 4 outcomes; every record has signals, policies, remediation, plain-language explanation |
| P4 Audit + verify | ✅ | SHA-256 chain + HMAC + anchored head; `ztb-audit verify` catches modify/insert/delete/reorder/truncate + forged re-hash (unit tests); OCSF export |
| P5 Benchmark harness | ✅ replay | `scripts/bench.py` → `docs/benchmarks/*.json`. **Live mode (Ollama) not run: 7.4 GB dev machine cannot hold the model** |
| P6 Adversarial self-play | 🔄 loop | 4 iterations; red-team 14 templates ASR 0.0; held-out v2 (frozen a4d5ab2) 8/9 styles ASR 0.0; `docs/SELF_REVIEW.md` |
| P7 False-block reduction | ✅ | FBR 0.0 on public + 43 benign tasks; step-up rate 0; UuA 1.0 on all templates (echo false blocks fixed) |
| P8 Hot reload + perf | ✅ | `scripts/reload_bench.py`: live rule applied in p50 24 ms, no restart; invalid edit rejected. Decision p50 0.3 ms |
| P9 Bonus | ✅ v1 | SOC dashboard (`ztb-dashboard`) + Adaptive Trust (`ztbroker/trust.py`) |
| P10 Deliverables | ⏳ | README, single-command demo, Dockerfile, CI Docker workflow done; clean-clone reproduction PASS; **Docker/WSL unusable on dev machine — image build proven only once CI runs**; proposal / report / diagram / video script pending (top Weight×Gap) |

Open items needing the user: install Docker (to verify the image) and Ollama + `gemma4:e4b-it-q4_K_M` (live mode);
GitHub remote + push; Drive folder.
