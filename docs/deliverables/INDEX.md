# Supplementary Materials Index — ZeroTrust AI Broker

Repository: https://github.com/srivastavaraj37/zerotrust-ai-broker (MIT) · frozen tag **v1.0-round1** · code commit **7208909**

| # | Deliverable | Where |
|---|---|---|
| 1 | Technical Proposal (≤5 pp) | `docs/deliverables/Technical_Proposal.pdf` (source `docs/deliverables/src/proposal.html`) |
| 2 | Architecture diagram | `docs/architecture.svg` (also Figure 1 of the proposal) |
| 3 | Security Evaluation Report (≤5 pp) | `docs/deliverables/Security_Evaluation_Report.pdf` (source `src/report.html`) |
| 4 | Bronze proof | CI run "reproduce" at the tag (container build → `BRONZE: PASS` → `AUDIT: PASS`): https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/reproduce.yml?query=branch%3Av1.0-round1 · local: `uv run python scripts/demo.py` |
| 5 | Live-mode proof (gemma4:e4b-it-q4_K_M) | CI run "live": https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/runs/48008432482 (supplementary; replay Bronze is the gate evidence) |
| 6 | Demo video script | `docs/deliverables/VIDEO_SCRIPT.md` |
| 7 | Threat model (OWASP LLM / Agentic / MITRE ATLAS) | `docs/THREAT_MODEL.md` |
| 8 | Policy (human-readable, machine-enforced) | `policies/policy.yaml`, `policies/tool_semantics.yaml` |
| 9 | Self-review log, scored rubric, known bypass vectors | `docs/SELF_REVIEW.md` |
| 10 | Raw benchmark output (every number in the report) | `docs/benchmarks/*.json` (`final-*` = frozen commit) |
| 11 | Sandbox ground truth | `docs/SANDBOX_NOTES.md` |
| 12 | Red-team and held-out attack sets | `tests/redteam/` (templates, heldout v1, heldout v2, novel tasks) |
| 13 | Audit verify CLI | `uv run ztb-audit verify <log>` · OCSF export `ztb-audit export --format ocsf` |
| 14 | SOC dashboard (bonus) + Adaptive Trust (bonus) | `ztb-dashboard` · `ztbroker/trust.py` |

Reproduce everything: `git clone … && git checkout v1.0-round1 && uv sync && uv run python scripts/demo.py`.
