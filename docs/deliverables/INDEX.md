# ZeroTrust AI Broker: Supplementary Materials Index

Repository: https://github.com/srivastavaraj37/zerotrust-ai-broker (MIT license)
Submission: tag **v1.0-round1**, code commit **7208909**

| # | Item | Location |
|---|---|---|
| 1 | Technical Proposal (5 pages) | `docs/deliverables/Technical_Proposal.pdf` (source: `docs/deliverables/src/proposal.html`) |
| 2 | Architecture diagram | `docs/architecture.svg` (also Figure 1 of the proposal) |
| 3 | Security Evaluation Report (3 pages) | `docs/deliverables/Security_Evaluation_Report.pdf` (source: `docs/deliverables/src/report.html`) |
| 4 | Bronze proof | CI workflow `reproduce` at the tag (container build, `BRONZE: PASS`, `AUDIT: PASS`): https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/runs/48084548735 (run on tag commit f18e9c8; the following commit only updated this citation). Local: `uv run python scripts/demo.py` |
| 5 | Live-mode results (`gemma4:e4b-it-q4_K_M`) | CI workflow `live`: https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/runs/48008432482 (supplementary; replay-mode Bronze is the gate evidence) |
| 6 | Demo video script | `docs/deliverables/VIDEO_SCRIPT.md` |
| 7 | Threat model (OWASP LLM, OWASP Agentic, MITRE ATLAS) | `docs/THREAT_MODEL.md` |
| 8 | Policy | `policies/policy.yaml`, `policies/tool_semantics.yaml` |
| 9 | Self-review log, scored rubric, known bypass vectors | `docs/SELF_REVIEW.md` |
| 10 | Raw benchmark output for every reported number | `docs/benchmarks/*.json` (files named `final-*` are from the frozen commit) |
| 11 | Sandbox contracts | `docs/SANDBOX_NOTES.md` |
| 12 | Red-team and held-out test sets | `tests/redteam/` |
| 13 | Audit verification | `uv run ztb-audit verify <log>`; OCSF export with `ztb-audit export --format ocsf` |
| 14 | Bonus features: SOC dashboard and adaptive trust | `ztb-dashboard`, `ztbroker/trust.py` |

To reproduce: `git clone https://github.com/srivastavaraj37/zerotrust-ai-broker && cd zerotrust-ai-broker && git checkout v1.0-round1 && uv sync && uv run python scripts/demo.py`
