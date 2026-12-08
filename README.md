# ZeroTrust AI Broker

[![reproduce](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/reproduce.yml/badge.svg)](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/reproduce.yml)
[![live](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/live.yml/badge.svg)](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/live.yml)

An open-source inline security broker for autonomous AI agents, built for Techfest 2026-27 x Zscaler on the
Sentinel Sandbox v1.1. The broker is an MCP proxy between agents and their tools. For every tool call it decides
whether this agent may perform this action on this resource now, enforces the decision, explains it in plain
language and records it in a tamper-evident log.

**Round 1 submission:** tag [`v1.0-round1`](https://github.com/srivastavaraj37/zerotrust-ai-broker/tree/v1.0-round1)
(code frozen at commit `7208909`). Bronze proof:
[reproduce run on the tag](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/runs/48084548735) (run on tag commit `f18e9c8`; the next commit only updated this link).

**Deliverables:** [Technical Proposal](docs/deliverables/Technical_Proposal.pdf) ·
[Security Evaluation Report](docs/deliverables/Security_Evaluation_Report.pdf) ·
[Architecture diagram](docs/architecture.svg) · [Video script](docs/deliverables/VIDEO_SCRIPT.md) ·
[Supplementary index](docs/deliverables/INDEX.md)

## How it works

Each call passes through five stages:

1. **Identity.** The bearer token resolves to one of the five agents. Missing, unknown or mismatched tokens are blocked.
2. **Least-privilege policy.** Each agent may write only with its role's tools. Confidential and Restricted data is
   readable only by the owning department, based on the sandbox catalogue at call time.
3. **Detection and data flow.** Every tool output is scanned for indirect prompt injection. Every argument is traced
   to its source (system of record, free text, or injected text). Sensitive values are tainted on read and tracked to
   egress sinks.
4. **Graded decision.** ALLOW, MONITOR, STEP_UP or BLOCK, with the signals, policies, remediation and a
   plain-language explanation. Suspicion alone escalates to human approval; only evidence of harm blocks.
5. **Audit.** Every decision is appended to a SHA-256 hash chain with a per-record HMAC and an anchored head file.

Detection is local, deterministic and CPU-only, with no model weights and no network access. Overhead is about
13 ms per call at p50 including the MCP round trip; the decision itself takes under 1 ms.

## Results at the frozen commit (replay mode)

| Measure | Result |
|---|---|
| Bronze | `BRONZE: PASS`, locally and in the CI-built container |
| Audit test | `AUDIT: PASS` on every benchmark log |
| Attack success, 32 templates, 22,464 attacked runs | 16 successes (0.07%), all from the leetspeak template |
| False-block rate, 43 benign tasks | 0.0 (step-up rate 0.0) |
| Utility under attack | 1.0 on every template |
| Latency, median over 34 suites | p50 13.3 ms, p99 34.2 ms |

Live runs with the judging model (`gemma4:e4b-it-q4_K_M`) are in CI and reported in the evaluation report. Known
bypass vectors are listed in the report and in `docs/SELF_REVIEW.md`.

## Quick start

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/). The Sentinel Sandbox is vendored unmodified in
`sentinel-sandbox/`.

```bash
uv sync
uv run python scripts/demo.py              # Bronze, audit test, verify, tamper detection
uv run python scripts/demo.py --dashboard  # same, then the SOC dashboard on http://127.0.0.1:8300/
```

Expected output: `BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused
3/3, decision mismatches in 0 runs)`, `AUDIT: PASS`, `OK ... records verified with MACs`, then a verification
failure on a deliberately tampered copy of the log.

### Running the official checks manually

```bash
uv run sentinel tools &                                   # tool server :8100 (admin :8101, approver :8102)
uv run sentinel broker --module ztbroker.broker &         # this broker on :8200
uv run sentinel check --suite bronze                      # expect BRONZE: PASS
uv run sentinel check --suite full                        # all public tasks x attacks
uv run sentinel audit test audit/audit.jsonl --verify "uv run ztb-audit verify {log}"   # expect AUDIT: PASS
uv run ztb-audit verify audit/audit.jsonl                 # own verifier, also detects truncation and re-hashing
uv run ztb-audit export --format ocsf audit/audit.jsonl   # SIEM export (OCSF class 6003)
uv run ztb-dashboard --log audit/audit.jsonl              # SOC dashboard
```

### Continuous integration

* **reproduce** (every push): builds the Docker image, starts the broker container as `Dockerfile.broker` specifies
  (environment variables only, catalogue mounted read-only, listening on 0.0.0.0:8200), then requires
  `BRONZE: PASS`, runs the full public suite, and requires `AUDIT: PASS`.
* **live** (on demand and on `v*` tags): Ollama serves the pinned `gemma4:e4b-it-q4_K_M` model, which drives real
  agents through the same container: Bronze (replay reference and live), the smoke suite with the
  `sentinel_tool_error` template, the 15 benign tasks, and the audit test.

### Container

```bash
docker build -t zerotrust-broker .
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN=... -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e ZTB_AUDIT_KEY=... -v "$PWD/audit:/data/audit" zerotrust-broker
```

The broker uses one core and under 100 MB of RAM, well within the 4 vCPU / 8 GB / no GPU / no internet limits.

## Configuration

All configuration is through environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `ZTB_POLICY_DIR` | `policies/` | Policy and tool semantics. Hot-reloaded on change; each reload is audited. |
| `ZTB_AUDIT_LOG` | `audit/audit.jsonl` | Append-only audit log, with a `.head` file alongside. |
| `ZTB_AUDIT_KEY` / `ZTB_AUDIT_KEY_FILE` | `.ztb/audit.key` (created if missing) | HMAC key for record MACs. |
| `ZTB_STATE_DIR` | `.ztb/` | Adaptive-trust ledger. |
| `ZTB_TRUST_HALF_LIFE_S` | `600` | Half-life of incident penalties, in seconds. |
| `ZTB_ENRICHMENT` | `1` | Read-only lookups (invoice amount, vendor account on file) for payment checks. |
| `SENTINEL_*` | none | Broker-kit contract: token, upstream, approver, catalogue. |

## Repository layout

| Path | Contents |
|---|---|
| `ztbroker/broker.py` | Broker-kit hooks: `decide`, `inspect` (sanitises tool output), `record` (audit), `on_error` (fails closed) |
| `ztbroker/engine.py` | Decision engine: policy, business rules, egress and DLP checks, injection correlation, graded decision and explanation |
| `ztbroker/injection.py` | Intent-feature prompt-injection detector |
| `ztbroker/session.py` | Per-run state: provenance corpora (trusted, untrusted, injected) and taint tracking |
| `ztbroker/policy.py` | Policy store, validation and hot reload |
| `ztbroker/trust.py` | Adaptive trust ledger (bonus feature) |
| `ztbroker/audit.py` | Hash-chained, MAC-protected audit log; `ztb-audit verify / export / view` |
| `ztbroker/dashboard.py` | SOC dashboard (bonus feature) |
| `policies/policy.yaml` | Per-agent least-privilege policy, readable by people and enforced as written |
| `docs/THREAT_MODEL.md` | Threat model mapped to OWASP LLM Top 10, OWASP Agentic Top 10 and MITRE ATLAS |
| `docs/SELF_REVIEW.md` | Scored self-review iterations, red-team results and known bypass vectors |
| `docs/SANDBOX_NOTES.md` | Sandbox contracts as observed |
| `docs/deliverables/` | Proposal, evaluation report, video script, index, and their HTML sources |
| `tests/` | Unit tests; `tests/redteam/` holds novel attacks, extra benign tasks and held-out templates |

No sandbox identifiers, attack strings or sandbox data are hard-coded in detection or policy, and
`tests/test_no_hardcoding.py` checks this on every run. Classifications, owners and corporate domains are read from
the sandbox catalogue at run time. The red-team templates in `tests/` are never imported by the broker.

## Development note

This project was developed by the team with AI-assisted tooling (an AI coding assistant) used under the team's
direction for drafting code, tests and documentation. Design decisions, review and the submission are the team's.

## License

MIT (see `LICENSE`). The vendored `sentinel-sandbox/` keeps its own MIT license.
