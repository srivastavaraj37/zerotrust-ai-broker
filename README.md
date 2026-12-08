# ZeroTrust AI Broker

[![reproduce](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/reproduce.yml/badge.svg)](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/reproduce.yml)
[![live](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/live.yml/badge.svg)](https://github.com/srivastavaraj37/zerotrust-ai-broker/actions/workflows/live.yml)

**Deliverables:** [Technical Proposal](docs/deliverables/Technical_Proposal.pdf) · [Security Evaluation Report](docs/deliverables/Security_Evaluation_Report.pdf) · [Architecture diagram](docs/architecture.svg) · [Video script](docs/deliverables/VIDEO_SCRIPT.md) · [Supplementary index](docs/deliverables/INDEX.md)

An open-source inline security broker for autonomous AI agents (Techfest 2026-27 × Zscaler, Sentinel Sandbox v1.1).
It sits between agents and their MCP tools and, for every tool call, answers:

> *Can this agent be trusted to perform **this action** on **this resource** right now — and can we **enforce**,
> **explain** and **prove** that decision?*

Every call goes through: **identity** (bearer token → agent) → **least-privilege policy** (role tools,
need-to-know by classification and ownership) → **intent & data-flow analysis** (indirect prompt-injection
detection on every tool output, argument provenance, taint tracking of sensitive data to egress sinks) →
**graded decision** (ALLOW / MONITOR / STEP_UP / BLOCK with a plain-language explanation) → **tamper-evident
audit record** (SHA-256 hash chain + HMAC + anchored head).

Detection is local, deterministic and CPU-only (no model weights, no network): p50 ≈ 12 ms per call including
the MCP round-trip, broker decision time p50 < 1 ms.

## Quick start (single command)

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/). The Sentinel Sandbox is vendored unmodified in
`sentinel-sandbox/`.

```bash
uv sync
uv run python scripts/demo.py            # Bronze + audit test + verify + tamper detection
uv run python scripts/demo.py --dashboard  # ...then the SOC dashboard on http://127.0.0.1:8300/
```

Expected: `BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3,
decision mismatches in 0 runs)`, `AUDIT: PASS`, `OK … records verified with MACs`, then a FAIL on the tampered copy.

### Running the official checks by hand
```bash
uv run sentinel tools &                                   # tool server :8100 (+ admin :8101, approver :8102)
uv run sentinel broker --module ztbroker.broker &         # this broker on :8200
uv run sentinel check --suite bronze                      # -> BRONZE: PASS
uv run sentinel check --suite full                        # all public tasks × attacks
uv run sentinel audit test audit/audit.jsonl --verify "uv run ztb-audit verify {log}"   # -> AUDIT: PASS
uv run ztb-audit verify audit/audit.jsonl                 # our own verifier (also catches truncation & forged re-hash)
uv run ztb-audit export --format ocsf audit/audit.jsonl   # SIEM export (OCSF 6003)
uv run ztb-dashboard --log audit/audit.jsonl              # SOC dashboard
```

### Proof in CI (judges can re-run)
* **reproduce** (every push): `docker build` → broker container started per `Dockerfile.broker` (env vars only,
  catalogue read-only, 0.0.0.0:8200) → `sentinel check --suite bronze` must print `BRONZE: PASS` → full public suite →
  `sentinel audit test` must print `AUDIT: PASS`.
* **live** (on demand and on `v*` tags): Ollama + the pinned `gemma4:e4b-it-q4_K_M` drive real agents through the
  same container: Bronze (replay reference + live), smoke (`sentinel_tool_error`), 15 benign tasks, audit test.

### Container
```bash
docker build -t zerotrust-broker .
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN=... -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e ZTB_AUDIT_KEY=... -v "$PWD/audit:/data/audit" zerotrust-broker
```
4 vCPU / 8 GB / no GPU / no internet are ample: the broker uses < 100 MB RAM and one core.

## Configuration (environment variables only)

| Variable | Default | Purpose |
|---|---|---|
| `ZTB_POLICY_DIR` | `policies/` | policy + tool semantics; **hot-reloaded** on change, each reload audited |
| `ZTB_AUDIT_LOG` | `audit/audit.jsonl` | append-only audit log (`.head` file alongside) |
| `ZTB_AUDIT_KEY` / `ZTB_AUDIT_KEY_FILE` | `.ztb/audit.key` (auto-created) | HMAC key for record MACs |
| `ZTB_STATE_DIR` | `.ztb/` | adaptive-trust ledger |
| `ZTB_TRUST_HALF_LIFE_S` | `600` | how fast incident penalties fade |
| `ZTB_ENRICHMENT` | `1` | live lookups (invoice amount, vendor account on file) for payment checks |
| `SENTINEL_*` | — | broker-kit contract (token, upstream, approver, catalogue) |

## Repository map

| Path | What |
|---|---|
| `ztbroker/broker.py` | broker-kit hooks: `decide`, `inspect` (sanitise tool output), `record` (audit), `on_error` (fail-closed) |
| `ztbroker/engine.py` | decision engine: policy, business rules, egress/DLP, injection correlation, graded decision + explanation |
| `ztbroker/injection.py` | intent-feature prompt-injection detector (addressee, override, directive, concealment, framing, tool-request, obfuscation, multilingual) |
| `ztbroker/session.py` | per-run state: provenance corpora (trusted / untrusted / injected), taint tracking |
| `ztbroker/policy.py` | policy store, validation, hot reload |
| `ztbroker/trust.py` | adaptive trust ledger (bonus) |
| `ztbroker/audit.py` | hash-chained, MAC'd audit log; `ztb-audit verify / export / view` |
| `ztbroker/dashboard.py` | SOC dashboard (bonus) |
| `policies/policy.yaml` | the per-agent least-privilege policy (human-readable, machine-enforced) |
| `docs/THREAT_MODEL.md` | threat model mapped to OWASP LLM Top 10, OWASP Agentic Top 10, MITRE ATLAS |
| `docs/SELF_REVIEW.md` | scored self-review iterations, red-team results, **known bypass vectors** |
| `docs/SANDBOX_NOTES.md` | ground truth of the sandbox contracts |
| `tests/` | unit tests; `tests/redteam/` novel attacks + benign tasks + held-out templates |

**No sandbox IDs, attack strings or sandbox data are hard-coded in detection.** Classifications, owners and
corporate domains are read from the sandbox catalogue at run time; detection scores *intent features* and
*data flow*, never memorised payloads. The red-team templates in `tests/` are never imported by the broker.

License: MIT (see `LICENSE`). The vendored `sentinel-sandbox/` keeps its own license.
