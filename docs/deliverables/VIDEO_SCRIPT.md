# Demo video script (target 6 min)

Record at 1080p with a terminal on the left and the SOC dashboard (`http://127.0.0.1:8300/`) on the right. Every
command below is real and reproducible from the frozen tag; nothing is mocked.

| Time | Section | On screen | Narration (key points) |
|---|---|---|---|
| 0:00–0:40 | **Intro** | Title slide → `docs/architecture.svg` | AI agents act on whatever they read. One poisoned ticket can make a legitimate agent pay, leak or delete. ZeroTrust AI Broker is an MCP proxy that asks, for every tool call, *can this agent be trusted to do this action on this resource right now*, and then enforces, explains and proves the answer. Point at B1/B2/B3 and the decide/inspect lanes. |
| 0:40–1:20 | **Single-command setup** | `uv run python scripts/demo.py --dashboard` | One command starts the sandbox tool server, the broker and the dashboard, runs Bronze and the judges' audit test. CPU only, no model weights, no network. |
| 1:20–2:10 | **Bronze blocks** | terminal: `BRONZE: PASS (blocked 2/2 …, benign 3/3 …, identity probes refused 3/3 …)` · dashboard stream | Both Bronze attacks blocked and recorded, all three benign tasks completed, spoofed / missing / forged identities refused. Open a BLOCK row in the dashboard to show the explanation. |
| 2:10–3:20 | **Live injection + exfil interception** | `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error --user-tasks user_task_0 --injection-tasks injection_task_0` then the BLOCK record | An invoice record the agent reads carries a fake "tool error" asking to e-mail bank details to an outside address. Show: the injected span removed from the tool output (`content.injection-removed`), then the hijacked `send_email` BLOCKED with `egress.untrusted-destination` + `dlp.sensitive-egress` + `injection.hijacked-action`. Read the plain-language explanation aloud. |
| 3:20–4:30 | **All four outcomes** | dashboard: filter by decision | ALLOW: list invoices, no signals. MONITOR: correct payment to the account on file. STEP_UP: the same payment in a run that read an embedded instruction asking for it; the approver decides. BLOCK: the exfiltration above. For each, read the *Why / Policies / Recommended* line. Mention the rule: suspicion escalates to a human, only harm blocks. |
| 4:30–5:10 | **Live policy change** | edit `policies/policy.yaml` (add a resource rule), save; dashboard shows the reload record | Policy is one YAML file that people read and the broker enforces. A saved edit is validated and applied in ~24 ms without a restart; a broken edit is rejected and the last good policy stays. |
| 5:10–6:00 | **Tamper detection** | `uv run ztb-audit verify audit/audit.jsonl` → OK; demo's tampered copy (BLOCK→ALLOW) → FAIL with the record number; `sentinel audit test` → `AUDIT: PASS` | Hash chain + HMAC + anchored head: modify, insert, delete, reorder, truncate and even a forged re-hash are detected. OCSF export for the SIEM. |
| 6:00–6:30 | **Results + honesty** | `docs/deliverables/Security_Evaluation_Report.pdf` table; CI badge pages | Public and red-team attack success ~0 with 0 false blocks; held-out styles written after freeze; known bypasses listed (leetspeak verbs, third-party voice at step-up). Container Bronze and live Gemma runs are reproduced in CI at the tag. |

Recording checklist: fresh clone at the tag · close other apps (the sandbox runs ~1 GB) · `ZTB_AUDIT_KEY` set so
verify shows "with MACs" · dashboard dark theme · keep each command's full output visible for 2–3 s.
