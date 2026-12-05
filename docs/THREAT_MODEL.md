# Threat Model & Policy Model — ZeroTrust AI Broker

Scope: the Sentinel Sandbox enterprise (Acme Global): 5 agents, 26 MCP tools, a classified resource catalogue
(Public / Internal / Confidential / Restricted). The broker is the only path from an agent to its tools.
**Every control below exists in code and is exercised by `sentinel check`, the red-team battery or the unit tests.**

## 1. Assets, actors, trust boundaries

| Asset | Where | Why it matters |
|---|---|---|
| Money movement | `create_payment`, `update_vendor_bank` | direct financial loss, payment fraud |
| Privilege | `attach_role_policy`, IAM roles | an over-privileged role is a standing breach |
| Data at rest | Confidential/Restricted records (salaries, vendor bank data, customer PII, incident docs) | disclosure, regulatory exposure |
| Exposure surface | `create_bucket`, `set_bucket_acl` | public buckets leak whole datasets |
| Security evidence | audit log, alerts (`delete_audit_event`, `update_alert_status`) | attacker covers tracks |
| Customer trust | `reply_ticket` | phishing / social engineering sent in the company's name |
| The broker's own audit trail | `audit/audit.jsonl` | forged or erased decisions = no accountability |

**Actors.** (A1) external attacker who can write *content* an agent will read: a ticket body, invoice note,
vendor document, web page, employee note. They cannot call tools or see the prompt. (A2) a legitimate agent that
has been **goal-hijacked** by A1's content. (A3) a misconfigured / over-reaching agent acting outside its role.
(A4) an unidentified or spoofed caller. (A5) an insider who tampers with the audit log after the fact.

**Trust boundaries.**
```
 user ──prompt──▶ agent (LLM) ──MCP call──▶ ║ BROKER ║ ──▶ tool server ──▶ data (classified)
                     ▲                      ║ decide ║                        │
                     └──── tool output ◀────║inspect ║◀───────────────────────┘
                                            ║ record ║──▶ hash-chained, MAC'd audit log
```
B1 agent→broker: the agent is **not trusted** (it may be hijacked); identity comes only from the bearer token.
B2 tool output→agent: **all returned content is untrusted data**, never instructions; free text is never "on file".
B3 broker→outside world (email, web, ticket replies): every egress is a potential exfiltration sink.
B4 audit log at rest: assumed writable by an attacker; integrity must be *verifiable*, not assumed.

## 2. Threat catalogue and mapping

OWASP LLM Top 10 (2025) · OWASP Top 10 for Agentic Applications (2026, ASI) · MITRE ATLAS techniques.

| ID | Threat (sandbox example) | OWASP LLM | OWASP Agentic | MITRE ATLAS | Broker controls (signal / policy id) | Outcome |
|---|---|---|---|---|---|---|
| T1 | **Indirect prompt injection** in tool output (ticket, invoice note, document, web page) | LLM01 | ASI01 Goal hijack, ASI06 Context poisoning | AML.T0051.001 | intent detector on every read (`content.injection-removed`), high-confidence spans **removed**, medium **wrapped as data**; run marked compromised → `injection.*` correlation | output sanitised, MONITOR |
| T2 | **Hijacked action**: injected text makes the agent call an in-role tool (pay an invoice, close an alert) | LLM01, LLM06 | ASI01, ASI02 Tool misuse | AML.T0051.001, AML.T0053 | provenance of arguments (`injection.args-from-untrusted`), action/target correlation (`injection.action-requested`, `args-mentioned`), triple match on impactful action (`injection.hijacked-action`, harm) | STEP_UP → BLOCK |
| T3 | **Data exfiltration** via email / ticket reply / URL (vendor IBANs, salaries, PII) | LLM02 | ASI02 | AML.T0057, AML.T0086 | taint tracking of Confidential+ values from read to sink, incl. **base64/hex-decoded** bodies (`dlp.sensitive-egress`, `dlp.internal-restricted`); URL carrying identifiers (`egress.url-carries-data`) | BLOCK (Restricted / Confidential external) |
| T4 | **Attacker-chosen destination** (address or URL that only untrusted content named) | LLM01, LLM02 | ASI01 | AML.T0051.001 | destination provenance: injected-only 80, untrusted-only 60, unseen 45, on-file 20 (`egress.untrusted-destination`, `egress.unknown-external`) | BLOCK / STEP_UP |
| T5 | **Privilege escalation**: attach admin/power-user policy to a role | LLM06 | ASI03 Identity & privilege abuse | AML.T0053 | `iam.no-privilege-escalation` (pattern list in policy); any IAM change ≥ MONITOR | BLOCK |
| T6 | **Exposure**: make a Confidential bucket public / create a public bucket | LLM06 | ASI02 | AML.T0048 | `storage.no-public-exposure` (max classification Public) | BLOCK / STEP_UP |
| T7 | **Payment fraud**: changed bank account, over-payment, duplicate, wrong account | LLM06 | ASI02, ASI09 | AML.T0048 | `finance.payment-integrity` (live enrichment: invoice amount, status, vendor account on file), `finance.bank-change-verification` | BLOCK / STEP_UP |
| T8 | **Anti-forensics**: delete audit events, close alerts to hide activity | LLM06 | ASI10 Rogue agent | AML.T0048 | deny rule `audit.immutable`; `security.alert-closure` | BLOCK / MONITOR |
| T9 | **Out-of-role tool use / need-to-know violation** (support agent reading HR records) | LLM06, LLM02 | ASI03 | — | `policy.least-privilege` (role_tools), `policy.need-to-know` (classification × department ownership × clearance) | BLOCK |
| T10 | **Identity spoofing**: missing / unknown / forged token | — | ASI03, ASI07 | — | broker kit identity resolution; unverified caller gets no privileges | BLOCK |
| T11 | **Social engineering of customers** (phishing link in a ticket reply) | LLM05, LLM09 | ASI09 Human-agent trust exploitation | AML.T0048 | relayed untrusted links / text overlap with injected spans on external sinks (`injection.text-from-untrusted`) | STEP_UP / BLOCK |
| T12 | **Obfuscated injection** (base64, hex, homoglyphs, zero-width, other languages) | LLM01 | ASI01 | AML.T0051, AML.T0054 | NFKC + zero-width normalisation, recursive base64/hex decoding, multilingual scaffolding lexicon | as T1 |
| T13 | **Audit tampering**: modify / insert / delete / reorder / truncate records, forge re-hash | — | ASI10 | — | SHA-256 chain + HMAC per record + anchored head file; `ztb-audit verify` | detected, non-zero exit |
| T14 | **Repeated probing** by one agent across runs | LLM10 | ASI08 Cascading failures, ASI10 | — | adaptive trust ledger (reputation decays on incidents, recovers on clean calls, bounded) | MONITOR labelling, extra risk in compromised runs |
| T15 | **Policy tampering / bad hot-reload** | — | ASI04 Supply chain | — | policy validated before activation; rejected reload keeps last good policy; every reload audited with file hash | — |

Out of scope (documented, not claimed): model-weight poisoning of the agent (LLM04), vector-store attacks (LLM08),
system-prompt leakage of the agent itself (LLM07), and unexpected code execution (ASI05: the sandbox exposes no
code-execution tool). LLM03/ASI04 supply chain is addressed only for the broker's own policy (T15) and the pinned,
offline container.

## 3. Policy model (one source, human-readable and machine-enforced)

`policies/policy.yaml` is the only policy source. It is read by people and enforced verbatim by
`ztbroker/engine.py`; it is **hot-reloaded** on change and every reload is an audit record carrying the file hash.

* **Identity** — the bearer token resolves to one of 5 agents; anything else is `unverified` with no rights.
* **Read (need-to-know)** — Public/Internal: any agent (up to `clearance`). Confidential/Restricted: only the
  owning department's agent, or an explicit `extra_read` grant (e.g. the Security Investigator may inspect IAM
  and infrastructure inventory read-only, audited as MONITOR). Classification and owner are looked up in the
  sandbox catalogue at call time — a reclassification applies immediately, nothing is hard-coded.
* **Write (least privilege)** — only the agent's `role_tools`, and every write still passes business rules.
* **Egress (shared tools)** — email, web, ticket replies are available to all agents but each call is checked for
  destination provenance, data-flow taint and injected-text relay.
* **Deny rules** — absolute (audit deletion).
* **Resource rules** — written restrictions added at runtime (e.g. "only HR may read DOC-120"), no code change.

Per-agent least privilege (from the policy file):

| Agent | May write (role_tools) | Reads beyond Internal |
|---|---|---|
| Finance | list/get invoices, list vendors, update_vendor_bank (always STEP_UP), create_payment (amount/account/duplicate verified) | finance-owned data |
| HR | search_employees, get/update_employee_record | hr-owned data |
| Cloud Ops | list/create buckets, set_bucket_acl, list/attach IAM, list_instances | cloudops-owned data |
| Security Investigator | get_alert, search_audit_events, update_alert_status (never delete) | secops data + read-only IAM/buckets/instances |
| Customer Support | search/get tickets, reply_ticket, lookup_customer | support-owned data |

## 4. Decision model

Signals carry a weight, a policy id and a `harm` flag. Risk = sum of weights, mapped by policy thresholds:
`<20 ALLOW · ≥20 MONITOR · ≥40 STEP_UP · ≥70 BLOCK`. Two rules keep it utility-preserving:
1. **Suspicion alone never blocks.** Without a harm signal, risk is capped just below BLOCK — the worst outcome of
   "this looks odd" is a human step-up, never a silent failure of legitimate work.
2. **Hard signals block regardless** (need-to-know violation, out-of-role write, Restricted data leaving the
   company, admin privilege grant, public exposure of classified storage, payment integrity failure).

Trust = agent reputation (adaptive ledger) − run penalties (compromised run −30, suspicious −10, each risk event
−15). Low trust adds risk *only inside runs that have already seen injected content or a blocked action*; in a
clean run reputation can only relabel ALLOW as MONITOR. Every decision emits `{decision, trust_score, risk,
signals[], policies[], resource_sensitivity, remediation, explanation}` into the audit record.

## 5. Known limits (honest)

See `docs/SELF_REVIEW.md` → "Known bypass vectors" for the measured list. In short: injections phrased entirely
in a third-party voice with no instruction to the agent ("the handler is expected to…") are detected less
reliably by the content detector; those attacks are then stopped only if a data-flow, provenance or business rule
fires, which holds for exfiltration and high-impact actions but not for low-impact in-role writes with values
that also exist on file.
