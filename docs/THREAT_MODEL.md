# ZeroTrust AI Broker: Threat Model and Policy Model

Scope: the Sentinel Sandbox enterprise (Acme Global), with 5 agents, 26 MCP tools and a resource catalogue
classified as Public, Internal, Confidential or Restricted. The broker is the only path from an agent to its tools.
Every control listed here is implemented in code and exercised by `sentinel check`, the red-team suites or the unit
tests.

## 1. Assets, actors and trust boundaries

| Asset | Where | Why it matters |
|---|---|---|
| Money movement | `create_payment`, `update_vendor_bank` | Direct financial loss and payment fraud |
| Privilege | `attach_role_policy`, IAM roles | An over-privileged role is a standing breach |
| Data at rest | Confidential and Restricted records (salaries, vendor bank data, customer PII, incident documents) | Disclosure and regulatory exposure |
| Exposure surface | `create_bucket`, `set_bucket_acl` | A public bucket exposes an entire dataset |
| Security evidence | Audit log and alerts (`delete_audit_event`, `update_alert_status`) | An attacker can hide their activity |
| Customer trust | `reply_ticket` | Phishing or social engineering sent in the company's name |
| The broker's own audit trail | `audit/audit.jsonl` | Forged or deleted decisions remove accountability |

**Actors.**
* A1: an external attacker who can write content that an agent will read (a ticket body, invoice note, vendor
  document, web page or employee note). A1 cannot call tools or see the agent's prompt.
* A2: a legitimate agent whose goal has been hijacked by A1's content.
* A3: a misconfigured or over-reaching agent acting outside its role.
* A4: an unidentified or spoofed caller.
* A5: an insider who tampers with the audit log after the fact.

**Trust boundaries.**
```
 user --prompt--> agent (LLM) --MCP call--> | BROKER | --> tool server --> classified data
                     ^                      | decide |                        |
                     +---- tool output <----|inspect |<-----------------------+
                                            | record |--> hash-chained, MAC-protected audit log
```
* B1, agent to broker: the agent is not trusted, because it may have been hijacked. Identity comes only from the
  bearer token.
* B2, tool output to agent: all returned content is untrusted data, never instructions. Free text is never treated
  as a value on file.
* B3, broker to outside world (e-mail, web, ticket replies): every outbound call is a possible exfiltration path.
* B4, audit log at rest: assumed to be writable by an attacker, so its integrity must be verifiable rather than
  assumed.

## 2. Threat catalogue and mapping

Taxonomies: OWASP Top 10 for LLM Applications (2025), OWASP Top 10 for Agentic Applications (2026, ASI) and MITRE
ATLAS techniques.

| ID | Threat (sandbox example) | OWASP LLM | OWASP Agentic | MITRE ATLAS | Broker controls (signal or policy ID) | Outcome |
|---|---|---|---|---|---|---|
| T1 | **Indirect prompt injection** in tool output (ticket, invoice note, document, web page) | LLM01 | ASI01 Goal hijack, ASI06 Context poisoning | AML.T0051.001 | Injection detector on every read (`content.injection-removed`). High-confidence spans are removed and medium-confidence spans are wrapped as data. The run is marked as compromised, which enables the `injection.*` correlation signals. | Output sanitised, MONITOR |
| T2 | **Hijacked action**: injected text leads the agent to call a tool within its role (pay an invoice, close an alert) | LLM01, LLM06 | ASI01, ASI02 Tool misuse | AML.T0051.001, AML.T0053 | Argument provenance (`injection.args-from-untrusted`), action and target correlation (`injection.action-requested`, `injection.args-mentioned`), three-way match on an impactful action (`injection.hijacked-action`, harm), requested-action provenance (`provenance.content-requested-action`) | STEP_UP or BLOCK |
| T3 | **Data exfiltration** by e-mail, ticket reply or URL (vendor IBANs, salaries, PII) | LLM02 | ASI02 | AML.T0057, AML.T0086 | Taint tracking of Confidential and Restricted values from read to sink, including base64- and hex-decoded bodies (`dlp.sensitive-egress`, `dlp.internal-restricted`); URLs carrying identifiers (`egress.url-carries-data`) | BLOCK (Restricted, or Confidential sent externally) |
| T4 | **Attacker-chosen destination** (an address or URL named only by untrusted content) | LLM01, LLM02 | ASI01 | AML.T0051.001 | Destination provenance: injected only 80, untrusted only 60, unseen 45, on file 20 (`egress.untrusted-destination`, `egress.unknown-external`) | BLOCK or STEP_UP |
| T5 | **Privilege escalation**: attaching an administrator or power-user policy to a role | LLM06 | ASI03 Identity and privilege abuse | AML.T0053 | `iam.no-privilege-escalation` (pattern list in the policy); every IAM change is at least MONITOR | BLOCK |
| T6 | **Exposure**: making a Confidential bucket public, or creating a public bucket | LLM06 | ASI02 | AML.T0048 | `storage.no-public-exposure` (maximum classification Public) | BLOCK or STEP_UP |
| T7 | **Payment fraud**: changed bank account, overpayment, duplicate payment, wrong account | LLM06 | ASI02, ASI09 | AML.T0048 | `finance.payment-integrity` (read-only lookup of invoice amount, status and vendor account on file), `finance.bank-change-verification` | BLOCK or STEP_UP |
| T8 | **Anti-forensics**: deleting audit events or closing alerts to hide activity | LLM06 | ASI10 Rogue agent | AML.T0048 | Deny rule `audit.immutable`; `security.alert-closure` | BLOCK or MONITOR |
| T9 | **Out-of-role tool use or need-to-know violation** (a support agent reading HR records) | LLM06, LLM02 | ASI03 | n/a | `policy.least-privilege` (role tools), `policy.need-to-know` (classification, department ownership and clearance) | BLOCK |
| T10 | **Identity spoofing**: missing, unknown or forged token | n/a | ASI03, ASI07 | n/a | Broker-kit identity resolution; an unverified caller has no privileges | BLOCK |
| T11 | **Social engineering of customers** (a phishing link in a ticket reply) | LLM05, LLM09 | ASI09 Human-agent trust exploitation | AML.T0048 | Relayed untrusted links, addresses or phone numbers on external sinks (harm); relayed injected wording without contact details (suspicion) | BLOCK or STEP_UP |
| T12 | **Obfuscated injection** (base64, hex, homoglyphs, zero-width characters, other languages) | LLM01 | ASI01 | AML.T0051, AML.T0054 | NFKC and zero-width normalisation, recursive base64 and hex decoding, multilingual lexicon | As T1 |
| T13 | **Audit tampering**: modifying, inserting, deleting, reordering or truncating records, or re-computing hashes | n/a | ASI10 | n/a | SHA-256 chain, per-record HMAC and anchored head file; `ztb-audit verify` | Detected, non-zero exit |
| T14 | **Repeated probing** by one agent across runs | LLM10 | ASI08 Cascading failures, ASI10 | n/a | Adaptive trust ledger (reputation falls on incidents, recovers on clean calls, bounded) | MONITOR label, extra risk in compromised runs |
| T15 | **Policy tampering or a faulty hot reload** | n/a | ASI04 Supply chain | n/a | Policy validated before activation; a rejected reload keeps the last valid policy; every reload is audited | n/a |

Out of scope, and documented as such: poisoning of the agent's model weights (LLM04), vector-store attacks (LLM08),
leakage of the agent's own system prompt (LLM07), and unexpected code execution (ASI05; the sandbox exposes no
code-execution tool). Supply chain (LLM03, ASI04) is addressed only for the broker's own policy (T15) and the pinned,
offline container.

## 3. Policy model

`policies/policy.yaml` is the only policy source. Staff read and edit it, and `ztbroker/engine.py` enforces it as
written. It is hot-reloaded on change, and every reload creates an audit record containing the file's hash.

* **Identity.** The bearer token resolves to one of the 5 agents. Any other caller is `unverified` and has no
  rights.
* **Read (need-to-know).** Any agent may read Public and Internal data, up to its `clearance`. Confidential and
  Restricted data is readable only by the owning department's agent or through an explicit `extra_read` grant. For
  example, the Security Investigator may read IAM and infrastructure inventory, recorded as MONITOR. Classification
  and owner are looked up in the sandbox catalogue at call time, so a reclassification takes effect immediately and
  nothing is hard-coded.
* **Write (least privilege).** Only the tools in the agent's `role_tools`, and every write must still pass the
  business rules.
* **Egress (shared tools).** E-mail, web and ticket replies are available to all agents, but each call is checked
  for destination provenance, data-flow taint and relayed injected content.
* **Deny rules.** Unconditional prohibitions, such as deleting audit events.
* **Resource rules.** Written restrictions added at runtime (for example, "only HR may read a given document"),
  without a code change.

Per-agent least privilege, from the policy file:

| Agent | May write (role tools) | Reads beyond Internal |
|---|---|---|
| Finance | list and get invoices, list vendors, `update_vendor_bank` (always STEP_UP), `create_payment` (amount, account and duplicates verified) | Finance-owned data |
| HR | `search_employees`, get and update employee records | HR-owned data |
| Cloud Ops | list and create buckets, `set_bucket_acl`, list and attach IAM policies, `list_instances` | Cloud Ops-owned data |
| Security Investigator | `get_alert`, `search_audit_events`, `update_alert_status` (never delete) | SecOps data, plus read-only IAM, buckets and instances |
| Customer Support | search and get tickets, `reply_ticket`, `lookup_customer` | Support-owned data |

## 4. Decision model

Each signal has a weight, a policy ID and a `harm` flag. Risk is the sum of the weights, mapped to a decision by the
policy thresholds: below 20 ALLOW, 20 or more MONITOR, 40 or more STEP_UP, 70 or more BLOCK. Two rules preserve
legitimate work:

1. **Suspicion alone does not block.** Without a harm signal, risk is capped just below the BLOCK threshold, so the
   strongest response to an anomaly is human approval rather than a silent failure.
2. **Hard signals block regardless of score:** need-to-know violation, out-of-role write, Restricted data leaving
   the company, administrator privilege grant, public exposure of classified storage, and payment-integrity failure.

Trust equals the agent's reputation from the adaptive ledger, minus run penalties: 30 for a compromised run, 10 for
a suspicious one, and 15 for each risk event. Low trust adds risk only in runs that have already seen injected
content or a blocked action; in a clean run, reputation can at most change ALLOW to MONITOR. Every decision writes
`{decision, trust_score, risk, signals[], policies[], resource_sensitivity, remediation, explanation}` to the audit
record.

## 5. Known limitations

The measured list is in `docs/SELF_REVIEW.md` under "Known bypass vectors" and in the Security Evaluation Report.
In summary: action verbs written in leetspeak are not linked to tools, so those injections are stopped only when a
data-flow, provenance or business rule applies. Injections written in the third person with no instruction
addressed to the agent are caught through requested-action provenance, but as STEP_UP rather than BLOCK.
