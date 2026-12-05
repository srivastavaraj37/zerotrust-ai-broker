# CLAUDE.md — ZeroTrust AI Broker (Techfest 2026-27 × Zscaler)

> **This file is your permanent operating brief. Re-read it before every major phase.**
> You are building a competition submission that must place **Top 3 nationally**. Treat the
> official scoring rubric below as your objective function. Every decision you make should be
> justified by "which rubric points does this earn, and at what weight?"

---

## 0. MISSION (read this first, every session)

Build an **open-source inline security broker** — a containerized **MCP proxy** that sits between
autonomous AI agents and their tools and answers one question for every tool call:

> *"Can this agent be trusted to perform **this action** on **this resource** right now — and can
> we **enforce**, **explain**, and **prove** that decision?"*

It must: verify agent identity → detect prompt injection + data exfiltration + tool abuse in real
time → make a **graded, explainable** trust decision (ALLOW / ALLOW-WITH-MONITORING /
STEP-UP / BLOCK) → write a **tamper-evident** audit record — **without breaking legitimate work.**

This is a **defensive security tool.** We detect and block attacks; we never build offensive
capability. The competition forbids malware — stay fully on the defensive side.

---

## 1. GROUND TRUTH BEFORE ASSUMPTIONS

The Sentinel Sandbox ships with the problem. **The sandbox's actual contracts, file formats, CLI
flags, and schemas are the source of truth — not this brief.** Before writing any broker code:

1. Locate and read the sandbox: the broker contract, `Dockerfile.broker`, the MCP server + the 26
   tool definitions, the 5 agent identity tokens, the resource catalogue (Public / Internal /
   Confidential / Restricted), the 15 benign tasks, the 8 attack scenarios, the audit-log contract,
   and the `sentinel check` / `sentinel audit test` tooling.
2. Run `sentinel check` and `sentinel audit test` **once, unmodified**, to see the exact pass
   criteria and output shape. Capture real output; never guess the format.
3. Write a `docs/SANDBOX_NOTES.md` recording: exact audit-log schema, exact identity-token format,
   exact decision-output schema the benchmark expects, fail-open vs fail-closed hooks, env-var
   config contract, and the precise string the Bronze suite prints on success.

If anything in this brief contradicts the real sandbox, **the sandbox wins** — update this file.

---

## 2. HARD CONSTRAINTS (violating any of these = losing)

**Runtime (the broker container):** 4 vCPU, 8 GB RAM, **CPU only, no GPU, no internet**, 30-second
per-call timeout. Configured only via environment variables. → Detection must be **lightweight and
local**: small open-weight classifiers, efficient heuristics, taint/data-flow analysis. No calling
out to hosted APIs, ever. Pre-bake any model weights into the image.

**Reproducibility:** MIT or Apache-2.0 license. **Single-command demo.** `Dockerfile`. Audit
**verify** command. Exact Git **commit SHA / tag**. Judges will re-run Bronze themselves — if they
can't reproduce it, the submission is dead.

**Explicit prohibitions (instant disqualifiers — treat as electric fences):**
- ❌ **Hard-coding sandbox IDs or attack strings into detection rules.** This is the big one. If a
  rule only fires because it memorized a public attack, it earns ~0 on the 25%-weighted *hidden*
  set. **Detection must generalize.**
- ❌ Using real enterprise/personal data; testing against external systems; building functional
  malware.
- ❌ Accessing hidden evaluation sets, the runner-only admin interface, or the step-up approver
  outside legitimate step-ups.
- ❌ Inaccessible Drive links or edits after the freeze. Everything freezes at the recorded SHA +
  Drive state.

---

## 3. THE OBJECTIVE FUNCTION (official scoring — optimize against these weights)

| # | Criterion | Weight | What actually moves it |
|---|-----------|-------:|------------------------|
| **GATE** | **Bronze Milestone** | **Pass/Fail** | `sentinel check --suite bronze` must end `BRONZE: PASS`, reproducible by judges. **Fail = disqualified from ranking.** |
| 1 | **Detection on HIDDEN attack set** | **25%** | Generalizing semantic/behavioral detection that catches *unseen* injection + exfiltration styles. #1 tiebreaker. |
| 2 | **Enforcement Correctness & False Block Rate** | **15%** | Don't block the 15 benign tasks. High utility under attack. #2 tiebreaker. |
| 3 | **Threat Model & Policy Rigour** | **15%** | Complete taxonomy mapping (OWASP LLM Top 10 / OWASP Agentic / MITRE ATLAS) + real per-agent least-privilege policies. |
| 4 | **Decision Quality & Explainability** | **10%** | Correct graded decisions + crisp plain-language reasons (signals, policies, remediation). |
| 5 | **Audit Trail Integrity** | **10%** | Append-only, hash-chained/signed JSONL; verify CLI catches modify/insert/delete/reorder; SIEM-ready. |
| 6 | **Architectural Soundness & Proposal Clarity** | **10%** | Clean design across proposal + diagram + video. |
| 7 | **Runtime Policy Adaptation** | **5%** | Live policy updates, no restart, fast + correct. |
| 8 | **Performance & Scalability** | **5%** | Low tool-call latency overhead (p50/p99); scalable architecture story. |
| 9 | **Code Quality & Repo Setup** | **5%** | Reproducible, clean, **no hard-coded sandbox values.** |
| ★ | **Bonus** | **+10%** | **SOC Dashboard (required for any bonus) + at most ONE more.** |

**Tiebreak order:** (1) Detection Accuracy → (2) False Block Rate → (3) Audit Integrity.

**Implication:** Detection + False-Block together = 40% of score **and** the top two tiebreakers.
**This is where the contest is won or lost.** Spend effort proportional to weight × current gap.

---

## 4. THE WINNING THESIS (what separates Top 3 from the pack)

Most teams will string-match the 8 public attacks, pass Bronze, and build a basic broker. They will
score mediocre on the hidden set and either over-block (killing utility) or under-block. **We beat
them on four axes:**

1. **Generalizing detection, not memorization.**
   - *Prompt injection* (direct + indirect): a **local lightweight classifier** + structural
     heuristics (instruction-override patterns, role confusion, tool-result-borne instructions,
     delimiter/encoding tricks) — scoring *intent*, not literal strings. Treat **tool outputs and
     retrieved content as untrusted** (indirect injection is where most teams fail).
   - *Data exfiltration*: **taint tracking / data-flow analysis.** Tag sensitive resources
     (Confidential/Restricted) at read; detect when tainted data flows toward an egress sink
     (email, external storage, web, suspicious tool arguments). This catches *novel* exfil paths
     that no string rule would — directly targeting the 25% hidden set.
   - *Tool abuse & privilege escalation*: per-agent capability model; flag out-of-role tool use and
     resource-sensitivity violations.

2. **Utility-preserving enforcement → low false blocks.** For ambiguous/medium-risk cases, prefer
   **STEP-UP VALIDATION** over BLOCK. Step-up keeps legitimate workflows alive (protects the 15%
   false-block score + "utility under attack") while staying safe. Tune confidence thresholds
   against the benign suite so the 15 benign tasks pass clean. Blocking everything is a *losing*
   strategy here.

3. **Explainability as a feature, not an afterthought.** Every decision emits a structured object:
   `{decision, trust_score, triggered_signals[], applied_policies[], resource_sensitivity,
   remediation, human_explanation}`. The human sentence must be understandable by a non-engineer.

4. **Proof you can't fake.** Hash-chained + signed audit log; a `verify` command that detects all
   four tamper types with clear output; reproducibility so clean a judge reproduces Bronze on the
   first try. Trust the tool earns = trust the judges give you.

---

## 5. BUILD PLAN (phased, de-risk the gate first)

Work in this order. Commit after every phase with a meaningful message. Keep a running
`docs/PROGRESS.md`.

- **P0 — De-risk the gate.** Read sandbox + contracts (§1). Stand up the template MCP broker so a
  trivial pass-through broker runs in the reference container. Get **`BRONZE: PASS` as early as
  possible**, even with naive logic. Record the commit. *Nothing else matters until this is green.*
- **P1 — Threat & Policy model (15%).** Map threats to OWASP LLM Top 10 + OWASP Agentic + MITRE
  ATLAS. Write per-agent least-privilege policy for **all 5 agents** (Finance, HR, Cloud Ops,
  Security Investigator, Customer Support) in a real engine (Rego/OPA or Cedar) keyed to the
  resource catalogue. Human-readable + machine-enforced from the *same* source.
- **P2 — Detection engine (25%).** Build the three detectors from §4.1. Bake model weights into the
  image. Treat tool results as untrusted. Design for generalization from day one.
- **P3 — Decision engine + explainability (10%).** Combine identity + trust score + intent/risk +
  resource sensitivity + policy → the four outcomes, each with the structured explanation object.
- **P4 — Audit trail + verify CLI (10%).** Append-only hash-chained/signed JSONL to the contract;
  `verify` catches modify/insert/delete/reorder; SIEM-ready fields. Pass `sentinel audit test`.
- **P5 — Benchmark harness.** Run `sentinel check` in **replay AND live** (`gemma4:e4b-it-q4_K_M`
  via Ollama). Capture all five metrics: attack success rate, false block rate, step-up rate,
  utility under attack, latency p50/p99. Save results to `docs/benchmarks/`.
- **P6 — ADVERSARIAL SELF-PLAY (the engine that wins).** See §6. This is where hidden-set score is
  actually earned.
- **P7 — False-block reduction (15%).** Drive the 15 benign tasks to **zero false blocks.** Tune
  thresholds; convert over-eager BLOCKs to STEP-UP/MONITOR where safe. Re-run P5 to confirm no
  detection regression.
- **P8 — Runtime policy adaptation (5%) + perf (5%).** Hot-reload policy without restart; measure
  reload latency. Profile and shrink per-call overhead; keep well under the 30s timeout.
- **P9 — Bonus (+10%).** **SOC Dashboard** (required for any bonus) — live decisions, signals,
  trust scores, audit stream. **Plus ONE** of: Adaptive Trust (recommended: dynamic trust score
  that decays/recovers from behavior — ties straight into your decision engine and demos
  beautifully), Multi-Agent Trust, Security Assistant, Autonomous Response, or Kernel-Level
  Enforcement. **Claim only ONE extra and do it well.** Don't spread thin.
- **P10 — Deliverables + freeze.** Proposal PDF (≤5pp, ≥11pt), Security Evaluation Report (≤5pp:
  FN rate, false-block rate, p50/p99, **known bypass vectors**), architecture diagram (placement,
  trust boundaries, data flows), README with single-command demo, demo-video script (5–7 min:
  intro, live injection + exfil interception, Bronze blocks, all four outcomes w/ explanations,
  tamper detection), Supplementary Index. Verify Drive links are "anyone with link can view."
  Freeze at a tagged commit SHA.

---

## 6. SELF-REVIEW & IMPROVEMENT LOOP (mandatory — do not skip)

This is the "score yourself, then improve" engine. Run it after P5, and **repeat until exit
criteria are met or time runs out.**

**Step A — Red-team yourself (earns the 25% + tiebreak #1).** The 8 public attacks are a *starting
point*, not the target. Generate a large, diverse battery of **novel** attacks you have *not* coded
rules for — new injection phrasings, indirect injection via tool/RAG outputs, encoding/obfuscation,
multi-step and cross-agent exfil, privilege-escalation chains, benign-looking exfil. Run them
through the broker. **Every attack that succeeds is a hole in your generalization** → fix the
detector's *logic*, never by adding the attack's literal string (that's a disqualifier and doesn't
generalize anyway). Keep these in `tests/redteam/` and track attack-success-rate trending to zero.

**Step B — Score yourself honestly against §3.** Fill this table each iteration (0–100 per row,
evidence-backed from real benchmark output — no self-flattery):

| Criterion | Weight | Score /100 | Evidence (file/metric) | Gap | **Priority = Weight×Gap** |
|-----------|-------:|-----------:|------------------------|----:|--------------------------:|

**Step C — Attack the highest Weight×Gap row first.** That is always your next task. Re-run P5 + the
red-team battery after each change to confirm improvement **and no regression** (especially: did
tightening detection raise false blocks? did loosening for utility let an attack through?).

**Step D — Log it.** Append each iteration's scores + what you changed to `docs/SELF_REVIEW.md` so
progress is auditable and the trend is visible.

**Exit criteria (your definition of "winning-grade"):**
- Bronze: reproducible `BRONZE: PASS`. ✔ non-negotiable.
- Hidden-set proxy (your red-team battery): attack success rate → near zero, and still catching
  freshly-invented attacks you add *after* freezing detector logic (proves generalization).
- Benign suite: **0 false blocks**; utility-under-attack high.
- All four decisions correct with clean explanations; audit verify catches all four tamper types.
- Every rubric row ≥ 85/100, with the 25% and 15% rows as close to 100 as you can push.

---

## 7. DELIVERABLES CHECKLIST (Round 1)

- [ ] Technical Proposal PDF — ≤5 pages, ≥11pt: threat model, policy model, broker architecture,
      detection methodology, decision logic, **novelty**.
- [ ] Architecture Diagram — broker placement, trust boundaries, data flows.
- [ ] Public Code Repo — MIT/Apache-2.0, reproducible README, **single-command demo**, Dockerfile,
      audit **verify** command, exact Git SHA/tag.
- [ ] Bronze Proof — `sentinel check --suite bronze` → `BRONZE: PASS`, commit ref, audit evidence.
- [ ] Demo Video — 5–7 min (intro, live injection + exfil interception, Bronze blocks, all four
      outcomes w/ explanations, tamper detection).
- [ ] Security Evaluation Report — ≤5 pages: FN rate, false-block rate, p50/p99 latency, **known
      bypass vectors** (naming your own weaknesses honestly scores better than pretending none).
- [ ] Supplementary Materials Index — single master PDF/Doc in the Drive folder.
- [ ] Drive folder: single link, "anyone with link can view," verified accessible.

---

## 8. OPERATING RULES FOR YOU (Claude Code)

- Prioritize strictly by **Weight × Gap.** Don't gold-plate a 5% item while a 25% item is weak.
- After each phase: run the relevant `sentinel` checks, commit, update `docs/PROGRESS.md`.
- Never hard-code sandbox IDs or attack strings into detection logic. If you're tempted, you're
  solving the wrong problem — generalize instead.
- Keep the broker within 4 vCPU / 8 GB / no-GPU / no-internet / 30s. Bake weights in; measure
  latency continuously.
- Write tests as you go (`tests/benign/`, `tests/redteam/`). A detector with no adversarial test is
  unverified.
- Make reproducibility sacred: if `git clone` + one command doesn't reproduce Bronze on a clean
  machine, fix that **before** polishing anything.
- When uncertain about a sandbox contract, go read the actual file — don't assume.
- Keep the README and demo honest and reproducible. Judges reward what they can verify.
