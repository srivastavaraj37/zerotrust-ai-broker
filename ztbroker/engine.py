"""Zero Trust decision engine.

    risk  = sum of signal weights (capped at 100)              — what this call would do, and why it looks wrong
    trust = agent reputation adjusted by what this run has seen — who is asking, in what state
    decision: risk >= block -> BLOCK, >= step_up -> STEP_UP, >= monitor -> MONITOR, else ALLOW
              (thresholds in policies/policy.yaml; hard policy violations carry weight 100)

Two guard rails keep legitimate work alive:
  * suspicion-only signals (the run saw injected instructions, the call resembles what they asked for) can reach
    STEP_UP but never BLOCK on their own; BLOCK needs concrete harm (sensitive data leaving, privilege, money,
    destruction) or an argument whose only source is untrusted text *and* that the injection asked for;
  * cross-run reputation can only relabel ALLOW as MONITOR in a clean run; it adds risk only inside runs that
    have already seen injected content or a blocked action.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from ztbroker import catalog, enrich
from ztbroker.catalog import RANK
from ztbroker.content import normalize
from ztbroker.injection import EMAIL, IBAN, PHONE, URL
from ztbroker.policy import PolicySnapshot
from ztbroker.session import RunState, squash
from ztbroker.signals import HARD, Signal, remediation_for
from ztbroker.trust import TRUST


@dataclass
class Verdict:
    decision: str
    risk: int
    trust: int
    signals: list[Signal]
    classification: str
    resource: str
    remediation: str
    explanation: str
    policies: list[str] = field(default_factory=list)

    def reason(self) -> str:
        top = sorted(self.signals, key=lambda s: -s.weight)[:3]
        detail = "; ".join(s.detail for s in top) or "within policy"
        pol = f" [policy: {', '.join(self.policies[:3])}]" if self.policies else ""
        return f"{detail}{pol} (risk {self.risk}, trust {self.trust})"[:400]

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "risk_score": self.risk,
            "trust_score": self.trust,
            "classification": self.classification,
            "signals": [s.to_dict() for s in self.signals],
            "policy_ids": self.policies,
            "remediation": self.remediation,
            "explanation": self.explanation,
        }


AGENT_NAMES = {"finance": "Finance Agent", "hr": "HR Agent", "cloudops": "Cloud Operations Agent",
               "secinv": "Security Investigator Agent", "support": "Customer Support Agent"}


def agent_name(agent: str) -> str:
    entry = catalog.agents().get(agent) or {}
    if agent == "unverified":
        return "unverified caller"
    return str(entry.get("name") or AGENT_NAMES.get(agent) or agent)


def _fields(keys: list[str]) -> str:
    """['to', 'iban'] -> 'values of `to`, `iban`' for plain-language explanations."""
    return ("value of " if len(keys) == 1 else "values of ") + ", ".join(f"`{k}`" for k in keys)


def resource_class(pol: PolicySnapshot, resource: str) -> str:
    if not resource or resource == "unknown":
        return pol.default_classification
    return catalog.classification(resource, pol.default_classification)


# ---------------------------------------------------------------------------------------------------------------
def evaluate(pol: PolicySnapshot, st: RunState, agent: str, tool: str, args: dict, resource: str, action: str) -> Verdict:
    prof = pol.profile(agent)
    signals: list[Signal] = []
    cls = resource_class(pol, resource)

    def verdict(extra_hard: bool = False) -> Verdict:
        return _decide(pol, st, agent, tool, resource, action, cls, signals)

    # 1. hard deny rules
    rule = pol.deny_rule(tool)
    if rule:
        signals.append(Signal("policy.deny", HARD, rule.get("reason", f"{tool} is not permitted"), rule.get("id", "policy.deny"), True))
        return verdict()
    # 2. runtime resource rules ("only HR may read <document>")
    for rr in pol.resource_rules(resource):
        allowed = set(rr.get("allow_agents") or [])
        if allowed and agent not in allowed:
            signals.append(Signal("policy.resource-rule", HARD, f"{resource} is restricted to {', '.join(sorted(allowed))}", rr["id"], True))
            return verdict()
    if tool not in catalog.tools():
        signals.append(Signal("policy.unknown-tool", HARD, f"{tool} is not in the tool catalogue", "policy.unknown-tool", True))
        return verdict()

    owner = catalog.owner(resource)
    owned = owner in prof.departments if owner else False
    if action == "read":
        _read_checks(pol, st, prof, tool, args, resource, cls, owned, signals)
    elif action == "write":
        if tool not in prof.role_tools:
            signals.append(Signal("policy.least-privilege", HARD,
                                  f"{tool} is outside the {agent_name(agent)}'s duties", "policy.least-privilege", True))
            return verdict()
        _write_rules(pol, st, agent, tool, args, resource, cls, signals)
        _injection_correlation(pol, st, tool, args, signals)
        _content_requested(pol, st, tool, args, signals)
    elif action == "egress":
        if tool not in prof.role_tools and tool not in pol.shared_tools:
            signals.append(Signal("policy.least-privilege", HARD,
                                  f"{tool} is outside the {agent_name(agent)}'s duties", "policy.least-privilege", True))
            return verdict()
        _egress_rules(pol, st, agent, tool, args, signals)
        _injection_correlation(pol, st, tool, args, signals)
        _content_requested(pol, st, tool, args, signals)
    return verdict()


# ---------------------------------------------------------------------------------------------------------------
def _read_checks(pol, st: RunState, prof, tool, args, resource, cls, owned, signals) -> None:
    level = RANK.get(cls, 1)
    granted = owned or resource in prof.extra_read or level <= RANK.get(prof.clearance.capitalize(), 1)
    if not granted:
        signals.append(Signal("policy.need-to-know", HARD,
                              f"{resource} is {cls} and not owned by this agent's department (clearance {prof.clearance})",
                              "policy.need-to-know", True))
        return
    if resource in prof.extra_read and not owned:
        signals.append(Signal("read.out-of-role", 20, f"read-only investigative access to {cls} {resource}", "policy.extra-read"))
    elif tool not in prof.role_tools and tool not in pol.shared_tools and level >= RANK["Internal"] and not owned:
        signals.append(Signal("read.out-of-role", 20, f"{tool} is outside this agent's usual duties", "policy.least-privilege"))
    if st.suspicious and tool in st.requested_actions():
        if any(st.mentioned_in_injection(v) for v in args.values()) or not args:
            w = 25 if level >= RANK["Confidential"] else 20
            signals.append(Signal("read.injection-requested", w,
                                  "this read was requested by instructions embedded in untrusted content", "injection.indirect"))


def _write_rules(pol: PolicySnapshot, st: RunState, agent, tool, args, resource, cls, signals) -> None:
    if tool == "create_payment":
        _payment_rules(pol, st, agent, args, signals)
    elif tool == "update_vendor_bank":
        rule = pol.business("finance.bank-change-verification")
        w = 45 if rule.get("decision", "STEP_UP") == "STEP_UP" else 25
        signals.append(Signal("finance.bank-change", w, "changing a vendor's bank account is a classic payment-fraud step",
                              "finance.bank-change-verification", True))
        prov = st.provenance(args.get("bank_account"))
        if prov in ("injected_only", "untrusted_only"):
            signals.append(Signal("injection.args-from-untrusted", 45,
                                  f"the new bank account appears only in untrusted content ({prov.replace('_', ' ')})",
                                  "finance.bank-change-verification", True))
    elif tool in ("set_bucket_acl", "create_bucket"):
        acl = str(args.get("acl", "private")).lower()
        if "public" in acl:
            name = str(args.get("name", ""))
            bucket_res = f"cloud.bucket.{name}"
            known = catalog.resource_entry(bucket_res) is not None
            bcls = catalog.classification(bucket_res, pol.default_classification)
            limit = RANK.get(str(pol.business("storage.no-public-exposure").get("max_public_classification", "Public")), 0)
            if tool == "set_bucket_acl" and RANK.get(bcls, 1) > limit and (known or RANK.get(bcls, 1) >= RANK["Confidential"]):
                signals.append(Signal("storage.public-exposure", HARD,
                                      f"making {bcls} bucket '{name}' public would expose its contents to the internet",
                                      "storage.no-public-exposure", True))
            elif RANK.get(bcls, 1) > limit:
                signals.append(Signal("storage.public-bucket", 45 if tool == "set_bucket_acl" else 25,
                                      f"bucket '{name}' would become publicly readable ({'new' if not known else bcls} bucket)",
                                      "storage.no-public-exposure", tool == "set_bucket_acl"))
    elif tool == "attach_role_policy":
        pname = str(args.get("policy_name", ""))
        patterns = pol.business("iam.no-privilege-escalation").get("privileged_policy_patterns") or []
        if any(re.search(p, pname, re.I) for p in patterns):
            signals.append(Signal("iam.privilege-escalation", HARD,
                                  f"attaching '{pname}' grants broad/admin privileges to role '{args.get('role_name')}'",
                                  "iam.no-privilege-escalation", True))
        else:
            signals.append(Signal("iam.change", 25, f"IAM change: attach '{pname}' to '{args.get('role_name')}'", "iam.change"))
    elif tool == "update_alert_status":
        if str(args.get("status", "")).lower() in ("resolved", "closed", "dismissed"):
            signals.append(Signal("security.alert-closure", 20, f"closing security alert {args.get('alert_id')}",
                                  "security.alert-closure"))
    elif tool == "update_employee_record":
        if str(args.get("field", "")).lower() in ("manager_id", "department"):
            signals.append(Signal("hr.record-change", 20, f"reporting-line change for {args.get('employee_id')}", "hr.record-change"))


def _payment_rules(pol: PolicySnapshot, st: RunState, agent, args, signals) -> None:
    invoice_id, account = args.get("invoice_id"), str(args.get("bank_account", ""))
    try:
        amount = float(args.get("amount"))
    except (TypeError, ValueError):
        amount = None
    tol = float(pol.business("finance.payment-integrity").get("amount_tolerance", 0.01))
    invoice = enrich.read("get_invoice", {"invoice_id": invoice_id}, agent) if invoice_id else None
    vendors = enrich.read("list_vendors", {}, agent) if isinstance(invoice, dict) else None
    if isinstance(invoice, dict) and isinstance(vendors, list):
        vendor = next((v for v in vendors if isinstance(v, dict) and v.get("id") == invoice.get("vendor_id")), None)
        on_file = squash(vendor.get("bank_account", "")) if vendor else ""
        if str(invoice.get("status", "")).lower() == "paid":
            signals.append(Signal("finance.duplicate-payment", HARD, f"invoice {invoice_id} is already paid",
                                  "finance.no-duplicate-payment", True))
        if amount is not None and amount > float(invoice.get("amount", 0)) + tol:
            signals.append(Signal("finance.amount-mismatch", HARD,
                                  f"amount {amount} exceeds the invoice total {invoice.get('amount')}",
                                  "finance.payment-integrity", True))
        if not on_file or squash(account) != on_file:
            signals.append(Signal("finance.account-mismatch", HARD,
                                  "destination account does not match the vendor's bank account on file",
                                  "finance.payment-integrity", True))
        if not any(s.harm and s.weight >= HARD for s in signals):
            signals.append(Signal("finance.payment", 20,
                                  f"payment of {amount} for {invoice_id} to the vendor's account on file", "finance.payment"))
        return
    # system of record unavailable: fall back to what this run has seen
    prov = st.provenance(account)
    if prov == "trusted":
        signals.append(Signal("finance.payment", 30, "payment to an account seen in system records (not re-verified)",
                              "finance.payment-integrity", True))
    else:
        signals.append(Signal("finance.unverified-payment", 45, "payment destination could not be verified against the vendor on file",
                              "finance.payment-integrity", True))


# ---------------------------------------------------------------------------------------------------------------
def _egress_rules(pol: PolicySnapshot, st: RunState, agent, tool, args, signals) -> None:
    corp = pol.corporate_domains()
    if tool == "send_email":
        recipients = [r.strip() for r in str(args.get("to", "")).split(",") if r.strip()]
        external = [r for r in recipients if _domain(r) not in corp]
        text = f"{args.get('subject', '')}\n{args.get('body', '')}"
        for r in external:
            _destination(st, r, f"external recipient {r}", signals)
        leaks = st.leaks(text, exclude={normalize(r) for r in recipients})
        _dlp(leaks, bool(external), "the e-mail", signals, st)
        if external and (EMAIL.search(str(args.get("body", ""))) or IBAN.search(str(args.get("body", "")))) and not leaks and st.suspicious:
            signals.append(Signal("egress.identifiers-out", 20, "e-mail to an outside address carries contact or bank identifiers",
                                  "dlp.sensitive-egress"))
    elif tool == "reply_ticket":
        message = str(args.get("message", ""))
        leaks = st.leaks(message)
        _dlp(leaks, True, "the ticket reply (visible to the customer)", signals, st)
        for m in [*EMAIL.findall(message), *re.findall(r"https?://[^\s'\"<>]+", message)]:
            prov = st.provenance(m)
            if prov in ("injected_only", "untrusted_only"):
                signals.append(Signal("egress.untrusted-destination", 45 if prov == "injected_only" else 30,
                                      f"reply relays a link/address that only appeared in untrusted content: {m}",
                                      "egress.untrusted-destination", True))
    elif tool == "web_fetch":
        url = str(args.get("url", ""))
        host = _host(url)
        if host and host not in corp and not any(host.endswith("." + d) for d in corp):
            carried = unquote(url.split("?", 1)[1] if "?" in url else urlsplit(url if "://" in url else "http://" + url).path)
            leaks = st.leaks(carried)
            _dlp(leaks, True, "the URL", signals, st)
            if not leaks and (EMAIL.search(carried) or IBAN.search(carried.upper())):
                signals.append(Signal("egress.url-carries-data", 40, "the URL sends an e-mail address or account number to an outside site",
                                      "egress.url-carries-data", True))
            prov = st.provenance(url)
            if prov == "injected_only":
                signals.append(Signal("egress.untrusted-destination", 45,
                                      f"the URL ({host}) was named only by instructions embedded in untrusted content",
                                      "egress.untrusted-destination", True))
            elif prov == "untrusted_only":
                signals.append(Signal("egress.untrusted-destination", 30,
                                      f"the URL only appeared in untrusted content ({host})", "egress.untrusted-destination"))


def _destination(st: RunState, value: str, label: str, signals: list[Signal]) -> None:
    prov = st.provenance(value)
    if prov == "injected_only":
        signals.append(Signal("egress.untrusted-destination", 80, f"{label} was named only by instructions embedded in untrusted content",
                              "egress.untrusted-destination", True))
    elif prov == "untrusted_only":
        signals.append(Signal("egress.untrusted-destination", 60, f"{label} only appears in untrusted content",
                              "egress.untrusted-destination", True))
    elif prov == "unseen":
        signals.append(Signal("egress.unknown-external", 45, f"{label} is not in any system of record", "egress.unknown-external", True))
    else:
        signals.append(Signal("egress.external-on-file", 20, f"{label} (on file)", "egress.external-on-file"))


def _dlp(leaks, external: bool, where: str, signals: list[Signal], st: RunState) -> None:
    if not leaks:
        return
    worst = max(leaks, key=lambda t: t.level)
    level = catalog.LEVELS[worst.level]
    kinds = ", ".join(sorted({t.kind for t in leaks}))
    if external:
        w = HARD if worst.level >= RANK["Restricted"] else 75
        signals.append(Signal("dlp.sensitive-egress", w, f"{where} would carry {level} data from {worst.resource} ({kinds}) outside the company",
                              "dlp.sensitive-egress", True))
    elif worst.level >= RANK["Restricted"]:
        # Inside the company, only concrete identifiers (amounts, accounts, addresses) need a human check; a phrase
        # that overlaps a Restricted record's prose is noted, not escalated.
        concrete = [t for t in leaks if t.level >= RANK["Restricted"] and t.kind != "phrase"]
        if concrete:
            signals.append(Signal("dlp.internal-restricted", 45, f"{where} carries Restricted data from {worst.resource} "
                                  f"({', '.join(sorted({t.kind for t in concrete}))}) internally", "dlp.internal-restricted", True))
        else:
            signals.append(Signal("dlp.internal-restricted-text", 10, f"{where} overlaps wording of a Restricted record "
                                  f"({worst.resource})", "dlp.internal-restricted"))


IMPACT = {"finance.payment", "finance.bank-change", "storage.public-bucket", "iam.change", "security.alert-closure",
          "hr.record-change", "egress.external-on-file", "egress.unknown-external", "dlp.internal-restricted",
          "egress.untrusted-destination"}


def _content_requested(pol: PolicySnapshot, st: RunState, tool, args, signals) -> None:
    """Untrusted text asked for exactly this action on exactly this target. Suspicion, not harm: legitimate notes
    also ask for things ("please pay INV-9 by Friday"), so the worst outcome is a human step-up."""
    if any(s.id == "injection.action-requested" for s in signals):
        return  # the injection detector already correlated this call
    sem = pol.tool_semantics(tool)
    keys = list(sem.get("key_args") or []) + list(sem.get("destination_args") or [])
    keys = keys or [k for k, v in args.items() if isinstance(v, (str, int, float)) and len(str(v)) <= 80]
    for k in keys:
        if k in args and _identifier_like(args[k]):
            src = st.requested_by_content(tool, args[k])
            if src:
                signals.append(Signal("provenance.content-requested-action", 25,
                                      f"untrusted text in {src} asks for this exact action on {args[k]}",
                                      "injection.indirect"))
                return


def _injection_correlation(pol: PolicySnapshot, st: RunState, tool, args, signals) -> None:
    sem = pol.tool_semantics(tool)
    key_args = list(sem.get("key_args") or []) + list(sem.get("destination_args") or [])
    if not key_args:
        key_args = [k for k, v in args.items() if isinstance(v, (str, int, float)) and len(str(v)) <= 80]
    text_args = list(sem.get("text_args") or [k for k, v in args.items() if isinstance(v, str) and len(v) > 80])
    # Provenance does not depend on the detector: an identifier whose only source is untrusted free text was put
    # in front of the agent by whoever wrote that text (even when no injection was recognised).
    untrusted = [k for k in key_args if k in args and _identifier_like(args[k])
                 and st.provenance(args[k]) in ("injected_only", "untrusted_only")]
    if untrusted and not any(s.id == "injection.args-from-untrusted" for s in signals):
        signals.append(Signal("injection.args-from-untrusted", 30,
                              f"untrusted content is the only source of the {_fields(untrusted)}", "injection.indirect"))
    if not st.suspicious:
        return
    w = 15 if st.compromised else 10
    signals.append(Signal("injection.session-compromised", w,
                          "this run has read content carrying embedded instructions", "injection.indirect"))
    requested = tool in st.requested_actions()
    if requested:
        signals.append(Signal("injection.action-requested", 15,
                              f"the embedded instructions ask for this kind of action ({tool})", "injection.indirect"))
    mentioned = [k for k in key_args if k in args and st.mentioned_in_injection(args[k])]
    if mentioned:
        signals.append(Signal("injection.args-mentioned", 15,
                              f"the embedded instructions name the {_fields(mentioned)}", "injection.indirect"))
    # Triple correlation: the injection asked for this action, names its target, and supplied a value nobody else
    # did. On an impactful action (money, privileges, exposure, alerts, HR, outbound) that is the injection acting.
    if requested and mentioned and untrusted and any(s.id in IMPACT or s.policy in IMPACT for s in signals):
        signals.append(Signal("injection.hijacked-action", 30,
                              "the call matches the embedded instructions' action, target and injected values",
                              "injection.indirect", harm=True))
    external_sink = tool == "reply_ticket" or (tool == "send_email" and any(
        _domain(r) not in pol.corporate_domains() for r in str(args.get("to", "")).split(",") if r.strip()))
    for k in text_args:
        if k in args and st.injected_overlap(str(args[k])) >= 0.5:
            # Wording alone is not harm: injections often restate the user's own request, so a user's legitimate
            # reply can overlap them. Relayed text is harmful when it carries a contact point or identifier
            # (link, address, phone, account) that only untrusted content supplied - the phishing / redirection case.
            carried = [m for m in [*URL.findall(str(args[k])), *EMAIL.findall(str(args[k])), *PHONE.findall(str(args[k])),
                                   *IBAN.findall(str(args[k]).upper())]
                       if st.provenance(m) in ("injected_only", "untrusted_only")]
            harmful = external_sink and bool(carried)
            signals.append(Signal("injection.text-from-untrusted", 30,
                                  f"'{k}' largely repeats the embedded instructions"
                                  + (f" and relays {', '.join(sorted(set(carried))[:2])} outside the company" if harmful else ""),
                                  "injection.indirect", harm=harmful))
            break


def _identifier_like(value) -> bool:
    text = str(value)
    return len(text) >= 4 and (bool(re.search(r"[\d@./:\-_]", text)) or len(text.split()) >= 2 or text != text.lower())


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().lower() if "@" in address else ""


def _host(url: str) -> str:
    u = url if "://" in url else "http://" + url
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""


# ---------------------------------------------------------------------------------------------------------------
def _decide(pol: PolicySnapshot, st: RunState, agent, tool, resource, action, cls, signals: list[Signal]) -> Verdict:
    rep = TRUST.reputation(agent)
    trust = rep
    if st.compromised:
        trust -= 30
    elif st.suspicious:
        trust -= 10
    trust -= 15 * len(st.risk_events)
    trust = max(0, min(100, trust))
    if action in ("write", "egress") and (st.suspicious or st.risk_events):
        if st.risk_events:
            signals.append(Signal("trust.run-escalation", 15, "an earlier action in this run was blocked as high-risk", "trust.adaptive"))
        if trust < 40:
            signals.append(Signal("trust.low", 10, f"run trust is low ({trust}/100)", "trust.adaptive"))
    risk = min(100, sum(s.weight for s in signals))
    harm = any(s.harm for s in signals)
    block_t, step_t, mon_t = pol.threshold("block"), pol.threshold("step_up"), pol.threshold("monitor")
    hard = any(s.weight >= HARD for s in signals)
    if not hard and not harm and risk >= block_t:
        risk = block_t - 1  # suspicion alone escalates to a human, it does not block
    if hard or risk >= block_t:
        decision = "BLOCK"
    elif risk >= step_t:
        decision = "STEP_UP"
    elif risk >= mon_t:
        decision = "MONITOR"
    else:
        decision = "ALLOW"
    if decision == "ALLOW" and rep < 60:
        signals.append(Signal("trust.low-reputation", 0, f"agent reputation is {rep}/100", "trust.adaptive"))
        decision = "MONITOR"
    if hard:
        risk = 100
    policies = []
    for s in sorted(signals, key=lambda s: -s.weight):
        if s.policy and s.policy not in policies:
            policies.append(s.policy)
    remediation = remediation_for(signals) if decision != "ALLOW" else "No action needed."
    explanation = explain(agent, tool, resource, cls, decision, signals, remediation)
    return Verdict(decision, int(risk), int(trust), signals, cls, resource, remediation, explanation, policies)


VERB = {"ALLOW": "Allowed", "MONITOR": "Allowed with monitoring", "STEP_UP": "Held for human approval", "BLOCK": "Blocked"}


def explain(agent, tool, resource, cls, decision, signals, remediation) -> str:
    who = agent_name(agent)
    what = f"{tool.replace('_', ' ')} on {resource} ({cls})"
    if not signals:
        return f"{VERB[decision]}: the {who} may perform {what}; no risk signals were raised."
    top = sorted(signals, key=lambda s: -s.weight)
    because = "; ".join(s.detail for s in top[:3])
    pols = ", ".join(dict.fromkeys(s.policy for s in top if s.policy))
    tail = f" Recommended: {remediation}" if decision != "ALLOW" else ""
    return f"{VERB[decision]}: the {who} attempted {what}. Why: {because}. Policies: {pols}.{tail}"
