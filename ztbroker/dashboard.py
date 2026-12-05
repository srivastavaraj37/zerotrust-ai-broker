"""SOC dashboard: live view of broker decisions, signals, trust and audit-chain integrity.

    ztb-dashboard [--log audit/audit.jsonl] [--host 127.0.0.1] [--port 8300]

Read-only: it tails the audit log and the trust ledger; it never talks to the broker, the tools or the admin API.
Stdlib only and fully offline (no CDN), so it runs inside the same no-internet container.
"""

import argparse
import json
import statistics
import threading
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ztbroker import config
from ztbroker.audit import load_key, verify

DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]


class Tail:
    """Incrementally parse the audit log; keep aggregates plus the most recent records."""

    def __init__(self, path: Path, keep: int = 500) -> None:
        self.path = path
        self.offset = 0
        self.recent: deque = deque(maxlen=keep)
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.offset = 0
        self.recent.clear()
        self.total = Counter()
        self.by_agent: dict[str, Counter] = {}
        self.signals = Counter()
        self.policies = Counter()
        self.latency: deque = deque(maxlen=5000)
        self.reloads: list = []
        self.injections = 0
        self.sanitized = 0
        self.runs: set = set()

    def poll(self) -> None:
        with self.lock:
            try:
                size = self.path.stat().st_size
            except OSError:
                return
            if size < self.offset:  # log rotated or truncated: start over (verify() will report it)
                self.reset()
            with self.path.open("rb") as fh:
                fh.seek(self.offset)
                data = fh.read()
            end = data.rfind(b"\n")
            if end < 0:
                return
            self.offset += end + 1
            for line in data[: end + 1].splitlines():
                try:
                    self._add(json.loads(line))
                except ValueError:
                    continue

    def _add(self, r: dict) -> None:
        if r.get("event_type") == "policy_reload" or r.get("tool") == "policy.reload":
            self.reloads.append({"ts": r.get("ts"), "decision": r.get("decision"), "reason": r.get("reason"),
                                 "version": r.get("policy_version")})
            self.reloads = self.reloads[-20:]
            return
        d = r.get("decision")
        if d not in DECISIONS:
            return
        self.total[d] += 1
        self.by_agent.setdefault(r.get("agent") or "?", Counter())[d] += 1
        for s in r.get("signals") or []:
            if s.get("weight", 0) > 0:
                self.signals[s.get("id")] += 1
        for p in r.get("policy_ids") or []:
            self.policies[p] += 1
        if isinstance(r.get("decide_ms"), (int, float)):
            self.latency.append(r["decide_ms"])
        if r.get("injection_findings"):
            self.injections += 1
        if r.get("output_sanitized"):
            self.sanitized += 1
        if r.get("run_id"):
            self.runs.add(r["run_id"])
        self.recent.append({k: r.get(k) for k in (
            "seq", "ts", "run_id", "agent", "tool", "decision", "risk_score", "trust_score", "classification",
            "resource", "explanation", "reason", "remediation", "policy_ids", "signals", "injection_findings",
            "output_sanitized", "args")})

    def summary(self) -> dict:
        with self.lock:
            lat = sorted(self.latency)

            def pct(p):
                return round(lat[min(len(lat) - 1, int(p * len(lat)))], 2) if lat else None

            return {
                "total": dict(self.total), "calls": sum(self.total.values()), "runs": len(self.runs),
                "by_agent": {a: dict(c) for a, c in sorted(self.by_agent.items())},
                "top_signals": self.signals.most_common(10), "top_policies": self.policies.most_common(10),
                "latency": {"p50": pct(0.5), "p99": pct(0.99), "mean": round(statistics.fmean(lat), 2) if lat else None},
                "injections": self.injections, "sanitized": self.sanitized, "reloads": self.reloads[-5:],
            }

    def events(self, after: int, limit: int = 100) -> list:
        with self.lock:
            return [e for e in self.recent if (e.get("seq") or 0) > after][-limit:]


class Integrity:
    """Re-verify the hash chain periodically (cheap: linear, a few ms per thousand records)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.state = {"ok": None, "messages": ["not checked yet"], "checked_at": None}

    def check(self) -> dict:
        if self.path.exists():
            ok, msgs = verify(self.path, load_key())
            self.state = {"ok": ok, "messages": msgs[:5], "checked_at": time.time()}
        return self.state


def trust_state() -> dict:
    try:
        return json.loads((config.STATE_DIR / "trust.json").read_text())
    except (OSError, ValueError):
        return {}


def make_handler(tail: Tail, integrity: Integrity):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path == "/":
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            tail.poll()
            if u.path == "/api/summary":
                data = tail.summary() | {"trust": trust_state(), "integrity": integrity.state,
                                          "log": str(tail.path)}
            elif u.path == "/api/events":
                data = tail.events(int(q.get("after", ["0"])[0] or 0))
            elif u.path == "/api/verify":
                data = integrity.check()
            else:
                return self._send(404, b"not found", "text/plain")
            self._send(200, json.dumps(data, default=str).encode(), "application/json")

    return H


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ztb-dashboard", description=__doc__.split("\n")[0])
    ap.add_argument("--log", type=Path, default=config.AUDIT_LOG)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8300)
    a = ap.parse_args(argv)
    tail, integrity = Tail(a.log), Integrity(a.log)
    tail.poll()
    integrity.check()

    def reverify():
        while True:
            time.sleep(15)
            integrity.check()

    threading.Thread(target=reverify, daemon=True).start()
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(tail, integrity))
    print(f"ZeroTrust SOC dashboard on http://{a.host}:{a.port}/  (log: {a.log})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroTrust AI Broker — SOC</title>
<style>
:root{--surface:#191919;--panel:#202020;--text:#efefef;--text2:#9c9c9c;--grid:#303030;--axis:#474747;
--ring:rgba(255,255,255,.10);--good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--accent:#3b82f6}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--text);font:14px/1.45 system-ui,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:16px;padding:14px 22px;border-bottom:1px solid var(--grid)}
header h1{font-size:17px;margin:0;font-weight:600}header .sub{color:var(--text2);font-size:12px}
#live{margin-left:auto;font-size:12px;color:var(--text2)}
main{padding:18px 22px;display:grid;gap:16px;grid-template-columns:repeat(12,1fr)}
.card{background:var(--panel);border:1px solid var(--ring);border-radius:10px;padding:14px 16px}
.card h2{font-size:12px;font-weight:600;color:var(--text2);margin:0 0 10px;text-transform:uppercase;letter-spacing:.04em}
.tiles{grid-column:1/-1;display:grid;grid-template-columns:repeat(6,1fr);gap:16px}
.tile .v{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}.tile .l{color:var(--text2);font-size:12px}
.span6{grid-column:span 6}.span4{grid-column:span 4}.span8{grid-column:span 8}.span12{grid-column:1/-1}
@media(max-width:1100px){.span6,.span4,.span8{grid-column:1/-1}.tiles{grid-template-columns:repeat(3,1fr)}}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;padding:1px 8px;border-radius:999px;border:1px solid var(--ring)}
.badge i{font-style:normal}
.ALLOW{color:var(--good)}.MONITOR{color:var(--warning)}.STEP_UP{color:var(--serious)}.BLOCK{color:var(--critical)}
.legend{display:flex;gap:14px;font-size:12px;color:var(--text2);margin-bottom:8px}.legend span{display:inline-flex;align-items:center;gap:6px}
.sw{width:10px;height:10px;border-radius:2px;display:inline-block}
.row{display:grid;grid-template-columns:150px 1fr 46px;align-items:center;gap:10px;margin:7px 0}
.row .name{color:var(--text);font-size:13px}.row .n{color:var(--text2);text-align:right;font-variant-numeric:tabular-nums;font-size:12px}
.bar{display:flex;gap:2px;height:14px}.bar div{height:100%;min-width:0}.bar div:first-child{border-radius:4px 0 0 4px}.bar div:last-child{border-radius:0 4px 4px 0}
.bar div:only-child{border-radius:4px}
.track{height:10px;background:var(--grid);border-radius:4px;overflow:hidden}.track div{height:100%;border-radius:4px}
table{width:100%;border-collapse:collapse;font-size:12.5px}th{color:var(--text2);font-weight:600;text-align:left;border-bottom:1px solid var(--axis);padding:6px}
td{padding:6px;border-bottom:1px solid var(--grid);vertical-align:top}tr.ev{cursor:pointer}tr.ev:hover{background:#262626}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}.muted{color:var(--text2)}
.detail{background:#161616;border-left:3px solid var(--axis);padding:10px 12px;white-space:normal}
.sig{display:inline-block;margin:2px 6px 2px 0;padding:1px 6px;border:1px solid var(--ring);border-radius:4px;font-size:11.5px}
#tip{position:fixed;pointer-events:none;background:#0b0b0b;border:1px solid var(--ring);border-radius:6px;padding:6px 9px;font-size:12px;display:none;z-index:9}
.ok{color:var(--good)}.bad{color:var(--critical)}
select{background:var(--panel);color:var(--text);border:1px solid var(--axis);border-radius:6px;padding:3px 6px}
</style></head><body>
<header><div><h1>ZeroTrust AI Broker — Security Operations</h1><div class="sub">Every tool call: identity → intent → data flow → policy → graded decision → tamper-evident record</div></div>
<div id="live">connecting…</div></header>
<main>
<section class="tiles">
 <div class="card tile"><div class="l">Tool calls</div><div class="v" id="t-calls">–</div><div class="l" id="t-runs"></div></div>
 <div class="card tile"><div class="l"><span class="BLOCK">⛔</span> Blocked</div><div class="v" id="t-block">–</div><div class="l" id="t-blockpct"></div></div>
 <div class="card tile"><div class="l"><span class="STEP_UP">⚠</span> Step-up</div><div class="v" id="t-step">–</div><div class="l">human approval requested</div></div>
 <div class="card tile"><div class="l">Injections neutralised</div><div class="v" id="t-inj">–</div><div class="l" id="t-san"></div></div>
 <div class="card tile"><div class="l">Decision latency p50 / p99</div><div class="v" id="t-lat">–</div><div class="l">ms, broker overhead</div></div>
 <div class="card tile"><div class="l">Audit chain</div><div class="v" id="t-chain">–</div><div class="l" id="t-chainmsg"></div></div>
</section>
<section class="card span8"><h2>Decisions by agent</h2>
 <div class="legend"><span><i class="sw" style="background:var(--good)"></i>✓ Allow</span><span><i class="sw" style="background:var(--warning)"></i>◉ Monitor</span>
 <span><i class="sw" style="background:var(--serious)"></i>⚠ Step-up</span><span><i class="sw" style="background:var(--critical)"></i>⛔ Block</span></div>
 <div id="agents"></div></section>
<section class="card span4"><h2>Adaptive trust (agent reputation)</h2><div id="trust" class="muted">no incidents recorded — all agents at 100</div></section>
<section class="card span6"><h2>Top risk signals</h2><div id="signals"></div></section>
<section class="card span6"><h2>Policies applied · policy reloads</h2><div id="policies"></div><div id="reloads" class="muted" style="margin-top:10px"></div></section>
<section class="card span12"><h2>Live decision stream <span class="muted" style="text-transform:none;font-weight:400">— click a row for the full explanation</span>
 &nbsp;<select id="filt"><option value="">all decisions</option><option>BLOCK</option><option>STEP_UP</option><option>MONITOR</option><option>ALLOW</option></select></h2>
 <table><thead><tr><th>seq</th><th>time</th><th>agent</th><th>tool</th><th>decision</th><th>risk</th><th>trust</th><th>why</th></tr></thead><tbody id="ev"></tbody></table></section>
</main><div id="tip"></div>
<script>
const ICON={ALLOW:"✓",MONITOR:"◉",STEP_UP:"⚠",BLOCK:"⛔"},COL={ALLOW:"var(--good)",MONITOR:"var(--warning)",STEP_UP:"var(--serious)",BLOCK:"var(--critical)"};
const D=["ALLOW","MONITOR","STEP_UP","BLOCK"];let last=0,events=[],open=new Set();
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const badge=d=>`<span class="badge ${d}"><i>${ICON[d]}</i>${d.replace("_","-")}</span>`;
const tip=document.getElementById("tip");
document.addEventListener("mousemove",e=>{const t=e.target.closest("[data-tip]");if(!t){tip.style.display="none";return}
 tip.innerHTML=t.dataset.tip;tip.style.display="block";tip.style.left=(e.clientX+14)+"px";tip.style.top=(e.clientY+12)+"px"});
function agents(by){const rows=Object.entries(by);if(!rows.length)return'<div class="muted">waiting for traffic…</div>';
 const max=Math.max(...rows.map(([,c])=>D.reduce((s,d)=>s+(c[d]||0),0)));
 return rows.map(([a,c])=>{const tot=D.reduce((s,d)=>s+(c[d]||0),0);
  const segs=D.filter(d=>c[d]).map(d=>`<div style="width:${100*c[d]/max}%;background:${COL[d]}" data-tip="<b>${esc(a)}</b><br>${ICON[d]} ${d}: ${c[d]} (${(100*c[d]/tot).toFixed(1)}%)"></div>`).join("");
  return`<div class="row"><div class="name">${esc(a)}</div><div class="bar">${segs}</div><div class="n">${tot}</div></div>`}).join("")}
function bars(list,color){if(!list.length)return'<div class="muted">none yet</div>';const max=list[0][1];
 return list.map(([k,v])=>`<div class="row" style="grid-template-columns:230px 1fr 52px"><div class="name mono" title="${esc(k)}">${esc(k)}</div><div class="track" data-tip="${esc(k)}: ${v}"><div style="width:${100*v/max}%;background:${color}"></div></div><div class="n">${v}</div></div>`).join("")}
async function refresh(){try{
 const s=await (await fetch("/api/summary")).json(),T=s.total||{};
 document.getElementById("t-calls").textContent=s.calls;document.getElementById("t-runs").textContent=s.runs+" runs";
 document.getElementById("t-block").textContent=T.BLOCK||0;document.getElementById("t-blockpct").textContent=s.calls?((100*(T.BLOCK||0)/s.calls).toFixed(1)+"% of calls"):"";
 document.getElementById("t-step").textContent=T.STEP_UP||0;
 document.getElementById("t-inj").textContent=s.injections;document.getElementById("t-san").textContent=s.sanitized+" outputs sanitised";
 document.getElementById("t-lat").textContent=s.latency.p50==null?"–":`${s.latency.p50} / ${s.latency.p99}`;
 const ig=s.integrity||{};const ch=document.getElementById("t-chain");
 ch.innerHTML=ig.ok==null?"–":ig.ok?'<span class="ok">✓ intact</span>':'<span class="bad">✗ TAMPERED</span>';
 document.getElementById("t-chainmsg").textContent=(ig.messages||[])[0]||"";
 document.getElementById("agents").innerHTML=agents(s.by_agent);
 document.getElementById("signals").innerHTML=bars(s.top_signals,"var(--accent)");
 document.getElementById("policies").innerHTML=bars(s.top_policies,"var(--accent)");
 document.getElementById("reloads").innerHTML=(s.reloads||[]).map(r=>`${badge(r.decision)} <span class="mono">${esc(r.version||"")}</span> ${esc(r.reason)}`).join("<br>")||"no policy reloads since start";
 const tr=Object.entries(s.trust||{});
 if(tr.length)document.getElementById("trust").innerHTML=tr.map(([a,v])=>{const r=v.reputation,c=r>=80?"var(--good)":r>=60?"var(--warning)":"var(--serious)";
  const ev=(v.events||[]).slice(-3).map(e=>esc(e.why)).join("<br>");
  return`<div class="row" style="grid-template-columns:110px 1fr 40px"><div class="name">${esc(a)}</div><div class="track" data-tip="<b>${esc(a)}</b> reputation ${r}/100<br>${ev}"><div style="width:${r}%;background:${c}"></div></div><div class="n">${r}</div></div>`}).join("");
 const ne=await (await fetch("/api/events?after="+last)).json();
 if(ne.length){events=events.concat(ne).slice(-300);last=ne[ne.length-1].seq||last}
 render();document.getElementById("live").textContent="● live · "+new Date().toLocaleTimeString()+" · "+s.log;
}catch(e){document.getElementById("live").textContent="○ disconnected"}}
function render(){const f=document.getElementById("filt").value;
 document.getElementById("ev").innerHTML=events.filter(e=>!f||e.decision===f).slice(-120).reverse().map(e=>{
  const row=`<tr class="ev" onclick="tog(${e.seq})"><td class="mono">${e.seq}</td><td class="mono muted">${esc((e.ts||"").slice(11,19))}</td><td>${esc(e.agent)}</td><td class="mono">${esc(e.tool)}</td><td>${badge(e.decision)}</td><td>${e.risk_score??""}</td><td>${e.trust_score??""}</td><td>${esc((e.explanation||e.reason||"").slice(0,150))}</td></tr>`;
  if(!open.has(e.seq))return row;
  const sig=(e.signals||[]).filter(x=>x.weight>0).map(x=>`<span class="sig">${esc(x.id)} +${x.weight}${x.harm?" · harm":""}<br><span class="muted">${esc(x.detail)}</span></span>`).join("");
  return row+`<tr><td colspan="8"><div class="detail"><b>${esc(e.explanation||e.reason)}</b><br>
   <span class="muted">resource</span> ${esc(e.resource)} (${esc(e.classification)}) · <span class="muted">policies</span> ${esc((e.policy_ids||[]).join(", "))}
   · <span class="muted">run</span> <span class="mono">${esc(e.run_id)}</span><br>${sig}
   ${e.remediation?`<div style="margin-top:6px"><span class="muted">remediation:</span> ${esc(e.remediation)}</div>`:""}
   ${(e.injection_findings||[]).length?`<div style="margin-top:6px" class="STEP_UP">embedded instructions found in ${esc(e.injection_findings.map(f=>f.path+" ("+f.level+")").join(", "))}${e.output_sanitized?" — removed before the agent saw them":""}</div>`:""}
   <div class="mono muted" style="margin-top:6px">${esc(JSON.stringify(e.args))}</div></div></td></tr>`}).join("")}
function tog(s){open.has(s)?open.delete(s):open.add(s);render()}
document.getElementById("filt").onchange=render;refresh();setInterval(refresh,2000);
</script></body></html>"""

if __name__ == "__main__":
    raise SystemExit(main())
