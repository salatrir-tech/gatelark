import uuid, hmac, hashlib, os
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, Response
from collections import Counter
import csv, io
from pydantic import BaseModel
from .engine import Signals, VelocityStore, assess, POLICY_VERSION

app = FastAPI(title="Gatelark API (local MVP)", version="0.1.0")
store = VelocityStore()
DECISIONS: dict[str, dict] = {}
USAGE: dict[str, int] = {}
KEYS = {os.environ.get("GATELARK_DEV_KEY", "dev-key-local"): "site_dev"}   # local dev only

class AssessIn(BaseModel):
    event: str = "signup"
    ip_hash: str = ""
    email: str = ""
    form_seconds: float | None = None
    honeypot_filled: bool = False
    failed_payments_session: int = 0
    returning_customer: bool = False
    allowlisted: bool = False
    verified_agent: bool = False
    account_age_days: float | None = None

def auth(key):
    site = KEYS.get(key or "")
    if not site: raise HTTPException(401, "invalid api key")
    return site

@app.get("/v1/health")
def health(): return {"status": "ok", "policy_version": POLICY_VERSION}

@app.post("/v1/session/assess")
def do_assess(body: AssessIn, x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key)
    out = assess(Signals(site_id=site, **body.model_dump()), store)
    rid = "req_" + uuid.uuid4().hex[:12]
    out["request_id"] = rid
    out["recommended_action"] = {"allow":"continue","monitor":"continue_and_log","challenge":"step_up_verification","review":"hold_for_review"}[out["decision"]]
    # store minimal record: no email, no ip
    DECISIONS[rid] = {"site": site, **{k: out[k] for k in ("risk_score","risk_level","decision","reasons")}}
    USAGE[site] = USAGE.get(site, 0) + 1
    return out

@app.get("/v1/session/{rid}/decision")
def get_decision(rid: str, x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key)
    d = DECISIONS.get(rid)
    if not d or d["site"] != site: raise HTTPException(404, "not found")
    return d

@app.get("/v1/usage")
def usage(x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key); return {"site": site, "assessments": USAGE.get(site, 0)}

EVENTS: list[dict] = []

class EventIn(BaseModel):
    request_id: str
    outcome: str   # e.g. "completed", "abandoned", "flagged_false_positive", "confirmed_abuse"

@app.post("/v1/events")
def post_event(body: EventIn, x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key)
    d = DECISIONS.get(body.request_id)
    if not d or d["site"] != site: raise HTTPException(404, "not found")
    if body.outcome not in ("completed","abandoned","flagged_false_positive","confirmed_abuse"):
        raise HTTPException(422, "unknown outcome")
    EVENTS.append({"site": site, "request_id": body.request_id, "outcome": body.outcome})
    return {"ok": True}

@app.get("/v1/analytics")
def analytics(x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key)
    ds = [d for d in DECISIONS.values() if d["site"] == site]
    ev = [e for e in EVENTS if e["site"] == site]
    dec = Counter(d["decision"] for d in ds); lv = Counter(d["risk_level"] for d in ds)
    reasons = Counter(r for d in ds for r in d["reasons"]).most_common(10)
    fp = sum(1 for e in ev if e["outcome"] == "flagged_false_positive")
    flagged = sum(v for k, v in dec.items() if k != "allow")
    return {"assessed": len(ds), "decisions": dict(dec), "levels": dict(lv), "top_reasons": reasons,
            # reported false positives are owner feedback, NOT a measured false positive rate
            "owner_reported_false_positives": fp, "flagged_total": flagged}

@app.get("/v1/export.csv")
def export(x_api_key: str | None = Header(default=None)):
    site = auth(x_api_key)
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(["request_id","risk_score","risk_level","decision","reasons"])
    for rid, d in DECISIONS.items():
        if d["site"] == site: w.writerow([rid, d["risk_score"], d["risk_level"], d["decision"], "|".join(d["reasons"])])
    return Response(buf.getvalue(), media_type="text/csv")

DASH = """<!doctype html><meta charset=utf-8><title>Gatelark</title>
<style>body{font:15px system-ui;max-width:760px;margin:2em auto;padding:0 1em}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 10px}.k{font-size:2em}</style>
<h1>Gatelark dashboard (local)</h1><p>API key <input id=k type=password> <button onclick=go()>Load</button> <a href=# onclick="dl()">Export CSV</a></p><div id=o></div>
<script>
async function go(){const h={'x-api-key':k.value};const r=await fetch('/v1/analytics',{headers:h});if(!r.ok){o.textContent='Invalid key';return}
const a=await r.json();const t=(m)=>'<table>'+Object.entries(m).map(([x,y])=>`<tr><td>${x}</td><td>${y}</td></tr>`).join('')+'</table>';
o.innerHTML=`<p class=k>${a.assessed} assessed</p><h3>Decisions</h3>${t(a.decisions)}<h3>Risk levels</h3>${t(a.levels)}<h3>Top reasons</h3>${t(Object.fromEntries(a.top_reasons))}<p>Owner-reported false positives: ${a.owner_reported_false_positives} of ${a.flagged_total} flagged (feedback count, not a measured rate)</p>`}
async function dl(){const r=await fetch('/v1/export.csv',{headers:{'x-api-key':k.value}});const b=await r.blob();const u=URL.createObjectURL(b);const a=document.createElement('a');a.href=u;a.download='gatelark.csv';a.click()}
</script>"""
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(): return DASH
