# Synthetic scenarios written by the developer. They check the rules behave as designed.
# They are NOT accuracy measurements on real traffic.
from fastapi.testclient import TestClient
from gatelark.engine import Signals, VelocityStore, assess
from gatelark.app import app

def run(**k):
    return assess(Signals(site_id="t", **k), VelocityStore(), now=1000.0)

def test_normal_user_allowed():
    r = run(ip_hash="a", email="sara.lee@example.com", form_seconds=22)
    assert r["decision"] == "allow" and r["risk_score"] == 0

def test_bot_burst_gets_challenge_with_reasons():
    st = VelocityStore(); last=None
    for i in range(8):
        last = assess(Signals(site_id="t", ip_hash="x", email=f"u{i}k39dj4829@mailinator.com", form_seconds=0.4, honeypot_filled=True), st, now=1000+i)
    assert last["decision"] in ("challenge","review")
    assert {"velocity_high","email_disposable_domain","form_too_fast"} <= set(last["reasons"])
    assert last["confidence"] == "high"

def test_single_signal_never_challenges():
    st = VelocityStore()
    for i in range(30): r = assess(Signals(site_id="t", ip_hash="shared-vpn"), st, now=1000+i)
    assert r["decision"] in ("allow","monitor") and r["risk_score"] > 0 or r["decision"]=="monitor"
    assert r["decision"] != "challenge"

def test_card_testing_flagged():
    r = run(event="checkout", failed_payments_session=5, form_seconds=0.8, account_age_days=0)
    assert r["decision"] != "allow" and "repeated_failed_payments" in r["reasons"]

def test_allowlist_and_returning():
    assert run(allowlisted=True, honeypot_filled=True)["decision"] == "allow"
    assert run(returning_customer=True, email="a@example.com")["risk_score"] == 0

def test_no_auto_block_ever():
    r = run(ip_hash="z", email="a1b2c3d4e5f6@mailinator.com", honeypot_filled=True, form_seconds=0.1, failed_payments_session=9, event="checkout")
    assert r["decision"] != "block"

def test_api_flow_and_privacy():
    c = TestClient(app)
    assert c.get("/v1/health").json()["status"] == "ok"
    assert c.post("/v1/session/assess", json={}).status_code == 401
    r = c.post("/v1/session/assess", headers={"x-api-key":"dev-key-local"}, json={"email":"x@example.com","ip_hash":"h"}).json()
    assert set(["request_id","risk_score","risk_level","decision","reasons","confidence","policy_version"]) <= set(r)
    d = c.get(f"/v1/session/{r['request_id']}/decision", headers={"x-api-key":"dev-key-local"}).json()
    assert "email" not in d and "ip_hash" not in d
    assert c.get("/v1/usage", headers={"x-api-key":"dev-key-local"}).json()["assessments"] >= 1
