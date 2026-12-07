from fastapi.testclient import TestClient
from gatelark.app import app
H={"x-api-key":"dev-key-local"}
def test_events_analytics_export():
    c=TestClient(app)
    r=c.post("/v1/session/assess",headers=H,json={"honeypot_filled":True,"form_seconds":0.2,"email":"a1b2c3d4e5@mailinator.com","ip_hash":"q"}).json()
    assert c.post("/v1/events",headers=H,json={"request_id":r["request_id"],"outcome":"flagged_false_positive"}).json()["ok"]
    assert c.post("/v1/events",headers=H,json={"request_id":"nope","outcome":"completed"}).status_code==404
    a=c.get("/v1/analytics",headers=H).json()
    assert a["assessed"]>=1 and a["owner_reported_false_positives"]==1
    assert "request_id" in c.get("/v1/export.csv",headers=H).text
    assert "Gatelark" in c.get("/dashboard").text
    assert c.get("/v1/analytics").status_code==401
