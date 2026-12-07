import json, urllib.request
class Gatelark:
    def __init__(self, api_key, base_url="http://127.0.0.1:8000", timeout=3):
        self.k, self.u, self.t = api_key, base_url.rstrip("/"), timeout
    def assess(self, **signals):
        req = urllib.request.Request(self.u + "/v1/session/assess", json.dumps(signals).encode(),
                                     {"x-api-key": self.k, "content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.t) as r: return json.load(r)
        except Exception:
            return {"decision": "allow", "reasons": ["gatelark_unreachable"], "risk_score": 0}  # fail open
