"""Rules-based, explainable risk engine v1. Placeholder weights: NOT validated on real traffic."""
import re, time, hashlib
from collections import defaultdict, deque
from dataclasses import dataclass, field

POLICY_VERSION = "v1-draft"
DISPOSABLE = {"mailinator.com","guerrillamail.com","10minutemail.com","tempmail.com","yopmail.com","trashmail.com"}
CAPS = {"velocity":35,"email":25,"timing":20,"checkout":35,"account":10}
LEVELS = [(80,"severe"),(60,"high"),(30,"medium"),(0,"low")]
DECISIONS = {"low":"allow","medium":"monitor","high":"challenge","severe":"review"}

@dataclass
class Signals:
    site_id: str
    event: str = "signup"           # signup | checkout | form | login
    ip_hash: str = ""               # caller sends a salted hash, never raw IP stored
    email: str = ""
    form_seconds: float | None = None
    honeypot_filled: bool = False
    failed_payments_session: int = 0
    returning_customer: bool = False
    allowlisted: bool = False
    verified_agent: bool = False    # only True if caller verified a signed credential
    account_age_days: float | None = None

class VelocityStore:
    def __init__(self): self.d = defaultdict(deque)
    def hit(self, key, now, window):
        q = self.d[key]; q.append(now)
        while q and q[0] < now - window: q.popleft()
        return len(q)

def _email_points(email, seen_local_patterns):
    pts, reasons = 0, []
    if "@" not in email: return 0, []
    local, dom = email.lower().rsplit("@", 1)
    if dom in DISPOSABLE: pts += 15; reasons.append("email_disposable_domain")
    # long random-looking local part: many digits mixed with letters, no vowels pattern
    if len(local) >= 10 and sum(c.isdigit() for c in local) >= 3 and re.search(r"[a-z]", local) and not re.search(r"[._-]", local):
        pts += 10; reasons.append("email_random_pattern")
    return min(pts, CAPS["email"]), reasons

def assess(s: Signals, store: VelocityStore, now: float | None = None, baseline_per_min: float = 5.0):
    now = now if now is not None else time.time()
    pts, reasons, groups = 0, [], set()
    if s.allowlisted:
        return _out(0, ["site_allowlist"], 1, set(), s)
    if s.ip_hash:
        n = store.hit(f"{s.site_id}:{s.event}:{s.ip_hash}", now, 600)
        if n > 3: p = min(CAPS["velocity"], 10 + (n-3)*5); pts += p; reasons.append("velocity_high"); groups.add("velocity")
    n_site = store.hit(f"{s.site_id}:{s.event}:*", now, 60)
    if n_site > baseline_per_min * 4:
        pts += 10; reasons.append("site_surge"); groups.add("velocity")
    p, r = _email_points(s.email, None)
    if p: pts += p; reasons += r; groups.add("email")
    if s.honeypot_filled: pts += 20; reasons.append("honeypot_filled"); groups.add("timing")
    if s.form_seconds is not None and s.form_seconds < 1.5: pts += 15; reasons.append("form_too_fast"); groups.add("timing")
    pts_t = sum(1 for g in ["timing"] if g in groups)
    if s.failed_payments_session >= 3:
        pts += min(CAPS["checkout"], 15 + 5*s.failed_payments_session); reasons.append("repeated_failed_payments"); groups.add("checkout")
    if s.account_age_days is not None and s.account_age_days < 0.01 and s.event=="checkout":
        pts += 5; reasons.append("brand_new_account"); groups.add("account")
    if s.returning_customer: pts -= 20; reasons.append("returning_customer")
    if s.verified_agent: pts -= 10; reasons.append("verified_agent_credential")
    pts = max(0, min(100, pts))
    return _out(pts, reasons, len(groups), groups, s)

def _out(score, reasons, ngroups, groups, s):
    level = next(l for t,l in LEVELS if score >= t)
    decision = DECISIONS[level]
    # guardrails: need 2+ independent signal groups to challenge or above; never auto-block
    if ngroups < 2 and decision in ("challenge","review"):
        decision, level = "monitor", "medium"; reasons = reasons + ["single_signal_cap"]
    conf = "low" if ngroups <= 1 else "medium" if ngroups == 2 else "high"
    return {"risk_score": score, "risk_level": level, "decision": decision, "reasons": reasons,
            "confidence": conf, "policy_version": POLICY_VERSION}
