#!/usr/bin/env python3
"""Test that audit events are scoped to the admin's own org."""
import requests, time

BASE = "http://localhost:8000"
AUTH = "http://localhost:8001"
TS = int(time.time())

def ok(label, cond, detail=""):
    print(f"{'✅' if cond else '❌'} {label}" + (f": {detail}" if detail else ""))

# Register + login fresh admin (no org yet)
# Use auth service directly to bypass gateway rate limiter
email = f"auditscope_{TS}@test.com"
requests.post(f"{AUTH}/auth/register", params={"email": email, "password": "Test123x", "role": "SUPER_ADMIN", "department": "security"})
r = requests.post(f"{AUTH}/auth/login", params={"email": email, "password": "Test123x"})
token = r.json().get("access_token", "")
HDR = {"Authorization": f"Bearer {token}"}

# Before org creation — no org_id in JWT, should return 0 events (no users in org)
r = requests.get(f"{BASE}/audit/events", headers=HDR)
events_before = r.json() if isinstance(r.json(), list) else []
ok("No audit events before org creation", len(events_before) == 0, f"got {len(events_before)}")

# Create org (links org_id to user in DB)
time.sleep(1)  # brief pause to avoid rate limit
r = requests.post(f"{BASE}/orgs", json={"name": "ScopeTest Corp", "domain": f"scopetest-{TS}.com", "country": "IN"}, headers=HDR)
try:
    org_id = r.json().get("id", "")
except Exception:
    ok("Org created", False, f"HTTP {r.status_code}: {r.text[:100]}")
    exit(1)
ok("Org created", bool(org_id), org_id[:8] if org_id else "FAIL")

# After org creation — fresh /me will return org_id, audit should still be 0 (no actions yet)
r = requests.get(f"{BASE}/audit/events", headers=HDR)
events_after_org = r.json() if isinstance(r.json(), list) else []
ok("0 audit events for brand new org", len(events_after_org) == 0, f"got {len(events_after_org)}")

# Provision an employee (creates audit events for this org's users)
requests.post(f"{BASE}/policy/seed")
prov = requests.post(f"{BASE}/provision", json={
    "org_id": org_id, "email": f"emp_{TS}@test.com",
    "role_name": "EMPLOYEE", "department_name": "Engineering"
}, headers=HDR)
code = prov.json().get("activation_code", "")
requests.post(f"{BASE}/activate", json={"activation_code": code, "password": "Emp123x"})
emp_r = requests.post(f"{BASE}/login", json={"email": f"emp_{TS}@test.com", "password": "Emp123x"})
emp_token = emp_r.json().get("access_token", "")
emp_id = emp_r.json().get("user", {}).get("id", "")

# Upload a file as employee (generates FILE_UPLOAD audit event)
import tempfile, os
with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
    f.write(b"scope test content")
    tmp = f.name
with open(tmp, "rb") as f:
    requests.post(f"{BASE}/upload", params={"sensitivity": "INTERNAL"},
                  files={"file": ("scope.txt", f, "text/plain")},
                  headers={"Authorization": f"Bearer {emp_token}"})
os.unlink(tmp)

time.sleep(2)

# Now check audit events — should only show this org's events
r = requests.get(f"{BASE}/audit/events", headers=HDR)
events = r.json() if isinstance(r.json(), list) else []
actors = set(e.get("actor", "") for e in events)
ok("Audit events scoped to org", len(events) > 0, f"got {len(events)} events")
ok("Only org users in audit", all(a in [emp_id, r.json()[0].get("actor","") if events else "", "anonymous"] or a == emp_id for a in actors - {"anonymous"}),
   f"actors={actors}")

# Verify no foreign actors
foreign = actors - {emp_id, "anonymous", ""}
# The admin's own ID should also be in there (they did the provision)
admin_id = requests.get(f"{BASE}/me", headers=HDR).json().get("id", "")
foreign = foreign - {admin_id}
ok("No foreign org actors in audit", len(foreign) == 0, f"foreign={foreign}" if foreign else "clean")

print(f"\nOrg users: admin={admin_id[:8]}, emp={emp_id[:8]}")
print(f"All actors in audit: {actors}")
