#!/usr/bin/env python3
"""Quick targeted test for all service features."""
import requests
import time
import tempfile
import os

BASE = "http://localhost:8000"
TS = int(time.time())

def ok(label, cond, detail=""):
    status = "✅" if cond else "❌"
    print(f"{status} {label}{': ' + str(detail) if detail else ''}")

print(f"\n=== ZT-SDX Service Test (ts={TS}) ===\n")

# ── 1. Register admin ─────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/auth/register", json={
    "email": f"qt_admin_{TS}@test.com",
    "password": "Admin123x",
    "role": "SUPER_ADMIN",
    "department": "security"
})
ok("Register admin", r.status_code == 200, r.json().get("id", r.json().get("detail","")))

# ── 2. Login admin ────────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/login", json={
    "email": f"qt_admin_{TS}@test.com",
    "password": "Admin123x"
})
ok("Login admin", "access_token" in r.json(), r.json().get("detail",""))
TOKEN = r.json().get("access_token", "")
HDR = {"Authorization": f"Bearer {TOKEN}"}
ok("Risk score in login", "risk_score" in r.json(), r.json().get("risk_score","missing"))
ok("Risk level in login", "risk_level" in r.json(), r.json().get("risk_level","missing"))

# ── 3. Seed policies ──────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/policy/seed")
ok("Seed policies", r.status_code == 200, r.json())

# ── 4. Create org ─────────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/orgs", json={
    "name": "QuickTest Corp",
    "domain": f"qt-{TS}.com",
    "country": "IN"
}, headers=HDR)
ok("Create org", "id" in r.json(), r.json().get("detail",""))
ORG_ID = r.json().get("id", "")

# ── 5. Duplicate org domain → 409 ─────────────────────────────────────────────
r = requests.post(f"{BASE}/orgs", json={
    "name": "Dup Corp",
    "domain": f"qt-{TS}.com",
    "country": "IN"
}, headers=HDR)
ok("Duplicate domain → 409", r.status_code == 409, f"HTTP {r.status_code}: {r.json().get('detail','')}")

# ── 6. List orgs ──────────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/orgs", headers=HDR)
ok("List orgs", isinstance(r.json(), list), f"count={len(r.json())}")

# ── 7. Departments auto-created ───────────────────────────────────────────────
r = requests.get(f"{BASE}/orgs/{ORG_ID}/departments", headers=HDR)
ok("Departments (6 default)", len(r.json()) == 6, f"count={len(r.json())}")

# ── 8. Provision employee ─────────────────────────────────────────────────────
r = requests.post(f"{BASE}/provision", json={
    "org_id": ORG_ID,
    "email": f"qt_emp_{TS}@test.com",
    "role_name": "EMPLOYEE",
    "department_name": "Engineering"
}, headers=HDR)
ok("Provision employee", "activation_code" in r.json(), r.json().get("detail",""))
CODE = r.json().get("activation_code", "")

# ── 9. Activate account ───────────────────────────────────────────────────────
r = requests.post(f"{BASE}/activate", json={
    "activation_code": CODE,
    "password": "Emp123x"
})
ok("Activate account", "activated" in r.json().get("message",""), r.json())

# ── 10. Employee login ────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/login", json={
    "email": f"qt_emp_{TS}@test.com",
    "password": "Emp123x"
})
ok("Employee login", "access_token" in r.json(), r.json().get("detail",""))
EMP_TOKEN = r.json().get("access_token", "")
EMP_HDR = {"Authorization": f"Bearer {EMP_TOKEN}"}

# ── 11. /me endpoint ──────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/me", headers=EMP_HDR)
ok("/me returns user", r.json().get("role") == "EMPLOYEE", r.json().get("role",""))
ok("/me has org_id", r.json().get("org_id") == ORG_ID, r.json().get("org_id",""))

# ── 12. Upload .txt (FIX: was blocked) ───────────────────────────────────────
with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
    f.write(b"Hello from ZT-SDX security test")
    tmp_txt = f.name
with open(tmp_txt, "rb") as f:
    r = requests.post(
        f"{BASE}/upload",
        params={"sensitivity": "INTERNAL"},
        files={"file": ("report.txt", f, "text/plain")},
        headers=EMP_HDR
    )
ok("Upload .txt file", "file" in r.json(), r.json().get("detail",""))
FILE_ID = r.json().get("file", {}).get("id", "")
os.unlink(tmp_txt)

# ── 13. Upload .pdf ───────────────────────────────────────────────────────────
with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
    f.write(b"%PDF-1.4 test content for ZT-SDX")
    tmp_pdf = f.name
with open(tmp_pdf, "rb") as f:
    r = requests.post(
        f"{BASE}/upload",
        params={"sensitivity": "INTERNAL"},
        files={"file": ("document.pdf", f, "application/pdf")},
        headers=EMP_HDR
    )
ok("Upload .pdf file", "file" in r.json(), r.json().get("detail",""))
PDF_ID = r.json().get("file", {}).get("id", "")
ok("File starts QUARANTINED", r.json().get("file",{}).get("status") == "QUARANTINED", "")
os.unlink(tmp_pdf)

# ── 14. RBAC: employee can't upload CONFIDENTIAL ──────────────────────────────
with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
    f.write(b"confidential content")
    tmp_conf = f.name
with open(tmp_conf, "rb") as f:
    r = requests.post(
        f"{BASE}/upload",
        params={"sensitivity": "CONFIDENTIAL"},
        files={"file": ("secret.pdf", f, "application/pdf")},
        headers=EMP_HDR
    )
ok("RBAC: EMPLOYEE blocked from CONFIDENTIAL", r.status_code == 403, f"HTTP {r.status_code}")
os.unlink(tmp_conf)

# ── 15. Wait for DLP scan ─────────────────────────────────────────────────────
print("  Waiting 7s for DLP scan...")
time.sleep(7)

# ── 16. File status after scan ────────────────────────────────────────────────
if FILE_ID:
    r = requests.get(f"{BASE}/files/{FILE_ID}", headers=EMP_HDR)
    ok("File ACTIVE after scan", r.json().get("status") == "ACTIVE", r.json().get("status",""))

# ── 17. Download file ─────────────────────────────────────────────────────────
if FILE_ID:
    r = requests.get(f"{BASE}/files/{FILE_ID}/download", headers=EMP_HDR)
    ok("Download file (decrypted)", r.status_code == 200, f"HTTP {r.status_code}, {len(r.content)} bytes")

# ── 18. Create share (FIX: was 500) ──────────────────────────────────────────
SHARE_TOKEN = ""
if FILE_ID:
    r = requests.post(f"{BASE}/shares", json={
        "file_id": FILE_ID,
        "recipient_email": "vendor@ext.com",
        "expiry_hours": 1,
        "max_downloads": 2,
        "watermark": True
    }, headers=EMP_HDR)
    ok("Create share", "share_token" in r.json(), r.json().get("detail",""))
    SHARE_TOKEN = r.json().get("share_token", "")

# ── 19. Share download (no auth) ──────────────────────────────────────────────
if SHARE_TOKEN:
    r = requests.get(f"{BASE}/shares/{SHARE_TOKEN}")
    ok("Share download (no auth)", r.status_code == 200, f"HTTP {r.status_code}, {len(r.content)} bytes")

# ── 20. No trailing slash redirect (FIX) ─────────────────────────────────────
r = requests.get(f"{BASE}/shares/", headers=HDR, allow_redirects=False)
ok("No 307 redirect on /shares/", r.status_code != 307, f"HTTP {r.status_code}")

# ── 21. List files ────────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/files", headers=EMP_HDR)
ok("List files", "files" in r.json(), f"count={len(r.json().get('files',[]))}")

# ── 22. List users (admin) ────────────────────────────────────────────────────
r = requests.get(f"{BASE}/users", headers=HDR)
ok("List users (admin)", isinstance(r.json(), list), f"count={len(r.json())}")

# ── 23. List shares (admin) ───────────────────────────────────────────────────
r = requests.get(f"{BASE}/shares", headers=HDR)
ok("List shares (admin)", "shares" in r.json(), f"count={len(r.json().get('shares',[]))}")

# ── 24. Risk profiles ─────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/risk/users", headers=HDR)
ok("Risk profiles", "profiles" in r.json(), f"count={len(r.json().get('profiles',[]))}")

# ── 25. User risk profile ─────────────────────────────────────────────────────
emp_id = requests.get(f"{BASE}/me", headers=EMP_HDR).json().get("id","")
if emp_id:
    r = requests.get(f"{BASE}/risk/user/{emp_id}", headers=HDR)
    ok("User risk profile", "risk_score" in r.json(), r.json().get("risk_score",""))

# ── 26. Audit events ──────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/audit/events", headers=HDR)
ok("Audit events", isinstance(r.json(), list), f"count={len(r.json())}")

# ── 27. Audit chain verify ────────────────────────────────────────────────────
r = requests.get(f"{BASE}/audit/verify", headers=HDR)
ok("Audit chain valid", r.json().get("valid") == True, r.json().get("total_logs",""))

# ── 28. Alerts ────────────────────────────────────────────────────────────────
r = requests.get(f"{BASE}/alerts", headers=HDR)
ok("Alerts endpoint", isinstance(r.json(), list), f"count={len(r.json())}")

# ── 29. Token refresh ─────────────────────────────────────────────────────────
r = requests.post(f"{BASE}/login", json={
    "email": f"qt_admin_{TS}@test.com",
    "password": "Admin123x"
})
REFRESH = r.json().get("refresh_token","")
r = requests.post(f"{BASE}/refresh", json={"refresh_token": REFRESH})
ok("Token refresh", "access_token" in r.json(), r.json().get("detail",""))

# ── 30. Logout + token revocation ────────────────────────────────────────────
r = requests.post(f"{BASE}/logout", headers=EMP_HDR)
ok("Logout", r.json().get("message","").startswith("Logged out"), r.json())
r = requests.get(f"{BASE}/me", headers=EMP_HDR)
ok("Token revoked after logout", r.status_code == 401, f"HTTP {r.status_code}")

# ── 31. RBAC: employee can't access audit ────────────────────────────────────
r = requests.post(f"{BASE}/login", json={
    "email": f"qt_emp_{TS}@test.com",
    "password": "Emp123x"
})
ok("Re-login employee for RBAC test", "access_token" in r.json(), r.json().get("detail",""))
fresh_emp_hdr = {"Authorization": f"Bearer {r.json().get('access_token','')}"}
r = requests.get(f"{BASE}/audit/events", headers=fresh_emp_hdr)
ok("RBAC: EMPLOYEE denied audit", r.status_code == 403, f"HTTP {r.status_code}: {r.json().get('detail','')}")

# ── 32. IDS service ───────────────────────────────────────────────────────────
r = requests.post("http://localhost:8007/ids/inspect", json={
    "source_ip": "1.2.3.4",
    "method": "GET",
    "path": "/"
})
ok("IDS inspect", r.json().get("decision") in ["ALLOW","LOG","ALERT","BLOCK"], r.json().get("decision",""))

print("\n=== DONE ===\n")
