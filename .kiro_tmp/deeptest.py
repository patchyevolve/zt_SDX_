#!/usr/bin/env python3
"""
ZT-SDX Deep Integration Test Suite
Tests every service, every workflow, every edge case end-to-end.
"""
import requests
import time
import tempfile
import os
import json

BASE = "http://localhost:8000"
RISK_DIRECT = "http://localhost:8005"
IDS_DIRECT = "http://localhost:8007"
AUDIT_DIRECT = "http://localhost:8004"
ALERT_DIRECT = "http://localhost:8006"
POLICY_DIRECT = "http://localhost:8002"
TS = int(time.time())

PASS = 0
FAIL = 0
SECTIONS = []

def section(name):
    SECTIONS.append(name)
    print(f"\n{'='*60}")
    print(f"  {name}")
    print(f"{'='*60}")

def ok(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {label}" + (f": {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"  ❌ {label}" + (f": {detail}" if detail else ""))

def info(msg):
    print(f"  ℹ  {msg}")

# ─── State ────────────────────────────────────────────────────────────────────
state = {}

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: SERVICE HEALTH
# ═══════════════════════════════════════════════════════════════════════════════
section("1. SERVICE HEALTH CHECKS")

services = [
    ("gateway",  "http://localhost:8000/"),
    ("auth",     "http://localhost:8001/"),
    ("policy",   "http://localhost:8002/"),
    ("file",     "http://localhost:8003/"),
    ("audit",    "http://localhost:8004/"),
    ("risk",     "http://localhost:8005/"),
    ("alert",    "http://localhost:8006/"),
    ("ids",      "http://localhost:8007/"),
    ("frontend", "http://localhost:5173/"),
]
for name, url in services:
    try:
        r = requests.get(url, timeout=3)
        ok(f"{name} healthy", r.status_code == 200, f"HTTP {r.status_code}")
    except Exception as e:
        ok(f"{name} healthy", False, str(e))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: AUTH — REGISTRATION & LOGIN
# ═══════════════════════════════════════════════════════════════════════════════
section("2. AUTH SERVICE — REGISTRATION & LOGIN")

# Register SUPER_ADMIN
r = requests.post(f"{BASE}/auth/register", json={
    "email": f"deep_admin_{TS}@corp.com",
    "password": "DeepTest99x",
    "role": "SUPER_ADMIN",
    "department": "security"
})
ok("Register SUPER_ADMIN", r.status_code == 200, r.json().get("id", r.json().get("detail","")))
state["admin_id"] = r.json().get("id", "")

# Duplicate email rejected
r2 = requests.post(f"{BASE}/auth/register", json={
    "email": f"deep_admin_{TS}@corp.com",
    "password": "DeepTest99x",
    "role": "SUPER_ADMIN",
    "department": "security"
})
ok("Duplicate email → 400", r2.status_code == 400, r2.json().get("detail",""))

# Login
r = requests.post(f"{BASE}/login", json={
    "email": f"deep_admin_{TS}@corp.com",
    "password": "DeepTest99x"
})
ok("Admin login", "access_token" in r.json(), r.json().get("detail",""))
ok("Login returns risk_score", "risk_score" in r.json(), r.json().get("risk_score","missing"))
ok("Login returns risk_level", "risk_level" in r.json(), r.json().get("risk_level","missing"))
ok("Login returns user object", "user" in r.json(), "")
ok("Login returns org_id field", "org_id" in r.json().get("user",{}), "")
ok("Login returns device_trusted", "device_trusted" in r.json().get("user",{}), "")
state["admin_token"] = r.json().get("access_token","")
state["admin_refresh"] = r.json().get("refresh_token","")
ADMIN_HDR = {"Authorization": f"Bearer {state['admin_token']}"}

# Wrong password
r = requests.post(f"{BASE}/login", json={"email": f"deep_admin_{TS}@corp.com", "password": "wrongpass"})
ok("Wrong password → 401", r.status_code == 401, r.json().get("detail",""))
ok("Remaining attempts in error", "attempt" in r.json().get("detail","").lower(), r.json().get("detail",""))

# /me endpoint
r = requests.get(f"{BASE}/me", headers=ADMIN_HDR)
ok("/me returns id", "id" in r.json(), "")
ok("/me returns role", r.json().get("role") == "SUPER_ADMIN", r.json().get("role",""))
ok("/me returns clearance_level", "clearance_level" in r.json(), r.json().get("clearance_level",""))
ok("/me returns status ACTIVE", r.json().get("status") == "ACTIVE", r.json().get("status",""))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: ORGANIZATION & HIERARCHY
# ═══════════════════════════════════════════════════════════════════════════════
section("3. ORGANIZATION & HIERARCHY")

# Seed policies first
r = requests.post(f"{BASE}/policy/seed")
ok("Seed policies", r.status_code == 200, f"created={len(r.json().get('created',[]))}")

# Create org
r = requests.post(f"{BASE}/orgs", json={
    "name": "DeepTest Corp",
    "domain": f"deeptest-{TS}.com",
    "country": "IN"
}, headers=ADMIN_HDR)
ok("Create org", "id" in r.json(), r.json().get("detail",""))
ok("Org has message", "message" in r.json(), r.json().get("message",""))
state["org_id"] = r.json().get("id","")
info(f"Org ID: {state['org_id'][:8]}...")

# Re-login to get fresh token with org_id embedded
r = requests.post(f"{BASE}/login", json={
    "email": f"deep_admin_{TS}@corp.com",
    "password": "DeepTest99x"
})
ok("Re-login after org creation", "access_token" in r.json(), r.json().get("detail",""))
state["admin_token"] = r.json().get("access_token", state["admin_token"])
state["admin_refresh"] = r.json().get("refresh_token", state["admin_refresh"])
ADMIN_HDR = {"Authorization": f"Bearer {state['admin_token']}"}

# Duplicate domain → 409
r = requests.post(f"{BASE}/orgs", json={
    "name": "Dup Corp",
    "domain": f"deeptest-{TS}.com",
    "country": "IN"
}, headers=ADMIN_HDR)
ok("Duplicate domain → 409", r.status_code == 409, r.json().get("detail",""))

# List orgs — only see own org
r = requests.get(f"{BASE}/orgs", headers=ADMIN_HDR)
ok("List orgs returns only own org", len(r.json()) == 1, f"count={len(r.json())}")
ok("Own org in list", r.json()[0].get("id") == state["org_id"] if r.json() else False, "")

# Departments auto-created
r = requests.get(f"{BASE}/orgs/{state['org_id']}/departments", headers=ADMIN_HDR)
ok("6 default departments created", len(r.json()) == 6, f"count={len(r.json())}")
dept_names = [d["name"] for d in r.json()]
ok("Engineering dept exists", "Engineering" in dept_names, str(dept_names))
ok("Security dept exists", "Security" in dept_names, "")
state["departments"] = r.json()

# Add custom department
r = requests.post(f"{BASE}/orgs/{state['org_id']}/departments", json={"name": "DataScience"}, headers=ADMIN_HDR)
ok("Add custom department", "id" in r.json(), r.json().get("detail",""))

# Get org details
r = requests.get(f"{BASE}/orgs/{state['org_id']}", headers=ADMIN_HDR)
ok("Get org details", r.json().get("id") == state["org_id"], r.json().get("name",""))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4: PROVISIONING & ACTIVATION FLOW
# ═══════════════════════════════════════════════════════════════════════════════
section("4. PROVISIONING & ACTIVATION FLOW")

roles_to_test = [
    ("EMPLOYEE",       "Engineering"),
    ("MANAGER",        "Engineering"),
    ("DEPT_HEAD",      "Finance"),
    ("SECURITY_ADMIN", "Security"),
    ("AUDITOR",        "Legal"),
]

for role, dept in roles_to_test:
    email = f"deep_{role.lower()}_{TS}@corp.com"
    r = requests.post(f"{BASE}/provision", json={
        "org_id": state["org_id"],
        "email": email,
        "role_name": role,
        "department_name": dept
    }, headers=ADMIN_HDR)
    ok(f"Provision {role}", "activation_code" in r.json(), r.json().get("detail",""))
    code = r.json().get("activation_code","")
    expires = r.json().get("expires_at","")
    ok(f"  Activation code present", len(code) > 10, f"len={len(code)}")
    ok(f"  Expires_at present", bool(expires), expires[:10] if expires else "missing")

    # Activate
    r2 = requests.post(f"{BASE}/activate", json={"activation_code": code, "password": "Pass99x"})
    ok(f"  Activate {role}", "activated" in r2.json().get("message",""), r2.json())

    # Login
    r3 = requests.post(f"{BASE}/login", json={"email": email, "password": "Pass99x"})
    ok(f"  Login {role}", "access_token" in r3.json(), r3.json().get("detail",""))
    ok(f"  org_id in token", r3.json().get("user",{}).get("org_id") == state["org_id"], "")
    state[f"{role.lower()}_token"] = r3.json().get("access_token","")
    state[f"{role.lower()}_id"] = r3.json().get("user",{}).get("id","")

# Invalid activation code
r = requests.post(f"{BASE}/activate", json={"activation_code": "invalid_code_xyz", "password": "Pass99x"})
ok("Invalid activation code → 400", r.status_code == 400, r.json().get("detail",""))

# Provision with invalid org_id
r = requests.post(f"{BASE}/provision", json={
    "org_id": "not-a-uuid",
    "email": f"bad_{TS}@corp.com",
    "role_name": "EMPLOYEE",
    "department_name": "Engineering"
}, headers=ADMIN_HDR)
ok("Invalid org_id → 400", r.status_code == 400, r.json().get("detail",""))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 5: FILE UPLOAD — ALL TYPES & SENSITIVITY LEVELS
# ═══════════════════════════════════════════════════════════════════════════════
section("5. FILE UPLOAD — TYPES, SENSITIVITY, DLP")

EMP_HDR = {"Authorization": f"Bearer {state.get('employee_token','')}"}
MGR_HDR = {"Authorization": f"Bearer {state.get('manager_token','')}"}
DEPT_HDR = {"Authorization": f"Bearer {state.get('dept_head_token','')}"}
SEC_HDR  = {"Authorization": f"Bearer {state.get('security_admin_token','')}"}

# Upload various file types as employee
file_types = [
    ("report.txt",  b"Quarterly security report content", "text/plain"),
    ("data.csv",    b"id,name,score\n1,Alice,95\n2,Bob,87", "text/csv"),
    ("doc.pdf",     b"%PDF-1.4 test document content here", "application/pdf"),
]

for fname, content, mime in file_types:
    with tempfile.NamedTemporaryFile(suffix=os.path.splitext(fname)[1], delete=False) as f:
        f.write(content)
        tmp = f.name
    with open(tmp, "rb") as f:
        r = requests.post(
            f"{BASE}/upload",
            params={"sensitivity": "INTERNAL"},
            files={"file": (fname, f, mime)},
            headers=EMP_HDR
        )
    ok(f"Upload {fname}", "file" in r.json(), r.json().get("detail",""))
    ok(f"  Starts QUARANTINED", r.json().get("file",{}).get("status") == "QUARANTINED", "")
    ok(f"  Encrypted flag set", r.json().get("file",{}).get("encrypted") == True, "")
    ok(f"  SHA256 present", bool(r.json().get("file",{}).get("sha256","")), "")
    ok(f"  Risk score in response", "risk_score" in r.json(), r.json().get("risk_score","missing"))
    if fname == "report.txt":
        state["txt_file_id"] = r.json().get("file",{}).get("id","")
    if fname == "doc.pdf":
        state["pdf_file_id"] = r.json().get("file",{}).get("id","")
    os.unlink(tmp)

# Blocked file type
with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
    f.write(b"MZ fake exe content")
    tmp = f.name
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "INTERNAL"},
                      files={"file": ("malware.exe", f, "application/octet-stream")}, headers=EMP_HDR)
ok("Blocked file type .exe → 415", r.status_code == 415, r.json().get("detail",""))
os.unlink(tmp)

# RBAC sensitivity enforcement
with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
    f.write(b"%PDF confidential content")
    tmp = f.name

# EMPLOYEE cannot upload CONFIDENTIAL
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "CONFIDENTIAL"},
                      files={"file": ("conf.pdf", f, "application/pdf")}, headers=EMP_HDR)
ok("EMPLOYEE blocked from CONFIDENTIAL upload", r.status_code == 403, f"HTTP {r.status_code}")

# DEPT_HEAD can upload CONFIDENTIAL
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "CONFIDENTIAL"},
                      files={"file": ("conf.pdf", f, "application/pdf")}, headers=DEPT_HDR)
ok("DEPT_HEAD can upload CONFIDENTIAL", "file" in r.json(), r.json().get("detail",""))
state["conf_file_id"] = r.json().get("file",{}).get("id","")

# EMPLOYEE cannot upload SECRET
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "SECRET"},
                      files={"file": ("secret.pdf", f, "application/pdf")}, headers=EMP_HDR)
ok("EMPLOYEE blocked from SECRET upload", r.status_code == 403, f"HTTP {r.status_code}")

# SECURITY_ADMIN can upload SECRET
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "SECRET"},
                      files={"file": ("secret.pdf", f, "application/pdf")}, headers=SEC_HDR)
ok("SECURITY_ADMIN can upload SECRET", "file" in r.json(), r.json().get("detail",""))
state["secret_file_id"] = r.json().get("file",{}).get("id","")
os.unlink(tmp)

# Wait for DLP scans
info("Waiting 8s for DLP scans to complete...")
time.sleep(8)

# Verify files are ACTIVE after scan
for label, fid_key in [("txt", "txt_file_id"), ("pdf", "pdf_file_id")]:
    fid = state.get(fid_key,"")
    if fid:
        r = requests.get(f"{BASE}/files/{fid}", headers=EMP_HDR)
        ok(f"{label} file ACTIVE after DLP scan", r.json().get("status") == "ACTIVE", r.json().get("status",""))
        ok(f"{label} file has sha256", bool(r.json().get("sha256","")), "")
        ok(f"{label} file has sensitivity", bool(r.json().get("sensitivity","")), r.json().get("sensitivity",""))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 6: FILE DOWNLOAD — DECRYPTION & INTEGRITY
# ═══════════════════════════════════════════════════════════════════════════════
section("6. FILE DOWNLOAD — DECRYPTION & INTEGRITY")

txt_id = state.get("txt_file_id","")
pdf_id = state.get("pdf_file_id","")

if txt_id:
    r = requests.get(f"{BASE}/files/{txt_id}/download", headers=EMP_HDR)
    ok("Download txt file", r.status_code == 200, f"HTTP {r.status_code}")
    ok("  Content matches original", b"Quarterly security report" in r.content, f"{len(r.content)} bytes")
    ok("  X-SHA256 header present", "x-sha256" in r.headers or "X-SHA256" in r.headers, "")
    ok("  X-Watermark header present", "x-watermark" in r.headers or "X-Watermark" in r.headers, "")
    ok("  Content-Disposition header", "content-disposition" in r.headers or "Content-Disposition" in r.headers, "")

if pdf_id:
    r = requests.get(f"{BASE}/files/{pdf_id}/download", headers=EMP_HDR)
    ok("Download pdf file", r.status_code == 200, f"HTTP {r.status_code}, {len(r.content)} bytes")

# QUARANTINED file cannot be downloaded
with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
    f.write(b"fresh upload not yet scanned")
    tmp = f.name
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "INTERNAL"},
                      files={"file": ("fresh.txt", f, "text/plain")}, headers=EMP_HDR)
fresh_id = r.json().get("file",{}).get("id","")
os.unlink(tmp)

if fresh_id:
    r = requests.get(f"{BASE}/files/{fresh_id}/download", headers=EMP_HDR)
    ok("QUARANTINED file download blocked → 403", r.status_code == 403, f"HTTP {r.status_code}")

# Employee cannot download another user's file
if pdf_id:
    MGR_HDR2 = {"Authorization": f"Bearer {state.get('manager_token','')}"}
    r = requests.get(f"{BASE}/files/{pdf_id}/download", headers=MGR_HDR2)
    ok("Cannot download another user's file → 403", r.status_code == 403, f"HTTP {r.status_code}")

# List files
r = requests.get(f"{BASE}/files", headers=EMP_HDR)
ok("List files returns files array", "files" in r.json(), f"count={len(r.json().get('files',[]))}")
ok("Files have required fields", all("id" in f and "filename" in f and "status" in f for f in r.json().get("files",[])), "")

# Delete file
with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
    f.write(b"to be deleted")
    tmp = f.name
with open(tmp, "rb") as f:
    r = requests.post(f"{BASE}/upload", params={"sensitivity": "INTERNAL"},
                      files={"file": ("delete_me.txt", f, "text/plain")}, headers=EMP_HDR)
del_id = r.json().get("file",{}).get("id","")
os.unlink(tmp)

if del_id:
    r = requests.delete(f"{BASE}/files/{del_id}", headers=EMP_HDR)
    ok("Delete file", r.status_code == 200, r.json().get("message",""))
    r = requests.get(f"{BASE}/files/{del_id}", headers=EMP_HDR)
    ok("Deleted file returns 404", r.status_code == 404, f"HTTP {r.status_code}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 7: SHARE LINKS — CREATE, DOWNLOAD, EXPIRY, LIMITS
# ═══════════════════════════════════════════════════════════════════════════════
section("7. SHARE LINKS — CREATE, DOWNLOAD, EXPIRY, LIMITS")

txt_id = state.get("txt_file_id","")

if txt_id:
    # Create share
    r = requests.post(f"{BASE}/shares", json={
        "file_id": txt_id,
        "recipient_email": "vendor@external.com",
        "expiry_hours": 1,
        "max_downloads": 2,
        "watermark": True
    }, headers=EMP_HDR)
    ok("Create share link", "share_token" in r.json(), r.json().get("detail",""))
    ok("  share_id present", "share_id" in r.json(), "")
    ok("  recipient in response", r.json().get("recipient") == "vendor@external.com", "")
    ok("  expiry present", bool(r.json().get("expiry","")), "")
    ok("  max_downloads=2", r.json().get("max_downloads") == 2, str(r.json().get("max_downloads","")))
    ok("  watermark=True", r.json().get("watermark") == True, "")
    state["share_token"] = r.json().get("share_token","")

    # Download via share (no auth required)
    if state.get("share_token"):
        r = requests.get(f"{BASE}/shares/{state['share_token']}")
        ok("Share download (no auth)", r.status_code == 200, f"HTTP {r.status_code}, {len(r.content)} bytes")
        ok("  Content correct", b"Quarterly security report" in r.content, "")
        ok("  X-Watermark header set", bool(r.headers.get("x-watermark") or r.headers.get("X-Watermark","")), "")

        # Second download (max_downloads=2, so still allowed)
        r = requests.get(f"{BASE}/shares/{state['share_token']}")
        ok("Second share download allowed", r.status_code == 200, f"HTTP {r.status_code}")

        # Third download should be exhausted
        r = requests.get(f"{BASE}/shares/{state['share_token']}")
        ok("Third download blocked (exhausted)", r.status_code == 403, f"HTTP {r.status_code}")

    # Cannot share QUARANTINED file
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
        f.write(b"quarantined content")
        tmp = f.name
    with open(tmp, "rb") as f:
        r = requests.post(f"{BASE}/upload", params={"sensitivity": "INTERNAL"},
                          files={"file": ("quar.txt", f, "text/plain")}, headers=EMP_HDR)
    quar_id = r.json().get("file",{}).get("id","")
    os.unlink(tmp)

    if quar_id:
        r = requests.post(f"{BASE}/shares", json={
            "file_id": quar_id,
            "recipient_email": "test@test.com",
            "expiry_hours": 1,
            "max_downloads": 1
        }, headers=EMP_HDR)
        ok("Cannot share QUARANTINED file → 4xx", r.status_code in [400, 403], f"HTTP {r.status_code}: {r.json().get('detail','')}")

    # Invalid share token
    r = requests.get(f"{BASE}/shares/invalid_token_xyz_abc_123")
    ok("Invalid share token → 404", r.status_code == 404, f"HTTP {r.status_code}")

# Admin list shares
r = requests.get(f"{BASE}/shares", headers=ADMIN_HDR)
ok("Admin list shares", "shares" in r.json(), f"count={len(r.json().get('shares',[]))}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 8: RISK SERVICE — SCORING & PROFILES
# ═══════════════════════════════════════════════════════════════════════════════
section("8. RISK SERVICE — SCORING & PROFILES")

# Direct risk service health
r = requests.get(f"{RISK_DIRECT}/")
ok("Risk service direct health", r.json().get("service") == "risk-service", r.json().get("status",""))

r = requests.get(f"{RISK_DIRECT}/health")
ok("Risk service /health endpoint", r.status_code == 200, "")
ok("  JWT loaded", r.json().get("jwt_loaded") == True, "")
ok("  Scoring weights present", "scoring" in r.json(), str(r.json().get("scoring",{})))

# Score events via gateway
emp_id = state.get("employee_id","")
if emp_id:
    # Risk profiles via admin
    r = requests.get(f"{BASE}/risk/users", headers=ADMIN_HDR)
    ok("List risk profiles (admin)", "profiles" in r.json(), f"count={len(r.json().get('profiles',[]))}")
    profiles = r.json().get("profiles",[])
    if profiles:
        p = profiles[0]
        ok("  Profile has user_id", "user_id" in p, "")
        ok("  Profile has risk_score", "risk_score" in p, str(p.get("risk_score","")))
        ok("  Profile has risk_level", "risk_level" in p, p.get("risk_level",""))
        ok("  Profile has recommended_action", "recommended_action" in p, p.get("recommended_action",""))
        ok("  Profile has score_count", "score_count" in p, str(p.get("score_count","")))

    # Get individual user risk profile
    r = requests.get(f"{BASE}/risk/user/{emp_id}", headers=ADMIN_HDR)
    ok("Get user risk profile", "risk_score" in r.json(), r.json().get("detail",""))
    ok("  risk_level present", "risk_level" in r.json(), r.json().get("risk_level",""))
    ok("  recommended_action present", "recommended_action" in r.json(), r.json().get("recommended_action",""))

# Risk profiles direct from risk service (no auth — admin endpoint)
r = requests.get(f"{RISK_DIRECT}/risk/profiles")
ok("Risk profiles direct (no auth)", "profiles" in r.json(), f"count={len(r.json().get('profiles',[]))}")

# Risk alerts endpoint
r = requests.get(f"{BASE}/risk/alerts", headers=ADMIN_HDR)
ok("Risk alerts endpoint", r.status_code == 200, f"type={type(r.json()).__name__}")

# Employee cannot access risk profiles
r = requests.get(f"{BASE}/risk/users", headers=EMP_HDR)
ok("EMPLOYEE denied risk profiles → 403", r.status_code == 403, f"HTTP {r.status_code}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 9: AUDIT SERVICE — CHAIN INTEGRITY
# ═══════════════════════════════════════════════════════════════════════════════
section("9. AUDIT SERVICE — IMMUTABLE CHAIN")

# Direct health
r = requests.get(f"{AUDIT_DIRECT}/")
ok("Audit service direct health", r.json().get("service") == "audit-service", "")

# List audit events (admin)
r = requests.get(f"{BASE}/audit/events", headers=ADMIN_HDR)
ok("List audit events", isinstance(r.json(), list), f"count={len(r.json())}")
if r.json():
    e = r.json()[0]
    ok("  Event has id", "id" in e, "")
    ok("  Event has actor", "actor" in e, "")
    ok("  Event has action", "action" in e, e.get("action",""))
    ok("  Event has resource", "resource" in e, "")
    ok("  Event has ip", "ip" in e, "")
    ok("  Event has hash", "hash" in e, e.get("hash","")[:12] if e.get("hash") else "missing")
    ok("  Event has created_at", "created_at" in e, "")

# Verify chain integrity
r = requests.get(f"{BASE}/audit/verify", headers=ADMIN_HDR)
ok("Audit chain verify", r.json().get("valid") == True, f"total_logs={r.json().get('total_logs','')}")
ok("  first_hash present", bool(r.json().get("first_hash","")), "")
ok("  last_hash present", bool(r.json().get("last_hash","")), "")
ok("  no error", r.json().get("error") is None, str(r.json().get("error","")))

# Pagination
r = requests.get(f"{BASE}/audit/events?limit=5&offset=0", headers=ADMIN_HDR)
ok("Audit events pagination (limit=5)", len(r.json()) <= 5, f"got={len(r.json())}")

# EMPLOYEE cannot access audit
r = requests.get(f"{BASE}/audit/events", headers=EMP_HDR)
ok("EMPLOYEE denied audit → 403", r.status_code == 403, f"HTTP {r.status_code}")

# AUDITOR can access audit
AUD_HDR = {"Authorization": f"Bearer {state.get('auditor_token','')}"}
r = requests.get(f"{BASE}/audit/events", headers=AUD_HDR)
ok("AUDITOR can access audit", r.status_code == 200, f"HTTP {r.status_code}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 10: ALERT SERVICE
# ═══════════════════════════════════════════════════════════════════════════════
section("10. ALERT SERVICE")

r = requests.get(f"{ALERT_DIRECT}/")
ok("Alert service direct health", r.status_code == 200, r.json().get("service",""))

r = requests.get(f"{BASE}/alerts", headers=ADMIN_HDR)
ok("List alerts (admin)", isinstance(r.json(), list), f"count={len(r.json())}")

r = requests.get(f"{BASE}/alerts", headers=SEC_HDR)
ok("SECURITY_ADMIN can list alerts", r.status_code == 200, f"HTTP {r.status_code}")

r = requests.get(f"{BASE}/alerts", headers=EMP_HDR)
ok("EMPLOYEE denied alerts → 403", r.status_code == 403, f"HTTP {r.status_code}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 11: POLICY SERVICE — RBAC EVALUATION
# ═══════════════════════════════════════════════════════════════════════════════
section("11. POLICY SERVICE — RBAC EVALUATION")

r = requests.get(f"{POLICY_DIRECT}/")
ok("Policy service direct health", r.status_code == 200, r.json().get("service",""))

# Evaluate policy directly
policy_cases = [
    ("EMPLOYEE",       "PUBLIC",       "DOWNLOAD", 1,  0,  "ALLOW"),
    ("EMPLOYEE",       "INTERNAL",     "DOWNLOAD", 1,  0,  "ALLOW"),
    ("EMPLOYEE",       "CONFIDENTIAL", "DOWNLOAD", 1,  0,  "DENY"),
    ("EMPLOYEE",       "SECRET",       "DOWNLOAD", 1,  0,  "DENY"),
    ("DEPT_HEAD",      "CONFIDENTIAL", "DOWNLOAD", 3,  0,  "ALLOW"),
    ("DEPT_HEAD",      "SECRET",       "DOWNLOAD", 3,  0,  "DENY"),
    ("SECURITY_ADMIN", "SECRET",       "DOWNLOAD", 5,  0,  "ALLOW"),
    ("SUPER_ADMIN",    "SECRET",       "DOWNLOAD", 10, 0,  "ALLOW"),
    ("EMPLOYEE",       "INTERNAL",     "DOWNLOAD", 1,  90, "DENY"),   # high risk → MFA_REQUIRED or DENY
]

for role, resource, action, clearance, risk, expected in policy_cases:
    # Policy service uses query params (not JSON body)
    r = requests.post(f"{POLICY_DIRECT}/policy/evaluate", params={
        "role": role,
        "resource": resource,
        "action": action,
        "clearance_level": clearance,
        "risk_score": risk
    })
    decision = r.json().get("decision","")
    # High risk returns MFA_REQUIRED which is also a non-ALLOW — treat as equivalent to DENY for access
    effective = "DENY" if decision in ("DENY", "MFA_REQUIRED") else decision
    ok(f"Policy: {role} {action} {resource} risk={risk} → {expected}",
       effective == expected, f"got={decision}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 12: IDS SERVICE — THREAT INSPECTION
# ═══════════════════════════════════════════════════════════════════════════════
section("12. IDS SERVICE — THREAT INSPECTION")

r = requests.get(f"{IDS_DIRECT}/")
ok("IDS service health", r.status_code == 200, r.json().get("engine",""))

# Normal request
r = requests.post(f"{IDS_DIRECT}/ids/inspect", json={
    "source_ip": "192.168.1.100",
    "method": "GET",
    "path": "/files",
    "user_agent": "Mozilla/5.0",
    "payload_size": 0,
    "request_rate_hz": 1.0
})
ok("Normal request → ALLOW", r.json().get("decision") == "ALLOW", r.json().get("threat_level",""))
ok("  threat_level present", "threat_level" in r.json(), r.json().get("threat_level",""))
ok("  risk_score present", "risk_score" in r.json(), str(r.json().get("risk_score","")))
ok("  fired_rules present", "fired_rules" in r.json(), "")
ok("  recommendations present", "recommendations" in r.json(), "")

# High rate request (potential DDoS)
r = requests.post(f"{IDS_DIRECT}/ids/inspect", json={
    "source_ip": "10.0.0.1",
    "method": "GET",
    "path": "/login",
    "request_rate_hz": 500.0,
    "payload_size": 0
})
ok("IDS inspects high-rate request", r.status_code == 200, f"decision={r.json().get('decision','')}")
ok("  Returns valid decision", r.json().get("decision") in ["ALLOW","LOG","ALERT","BLOCK"], r.json().get("decision",""))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 13: TOKEN MANAGEMENT — REFRESH, REVOCATION, LOCKOUT
# ═══════════════════════════════════════════════════════════════════════════════
section("13. TOKEN MANAGEMENT — REFRESH, REVOCATION, LOCKOUT")

# Token refresh
r = requests.post(f"{BASE}/refresh", json={"refresh_token": state.get("admin_refresh","")})
ok("Token refresh works", "access_token" in r.json(), r.json().get("detail",""))
ok("  New access token issued", r.json().get("access_token","") != state.get("admin_token",""), "")
ok("  New refresh token issued", "refresh_token" in r.json(), "")
new_token = r.json().get("access_token","")
new_refresh = r.json().get("refresh_token","")

# Old refresh token is rotated (cannot reuse)
r = requests.post(f"{BASE}/refresh", json={"refresh_token": state.get("admin_refresh","")})
ok("Old refresh token rejected after rotation", r.status_code == 401, f"HTTP {r.status_code}")

# Update state with new tokens
state["admin_token"] = new_token
state["admin_refresh"] = new_refresh
ADMIN_HDR = {"Authorization": f"Bearer {new_token}"}

# Logout + revocation
r = requests.post(f"{BASE}/logout", headers=EMP_HDR)
ok("Logout succeeds", r.json().get("message","").startswith("Logged out"), r.json())

r = requests.get(f"{BASE}/me", headers=EMP_HDR)
ok("Token revoked after logout → 401", r.status_code == 401, f"HTTP {r.status_code}")

# Re-login clears revocation
r = requests.post(f"{BASE}/login", json={"email": f"deep_employee_{TS}@corp.com", "password": "Pass99x"})
ok("Re-login after logout works", "access_token" in r.json(), r.json().get("detail",""))
new_emp_token = r.json().get("access_token","")
state["employee_token"] = new_emp_token
EMP_HDR = {"Authorization": f"Bearer {new_emp_token}"}

r = requests.get(f"{BASE}/me", headers=EMP_HDR)
ok("Fresh token works after re-login", r.status_code == 200, f"HTTP {r.status_code}")

# Account lockout after 5 failed attempts
# Call auth-service directly to bypass gateway rate limiter
AUTH_DIRECT = "http://localhost:8001"
lockout_email = f"lockout2_{TS}@corp.com"
requests.post(f"{AUTH_DIRECT}/auth/register", params={"email": lockout_email, "password": "Correct99x", "role": "EMPLOYEE", "department": "Engineering"})
for i in range(5):
    requests.post(f"{AUTH_DIRECT}/auth/login", params={"email": lockout_email, "password": "wrongpass"})
r = requests.post(f"{AUTH_DIRECT}/auth/login", params={"email": lockout_email, "password": "Correct99x"})
ok("Account locked after 5 failed attempts → 403", r.status_code == 403, r.json().get("detail","")[:60])

# No auth → 403 (FastAPI HTTPBearer returns 403 for missing credentials, 401 for invalid)
r = requests.get(f"{BASE}/files")
ok("No auth → 403", r.status_code in [401, 403], f"HTTP {r.status_code}")

# Invalid token → 401
r = requests.get(f"{BASE}/me", headers={"Authorization": "Bearer invalid.token.here"})
ok("Invalid token → 401", r.status_code == 401, f"HTTP {r.status_code}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 14: ADMIN ENDPOINTS — USERS, SHARES, RISK
# ═══════════════════════════════════════════════════════════════════════════════
section("14. ADMIN ENDPOINTS — USERS, SHARES, RISK")

# List users (admin sees only own org)
r = requests.get(f"{BASE}/users", headers=ADMIN_HDR)
ok("Admin list users", isinstance(r.json(), list), f"count={len(r.json())}")
if r.json():
    u = r.json()[0]
    ok("  User has id", "id" in u, "")
    ok("  User has email", "email" in u, "")
    ok("  User has role", "role" in u, u.get("role",""))
    ok("  User has status", "status" in u, u.get("status",""))
    ok("  User has org_id", "org_id" in u, "")
    ok("  User has clearance_level", "clearance_level" in u, str(u.get("clearance_level","")))
    ok("  User has risk_score", "risk_score" in u, str(u.get("risk_score","")))

# All users belong to this org
org_id = state.get("org_id","")
if org_id:
    all_in_org = all(u.get("org_id") == org_id for u in r.json() if u.get("org_id"))
    ok("All listed users belong to admin's org", all_in_org, f"org={org_id[:8]}...")

# List shares (admin)
r = requests.get(f"{BASE}/shares", headers=ADMIN_HDR)
ok("Admin list shares", "shares" in r.json(), f"count={len(r.json().get('shares',[]))}")

# Device registration — use fresh employee token (previous one was logged out)
r = requests.post(f"{BASE}/login", json={
    "email": f"deep_employee_{TS}@corp.com",
    "password": "Pass99x"
})
ok("Fresh employee login for device test", "access_token" in r.json(), r.json().get("detail",""))
FRESH_EMP_HDR = {"Authorization": f"Bearer {r.json().get('access_token','')}"}

r = requests.post(f"{BASE}/auth/devices/register",
                  params={"device_fingerprint": f"fp_{TS}_chrome_linux"},
                  headers=FRESH_EMP_HDR)
ok("Register device", "device_id" in r.json(), r.json().get("detail",""))
ok("  trusted=False initially", r.json().get("trusted") == False, str(r.json().get("trusted","")))

# List devices
r = requests.get(f"{BASE}/auth/devices", headers=FRESH_EMP_HDR)
ok("List devices", "devices" in r.json(), f"count={len(r.json().get('devices',[]))}")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 15: RATE LIMITING
# ═══════════════════════════════════════════════════════════════════════════════
section("15. RATE LIMITING")

# Login rate limit (10/min per IP)
# We already used some — just verify the endpoint is protected
r = requests.post(f"{BASE}/login", json={"email": "ratelimit@test.com", "password": "test"})
ok("Login rate limit endpoint responds", r.status_code in [401, 429], f"HTTP {r.status_code}")

# Upload rate limit header check
r = requests.get(f"{BASE}/")
ok("Gateway health accessible", r.status_code == 200, "")
ok("Gateway reports shields", "ids-shield" in r.json().get("shields",[]), str(r.json().get("shields",[])))

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 16: MFA / OTP FLOW
# ═══════════════════════════════════════════════════════════════════════════════
section("16. MFA / OTP FLOW")

# Use auth-service directly to bypass gateway rate limiter
AUTH_DIRECT_URL = "http://localhost:8001"
mfa_email = f"mfa_test2_{TS}@corp.com"
requests.post(f"{AUTH_DIRECT_URL}/auth/register", params={
    "email": mfa_email, "password": "Mfa99x",
    "role": "EMPLOYEE", "department": "Engineering"
})
r = requests.post(f"{AUTH_DIRECT_URL}/auth/login", params={"email": mfa_email, "password": "Mfa99x"})
ok("MFA user login responds", r.status_code == 200, "")
ok("  otp_required field present", "otp_required" in r.json(), "")

if r.json().get("otp_required"):
    challenge_id = r.json().get("challenge_id","")
    otp = r.json().get("otp","")
    ok("  challenge_id present", bool(challenge_id), "")
    ok("  otp hint present (demo mode)", bool(otp), "")

    # Verify OTP via gateway
    r2 = requests.post(f"{BASE}/verify-otp", json={"challenge_id": challenge_id, "otp": otp})
    ok("  OTP verification succeeds", "access_token" in r2.json(), r2.json().get("detail",""))

    # Wrong OTP
    r3 = requests.post(f"{BASE}/verify-otp", json={"challenge_id": challenge_id, "otp": "000000"})
    ok("  Wrong OTP → 401", r3.status_code == 401, f"HTTP {r3.status_code}")
else:
    info("MFA not triggered (risk score below threshold) — normal login flow")
    ok("  Normal login (no MFA)", "access_token" in r.json(), "")

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 17: FULL END-TO-END WORKFLOW
# ═══════════════════════════════════════════════════════════════════════════════
section("17. FULL END-TO-END WORKFLOW")
info("Admin registers → creates org → provisions employee → employee activates")
info("→ employee uploads file → DLP scans → employee downloads → creates share")
info("→ vendor downloads via share → admin sees audit trail → chain verified")

# Verify the audit trail captured all our actions
r = requests.get(f"{BASE}/audit/events?limit=100", headers=ADMIN_HDR)
events = r.json() if isinstance(r.json(), list) else []
action_types = set(e.get("action","") for e in events)
ok("FILE_UPLOAD in audit trail", "FILE_UPLOAD" in action_types, str(action_types))
ok("FILE_DOWNLOAD in audit trail", "FILE_DOWNLOAD" in action_types, str(action_types))
ok("SHARE_CREATED in audit trail", "SHARE_CREATED" in action_types, str(action_types))
ok("SHARE_DOWNLOAD in audit trail", "SHARE_DOWNLOAD" in action_types, str(action_types))

# Final chain verify
r = requests.get(f"{BASE}/audit/verify", headers=ADMIN_HDR)
ok("Final audit chain integrity", r.json().get("valid") == True,
   f"total={r.json().get('total_logs','')} logs, valid={r.json().get('valid','')}")

# ═══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════════════
total = PASS + FAIL
print(f"\n{'='*60}")
print(f"  RESULTS: {PASS}/{total} passed  ({FAIL} failed)")
print(f"{'='*60}")
for s in SECTIONS:
    print(f"  • {s}")
print(f"{'='*60}\n")
if FAIL == 0:
    print("  🎉 ALL TESTS PASSED\n")
else:
    print(f"  ⚠  {FAIL} test(s) failed — check output above\n")
