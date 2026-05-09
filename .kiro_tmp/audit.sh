#!/bin/bash
OUT=".kiro_tmp/audit.txt"
echo "" > $OUT

check() { echo "=== $1 ===" >> $OUT; echo "$2" >> $OUT; echo "" >> $OUT; }

EMAIL="audit_$(date +%s)@test.com"
ADMIN_EMAIL="admin_$(date +%s)@test.com"

# Health
check "gateway"  "$(curl -s http://localhost:8000/)"
check "auth"     "$(curl -s http://localhost:8001/)"
check "file"     "$(curl -s http://localhost:8003/)"
check "audit"    "$(curl -s http://localhost:8004/)"
check "alert"    "$(curl -s http://localhost:8006/)"
check "risk"     "$(curl -s http://localhost:8005/)"
check "frontend" "$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5173/)"

# Register admin
check "register_admin" "$(curl -s -X POST "http://localhost:8000/auth/register" -H "Content-Type: application/json" -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"Admin123!\",\"role\":\"SUPER_ADMIN\",\"department\":\"security\"}")"

# Login admin
LOGIN=$(curl -s -X POST "http://localhost:8000/login" -H "Content-Type: application/json" -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"Admin123!\"}")
check "login_admin" "$LOGIN"
TOKEN=$(echo "$LOGIN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('access_token','MISSING'))" 2>/dev/null)

# Seed policies
check "seed_policies" "$(curl -s -X POST http://localhost:8000/policy/seed)"

# Create org (unique domain per run)
ORG=$(curl -s -X POST "http://localhost:8000/orgs" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "{\"name\":\"Test Corp\",\"domain\":\"testcorp-${ADMIN_EMAIL##admin_}.com\",\"country\":\"IN\"}")
check "create_org" "$ORG"
ORG_ID=$(echo "$ORG" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('id','MISSING'))" 2>/dev/null)

# List orgs
check "list_orgs" "$(curl -s "http://localhost:8000/orgs" -H "Authorization: Bearer $TOKEN")"

# Get departments
[ "$ORG_ID" != "MISSING" ] && check "departments" "$(curl -s "http://localhost:8000/orgs/$ORG_ID/departments" -H "Authorization: Bearer $TOKEN")"

# Provision employee
PROV=$(curl -s -X POST "http://localhost:8000/provision" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "{\"org_id\":\"$ORG_ID\",\"email\":\"${EMAIL}\",\"role_name\":\"EMPLOYEE\",\"department_name\":\"Engineering\"}")
check "provision" "$PROV"
ACT_CODE=$(echo "$PROV" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('activation_code','MISSING'))" 2>/dev/null)

# Activate
check "activate" "$(curl -s -X POST "http://localhost:8000/activate" -H "Content-Type: application/json" -d "{\"activation_code\":\"$ACT_CODE\",\"password\":\"Test1234!\"}")"

# Login employee
EMP_LOGIN=$(curl -s -X POST "http://localhost:8000/login" -H "Content-Type: application/json" -d "{\"email\":\"${EMAIL}\",\"password\":\"Test1234!\"}")
check "login_employee" "$EMP_LOGIN"
EMP_TOKEN=$(echo "$EMP_LOGIN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('access_token','MISSING'))" 2>/dev/null)

# Upload file
echo "Test document content" > /tmp/audit_test.pdf
UPLOAD=$(curl -s -X POST "http://localhost:8000/upload?sensitivity=INTERNAL" -H "Authorization: Bearer $EMP_TOKEN" -F "file=@/tmp/audit_test.pdf")
check "upload" "$UPLOAD"
FILE_ID=$(echo "$UPLOAD" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('file',{}).get('id','MISSING'))" 2>/dev/null)

sleep 6

# File after scan
[ "$FILE_ID" != "MISSING" ] && check "file_after_scan" "$(curl -s "http://localhost:8000/files/$FILE_ID" -H "Authorization: Bearer $EMP_TOKEN")"

# Download
[ "$FILE_ID" != "MISSING" ] && check "download" "$(curl -s -w '\nHTTP:%{http_code}' "http://localhost:8000/files/$FILE_ID/download" -H "Authorization: Bearer $EMP_TOKEN" | tail -1)"

# Create share
[ "$FILE_ID" != "MISSING" ] && {
  SHARE=$(curl -s -X POST "http://localhost:8000/shares" -H "Authorization: Bearer $EMP_TOKEN" -H "Content-Type: application/json" -d "{\"file_id\":\"$FILE_ID\",\"recipient_email\":\"vendor@ext.com\",\"expiry_hours\":1,\"max_downloads\":2}")
  check "create_share" "$SHARE"
  SHARE_TOKEN=$(echo "$SHARE" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('share_token','MISSING'))" 2>/dev/null)
  [ "$SHARE_TOKEN" != "MISSING" ] && check "share_download" "$(curl -s -w '\nHTTP:%{http_code}' "http://localhost:8000/shares/$SHARE_TOKEN" | tail -1)"
}

# List files
check "list_files" "$(curl -s "http://localhost:8000/files" -H "Authorization: Bearer $EMP_TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d.get(\"files\",[]))}')" 2>/dev/null)"

# List users (admin)
check "list_users" "$(curl -s "http://localhost:8000/users" -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d) if isinstance(d,list) else \"error\"}')" 2>/dev/null)"

# List shares (admin)
check "list_shares" "$(curl -s "http://localhost:8000/shares" -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d.get(\"shares\",[]))}')" 2>/dev/null)"

# Audit events
check "audit_events" "$(curl -s "http://localhost:8000/audit/events" -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d) if isinstance(d,list) else \"error\"}')" 2>/dev/null)"

# Audit verify
check "audit_verify" "$(curl -s "http://localhost:8000/audit/verify" -H "Authorization: Bearer $TOKEN")"

# Alerts
check "alerts" "$(curl -s "http://localhost:8000/alerts" -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d) if isinstance(d,list) else \"error\"}')" 2>/dev/null)"

# Risk profiles
check "risk_profiles" "$(curl -s "http://localhost:8000/risk/users" -H "Authorization: Bearer $TOKEN")"

# RBAC: employee tries admin endpoint
check "rbac_employee_denied" "$(curl -s "http://localhost:8000/audit/events" -H "Authorization: Bearer $EMP_TOKEN")"

# Logout
check "logout" "$(curl -s -X POST "http://localhost:8000/logout" -H "Authorization: Bearer $EMP_TOKEN")"
check "token_revoked" "$(curl -s "http://localhost:8000/me" -H "Authorization: Bearer $EMP_TOKEN")"

echo "=== AUDIT COMPLETE ===" >> $OUT
