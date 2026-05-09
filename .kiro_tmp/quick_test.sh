#!/bin/bash
OUT=".kiro_tmp/quick.txt"
echo "" > $OUT

# Get admin token
LOGIN=$(curl -s -X POST "http://localhost:8000/login" -H "Content-Type: application/json" -d '{"email":"admin_1777679667@test.com","password":"Admin123!"}')
TOKEN=$(echo "$LOGIN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('access_token','MISSING'))" 2>/dev/null)
echo "TOKEN: ${TOKEN:0:20}..." >> $OUT

# Test risk profiles
echo "=== risk_profiles ===" >> $OUT
curl -s "http://localhost:8000/risk/users" -H "Authorization: Bearer $TOKEN" >> $OUT
echo "" >> $OUT

# Test shares list
echo "=== shares_list ===" >> $OUT
curl -s "http://localhost:8000/shares" -H "Authorization: Bearer $TOKEN" >> $OUT
echo "" >> $OUT

# Test list users
echo "=== list_users ===" >> $OUT
curl -s "http://localhost:8000/users" -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'count={len(d) if isinstance(d,list) else d}')" 2>/dev/null >> $OUT
echo "" >> $OUT

echo "DONE" >> $OUT
