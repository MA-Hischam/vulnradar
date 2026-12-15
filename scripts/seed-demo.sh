#!/usr/bin/env bash
# Creates a demo organisation with a few assets and real software versions.
# Usage: ./scripts/seed-demo.sh [gateway-url]   (default http://localhost:8080)
set -euo pipefail
BASE="${1:-http://localhost:8080}/api"
EMAIL="demo@vulnradar.test"
PASS="demo-password"
J='content-type: application/json'

curl -s -X POST "$BASE/auth/register" -H "$J" \
  -d "{\"organization\":\"Clinic Demo\",\"email\":\"$EMAIL\",\"password\":\"$PASS\"}" > /dev/null || true
TOKEN=$(curl -s -X POST "$BASE/auth/token" -d "grant_type=password&username=$EMAIL&password=$PASS" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
A="authorization: Bearer $TOKEN"

asset() { # hostname type criticality location -> id
  curl -s -X POST "$BASE/assets" -H "$A" -H "$J" \
    -d "{\"hostname\":\"$1\",\"type\":\"$2\",\"criticality\":$3,\"location\":\"$4\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))'
}
software() { # asset vendor product version
  curl -s -o /dev/null -X POST "$BASE/assets/$1/software" -H "$A" -H "$J" \
    -d "{\"vendor\":\"$2\",\"product\":\"$3\",\"version\":\"$4\"}"
}

FW=$(asset fw-01 network 5 "Server room")
PACS=$(asset pacs-02 server 5 "Radiology")
PC1=$(asset pc-reception-01 workstation 3 "Main entrance")
PC2=$(asset pc-ward3-04 workstation 2 "Ward 3")

[ -n "$FW" ]   && software "$FW" fortinet fortios 7.0.12
[ -n "$PACS" ] && software "$PACS" apache tomcat 9.0.80 && software "$PACS" openssl openssl 3.0.7
[ -n "$PC1" ]  && software "$PC1" 7-zip 7-zip 22.01 && software "$PC1" videolan vlc_media_player 3.0.18
[ -n "$PC2" ]  && software "$PC2" mozilla firefox 115.0 && software "$PC2" don_ho notepad++ 8.5

echo "Demo data created. Sign in as $EMAIL / $PASS"
echo "CVE data for new products is downloaded from NVD in the background (about 7 s per product without an API key)."
echo "Afterwards use 'Check for new matches' on the overview page."
