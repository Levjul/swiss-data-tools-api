import socket
import sys

# Force IPv4 on local Windows test run
_orig = socket.getaddrinfo
def _v4(host, port, family=0, type=0, proto=0, flags=0):
    return _orig(host, port, socket.AF_INET, type, proto, flags)
socket.getaddrinfo = _v4

sys.path.insert(0, r"D:\Antigravity\Projects\Эксперимент_заработка\rapidapi_vercel_hub")
from fastapi.testclient import TestClient
from api.index import app

client = TestClient(app)

tests = [
    ("health", "/health"),
    ("zefix", "/v1/swiss-zefix/search?q=Roche&limit=2&enrich=true"),
    ("gdpr", "/v1/gdpr-audit/scan?url=https://www.admin.ch&check_wp_xmlrpc=false"),
    ("ted", "/v1/ted-europa/tenders?countries=CHE,DEU&days=14&limit=2"),
    ("openfda", "/v1/openfda/recalls?category=drug&days=90&limit=2"),
    ("eu_grants", "/v1/eu-grants/search?q=AI&status=open&limit=2"),
    ("building", "/v1/swiss-building-energy/lookup?address=Bahnhofstrasse+1,+8001+Zuerich"),
]

all_ok = True
for name, path in tests:
    r = client.get(path)
    ok = r.status_code == 200
    all_ok = all_ok and ok
    data = r.json()
    summary = (
        f"count={data.get('count')}" if "count" in data
        else f"risk={data.get('risk_level')}({data.get('compliance_risk_score')})" if "risk_level" in data
        else str(data)
    )
    print(f"{'PASS' if ok else 'FAIL'} | {name:10s} | HTTP {r.status_code} | {summary}")
    if not ok:
        print("  ERR:", r.text[:300])

# Verify SSRF protection blocks localhost
ssrf = client.get("/v1/gdpr-audit/scan?url=http://127.0.0.1")
print(f"{'PASS' if ssrf.status_code == 400 else 'FAIL'} | ssrf_guard | HTTP {ssrf.status_code}")

sys.exit(0 if (all_ok and ssrf.status_code == 400) else 1)
