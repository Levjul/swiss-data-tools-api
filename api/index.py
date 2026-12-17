from __future__ import annotations

import asyncio
import datetime as dt
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="Swiss & EU Public Data & Compliance API Suite",
    description=(
        "High-margin, zero-proxy REST APIs built in Switzerland (Meilen, ZH): "
        "1) Swiss Zefix Commercial Register + UID KYB Enrichment, "
        "2) GDPR / DSGVO / Swiss revDSG & Google Fonts Website Security Auditor, "
        "3) TED Europa Public Procurement & EU Tenders v3, "
        "4) openFDA Drug / Device / Food Recalls Monitor, "
        "5) EU Funding & Horizon Europe Grants (SEDIA)."
    ),
    version="1.0.0",
)


def verify_rapidapi_secret(
    x_rapidapi_proxy_secret: Optional[str] = Header(default=None),
) -> None:
    expected = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    if expected and x_rapidapi_proxy_secret != expected:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: valid RapidAPI proxy secret required.",
        )


# ---------------------------------------------------------------------------
# 1. SWISS ZEFIX COMMERCIAL REGISTER + UID KYB ENRICHER
# ---------------------------------------------------------------------------
ZEFIX_BASE = "https://www.zefix.ch/ZefixREST/api/v1"
REGISTER_OFFICE_TO_CANTON = {
    20: "ZH", 36: "BE", 100: "LU", 120: "UR", 130: "SZ", 140: "OW", 150: "NW",
    160: "GL", 170: "ZG", 217: "FR", 241: "SO", 270: "BS", 280: "BL", 290: "SH",
    300: "AR", 310: "AI", 320: "SG", 350: "GR", 400: "AG", 440: "TG", 501: "TI",
    550: "VD", 600: "VS", 621: "VS", 626: "VS", 645: "NE", 660: "GE", 670: "JU",
}
LEGAL_FORM_SHORT_TO_ID = {
    "EIU": 1, "EINZELUNTERNEHMEN": 1, "SP": 1,
    "KLG": 2, "SNC": 2,
    "AG": 3, "SA": 3,
    "GMBH": 4, "SARL": 4, "SAGL": 4,
    "GEN": 5, "GENOSSENSCHAFT": 5,
    "VEREIN": 6, "ASSOCIATION": 6,
    "STIFTUNG": 7, "FOUNDATION": 7,
}
ZEFIX_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; SwissDataToolsAPI/1.0)",
    "Accept": "application/json",
    "Content-Type": "application/json",
}
_LEGAL_FORMS_CACHE: dict[int, dict] = {}


def _get_legal_forms_map() -> dict[int, dict]:
    global _LEGAL_FORMS_CACHE
    if _LEGAL_FORMS_CACHE:
        return _LEGAL_FORMS_CACHE
    try:
        req = urllib.request.Request(f"{ZEFIX_BASE}/legalForm.json", headers=ZEFIX_HEADERS)
        arr = json.loads(urllib.request.urlopen(req, timeout=12).read())
        _LEGAL_FORMS_CACHE = {int(x["id"]): x for x in arr if "id" in x}
    except Exception:
        pass
    return _LEGAL_FORMS_CACHE


def _detect_canton(entry: dict) -> str:
    roid = entry.get("registerOfficeId")
    if isinstance(roid, int) and roid in REGISTER_OFFICE_TO_CANTON:
        return REGISTER_OFFICE_TO_CANTON[roid]
    ex = str(entry.get("cantonalExcerptWeb") or "").lower()
    m = re.search(r"https?://([a-z]{2})\.chregister\.ch|prestations\.([a-z]{2})\.ch|adm\.appls\.([a-z]{2})\.ch", ex)
    if m:
        for g in m.groups():
            if g:
                return g.upper()
    return ""


def _zefix_search_sync(
    query: str,
    active_only: bool = True,
    canton: Optional[str] = None,
    legal_form: Optional[str] = None,
    limit: int = 15,
    enrich: bool = True,
    include_shab: bool = False,
) -> dict:
    lf_ids = None
    if legal_form:
        s = legal_form.strip().upper()
        if s.isdigit():
            lf_ids = [int(s)]
        elif s in LEGAL_FORM_SHORT_TO_ID:
            lf_ids = [LEGAL_FORM_SHORT_TO_ID[s]]

    payload: dict = {
        "name": query.strip(),
        "activeOnly": bool(active_only),
        "maxEntries": min(200, limit * 4 if canton else limit),
    }
    if lf_ids:
        payload["legalForms"] = lf_ids

    req = urllib.request.Request(
        f"{ZEFIX_BASE}/firm/search.json",
        data=json.dumps(payload).encode("utf-8"),
        headers=ZEFIX_HEADERS,
        method="POST",
    )
    try:
        raw_list = json.loads(urllib.request.urlopen(req, timeout=15).read()).get("list") or []
    except urllib.error.HTTPError as he:
        if he.code == 404:
            raw_list = []
        else:
            raise HTTPException(status_code=502, detail=f"Zefix upstream error: HTTP {he.code}")

    canton_u = canton.strip().upper() if canton else ""
    filtered = [e for e in raw_list if not canton_u or _detect_canton(e) == canton_u][:limit]
    lf_map = _get_legal_forms_map()

    results = []
    for entry in filtered:
        detail: dict = {}
        ehraid = entry.get("ehraid")
        if enrich and ehraid:
            path = f"{ZEFIX_BASE}/firm/{ehraid}.json" if include_shab else f"{ZEFIX_BASE}/firm/{ehraid}/withoutShabPub.json"
            try:
                detail = json.loads(urllib.request.urlopen(urllib.request.Request(path, headers=ZEFIX_HEADERS), timeout=10).read())
            except Exception:
                detail = {}
        lf_id = entry.get("legalFormId")
        lf_obj = lf_map.get(int(lf_id), {}) if lf_id is not None else {}
        addr = detail.get("address") or {}
        shab_pubs = detail.get("shabPub") or []
        street = " ".join(p for p in (addr.get("street") or "", addr.get("houseNumber") or "") if p).strip()
        results.append({
            "name": entry.get("name") or "",
            "uid": entry.get("uid") or "",
            "uid_formatted": entry.get("uidFormatted") or "",
            "chid_formatted": entry.get("chidFormatted") or "",
            "ehraid": ehraid,
            "status": entry.get("status") or "",
            "canton": _detect_canton(entry),
            "legal_seat": entry.get("legalSeat") or "",
            "legal_form_short": ((lf_obj.get("kurzform") or {}).get("de") or ""),
            "legal_form_de": ((lf_obj.get("name") or {}).get("de") or ""),
            "legal_form_en": ((lf_obj.get("name") or {}).get("en") or ""),
            "purpose": str(detail.get("purpose") or "")[:2000],
            "address": {
                "street": street,
                "addon": addr.get("addon") or "",
                "zip": addr.get("swissZipCode") or "",
                "town": addr.get("town") or "",
                "country": addr.get("country") or "CH",
            },
            "shab_last_date": entry.get("shabDate") or "",
            "delete_date": entry.get("deleteDate") or "",
            "audit_firms": [a.get("name") for a in (detail.get("auditFirms") or []) if isinstance(a, dict) and a.get("name")][:5],
            "old_names": [o.get("name") for o in (detail.get("oldNames") or []) if isinstance(o, dict) and o.get("name")][:5],
            "recent_shab_count": len(shab_pubs),
            "cantonal_excerpt_url": entry.get("cantonalExcerptWeb") or "",
            "zefix_url": f"https://www.zefix.ch/en/search/entity/list/firm/{ehraid}" if ehraid else "",
        })
    return {"source": "ZefixREST (Swiss Federal Office of Justice)", "query": query, "count": len(results), "results": results}


@app.get("/v1/swiss-zefix/search", dependencies=[Depends(verify_rapidapi_secret)], tags=["Swiss Zefix KYB"])
async def swiss_zefix_search(
    q: str = Query(..., min_length=2, description="Company name or Swiss UID (e.g. 'Roche' or 'CHE-344.557.924')"),
    active_only: bool = Query(True, description="Only active companies"),
    canton: Optional[str] = Query(None, description="Optional 2-letter Swiss canton code (e.g. ZH, ZG, GE, BS)"),
    legal_form: Optional[str] = Query(None, description="Optional legal form (AG, GmbH, EIU, Verein, Stiftung)"),
    limit: int = Query(10, ge=1, le=50),
    enrich: bool = Query(True, description="Fetch full address, purpose, audit firms & old names"),
    include_shab: bool = Query(False, description="Include recent SHAB/SOGC gazette mutations"),
):
    return await asyncio.to_thread(_zefix_search_sync, q, active_only, canton, legal_form, limit, enrich, include_shab)


# ---------------------------------------------------------------------------
# 2. GDPR / DSGVO / SWISS revDSG WEBSITE PRIVACY & SECURITY AUDITOR
# ---------------------------------------------------------------------------
REQUIRED_SEC_HEADERS = (
    "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
)
CONSENT_PATTERNS = {
    "Usercentrics": r"usercentrics\.eu|uc-block",
    "Cookiebot": r"cookiebot\.com|CybotCookiebot",
    "Borlabs Cookie": r"borlabs-cookie",
    "Real Cookie Banner": r"real-cookie-banner",
    "Complianz": r"complianz|cmplz-",
    "OneTrust": r"onetrust\.com|optanon",
    "CookieYes": r"cookieyes\.com",
    "Klaro": r"klaro\.js|klaroConfig",
}
TRACKER_PATTERNS = {
    "Google Analytics / GTM": r"googletagmanager\.com|google-analytics\.com/g/collect|gtag\(",
    "Meta / Facebook Pixel": r"connect\.facebook\.net/.*/fbevents\.js|fbq\(",
    "Hotjar": r"static\.hotjar\.com",
    "LinkedIn Insight": r"snap\.licdn\.com",
    "TikTok Pixel": r"analytics\.tiktok\.com",
    "Standard YouTube Embed (non-nocookie)": r"youtube\.com/embed/",
    "Google Maps iframe": r"google\.[a-z.]+/maps/embed",
}


def _assert_public_host(hostname: str) -> None:
    if not hostname or hostname.lower() in ("localhost", "ip6-localhost"):
        raise HTTPException(status_code=400, detail="Private/local hosts are not allowed.")
    try:
        infos = socket.getaddrinfo(hostname, None)
    except Exception:
        return
    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                raise HTTPException(status_code=400, detail="Target resolves to a non-public IP address.")
        except ValueError:
            pass


def _check_ssl_expiry(hostname: str, timeout: float = 5.0) -> tuple[bool, int | None, str]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                exp = dt.datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                days = (exp - dt.datetime.now(dt.timezone.utc)).days
                issuer_parts = dict(x[0] for x in cert.get("issuer", []) if x)
                return True, days, str(issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "")
    except Exception:
        return False, None, ""


def _gdpr_audit_sync(raw_url: str, check_wp_xmlrpc: bool = True) -> dict:
    u = raw_url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    parsed = urllib.parse.urlparse(u)
    host = parsed.hostname or ""
    _assert_public_host(host)

    ua = {"User-Agent": "Mozilla/5.0 (compatible; GDPRSecurityAuditorAPI/1.0)"}
    issues: list[str] = []
    risk_score = 0
    ssl_valid, ssl_days, ssl_issuer = _check_ssl_expiry(host)
    if not ssl_valid:
        issues.append("SSL certificate invalid or HTTPS unreachable on port 443")
        risk_score += 30
    elif ssl_days is not None and ssl_days < 14:
        issues.append(f"SSL certificate expires soon ({ssl_days} days)")
        risk_score += 15

    status_code = None
    final_url = u
    html_text = ""
    headers_lc: dict[str, str] = {}
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers=ua), timeout=10) as resp:
            status_code = resp.status
            final_url = resp.geturl()
            headers_lc = {k.lower(): v for k, v in resp.headers.items()}
            html_text = resp.read(500_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as he:
        status_code = he.code
        headers_lc = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
        try:
            html_text = he.read(150_000).decode("utf-8", "replace")
        except Exception:
            html_text = ""
        issues.append(f"HTTP error status {status_code}")
        risk_score += 15
    except Exception as exc:
        return {
            "input_url": raw_url, "final_url": final_url, "reachable": False, "http_status": None,
            "error": str(exc)[:200], "ssl_valid": ssl_valid, "ssl_days_remaining": ssl_days,
            "compliance_risk_score": 80, "risk_level": "HIGH", "issues_summary": [f"Site unreachable: {str(exc)[:120]}"],
        }

    https_enforced = final_url.startswith("https://")
    if not https_enforced:
        issues.append("HTTPS not enforced (final URL is HTTP)")
        risk_score += 25

    gfont_urls = sorted(set(re.findall(r"https?://fonts\.(?:googleapis|gstatic)\.com[^\"'\s)>]*", html_text, re.I)))
    if gfont_urls:
        issues.append(f"External Google Fonts loaded ({len(gfont_urls)} refs) - GDPR/DSGVO IP leak risk")
        risk_score += 25

    consent_tools = [n for n, p in CONSENT_PATTERNS.items() if re.search(p, html_text, re.I)]
    trackers = [n for n, p in TRACKER_PATTERNS.items() if re.search(p, html_text, re.I)]
    if trackers and not consent_tools:
        issues.append(f"Third-party trackers present without recognizable CMP banner: {', '.join(trackers)}")
        risk_score += 20

    has_impressum = bool(re.search(r"impressum|imprint|legal-notice|mentions-legales", html_text, re.I))
    has_privacy = bool(re.search(r"datenschutz|privacy-policy|privacy|confidentialite", html_text, re.I))
    if not has_privacy:
        issues.append("No clear Privacy Policy / Datenschutz link detected on landing page")
        risk_score += 15
    if not has_impressum:
        issues.append("No clear Impressum / Imprint link detected on landing page")
        risk_score += 10

    missing_headers = [h for h in REQUIRED_SEC_HEADERS if h.lower() not in headers_lc]
    if len(missing_headers) >= 4:
        issues.append(f"Missing {len(missing_headers)}/6 HTTP security headers ({', '.join(missing_headers[:4])})")
        risk_score += 15
    elif missing_headers:
        issues.append(f"Missing HTTP security headers: {', '.join(missing_headers)}")
        risk_score += 8

    gen_match = re.findall(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']', html_text, re.I)
    wp_plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-zA-Z0-9_-]+)/", html_text)))
    cms = "Unknown"
    if "/wp-content/" in html_text or any("wordpress" in g.lower() for g in gen_match):
        cms = "WordPress"
    elif "cdn.shopify.com" in html_text or "Shopify.theme" in html_text:
        cms = "Shopify"
    elif "typo3" in html_text.lower():
        cms = "TYPO3"
    elif "shopware" in html_text.lower():
        cms = "Shopware"
    elif "wixstatic.com" in html_text:
        cms = "Wix"
    elif "webflow" in html_text.lower():
        cms = "Webflow"

    xmlrpc_exposed = False
    if cms == "WordPress" and check_wp_xmlrpc and https_enforced:
        base_root = f"{urllib.parse.urlparse(final_url).scheme}://{urllib.parse.urlparse(final_url).netloc}"
        try:
            with urllib.request.urlopen(urllib.request.Request(base_root + "/xmlrpc.php", headers=ua), timeout=4) as xresp:
                if xresp.status in (200, 405) and "XML-RPC" in xresp.read(200).decode("utf-8", "replace"):
                    xmlrpc_exposed = True
        except urllib.error.HTTPError as xhe:
            if xhe.code == 405:
                xmlrpc_exposed = True
        except Exception:
            pass
        if xmlrpc_exposed:
            issues.append("WordPress /xmlrpc.php endpoint enabled")
            risk_score += 12

    risk_score = min(100, risk_score)
    risk_level = "HIGH" if risk_score >= 45 else ("MEDIUM" if risk_score >= 20 else "LOW")
    return {
        "input_url": raw_url, "final_url": final_url, "reachable": True, "http_status": status_code,
        "https_enforced": https_enforced, "ssl_valid": ssl_valid, "ssl_days_remaining": ssl_days, "ssl_issuer": ssl_issuer,
        "external_google_fonts_loaded": bool(gfont_urls), "external_google_fonts_count": len(gfont_urls),
        "external_google_fonts_sample": gfont_urls[:3], "consent_banner_detected": consent_tools,
        "third_party_trackers_in_html": trackers, "has_impressum_link": has_impressum, "has_privacy_policy_link": has_privacy,
        "cms_detected": cms, "wordpress_plugins_detected": wp_plugins[:15], "wordpress_xmlrpc_exposed": xmlrpc_exposed,
        "missing_security_headers": missing_headers, "compliance_risk_score": risk_score, "risk_level": risk_level,
        "issues_summary": issues,
    }


@app.get("/v1/gdpr-audit/scan", dependencies=[Depends(verify_rapidapi_secret)], tags=["GDPR / revDSG Security Auditor"])
async def gdpr_audit_scan(
    url: str = Query(..., description="Public website URL to audit (e.g. https://example.ch)"),
    check_wp_xmlrpc: bool = Query(True, description="Probe WordPress /xmlrpc.php if WordPress is detected"),
):
    return await asyncio.to_thread(_gdpr_audit_sync, url, check_wp_xmlrpc)


# ---------------------------------------------------------------------------
# 3. TED EUROPA PUBLIC PROCUREMENT & EU TENDERS API v3
# ---------------------------------------------------------------------------
TED_SEARCH_URL = "https://api.ted.europa.eu/v3/notices/search"
TED_FIELDS = [
    "publication-number", "publication-date", "notice-title", "description-proc",
    "buyer-name", "buyer-country", "buyer-city", "buyer-email", "buyer-internet-address",
    "deadline-receipt-tender-date-lot", "estimated-value-glo", "estimated-value-cur-glo",
    "classification-cpv", "contract-nature", "notice-type", "submission-url-lot", "links",
]


def _dedup_list(val) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val.strip()] if val.strip() else []
    if isinstance(val, list):
        out, seen = [], set()
        for it in val:
            s = str(it).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out
    return [str(val).strip()]


def _pick_lang(val, preferred: str = "eng") -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        return "; ".join(_dedup_list(val))
    if isinstance(val, dict):
        for k in (preferred.lower(), "eng", "deu", "fra", "mul"):
            if k in val and val[k]:
                v = val[k]
                return "; ".join(_dedup_list(v)) if isinstance(v, list) else str(v).strip()
        for v in val.values():
            if v:
                return "; ".join(_dedup_list(v)) if isinstance(v, list) else str(v).strip()
    return str(val).strip()


def _clean_date(raw: str) -> str:
    m = re.match(r"(\d{4}-\d{2}-\d{2})", str(raw or "").strip())
    return m.group(1) if m else str(raw or "").strip()


def _ted_search_sync(
    q: str = "",
    countries: str = "",
    cpv: str = "",
    days: int = 14,
    limit: int = 20,
    page: int = 1,
    lang: str = "eng",
) -> dict:
    clauses = ["notice-type = cn-standard"]
    if days > 0:
        since_str = (dt.date.today() - dt.timedelta(days=days)).strftime("%Y%m%d")
        clauses.append(f"publication-date >= {since_str}")
    cc = [x.strip().upper() for x in countries.split(",") if x.strip()]
    if len(cc) == 1:
        clauses.append(f"buyer-country = {cc[0]}")
    elif len(cc) > 1:
        clauses.append(f"buyer-country IN ({' '.join(cc)})")
    cpvs = [re.sub(r"[^0-9]", "", x) for x in cpv.split(",") if re.sub(r"[^0-9]", "", x)]
    if len(cpvs) == 1:
        clauses.append(f"classification-cpv = {cpvs[0]}")
    elif len(cpvs) > 1:
        clauses.append(f"classification-cpv IN ({' '.join(cpvs)})")
    sq = q.strip().replace('"', "")
    if sq:
        clauses.append(f'FT ~ "{sq}"')

    expert_query = " AND ".join(clauses)
    payload = {"query": expert_query, "fields": TED_FIELDS, "limit": limit, "page": page, "scope": "ACTIVE"}
    req = urllib.request.Request(
        TED_SEARCH_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"User-Agent": "Mozilla/5.0 (compatible; SwissDataToolsAPI/1.0)", "Accept": "application/json", "Content-Type": "application/json"},
        method="POST",
    )
    resp = json.loads(urllib.request.urlopen(req, timeout=20).read())
    rows = []
    for n in resp.get("notices") or []:
        pub_num = str(n.get("publication-number") or "").strip()
        links = n.get("links") or {}
        html_map = links.get("html") or {}
        deadlines = sorted({_clean_date(d) for d in _dedup_list(n.get("deadline-receipt-tender-date-lot")) if _clean_date(d)})
        val_raw = n.get("estimated-value-glo")
        est_val = float(val_raw) if isinstance(val_raw, (int, float)) else (float(val_raw[0]) if isinstance(val_raw, list) and val_raw else None)
        rows.append({
            "publication_number": pub_num,
            "publication_date": _clean_date(n.get("publication-date") or ""),
            "title": _pick_lang(n.get("notice-title"), lang),
            "buyer_name": _pick_lang(n.get("buyer-name"), lang),
            "buyer_countries": _dedup_list(n.get("buyer-country")),
            "buyer_city": _pick_lang(n.get("buyer-city"), lang),
            "buyer_emails": _dedup_list(n.get("buyer-email")),
            "earliest_deadline": deadlines[0] if deadlines else "",
            "estimated_value": est_val,
            "estimated_currency": (_dedup_list(n.get("estimated-value-cur-glo")) or [""])[0],
            "cpv_codes": _dedup_list(n.get("classification-cpv"))[:15],
            "submission_urls": _dedup_list(n.get("submission-url-lot"))[:3],
            "notice_url": html_map.get(lang.upper()) or html_map.get("ENG") or next(iter(html_map.values()), f"https://ted.europa.eu/en/notice/-/detail/{pub_num}"),
        })
    return {"source": "TED Europa API v3", "expert_query": expert_query, "total_matches": int(resp.get("totalNoticeCount") or 0), "count": len(rows), "results": rows}


@app.get("/v1/ted-europa/tenders", dependencies=[Depends(verify_rapidapi_secret)], tags=["TED Europa Procurement"])
async def ted_europa_tenders(
    q: str = Query("", description="Optional full-text keyword (e.g. 'software' or 'cloud')"),
    countries: str = Query("CHE,DEU,AUT", description="Comma-separated ISO-3 buyer countries (e.g. CHE,DEU,AUT)"),
    cpv: str = Query("", description="Comma-separated CPV codes (e.g. 72000000)"),
    days: int = Query(14, ge=1, le=180),
    limit: int = Query(15, ge=1, le=50),
    page: int = Query(1, ge=1, le=50),
    lang: str = Query("eng", description="Preferred language (eng, deu, fra)"),
):
    return await asyncio.to_thread(_ted_search_sync, q, countries, cpv, days, limit, page, lang)


# ---------------------------------------------------------------------------
# 4. openFDA DRUG / DEVICE / FOOD RECALLS MONITOR
# ---------------------------------------------------------------------------
def _openfda_search_sync(
    category: str = "drug",
    q: str = "",
    classification: str = "",
    days: int = 90,
    limit: int = 20,
) -> dict:
    cat = category.strip().lower()
    if cat not in ("drug", "device", "food"):
        raise HTTPException(status_code=400, detail="category must be one of: drug, device, food")
    clauses = []
    if days > 0:
        end_d = dt.date.today().strftime("%Y%m%d")
        start_d = (dt.date.today() - dt.timedelta(days=days)).strftime("%Y%m%d")
        clauses.append(f"report_date:[{start_d}+TO+{end_d}]")
    if classification.strip():
        clauses.append(f'classification:"{urllib.parse.quote(classification.strip())}"')
    sq = q.strip().replace('"', "")
    if sq:
        qenc = urllib.parse.quote(sq)
        clauses.append(f'(product_description:"{qenc}"+OR+recalling_firm:"{qenc}"+OR+reason_for_recall:"{qenc}")')
    search_expr = "+AND+".join(clauses)
    qs = f"search={search_expr}&sort=report_date:desc&limit={limit}" if search_expr else f"sort=report_date:desc&limit={limit}"
    url = f"https://api.fda.gov/{cat}/enforcement.json?{qs}"
    try:
        resp = json.loads(urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "SwissDataToolsAPI/1.0"}), timeout=20).read())
    except urllib.error.HTTPError as he:
        if he.code == 404:
            return {"source": "openFDA Enforcement API", "category": cat, "total_matches": 0, "count": 0, "results": []}
        raise HTTPException(status_code=502, detail=f"openFDA upstream error: HTTP {he.code}")

    def fmt_d(raw: str) -> str:
        s = str(raw or "").strip()
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}" if len(s) == 8 and s.isdigit() else s

    rows = [
        {
            "category": cat,
            "recall_number": it.get("recall_number") or "",
            "classification": it.get("classification") or "",
            "status": it.get("status") or "",
            "report_date": fmt_d(it.get("report_date") or ""),
            "recalling_firm": it.get("recalling_firm") or "",
            "state": it.get("state") or "",
            "country": it.get("country") or "",
            "product_description": str(it.get("product_description") or "")[:1500],
            "reason_for_recall": str(it.get("reason_for_recall") or "")[:1500],
            "distribution_pattern": str(it.get("distribution_pattern") or "")[:600],
        }
        for it in (resp.get("results") or [])
    ]
    total = int(((resp.get("meta") or {}).get("results") or {}).get("total") or 0)
    return {"source": "openFDA Enforcement API", "category": cat, "total_matches": total, "count": len(rows), "results": rows}


@app.get("/v1/openfda/recalls", dependencies=[Depends(verify_rapidapi_secret)], tags=["openFDA Recalls Monitor"])
async def openfda_recalls(
    category: str = Query("drug", description="drug, device, or food"),
    q: str = Query("", description="Keyword matching product, recalling firm, or recall reason"),
    classification: str = Query("", description="Optional FDA class: Class I, Class II, Class III"),
    days: int = Query(90, ge=1, le=365),
    limit: int = Query(15, ge=1, le=100),
):
    return await asyncio.to_thread(_openfda_search_sync, category, q, classification, days, limit)


# ---------------------------------------------------------------------------
# 5. EU FUNDING & HORIZON EUROPE GRANTS (SEDIA)
# ---------------------------------------------------------------------------
SEDIA_SEARCH_URL = "https://api.tech.ec.europa.eu/search-api/prod/rest/search"
STATUS_MAP = {"31094501": "Forthcoming", "31094502": "Open", "31094503": "Closed"}


def _parse_budget_eur(budget_raw: str) -> tuple[float | None, str]:
    if not budget_raw:
        return None, ""
    try:
        b = json.loads(budget_raw)
        total, parts = 0.0, []
        for _, entries in (b.get("budgetTopicActionMap") or {}).items():
            for e in entries or []:
                amt = sum(float(v) for v in (e.get("budgetYearMap") or {}).values() if v is not None)
                total += amt
                act = str(e.get("action") or "").split(" - ")[0].strip()
                if amt > 0:
                    parts.append(f"{act}: EUR {amt:,.0f}")
        return (total if total > 0 else None), "; ".join(parts[:6])
    except Exception:
        return None, ""


def _eu_grants_sync(q: str = "***", status: str = "open,forthcoming", limit: int = 15, page: int = 1) -> dict:
    s_set = {x.strip().lower() for x in status.split(",") if x.strip()}
    codes = []
    if "forthcoming" in s_set:
        codes.append("31094501")
    if "open" in s_set:
        codes.append("31094502")
    if "closed" in s_set:
        codes.append("31094503")
    if not codes:
        codes = ["31094501", "31094502"]

    q_obj = {"bool": {"must": [{"terms": {"type": ["1", "2"]}}, {"terms": {"status": codes}}]}}
    params = urllib.parse.urlencode({"apiKey": "SEDIA", "text": q.strip() or "***", "pageSize": str(limit), "pageNumber": str(page)})
    boundary = "----SwissDataSediaBoundary"
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="query"; filename="blob"\r\nContent-Type: application/json\r\n\r\n{json.dumps(q_obj)}\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="languages"; filename="blob"\r\nContent-Type: application/json\r\n\r\n["en"]\r\n'
        f'--{boundary}--\r\n'
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{SEDIA_SEARCH_URL}?{params}",
        data=body,
        headers={"User-Agent": "SwissDataToolsAPI/1.0", "Accept": "application/json", "Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    resp = json.loads(urllib.request.urlopen(req, timeout=20).read())
    rows = []
    for item in resp.get("results") or []:
        md = item.get("metadata") or {}
        first = lambda k: (md.get(k) or [""])[0]
        ident = first("identifier")
        st_code = first("status")
        budget_eur, budget_summary = _parse_budget_eur(first("budgetOverview"))
        desc = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", first("descriptionByte")))).strip()[:1500]
        rows.append({
            "identifier": ident,
            "title": first("title") or item.get("summary", ""),
            "status": STATUS_MAP.get(st_code, st_code),
            "call_identifier": first("callIdentifier"),
            "opening_date": first("startDate")[:10],
            "deadline_date": first("deadlineDate")[:10],
            "call_budget_eur": budget_eur,
            "budget_breakdown": budget_summary,
            "partner_search_open": first("allowPartnerSearch") == "true",
            "tags": (md.get("tags") or [])[:10],
            "description": desc,
            "topic_url": first("url") or (f"https://ec.europa.eu/info/funding-tenders/opportunities/portal/screen/opportunities/topic-details/{ident}" if ident else ""),
        })
    return {"source": "EU Funding & Tenders SEDIA API", "query": q, "count": len(rows), "results": rows}


@app.get("/v1/eu-grants/search", dependencies=[Depends(verify_rapidapi_secret)], tags=["EU Horizon Grants"])
async def eu_grants_search(
    q: str = Query("artificial intelligence", description="Keyword or '***' for all active grants"),
    status: str = Query("open,forthcoming", description="Comma-separated: open, forthcoming, closed"),
    limit: int = Query(15, ge=1, le=50),
    page: int = Query(1, ge=1, le=50),
):
    return await asyncio.to_thread(_eu_grants_sync, q, status, limit, page)


# ---------------------------------------------------------------------------
# PUBLIC LANDING & HEALTH
# ---------------------------------------------------------------------------
@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "service": "swiss-data-tools-api", "engines": 5}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def root():
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Swiss Data Tools API Suite — Meilen, Switzerland</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#0f172a;line-height:1.6}
h1{font-size:1.9rem;margin-bottom:.25rem} .sub{color:#475569;margin-top:0}
.card{border:1px solid #e2e8f0;border-radius:12px;padding:16px 20px;margin:14px 0;background:#f8fafc}
code{background:#e2e8f0;padding:2px 6px;border-radius:6px;font-size:.9em}
a{color:#2563eb;text-decoration:none} a:hover{text-decoration:underline}
</style></head><body>
<h1>Swiss &amp; EU Public Data &amp; Compliance API Suite</h1>
<p class="sub">Zero-proxy, real-time B2B data APIs engineered in Meilen, Switzerland &middot; <a href="/docs">Interactive OpenAPI Docs (/docs)</a> &middot; <a href="https://apify.com/swiss_data_tools">Apify Store</a></p>
<div class="card"><strong>1. Swiss Zefix + UID KYB Register:</strong> <code>GET /v1/swiss-zefix/search?q=Roche&amp;canton=BS</code></div>
<div class="card"><strong>2. GDPR / DSGVO / revDSG &amp; Google Fonts Auditor:</strong> <code>GET /v1/gdpr-audit/scan?url=https://example.ch</code></div>
<div class="card"><strong>3. TED Europa Public Procurement v3:</strong> <code>GET /v1/ted-europa/tenders?countries=CHE,DEU&amp;q=software</code></div>
<div class="card"><strong>4. openFDA Recalls Enforcement Monitor:</strong> <code>GET /v1/openfda/recalls?category=drug&amp;classification=Class%20I</code></div>
<div class="card"><strong>5. EU Funding &amp; Horizon Europe Grants:</strong> <code>GET /v1/eu-grants/search?q=AI&amp;status=open</code></div>
<p style="font-size:.9rem;color:#64748b">Custom integrations &amp; DACH automation: <a href="mailto:gogoswwiss@gmail.com">gogoswwiss@gmail.com</a> &middot; <a href="https://www.malt.com/profile/denyslebediev">Malt</a> &middot; <a href="https://www.freelancermap.ch/profil/denys-lebediev">freelancermap.ch</a></p>
</body></html>"""
