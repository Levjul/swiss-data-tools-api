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
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fpdf import FPDF

app = FastAPI(
    title="Swiss & EU Public Data & Compliance API Suite",
    description=(
        "High-margin, zero-proxy REST APIs + Remote Streamable HTTP MCP Server built in Switzerland (Meilen, ZH): "
        "1) Swiss Zefix Commercial Register + UID KYB Enrichment, "
        "2) GDPR / DSGVO / Swiss revDSG & Google Fonts Website Security Auditor, "
        "3) TED Europa Public Procurement & EU Tenders v3, "
        "4) openFDA Drug / Device / Food Recalls Monitor, "
        "5) EU Funding & Horizon Europe Grants (SEDIA), "
        "6) Swiss Building Energy, Heating & Solar Intelligence (BFS GWR + BFE Sonnendach.ch)."
    ),
    version="1.3.2",
)

PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "https://api.lebediev.ch").rstrip("/")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Mcp-Session-Id", "Content-Disposition"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    return response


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


_AUDIT_CACHE: dict[tuple[str, bool], tuple[float, dict]] = {}
_AUDIT_CACHE_TTL_SEC = 300.0
_AUDIT_CACHE_MAX = 128


def _gdpr_audit_sync(raw_url: str, check_wp_xmlrpc: bool = True, fresh: bool = False) -> dict:
    u = raw_url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    parsed = urllib.parse.urlparse(u)
    host = parsed.hostname or ""
    _assert_public_host(host)

    cache_key = (u.lower(), bool(check_wp_xmlrpc))
    now_mono = time.monotonic()
    if not fresh:
        cached = _AUDIT_CACHE.get(cache_key)
        if cached and (now_mono - cached[0]) < _AUDIT_CACHE_TTL_SEC:
            return cached[1]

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
    result = {
        "input_url": raw_url, "final_url": final_url, "reachable": True, "http_status": status_code,
        "https_enforced": https_enforced, "ssl_valid": ssl_valid, "ssl_days_remaining": ssl_days, "ssl_issuer": ssl_issuer,
        "external_google_fonts_loaded": bool(gfont_urls), "external_google_fonts_count": len(gfont_urls),
        "external_google_fonts_sample": gfont_urls[:3], "consent_banner_detected": consent_tools,
        "third_party_trackers_in_html": trackers, "has_impressum_link": has_impressum, "has_privacy_policy_link": has_privacy,
        "cms_detected": cms, "wordpress_plugins_detected": wp_plugins[:15], "wordpress_xmlrpc_exposed": xmlrpc_exposed,
        "missing_security_headers": missing_headers, "compliance_risk_score": risk_score, "risk_level": risk_level,
        "issues_summary": issues,
    }
    if len(_AUDIT_CACHE) >= _AUDIT_CACHE_MAX:
        oldest_key = min(_AUDIT_CACHE.items(), key=lambda kv: kv[1][0])[0]
        _AUDIT_CACHE.pop(oldest_key, None)
    _AUDIT_CACHE[cache_key] = (time.monotonic(), result)
    return result


def _pdf_safe(text: str, max_len: int = 240) -> str:
    s = str(text or "")
    for src, dst in (
        ("ß", "ss"),
        ("\u2014", "-"),
        ("\u2013", "-"),
        ("\u2212", "-"),
        ("\u2018", "'"),
        ("\u2019", "'"),
        ("\u201c", '"'),
        ("\u201d", '"'),
        ("\u2026", "..."),
        ("\u2022", "*"),
        ("\u00a0", " "),
        ("\u2192", "->"),
    ):
        s = s.replace(src, dst)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 3].rstrip() + "..."
    return s.encode("latin-1", "replace").decode("latin-1")


def _localize_issue_de(issue: str) -> str:
    s = str(issue or "")
    if s.startswith("External Google Fonts loaded"):
        m = re.search(r"\((\d+)", s)
        n = m.group(1) if m else "1+"
        return f"Externe Google Fonts erkannt ({n} Referenz/en) - unbemerkte US-IP-Übertragung (CH-revDSG / DSGVO Risiko)."
    if s.startswith("Third-party trackers present without recognizable CMP banner:"):
        tail = s.split(":", 1)[1].strip()
        return f"Drittanbieter-Tracker ohne erkennbares Consent-Banner (CMP): {tail}."
    if s.startswith("Missing ") and "HTTP security headers" in s:
        m = re.search(r"Missing (\d+/6) HTTP security headers \(([^)]+)\)", s)
        if m:
            return f"Fehlende HTTP-Sicherheitsheader ({m.group(1)}): {m.group(2)}."
    if s.startswith("Missing HTTP security headers:"):
        tail = s.split(":", 1)[1].strip()
        return f"Fehlende HTTP-Sicherheitsheader: {tail}."
    if s.startswith("No clear Privacy Policy"):
        return "Kein klar erkennbarer Link zur Datenschutzerklärung auf der Startseite gefunden."
    if s.startswith("No clear Impressum"):
        return "Kein klar erkennbarer Impressum-Link auf der Startseite gefunden (Art. 3 UWG)."
    if s.startswith("WordPress /xmlrpc.php"):
        return "WordPress /xmlrpc.php Endpunkt öffentlich erreichbar (Brute-Force- / DDoS-Angriffsfläche)."
    if s.startswith("HTTPS not enforced"):
        return "Kein erzwungenes HTTPS (End-URL über unverschlüsseltes HTTP)."
    if s.startswith("SSL certificate invalid"):
        return "SSL-Zertifikat ungültig oder Port 443 nicht erreichbar."
    if s.startswith("SSL certificate expires soon"):
        return f"SSL-Zertifikat läuft bald ab ({s})."
    return s


def _build_pruefwerk_pdf(audit: dict, lang: str = "de") -> bytes:
    is_en = (lang or "de").lower().startswith("en")
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=False)
    pdf.add_page()

    # Top Swiss dark slate bar
    pdf.set_fill_color(17, 24, 39)
    pdf.rect(0, 0, 210, 4.5, style="F")

    # Swiss red emblem + crisp white cross
    pdf.set_fill_color(200, 30, 30)
    pdf.rect(15, 12, 10, 10, style="F")
    pdf.set_fill_color(255, 255, 255)
    pdf.rect(17.1, 16.0, 5.8, 2.0, style="F")
    pdf.rect(19.0, 14.1, 2.0, 5.8, style="F")

    # Brand header
    pdf.set_xy(28, 11.5)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(17, 24, 39)
    brand_txt = _pdf_safe("Prüfwerk")
    pdf.cell(pdf.get_string_width(brand_txt) + 2.5, 7, brand_txt, border=0)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(107, 114, 128)
    pdf.cell(45, 7.6, _pdf_safe("· pruefwerk.ch"), border=0)

    pdf.set_xy(28, 18.2)
    pdf.set_font("Helvetica", "", 9.2)
    pdf.set_text_color(75, 85, 99)
    subtitle = (
        "Technical Swiss revDSG & HTTP Security Express Report"
        if is_en
        else "Technischer CH-revDSG & HTTP-Security Kurzbericht"
    )
    pdf.cell(100, 5, _pdf_safe(subtitle), border=0)

    # Right metadata block
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pdf.set_xy(132, 11.5)
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(63, 4.3, _pdf_safe("8706 Meilen (ZH), Schweiz"), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(132)
    pdf.set_font("Helvetica", "", 8.2)
    pdf.set_text_color(107, 114, 128)
    pdf.cell(63, 4.2, _pdf_safe(("Date: " if is_en else "Datum: ") + now_str), align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(132)
    pdf.cell(63, 4.2, _pdf_safe("Server: Genf (CH) · api.lebediev.ch"), align="R")

    # Divider line
    pdf.set_draw_color(229, 231, 235)
    pdf.set_line_width(0.35)
    pdf.line(15, 26.5, 195, 26.5)

    # Risk summary banner
    score = int(audit.get("compliance_risk_score") or 0)
    level = str(audit.get("risk_level") or ("HIGH" if score >= 45 else ("MEDIUM" if score >= 20 else "LOW")))
    if score >= 45:
        accent_rgb, pill_bg, pill_fg = (185, 28, 28), (254, 242, 242), (153, 27, 27)
        lvl_label = "HIGH RISK" if is_en else "HOHES RISIKO"
    elif score >= 20:
        accent_rgb, pill_bg, pill_fg = (180, 83, 9), (255, 251, 235), (146, 64, 14)
        lvl_label = "MEDIUM RISK" if is_en else "MITTLERES RISIKO"
    else:
        accent_rgb, pill_bg, pill_fg = (6, 95, 70), (236, 253, 245), (6, 95, 70)
        lvl_label = "LOW RISK" if is_en else "GERINGES RISIKO"

    y_ban = 31.0
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.rect(15, y_ban, 180, 23, style="DF")
    pdf.set_fill_color(*accent_rgb)
    pdf.rect(15, y_ban, 2.2, 23, style="F")

    final_url = str(audit.get("final_url") or audit.get("input_url") or "")
    http_st = audit.get("http_status")
    cms_raw = str(audit.get("cms_detected") or "Unknown")
    cms = ("Static / Custom" if is_en else "Statisch / Standard") if cms_raw == "Unknown" else cms_raw
    ssl_days = audit.get("ssl_days_remaining")
    ssl_txt = (f"SSL {ssl_days}d" if ssl_days is not None else ("SSL n/a" if is_en else "SSL k.A."))
    meta_line = f"HTTP {http_st or '-'}  ·  CMS: {cms}  ·  {ssl_txt}"

    pdf.set_xy(20.5, y_ban + 3.0)
    pdf.set_font("Helvetica", "", 8.0)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(115, 4.2, _pdf_safe("AUDITED WEBSITE" if is_en else "GEPRÜFTE WEBSITE"))
    pdf.set_xy(20.5, y_ban + 7.5)
    pdf.set_font("Helvetica", "B", 11.2)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(116, 6.0, _pdf_safe(final_url, max_len=66))
    pdf.set_xy(20.5, y_ban + 14.5)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(75, 85, 99)
    pdf.cell(116, 4.8, _pdf_safe(meta_line, max_len=80))

    # Score pill on right
    pdf.set_fill_color(*pill_bg)
    pdf.set_draw_color(*accent_rgb)
    pdf.rect(142, y_ban + 4.0, 48, 15, style="DF")
    pdf.set_xy(142, y_ban + 5.2)
    pdf.set_font("Helvetica", "B", 13.0)
    pdf.set_text_color(*pill_fg)
    pdf.cell(48, 6.5, f"{score} / 100", align="C")
    pdf.set_xy(142, y_ban + 12.0)
    pdf.set_font("Helvetica", "B", 7.6)
    pdf.cell(48, 4.5, _pdf_safe(lvl_label), align="C")

    # 2x3 Metric Cards Grid
    gfonts_cnt = int(audit.get("external_google_fonts_count") or 0)
    missing_hdrs = list(audit.get("missing_security_headers") or [])
    present_hdrs = max(0, 6 - len(missing_hdrs))
    trackers = list(audit.get("third_party_trackers_in_html") or [])
    cmps = list(audit.get("consent_banner_detected") or [])
    has_imp = bool(audit.get("has_impressum_link"))
    has_priv = bool(audit.get("has_privacy_policy_link"))
    xmlrpc = bool(audit.get("wordpress_xmlrpc_exposed"))

    yes_s = "Yes" if is_en else "Ja"
    no_s = "No" if is_en else "Nein"
    cards = [
        (
            "EXTERNAL GOOGLE FONTS" if is_en else "EXTERNE GOOGLE FONTS",
            (f"{gfonts_cnt} ref(s) - US IP leak" if is_en else f"{gfonts_cnt} Referenz(en) - US-IP-Abfluss")
            if gfonts_cnt
            else ("0 detected (Clean)" if is_en else "0 erkannt (Sauber)"),
            gfonts_cnt == 0,
        ),
        (
            "HTTP SECURITY HEADERS" if is_en else "HTTP-SICHERHEITSHEADER",
            (f"{present_hdrs} / 6 active" if is_en else f"{present_hdrs} / 6 aktiv")
            + (f" ({', '.join(missing_hdrs[:2])}{'...' if len(missing_hdrs) > 2 else ''})" if missing_hdrs else " (100%)"),
            len(missing_hdrs) == 0,
        ),
        (
            "THIRD-PARTY TRACKERS" if is_en else "DRITTANBIETER-TRACKER",
            ", ".join(trackers[:3]) if trackers else ("0 detected (Clean)" if is_en else "0 erkannt (Sauber)"),
            len(trackers) == 0,
        ),
        (
            "CONSENT BANNER (CMP)" if is_en else "CONSENT-BANNER (CMP)",
            ", ".join(cmps[:2]) if cmps else (
                ("Not required (0 trackers)" if is_en else "Nicht erforderlich (0 Tracker)")
                if not trackers
                else ("None detected" if is_en else "Keines erkannt")
            ),
            bool(cmps) or not trackers,
        ),
        (
            "LEGAL LINKS (UWG / revDSG)" if is_en else "PFLICHTLINKS (UWG / revDSG)",
            (f"Imprint: {yes_s if has_imp else no_s}  ·  Privacy: {yes_s if has_priv else no_s}")
            if is_en
            else f"Impressum: {yes_s if has_imp else no_s}  ·  Datenschutz: {yes_s if has_priv else no_s}",
            has_imp and has_priv,
        ),
        (
            "TLS / WORDPRESS HARDENING" if is_en else "TLS / WORDPRESS-SCHUTZ",
            (
                f"HTTPS: {yes_s if audit.get('https_enforced') else no_s}  ·  xmlrpc: "
                + ("EXPOSED" if xmlrpc else "OK")
            ),
            bool(audit.get("https_enforced")) and not xmlrpc,
        ),
    ]

    y_grid = 59.0
    cw, ch, gap_x, gap_y = 88.0, 17.5, 4.0, 3.5
    for idx, (label, val, is_ok) in enumerate(cards):
        col = idx % 2
        row = idx // 2
        x = 15.0 + col * (cw + gap_x)
        y = y_grid + row * (ch + gap_y)
        pdf.set_fill_color(249, 250, 251)
        pdf.set_draw_color(229, 231, 235)
        pdf.rect(x, y, cw, ch, style="DF")
        pdf.set_fill_color(6, 95, 70) if is_ok else pdf.set_fill_color(185, 28, 28)
        pdf.rect(x, y, 1.5, ch, style="F")

        pdf.set_xy(x + 4.0, y + 2.5)
        pdf.set_font("Helvetica", "B", 7.4)
        pdf.set_text_color(107, 114, 128)
        pdf.cell(cw - 6, 4.0, _pdf_safe(label, max_len=48))
        pdf.set_xy(x + 4.0, y + 7.4)
        pdf.set_font("Helvetica", "B" if not is_ok else "", 8.8)
        pdf.set_text_color(17, 24, 39) if is_ok else pdf.set_text_color(153, 27, 27)
        pdf.multi_cell(cw - 6.5, 4.3, _pdf_safe(val, max_len=78), align="L")

    # Findings Section
    y_find = 123.0
    pdf.set_xy(15, y_find)
    pdf.set_font("Helvetica", "B", 11.0)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(180, 6.0, _pdf_safe("Technical Findings" if is_en else "Konkrete technische Befunde"))

    issues_raw = list(audit.get("issues_summary") or [])
    y_cur = y_find + 8.0
    if not issues_raw:
        pdf.set_fill_color(236, 253, 245)
        pdf.set_draw_color(167, 243, 208)
        pdf.rect(15, y_cur, 180, 16, style="DF")
        pdf.set_xy(19, y_cur + 4.2)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(6, 95, 70)
        ok_msg = (
            "No critical revDSG, font-leak, or HTTP security header issues detected."
            if is_en
            else "Keine kritischen CH-revDSG-, Google-Fonts- oder HTTP-Header-Mängel erkannt."
        )
        pdf.cell(172, 5.5, _pdf_safe(ok_msg))
        pdf.set_xy(19, y_cur + 9.5)
        pdf.set_font("Helvetica", "", 8.4)
        pdf.set_text_color(55, 65, 81)
        ok_sub = (
            "All checked baseline technical privacy and security criteria passed cleanly."
            if is_en
            else "Alle geprüften technischen Basisanforderungen sind sauber erfüllt (0/100 Risiko)."
        )
        pdf.cell(172, 4.5, _pdf_safe(ok_sub))
    else:
        pdf.set_font("Helvetica", "", 8.9)
        pdf.set_text_color(31, 41, 55)
        for i, raw_issue in enumerate(issues_raw[:6], start=1):
            if y_cur > 184:
                break
            line_txt = raw_issue if is_en else _localize_issue_de(raw_issue)
            pdf.set_xy(15, y_cur)
            pdf.set_font("Helvetica", "B", 8.9)
            pdf.set_text_color(185, 28, 28)
            pdf.cell(7, 4.8, f"{i}.")
            pdf.set_font("Helvetica", "", 8.9)
            pdf.set_text_color(31, 41, 55)
            pdf.multi_cell(173, 4.8, _pdf_safe(line_txt, max_len=165), align="L")
            y_cur = pdf.get_y() + 1.4

        # Show sample external Google Font URLs if present and space allows
        gfont_sample = list(audit.get("external_google_fonts_sample") or [])
        if gfont_sample and y_cur < 194:
            pdf.set_xy(15, y_cur + 1.5)
            pdf.set_font("Helvetica", "B", 8.0)
            pdf.set_text_color(107, 114, 128)
            pdf.cell(180, 4.2, _pdf_safe("Detected external Google Fonts sample:" if is_en else "Nachgewiesene externe Google-Fonts-Referenz:"))
            y_cur = pdf.get_y() + 4.4
            pdf.set_font("Courier", "", 7.5)
            pdf.set_text_color(75, 85, 99)
            for sample_u in gfont_sample[:2]:
                if y_cur > 202:
                    break
                pdf.set_xy(17, y_cur)
                pdf.cell(176, 4.0, _pdf_safe(sample_u, max_len=105))
                y_cur += 4.0

    # Remediation Pricing & CTA Box (fixed position at bottom third)
    y_cta = 211.0
    pdf.set_draw_color(229, 231, 235)
    pdf.line(15, y_cta - 3.5, 195, y_cta - 3.5)

    pdf.set_xy(15, y_cta)
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(17, 24, 39)
    cta_title = (
        "Recommended Remediation - Fixed Swiss Pricing (CHF)"
        if is_en
        else "Empfohlene Behebung - Transparente Fixpreise in CHF"
    )
    pdf.cell(180, 5.5, _pdf_safe(cta_title))

    # Option A card
    y_box = y_cta + 7.5
    pdf.set_fill_color(249, 250, 251)
    pdf.set_draw_color(209, 213, 219)
    pdf.rect(15, y_box, 88, 36, style="DF")
    pdf.set_xy(19, y_box + 3.0)
    pdf.set_font("Helvetica", "B", 8.8)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(80, 4.5, _pdf_safe("Option A · Zero-Access Kit — CHF 220.-" if is_en else "Option A · Technik-Paket — CHF 220.-"))
    pdf.set_xy(19, y_box + 8.5)
    pdf.set_font("Helvetica", "", 8.0)
    pdf.set_text_color(75, 85, 99)
    opt_a = (
        "No admin passwords needed. Ready .zip with local .woff2 fonts, local-fonts.css, Apache/nginx 6/6 security headers, guide & free rescan."
        if is_en
        else "Keine Admin-Passwörter nötig. Fertiges .zip mit lokalen .woff2-Schriften, local-fonts.css, Apache/nginx 6/6-Headern, Anleitung & Gratis-Nachcheck."
    )
    pdf.multi_cell(80, 4.2, _pdf_safe(opt_a, max_len=190), align="L")

    # Option B featured card
    pdf.set_fill_color(255, 255, 255)
    pdf.set_draw_color(17, 24, 39)
    pdf.set_line_width(0.6)
    pdf.rect(107, y_box, 88, 36, style="DF")
    pdf.set_line_width(0.35)
    pdf.set_xy(111, y_box + 3.0)
    pdf.set_font("Helvetica", "B", 8.8)
    pdf.set_text_color(200, 30, 30)
    pdf.cell(80, 4.5, _pdf_safe("Option B · Turnkey Fix — CHF 350.-" if is_en else "Option B · Komplett-Einbau — CHF 350.-"))
    pdf.set_xy(111, y_box + 8.5)
    pdf.set_font("Helvetica", "", 8.0)
    pdf.set_text_color(55, 65, 81)
    opt_b = (
        "Full backup, complete font/tracker cleanup, 6/6 headers & WordPress hardening. Payment via Swiss QR-Invoice strictly after verified green rescan."
        if is_en
        else "Vollbackup, komplette Font-/Tracker-Bereinigung, 6/6 Header & WordPress-Schutz. Zahlung per Schweizer QR-Rechnung erst nach grünem Nachcheck."
    )
    pdf.multi_cell(80, 4.2, _pdf_safe(opt_b, max_len=190), align="L")

    # Direct Contact Strip
    pdf.set_fill_color(17, 24, 39)
    pdf.rect(15, y_box + 39.5, 180, 9.0, style="F")
    pdf.set_xy(19, y_box + 41.7)
    pdf.set_font("Helvetica", "B", 8.4)
    pdf.set_text_color(255, 255, 255)
    contact_strip = (
        "Direct Contact & Agency White-Label (from CHF 140.-): kontakt@pruefwerk.ch  |  https://pruefwerk.ch"
        if is_en
        else "Direktkontakt & Agentur-White-Label (ab CHF 140.-): kontakt@pruefwerk.ch  |  https://pruefwerk.ch"
    )
    pdf.cell(172, 4.6, _pdf_safe(contact_strip), align="C")

    # Footer & legal notice
    pdf.set_xy(15, 273.5)
    pdf.set_font("Helvetica", "B", 7.6)
    pdf.set_text_color(75, 85, 99)
    pdf.cell(180, 4.0, _pdf_safe("Prüfwerk - Denys Lebediev · Dipl. Bau-/HLK-Ingenieur & Python/Security-Spezialist · 8706 Meilen (ZH) · lebediev.ch"), align="C")
    pdf.set_xy(15, 278.0)
    pdf.set_font("Helvetica", "", 7.1)
    pdf.set_text_color(107, 114, 128)
    disclaimer = (
        "Passive, non-invasive technical audit without modifying the target system. Does not constitute legal counsel, but provides verifiable technical facts under Swiss revDSG."
        if is_en
        else "Passiver, nicht-invasiver Technik-Check ohne Eingriff in das Zielsystem. Ersetzt keine anwaltliche Rechtsberatung, liefert jedoch überprüfbare technische Fakten gemäss CH-revDSG."
    )
    pdf.multi_cell(180, 3.6, _pdf_safe(disclaimer, max_len=240), align="C")

    return bytes(pdf.output())


@app.get("/v1/gdpr-audit/scan", dependencies=[Depends(verify_rapidapi_secret)], tags=["GDPR / revDSG Security Auditor"])
async def gdpr_audit_scan(
    url: str = Query(..., description="Public website URL to audit (e.g. https://example.ch)"),
    check_wp_xmlrpc: bool = Query(True, description="Probe WordPress /xmlrpc.php if WordPress is detected"),
    fresh: bool = Query(False, description="Bypass 5-minute in-memory scan cache"),
):
    return await asyncio.to_thread(_gdpr_audit_sync, url, check_wp_xmlrpc, fresh)


@app.get("/v1/gdpr-audit/report.pdf", dependencies=[Depends(verify_rapidapi_secret)], tags=["GDPR / revDSG Security Auditor"])
async def gdpr_audit_report_pdf(
    url: str = Query(..., description="Public website URL to generate a 1-page Swiss Prüfwerk PDF report for"),
    lang: str = Query("de", pattern="^(de|en)$", description="Report language: 'de' (Swiss German, 0 ß) or 'en'"),
    check_wp_xmlrpc: bool = Query(True, description="Probe WordPress /xmlrpc.php if WordPress is detected"),
    fresh: bool = Query(False, description="Bypass 5-minute scan cache"),
):
    audit = await asyncio.to_thread(_gdpr_audit_sync, url, check_wp_xmlrpc, fresh)
    pdf_bytes = await asyncio.to_thread(_build_pruefwerk_pdf, audit, lang)
    parsed = urllib.parse.urlparse(str(audit.get("final_url") or url))
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", (parsed.hostname or "website").lower())[:60].strip("._") or "website"
    fname = f"Pruefwerk_revDSG_Report_{safe_host}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "Cache-Control": "no-store",
        },
    )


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
# 6. SWISS BUILDING ENERGY, HEATING & SOLAR INTELLIGENCE (BFS GWR + SONNENDACH)
# ---------------------------------------------------------------------------
GWR_HEATING_GEN = {
    7400: "No heating (Kein Waermeerzeuger)",
    7410: "Heat pump — single building (Waermepumpe)",
    7411: "Heat pump — multiple buildings (Waermepumpe)",
    7420: "Solar thermal — single building (Thermische Solaranlage)",
    7421: "Solar thermal — multiple buildings",
    7430: "Boiler generic — single building (Heizkessel)",
    7431: "Boiler generic — multiple buildings",
    7432: "Boiler non-condensing — single building",
    7433: "Boiler non-condensing — multiple buildings",
    7434: "Boiler condensing — single building",
    7435: "Boiler condensing — multiple buildings",
    7436: "Stove / room heater (Ofen)",
    7440: "CHP plant — single building (WKK)",
    7441: "CHP plant — multiple buildings",
    7450: "Electric storage heater (Elektrospeicher)",
    7451: "Electric direct heater (Elektro-Direktheizung)",
    7452: "Electric boiler",
    7460: "Heat exchanger district heating — single building (Fernwaerme)",
    7461: "Heat exchanger district heating — multiple buildings",
    7499: "Other heating generator",
}
GWR_HOTWATER_GEN = {
    7600: "No hot water generator",
    7610: "Heat pump — single building (Waermepumpe)",
    7620: "Solar thermal — single building (Thermische Solaranlage)",
    7630: "Boiler generic — single building (Heizkessel)",
    7632: "Boiler non-condensing",
    7634: "Boiler condensing",
    7640: "CHP plant (WKK)",
    7650: "Central electric boiler (Elektroboiler)",
    7651: "Small electric boiler (Kleinboiler)",
    7660: "District heating (Fernwaerme)",
    7699: "Other hot water generator",
}
GWR_ENERGY_SOURCE = {
    7500: "None",
    7501: "Ambient air (Luft)",
    7510: "Geothermal generic (Erdwaerme)",
    7511: "Geothermal probe (Erdwaermesonde)",
    7512: "Geothermal register (Erdregister)",
    7513: "Water / groundwater / lake (Wasser)",
    7520: "Natural gas (Gas)",
    7530: "Heating oil (Heizoel)",
    7540: "Wood generic (Holz)",
    7541: "Wood logs (Stueckholz)",
    7542: "Wood pellets (Pellets)",
    7543: "Wood chips (Schnitzel)",
    7550: "Waste heat (Abwaerme)",
    7560: "Electricity (Elektrizitaet)",
    7570: "Solar thermal (Sonne thermisch)",
    7580: "District heating generic (Fernwaerme)",
    7581: "District heating high temp",
    7582: "District heating low temp",
    7598: "Undefined",
    7599: "Other energy source",
}
GWR_CATEGORY = {
    1010: "Provisional shelter",
    1020: "Residential building exclusively",
    1030: "Residential with secondary use",
    1040: "Partially residential building",
    1060: "Non-residential / commercial building",
    1080: "Special building",
}
GWR_STATUS = {
    1001: "Projected",
    1002: "Approved",
    1003: "Under construction",
    1004: "Existing",
    1005: "Not usable",
    1007: "Demolished",
    1008: "Not realized",
}
GEO_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; SwissDataToolsAPI/1.1)", "Accept": "application/json"}


def _geo_get(url: str, timeout: int = 15) -> dict:
    return json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=GEO_HEADERS), timeout=timeout).read())


def _swiss_building_energy_sync(address: str = "", egid: str = "", include_roof_segments: bool = False) -> dict:
    addr_clean = (address or "").strip()
    egid_clean = re.sub(r"[^0-9]", "", (egid or "").strip())
    matched_label = ""
    lat, lon, lv95_e, lv95_n = None, None, None, None

    if not egid_clean:
        if len(addr_clean) < 3:
            raise HTTPException(status_code=400, detail="Provide either 'address' (min 3 chars) or numeric 'egid'.")
        s_url = "https://api3.geo.admin.ch/rest/services/api/SearchServer?" + urllib.parse.urlencode({
            "lang": "de", "searchText": addr_clean, "type": "locations", "origins": "address", "sr": "2056", "limit": "3"
        })
        s_resp = _geo_get(s_url)
        results = s_resp.get("results") or []
        if not results:
            raise HTTPException(status_code=404, detail=f"No Swiss address match found for '{addr_clean}'.")
        a = results[0].get("attrs") or {}
        fid = str(a.get("featureId") or "")
        egid_clean = fid.split("_")[0] if fid else ""
        matched_label = re.sub(r"<[^>]+>", "", str(a.get("label") or "")).strip()
        lat, lon = a.get("lat"), a.get("lon")
        lv95_e, lv95_n = a.get("y"), a.get("x")
        if not egid_clean:
            raise HTTPException(status_code=404, detail=f"Address matched ('{matched_label}') but no GWR EGID returned.")

    g_url = "https://api3.geo.admin.ch/rest/services/ech/MapServer/find?" + urllib.parse.urlencode({
        "layer": "ch.bfs.gebaeude_wohnungs_register", "searchField": "egid", "searchText": egid_clean, "contains": "false", "returnGeometry": "false"
    })
    g_resp = _geo_get(g_url)
    g_list = g_resp.get("results") or []
    exact_g = [x for x in g_list if str((x.get("attributes") or {}).get("egid") or "") == egid_clean]
    g = ((exact_g or g_list)[0].get("attributes") or {}) if g_list else {}

    sol_url = "https://api3.geo.admin.ch/rest/services/api/MapServer/find?" + urllib.parse.urlencode({
        "layer": "ch.bfe.solarenergie-eignung-daecher", "searchField": "gwr_egid", "searchText": egid_clean, "contains": "false", "returnGeometry": "false"
    })
    sol_list = (_geo_get(sol_url)).get("results") or []

    total_roof_area_m2 = 0.0
    total_pv_kwh_year = 0.0
    total_pv_winter_kwh = 0.0
    total_pv_summer_kwh = 0.0
    total_pv_revenue_chf = 0.0
    total_thermal_kwh_year = 0.0
    best_class = 0
    best_class_en = ""
    heating_demand_kwh = None
    hotwater_demand_kwh = None
    segments = []

    for item in sol_list:
        sa = item.get("attributes") or {}
        area = float(sa.get("flaeche") or 0)
        pv = float(sa.get("stromertrag") or 0)
        pv_w = float(sa.get("stromertrag_winterhalbjahr") or 0)
        pv_s = float(sa.get("stromertrag_sommerhalbjahr") or 0)
        fin = float(sa.get("finanzertrag") or 0)
        thm = float(sa.get("waermeertrag") or 0)
        cls = int(sa.get("klasse") or 0)
        total_roof_area_m2 += area
        total_pv_kwh_year += pv
        total_pv_winter_kwh += pv_w
        total_pv_summer_kwh += pv_s
        total_pv_revenue_chf += fin
        total_thermal_kwh_year += thm
        if cls > best_class:
            best_class = cls
            parts = str(sa.get("klasse_text") or "").split("##")
            best_class_en = parts[3] if len(parts) >= 4 else (parts[0] if parts else "")
        if heating_demand_kwh is None and sa.get("bedarf_heizung") is not None:
            heating_demand_kwh = int(sa["bedarf_heizung"])
        if hotwater_demand_kwh is None and sa.get("bedarf_warmwasser") is not None:
            hotwater_demand_kwh = int(sa["bedarf_warmwasser"])
        if include_roof_segments:
            segments.append({
                "df_nummer": sa.get("df_nummer"),
                "area_m2": round(area, 2),
                "suitability_class": cls,
                "pv_kwh_year": round(pv, 1),
                "revenue_chf_year": round(fin, 2),
                "azimuth_deg": sa.get("ausrichtung"),
                "tilt_deg": sa.get("neigung"),
            })

    genh1 = g.get("genh1")
    gwaerzh1 = g.get("gwaerzh1")
    genw1 = g.get("genw1")
    gwaerzw1 = g.get("gwaerzw1")
    fossil_heating = genh1 in (7520, 7530)

    # Real-world Swiss HLK / building engineering advisory (urban derating, heritage & alternatives)
    zip_int = int(g.get("dplz4") or 0)
    build_year = g.get("gbauj")
    dense_core_zips = {8001, 8002, 8004, 8005, 3011, 4001, 4051, 1204, 1201, 6004, 9000}
    in_urban_core = zip_int in dense_core_zips
    likely_heritage_review = in_urban_core or (isinstance(build_year, int) and build_year <= 1950)
    pv_conservative_min = round(total_pv_kwh_year / 1.4, 1) if total_pv_kwh_year else 0.0
    pv_conservative_max = round(total_pv_kwh_year / 1.2, 1) if total_pv_kwh_year else 0.0

    eng_notes: list[str] = []
    alt_tech: list[str] = []
    if likely_heritage_review:
        eng_notes.append(
            "Historic/core-zone architectural constraints likely (Ortsbildschutz / Denkmalpflege): "
            "standard rack-mounted PV often requires municipal permit or building-integrated solar tiles (BIPV)."
        )
        alt_tech.append("Building-Integrated PV (BIPV / Indach-Solarziegel) or solar facade")
    if in_urban_core:
        eng_notes.append(
            "Dense city-center environment: apply 1.2x-1.4x engineering safety/soiling derating factor "
            "(lower atmospheric transparency & urban particulate buildup) and plan periodic or automated PV cleaning."
        )
    if fossil_heating:
        if (heating_demand_kwh or 0) >= 100000 or in_urban_core:
            alt_tech.extend([
                "District heating connection (Fernwaerme / Energieverbund)",
                "Water-source / geothermal heat pump (Seewasser- / Erdsonden-Waermepumpe)",
                "Exhaust-air / HVAC heat recovery (Waermerueckgewinnung)",
            ])
        else:
            alt_tech.extend([
                "Air-to-water or geothermal heat pump (Waermepumpe)",
                "Hybrid PV + heat-pump thermal storage",
            ])

    out = {
        "source": "Swiss Federal GeoAdmin API (BFS GWR + BFE Sonnendach.ch)",
        "query": {"address": addr_clean, "egid": egid_clean},
        "matched_address": matched_label or f"{g.get('strname_deinr') or ''}, {g.get('dplz4') or ''} {g.get('dplzname') or ''}".strip(", "),
        "building": {
            "egid": str(g.get("egid") or egid_clean),
            "egrid": g.get("egrid") or "",
            "canton": g.get("gdekt") or "",
            "municipality": g.get("ggdename") or "",
            "zip": g.get("dplz4"),
            "status_code": g.get("gstat"),
            "status_label": GWR_STATUS.get(g.get("gstat"), ""),
            "category_code": g.get("gkat"),
            "category_label": GWR_CATEGORY.get(g.get("gkat"), ""),
            "construction_year": g.get("gbauj"),
            "floors": g.get("gastw"),
            "footprint_area_m2": g.get("garea"),
            "energy_reference_area_m2": g.get("gebf"),
            "volume_m3": g.get("gvol"),
            "dwellings_count": g.get("ganzwhg"),
            "gwr_export_date": g.get("gexpdat") or "",
            "coordinates": {"lat": lat, "lon": lon, "lv95_e": lv95_e or g.get("gkode"), "lv95_n": lv95_n or g.get("gkodn")},
        },
        "hvac_heating": {
            "primary_generator_code": gwaerzh1,
            "primary_generator_label": GWR_HEATING_GEN.get(gwaerzh1, ""),
            "primary_energy_code": genh1,
            "primary_energy_label": GWR_ENERGY_SOURCE.get(genh1, ""),
            "heating_updated_date": g.get("gwaerdath1") or "",
            "hot_water_generator_code": gwaerzw1,
            "hot_water_generator_label": GWR_HOTWATER_GEN.get(gwaerzw1, ""),
            "hot_water_energy_code": genw1,
            "hot_water_energy_label": GWR_ENERGY_SOURCE.get(genw1, ""),
            "estimated_heating_demand_kwh_year": heating_demand_kwh,
            "estimated_hot_water_demand_kwh_year": hotwater_demand_kwh,
            "fossil_heating_retrofit_candidate": fossil_heating,
        },
        "solar_potential": {
            "roof_segments_count": len(sol_list),
            "total_roof_area_m2": round(total_roof_area_m2, 2),
            "best_suitability_class": best_class,
            "best_suitability_label": best_class_en,
            "total_pv_yield_kwh_year": round(total_pv_kwh_year, 1),
            "pv_winter_kwh": round(total_pv_winter_kwh, 1),
            "pv_summer_kwh": round(total_pv_summer_kwh, 1),
            "estimated_pv_revenue_chf_year": round(total_pv_revenue_chf, 2),
            "total_solar_thermal_kwh_year": round(total_thermal_kwh_year, 1),
        },
        "engineering_advisory": {
            "urban_core_zone": in_urban_core,
            "municipal_heritage_review_likely": likely_heritage_review,
            "recommended_safety_derating_factor": "1.2x-1.4x" if in_urban_core else "1.1x-1.2x",
            "conservative_pv_yield_kwh_year_range": [pv_conservative_min, pv_conservative_max],
            "notes": eng_notes,
            "alternative_technologies": alt_tech,
        },
    }
    if include_roof_segments:
        out["solar_potential"]["roof_segments"] = segments
    return out


@app.get("/v1/swiss-building-energy/lookup", dependencies=[Depends(verify_rapidapi_secret)], tags=["Swiss Building Energy & Solar"])
async def swiss_building_energy_lookup(
    address: str = Query("", description="Swiss street address (e.g. 'Bahnhofstrasse 1, 8001 Zuerich')"),
    egid: str = Query("", description="Optional Swiss Federal Building ID (EGID, e.g. '2372863')"),
    include_roof_segments: bool = Query(False, description="Include individual Sonnendach.ch roof facet array"),
):
    return await asyncio.to_thread(_swiss_building_energy_sync, address, egid, include_roof_segments)


# ---------------------------------------------------------------------------
# 7. REMOTE STREAMABLE HTTP MCP SERVER (POST /mcp + DISCOVERY CARD)
# ---------------------------------------------------------------------------
MCP_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

MCP_TOOLS = [
    {
        "name": "swiss_zefix_search",
        "description": "Search the official Swiss Commercial Register (ZefixREST) and enrich companies with CHE-UID, canton, legal form, full address, purpose, audit firms, and SHAB history.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "Swiss Zefix Commercial Register & UID Search"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Company name or Swiss UID (e.g. 'Roche' or 'CHE-344.557.924')"},
                "canton": {"type": "string", "description": "Optional 2-letter Swiss canton code (ZH, ZG, GE, BS, etc.)"},
                "legal_form": {"type": "string", "description": "Optional legal form (AG, GmbH, EIU, Verein, Stiftung)"},
                "limit": {"type": "integer", "default": 5},
            },
            "required": ["q"],
        },
    },
    {
        "name": "swiss_building_energy_lookup",
        "description": "Look up Swiss building energy intelligence from official BFS GWR & BFE Sonnendach.ch by address or EGID: construction year, heating generator/fuel, heating demand kWh/yr, solar PV yield kWh/yr, and HLK engineering advisory.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "Swiss Building Energy & Solar Lookup"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Swiss street address (e.g. 'Bahnhofstrasse 1, 8001 Zuerich')"},
                "egid": {"type": "string", "description": "Optional Swiss Federal Building ID (EGID)"},
                "include_roof_segments": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "gdpr_website_audit",
        "description": "Audit a public website for GDPR / DSGVO / Swiss revDSG compliance & security: external Google Fonts leaks, CMP consent banners, trackers, SSL expiry, 6 HTTP security headers, CMS/WordPress plugins, and /xmlrpc.php.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "GDPR / DSGVO / Swiss revDSG Website Auditor"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public website URL to audit (e.g. 'https://www.admin.ch')"},
                "check_wp_xmlrpc": {"type": "boolean", "default": True},
            },
            "required": ["url"],
        },
    },
    {
        "name": "ted_europa_tenders",
        "description": "Search active European & DACH public procurement tenders via official TED Europa API v3 with buyer emails, CPV codes, deadlines, and estimated contract values.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "TED Europa Public Procurement Tenders"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "default": ""},
                "countries": {"type": "string", "default": "CHE,DEU,AUT", "description": "Comma-separated ISO-3 country codes"},
                "cpv": {"type": "string", "default": ""},
                "days": {"type": "integer", "default": 14},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
    {
        "name": "openfda_recalls",
        "description": "Search U.S. FDA Drug, Medical Device, and Food recall enforcement reports via official openFDA API.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "openFDA Recalls Monitor"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "enum": ["drug", "device", "food"], "default": "drug"},
                "q": {"type": "string", "default": ""},
                "classification": {"type": "string", "default": "", "description": "Class I, Class II, or Class III"},
                "days": {"type": "integer", "default": 90},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
    {
        "name": "eu_horizon_grants",
        "description": "Search European Commission Funding & Tenders / Horizon Europe grant calls with EUR budgets, deadlines, and partner-search status.",
        "annotations": {**MCP_READ_ONLY_ANNOTATIONS, "title": "EU Funding & Horizon Europe Grants"},
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "default": "artificial intelligence"},
                "status": {"type": "string", "default": "open,forthcoming"},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
]


def _clamp_int(val, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


async def _dispatch_mcp_tool(tool_name: str, args: dict) -> dict:
    a = args if isinstance(args, dict) else {}
    if tool_name == "swiss_zefix_search":
        q = str(a.get("q") or "").strip()
        if not q:
            raise ValueError("Missing required parameter 'q'")
        return await asyncio.to_thread(
            _zefix_search_sync,
            q,
            True,
            (str(a["canton"]).strip() or None) if a.get("canton") else None,
            (str(a["legal_form"]).strip() or None) if a.get("legal_form") else None,
            _clamp_int(a.get("limit"), 5, 1, 25),
            True,
            False,
        )
    if tool_name == "swiss_building_energy_lookup":
        return await asyncio.to_thread(
            _swiss_building_energy_sync,
            str(a.get("address") or ""),
            str(a.get("egid") or ""),
            bool(a.get("include_roof_segments", False)),
        )
    if tool_name == "gdpr_website_audit":
        url = str(a.get("url") or "").strip()
        if not url:
            raise ValueError("Missing required parameter 'url'")
        return await asyncio.to_thread(
            _gdpr_audit_sync,
            url,
            bool(a.get("check_wp_xmlrpc", True)),
        )
    if tool_name == "ted_europa_tenders":
        return await asyncio.to_thread(
            _ted_search_sync,
            str(a.get("q") or ""),
            str(a.get("countries") or "CHE,DEU,AUT"),
            str(a.get("cpv") or ""),
            _clamp_int(a.get("days"), 14, 1, 365),
            _clamp_int(a.get("limit"), 10, 1, 25),
            1,
            "eng",
        )
    if tool_name == "openfda_recalls":
        return await asyncio.to_thread(
            _openfda_search_sync,
            str(a.get("category") or "drug"),
            str(a.get("q") or ""),
            str(a.get("classification") or ""),
            _clamp_int(a.get("days"), 90, 1, 1825),
            _clamp_int(a.get("limit"), 10, 1, 25),
        )
    if tool_name == "eu_horizon_grants":
        return await asyncio.to_thread(
            _eu_grants_sync,
            str(a.get("q") or "artificial intelligence"),
            str(a.get("status") or "open,forthcoming"),
            _clamp_int(a.get("limit"), 10, 1, 25),
            1,
        )
    raise ValueError(f"Unknown tool: {tool_name}")


async def _handle_mcp_message(msg: dict) -> Optional[dict]:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}}
    mid = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") or {}

    if method == "initialize":
        requested = str(params.get("protocolVersion") or "2025-03-26")
        supported = {"2025-03-26", "2024-11-05"}
        version = requested if requested in supported else "2025-03-26"
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "swiss-data-tools-mcp", "version": "1.3.2"},
            },
        }
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        try:
            data = await _dispatch_mcp_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
                    "structuredContent": data,
                    "isError": False,
                },
            }
        except HTTPException as he:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"isError": True, "content": [{"type": "text", "text": f"HTTP {he.status_code}: {he.detail}"}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"isError": True, "content": [{"type": "text", "text": f"Error: {exc}"}]},
            }
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


@app.post("/mcp", tags=["Remote MCP"])
async def mcp_streamable_http(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        )
    if isinstance(payload, list):
        if not payload:
            return JSONResponse(status_code=400, content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Empty batch"}})
        responses = []
        for item in payload:
            res = await _handle_mcp_message(item)
            if res is not None:
                responses.append(res)
        if not responses:
            return Response(status_code=202)
        return JSONResponse(content=responses)
    res = await _handle_mcp_message(payload)
    if res is None:
        return Response(status_code=202)
    return JSONResponse(content=res)


@app.get("/mcp", tags=["Remote MCP"])
@app.get("/.well-known/mcp/server-card.json", tags=["Remote MCP"])
async def mcp_discovery_card():
    return {
        "name": "io.github.Levjul/swiss-data-tools-mcp",
        "title": "Swiss & EU Public Data & Compliance MCP Server",
        "version": "1.3.2",
        "transport": "streamable-http",
        "protocolVersions": ["2025-03-26", "2024-11-05"],
        "endpoint": f"{PUBLIC_BASE_URL}/mcp",
        "repository": "https://github.com/Levjul/swiss-data-tools-api",
        "docs": f"{PUBLIC_BASE_URL}/docs",
        "website": "https://lebediev.ch",
        "tools_count": len(MCP_TOOLS),
        "tools": [{"name": t["name"], "description": t["description"], "annotations": t["annotations"]} for t in MCP_TOOLS],
    }


# ---------------------------------------------------------------------------
# PUBLIC LANDING & HEALTH
# ---------------------------------------------------------------------------
@app.get("/health", tags=["System"])
async def health():
    return {
        "status": "ok",
        "service": "swiss-data-tools-api",
        "version": "1.3.2",
        "engines": 6,
        "webmcp": "chrome-159-outputSchema",
        "remote_mcp": f"{PUBLIC_BASE_URL}/mcp",
    }


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def root():
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Swiss Data Tools API Suite — Meilen, Switzerland (WebMCP Chrome 159+ Ready)</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:880px;margin:40px auto;padding:0 20px;color:#0f172a;line-height:1.6}
h1{font-size:1.9rem;margin-bottom:.25rem} .sub{color:#475569;margin-top:0}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.82rem;font-weight:600;background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;margin-left:6px}
.badge.wait{background:#eff6ff;color:#1e40af;border-color:#bfdbfe}
.card{border:1px solid #e2e8f0;border-radius:12px;padding:16px 20px;margin:14px 0;background:#f8fafc}
code{background:#e2e8f0;padding:2px 6px;border-radius:6px;font-size:.9em}
a{color:#2563eb;text-decoration:none} a:hover{text-decoration:underline}
</style></head><body>
<h1>Swiss &amp; EU Public Data &amp; Compliance API Suite <span id="webmcpBadge" class="badge wait">WebMCP Chrome 159+ Spec Ready</span></h1>
<p class="sub">Zero-proxy, real-time B2B data APIs hosted in Geneva, Switzerland &middot; <a href="/docs">Interactive OpenAPI Docs (/docs)</a> &middot; <a href="https://lebediev.ch">lebediev.ch</a> &middot; <a href="https://pruefwerk.ch">pruefwerk.ch (CH-nDSG)</a> &middot; <a href="https://apify.com/swiss_data_tools">Apify Store</a></p>
<div class="card"><strong>1. Swiss Zefix + UID KYB Register:</strong> <code>GET /v1/swiss-zefix/search?q=Roche&amp;canton=BS</code></div>
<div class="card"><strong>2. GDPR / DSGVO / revDSG &amp; Google Fonts Auditor:</strong> <code>GET /v1/gdpr-audit/scan?url=https://example.ch</code></div>
<div class="card"><strong>3. TED Europa Public Procurement v3:</strong> <code>GET /v1/ted-europa/tenders?countries=CHE,DEU&amp;q=software</code></div>
<div class="card"><strong>4. openFDA Recalls Enforcement Monitor:</strong> <code>GET /v1/openfda/recalls?category=drug&amp;classification=Class%20I</code></div>
<div class="card"><strong>5. EU Funding &amp; Horizon Europe Grants:</strong> <code>GET /v1/eu-grants/search?q=AI&amp;status=open</code></div>
<div class="card"><strong>6. Swiss Building Energy, Heating &amp; Solar (BFS GWR + Sonnendach):</strong> <code>GET /v1/swiss-building-energy/lookup?address=Bahnhofstrasse%201,%208001%20Zuerich</code></div>
<p style="font-size:.9rem;color:#64748b">Native <strong>WebMCP</strong> (<code>document.modelContext.registerTool</code> with <code>outputSchema</code>) + <strong>Remote Streamable HTTP MCP</strong> (<code>POST /mcp</code> &middot; <a href="/.well-known/mcp/server-card.json">Server Card</a>) + stdio MCP (<a href="https://github.com/Levjul/swiss-data-tools-api">GitHub</a>) &middot; Swiss CH-nDSG audits: <a href="https://pruefwerk.ch">pruefwerk.ch</a> &middot; Contact: <a href="mailto:denys@lebediev.ch">denys@lebediev.ch</a> &middot; <a href="https://www.malt.com/profile/denyslebediev">Malt</a> &middot; <a href="https://www.freelancermap.ch/profil/denys-lebediev">freelancermap.ch</a></p>
<script>
(async function initWebMCP() {
  const badge = document.getElementById('webmcpBadge');
  if (!('modelContext' in document) || typeof document.modelContext.registerTool !== 'function') {
    return;
  }
  const tools = [
    {
      name: 'swiss_zefix_search',
      title: 'Swiss Zefix Commercial Register & UID KYB',
      description: 'Search official Swiss companies in the Federal Zefix commercial register with CHE-UID, legal form, canton, and status.',
      inputSchema: {
        type: 'object',
        properties: {
          q: { type: 'string', description: 'Company name or CHE-UID (e.g. Roche)' },
          canton: { type: 'string', description: 'Optional 2-letter Swiss canton code (e.g. ZH, BS, GE)' },
          limit: { type: 'integer', default: 10 }
        },
        required: ['q']
      },
      outputSchema: {
        type: 'object',
        properties: {
          count: { type: 'integer' },
          items: { type: 'array', items: { type: 'object' } }
        },
        required: ['count', 'items']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        const p = new URLSearchParams({ q: input.q, limit: String(input.limit || 10) });
        if (input.canton) p.set('canton', input.canton);
        const d = await (await fetch('/v1/swiss-zefix/search?' + p)).json();
        return { count: d.count || 0, items: d.items || [] };
      }
    },
    {
      name: 'gdpr_revdsg_website_audit',
      title: 'GDPR / DSGVO / Swiss revDSG Website Privacy & Security Auditor',
      description: 'Passively inspect a public website URL for external Google Fonts US IP leaks, third-party trackers without CMP consent, WordPress xmlrpc exposure, SSL validity, and HTTP security headers.',
      inputSchema: {
        type: 'object',
        properties: { url: { type: 'string', description: 'Public https:// URL to scan' } },
        required: ['url']
      },
      outputSchema: {
        type: 'object',
        properties: {
          final_url: { type: 'string' },
          compliance_risk_score: { type: 'integer' },
          risk_level: { type: 'string' },
          external_google_fonts_loaded: { type: 'boolean' },
          missing_security_headers: { type: 'array', items: { type: 'string' } },
          issues_summary: { type: 'array', items: { type: 'string' } }
        },
        required: ['compliance_risk_score', 'risk_level', 'issues_summary']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        return await (await fetch('/v1/gdpr-audit/scan?url=' + encodeURIComponent(input.url))).json();
      }
    },
    {
      name: 'ted_europa_tenders',
      title: 'TED Europa Public Procurement Tenders',
      description: 'Query official EU/EEA/Swiss public procurement notices from TED Europa Search API v3.',
      inputSchema: {
        type: 'object',
        properties: {
          countries: { type: 'string', default: 'CHE,DEU' },
          q: { type: 'string', default: 'software' },
          limit: { type: 'integer', default: 10 }
        }
      },
      outputSchema: {
        type: 'object',
        properties: { count: { type: 'integer' }, items: { type: 'array', items: { type: 'object' } } },
        required: ['count', 'items']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        const p = new URLSearchParams({ countries: input.countries || 'CHE,DEU', q: input.q || 'software', limit: String(input.limit || 10) });
        const d = await (await fetch('/v1/ted-europa/tenders?' + p)).json();
        return { count: d.count || 0, items: d.items || [] };
      }
    },
    {
      name: 'openfda_recalls',
      title: 'openFDA Drug, Medical Device & Food Recalls Monitor',
      description: 'Query official US FDA enforcement recalls by category (drug, device, food) and classification.',
      inputSchema: {
        type: 'object',
        properties: {
          category: { type: 'string', enum: ['drug', 'device', 'food'], default: 'drug' },
          classification: { type: 'string', default: 'Class I' },
          limit: { type: 'integer', default: 10 }
        }
      },
      outputSchema: {
        type: 'object',
        properties: { count: { type: 'integer' }, items: { type: 'array', items: { type: 'object' } } },
        required: ['count', 'items']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        const p = new URLSearchParams({ category: input.category || 'drug', classification: input.classification || 'Class I', limit: String(input.limit || 10) });
        const d = await (await fetch('/v1/openfda/recalls?' + p)).json();
        return { count: d.count || 0, items: d.items || [] };
      }
    },
    {
      name: 'eu_horizon_grants',
      title: 'EU Funding & Horizon Europe Grants Discovery',
      description: 'Search live open European Commission SEDIA / Horizon Europe grants and funding calls.',
      inputSchema: {
        type: 'object',
        properties: {
          q: { type: 'string', default: 'AI' },
          status: { type: 'string', default: 'open' },
          limit: { type: 'integer', default: 10 }
        }
      },
      outputSchema: {
        type: 'object',
        properties: { count: { type: 'integer' }, items: { type: 'array', items: { type: 'object' } } },
        required: ['count', 'items']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        const p = new URLSearchParams({ q: input.q || 'AI', status: input.status || 'open', limit: String(input.limit || 10) });
        const d = await (await fetch('/v1/eu-grants/search?' + p)).json();
        return { count: d.count || 0, items: d.items || [] };
      }
    },
    {
      name: 'swiss_building_energy_lookup',
      title: 'Swiss Building Heating, Solar & HLK Advisory Lookup',
      description: 'Look up any Swiss street address or Federal EGID in official BFS GWR + BFE Sonnendach.ch for heating system, energy source, rooftop PV kWh/year, and HVAC/HLK engineering constraints.',
      inputSchema: {
        type: 'object',
        properties: {
          address: { type: 'string', description: 'Swiss street address (e.g. Bahnhofstrasse 1, 8001 Zuerich)' },
          egid: { type: 'string', description: 'Optional Federal Building EGID' }
        }
      },
      outputSchema: {
        type: 'object',
        properties: {
          matched_address: { type: 'string' },
          building: { type: 'object' },
          hvac_heating: { type: 'object' },
          solar_potential: { type: 'object' },
          engineering_advisory: { type: 'object' }
        },
        required: ['matched_address', 'building', 'hvac_heating', 'solar_potential', 'engineering_advisory']
      },
      annotations: { readOnlyHint: true },
      async execute(input) {
        const p = new URLSearchParams();
        if (input.address) p.set('address', input.address);
        if (input.egid) p.set('egid', input.egid);
        return await (await fetch('/v1/swiss-building-energy/lookup?' + p)).json();
      }
    }
  ];
  let ok = 0;
  for (const t of tools) {
    try { await document.modelContext.registerTool(t); ok++; } catch (e) {}
  }
  if (ok > 0 && badge) {
    badge.className = 'badge';
    badge.textContent = `WebMCP Active: ${ok}/6 Tools Registered`;
  }
})();
</script>
</body></html>"""
