#!/usr/bin/env python3
"""
Swiss & EU Public Data & Compliance MCP Server (stdio JSON-RPC 2.0, zero external dependencies).
Exposes 6 live Swiss/EU public data & compliance tools for Claude Desktop, Cursor, Windsurf,
Antigravity, and custom MCP clients:
  1. swiss_zefix_search            — Swiss Commercial Register (Zefix) + CHE-UID KYB
  2. swiss_building_energy_lookup  — Swiss BFS GWR Heating + BFE Sonnendach.ch Solar Potential
  3. gdpr_website_audit            — GDPR / DSGVO / Swiss revDSG & Google Fonts Security Auditor
  4. ted_europa_tenders            — Official EU Public Procurement (TED Europa API v3)
  5. openfda_recalls               — U.S. FDA Drug / Device / Food Recalls Monitor
  6. eu_horizon_grants             — European Commission SEDIA / Horizon Europe Grants
"""
from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request

BASE_URL = os.getenv("SWISS_DATA_API_URL", "https://swiss-data-tools-api.vercel.app").rstrip("/")
RAPIDAPI_KEY = os.getenv("RAPIDAPI_KEY", "").strip()

READ_ONLY_PUBLIC_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

TOOLS = [
    {
        "name": "swiss_zefix_search",
        "description": "Search the official Swiss Commercial Register (ZefixREST) and enrich companies with CHE-UID, canton, legal form, full address, purpose, audit firms, and SHAB history.",
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "Swiss Zefix Commercial Register & UID Search"},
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
        "description": "Look up Swiss building energy intelligence from official BFS GWR & BFE Sonnendach.ch by address or EGID: construction year, heating generator/fuel (oil/gas/heat pump retrofit candidate), heating demand kWh/yr, and solar PV yield kWh/yr.",
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "Swiss Building Energy & Solar Lookup"},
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
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "GDPR / DSGVO / Swiss revDSG Website Auditor"},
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
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "TED Europa Public Procurement Tenders"},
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
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "openFDA Recalls Monitor"},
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
        "annotations": {**READ_ONLY_PUBLIC_ANNOTATIONS, "title": "EU Funding & Horizon Europe Grants"},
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

ENDPOINT_MAP = {
    "swiss_zefix_search": "/v1/swiss-zefix/search",
    "swiss_building_energy_lookup": "/v1/swiss-building-energy/lookup",
    "gdpr_website_audit": "/v1/gdpr-audit/scan",
    "ted_europa_tenders": "/v1/ted-europa/tenders",
    "openfda_recalls": "/v1/openfda/recalls",
    "eu_horizon_grants": "/v1/eu-grants/search",
}


def call_tool(name: str, args: dict) -> dict:
    if name not in ENDPOINT_MAP:
        raise ValueError(f"Unknown tool: {name}")
    params = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in (args or {}).items() if v is not None and v != ""}
    url = f"{BASE_URL}{ENDPOINT_MAP[name]}" + (f"?{urllib.parse.urlencode(params)}" if params else "")
    headers = {"User-Agent": "SwissDataToolsMCP/1.2.1", "Accept": "application/json"}
    if RAPIDAPI_KEY:
        headers["X-RapidAPI-Key"] = RAPIDAPI_KEY
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode("utf-8"))


def send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        mid = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "swiss-data-tools-mcp", "version": "1.2.1"},
                },
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            try:
                data = call_tool(tname, targs)
                send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}]},
                })
            except Exception as exc:
                send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {"isError": True, "content": [{"type": "text", "text": f"Error: {exc}"}]},
                })
        elif mid is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}})


if __name__ == "__main__":
    main()
