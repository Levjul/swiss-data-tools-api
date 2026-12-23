# Swiss & EU Public Data & Compliance API Suite + MCP Server

[![Sovereign Swiss API](https://img.shields.io/badge/Live%20API-Geneva%2C%20CH%20(api.lebediev.ch)-c81e1e)](https://api.lebediev.ch/docs)
[![Official MCP Registry](https://img.shields.io/badge/Official%20MCP%20Registry-ch.lebediev%2Fswiss--data--tools-0f4c81)](https://registry.modelcontextprotocol.io/v0/servers?search=ch.lebediev)
[![pruefwerk.ch](https://img.shields.io/badge/CH--nDSG%20Auditor-pruefwerk.ch-111827)](https://pruefwerk.ch)
[![Apify Store](https://img.shields.io/badge/Apify%20Store-5%20Actors-00b894)](https://apify.com/swiss_data_tools)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Levjul/swiss-data-tools-api)
[![M8ven Score](https://m8ven.ai/badge/mcp/levjul-swiss-data-tools-api-pvetf9?v=3720a7720ce11d585bab693ddb521d08)](https://m8ven.ai/mcp/levjul-swiss-data-tools-api-pvetf9?s=readme)

Production-ready, zero-proxy **FastAPI** microservice (hosted in **Geneva, Switzerland** on Infomaniak + Vercel serverless mirror) + standalone **Model Context Protocol (MCP) server** (`mcp_server.py`) unifying six official Swiss, European, and U.S. public data & compliance engines:

| # | Engine | REST Endpoint | RapidAPI Hub | Apify Store Actor |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Swiss Zefix + UID KYB** | `GET /v1/swiss-zefix/search` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/swiss-zefix-commercial-register-uid-kyb) | [Apify](https://apify.com/swiss_data_tools/swiss-zefix-company-uid-register-scraper) |
| 2 | **GDPR / DSGVO / revDSG Auditor** | `GET /v1/gdpr-audit/scan` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/gdpr-dsgvo-swiss-revdsg-website-security-auditor) | [Apify](https://apify.com/swiss_data_tools/gdpr-dsgvo-website-privacy-security-auditor) |
| 3 | **TED Europa Public Tenders v3** | `GET /v1/ted-europa/tenders` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/ted-europa-public-procurement-eu-tenders) | [Apify](https://apify.com/swiss_data_tools/ted-europa-public-procurement-scraper) |
| 4 | **openFDA Recalls Monitor** | `GET /v1/openfda/recalls` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/openfda-drug-medical-device-food-recalls-monitor) | [Apify](https://apify.com/swiss_data_tools/openfda-recalls-enforcement-monitor) |
| 5 | **EU Funding & Horizon Grants** | `GET /v1/eu-grants/search` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/eu-horizon-funding-grants-discovery-api) | [Apify](https://apify.com/swiss_data_tools/eu-funding-horizon-grants-scraper) |
| 6 | **Swiss Building Energy, Heating & Solar (GWR + Sonnendach.ch)** | `GET /v1/swiss-building-energy/lookup` | [RapidAPI](https://rapidapi.com/Go-qo1olrMmw/api/swiss-building-energy-heating-solar-intelligence-api) | — |

## Quick MCP Setup (Claude Desktop / Cursor / Windsurf / Antigravity)

### Option 1 — Zero-Install Remote Streamable HTTP MCP (Recommended · Geneva, Switzerland)
Connect directly to the Swiss-hosted MCP endpoint (discovery card at [`/.well-known/mcp/server-card.json`](https://api.lebediev.ch/.well-known/mcp/server-card.json)):

```json
{
  "mcpServers": {
    "swiss-data-tools": {
      "url": "https://api.lebediev.ch/mcp"
    }
  }
}
```

*(Serverless mirror also available at `https://swiss-data-tools-api.vercel.app/mcp`.)*

### Option 2 — Local stdio MCP (`Python 3.10+` stdlib only, zero packages)

```json
{
  "mcpServers": {
    "swiss-data-tools": {
      "command": "python",
      "args": ["mcp_server.py"]
    }
  }
}
```

## Live Interactive Portals & API Docs
- **Primary Swiss OpenAPI / Swagger UI (Geneva):** [api.lebediev.ch/docs](https://api.lebediev.ch/docs)
- **Live CH-nDSG & HTTP-Security Express Auditor:** [pruefwerk.ch](https://pruefwerk.ch)
- **Live Swiss Building Energy / HLK / Solar Portal:** [lebediev.ch](https://lebediev.ch)

## Author & Custom DACH Automation
Engineered in **8706 Meilen (Zurich), Switzerland** by **Denys Lebediev** (Dipl. Building/HVAC Engineer & Python/Data Specialist)
- Website: [lebediev.ch](https://lebediev.ch) · CH-nDSG Audits: [pruefwerk.ch](https://pruefwerk.ch)
- Malt: [malt.com/profile/denyslebediev](https://www.malt.com/profile/denyslebediev) · freelancermap.ch: [freelancermap.ch/profil/denys-lebediev](https://www.freelancermap.ch/profil/denys-lebediev)
- ORCID: [0009-0008-1209-5752](https://orcid.org/0009-0008-1209-5752)
- Contact: `denys@lebediev.ch` (B2B Audits: `kontakt@pruefwerk.ch`)
