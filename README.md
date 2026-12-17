# Swiss & EU Public Data & Compliance API Suite

Production-ready, zero-proxy **FastAPI** serverless microservice deployed on Vercel, unifying five official European, Swiss, and U.S. public data & compliance engines:

1. **Swiss Zefix Commercial Register & UID KYB** (`GET /v1/swiss-zefix/search`) — live Swiss Federal Office of Justice (`ZefixREST`) search, canton detection, full address, purpose, audit firms, and SHAB/SOGC gazette mutations.
2. **GDPR / DSGVO / Swiss revDSG & Google Fonts Auditor** (`GET /v1/gdpr-audit/scan`) — detects external Google Fonts IP leaks, missing CMP banners, trackers, SSL expiry, 6 HTTP security headers, CMS/WordPress plugins, and exposed `/xmlrpc.php`.
3. **TED Europa Public Procurement v3** (`GET /v1/ted-europa/tenders`) — official EU public tenders with buyer contacts, CPV filters, deadlines, estimated contract values, and submission URLs.
4. **openFDA Recalls Enforcement Monitor** (`GET /v1/openfda/recalls`) — real-time FDA Drug, Medical Device, and Food enforcement recalls filtered by Class I/II/III and date window.
5. **EU Funding & Horizon Europe Grants (SEDIA)** (`GET /v1/eu-grants/search`) — live European Commission calls with EUR budgets, deadlines, and partner-search flags.

## Also Available as Apify Store Actors & MCP Tools
- Storefront: [apify.com/swiss_data_tools](https://apify.com/swiss_data_tools)
- Interactive Swagger docs: `/docs`
- Optional RapidAPI protection: set `RAPIDAPI_PROXY_SECRET` in Vercel Environment Variables to require `X-RapidAPI-Proxy-Secret` on all `/v1/*` routes.

## Author & Custom DACH Automation
Engineered in Meilen, Switzerland by **Denys Lebediev**
- Malt: [malt.com/profile/denyslebediev](https://www.malt.com/profile/denyslebediev)
- freelancermap.ch: [freelancermap.ch/profil/denys-lebediev](https://www.freelancermap.ch/profil/denys-lebediev)
- ORCID: [0009-0008-1209-5752](https://orcid.org/0009-0008-1209-5752)
- Contact: `gogoswwiss@gmail.com`
