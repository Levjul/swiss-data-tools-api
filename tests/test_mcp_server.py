import io
import json
import unittest
from unittest.mock import MagicMock, patch

import mcp_server


EXPECTED_TOOLS = [
    "swiss_zefix_search",
    "swiss_building_energy_lookup",
    "gdpr_website_audit",
    "ted_europa_tenders",
    "openfda_recalls",
    "eu_horizon_grants",
]


def _mock_urlopen_response(payload: dict) -> MagicMock:
    cm = MagicMock()
    resp = MagicMock()
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


class TestSwissDataToolsMcpServer(unittest.TestCase):
    def test_all_six_tools_registered_with_boolean_annotations(self) -> None:
        names = [tool["name"] for tool in mcp_server.TOOLS]
        self.assertEqual(names, EXPECTED_TOOLS)
        self.assertEqual(set(mcp_server.ENDPOINT_MAP.keys()), set(EXPECTED_TOOLS))

        for tool in mcp_server.TOOLS:
            annotations = tool.get("annotations")
            self.assertIsInstance(annotations, dict, f"Missing annotations on {tool['name']}")
            for hint in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                self.assertIn(hint, annotations, f"Missing {hint} on {tool['name']}")
                self.assertIsInstance(annotations[hint], bool, f"{hint} must be bool on {tool['name']}")
            self.assertTrue(annotations["readOnlyHint"])
            self.assertFalse(annotations["destructiveHint"])
            self.assertTrue(annotations["idempotentHint"])
            self.assertTrue(annotations["openWorldHint"])

    @patch("mcp_server.urllib.request.urlopen")
    def test_swiss_zefix_search_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "swiss_zefix_search", "count": 1})
        out = mcp_server.call_tool("swiss_zefix_search", {"q": "Roche", "canton": "BS", "limit": 3})
        self.assertEqual(out["tool"], "swiss_zefix_search")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/swiss-zefix/search?", req.full_url)
        self.assertIn("q=Roche", req.full_url)
        self.assertIn("canton=BS", req.full_url)

    @patch("mcp_server.urllib.request.urlopen")
    def test_swiss_building_energy_lookup_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "swiss_building_energy_lookup", "egid": "2372863"})
        out = mcp_server.call_tool(
            "swiss_building_energy_lookup",
            {"address": "Bahnhofstrasse 1, 8001 Zuerich", "include_roof_segments": False},
        )
        self.assertEqual(out["egid"], "2372863")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/swiss-building-energy/lookup?", req.full_url)
        self.assertIn("include_roof_segments=false", req.full_url)

    @patch("mcp_server.urllib.request.urlopen")
    def test_gdpr_website_audit_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "gdpr_website_audit", "risk_score": 0})
        out = mcp_server.call_tool("gdpr_website_audit", {"url": "https://www.admin.ch", "check_wp_xmlrpc": True})
        self.assertEqual(out["risk_score"], 0)
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/gdpr-audit/scan?", req.full_url)
        self.assertIn("check_wp_xmlrpc=true", req.full_url)

    @patch("mcp_server.urllib.request.urlopen")
    def test_ted_europa_tenders_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "ted_europa_tenders", "tenders": []})
        out = mcp_server.call_tool("ted_europa_tenders", {"countries": "CHE,DEU", "days": 7, "limit": 5})
        self.assertEqual(out["tool"], "ted_europa_tenders")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/ted-europa/tenders?", req.full_url)
        self.assertIn("countries=CHE%2CDEU", req.full_url)

    @patch("mcp_server.urllib.request.urlopen")
    def test_openfda_recalls_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "openfda_recalls", "results": []})
        out = mcp_server.call_tool("openfda_recalls", {"category": "device", "classification": "Class I", "limit": 2})
        self.assertEqual(out["tool"], "openfda_recalls")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/openfda/recalls?", req.full_url)
        self.assertIn("category=device", req.full_url)

    @patch("mcp_server.urllib.request.urlopen")
    def test_eu_horizon_grants_dispatch(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_urlopen_response({"tool": "eu_horizon_grants", "grants": []})
        out = mcp_server.call_tool("eu_horizon_grants", {"q": "solar", "status": "open", "limit": 4})
        self.assertEqual(out["tool"], "eu_horizon_grants")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/v1/eu-grants/search?", req.full_url)
        self.assertIn("q=solar", req.full_url)

    def test_unknown_tool_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            mcp_server.call_tool("nonexistent_tool", {})

    def test_jsonrpc_stdio_initialize_and_tools_list(self) -> None:
        requests_ndjson = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"}) + "\n"
        )
        out_buf = io.StringIO()
        with patch("sys.stdin", io.StringIO(requests_ndjson)), patch("sys.stdout", out_buf):
            mcp_server.main()

        responses = [json.loads(line) for line in out_buf.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "swiss-data-tools-mcp")
        self.assertEqual(responses[1]["id"], 3)
        self.assertEqual(len(responses[1]["result"]["tools"]), 6)
        self.assertEqual(responses[2]["id"], 4)
        self.assertEqual(responses[2]["error"]["code"], -32601)


class TestRemoteStreamableHttpMcp(unittest.TestCase):
    def test_remote_mcp_handlers_initialize_list_and_call(self) -> None:
        import asyncio
        from api import index as api_index

        init_res = asyncio.run(
            api_index._handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        )
        self.assertEqual(init_res["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_res["result"]["serverInfo"]["version"], api_index.app.version)

        notif_res = asyncio.run(api_index._handle_mcp_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(notif_res)

        ping_res = asyncio.run(api_index._handle_mcp_message({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        self.assertEqual(ping_res["result"], {})

        list_res = asyncio.run(api_index._handle_mcp_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        tools = list_res["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], EXPECTED_TOOLS)
        for tool in tools:
            for hint in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                self.assertIsInstance(tool["annotations"][hint], bool)

        with patch.object(api_index, "_zefix_search_sync", return_value={"count": 1, "items": [{"name": "Roche"}]}) as mock_zefix:
            call_res = asyncio.run(
                api_index._handle_mcp_message({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "swiss_zefix_search", "arguments": {"q": "Roche", "limit": 2}},
                })
            )
            mock_zefix.assert_called_once()
            self.assertFalse(call_res["result"]["isError"])
            self.assertEqual(call_res["result"]["structuredContent"]["count"], 1)

    def test_pruefwerk_pdf_report_generation_de_and_en(self) -> None:
        from api import index as api_index

        sample_audit = {
            "input_url": "https://example.ch",
            "final_url": "https://example.ch/",
            "reachable": True,
            "http_status": 200,
            "https_enforced": True,
            "ssl_valid": True,
            "ssl_days_remaining": 75,
            "external_google_fonts_loaded": True,
            "external_google_fonts_count": 2,
            "external_google_fonts_sample": ["https://fonts.googleapis.com/css2?family=Inter"],
            "consent_banner_detected": [],
            "third_party_trackers_in_html": ["Google Analytics / GTM"],
            "has_impressum_link": True,
            "has_privacy_policy_link": True,
            "cms_detected": "WordPress",
            "wordpress_xmlrpc_exposed": True,
            "missing_security_headers": ["Strict-Transport-Security", "Content-Security-Policy"],
            "compliance_risk_score": 65,
            "risk_level": "HIGH",
            "issues_summary": [
                "External Google Fonts loaded (2 refs) - GDPR/DSGVO IP leak risk",
                "Third-party trackers present without recognizable CMP banner: Google Analytics / GTM",
                "WordPress /xmlrpc.php endpoint enabled",
            ],
        }
        import re
        import zlib

        for lang in ("de", "en"):
            raw_pdf = api_index._build_pruefwerk_pdf(sample_audit, lang=lang)
            self.assertTrue(raw_pdf.startswith(b"%PDF-"), f"Invalid PDF header for {lang}")
            self.assertGreater(len(raw_pdf), 1500)
            streams = re.findall(rb"stream\r?\n(.*?)\r?\nendstream", raw_pdf, re.S)
            self.assertGreaterEqual(len(streams), 1)
            decompressed = b"".join(zlib.decompress(s) for s in streams)
            self.assertNotIn("ß".encode("latin-1"), decompressed)
            self.assertIn(b"kontakt@pruefwerk.ch", decompressed)


if __name__ == "__main__":
    unittest.main()
