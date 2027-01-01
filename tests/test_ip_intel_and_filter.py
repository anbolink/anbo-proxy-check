"""Unit tests for IP intelligence normalization, filtering, exports, and HTML reports."""

from __future__ import annotations

import json
import unittest

from proxy_check_cli.filter import (
    compute_latency_stats,
    filter_check_results,
    format_export,
    sort_check_results,
)
from proxy_check_cli.ip_intel import (
    analyze_rdns,
    classify_ip_profile,
    compute_ip_grade,
    extract_ip_intel,
    mask_ip_address,
    resolve_provider_endpoints,
)
from proxy_check_cli.parser import mask_proxy, parse_proxy_spec
from proxy_check_cli.report import render_html_report


class TestIpIntelAndFilter(unittest.TestCase):
    def test_provider_resolution_and_extraction(self) -> None:
        auto = resolve_provider_endpoints("auto", "73.15.1.1")
        self.assertEqual([e["provider"] for e in auto], ["ipquery", "ipwho", "ip-api"])

        ipquery = extract_ip_intel(
            {
                "ip": "73.15.1.1",
                "location": {"country_code": "us", "city": "Denver", "state": "CO"},
                "isp": {"asn": "AS7922", "isp": "Comcast Cable", "org": "Comcast"},
                "risk": {"is_datacenter": False, "is_proxy": False, "risk_score": 4},
            }
        )
        self.assertEqual(ipquery["country"], "US")
        self.assertEqual(ipquery["asn"], "AS7922")
        self.assertEqual(ipquery["risk_flags"]["provider_score"], 4.0)

        ip_api = extract_ip_intel(
            {
                "query": "203.0.113.5",
                "countryCode": "DE",
                "city": "Frankfurt",
                "as": "AS24940 Hetzner Online GmbH",
                "hosting": True,
                "proxy": True,
            }
        )
        self.assertEqual(ip_api["ip"], "203.0.113.5")
        self.assertEqual(ip_api["asn"], "AS24940")
        self.assertTrue(ip_api["risk_flags"]["is_hosting"])
        self.assertTrue(ip_api["risk_flags"]["is_proxy"])

    def test_classification_rdns_grade_and_mask(self) -> None:
        self.assertEqual(
            analyze_rdns("c-73-15-1-1.hsd1.ca.comcast.net")["signal"], "residential"
        )
        self.assertEqual(
            analyze_rdns("ec2-1-2-3-4.compute-1.amazonaws.com")["signal"], "datacenter"
        )
        self.assertEqual(analyze_rdns("tor-exit.example.org")["signal"], "tor_proxy")

        res_profile = classify_ip_profile(
            {
                "country": "US",
                "isp": "Comcast Cable",
                "org": "Comcast",
                "asn": "AS7922",
                "risk_flags": {"is_hosting": False, "is_proxy": False},
            },
            rdns="c-73-15-1-1.hsd1.ca.comcast.net",
            rir_country="US",
        )
        self.assertTrue(res_profile["is_home_broadband"])
        self.assertTrue(res_profile["is_native"])
        self.assertEqual(compute_ip_grade(res_profile, ai={"passed": 6, "total": 6}), "S")

        dc_profile = classify_ip_profile(
            {
                "country": "SG",
                "isp": "Hetzner Online GmbH",
                "risk_flags": {"is_hosting": True, "is_tor": True},
            },
            rir_country="DE",
        )
        self.assertFalse(dc_profile["is_native"])
        self.assertIn(compute_ip_grade(dc_profile), ("D", "F"))

        clean_dc_profile = classify_ip_profile(
            {
                "country": "AU",
                "isp": "Cloudflare, Inc.",
                "org": "Cloudflare, Inc.",
                "asn": "AS13335",
                "risk_flags": {"is_hosting": True, "is_proxy": False, "provider_score": 0},
            },
            rir_country="AU",
        )
        self.assertEqual(clean_dc_profile["ip_category"], "datacenter")
        self.assertEqual(compute_ip_grade(clean_dc_profile, ai={"passed": 6, "total": 6}), "B")

        clean_vpn_profile = classify_ip_profile(
            {
                "country": "US",
                "isp": "Example ISP",
                "risk_flags": {"is_hosting": False, "is_proxy": True, "provider_score": 0},
            },
            rir_country="US",
        )
        self.assertEqual(clean_vpn_profile["ip_category"], "vpn_proxy")
        self.assertIn(compute_ip_grade(clean_vpn_profile), ("C", "D", "F"))

        self.assertEqual(mask_ip_address("73.15.1.10"), "73.15.*.*")
        self.assertTrue(mask_ip_address("2001:db8::1").startswith("2001:0db8:"))

    def test_filter_sort_stats_and_exports(self) -> None:
        s1 = parse_proxy_spec("socks5://u:secret1@1.1.1.1:1080")
        s2 = parse_proxy_spec("http://u:secret2@2.2.2.2:8080")
        rows = [
            {
                "mode": "direct",
                "proxy": "direct (no proxy)",
                "ok": True,
                "total_ms": 50,
                "ip": "198.51.100.1",
            },
            {
                "mode": "proxy",
                "proxy": mask_proxy(s1),
                "ok": True,
                "total_ms": 220,
                "ip": "73.15.1.1",
                "country": "US",
                "city": "LA",
                "asn": "AS7922",
                "isp": "Comcast <script>alert(1)</script>",
                "ip_category": "residential",
                "is_residential": True,
                "is_home_broadband": True,
                "is_native": True,
                "rir_country": "US",
                "risk": {"score": 5, "level": "low", "is_proxy": False},
                "grade": "S",
                "ai": {
                    "passed": 1,
                    "total": 1,
                    "services": [{"service": "openai", "label": "OpenAI", "ok": True}],
                },
            },
            {
                "mode": "proxy",
                "proxy": mask_proxy(s2),
                "ok": True,
                "total_ms": 90,
                "ip": "203.0.113.2",
                "country": "DE",
                "ip_category": "datacenter",
                "is_residential": False,
                "is_home_broadband": False,
                "is_native": False,
                "risk": {"score": 60, "level": "high", "is_proxy": True},
                "grade": "D",
                "ai": {
                    "passed": 0,
                    "total": 1,
                    "services": [{"service": "openai", "label": "OpenAI", "ok": False}],
                },
            },
        ]

        filtered = filter_check_results(
            rows,
            {
                "only_home": True,
                "only_native": True,
                "clean_only": True,
                "countries": ["US"],
                "require_ai": ["openai"],
            },
        )
        self.assertEqual(filtered["matched"], 1)
        self.assertEqual(filtered["filtered_out"], 1)
        self.assertEqual(filtered["results"][0]["mode"], "direct")

        sorted_lat = sort_check_results(rows, "latency")
        self.assertEqual(sorted_lat[1]["total_ms"], 90)
        sorted_risk = sort_check_results(rows, "risk")
        self.assertEqual(sorted_risk[1]["risk"]["score"], 5)

        stats = compute_latency_stats(rows)
        self.assertEqual(stats, {"min": 90, "avg": 155, "p50": 90, "p95": 220, "max": 220})

        spec_map = {mask_proxy(s1): s1, mask_proxy(s2): s2}
        url_out = format_export(filtered["results"], spec_map=spec_map, fmt="url")
        self.assertIn("socks5://u:secret1@1.1.1.1:1080", url_out)
        csv_out = format_export(filtered["results"], spec_map=spec_map, fmt="csv")
        self.assertIn("status,proxy,latency_ms", csv_out)
        self.assertNotIn("secret1", csv_out)
        jsonl_out = format_export(filtered["results"], spec_map=spec_map, fmt="jsonl")
        self.assertEqual(len(jsonl_out.strip().splitlines()), 2)
        parsed_json = json.loads(format_export(filtered["results"], fmt="json"))
        self.assertEqual(len(parsed_json), 2)

        html_out = render_html_report(rows)
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn("secret1", html_out)
        self.assertIn("anbolink.com/tools/proxy-check-cli", html_out)


if __name__ == "__main__":
    unittest.main()
