"""Unit tests for proxy specification and IP list parsing."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from proxy_check_cli.parser import (
    format_proxy_export,
    format_proxy_url,
    load_ip_file,
    load_proxy_file,
    mask_proxy,
    parse_ip_list_text,
    parse_proxy_spec,
    parse_proxy_text,
)


class TestParser(unittest.TestCase):
    def test_url_formats(self) -> None:
        s5 = parse_proxy_spec("socks5://alice:s3cr3t@127.0.0.1:1080")
        self.assertEqual(s5.protocol, "socks5")
        self.assertEqual(s5.host, "127.0.0.1")
        self.assertEqual(s5.port, 1080)
        self.assertEqual(s5.username, "alice")
        self.assertEqual(s5.password, "s3cr3t")
        self.assertEqual(mask_proxy(s5), "socks5://alice:***@127.0.0.1:1080")
        self.assertEqual(
            format_proxy_url(s5, mask_password=False),
            "socks5://alice:s3cr3t@127.0.0.1:1080",
        )

        s5h = parse_proxy_spec("socks5h://bob:pw@proxy.example.com:9050")
        self.assertEqual(s5h.protocol, "socks5")
        self.assertTrue(s5h.remote_dns)
        self.assertEqual(mask_proxy(s5h), "socks5h://bob:***@proxy.example.com:9050")

        s4a = parse_proxy_spec("socks4a://user1@10.0.0.2:1081")
        self.assertEqual(s4a.protocol, "socks4a")
        self.assertEqual(s4a.username, "user1")
        self.assertIsNone(s4a.password)
        self.assertEqual(mask_proxy(s4a), "socks4a://user1@10.0.0.2:1081")

        hp = parse_proxy_spec("http://u:p%40ss@127.0.0.1:8080")
        self.assertEqual(hp.password, "p@ss")
        self.assertEqual(mask_proxy(hp), "http://u:***@127.0.0.1:8080")

        hps = parse_proxy_spec("https://127.0.0.1:8443")
        self.assertEqual(hps.protocol, "https")
        self.assertEqual(hps.port, 8443)

    def test_bare_and_ipv6_formats(self) -> None:
        bare = parse_proxy_spec("192.0.2.10:3128:usr:pw:extra", default_protocol="http")
        self.assertEqual(bare.protocol, "http")
        self.assertEqual(bare.host, "192.0.2.10")
        self.assertEqual(bare.port, 3128)
        self.assertEqual(bare.username, "usr")
        self.assertEqual(bare.password, "pw:extra")
        self.assertEqual(mask_proxy(bare), "http://usr:***@192.0.2.10:3128")
        self.assertEqual(
            format_proxy_export(bare, "hostport"), "192.0.2.10:3128:usr:pw:extra"
        )

        v6 = parse_proxy_spec("alice:secret@[2001:db8::1]:1080", default_protocol="socks5")
        self.assertTrue(v6.is_ipv6)
        self.assertEqual(v6.host, "2001:db8::1")
        self.assertEqual(v6.port, 1080)
        self.assertEqual(mask_proxy(v6), "socks5://alice:***@[2001:db8::1]:1080")

        v6_bare = parse_proxy_spec("[::1]:8888:u:p", default_protocol="http")
        self.assertEqual(v6_bare.host, "::1")
        self.assertEqual(v6_bare.port, 8888)
        self.assertEqual(v6_bare.password, "p")

    def test_invalid_specs(self) -> None:
        for bad in (
            "",
            "   ",
            "ftp://127.0.0.1:21",
            "socks5://127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
            "[2001:db8::1:1080",
            "[not-ipv6]:1080",
            "onlyhost",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_proxy_spec(bad)

    def test_text_and_file_loading(self) -> None:
        text = """
        # comment line
        
        socks5://127.0.0.1:1080
        http://u:p@127.0.0.1:8080
        """
        specs = parse_proxy_text(text)
        self.assertEqual(len(specs), 2)

        ip_text = """
        # sample IPs
        203.0.113.10
        2001:db8::42
        """
        ips = parse_ip_list_text(ip_text)
        self.assertEqual(ips, ["203.0.113.10", "2001:db8::42"])

        with tempfile.TemporaryDirectory() as tmp:
            p_file = Path(tmp) / "proxies.txt"
            p_file.write_text(text, encoding="utf-8")
            self.assertEqual(len(load_proxy_file(p_file)), 2)

            i_file = Path(tmp) / "ips.txt"
            i_file.write_text(ip_text, encoding="utf-8")
            self.assertEqual(load_ip_file(i_file), ["203.0.113.10", "2001:db8::42"])


if __name__ == "__main__":
    unittest.main()
