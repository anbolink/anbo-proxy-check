"""Offline integration tests using local asyncio mock proxies and HTTP servers."""

from __future__ import annotations

import asyncio
import base64
import json
import struct
import unittest

from proxy_check_cli.ai_check import check_ai_access, evaluate_ai_response
from proxy_check_cli.probe import audit_proxies, check_direct, check_proxy
from proxy_check_cli.scanner import scan_local_proxies


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(8192)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


class TestProtocolsAndProbe(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._servers: list[asyncio.base_events.Server] = []
        self._ip_counter = 0

        # 1. Mock IP-intel + AI HTTP server
        self._http_server = await asyncio.start_server(self._handle_http, "127.0.0.1", 0)
        self._servers.append(self._http_server)
        self._http_port = self._http_server.sockets[0].getsockname()[1]

        # 2. Mock SOCKS5 server (supports no-auth & alice:supersecret)
        self._s5_noauth = await asyncio.start_server(
            lambda r, w: self._handle_socks5(r, w, require_auth=False), "127.0.0.1", 0
        )
        self._servers.append(self._s5_noauth)
        self._s5_noauth_port = self._s5_noauth.sockets[0].getsockname()[1]

        self._s5_auth = await asyncio.start_server(
            lambda r, w: self._handle_socks5(r, w, require_auth=True), "127.0.0.1", 0
        )
        self._servers.append(self._s5_auth)
        self._s5_auth_port = self._s5_auth.sockets[0].getsockname()[1]

        # 3. Mock SOCKS4 / 4a server
        self._s4_server = await asyncio.start_server(self._handle_socks4, "127.0.0.1", 0)
        self._servers.append(self._s4_server)
        self._s4_port = self._s4_server.sockets[0].getsockname()[1]

        # 4. Mock HTTP CONNECT proxy (optional Basic auth bob:topsecret)
        self._hp_noauth = await asyncio.start_server(
            lambda r, w: self._handle_http_proxy(r, w, required_creds=None), "127.0.0.1", 0
        )
        self._servers.append(self._hp_noauth)
        self._hp_noauth_port = self._hp_noauth.sockets[0].getsockname()[1]

        self._hp_auth = await asyncio.start_server(
            lambda r, w: self._handle_http_proxy(r, w, required_creds="bob:topsecret"),
            "127.0.0.1",
            0,
        )
        self._servers.append(self._hp_auth)
        self._hp_auth_port = self._hp_auth.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        for server in self._servers:
            server.close()
        await asyncio.gather(*(s.wait_closed() for s in self._servers))

    async def _handle_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req_bytes = await reader.readuntil(b"\r\n\r\n")
            first_line = req_bytes.split(b"\r\n", 1)[0].decode("latin-1")
            path = first_line.split(" ", 2)[1]

            if path.startswith("/ip-rotate"):
                self._ip_counter += 1
                ip = f"198.51.100.{self._ip_counter}"
                body = json.dumps(
                    {
                        "ip": ip,
                        "country_code": "US",
                        "city": "Ashburn",
                        "isp": "Comcast Cable",
                        "asn": "AS7922 Comcast",
                        "is_datacenter": False,
                        "is_proxy": False,
                        "is_vpn": False,
                    }
                )
                self._write_http(writer, 200, "application/json", body)
            elif path.startswith("/ip-res"):
                body = json.dumps(
                    {
                        "ip": "73.15.1.10",
                        "location": {"country_code": "US", "city": "San Jose", "state": "CA"},
                        "isp": {"asn": "AS7922", "isp": "Comcast Cable", "org": "Comcast Cable"},
                        "risk": {"is_datacenter": False, "is_proxy": False, "is_vpn": False, "risk_score": 5},
                    }
                )
                self._write_http(writer, 200, "application/json", body)
            elif path.startswith("/ip-dc"):
                body = json.dumps(
                    {
                        "ip": "203.0.113.55",
                        "countryCode": "SG",
                        "city": "Singapore",
                        "isp": "DigitalOcean LLC",
                        "as": "AS14061 DigitalOcean",
                        "hosting": True,
                        "proxy": False,
                    }
                )
                self._write_http(writer, 200, "application/json", body)
            elif path == "/rir-us" or path.startswith("/rir?"):
                body = json.dumps(
                    {"data": {"located_resources": [{"resource": "73.0.0.0/8", "location": "US"}]}}
                )
                self._write_http(writer, 200, "application/json", body)
            elif path == "/ai/openai":
                self._write_http(writer, 401, "application/json", '{"error":{"type":"invalid_request_error"}}')
            elif path == "/ai/claude":
                self._write_http(writer, 403, "application/json", '{"error":"unsupported_country"}')
            elif path == "/ai/gemini":
                self._write_http(writer, 403, "text/html", "Just a moment... cf-browser-verification")
            elif path == "/ai/grok":
                self._write_http(writer, 429, "text/plain", "Too Many Requests")
            elif path == "/ai/cursor":
                self._write_http(writer, 200, "text/plain", "ok")
            else:
                self._write_http(writer, 404, "text/plain", "not found")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    def _write_http(
        writer: asyncio.StreamWriter, status: int, content_type: str, body: str
    ) -> None:
        raw = body.encode("utf-8")
        reasons = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 429: "Too Many Requests"}
        header = (
            f"HTTP/1.1 {status} {reasons.get(status, 'OK')}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(raw)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        writer.write(header + raw)

    async def _handle_socks5(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, require_auth: bool
    ) -> None:
        remote_writer: asyncio.StreamWriter | None = None
        try:
            ver, nmethods = await reader.readexactly(2)
            methods = await reader.readexactly(nmethods)
            if ver != 0x05:
                return
            if require_auth:
                if 0x02 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                _, ulen = await reader.readexactly(2)
                user = (await reader.readexactly(ulen)).decode("utf-8")
                (plen,) = await reader.readexactly(1)
                pw = (await reader.readexactly(plen)).decode("utf-8")
                if user != "alice" or pw != "supersecret":
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()

            _, cmd, _, atyp = await reader.readexactly(4)
            if cmd != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            if atyp == 0x01:
                raw_ip = await reader.readexactly(4)
                host = ".".join(str(b) for b in raw_ip)
            elif atyp == 0x03:
                (dlen,) = await reader.readexactly(1)
                host = (await reader.readexactly(dlen)).decode("utf-8")
            elif atyp == 0x04:
                await reader.readexactly(16)
                host = "::1"
            else:
                return
            (port,) = struct.unpack("!H", await reader.readexactly(2))
            if port == 1:
                # Simulate connection refused
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            remote_reader, remote_writer = await asyncio.open_connection(host, port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()
            await asyncio.gather(_pipe(reader, remote_writer), _pipe(remote_reader, writer))
        except Exception:
            pass
        finally:
            if remote_writer:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except Exception:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_socks4(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        remote_writer: asyncio.StreamWriter | None = None
        try:
            header = await reader.readexactly(8)
            _, _, port = struct.unpack("!BBH", header[:4])
            dst_ip = header[4:8]
            await reader.readuntil(b"\x00")
            if dst_ip == b"\x00\x00\x00\x01":
                host = (await reader.readuntil(b"\x00"))[:-1].decode("utf-8")
            else:
                host = ".".join(str(b) for b in dst_ip)
            remote_reader, remote_writer = await asyncio.open_connection(host, port)
            writer.write(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await asyncio.gather(_pipe(reader, remote_writer), _pipe(remote_reader, writer))
        except Exception:
            pass
        finally:
            if remote_writer:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except Exception:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_http_proxy(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        required_creds: str | None,
    ) -> None:
        remote_writer: asyncio.StreamWriter | None = None
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            lines = raw.decode("latin-1").split("\r\n")
            parts = lines[0].split()
            authority = parts[1]
            host, port_s = authority.rsplit(":", 1)
            port = int(port_s)

            if required_creds:
                expected = "Basic " + base64.b64encode(required_creds.encode()).decode()
                auth_header = None
                for line in lines[1:]:
                    if line.lower().startswith("proxy-authorization:"):
                        auth_header = line.split(":", 1)[1].strip()
                if auth_header != expected:
                    writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    await writer.drain()
                    return

            remote_reader, remote_writer = await asyncio.open_connection(host, port)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(_pipe(reader, remote_writer), _pipe(remote_reader, writer))
        except Exception:
            pass
        finally:
            if remote_writer:
                remote_writer.close()
                try:
                    await remote_writer.wait_closed()
                except Exception:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def test_socks5_noauth_and_auth_and_redaction(self) -> None:
        endpoint = f"http://127.0.0.1:{self._http_port}/ip-res"
        rir_base = f"http://127.0.0.1:{self._http_port}/rir?ip="

        res = await check_proxy(
            f"socks5://127.0.0.1:{self._s5_noauth_port}",
            endpoint=endpoint,
            deep=True,
            rir_endpoint_base=rir_base,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ip"], "73.15.1.10")
        self.assertEqual(res["ip_category"], "residential")
        self.assertTrue(res["is_home_broadband"])
        self.assertTrue(res["is_native"])
        self.assertEqual(res["rir_country"], "US")
        self.assertIn(res["grade"], ("S", "A"))

        ok_auth = await check_proxy(
            f"socks5://alice:supersecret@127.0.0.1:{self._s5_auth_port}",
            endpoint=endpoint,
        )
        self.assertTrue(ok_auth["ok"])
        self.assertNotIn("supersecret", json.dumps(ok_auth))
        self.assertEqual(ok_auth["proxy"], f"socks5://alice:***@127.0.0.1:{self._s5_auth_port}")

        bad_auth = await check_proxy(
            f"socks5://alice:wrongpass@127.0.0.1:{self._s5_auth_port}",
            endpoint=endpoint,
            retries=1,
        )
        self.assertFalse(bad_auth["ok"])
        self.assertEqual(bad_auth["attempts"], 2)
        self.assertNotIn("wrongpass", json.dumps(bad_auth))

        refused = await check_proxy(
            f"socks5://127.0.0.1:{self._s5_noauth_port}",
            target="127.0.0.1:1",
        )
        self.assertFalse(refused["ok"])
        self.assertIn("refused", (refused["error"] or "").lower())

    async def test_socks4_and_http_proxy(self) -> None:
        endpoint = f"http://127.0.0.1:{self._http_port}/ip-dc"
        s4 = await check_proxy(f"socks4a://127.0.0.1:{self._s4_port}", endpoint=endpoint)
        self.assertTrue(s4["ok"])
        self.assertEqual(s4["ip_category"], "datacenter")

        hp_ok = await check_proxy(
            f"http://bob:topsecret@127.0.0.1:{self._hp_auth_port}", endpoint=endpoint
        )
        self.assertTrue(hp_ok["ok"])
        self.assertNotIn("topsecret", json.dumps(hp_ok))

        hp_bad = await check_proxy(
            f"http://bob:nope@127.0.0.1:{self._hp_auth_port}", endpoint=endpoint
        )
        self.assertFalse(hp_bad["ok"])
        self.assertIn("407", hp_bad["error"] or "")
        self.assertNotIn("nope", json.dumps(hp_bad))

    async def test_rotation_and_audit_and_direct(self) -> None:
        rot = await check_proxy(
            f"http://127.0.0.1:{self._hp_noauth_port}",
            endpoint=f"http://127.0.0.1:{self._http_port}/ip-rotate",
            check_rotation=True,
        )
        self.assertTrue(rot["ok"])
        self.assertEqual(rot["rotation"]["type"], "rotating")
        self.assertNotEqual(rot["rotation"]["first_ip"], rot["rotation"]["second_ip"])

        direct = await check_direct(endpoint=f"http://127.0.0.1:{self._http_port}/ip-res")
        self.assertTrue(direct["ok"])
        self.assertEqual(direct["mode"], "direct")

        batch = await audit_proxies(
            [
                f"socks5://127.0.0.1:{self._s5_noauth_port}",
                f"http://127.0.0.1:{self._hp_noauth_port}",
            ],
            endpoint=f"http://127.0.0.1:{self._http_port}/ip-res",
            concurrency=2,
            filters={"only_home": True},
            sort_by="latency",
        )
        self.assertEqual(batch["summary"]["total_checked"], 2)
        self.assertEqual(batch["summary"]["matched"], 2)
        self.assertIsNotNone(batch["summary"]["latency"])

    async def test_ai_unlock_evaluation(self) -> None:
        overrides = {
            "openai": f"http://127.0.0.1:{self._http_port}/ai/openai",
            "claude": f"http://127.0.0.1:{self._http_port}/ai/claude",
            "gemini": f"http://127.0.0.1:{self._http_port}/ai/gemini",
            "grok": f"http://127.0.0.1:{self._http_port}/ai/grok",
            "cursor": f"http://127.0.0.1:{self._http_port}/ai/cursor",
        }
        res = await check_ai_access(
            proxy_spec=f"socks5://127.0.0.1:{self._s5_noauth_port}",
            services=["openai", "claude", "gemini", "grok", "cursor"],
            service_overrides=overrides,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["passed"], 2)
        self.assertEqual(res["total"], 5)
        by_key = {s["service"]: s["status"] for s in res["services"]}
        self.assertEqual(by_key["openai"], "ok")
        self.assertEqual(by_key["cursor"], "ok")
        self.assertEqual(by_key["claude"], "geo_blocked")
        self.assertEqual(by_key["gemini"], "cf_challenge")
        self.assertEqual(by_key["grok"], "rate_limited")

        cf = evaluate_ai_response("chatgpt", 403, {"cf-mitigated": "challenge"}, "")
        self.assertEqual(cf["status"], "cf_challenge")

    async def test_scanner_detects_local_port(self) -> None:
        scan = await scan_local_proxies(
            ports=[(self._s5_noauth_port, "socks5", "MockSOCKS5")],
            check_options={"endpoint": f"http://127.0.0.1:{self._http_port}/ip-res"},
        )
        self.assertEqual(scan["detected_count"], 1)
        self.assertEqual(scan["proxies"][0]["app"], "MockSOCKS5")
        self.assertTrue(scan["proxies"][0]["ok"])


if __name__ == "__main__":
    unittest.main()
