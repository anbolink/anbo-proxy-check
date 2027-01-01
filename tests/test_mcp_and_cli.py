"""Offline tests for the MCP stdio server and CLI entry point."""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from proxy_check_cli.cli import _run_async, build_parser
from proxy_check_cli.mcp import create_mcp_handler, run_mcp_server


class TestMcpAndCli(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_lifecycle_and_all_tools(self) -> None:
        async def stub_check_ip(ip: str, **kwargs):
            return {"ok": True, "ip": ip, "grade": "A", "kwargs": kwargs}

        async def stub_audit(proxies, **kwargs):
            return {
                "summary": {"total_checked": len(proxies), "matched": len(proxies)},
                "results": [{"ok": True, "proxy": p} for p in proxies],
            }

        async def stub_ai(**kwargs):
            return {"ok": True, "passed": 1, "total": 1, "services": []}

        async def stub_scan(**kwargs):
            return {"detected_count": 0, "detected": [], "proxies": []}

        handler = create_mcp_handler(
            deps={
                "check_ip": stub_check_ip,
                "audit_proxies": stub_audit,
                "check_ai_access": stub_ai,
                "scan_local_proxies": stub_scan,
            }
        )

        init_resp = await handler(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")

        self.assertIsNone(await handler({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        ping_resp = await handler({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping_resp["result"], {})

        tools_resp = await handler({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            ["check_ip", "check_proxies", "check_ai_access", "filter_proxies", "scan_local_proxies"],
        )

        for idx, (tool_name, args) in enumerate(
            [
                ("check_ip", {"ip": "73.15.1.1", "deep": True}),
                ("check_proxies", {"proxies": ["socks5://127.0.0.1:1080"]}),
                ("check_ai_access", {"services": ["openai"]}),
                ("filter_proxies", {"proxies": ["socks5://127.0.0.1:1080"], "onlyHome": True}),
                ("scan_local_proxies", {}),
            ],
            start=10,
        ):
            call_resp = await handler(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": args},
                }
            )
            self.assertFalse(call_resp["result"]["isError"])

        bad_method = await handler({"jsonrpc": "2.0", "id": 99, "method": "unknown/method"})
        self.assertEqual(bad_method["error"]["code"], -32601)

        bad_tool = await handler(
            {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}
        )
        self.assertTrue(bad_tool["result"]["isError"])

    async def test_mcp_stdio_parse_error(self) -> None:
        stdin = io.StringIO("not valid json\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
        stdout = io.StringIO()
        await run_mcp_server(stdin=stdin, stdout=stdout)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["id"], 1)

    async def test_cli_json_jsonl_export_and_html(self) -> None:
        server = await asyncio.start_server(self._mock_ip_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                html_path = Path(tmp) / "report.html"
                out_buf = io.StringIO()
                parser = build_parser()
                with patch("sys.stdout", out_buf):
                    code = await _run_async(
                        parser.parse_args(
                            [
                                "--endpoint",
                                f"http://127.0.0.1:{port}/",
                                "--no-ai",
                                "--json",
                                "--html-report",
                                str(html_path),
                            ]
                        )
                    )
                self.assertEqual(code, 0)
                payload = json.loads(out_buf.getvalue())
                self.assertTrue(payload["ok"])
                self.assertTrue(html_path.exists())
                self.assertIn("<!DOCTYPE html>", html_path.read_text(encoding="utf-8"))

                jsonl_buf = io.StringIO()
                with patch("sys.stdout", jsonl_buf):
                    code2 = await _run_async(
                        parser.parse_args(
                            ["73.15.1.1", "--endpoint", f"http://127.0.0.1:{port}/", "--jsonl"]
                        )
                    )
                self.assertEqual(code2, 0)
                self.assertEqual(len(jsonl_buf.getvalue().strip().splitlines()), 1)
        finally:
            server.close()
            await server.wait_closed()

    @staticmethod
    async def _mock_ip_handler(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = json.dumps(
                {
                    "ip": "73.15.1.1",
                    "country_code": "US",
                    "city": "Seattle",
                    "isp": "Comcast Cable",
                    "is_datacenter": False,
                }
            ).encode("utf-8")
            writer.write(
                (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("latin-1")
                + body
            )
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def test_module_cli_help(self) -> None:
        env_cmd = [sys.executable, "-m", "proxy_check_cli", "--help"]
        proc = subprocess.run(
            env_cmd,
            capture_output=True,
            text=True,
            env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("proxy-check", proc.stdout)
        self.assertIn("anbolink.com/tools/proxy-check-cli", proc.stdout)


if __name__ == "__main__":
    unittest.main()
