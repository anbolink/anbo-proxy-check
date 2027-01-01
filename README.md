# anbo-proxy-check (Python)

Zero-dependency async Python SDK, CLI, and stdio MCP server for SOCKS5/SOCKS4/HTTP/HTTPS proxy verification, residential/home-broadband IP grading, native RIR origin checks, and AI platform reachability testing.

[![PyPI version](https://img.shields.io/pypi/v/anbo-proxy-check.svg)](https://pypi.org/project/anbo-proxy-check/)
[![Python versions](https://img.shields.io/pypi/pyversions/anbo-proxy-check.svg)](https://pypi.org/project/anbo-proxy-check/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)

English | [简体中文](README.zh-CN.md) | [Online Browser Tools](https://www.anbolink.com/tools/proxy-check-cli)

## Features

- **Zero runtime dependencies**: Built strictly on the Python 3.10+ standard library (`asyncio`, `socket`, `ssl`, `ipaddress`, `urllib`, `json`, `csv`, `html`, `zlib`).
- **Full proxy protocol support**: Async handshakes for `socks5://`, `socks5h://`, `socks4://`, `socks4a://`, `http://`, and `https://`, plus bare `host:port[:user:pass]` and `[ipv6]:port` forms.
- **Credential redaction by default**: Passwords are always masked as `***` in terminal output, JSON/JSONL, CSV, HTML reports, error strings, and MCP responses.
- **IP intelligence & grading**: Multi-provider fallback (`ipquery`, `ipwho`, `ip-api`, `ipapi.is`, `ipinfo`), reverse DNS signal analysis, RIPEstat RIR native-origin verification, risk scoring, and `S`–`F` quality grades.
- **19 AI platform checks**: Test OpenAI, Claude, Gemini, Grok/xAI, Meta Muse, Cursor, GitHub Copilot, Windsurf, Mistral, OpenRouter, Groq, Cohere, DeepSeek, Perplexity, GitHub, HuggingFace, ChatGPT Web, Grok Web, and Muse Web, detecting geo-blocks, Cloudflare challenges, and HTTP 429 rate limits.
- **Standalone HTML reports**: Export zero-CDN HTML5 audit reports with KPI summaries, latency bars, and AI unlock status badges.
- **Local port scanner**: Detect and verify running local proxy clients (Clash, Mihomo, v2rayN, Xray, Sing-box, Surge, Privoxy, Polipo, Tor).
- **Built-in MCP server**: Zero-dependency newline-delimited JSON-RPC 2.0 server over stdio with 5 read-only annotated tools.

## Installation

```bash
# Run without installing globally (uv)
uvx anbo-proxy-check --help

# Install from PyPI
pip install anbo-proxy-check
```

`anbo-proxy-check`, `proxy-check`, and `proxy-check-cli` commands are all installed. Python imports use `from proxy_check_cli import ...`.

## CLI Quickstart

```bash
# Check your current direct exit IP, quality grade, and AI platform reachability
proxy-check

# Mask exit IP for screenshot sharing
proxy-check --share

# Inspect an IPv4 or IPv6 address directly with rDNS + RIR native-origin checks
proxy-check 73.15.1.1 --deep

# Test a single proxy (password is automatically masked as ***)
proxy-check socks5://user:pass@127.0.0.1:1080 --deep --ai default

# Batch check, filter home-broadband IPs, export healthy proxies and HTML report
proxy-check -f proxies.txt -c 20 --only-home --clean-only --sort latency \
  --export-ok healthy.txt --export-format url \
  --html-report report.html

# Scan common local proxy client ports
proxy-check scan

# Test AI platform reachability standalone
proxy-check ai openai,claude,gemini,grok,muse,cursor

# Check a raw TCP/TLS tunnel target without external IP lookup
proxy-check http://127.0.0.1:8080 --target example.com:443

# Start the stdio MCP server
proxy-check mcp
```

## Python Async SDK

```python
import asyncio
from proxy_check_cli import audit_proxies, check_proxy

async def main() -> None:
    single = await check_proxy(
        "socks5://user:pass@127.0.0.1:1080",
        deep=True,
        check_rotation=True,
        ai_services=["openai", "claude", "gemini"],
    )
    print(single["proxy"], single["grade"], single["ip_category"], single["total_ms"])

    batch = await audit_proxies(
        [
            "socks5://127.0.0.1:1080",
            "http://user:pass@127.0.0.1:7890",
        ],
        concurrency=10,
        filters={"only_residential": True, "max_risk": 30},
        sort_by="latency",
    )
    print(batch["summary"])

asyncio.run(main())
```

## MCP Server Configuration

Add to Claude Desktop, Cursor, or any MCP-compatible client:

```json
{
  "mcpServers": {
    "anbo-proxy-check": {
      "command": "uvx",
      "args": ["anbo-proxy-check", "mcp"]
    }
  }
}
```

Exposed read-only tools:

- `check_ip` — IP intelligence, residential/home classification, native RIR origin, risk score, and grade.
- `check_proxies` — Verify one or more proxies with latency breakdown, rotation check, and AI probes.
- `check_ai_access` — Check direct or proxied reachability for 19 AI platforms and custom URLs.
- `filter_proxies` — Batch-check, filter, and rank proxies by purity, country, risk, latency, and AI access.
- `scan_local_proxies` — Scan and verify common local proxy client ports.

## Links

- Online proxy & network tools: <https://www.anbolink.com/tools/proxy-check-cli>
- Full AnBo tool suite: <https://www.anbolink.com/tools>
- Source repository: <https://github.com/anbolink/anbo-proxy-check>
- Issue tracker: <https://github.com/anbolink/anbo-proxy-check/issues>

## License

MIT — see [LICENSE](LICENSE).
