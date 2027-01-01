# anbo-proxy-check（Python 零依赖版）

零第三方依赖的异步 Python SDK、命令行工具（CLI）与 stdio MCP Server。支持 SOCKS5/SOCKS4/HTTP/HTTPS 代理握手检测、住宅/宽带 IP 纯净度评级、RIR 原生归属核验与 19 个主流 AI 平台连通性探测。

[![PyPI version](https://img.shields.io/pypi/v/anbo-proxy-check.svg)](https://pypi.org/project/anbo-proxy-check/)
[![Python versions](https://img.shields.io/pypi/pyversions/anbo-proxy-check.svg)](https://pypi.org/project/anbo-proxy-check/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)

[English](README.md) | 简体中文 | [在线浏览器工具](https://www.anbolink.com/tools/proxy-check-cli)

## 核心特性

- **零运行时依赖**：仅使用 Python 3.10+ 标准库（`asyncio`、`socket`、`ssl`、`ipaddress`、`urllib`、`json`、`csv`、`html`、`zlib`）。
- **多协议异步握手**：支持 `socks5://`、`socks5h://`、`socks4://`、`socks4a://`、`http://`、`https://`，以及 `host:port[:user:pass]` 与 `[ipv6]:port` 格式。
- **默认凭证脱敏**：终端输出、JSON/JSONL、CSV、HTML 报告、错误信息与 MCP 返回中密码一律打码为 `***`。
- **多源 IP 情报与评级**：内置 `ipquery` / `ipwho` / `ip-api` / `ipapi.is` / `ipinfo` 自动回退、反向 DNS（rDNS）分析、RIPEstat RIR 原生归属核验、风险评分与 `S`–`F` 等级评定。
- **19 个主流 AI 平台探测**：覆盖 OpenAI、Claude、Gemini、Grok/xAI、Meta Muse、Cursor、GitHub Copilot、Windsurf、Mistral、OpenRouter、Groq、Cohere、DeepSeek、Perplexity、GitHub、HuggingFace、ChatGPT Web、Grok Web、Muse Web，识别地区限制、Cloudflare 验证与 HTTP 429 限流。
- **零 CDN 独立 HTML 报告**：一键生成内联样式审计报告，包含 KPI 汇总、延迟条形图与 AI 连通状态徽章。
- **本地代理端口扫描**：自动探测并验证 Clash、Mihomo、v2rayN、Xray、Sing-box、Surge、Privoxy、Polipo、Tor 等常用本地端口。
- **内置 MCP Server**：基于 stdio 的零依赖 JSON-RPC 2.0 服务，提供 5 个只读工具。

## 安装方式

```bash
# 免安装直接运行（推荐 uv）
uvx anbo-proxy-check --help

# 通过 pip 安装
pip install anbo-proxy-check
```

安装后同时提供 `anbo-proxy-check`、`proxy-check` 与 `proxy-check-cli` 三个命令；Python 导入包名为 `proxy_check_cli`。

## CLI 快速开始

```bash
# 检测当前直连出口 IP、等级与 AI 平台连通性
proxy-check

# 隐藏出口 IP 末两段，方便截图分享
proxy-check --share

# 直接检测任意 IPv4/IPv6 地址（启用 rDNS 与 RIR 原生核验）
proxy-check 73.15.1.1 --deep

# 验证单个代理（密码自动打码为 ***）
proxy-check socks5://user:pass@127.0.0.1:1080 --deep --ai default

# 批量检测并筛选住宅宽带代理，导出可用列表与 HTML 报告
proxy-check -f proxies.txt -c 20 --only-home --clean-only --sort latency \
  --export-ok healthy.txt --export-format url \
  --html-report report.html

# 扫描本地常见代理客户端端口
proxy-check scan

# 单独检测 AI 平台连通状态
proxy-check ai openai,claude,gemini,grok,muse,cursor

# 启动 stdio MCP Server
proxy-check mcp
```

## Python 异步 SDK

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

## MCP 配置示例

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

提供 5 个只读工具：`check_ip`、`check_proxies`、`check_ai_access`、`filter_proxies`、`scan_local_proxies`。

## 相关链接

- 在线代理与网络检测工具：<https://www.anbolink.com/tools/proxy-check-cli>
- AnBo 在线工具集合：<https://www.anbolink.com/tools>
- 开源仓库：<https://github.com/anbolink/anbo-proxy-check>
- 问题反馈：<https://github.com/anbolink/anbo-proxy-check/issues>

## 开源协议

MIT — 详见 [LICENSE](LICENSE)。
