"""Zero-dependency newline-delimited JSON-RPC 2.0 stdio MCP server."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Awaitable, Callable, Mapping, TextIO

from .ai_check import AI_SERVICES, DEFAULT_AI_SERVICES, check_ai_access, parse_ai_services_arg
from .ip_intel import SUPPORTED_PROVIDERS, check_ip
from .probe import audit_proxies, check_proxy
from .scanner import scan_local_proxies

SERVER_VERSION = "0.1.1"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "check_ip",
        "description": (
            "Inspect an IPv4 or IPv6 address for residential/home-broadband classification, "
            "native RIR origin, reverse DNS signal, risk score, and overall grade."
        ),
        "annotations": {
            "title": "Inspect IP Intelligence & Grade",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "description": "IPv4 or IPv6 address to inspect."},
                "provider": {
                    "type": "string",
                    "enum": list(SUPPORTED_PROVIDERS),
                    "description": "IP intelligence provider (default: auto).",
                },
                "deep": {
                    "type": "boolean",
                    "description": "Run rDNS + RIR native-origin checks (default: false).",
                },
                "timeoutMs": {
                    "type": "integer",
                    "minimum": 100,
                    "description": "Timeout in milliseconds (default: 8000).",
                },
            },
            "required": ["ip"],
        },
    },
    {
        "name": "check_proxies",
        "description": (
            "Verify one or more SOCKS5/SOCKS4/HTTP/HTTPS proxies for handshake latency, "
            "exit IP intelligence, residential/home broadband classification, native IP status, "
            "risk score, rotation, and AI platform reachability. Passwords are always masked as ***."
        ),
        "annotations": {
            "title": "Test Proxy Connectivity, IP Grade & AI Unlocks",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Proxy specs (URL or host:port[:user:pass] or user:pass@host:port).",
                },
                "defaultProtocol": {
                    "type": "string",
                    "enum": ["socks5", "socks4", "socks4a", "http", "https"],
                    "description": "Default protocol for bare host:port specs (default: socks5).",
                },
                "provider": {
                    "type": "string",
                    "enum": list(SUPPORTED_PROVIDERS),
                    "description": "IP intelligence provider (default: auto).",
                },
                "deep": {"type": "boolean", "description": "Run rDNS + RIR native-origin checks."},
                "checkRotation": {
                    "type": "boolean",
                    "description": "Probe twice to detect static vs rotating exit IP.",
                },
                "aiServices": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": f'AI services to check (supported: {", ".join(AI_SERVICES.keys())}, or ["all"]).',
                },
                "probeUrls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional custom HTTP/HTTPS URLs to verify through the proxy.",
                },
                "timeoutMs": {"type": "integer", "minimum": 100},
                "retries": {"type": "integer", "minimum": 0, "maximum": 3},
                "concurrency": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "required": ["proxies"],
        },
    },
    {
        "name": "check_ai_access",
        "description": (
            "Check direct or proxied reachability for 19 mainstream AI platforms and custom URLs, "
            "detecting geo-blocks, Cloudflare challenges, and rate limits."
        ),
        "annotations": {
            "title": "Check AI Platform Unlock Status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxy": {"type": "string", "description": "Optional proxy spec. Omit for direct check."},
                "defaultProtocol": {
                    "type": "string",
                    "enum": ["socks5", "socks4", "socks4a", "http", "https"],
                },
                "services": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": f'Services to check (default: {", ".join(DEFAULT_AI_SERVICES)}; or ["all"]).',
                },
                "probeUrls": {"type": "array", "items": {"type": "string"}},
                "timeoutMs": {"type": "integer", "minimum": 100},
            },
        },
    },
    {
        "name": "filter_proxies",
        "description": (
            "Batch-check and filter proxies by residential/home broadband, native IP, risk score, "
            "country codes, max latency, and required AI service reachability, returning ranked results."
        ),
        "annotations": {
            "title": "Batch Check & Filter Proxies by Criteria",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxies": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "defaultProtocol": {
                    "type": "string",
                    "enum": ["socks5", "socks4", "socks4a", "http", "https"],
                },
                "onlyResidential": {"type": "boolean"},
                "onlyHome": {"type": "boolean"},
                "onlyNative": {"type": "boolean"},
                "cleanOnly": {"type": "boolean"},
                "maxRisk": {"type": "integer", "minimum": 0, "maximum": 100},
                "countries": {"type": "array", "items": {"type": "string"}},
                "maxLatency": {"type": "integer", "minimum": 1},
                "requireAi": {"type": "array", "items": {"type": "string"}},
                "sortBy": {"type": "string", "enum": ["latency", "risk", "status"]},
                "concurrency": {"type": "integer", "minimum": 1, "maximum": 50},
                "timeoutMs": {"type": "integer", "minimum": 100},
            },
            "required": ["proxies"],
        },
    },
    {
        "name": "scan_local_proxies",
        "description": (
            "Scan common local proxy client ports (Clash, Mihomo, v2rayN, Xray, Sing-box, Surge, Privoxy, Tor) "
            "and verify any active endpoints."
        ),
        "annotations": {
            "title": "Scan Local Proxy Client Ports",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "aiServices": {"type": "array", "items": {"type": "string"}},
                "timeoutMs": {"type": "integer", "minimum": 100},
            },
        },
    },
]


def _negotiate_protocol_version(params: Mapping[str, Any] | None) -> str:
    requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
    if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
        return requested
    return DEFAULT_PROTOCOL_VERSION


def _normalize_ai_arg(value: Any, *, default_if_missing: list[str] | None = None) -> list[str]:
    if value is None:
        return list(default_if_missing) if default_if_missing is not None else []
    return parse_ai_services_arg(value)


def create_mcp_handler(
    deps: Mapping[str, Callable[..., Awaitable[Any]]] | None = None,
) -> Callable[[Any], Awaitable[dict[str, Any] | None]]:
    """Create an async JSON-RPC 2.0 MCP message handler with injectable dependencies."""
    active_deps = {
        "check_ip": check_ip,
        "check_proxy": check_proxy,
        "audit_proxies": audit_proxies,
        "check_ai_access": check_ai_access,
        "scan_local_proxies": scan_local_proxies,
    }
    if deps:
        active_deps.update(deps)

    async def _call_tool(name: str, args: Mapping[str, Any]) -> Any:
        if name == "check_ip":
            ip = args.get("ip")
            if not ip or not isinstance(ip, str):
                raise ValueError('Parameter "ip" is required')
            return await active_deps["check_ip"](
                ip,
                provider=args.get("provider", "auto"),
                deep=bool(args.get("deep", False)),
                timeout_ms=int(args.get("timeoutMs", 8000)),
            )

        if name == "check_proxies":
            proxies = args.get("proxies")
            if not isinstance(proxies, list) or not proxies:
                raise ValueError('Parameter "proxies" must be a non-empty array')
            ai_services = _normalize_ai_arg(args.get("aiServices"))
            return await active_deps["audit_proxies"](
                proxies,
                concurrency=int(args.get("concurrency", 5)),
                default_protocol=args.get("defaultProtocol", "socks5"),
                provider=args.get("provider", "auto"),
                deep=bool(args.get("deep", False)),
                check_rotation=bool(args.get("checkRotation", False)),
                ai_services=ai_services or None,
                probe_urls=args.get("probeUrls") or None,
                timeout_ms=int(args.get("timeoutMs", 8000)),
                retries=int(args.get("retries", 0)),
            )

        if name == "check_ai_access":
            services = _normalize_ai_arg(
                args.get("services"), default_if_missing=list(DEFAULT_AI_SERVICES)
            )
            return await active_deps["check_ai_access"](
                proxy_spec=args.get("proxy"),
                default_protocol=args.get("defaultProtocol", "socks5"),
                services=services,
                probe_urls=args.get("probeUrls") or None,
                timeout_ms=int(args.get("timeoutMs", 8000)),
            )

        if name == "filter_proxies":
            proxies = args.get("proxies")
            if not isinstance(proxies, list) or not proxies:
                raise ValueError('Parameter "proxies" must be a non-empty array')
            require_ai = _normalize_ai_arg(args.get("requireAi"))
            filters = {
                "only_residential": bool(args.get("onlyResidential", False)),
                "only_home": bool(args.get("onlyHome", False)),
                "only_native": bool(args.get("onlyNative", False)),
                "clean_only": bool(args.get("cleanOnly", False)),
                "max_risk": args.get("maxRisk"),
                "countries": args.get("countries"),
                "max_latency": args.get("maxLatency"),
                "require_ai": require_ai or None,
            }
            deep = bool(args.get("onlyNative", False))
            return await active_deps["audit_proxies"](
                proxies,
                concurrency=int(args.get("concurrency", 5)),
                filters=filters,
                sort_by=args.get("sortBy", "latency"),
                default_protocol=args.get("defaultProtocol", "socks5"),
                deep=deep,
                ai_services=require_ai or None,
                timeout_ms=int(args.get("timeoutMs", 8000)),
            )

        if name == "scan_local_proxies":
            ai_services = _normalize_ai_arg(args.get("aiServices"))
            return await active_deps["scan_local_proxies"](
                check_options={
                    "provider": "auto",
                    "deep": True,
                    "ai_services": ai_services or None,
                    "timeout_ms": int(args.get("timeoutMs", 8000)),
                }
            )

        raise ValueError(f'Unknown tool "{name}"')

    async def handle_message(msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        has_id = "id" in msg and msg["id"] is not None
        method = msg.get("method")
        if method == "notifications/initialized" or not has_id:
            return None

        msg_id = msg["id"]
        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": _negotiate_protocol_version(msg.get("params")),
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": "anbo-proxy-check",
                            "version": SERVER_VERSION,
                        },
                        "instructions": (
                            "Use these local read-only tools to inspect IP residential/home-broadband "
                            "purity and risk, test SOCKS5/SOCKS4/HTTP/HTTPS proxies (passwords redacted), "
                            "check AI platform unlock status, batch-filter proxies, and scan local proxy ports."
                        ),
                    },
                }
            if method == "ping":
                return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}
            if method == "tools/call":
                params = msg.get("params") or {}
                tool_name = params.get("name")
                tool_args = params.get("arguments") or {}
                if not isinstance(tool_name, str) or not isinstance(tool_args, Mapping):
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": "Invalid tool call params"},
                    }
                try:
                    payload = await _call_tool(tool_name, tool_args)
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [
                                {"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}
                            ],
                            "isError": False,
                        },
                    }
                except Exception as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Error: {exc}"}],
                            "isError": True,
                        },
                    }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": str(exc)},
            }

    return handle_message


async def run_mcp_server(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    deps: Mapping[str, Callable[..., Awaitable[Any]]] | None = None,
) -> None:
    """Run the newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    handler = create_mcp_handler(deps=deps)

    while True:
        raw_line = await asyncio.to_thread(in_stream.readline)
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            resp = await handler(msg)

        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()


def start_mcp_server(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    deps: Mapping[str, Callable[..., Awaitable[Any]]] | None = None,
) -> None:
    """Synchronous entry point for the stdio MCP server."""
    asyncio.run(run_mcp_server(stdin=stdin, stdout=stdout, deps=deps))
