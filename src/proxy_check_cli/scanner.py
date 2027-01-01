"""Local proxy port scanner for Clash, v2rayN, Sing-box, Surge, Privoxy, and Tor."""

from __future__ import annotations

import asyncio
from typing import Any, Mapping

from .http_client import close_stream
from .probe import check_proxy

COMMON_LOCAL_PORTS: tuple[tuple[int, str, str], ...] = (
    (7890, "http", "Clash / Mihomo"),
    (7891, "socks5", "Clash / Mihomo SOCKS"),
    (7897, "http", "Clash Verge Rev"),
    (10808, "socks5", "v2rayN / Xray SOCKS"),
    (10809, "http", "v2rayN / Xray HTTP"),
    (1080, "socks5", "Shadowsocks / Sing-box"),
    (1081, "http", "Shadowsocks / Local HTTP"),
    (2080, "socks5", "Sing-box / NekoBox"),
    (6152, "http", "Surge HTTP"),
    (6153, "socks5", "Surge SOCKS5"),
    (8118, "http", "Privoxy"),
    (8123, "http", "Polipo"),
    (9050, "socks5", "Tor Daemon"),
    (9150, "socks5", "Tor Browser"),
)


async def probe_local_port(
    port: int,
    protocol: str,
    app: str,
    *,
    host: str = "127.0.0.1",
    timeout_ms: int = 600,
) -> dict[str, Any] | None:
    """Check whether a local TCP port is accepting connections."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=max(0.1, timeout_ms / 1000.0),
        )
        await close_stream(writer)
        return {
            "host": host,
            "port": port,
            "protocol": protocol,
            "app": app,
            "url": f"{protocol}://{host}:{port}",
        }
    except (OSError, asyncio.TimeoutError, Exception):
        return None


async def scan_local_proxies(
    ports: list[tuple[int, str, str]] | tuple[tuple[int, str, str], ...] | None = None,
    *,
    check_options: Mapping[str, Any] | None = None,
    probe_timeout_ms: int = 600,
) -> dict[str, Any]:
    """Scan common local proxy ports and optionally verify each discovered endpoint."""
    candidates = ports if ports is not None else COMMON_LOCAL_PORTS
    found_raw = await asyncio.gather(
        *(
            probe_local_port(port, protocol, app, timeout_ms=probe_timeout_ms)
            for port, protocol, app in candidates
        )
    )
    detected = [entry for entry in found_raw if entry is not None]

    proxies: list[dict[str, Any]] = []
    if detected and check_options is not None:
        opts = dict(check_options)
        results = await asyncio.gather(
            *(check_proxy(entry["url"], **opts) for entry in detected)
        )
        for entry, res in zip(detected, results):
            merged = dict(res)
            merged["app"] = entry["app"]
            proxies.append(merged)

    return {
        "detected_count": len(detected),
        "detected": detected,
        "proxies": proxies,
    }
