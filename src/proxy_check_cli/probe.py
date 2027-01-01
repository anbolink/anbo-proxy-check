"""Async proxy probing, direct baseline checks, and batch audit SDK."""

from __future__ import annotations

import asyncio
import json
import ssl
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

from .ai_check import check_ai_access
from .filter import compute_latency_stats, filter_check_results, sort_check_results
from .http_client import close_stream, open_direct_stream, request_through_stream
from .ip_intel import (
    classify_ip_profile,
    compute_ip_grade,
    extract_ip_intel,
    lookup_rdns,
    lookup_rir_country,
    resolve_provider_endpoints,
)
from .parser import ProxySpec, mask_proxy, parse_proxy_spec
from .protocols import connect_via_proxy


def parse_target(target: str) -> tuple[str, int]:
    """Parse ``host:port`` or ``[ipv6]:port`` into ``(host, port)``."""
    raw = target.strip()
    if not raw:
        raise ValueError("Target cannot be empty")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1 or end + 1 >= len(raw) or raw[end + 1] != ":":
            raise ValueError(f'Invalid IPv6 target "{target}" (expected [ipv6]:port)')
        host = raw[1:end]
        port_text = raw[end + 2 :]
    else:
        if ":" not in raw:
            raise ValueError(f'Invalid target "{target}" (expected host:port)')
        host, port_text = raw.rsplit(":", 1)
    if not host or not port_text.isdigit():
        raise ValueError(f'Invalid target "{target}" (expected host:port)')
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError(f'Target port out of range (1-65535): "{port_text}"')
    return host, port


def _empty_failure_fields() -> dict[str, Any]:
    return {
        "ip": None,
        "country": None,
        "city": None,
        "region": None,
        "asn": None,
        "isp": None,
        "org": None,
        "timezone": None,
        "ip_category": "unknown",
        "is_residential": False,
        "is_home_broadband": False,
        "is_native": None,
        "rir_country": None,
        "rdns": None,
        "rdns_signal": "unknown",
        "risk": None,
        "grade": None,
        "rotation": None,
        "ai": None,
    }


def _resolve_candidates(provider: str, endpoint: str | None) -> list[dict[str, str]]:
    if endpoint:
        return [{"provider": "custom", "url": endpoint}]
    return resolve_provider_endpoints(provider, None)


def _sanitize_error(message: str, spec: ProxySpec) -> str:
    if spec.password:
        return message.replace(spec.password, "***")
    return message


async def _enrich_profile(
    intel: dict[str, Any],
    *,
    deep: bool,
    timeout_ms: int,
    rir_endpoint_base: str | None,
    ssl_context: ssl.SSLContext | None,
) -> dict[str, Any]:
    rdns = intel.get("reverse")
    rir_country: str | None = None
    if deep and intel.get("ip"):
        rdns_task = (
            lookup_rdns(intel["ip"], timeout_ms=min(3000, timeout_ms))
            if not rdns
            else asyncio.sleep(0, result=rdns)
        )
        rir_task = lookup_rir_country(
            intel["ip"],
            timeout_ms=min(3000, timeout_ms),
            endpoint_base=rir_endpoint_base,
            ssl_context=ssl_context,
        )
        rdns, rir_country = await asyncio.gather(rdns_task, rir_task)
    return classify_ip_profile(intel, rdns=rdns, rir_country=rir_country)


async def _probe_exit_ip_once(
    spec: ProxySpec,
    candidates: list[dict[str, str]],
    timeout_ms: int,
    ssl_context: ssl.SSLContext | None,
) -> tuple[str | None, str | None, int | None]:
    for candidate in candidates:
        url = candidate["url"]
        parsed = urlsplit(url)
        if not parsed.hostname:
            continue
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            reader, writer, _ = await connect_via_proxy(
                spec,
                parsed.hostname,
                port,
                timeout_ms=timeout_ms,
                ssl_context=ssl_context,
            )
            resp = await request_through_stream(
                reader,
                writer,
                url,
                timeout_ms=timeout_ms,
                ssl_context=ssl_context,
            )
            if 200 <= resp.status_code < 300:
                payload = json.loads(resp.body)
                intel = extract_ip_intel(payload)
                if intel["ip"]:
                    return intel["ip"], candidate["provider"], resp.status_code
        except Exception:
            continue
    return None, None, None


async def _check_proxy_once(
    spec: ProxySpec,
    *,
    provider: str = "auto",
    endpoint: str | None = None,
    target: str | None = None,
    deep: bool = False,
    check_rotation: bool = False,
    ai_services: list[str] | tuple[str, ...] | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    timeout_ms: int = 8000,
    ai_concurrency: int = 5,
    ai_service_overrides: Mapping[str, str] | None = None,
    rir_endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    masked = mask_proxy(spec)
    started = time.monotonic()

    if target:
        try:
            t_host, t_port = parse_target(target)
            _, writer, timings = await connect_via_proxy(
                spec, t_host, t_port, timeout_ms=timeout_ms, ssl_context=ssl_context
            )
            await close_stream(writer)
            return {
                "mode": "target",
                "proxy": masked,
                "protocol": spec.protocol,
                "ok": True,
                "target": f"{t_host}:{t_port}",
                "provider": None,
                "tcp_ms": timings["tcp_ms"],
                "handshake_ms": timings["handshake_ms"],
                "tls_ms": None,
                "ttfb_ms": None,
                "total_ms": round((time.monotonic() - started) * 1000),
                "status_code": None,
                **_empty_failure_fields(),
                "error": None,
            }
        except Exception as exc:
            return {
                "mode": "target",
                "proxy": masked,
                "protocol": spec.protocol,
                "ok": False,
                "target": target,
                "provider": None,
                "tcp_ms": None,
                "handshake_ms": None,
                "tls_ms": None,
                "ttfb_ms": None,
                "total_ms": round((time.monotonic() - started) * 1000),
                "status_code": None,
                **_empty_failure_fields(),
                "error": _sanitize_error(str(exc), spec),
            }

    candidates = _resolve_candidates(provider, endpoint)
    last_error: Exception | None = None
    timings: dict[str, Any] = {"tcp_ms": None, "handshake_ms": None}
    success: dict[str, Any] | None = None

    for candidate in candidates:
        url = candidate["url"]
        parsed = urlsplit(url)
        if not parsed.hostname:
            last_error = ValueError(f'Invalid probe endpoint "{url}"')
            continue
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

        try:
            reader, writer, conn_timings = await connect_via_proxy(
                spec,
                parsed.hostname,
                port,
                timeout_ms=timeout_ms,
                ssl_context=ssl_context,
            )
            timings = conn_timings
            remaining = max(500, timeout_ms - round((time.monotonic() - started) * 1000))
            resp = await request_through_stream(
                reader,
                writer,
                url,
                timeout_ms=remaining,
                ssl_context=ssl_context,
            )
            if not (200 <= resp.status_code < 300):
                raise ConnectionError(f"Probe endpoint returned HTTP {resp.status_code}")
            payload = json.loads(resp.body)
            if isinstance(payload, dict) and (
                payload.get("success") is False or payload.get("status") == "fail"
            ):
                raise ValueError(payload.get("message") or "Probe endpoint reported lookup failure")

            success = {
                "candidate": candidate,
                "resp": resp,
                "payload": payload,
                "timings": conn_timings,
            }
            break
        except Exception as exc:
            last_error = exc

    if success is None:
        return {
            "mode": "proxy",
            "proxy": masked,
            "protocol": spec.protocol,
            "ok": False,
            "target": candidates[0]["url"] if candidates else None,
            "provider": None,
            "tcp_ms": timings.get("tcp_ms"),
            "handshake_ms": timings.get("handshake_ms"),
            "tls_ms": None,
            "ttfb_ms": None,
            "total_ms": round((time.monotonic() - started) * 1000),
            "status_code": None,
            **_empty_failure_fields(),
            "error": _sanitize_error(str(last_error) if last_error else "Proxy probe failed", spec),
        }

    resp = success["resp"]
    intel = extract_ip_intel(success["payload"])
    profile = await _enrich_profile(
        intel,
        deep=deep,
        timeout_ms=timeout_ms,
        rir_endpoint_base=rir_endpoint_base,
        ssl_context=ssl_context,
    )

    total_ms = round((time.monotonic() - started) * 1000)

    rotation: dict[str, Any] | None = None
    if check_rotation and intel.get("ip"):
        second_ip, _, _ = await _probe_exit_ip_once(
            spec, candidates, timeout_ms, ssl_context
        )
        if second_ip:
            rotation = {
                "type": "rotating" if second_ip != intel["ip"] else "static",
                "first_ip": intel["ip"],
                "second_ip": second_ip,
            }
        else:
            rotation = {
                "type": "unknown",
                "first_ip": intel["ip"],
                "second_ip": None,
            }

    ai_result: dict[str, Any] | None = None
    if (ai_services and len(ai_services) > 0) or (probe_urls and len(probe_urls) > 0):
        ai_result = await check_ai_access(
            proxy_spec=spec,
            services=list(ai_services or ()),
            probe_urls=list(probe_urls or ()),
            timeout_ms=timeout_ms,
            concurrency=ai_concurrency,
            service_overrides=ai_service_overrides,
            ssl_context=ssl_context,
        )

    grade = compute_ip_grade(profile, ai=ai_result)
    return {
        "mode": "proxy",
        "proxy": masked,
        "protocol": spec.protocol,
        "ok": True,
        "target": success["candidate"]["url"],
        "provider": success["candidate"]["provider"],
        "tcp_ms": success["timings"]["tcp_ms"],
        "handshake_ms": success["timings"]["handshake_ms"],
        "tls_ms": resp.tls_ms,
        "ttfb_ms": resp.ttfb_ms,
        "total_ms": total_ms,
        "status_code": resp.status_code,
        "ip": intel["ip"],
        "country": intel["country"],
        "city": intel["city"],
        "region": intel["region"],
        "asn": intel["asn"],
        "isp": intel["isp"],
        "org": intel["org"],
        "timezone": intel["timezone"],
        **profile,
        "grade": grade,
        "rotation": rotation,
        "ai": ai_result,
        "error": None,
    }


async def check_proxy(
    proxy_spec: ProxySpec | str,
    *,
    default_protocol: str = "socks5",
    provider: str = "auto",
    endpoint: str | None = None,
    target: str | None = None,
    deep: bool = False,
    check_rotation: bool = False,
    ai_services: list[str] | tuple[str, ...] | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    timeout_ms: int = 8000,
    retries: int = 0,
    ai_concurrency: int = 5,
    ai_service_overrides: Mapping[str, str] | None = None,
    rir_endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Verify a single proxy with timing breakdown, IP grading, and optional AI probes."""
    spec = (
        proxy_spec
        if isinstance(proxy_spec, ProxySpec)
        else parse_proxy_spec(proxy_spec, default_protocol=default_protocol)
    )
    max_retries = max(0, min(3, int(retries)))
    attempts = 0
    latest: dict[str, Any] = {}

    for _ in range(max_retries + 1):
        attempts += 1
        latest = await _check_proxy_once(
            spec,
            provider=provider,
            endpoint=endpoint,
            target=target,
            deep=deep,
            check_rotation=check_rotation,
            ai_services=ai_services,
            probe_urls=probe_urls,
            timeout_ms=timeout_ms,
            ai_concurrency=ai_concurrency,
            ai_service_overrides=ai_service_overrides,
            rir_endpoint_base=rir_endpoint_base,
            ssl_context=ssl_context,
        )
        if latest.get("ok"):
            break

    latest["attempts"] = attempts
    return latest


async def audit_proxies(
    proxies: list[ProxySpec | str] | tuple[ProxySpec | str, ...],
    *,
    concurrency: int = 5,
    filters: Mapping[str, Any] | None = None,
    sort_by: str | None = None,
    default_protocol: str = "socks5",
    provider: str = "auto",
    endpoint: str | None = None,
    target: str | None = None,
    deep: bool = False,
    check_rotation: bool = False,
    ai_services: list[str] | tuple[str, ...] | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    timeout_ms: int = 8000,
    retries: int = 0,
    ai_concurrency: int = 5,
    ai_service_overrides: Mapping[str, str] | None = None,
    rir_endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Concurrently verify, filter, and rank a batch of proxies."""
    specs = [
        p if isinstance(p, ProxySpec) else parse_proxy_spec(p, default_protocol=default_protocol)
        for p in proxies
    ]
    if not specs:
        return {
            "summary": {
                "total_checked": 0,
                "ok_count": 0,
                "failed_count": 0,
                "matched": 0,
                "filtered_out": 0,
                "latency": None,
            },
            "results": [],
        }

    sem = asyncio.Semaphore(max(1, min(100, int(concurrency))))

    async def _run(spec: ProxySpec) -> dict[str, Any]:
        async with sem:
            return await check_proxy(
                spec,
                provider=provider,
                endpoint=endpoint,
                target=target,
                deep=deep,
                check_rotation=check_rotation,
                ai_services=ai_services,
                probe_urls=probe_urls,
                timeout_ms=timeout_ms,
                retries=retries,
                ai_concurrency=ai_concurrency,
                ai_service_overrides=ai_service_overrides,
                rir_endpoint_base=rir_endpoint_base,
                ssl_context=ssl_context,
            )

    raw_results = list(await asyncio.gather(*(_run(s) for s in specs)))
    ok_count = sum(1 for r in raw_results if r.get("ok"))
    failed_count = len(raw_results) - ok_count

    filtered = filter_check_results(raw_results, filters)
    ordered = sort_check_results(filtered["results"], sort_by) if sort_by else filtered["results"]
    latency = compute_latency_stats(ordered)

    return {
        "summary": {
            "total_checked": len(raw_results),
            "ok_count": ok_count,
            "failed_count": failed_count,
            "matched": filtered["matched"],
            "filtered_out": filtered["filtered_out"],
            "latency": latency,
        },
        "results": ordered,
    }


async def check_direct(
    *,
    provider: str = "auto",
    endpoint: str | None = None,
    deep: bool = False,
    ai_services: list[str] | tuple[str, ...] | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    timeout_ms: int = 8000,
    ai_concurrency: int = 5,
    ai_service_overrides: Mapping[str, str] | None = None,
    rir_endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Perform a direct (non-proxied) baseline IP and AI reachability check."""
    candidates = _resolve_candidates(provider, endpoint)
    started = time.monotonic()
    last_error: Exception | None = None
    success: dict[str, Any] | None = None

    for candidate in candidates:
        url = candidate["url"]
        parsed = urlsplit(url)
        if not parsed.hostname:
            last_error = ValueError(f'Invalid probe endpoint "{url}"')
            continue
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

        try:
            reader, writer, tcp_ms = await open_direct_stream(
                parsed.hostname, port, timeout_ms=timeout_ms
            )
            remaining = max(500, timeout_ms - round((time.monotonic() - started) * 1000))
            resp = await request_through_stream(
                reader,
                writer,
                url,
                timeout_ms=remaining,
                ssl_context=ssl_context,
            )
            if not (200 <= resp.status_code < 300):
                raise ConnectionError(f"Probe endpoint returned HTTP {resp.status_code}")
            payload = json.loads(resp.body)
            if isinstance(payload, dict) and (
                payload.get("success") is False or payload.get("status") == "fail"
            ):
                raise ValueError(payload.get("message") or "Probe endpoint reported lookup failure")

            success = {
                "candidate": candidate,
                "resp": resp,
                "payload": payload,
                "tcp_ms": tcp_ms,
            }
            break
        except Exception as exc:
            last_error = exc

    if success is None:
        return {
            "mode": "direct",
            "proxy": "direct (no proxy)",
            "protocol": "direct",
            "ok": False,
            "target": candidates[0]["url"] if candidates else None,
            "provider": None,
            "tcp_ms": None,
            "handshake_ms": None,
            "tls_ms": None,
            "ttfb_ms": None,
            "total_ms": round((time.monotonic() - started) * 1000),
            "status_code": None,
            **_empty_failure_fields(),
            "attempts": 1,
            "error": str(last_error) if last_error else "Direct probe failed",
        }

    resp = success["resp"]
    intel = extract_ip_intel(success["payload"])
    profile = await _enrich_profile(
        intel,
        deep=deep,
        timeout_ms=timeout_ms,
        rir_endpoint_base=rir_endpoint_base,
        ssl_context=ssl_context,
    )
    total_ms = round((time.monotonic() - started) * 1000)

    ai_result: dict[str, Any] | None = None
    if (ai_services and len(ai_services) > 0) or (probe_urls and len(probe_urls) > 0):
        ai_result = await check_ai_access(
            proxy_spec=None,
            services=list(ai_services or ()),
            probe_urls=list(probe_urls or ()),
            timeout_ms=timeout_ms,
            concurrency=ai_concurrency,
            service_overrides=ai_service_overrides,
            ssl_context=ssl_context,
        )

    grade = compute_ip_grade(profile, ai=ai_result)
    return {
        "mode": "direct",
        "proxy": "direct (no proxy)",
        "protocol": "direct",
        "ok": True,
        "target": success["candidate"]["url"],
        "provider": success["candidate"]["provider"],
        "tcp_ms": success["tcp_ms"],
        "handshake_ms": 0,
        "tls_ms": resp.tls_ms,
        "ttfb_ms": resp.ttfb_ms,
        "total_ms": total_ms,
        "status_code": resp.status_code,
        "ip": intel["ip"],
        "country": intel["country"],
        "city": intel["city"],
        "region": intel["region"],
        "asn": intel["asn"],
        "isp": intel["isp"],
        "org": intel["org"],
        "timezone": intel["timezone"],
        **profile,
        "grade": grade,
        "rotation": None,
        "ai": ai_result,
        "attempts": 1,
        "error": None,
    }
