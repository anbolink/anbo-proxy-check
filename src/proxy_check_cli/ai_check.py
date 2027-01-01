"""Reachability and unlock checks for 19 mainstream AI platforms and custom URLs."""

from __future__ import annotations

import asyncio
import re
import ssl
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

from .http_client import open_direct_stream, request_through_stream
from .parser import ProxySpec, parse_proxy_spec
from .protocols import connect_via_proxy

AI_SERVICES: dict[str, dict[str, str]] = {
    "openai": {"key": "openai", "label": "OpenAI", "url": "https://api.openai.com/v1/models"},
    "claude": {"key": "claude", "label": "Claude", "url": "https://api.anthropic.com/v1/models"},
    "gemini": {
        "key": "gemini",
        "label": "Gemini",
        "url": "https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyInvalidTestKey00000000000000000",
    },
    "grok": {"key": "grok", "label": "Grok/xAI", "url": "https://api.x.ai/v1/models"},
    "muse": {"key": "muse", "label": "Meta Muse", "url": "https://api.meta.ai/v1/models"},
    "cursor": {"key": "cursor", "label": "Cursor", "url": "https://api2.cursor.sh/"},
    "grok-web": {"key": "grok-web", "label": "Grok Web", "url": "https://grok.com/"},
    "muse-web": {"key": "muse-web", "label": "Muse Web", "url": "https://www.meta.ai/"},
    "copilot": {"key": "copilot", "label": "GitHub Copilot", "url": "https://api.githubcopilot.com/_ping"},
    "windsurf": {"key": "windsurf", "label": "Windsurf", "url": "https://server.codeium.com/"},
    "mistral": {"key": "mistral", "label": "Mistral", "url": "https://api.mistral.ai/v1/models"},
    "openrouter": {"key": "openrouter", "label": "OpenRouter", "url": "https://openrouter.ai/api/v1/models"},
    "groq": {"key": "groq", "label": "Groq", "url": "https://api.groq.com/openai/v1/models"},
    "cohere": {"key": "cohere", "label": "Cohere", "url": "https://api.cohere.com/v2/models"},
    "deepseek": {"key": "deepseek", "label": "DeepSeek", "url": "https://api.deepseek.com/models"},
    "perplexity": {"key": "perplexity", "label": "Perplexity", "url": "https://www.perplexity.ai/"},
    "github": {"key": "github", "label": "GitHub", "url": "https://api.github.com/zen"},
    "huggingface": {"key": "huggingface", "label": "HuggingFace", "url": "https://huggingface.co/api/whoami-v2"},
    "chatgpt": {"key": "chatgpt", "label": "ChatGPT Web", "url": "https://chatgpt.com/"},
}

AI_SERVICE_ALIASES: dict[str, str] = {
    "xai": "grok",
    "x": "grok",
    "twitter": "grok",
    "meta": "muse",
    "meta-ai": "muse",
    "meta-muse": "muse",
    "muse-spark": "muse",
    "muse-wonder": "muse",
    "fb": "muse",
    "llama": "muse",
    "anthropic": "claude",
    "claude-code": "claude",
    "google": "gemini",
    "google-ai": "gemini",
    "gpt": "openai",
    "codex": "openai",
    "github-copilot": "copilot",
    "codeium": "windsurf",
    "pplx": "perplexity",
    "or": "openrouter",
    "hf": "huggingface",
    "gh": "github",
}

DEFAULT_AI_SERVICES: tuple[str, ...] = (
    "openai",
    "claude",
    "gemini",
    "grok",
    "muse",
    "cursor",
)

_CF_CHALLENGE_RE = re.compile(
    r"just a moment|cf-browser-verification|challenge-platform", re.IGNORECASE
)
_GEO_BLOCK_RE = re.compile(
    r"unsupported_country|territory|not available in your country|"
    r"location is not supported|country_code|region is not supported",
    re.IGNORECASE,
)

_AUTH_API_SERVICES: frozenset[str] = frozenset(
    {
        "openai",
        "claude",
        "grok",
        "muse",
        "mistral",
        "groq",
        "cohere",
        "deepseek",
        "huggingface",
        "openrouter",
    }
)


def parse_ai_services_arg(raw: str | list[str] | tuple[str, ...] | bool | None) -> list[str]:
    """Parse a comma-separated string, list, ``"default"``, or ``"all"`` into canonical keys."""
    if raw is None or raw is True:
        return list(DEFAULT_AI_SERVICES)
    if raw is False:
        return []

    if isinstance(raw, (list, tuple)):
        items = [str(x).strip().lower() for x in raw if str(x).strip()]
        if not items:
            return list(DEFAULT_AI_SERVICES)
    else:
        trimmed = str(raw).strip().lower()
        if not trimmed or trimmed == "default":
            return list(DEFAULT_AI_SERVICES)
        if trimmed == "all":
            return list(AI_SERVICES.keys())
        items = [part.strip() for part in trimmed.split(",") if part.strip()]

    if "all" in items:
        return list(AI_SERVICES.keys())

    deduped: list[str] = []
    for raw_key in items:
        key = AI_SERVICE_ALIASES.get(raw_key, raw_key)
        if key not in AI_SERVICES:
            supported = ", ".join(AI_SERVICES.keys())
            raise ValueError(f'Unknown AI service "{raw_key}" (supported: {supported}, or all)')
        if key not in deduped:
            deduped.append(key)
    return deduped


def evaluate_ai_response(
    service_key: str,
    status_code: int,
    headers: Mapping[str, str] | None = None,
    body: str = "",
) -> dict[str, Any]:
    """Evaluate an HTTP response for reachability, geo-blocks, Cloudflare challenges, or 429."""
    norm_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body_str = str(body or "")
    lower_body = body_str.lower()

    if "challenge" in norm_headers.get("cf-mitigated", "").lower() or (
        status_code == 403 and _CF_CHALLENGE_RE.search(body_str)
    ):
        return {
            "ok": False,
            "status": "cf_challenge",
            "detail": "Cloudflare challenge (403)",
        }

    if status_code == 429:
        return {
            "ok": False,
            "status": "rate_limited",
            "detail": "Rate limited (429)",
        }

    has_geo = bool(_GEO_BLOCK_RE.search(body_str))

    if service_key in _AUTH_API_SERVICES:
        if status_code == 200 or status_code == 401:
            return {"ok": True, "status": "ok", "detail": f"Reachable ({status_code})"}
        if status_code == 403:
            return (
                {"ok": False, "status": "geo_blocked", "detail": "Geo-blocked (403)"}
                if has_geo
                else {"ok": False, "status": "blocked", "detail": "Blocked (403)"}
            )
        if status_code == 400 and (
            "api key" in lower_body or "invalid_request_error" in lower_body
        ):
            return {"ok": True, "status": "ok", "detail": f"Reachable ({status_code})"}
    elif service_key == "gemini":
        if status_code in (200, 400, 401) and not has_geo:
            return {"ok": True, "status": "ok", "detail": f"Reachable ({status_code})"}
        if status_code == 403 or has_geo:
            return (
                {"ok": False, "status": "geo_blocked", "detail": f"Geo-blocked ({status_code})"}
                if has_geo
                else {"ok": False, "status": "blocked", "detail": "Blocked (403)"}
            )
    elif service_key in ("cursor", "windsurf", "copilot"):
        if (200 <= status_code < 400) or status_code in (400, 401, 404, 405):
            return {"ok": True, "status": "ok", "detail": f"Reachable ({status_code})"}
        if status_code == 403:
            return (
                {"ok": False, "status": "geo_blocked", "detail": "Geo-blocked (403)"}
                if has_geo
                else {"ok": False, "status": "blocked", "detail": "Blocked (403)"}
            )
    else:
        if (200 <= status_code < 400) or status_code == 401:
            return {"ok": True, "status": "ok", "detail": f"Reachable ({status_code})"}
        if status_code == 403:
            return (
                {"ok": False, "status": "geo_blocked", "detail": "Geo-blocked (403)"}
                if has_geo
                else {"ok": False, "status": "blocked", "detail": "Blocked (403)"}
            )

    if status_code >= 500:
        return {"ok": False, "status": "error", "detail": f"HTTP {status_code}"}
    return {"ok": False, "status": "unexpected", "detail": f"Unexpected HTTP {status_code}"}


async def check_ai_service(
    service: str = "custom",
    *,
    url: str | None = None,
    label: str | None = None,
    proxy_spec: ProxySpec | str | None = None,
    default_protocol: str = "socks5",
    timeout_ms: int = 8000,
    service_overrides: Mapping[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Probe a single AI service or custom URL directly or via proxy."""
    service_def = AI_SERVICES.get(service)
    resolved_url = (
        (service_overrides.get(service) if service_overrides else None)
        or url
        or (service_def["url"] if service_def else None)
    )
    resolved_label = label or (service_def["label"] if service_def else resolved_url)
    started = time.monotonic()

    if not resolved_url:
        return {
            "service": service,
            "label": resolved_label,
            "url": None,
            "ok": False,
            "status": "error",
            "http_status": None,
            "latency_ms": 0,
            "detail": f'No URL specified for service "{service}"',
        }

    parsed = urlsplit(resolved_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return {
            "service": service,
            "label": resolved_label,
            "url": resolved_url,
            "ok": False,
            "status": "error",
            "http_status": None,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "detail": f'Invalid URL "{resolved_url}"',
        }

    target_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    spec: ProxySpec | None = None
    if proxy_spec is not None:
        spec = (
            proxy_spec
            if isinstance(proxy_spec, ProxySpec)
            else parse_proxy_spec(proxy_spec, default_protocol=default_protocol)
        )

    try:
        if spec is not None:
            reader, writer, _ = await connect_via_proxy(
                spec,
                parsed.hostname,
                target_port,
                timeout_ms=timeout_ms,
                ssl_context=ssl_context,
            )
        else:
            reader, writer, _ = await open_direct_stream(
                parsed.hostname, target_port, timeout_ms=timeout_ms
            )

        remaining_ms = max(500, timeout_ms - round((time.monotonic() - started) * 1000))
        resp = await request_through_stream(
            reader,
            writer,
            resolved_url,
            timeout_ms=remaining_ms,
            headers={"User-Agent": "Mozilla/5.0 (compatible; proxy-check-cli/0.1.1)"},
            ssl_context=ssl_context,
        )
        verdict = evaluate_ai_response(service, resp.status_code, resp.headers, resp.body)
        return {
            "service": service,
            "label": resolved_label,
            "url": resolved_url,
            "ok": verdict["ok"],
            "status": verdict["status"],
            "http_status": resp.status_code,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "detail": verdict["detail"],
        }
    except Exception as exc:
        return {
            "service": service,
            "label": resolved_label,
            "url": resolved_url,
            "ok": False,
            "status": "error",
            "http_status": None,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "detail": str(exc),
        }


async def check_ai_access(
    *,
    proxy_spec: ProxySpec | str | None = None,
    default_protocol: str = "socks5",
    services: list[str] | tuple[str, ...] | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    timeout_ms: int = 8000,
    concurrency: int = 5,
    service_overrides: Mapping[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Probe multiple AI services and/or custom URLs concurrently."""
    selected = list(DEFAULT_AI_SERVICES) if services is None else list(services)
    tasks: list[dict[str, Any]] = [{"service": svc} for svc in selected]
    for custom_url in probe_urls or ():
        parsed = urlsplit(custom_url)
        label = parsed.hostname or custom_url
        tasks.append({"service": "custom", "url": custom_url, "label": label})

    if not tasks:
        return {
            "ok": True,
            "passed": 0,
            "total": 0,
            "failed_services": [],
            "services": [],
        }

    sem = asyncio.Semaphore(max(1, min(concurrency, len(tasks))))

    async def _run(task: dict[str, Any]) -> dict[str, Any]:
        async with sem:
            return await check_ai_service(
                task["service"],
                url=task.get("url"),
                label=task.get("label"),
                proxy_spec=proxy_spec,
                default_protocol=default_protocol,
                timeout_ms=timeout_ms,
                service_overrides=service_overrides,
                ssl_context=ssl_context,
            )

    results = await asyncio.gather(*(_run(task) for task in tasks))
    passed = sum(1 for r in results if r["ok"])
    failed = [
        r["label"] if r["service"] == "custom" else r["service"]
        for r in results
        if not r["ok"]
    ]
    return {
        "ok": passed == len(results),
        "passed": passed,
        "total": len(results),
        "failed_services": failed,
        "services": list(results),
    }
