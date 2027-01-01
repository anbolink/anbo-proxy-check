"""Filtering, sorting, latency statistics, and multi-format export helpers."""

from __future__ import annotations

import csv
import io
import json
import math
from typing import Any, Mapping

from .parser import ProxySpec, format_proxy_export
from .report import render_html_report


def has_active_filters(filters: Mapping[str, Any] | None) -> bool:
    """Return True if any filter criterion is enabled."""
    if not filters:
        return False
    return bool(
        filters.get("only_residential")
        or filters.get("only_home")
        or filters.get("only_native")
        or filters.get("clean_only")
        or filters.get("ip_types")
        or filters.get("max_risk") is not None
        or filters.get("countries")
        or filters.get("max_latency") is not None
        or filters.get("require_ai")
    )


def matches_filters(row: Mapping[str, Any], filters: Mapping[str, Any] | None) -> bool:
    """Check whether a single probe result satisfies all active filter criteria."""
    if not row.get("ok"):
        return False
    if not filters:
        return True

    if filters.get("only_residential") and row.get("is_residential") is not True:
        return False
    if filters.get("only_home") and row.get("is_home_broadband") is not True:
        return False
    if filters.get("only_native") and row.get("is_native") is not True:
        return False

    ip_types = filters.get("ip_types")
    if ip_types:
        allowed = {str(t).strip().lower() for t in ip_types if str(t).strip()}
        cat = str(row.get("ip_category") or "").lower()
        home_match = bool(
            ("home" in allowed or "broadband" in allowed)
            and row.get("is_home_broadband") is True
        )
        res_match = bool("residential" in allowed and row.get("is_residential") is True)
        if cat not in allowed and not home_match and not res_match:
            return False

    if filters.get("clean_only"):
        risk = row.get("risk") or {}
        score = risk.get("score", 100)
        if (
            score > 30
            or risk.get("is_proxy") is True
            or risk.get("is_vpn") is True
            or risk.get("is_tor") is True
            or risk.get("is_abuser") is True
        ):
            return False

    max_risk = filters.get("max_risk")
    if max_risk is not None:
        risk = row.get("risk") or {}
        score = risk.get("score", 100)
        if score > max_risk:
            return False

    countries = filters.get("countries")
    if countries:
        allowed_countries = {
            str(c).strip().upper() for c in countries if str(c).strip()
        }
        country = str(row.get("country") or "").strip().upper()
        if not country or country not in allowed_countries:
            return False

    max_latency = filters.get("max_latency")
    if max_latency is not None:
        total_ms = row.get("total_ms")
        if total_ms is None or not math.isfinite(float(total_ms)) or total_ms > max_latency:
            return False

    require_ai = filters.get("require_ai")
    if require_ai:
        ai_services = (row.get("ai") or {}).get("services") or []
        for req in require_ai:
            target = str(req).strip().lower()
            found = any(
                svc.get("ok") is True
                and (
                    str(svc.get("service") or "").lower() == target
                    or str(svc.get("label") or "").lower() == target
                )
                for svc in ai_services
            )
            if not found:
                return False

    return True


def filter_check_results(
    results: list[dict[str, Any]], filters: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Filter non-direct proxy rows while preserving any leading direct baseline row."""
    direct_rows = [r for r in results if r.get("mode") == "direct"]
    target_rows = [r for r in results if r.get("mode") != "direct"]

    if not has_active_filters(filters):
        return {
            "results": list(results),
            "total_before_filter": len(target_rows),
            "matched": sum(1 for r in target_rows if r.get("ok")),
            "filtered_out": 0,
        }

    matched = [r for r in target_rows if matches_filters(r, filters)]
    return {
        "results": direct_rows + matched,
        "total_before_filter": len(target_rows),
        "matched": len(matched),
        "filtered_out": len(target_rows) - len(matched),
    }


def sort_check_results(
    results: list[dict[str, Any]], sort_by: str | None = "latency"
) -> list[dict[str, Any]]:
    """Sort probe results by ``latency``, ``risk``, or ``status`` (keeping direct row first)."""
    if not sort_by:
        return list(results)
    mode = sort_by.strip().lower()
    direct_rows = [r for r in results if r.get("mode") == "direct"]
    target_rows = [r for r in results if r.get("mode") != "direct"]

    if mode == "latency":
        sorted_targets = sorted(
            target_rows,
            key=lambda r: (
                0 if r.get("ok") else 1,
                r.get("total_ms") if r.get("total_ms") is not None else float("inf"),
            ),
        )
    elif mode == "risk":
        sorted_targets = sorted(
            target_rows,
            key=lambda r: (
                0 if r.get("ok") else 1,
                (r.get("risk") or {}).get("score", 999),
                r.get("total_ms") if r.get("total_ms") is not None else float("inf"),
            ),
        )
    elif mode == "status":
        sorted_targets = sorted(
            target_rows, key=lambda r: (0 if r.get("ok") else 1)
        )
    else:
        raise ValueError(
            f'Unsupported sort mode "{sort_by}" (expected latency, risk, or status)'
        )

    return direct_rows + sorted_targets


def compute_latency_stats(results: list[dict[str, Any]]) -> dict[str, int] | None:
    """Compute min/avg/p50/p95/max latency statistics for healthy non-direct rows."""
    latencies = sorted(
        int(r["total_ms"])
        for r in results
        if r.get("mode") != "direct"
        and r.get("ok")
        and r.get("total_ms") is not None
    )
    if not latencies:
        return None

    def _percentile(p: float) -> int:
        idx = min(len(latencies) - 1, max(0, math.ceil((p / 100.0) * len(latencies)) - 1))
        return latencies[idx]

    return {
        "min": latencies[0],
        "avg": round(sum(latencies) / len(latencies)),
        "p50": _percentile(50),
        "p95": _percentile(95),
        "max": latencies[-1],
    }


def format_export(
    rows: list[dict[str, Any]],
    spec_map: Mapping[str, ProxySpec] | None = None,
    fmt: str = "url",
) -> str:
    """Format results into ``url``, ``hostport``, ``json``, ``jsonl``, ``csv``, or ``html``."""
    mode = (fmt or "url").strip().lower()
    if mode == "json":
        return json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
    if mode == "jsonl":
        if not rows:
            return ""
        return "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
    if mode == "html":
        return render_html_report(rows)
    if mode == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "status",
                "proxy",
                "latency_ms",
                "exit_ip",
                "country",
                "city",
                "asn",
                "isp",
                "category",
                "residential",
                "home_broadband",
                "native",
                "rir_country",
                "risk_score",
                "risk_level",
                "grade",
                "rotation",
                "ai_passed",
                "ai_total",
                "error",
            ]
        )
        for r in rows:
            risk = r.get("risk") or {}
            rotation = r.get("rotation") or {}
            ai = r.get("ai") or {}
            writer.writerow(
                [
                    "OK" if r.get("ok") else "FAIL",
                    r.get("proxy", ""),
                    r.get("total_ms", ""),
                    r.get("ip", ""),
                    r.get("country", ""),
                    r.get("city", ""),
                    r.get("asn", ""),
                    r.get("isp", ""),
                    r.get("ip_category", ""),
                    r.get("is_residential", ""),
                    r.get("is_home_broadband", ""),
                    r.get("is_native", ""),
                    r.get("rir_country", ""),
                    risk.get("score", ""),
                    risk.get("level", ""),
                    r.get("grade", ""),
                    rotation.get("type", ""),
                    ai.get("passed", "") if ai else "",
                    ai.get("total", "") if ai else "",
                    r.get("error", "") or "",
                ]
            )
        return buf.getvalue()
    if mode in ("url", "hostport"):
        lines: list[str] = []
        for r in rows:
            if not r.get("ok"):
                continue
            proxy_key = r.get("proxy")
            spec = spec_map.get(proxy_key) if spec_map and proxy_key else None
            if spec is not None:
                lines.append(format_proxy_export(spec, mode))
        return ("\n".join(lines) + "\n") if lines else ""

    raise ValueError(
        f'Unsupported export format "{fmt}" '
        "(expected url, hostport, json, jsonl, csv, or html)"
    )
