"""Command-line interface for proxy-check-cli."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from .ai_check import (
    AI_SERVICES,
    AI_SERVICE_ALIASES,
    DEFAULT_AI_SERVICES,
    check_ai_access,
    parse_ai_services_arg,
)
from .filter import format_export
from .ip_intel import SUPPORTED_PROVIDERS, check_ip, mask_ip_address
from .mcp import run_mcp_server
from .parser import (
    ProxySpec,
    load_ip_file,
    load_proxy_file,
    mask_proxy,
    parse_ip_list_text,
    parse_proxy_spec,
    parse_proxy_text,
)
from .probe import audit_proxies, check_direct
from .report import render_html_report
from .scanner import scan_local_proxies

__version__ = "0.1.0"


def _use_color(no_color: bool, stream: Any) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return bool(hasattr(stream, "isatty") and stream.isatty())


def _paint(enabled: bool, code: str, text: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if enabled else text


def _looks_like_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token.strip())
        return True
    except ValueError:
        return False


def _looks_like_ai_list(token: str) -> bool:
    lower = token.strip().lower()
    if not lower or "://" in lower or "/" in lower or ":" in lower:
        return False
    if lower in ("all", "default"):
        return True
    parts = [p.strip() for p in lower.split(",") if p.strip()]
    return bool(parts) and all(p in AI_SERVICES or p in AI_SERVICE_ALIASES for p in parts)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxy-check",
        description=(
            f"proxy-check v{__version__} — Zero-dependency async proxy checker, "
            "residential/native IP grader, AI unlock tester & MCP server."
        ),
        epilog="Online tools: https://www.anbolink.com/tools/proxy-check-cli",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Subcommand (scan|ai|mcp), proxy specs, or IPv4/IPv6 addresses.",
    )
    parser.add_argument("-p", "--proxy", action="append", default=[], help="Proxy spec (repeatable).")
    parser.add_argument("-f", "--file", help="Read proxy list from file ('-' for STDIN).")
    parser.add_argument(
        "-t",
        "--type",
        default="socks5",
        choices=("socks5", "socks4", "socks4a", "http", "https"),
        help="Default protocol for bare host:port specs (default: socks5).",
    )
    parser.add_argument("--direct", action="store_true", help="Run direct baseline check.")
    parser.add_argument("--target", help="Raw TCP/TLS tunnel target host:port.")
    parser.add_argument("--endpoint", help="Custom IP/ASN JSON endpoint.")
    parser.add_argument(
        "--provider",
        default="auto",
        choices=SUPPORTED_PROVIDERS,
        help="IP intelligence provider (default: auto).",
    )
    parser.add_argument("--timeout", type=int, default=8000, help="Per-check timeout in ms.")
    parser.add_argument("-c", "--concurrency", type=int, default=5, help="Max concurrent checks (1..100).")
    parser.add_argument("--retries", type=int, default=0, help="Retries per proxy (0..3).")
    parser.add_argument("--ip", action="append", default=[], help="IPv4/IPv6 address to inspect.")
    parser.add_argument("--ip-file", help="Read IP list from file ('-' for STDIN).")
    parser.add_argument("--deep", action="store_true", help="Run rDNS + RIR native-origin checks.")
    parser.add_argument(
        "--ai",
        nargs="?",
        const="default",
        default=None,
        help=f"Test AI platforms (default: {','.join(DEFAULT_AI_SERVICES)}; or 'all').",
    )
    parser.add_argument("--no-ai", action="store_true", help="Skip default AI probes in self-check/scan.")
    parser.add_argument("--probe-url", action="append", default=[], help="Custom URL to probe.")
    parser.add_argument("--check-rotation", action="store_true", help="Detect static vs rotating exit IP.")
    parser.add_argument("--share", action="store_true", help="Mask IPs and omit rDNS for sharing.")
    parser.add_argument("--mask-ip", action="store_true", help="Mask IP addresses in output.")
    parser.add_argument("--only-residential", action="store_true", help="Keep residential/mobile only.")
    parser.add_argument("--only-home", action="store_true", help="Keep home broadband only.")
    parser.add_argument("--only-native", action="store_true", help="Keep native-origin IPs only (implies --deep).")
    parser.add_argument("--clean-only", action="store_true", help="Keep low-risk clean proxies only.")
    parser.add_argument("--ip-type", help="Comma-separated IP categories to keep.")
    parser.add_argument("--max-risk", type=int, help="Max risk score (0..100).")
    parser.add_argument("--country", help="Comma-separated ISO country codes (e.g. US,JP,SG).")
    parser.add_argument("--max-latency", type=int, help="Max total latency in ms.")
    parser.add_argument("--require-ai", help="Comma-separated AI services required to pass.")
    parser.add_argument(
        "--sort",
        choices=("latency", "risk", "status"),
        default=None,
        help="Sort results by latency, risk, or status.",
    )
    parser.add_argument("--export-ok", help="Write matched healthy results to file.")
    parser.add_argument(
        "--export-format",
        default="url",
        choices=("url", "hostport", "json", "jsonl", "csv", "html"),
        help="Format for --export-ok (default: url).",
    )
    parser.add_argument("--html-report", help="Write a standalone zero-CDN HTML report to path.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    parser.add_argument("--jsonl", action="store_true", help="Output newline-delimited JSONL.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    parser.add_argument("--mcp", action="store_true", help="Start stdio MCP server.")
    parser.add_argument("-v", "--version", action="version", version=f"anbo-proxy-check {__version__}")
    return parser


def _mask_row_for_display(row: dict[str, Any], *, mask_ip: bool, share: bool) -> dict[str, Any]:
    if not mask_ip and not share:
        return row
    copy = dict(row)
    if copy.get("ip"):
        copy["ip"] = mask_ip_address(copy["ip"])
    if share:
        copy["rdns"] = None
    return copy


def _format_ai_summary(ai: dict[str, Any] | None, color: bool) -> str:
    if not ai or not ai.get("services"):
        return ""
    tokens = []
    for svc in ai["services"]:
        label = svc.get("label") or svc.get("service")
        if svc.get("ok"):
            tokens.append(f"{_paint(color, '32', 'OK')} {label}")
        else:
            tag = svc.get("status") or "err"
            tokens.append(f"{_paint(color, '31', 'X')} {label}({tag})")
    count = f"({ai['passed']}/{ai['total']})"
    return f"  AI: {'  '.join(tokens)} {count}"


def _print_result_line(row: dict[str, Any], *, color: bool, stream: Any) -> None:
    ok = bool(row.get("ok"))
    status = _paint(color, "32", "[OK]  ") if ok else _paint(color, "31", "[FAIL]")
    proxy = row.get("proxy") or row.get("ip") or "-"
    ms = f"{row['total_ms']}ms" if row.get("total_ms") is not None else (
        f"{row['latency_ms']}ms" if row.get("latency_ms") is not None else "-"
    )
    if not ok:
        stream.write(f"{status} {proxy}  {ms}  {row.get('error') or 'failed'}\n")
        return

    grade = row.get("grade") or "-"
    grade_code = "32" if grade in ("S", "A") else ("36" if grade == "B" else ("33" if grade == "C" else "31"))
    grade_str = _paint(color, grade_code, f"Grade:{grade}")
    ip = row.get("ip") or "-"
    loc = "/".join(x for x in (row.get("country"), row.get("city")) if x) or "-"
    cat = row.get("ip_category") or "unknown"
    if row.get("is_home_broadband"):
        cat += "/home"
    if row.get("is_native") is True:
        cat += "/native"
    risk = row.get("risk") or {}
    risk_str = f"risk:{risk['score']}({risk.get('level', '')})" if "score" in risk else "risk:-"
    ai_str = _format_ai_summary(row.get("ai"), color)
    stream.write(f"{status} {proxy}  {ms}  {grade_str}  {ip}  {loc}  {cat}  {risk_str}{ai_str}\n")


async def _run_async(args: argparse.Namespace) -> int:
    stdout = sys.stdout
    stderr = sys.stderr
    color = _use_color(args.no_color, stdout)

    positionals = list(args.targets)
    subcommand: str | None = None
    if positionals and positionals[0].lower() in ("scan", "ai", "mcp"):
        subcommand = positionals.pop(0).lower()

    if args.mcp or subcommand == "mcp":
        await run_mcp_server()
        return 0

    ai_services: list[str] | None = None
    if args.ai is not None:
        ai_services = parse_ai_services_arg(args.ai)
    elif args.require_ai:
        ai_services = parse_ai_services_arg(args.require_ai)

    deep = bool(args.deep or args.only_native)
    mask_ip = bool(args.mask_ip or args.share)

    if subcommand == "scan":
        scan_ai = [] if args.no_ai else (ai_services if ai_services is not None else list(DEFAULT_AI_SERVICES))
        res = await scan_local_proxies(
            check_options={
                "provider": args.provider,
                "endpoint": args.endpoint,
                "deep": deep,
                "ai_services": scan_ai or None,
                "timeout_ms": args.timeout,
            }
        )
        if args.json:
            stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        elif args.jsonl:
            for item in res["proxies"]:
                stdout.write(json.dumps(item, ensure_ascii=False) + "\n")
        else:
            stdout.write(f"Detected {res['detected_count']} local proxy port(s).\n")
            for item in res["proxies"]:
                _print_result_line(
                    _mask_row_for_display(item, mask_ip=mask_ip, share=args.share),
                    color=color,
                    stream=stdout,
                )
        return 0

    if subcommand == "ai":
        proxy_arg: str | None = args.proxy[0] if args.proxy else None
        svc_arg: str | None = args.ai
        for tok in positionals:
            if svc_arg is None and _looks_like_ai_list(tok):
                svc_arg = tok
            elif proxy_arg is None:
                proxy_arg = tok
        selected_svcs = parse_ai_services_arg(svc_arg)
        res = await check_ai_access(
            proxy_spec=proxy_arg,
            default_protocol=args.type,
            services=selected_svcs,
            probe_urls=args.probe_url or None,
            timeout_ms=args.timeout,
            concurrency=args.concurrency,
        )
        if args.json:
            stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        elif args.jsonl:
            for item in res["services"]:
                stdout.write(json.dumps(item, ensure_ascii=False) + "\n")
        else:
            mode_label = mask_proxy(parse_proxy_spec(proxy_arg, args.type)) if proxy_arg else "direct"
            stdout.write(f"AI reachability ({mode_label}): {res['passed']}/{res['total']}\n")
            for svc in res["services"]:
                sym = _paint(color, "32", "[OK]  ") if svc["ok"] else _paint(color, "31", "[FAIL]")
                stdout.write(f"  {sym} {svc['label']:<15} {svc['latency_ms']:>5}ms  {svc['detail']}\n")
        return 0 if res["ok"] else 1

    # Collect proxy specs and IP addresses.
    proxy_specs: list[ProxySpec] = []
    ip_targets: list[str] = list(args.ip)

    for raw in args.proxy:
        proxy_specs.append(parse_proxy_spec(raw, default_protocol=args.type))
    if args.file:
        if args.file == "-":
            proxy_specs.extend(parse_proxy_text(sys.stdin.read(), default_protocol=args.type))
        else:
            proxy_specs.extend(load_proxy_file(args.file, default_protocol=args.type))
    if args.ip_file:
        if args.ip_file == "-":
            ip_targets.extend(parse_ip_list_text(sys.stdin.read()))
        else:
            ip_targets.extend(load_ip_file(args.ip_file))

    for tok in positionals:
        if _looks_like_ip(tok):
            ip_targets.append(tok.strip())
        else:
            proxy_specs.append(parse_proxy_spec(tok, default_protocol=args.type))

    # IP-only inspection mode.
    if ip_targets and not proxy_specs and not args.direct:
        results = await asyncio.gather(
            *(
                check_ip(ip, provider=args.provider, endpoint=args.endpoint, deep=deep, timeout_ms=args.timeout)
                for ip in ip_targets
            )
        )
        display_rows = [_mask_row_for_display(r, mask_ip=mask_ip, share=args.share) for r in results]
        if args.html_report:
            Path(args.html_report).write_text(render_html_report(display_rows), encoding="utf-8")
        if args.json:
            stdout.write(json.dumps(display_rows, indent=2, ensure_ascii=False) + "\n")
        elif args.jsonl:
            for r in display_rows:
                stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
        else:
            for r in display_rows:
                _print_result_line(r, color=color, stream=stdout)
        return 0 if any(r.get("ok") for r in results) else 1

    # Self-check direct mode when no proxies were specified.
    if not proxy_specs:
        direct_ai = [] if args.no_ai else (ai_services if ai_services is not None else list(DEFAULT_AI_SERVICES))
        row = await check_direct(
            provider=args.provider,
            endpoint=args.endpoint,
            deep=deep,
            ai_services=direct_ai or None,
            probe_urls=args.probe_url or None,
            timeout_ms=args.timeout,
            ai_concurrency=args.concurrency,
        )
        display_row = _mask_row_for_display(row, mask_ip=mask_ip, share=args.share)
        if args.html_report:
            Path(args.html_report).write_text(render_html_report([display_row]), encoding="utf-8")
        if args.json:
            stdout.write(json.dumps(display_row, indent=2, ensure_ascii=False) + "\n")
        elif args.jsonl:
            stdout.write(json.dumps(display_row, ensure_ascii=False) + "\n")
        else:
            _print_result_line(display_row, color=color, stream=stdout)
            if args.share:
                stdout.write("Checked with proxy-check-cli — https://www.anbolink.com/tools/proxy-check-cli\n")
        return 0 if row.get("ok") else 1

    # Proxy batch / single mode.
    spec_map = {mask_proxy(spec): spec for spec in proxy_specs}
    filters = {
        "only_residential": args.only_residential,
        "only_home": args.only_home,
        "only_native": args.only_native,
        "clean_only": args.clean_only,
        "ip_types": [t.strip() for t in args.ip_type.split(",") if t.strip()] if args.ip_type else None,
        "max_risk": args.max_risk,
        "countries": [c.strip() for c in args.country.split(",") if c.strip()] if args.country else None,
        "max_latency": args.max_latency,
        "require_ai": parse_ai_services_arg(args.require_ai) if args.require_ai else None,
    }

    batch = await audit_proxies(
        proxy_specs,
        concurrency=args.concurrency,
        filters=filters,
        sort_by=args.sort,
        provider=args.provider,
        endpoint=args.endpoint,
        target=args.target,
        deep=deep,
        check_rotation=args.check_rotation,
        ai_services=ai_services,
        probe_urls=args.probe_url or None,
        timeout_ms=args.timeout,
        retries=args.retries,
        ai_concurrency=min(5, args.concurrency),
    )

    rows = list(batch["results"])
    if args.direct:
        direct_row = await check_direct(
            provider=args.provider,
            endpoint=args.endpoint,
            deep=deep,
            ai_services=ai_services,
            probe_urls=args.probe_url or None,
            timeout_ms=args.timeout,
        )
        rows = [direct_row] + rows

    display_rows = [_mask_row_for_display(r, mask_ip=mask_ip, share=args.share) for r in rows]

    if args.export_ok:
        export_text = format_export(rows, spec_map=spec_map, fmt=args.export_format)
        Path(args.export_ok).write_text(export_text, encoding="utf-8")

    if args.html_report:
        Path(args.html_report).write_text(render_html_report(display_rows), encoding="utf-8")

    if args.json:
        payload = {"summary": batch["summary"], "results": display_rows}
        stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    elif args.jsonl:
        for r in display_rows:
            stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
    else:
        for r in display_rows:
            _print_result_line(r, color=color, stream=stdout)
        summary = batch["summary"]
        lat = summary.get("latency")
        lat_str = f"  latency(min/avg/p95/max): {lat['min']}/{lat['avg']}/{lat['p95']}/{lat['max']}ms" if lat else ""
        stderr.write(
            f"Summary: checked={summary['total_checked']} ok={summary['ok_count']} "
            f"matched={summary['matched']} filtered={summary['filtered_out']}{lat_str}\n"
        )

    return 0 if batch["summary"]["matched"] > 0 else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_async(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
