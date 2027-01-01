"""Standalone zero-CDN HTML audit report generator."""

from __future__ import annotations

import html
import math
from datetime import datetime, timezone
from typing import Any, Sequence


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _grade_class(grade: str | None) -> str:
    if grade in ("S", "A"):
        return "grade-sa"
    if grade == "B":
        return "grade-b"
    if grade == "C":
        return "grade-c"
    if grade in ("D", "F"):
        return "grade-df"
    return "grade-na"


def render_html_report(
    results: Sequence[dict[str, Any]],
    title: str = "Proxy Check Audit Report",
) -> str:
    """Render a standalone zero-CDN HTML5 audit report for proxy check results.

    All dynamic strings are HTML-escaped. Credentials should already be masked
    by :func:`proxy_check_cli.parser.mask_proxy`.
    """
    rows = list(results)
    targets = [r for r in rows if r.get("mode") != "direct"]
    total = len(targets) if targets else len(rows)
    healthy_list = [r for r in (targets if targets else rows) if r.get("ok")]
    healthy = len(healthy_list)
    latencies = [
        int(r["total_ms"])
        for r in healthy_list
        if r.get("total_ms") is not None and math.isfinite(float(r["total_ms"]))
    ]
    avg_latency = f"{round(sum(latencies) / len(latencies))} ms" if latencies else "-"
    max_latency = max(latencies) if latencies else 1
    res_count = sum(
        1
        for r in healthy_list
        if r.get("is_residential") is True or r.get("is_home_broadband") is True
    )
    sa_count = sum(1 for r in healthy_list if r.get("grade") in ("S", "A"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    table_rows: list[str] = []
    for r in rows:
        ok = bool(r.get("ok"))
        status_badge = (
            '<span class="pill ok">OK</span>'
            if ok
            else '<span class="pill fail">FAIL</span>'
        )
        grade = r.get("grade")
        grade_html = (
            f'<span class="grade {_grade_class(grade)}">{_esc(grade)}</span>'
            if grade
            else '<span class="muted">-</span>'
        )
        total_ms = r.get("total_ms")
        if total_ms is not None and ok:
            pct = max(4, min(100, round((float(total_ms) / max(1, max_latency)) * 100)))
            latency_html = (
                f'<div class="lat-wrap"><span>{_esc(total_ms)} ms</span>'
                f'<div class="lat-track"><div class="lat-fill" style="width:{pct}%"></div></div></div>'
            )
        elif total_ms is not None:
            latency_html = f'<span class="muted">{_esc(total_ms)} ms</span>'
        else:
            latency_html = '<span class="muted">-</span>'

        country = r.get("country") or ""
        city = r.get("city") or ""
        location = " / ".join(part for part in (country, city) if part) or "-"

        cat = r.get("ip_category") or "unknown"
        if r.get("is_home_broadband"):
            cat_label = f"{cat} (home)"
        elif r.get("is_native") is True:
            cat_label = f"{cat} (native)"
        else:
            cat_label = cat

        risk = r.get("risk") or {}
        if "score" in risk and risk["score"] is not None:
            risk_text = f"{risk['score']} ({risk.get('level', '')})"
        else:
            risk_text = "-"

        ai = r.get("ai")
        if isinstance(ai, dict) and ai.get("services"):
            pills = []
            for svc in ai["services"]:
                svc_cls = "ai-ok" if svc.get("ok") else "ai-fail"
                pills.append(
                    f'<span class="ai-pill {svc_cls}">{_esc(svc.get("label") or svc.get("service"))}</span>'
                )
            ai_html = '<div class="ai-list">' + "".join(pills) + "</div>"
        else:
            ai_html = '<span class="muted">-</span>'

        detail = _esc(r.get("error") or r.get("isp") or r.get("asn") or "")
        table_rows.append(
            "<tr>"
            f"<td>{status_badge}</td>"
            f"<td><code>{_esc(r.get('proxy') or '-')}</code></td>"
            f"<td>{grade_html}</td>"
            f"<td>{latency_html}</td>"
            f"<td><code>{_esc(r.get('ip') or '-')}</code></td>"
            f"<td>{_esc(location)}</td>"
            f"<td>{_esc(cat_label)}</td>"
            f"<td>{_esc(risk_text)}</td>"
            f"<td>{ai_html}</td>"
            f'<td class="detail">{detail or "-"}</td>'
            "</tr>"
        )

    body_rows = "\n".join(table_rows) if table_rows else (
        '<tr><td colspan="10" class="empty">No results to display.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0b1020;
    --panel: #121a2e;
    --border: #24314f;
    --text: #e6ecf8;
    --muted: #8ea0c2;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 20px 48px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #162447 0%, var(--bg) 52%);
    color: var(--text);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
  .table-box {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; min-width: 960px; font-size: 13px; }}
  th, td {{ padding: 11px 14px; border-bottom: 1px solid rgba(36, 49, 79, 0.7); text-align: left; vertical-align: middle; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; background: rgba(255,255,255,0.02); }}
  tr:last-child td {{ border-bottom: none; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #dbeafe; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .pill.ok {{ background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .pill.fail {{ background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }}
  .grade {{ display: inline-flex; width: 26px; height: 26px; align-items: center; justify-content: center; border-radius: 7px; font-weight: 800; font-size: 12px; }}
  .grade-sa {{ background: rgba(34, 197, 94, 0.2); color: #4ade80; }}
  .grade-b {{ background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }}
  .grade-c {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; }}
  .grade-df {{ background: rgba(239, 68, 68, 0.2); color: #f87171; }}
  .grade-na {{ background: rgba(142, 160, 194, 0.15); color: var(--muted); }}
  .lat-wrap {{ min-width: 90px; }}
  .lat-track {{ height: 5px; background: rgba(142, 160, 194, 0.18); border-radius: 999px; margin-top: 4px; overflow: hidden; }}
  .lat-fill {{ height: 100%; background: linear-gradient(90deg, var(--ok), var(--accent)); border-radius: 999px; }}
  .ai-list {{ display: flex; flex-wrap: wrap; gap: 4px; max-width: 240px; }}
  .ai-pill {{ padding: 1px 6px; border-radius: 4px; font-size: 11px; }}
  .ai-ok {{ background: rgba(34, 197, 94, 0.15); color: #86efac; }}
  .ai-fail {{ background: rgba(239, 68, 68, 0.15); color: #fca5a5; }}
  .detail {{ color: var(--muted); max-width: 220px; word-break: break-word; }}
  .muted {{ color: var(--muted); }}
  .empty {{ text-align: center; color: var(--muted); padding: 28px; }}
  footer {{ margin-top: 20px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{_esc(title)}</h1>
    <div class="meta">Generated {_esc(generated_at)}</div>
  </header>
  <section class="kpis">
    <div class="kpi"><div class="kpi-label">Total Checked</div><div class="kpi-val">{total}</div></div>
    <div class="kpi"><div class="kpi-label">Healthy</div><div class="kpi-val">{healthy}</div></div>
    <div class="kpi"><div class="kpi-label">Avg Latency</div><div class="kpi-val">{_esc(avg_latency)}</div></div>
    <div class="kpi"><div class="kpi-label">Residential / Home</div><div class="kpi-val">{res_count}</div></div>
    <div class="kpi"><div class="kpi-label">S / A Grade</div><div class="kpi-val">{sa_count}</div></div>
  </section>
  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Proxy</th>
          <th>Grade</th>
          <th>Latency</th>
          <th>Exit IP</th>
          <th>Location</th>
          <th>Category</th>
          <th>Risk</th>
          <th>AI Unlocks</th>
          <th>ISP / Detail</th>
        </tr>
      </thead>
      <tbody>
        {body_rows}
      </tbody>
    </table>
  </div>
  <footer>
    <span>Generated by <strong>anbo-proxy-check</strong> (zero-dependency Python)</span>
    <span>Online tools: <a href="https://www.anbolink.com/tools/proxy-check-cli">anbolink.com/tools/proxy-check-cli</a></span>
  </footer>
</div>
</body>
</html>
"""
