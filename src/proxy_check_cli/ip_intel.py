"""Multi-provider IP intelligence, rDNS/RIR native-origin verification, and grading."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import quote, urlsplit

from .http_client import open_direct_stream, request_through_stream

DEFAULT_ENDPOINT = "https://api.ipquery.io/?format=json"
DEFAULT_RIR_ENDPOINT_BASE = "https://stat.ripe.net/data/rir-geo/data.json?resource="
_IP_API_FIELDS = (
    "status,message,country,countryCode,regionName,city,isp,org,as,asname,"
    "reverse,mobile,proxy,hosting,query,timezone"
)

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "auto",
    "ipquery",
    "ipwho",
    "ip-api",
    "ipapi",
    "ipinfo",
)

HOSTING_KEYWORDS: tuple[str, ...] = (
    "amazon", "aws", "google", "gcp", "microsoft", "azure", "digitalocean",
    "linode", "akamai connected", "vultr", "hetzner", "ovh", "contabo",
    "choopa", "leaseweb", "oracle", "alibaba", "aliyun", "tencent",
    "huawei cloud", "cloudflare", "fastly", "scaleway", "upcloud", "kamatera",
    "rackspace", "m247", "datacamp", "cdn77", "hostinger", "ionos", "cogent",
    "hurricane electric", "equinix", "dmit", "zenlayer", "bandwagon", "it7",
    "buyvm", "frantech", "clouvider", "datapacket", "xtom", "misaka",
    "teraswitch", "gcore", "g-core", "quadranet", "psychz", "racknerd",
    "colocrossing", "stark industries", "datacenter", "data center", "hosting",
    "cloud", "vps", "colo", "server", "dedicated",
)

MOBILE_CARRIER_KEYWORDS: tuple[str, ...] = (
    "t-mobile", "tmobile", "verizon wireless", "at&t mobility", "sprint",
    "mint mobile", "cricket wireless", "docomo", "ntt docomo",
    "softbank mobile", "uq mobile", "sk telecom", "kt mobile",
    "singtel mobile", "cellular", "wireless", "mobility", "mobile",
)

RESIDENTIAL_ISP_KEYWORDS: tuple[str, ...] = (
    "comcast", "xfinity", "verizon", "at&t", "charter", "spectrum", "cox",
    "centurylink", "frontier", "google fiber", "sonic", "optimum", "altice",
    "windstream", "mediacom", "earthlink", "deutsche telekom", "vodafone",
    "orange", "telefonica", "movistar", "british telecom", "bt group", "bt ",
    "sky uk", "talktalk", "virgin media", "proxad", "free sas", "sfr",
    "bouygues", "fastweb", "telecom italia", "swisscom", "kpn", "ziggo",
    "telia", "telenor", "ntt", "kddi", "softbank", "rakuten", "sony network",
    "nuro", "biglobe", "ocn", "chinanet", "china telecom", "china unicom",
    "china mobile", "china broadnet", "hinet", "chunghwa", "korea telecom",
    "sk broadband", "lg uplus", "singtel", "starhub", "myrepublic",
    "viewqwest", "bell canada", "rogers", "telus", "shaw", "telstra", "optus",
    "tpg", "rostelecom", "broadband", "fiber", "fibre", "cable", "residential",
    "home", "ftth", "fios", "adsl", "vdsl", "dsl", "telecom", "isp",
)

RDNS_TOR_PROXY_PATTERNS: tuple[str, ...] = (
    "tor-exit", "torexit", "tor.", "proxy", "vpn", "exit-node",
)
RDNS_DATACENTER_PATTERNS: tuple[str, ...] = (
    "amazonaws.com", "googleusercontent.com", "bc.googleusercontent",
    "cloudapp", "azure", "vultrusercontent", "linodeusercontent",
    "digitalocean", "hetzner", "your-server.de", "ovh.", "contabo",
    "scaleway", "choopa", "m247", "leaseweb", "cloudflare", "fastly",
    "vps", "colo", "dedicated", "hosting", "datacenter",
)
RDNS_MOBILE_PATTERNS: tuple[str, ...] = (
    "mobile", "cellular", "lte", "5g", "4g", "wireless",
    "spmode.ne.jp", "myvzw.com", "t-mobile", "tmobile",
)
RDNS_RESIDENTIAL_PATTERNS: tuple[str, ...] = (
    "hsd1.", ".hsd.", "dynamic", "dyn-", "dhcp", "pool", "adsl", "vdsl",
    "ftth", "fios", "fiber", "fibre", "cable", "broadband", "home", "res.",
    "residential", "cpe", "pppoe", "bbtec.net", "ocn.ne.jp", "dion.ne.jp",
    "mesh.ad.jp", "home.ne.jp", "so-net.ne.jp", "t-ipconnect.de", "dip0.",
    "rev.sfr.net", "abo.wanadoo.fr", "fbx.proxad.net", "btcentralplus.com",
    "virginm.net", "comcast.net", "verizon.net", "sbcglobal.net", "rr.com",
    "charter.com", "cox.net", "shawcable.net", "rogers.com", "bell.ca",
    "telus.net", "optusnet.com.au", "telstra.net", "hinet.net", "kornet.net",
    "skbroadband",
)

_ASN_RE = re.compile(r"^(?:AS)?(\d+)\s*(.*)$", re.IGNORECASE)


def _provider_url(name: str, target_ip: str | None = None) -> str:
    ip_q = quote(target_ip, safe="") if target_ip else ""
    if name == "ipquery":
        return f"https://api.ipquery.io/{ip_q}?format=json" if target_ip else DEFAULT_ENDPOINT
    if name == "ipwho":
        return f"https://ipwho.is/{ip_q}" if target_ip else "https://ipwho.is/"
    if name == "ip-api":
        base = f"http://ip-api.com/json/{ip_q}" if target_ip else "http://ip-api.com/json/"
        return f"{base}?fields={_IP_API_FIELDS}"
    if name == "ipapi":
        key = os.environ.get("IPAPI_IS_KEY")
        params: list[str] = []
        if target_ip:
            params.append(f"q={ip_q}")
        if key:
            params.append(f"key={quote(key, safe='')}")
        suffix = f"?{'&'.join(params)}" if params else ""
        return f"https://api.ipapi.is/{suffix}"
    if name == "ipinfo":
        token = os.environ.get("IPINFO_TOKEN")
        base = f"https://ipinfo.io/{ip_q}/json" if target_ip else "https://ipinfo.io/json"
        return f"{base}?token={quote(token, safe='')}" if token else base
    raise ValueError(
        f'Unsupported IP provider "{name}" (expected {", ".join(SUPPORTED_PROVIDERS)})'
    )


def resolve_provider_endpoints(
    provider: str = "auto", target_ip: str | None = None
) -> list[dict[str, str]]:
    """Resolve ordered IP intelligence provider endpoints."""
    key = (provider or "auto").strip().lower()
    if key == "auto":
        return [
            {"provider": name, "url": _provider_url(name, target_ip)}
            for name in ("ipquery", "ipwho", "ip-api")
        ]
    if key not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f'Unsupported IP provider "{provider}" (expected {", ".join(SUPPORTED_PROVIDERS)})'
        )
    return [{"provider": key, "url": _provider_url(key, target_ip)}]


def _parse_asn_and_org(raw_asn: Any, raw_org: Any) -> tuple[str | None, str | None, str | None]:
    asn: str | None = None
    org_from_asn: str | None = None
    if isinstance(raw_asn, int) and not isinstance(raw_asn, bool):
        asn = f"AS{raw_asn}"
    elif isinstance(raw_asn, str) and raw_asn.strip():
        match = _ASN_RE.match(raw_asn.strip())
        if match:
            asn = f"AS{match.group(1)}"
            org_from_asn = match.group(2).strip() or None
        else:
            asn = raw_asn.strip()
    elif isinstance(raw_asn, dict):
        if raw_asn.get("asn"):
            asn_str = str(raw_asn["asn"]).strip()
            asn = asn_str.upper() if asn_str.upper().startswith("AS") else f"AS{asn_str}"
        org_from_asn = raw_asn.get("org") or raw_asn.get("descr") or None

    org_from_org: str | None = None
    if asn is None and isinstance(raw_org, str) and raw_org.strip().upper().startswith("AS"):
        match = _ASN_RE.match(raw_org.strip())
        if match:
            asn = f"AS{match.group(1)}"
            org_from_org = match.group(2).strip() or None

    return asn, org_from_asn, org_from_org


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _as_float(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def extract_ip_intel(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize IP intelligence payloads across ipquery, ipwho, ip-api, ipapi.is, and ipinfo."""
    data = payload if isinstance(payload, dict) else {}
    location = data.get("location") if isinstance(data.get("location"), dict) else {}
    isp_obj = data.get("isp") if isinstance(data.get("isp"), dict) else {}
    conn_obj = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    company_obj = data.get("company") if isinstance(data.get("company"), dict) else {}
    asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    risk_obj = data.get("risk") if isinstance(data.get("risk"), dict) else {}
    tz_obj = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}

    ip = data.get("ip") or data.get("query") or None
    if isinstance(ip, str):
        ip = ip.strip() or None

    country = (
        data.get("country_code")
        or data.get("countryCode")
        or location.get("country_code")
        or data.get("country")
        or None
    )
    if isinstance(country, str):
        country = country.strip().upper() if len(country.strip()) == 2 else country.strip()

    city = data.get("city") or location.get("city") or None
    region = (
        data.get("regionName")
        or data.get("region")
        or location.get("state")
        or location.get("region")
        or None
    )

    raw_asn = data.get("asn") or data.get("as") or conn_obj.get("asn") or isp_obj.get("asn")
    raw_org = data.get("org") or company_obj.get("name") or conn_obj.get("org")
    asn, org_from_asn, org_from_org = _parse_asn_and_org(raw_asn, raw_org)

    isp = (
        (data.get("isp") if isinstance(data.get("isp"), str) else None)
        or isp_obj.get("isp")
        or conn_obj.get("isp")
        or data.get("asname")
        or asn_obj.get("org")
        or org_from_asn
        or None
    )
    org = (
        org_from_org
        or (raw_org if isinstance(raw_org, str) else None)
        or isp_obj.get("org")
        or company_obj.get("name")
        or asn_obj.get("descr")
        or isp
    )

    timezone = (
        (data.get("timezone") if isinstance(data.get("timezone"), str) else None)
        or tz_obj.get("id")
        or location.get("timezone")
        or None
    )

    reverse = data.get("reverse") or None
    if isinstance(reverse, str):
        reverse = reverse.strip() or None

    is_hosting = (
        _as_bool(data.get("is_datacenter"))
        if _as_bool(data.get("is_datacenter")) is not None
        else _as_bool(data.get("hosting"))
    )
    if is_hosting is None:
        is_hosting = _as_bool(risk_obj.get("is_datacenter"))
    if is_hosting is None and isinstance(company_obj.get("type"), str):
        if company_obj["type"].lower() == "hosting":
            is_hosting = True

    is_proxy = _as_bool(data.get("is_proxy"))
    if is_proxy is None:
        is_proxy = _as_bool(data.get("proxy"))
    if is_proxy is None:
        is_proxy = _as_bool(risk_obj.get("is_proxy"))

    is_vpn = _as_bool(data.get("is_vpn"))
    if is_vpn is None:
        is_vpn = _as_bool(risk_obj.get("is_vpn"))

    is_tor = _as_bool(data.get("is_tor"))
    if is_tor is None:
        is_tor = _as_bool(risk_obj.get("is_tor"))

    is_abuser = _as_bool(data.get("is_abuser"))
    if is_abuser is None:
        is_abuser = _as_bool(risk_obj.get("is_abuser"))

    is_mobile = _as_bool(data.get("is_mobile"))
    if is_mobile is None:
        is_mobile = _as_bool(data.get("mobile"))
    if is_mobile is None:
        is_mobile = _as_bool(risk_obj.get("is_mobile"))

    provider_risk_score = _as_float(risk_obj.get("risk_score"))
    if provider_risk_score is None:
        provider_risk_score = _as_float(data.get("risk_score"))

    company_type = company_obj.get("type")
    if isinstance(company_type, str):
        company_type = company_type.strip().lower() or None
    else:
        company_type = None

    return {
        "ip": ip,
        "country": country,
        "city": city,
        "region": region,
        "asn": asn,
        "isp": isp,
        "org": org,
        "timezone": timezone,
        "reverse": reverse,
        "company_type": company_type,
        "risk_flags": {
            "is_hosting": is_hosting,
            "is_proxy": is_proxy,
            "is_vpn": is_vpn,
            "is_tor": is_tor,
            "is_abuser": is_abuser,
            "is_mobile": is_mobile,
            "provider_score": provider_risk_score,
        },
    }


def analyze_rdns(hostname: str | None) -> dict[str, str | None]:
    """Classify reverse DNS PTR hostname into signal buckets."""
    if not hostname or not isinstance(hostname, str):
        return {"signal": "unknown", "matched": None}
    lower = hostname.strip().lower()
    if not lower:
        return {"signal": "unknown", "matched": None}

    for pattern in RDNS_TOR_PROXY_PATTERNS:
        if pattern in lower:
            return {"signal": "tor_proxy", "matched": pattern}
    for pattern in RDNS_DATACENTER_PATTERNS:
        if pattern in lower:
            return {"signal": "datacenter", "matched": pattern}
    for pattern in RDNS_MOBILE_PATTERNS:
        if pattern in lower:
            return {"signal": "mobile", "matched": pattern}
    for pattern in RDNS_RESIDENTIAL_PATTERNS:
        if pattern in lower:
            return {"signal": "residential", "matched": pattern}
    return {"signal": "unknown", "matched": None}


async def lookup_rdns(ip: str, timeout_ms: int = 3000) -> str | None:
    """Perform a reverse DNS PTR lookup with timeout protection."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    try:
        host, _, _ = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, ip),
            timeout=max(0.2, timeout_ms / 1000.0),
        )
        return host.strip() or None
    except (OSError, asyncio.TimeoutError, Exception):
        return None


async def lookup_rir_country(
    ip: str,
    timeout_ms: int = 3000,
    endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> str | None:
    """Query RIPEstat RIR geolocation registry to determine native allocation country."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    base = endpoint_base or DEFAULT_RIR_ENDPOINT_BASE
    url = f"{base}{quote(ip, safe='')}"
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    try:
        reader, writer, _ = await open_direct_stream(host, port, timeout_ms=timeout_ms)
        resp = await request_through_stream(
            reader,
            writer,
            url,
            timeout_ms=timeout_ms,
            ssl_context=ssl_context,
        )
        if not (200 <= resp.status_code < 300):
            return None
        payload = json.loads(resp.body)
        data = payload.get("data") if isinstance(payload, dict) else None
        located = data.get("located_resources") if isinstance(data, dict) else None
        if isinstance(located, list) and located:
            first = located[0]
            if isinstance(first, dict):
                location = first.get("location")
                if isinstance(location, str) and location.strip():
                    return location.strip().upper()
                locations = first.get("locations")
                if isinstance(locations, list) and locations:
                    country = locations[0].get("country") if isinstance(locations[0], dict) else None
                    if isinstance(country, str) and country.strip():
                        return country.strip().upper()
        return None
    except (OSError, ValueError, TimeoutError, ConnectionError, Exception):
        return None


def classify_ip_profile(
    intel: dict[str, Any],
    *,
    rdns: str | None = None,
    rir_country: str | None = None,
) -> dict[str, Any]:
    """Classify exit IP category, residential/home status, native status, and risk score."""
    flags = intel.get("risk_flags") or {}
    is_hosting = flags.get("is_hosting") is True
    is_proxy = flags.get("is_proxy") is True
    is_vpn = flags.get("is_vpn") is True
    is_tor = flags.get("is_tor") is True
    is_abuser = flags.get("is_abuser") is True
    is_mobile = flags.get("is_mobile") is True
    provider_score = flags.get("provider_score")
    company_type = intel.get("company_type")

    rdns_host = rdns or intel.get("reverse")
    rdns_info = analyze_rdns(rdns_host)
    rdns_signal = rdns_info["signal"]

    combined = " ".join(
        str(x) for x in (intel.get("isp"), intel.get("org"), intel.get("asn")) if x
    ).lower()

    has_hosting_kw = any(kw in combined for kw in HOSTING_KEYWORDS)
    has_mobile_kw = any(kw in combined for kw in MOBILE_CARRIER_KEYWORDS)
    has_res_kw = any(kw in combined for kw in RESIDENTIAL_ISP_KEYWORDS)

    if is_tor or is_proxy or is_vpn or rdns_signal == "tor_proxy":
        category = "vpn_proxy"
    elif is_mobile or company_type == "mobile" or has_mobile_kw or rdns_signal == "mobile":
        category = "mobile"
    elif is_hosting or company_type == "hosting" or (has_hosting_kw and not has_res_kw):
        category = "datacenter"
    elif rdns_signal == "datacenter":
        category = "datacenter"
    elif rdns_signal == "residential" or (has_res_kw and not is_hosting):
        category = "residential"
    elif company_type == "isp":
        category = "isp"
    elif combined:
        category = "isp"
    else:
        category = "unknown"

    is_residential = category in ("residential", "mobile")
    is_home_broadband = category == "residential" and not is_hosting and not is_vpn and not is_proxy and not is_tor

    country = intel.get("country")
    country_norm = country.strip().upper() if isinstance(country, str) and len(country.strip()) == 2 else None
    rir_norm = rir_country.strip().upper() if isinstance(rir_country, str) and rir_country.strip() else None
    is_native: bool | None = None
    if rir_norm and country_norm:
        is_native = rir_norm == country_norm

    score = 0
    if provider_score is not None:
        score = max(score, min(100, round(provider_score)))
    else:
        if category == "datacenter":
            score += 40
        elif category == "isp":
            score += 10
        elif category == "unknown":
            score += 20

    if is_proxy:
        score += 35
    if is_vpn:
        score += 30
    if is_tor:
        score += 55
    if is_abuser:
        score += 45
    if rdns_signal == "tor_proxy":
        score += 25
    elif rdns_signal == "datacenter" and category != "datacenter":
        score += 20
    if is_native is False:
        score += 10
    if is_home_broadband and not is_proxy and not is_vpn and not is_tor and not is_abuser and provider_score is None:
        score = min(score, 10)

    score = max(0, min(100, score))
    if score <= 25:
        level = "low"
    elif score <= 55:
        level = "medium"
    else:
        level = "high"

    return {
        "ip_category": category,
        "is_residential": is_residential,
        "is_home_broadband": is_home_broadband,
        "is_native": is_native,
        "rir_country": rir_norm,
        "rdns": rdns_host,
        "rdns_signal": rdns_signal,
        "risk": {
            "score": score,
            "level": level,
            "is_proxy": is_proxy,
            "is_vpn": is_vpn,
            "is_tor": is_tor,
            "is_abuser": is_abuser,
            "is_hosting": is_hosting or category == "datacenter",
        },
    }


def compute_ip_grade(profile: dict[str, Any], ai: dict[str, Any] | None = None) -> str:
    """Compute an overall quality grade (``S``..``F``) from profile and AI reachability."""
    risk = profile.get("risk") or {}
    score = risk.get("score", 50)
    category = profile.get("ip_category", "unknown")
    is_native = profile.get("is_native")

    points = 100 - int(score)
    if category == "residential":
        points += 15
    elif category == "mobile":
        points += 10
    elif category == "datacenter":
        points -= 15
    elif category == "vpn_proxy":
        points -= 25

    if is_native is True:
        points += 8
    elif is_native is False:
        points -= 8

    if ai and isinstance(ai, dict) and ai.get("total", 0) > 0:
        ratio = ai.get("passed", 0) / ai["total"]
        if ratio >= 0.99:
            points += 8
        elif ratio < 0.5:
            points -= 15

    if category == "datacenter" or risk.get("is_hosting"):
        points = min(points, 84)
    if category == "vpn_proxy" or risk.get("is_proxy") or risk.get("is_vpn"):
        points = min(points, 69)
    if risk.get("is_tor") or risk.get("is_abuser"):
        points = min(points, 35)

    if points >= 100:
        return "S"
    if points >= 85:
        return "A"
    if points >= 70:
        return "B"
    if points >= 50:
        return "C"
    if points >= 30:
        return "D"
    return "F"


def mask_ip_address(ip: str | None) -> str:
    """Mask an IPv4 or IPv6 address for privacy-safe sharing."""
    if not ip:
        return ""
    raw = str(ip).strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return "***"
    if addr.version == 4:
        octets = raw.split(".")
        return f"{octets[0]}.{octets[1]}.*.*"
    groups = addr.exploded.split(":")
    return f"{groups[0]}:{groups[1]}:****:****"


async def check_ip(
    ip: str,
    *,
    provider: str = "auto",
    endpoint: str | None = None,
    deep: bool = False,
    timeout_ms: int = 8000,
    rir_endpoint_base: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Inspect a single IPv4 or IPv6 address using multi-provider fallback."""
    cleaned = str(ip).strip()
    try:
        addr = ipaddress.ip_address(cleaned)
        cleaned = str(addr)
    except ValueError as exc:
        raise ValueError(f'Invalid IP address "{ip}"') from exc

    candidates = (
        [{"provider": "custom", "url": endpoint}]
        if endpoint
        else resolve_provider_endpoints(provider, cleaned)
    )
    started = time.monotonic()
    last_error: Exception | None = None

    for candidate in candidates:
        url = candidate["url"]
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            last_error = ValueError(f'Invalid provider URL "{url}"')
            continue
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

        try:
            reader, writer, _ = await open_direct_stream(host, port, timeout_ms=timeout_ms)
            resp = await request_through_stream(
                reader,
                writer,
                url,
                timeout_ms=timeout_ms,
                ssl_context=ssl_context,
            )
            if not (200 <= resp.status_code < 300):
                raise ConnectionError(f"Provider returned HTTP {resp.status_code}")
            payload = json.loads(resp.body)
            if isinstance(payload, dict) and (
                payload.get("success") is False or payload.get("status") == "fail"
            ):
                raise ValueError(payload.get("message") or "Provider reported lookup failure")

            intel = extract_ip_intel(payload)
            if not intel["ip"]:
                intel["ip"] = cleaned

            rdns: str | None = intel["reverse"]
            rir_country: str | None = None
            if deep:
                rdns_task = (
                    lookup_rdns(cleaned, timeout_ms=min(3000, timeout_ms))
                    if not rdns
                    else asyncio.sleep(0, result=rdns)
                )
                rir_task = lookup_rir_country(
                    cleaned,
                    timeout_ms=min(3000, timeout_ms),
                    endpoint_base=rir_endpoint_base,
                    ssl_context=ssl_context,
                )
                rdns, rir_country = await asyncio.gather(rdns_task, rir_task)

            profile = classify_ip_profile(intel, rdns=rdns, rir_country=rir_country)
            grade = compute_ip_grade(profile)
            return {
                "ok": True,
                "provider": candidate["provider"],
                "latency_ms": round((time.monotonic() - started) * 1000),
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
                "error": None,
            }
        except Exception as exc:
            last_error = exc

    return {
        "ok": False,
        "provider": candidates[0]["provider"] if candidates else None,
        "latency_ms": round((time.monotonic() - started) * 1000),
        "ip": cleaned,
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
        "error": str(last_error) if last_error else "IP lookup failed",
    }
