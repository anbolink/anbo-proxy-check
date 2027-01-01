"""Proxy specification and IP list parsing with strict credential masking."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(
    {"socks5", "socks4", "socks4a", "http", "https"}
)
_PORT_RE = re.compile(r"^\d+$")


@dataclass(frozen=True, slots=True)
class ProxySpec:
    """Normalized proxy endpoint descriptor."""

    protocol: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    remote_dns: bool = False
    raw: str = ""

    @property
    def is_ipv6(self) -> bool:
        try:
            return ipaddress.ip_address(self.host).version == 6
        except ValueError:
            return False


def _parse_port(port_text: str) -> int:
    if not _PORT_RE.match(port_text):
        raise ValueError(f'Invalid port "{port_text}"')
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError(f'Port out of range (1-65535): "{port_text}"')
    return port


def _validate_ipv6(host: str, raw: str) -> str:
    zone_free = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(zone_free)
    except ValueError as exc:
        raise ValueError(f'Invalid IPv6 host in "{raw}"') from exc
    if addr.version != 6:
        raise ValueError(f'Invalid IPv6 host in "{raw}"')
    return host


def _parse_bare_host_port(target_part: str, raw: str) -> tuple[str, str]:
    if target_part.startswith("["):
        close_idx = target_part.find("]")
        if close_idx == -1:
            raise ValueError(f'Unclosed IPv6 bracket in "{raw}"')
        host = _validate_ipv6(target_part[1:close_idx], raw)
        if close_idx + 1 >= len(target_part) or target_part[close_idx + 1] != ":":
            raise ValueError(f'Missing port after IPv6 address in "{raw}"')
        rest = target_part[close_idx + 2 :]
    else:
        first_colon = target_part.find(":")
        if first_colon == -1:
            raise ValueError(f'Expected host:port in "{raw}"')
        host = target_part[:first_colon].strip()
        rest = target_part[first_colon + 1 :]

    if not host:
        raise ValueError(f'Missing host in "{raw}"')
    return host, rest


def _normalize_protocol(raw_proto: str) -> tuple[str, bool]:
    lower = raw_proto.strip().lower()
    if lower == "socks5h":
        return "socks5", True
    if lower == "socks4a":
        return "socks4a", True
    if lower in SUPPORTED_PROTOCOLS:
        return lower, False
    raise ValueError(
        f'Unsupported proxy protocol "{raw_proto}" '
        "(expected socks5, socks5h, socks4, socks4a, http, or https)"
    )


def parse_proxy_spec(raw: str, default_protocol: str = "socks5") -> ProxySpec:
    """Parse a proxy string into a normalized :class:`ProxySpec`.

    Supported formats:
      - ``socks5://[user:pass@]host:port``
      - ``socks5h://[user:pass@]host:port``
      - ``socks4://[user@]host:port``
      - ``socks4a://[user@]host:port``
      - ``http://[user:pass@]host:port``
      - ``https://[user:pass@]host:port``
      - ``[user[:pass]@]host:port``
      - ``[user[:pass]@][ipv6]:port``
      - ``host:port[:user:pass]``
      - ``[ipv6]:port[:user:pass]``
    """
    if not isinstance(raw, str):
        raise ValueError("Proxy specification must be a string")
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("Proxy specification cannot be empty")

    default_proto, default_remote_dns = _normalize_protocol(default_protocol)

    if "://" in trimmed:
        parsed = urlsplit(trimmed)
        if not parsed.scheme:
            raise ValueError(f'Invalid proxy URL "{trimmed}"')
        protocol, remote_dns = _normalize_protocol(parsed.scheme)
        host = parsed.hostname
        if not host:
            raise ValueError(f'Missing host in proxy URL "{trimmed}"')
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f'Invalid port in proxy URL "{trimmed}"') from exc
        if port is None:
            raise ValueError(f'Missing port in proxy URL "{trimmed}"')
        if port < 1 or port > 65535:
            raise ValueError(f'Port out of range (1-65535): "{port}"')
        if ":" in host:
            _validate_ipv6(host, trimmed)
        username = unquote(parsed.username) if parsed.username is not None else None
        password = unquote(parsed.password) if parsed.password is not None else None
        return ProxySpec(
            protocol=protocol,
            host=host,
            port=port,
            username=username,
            password=password,
            remote_dns=remote_dns or protocol == "socks5",
            raw=trimmed,
        )

    username: str | None = None
    password: str | None = None
    target_part = trimmed

    if "@" in trimmed:
        at_idx = trimmed.rfind("@")
        auth_part = trimmed[:at_idx]
        target_part = trimmed[at_idx + 1 :]
        if ":" in auth_part:
            user_raw, pass_raw = auth_part.split(":", 1)
            username = unquote(user_raw) if user_raw else None
            password = unquote(pass_raw) if pass_raw else None
        elif auth_part:
            username = unquote(auth_part)

        host, port_text = _parse_bare_host_port(target_part, trimmed)
        port = _parse_port(port_text)
        return ProxySpec(
            protocol=default_proto,
            host=host,
            port=port,
            username=username,
            password=password,
            remote_dns=default_remote_dns or default_proto == "socks5",
            raw=trimmed,
        )

    host, rest = _parse_bare_host_port(target_part, trimmed)
    parts = rest.split(":")
    port = _parse_port(parts[0])
    if len(parts) == 1:
        pass
    elif len(parts) == 2:
        username = parts[1] or None
    else:
        username = parts[1] or None
        password = ":".join(parts[2:]) or None

    return ProxySpec(
        protocol=default_proto,
        host=host,
        port=port,
        username=username,
        password=password,
        remote_dns=default_remote_dns or default_proto == "socks5",
        raw=trimmed,
    )


def _format_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def format_proxy_url(spec: ProxySpec, *, mask_password: bool = True) -> str:
    """Format a :class:`ProxySpec` into a canonical URI string."""
    scheme = "socks5h" if spec.protocol == "socks5" and spec.remote_dns and spec.raw.lower().startswith("socks5h://") else spec.protocol
    host_str = _format_host(spec.host)
    auth = ""
    if spec.username is not None or spec.password is not None:
        user_enc = quote(spec.username or "", safe="")
        if spec.password is not None:
            pass_enc = "***" if mask_password else quote(spec.password, safe="")
            auth = f"{user_enc}:{pass_enc}@"
        else:
            auth = f"{user_enc}@"
    return f"{scheme}://{auth}{host_str}:{spec.port}"


def mask_proxy(spec: ProxySpec) -> str:
    """Return a canonical proxy URI with any password replaced by ``***``."""
    return format_proxy_url(spec, mask_password=True)


def format_proxy_export(spec: ProxySpec, fmt: str = "url") -> str:
    """Format a proxy for explicit user export (``url`` or ``hostport``)."""
    mode = (fmt or "url").strip().lower()
    if mode == "url":
        return format_proxy_url(spec, mask_password=False)
    if mode == "hostport":
        host_str = _format_host(spec.host)
        if spec.username is not None and spec.password is not None:
            return f"{host_str}:{spec.port}:{spec.username}:{spec.password}"
        if spec.username is not None:
            return f"{host_str}:{spec.port}:{spec.username}"
        return f"{host_str}:{spec.port}"
    raise ValueError(f'Unsupported proxy export format "{fmt}" (expected url or hostport)')


def parse_proxy_text(text: str, default_protocol: str = "socks5") -> list[ProxySpec]:
    """Parse newline-separated proxy entries, skipping blank lines and ``#`` comments."""
    specs: list[ProxySpec] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            specs.append(parse_proxy_spec(line, default_protocol=default_protocol))
        except ValueError as exc:
            raise ValueError(f"Line {line_no}: {exc}") from exc
    return specs


def load_proxy_file(path: str | Path, default_protocol: str = "socks5") -> list[ProxySpec]:
    """Load proxy specifications from a text file."""
    content = Path(path).read_text(encoding="utf-8")
    return parse_proxy_text(content, default_protocol=default_protocol)


def parse_ip_list_text(text: str) -> list[str]:
    """Parse newline-separated IPv4/IPv6 addresses, skipping blank lines and ``#`` comments."""
    ips: list[str] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            addr = ipaddress.ip_address(line)
        except ValueError as exc:
            raise ValueError(f'Line {line_no}: Invalid IP address "{line}"') from exc
        ips.append(str(addr))
    return ips


def load_ip_file(path: str | Path) -> list[str]:
    """Load validated IP addresses from a text file."""
    content = Path(path).read_text(encoding="utf-8")
    return parse_ip_list_text(content)
