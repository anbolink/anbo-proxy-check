"""Async SOCKS5, SOCKS4/4a, HTTP, and HTTPS proxy tunnel handshakes."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import socket
import ssl
import struct
import time
from typing import Any

from .parser import ProxySpec

SOCKS5_ERRORS: dict[int, str] = {
    0x01: "General SOCKS server failure (0x01)",
    0x02: "Connection not allowed by ruleset (0x02)",
    0x03: "Network unreachable (0x03)",
    0x04: "Host unreachable (0x04)",
    0x05: "Connection refused by destination (0x05)",
    0x06: "TTL expired (0x06)",
    0x07: "Command not supported (0x07)",
    0x08: "Address type not supported (0x08)",
}

SOCKS4_ERRORS: dict[int, str] = {
    0x5B: "Request rejected or failed (0x5b)",
    0x5C: "Request failed because client is not running identd (0x5c)",
    0x5D: "Request failed because client identd could not confirm user ID (0x5d)",
}

_MAX_HTTP_HEADER_BYTES = 16384


def _remaining(deadline: float) -> float:
    return max(0.05, deadline - time.monotonic())


def _safe_close(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
    except OSError:
        pass


async def _close_quietly(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    _safe_close(writer)
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except (OSError, asyncio.TimeoutError, Exception):
        pass


async def _open_tcp(
    host: str,
    port: int,
    deadline: float,
    *,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
    started = time.monotonic()
    try:
        if ssl_context is not None:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host,
                    port,
                    ssl=ssl_context,
                    server_hostname=server_hostname or host,
                ),
                timeout=_remaining(deadline),
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=_remaining(deadline),
            )
    except asyncio.TimeoutError as exc:
        raise TimeoutError(f"TCP connection to proxy {host}:{port} timed out") from exc
    except OSError as exc:
        raise ConnectionError(f"Failed to connect to proxy {host}:{port}: {exc}") from exc
    tcp_ms = round((time.monotonic() - started) * 1000)
    return reader, writer, tcp_ms


def _encode_socks5_addr(target_host: str) -> bytes:
    clean_host = target_host.strip("[]")
    try:
        addr = ipaddress.ip_address(clean_host)
    except ValueError:
        host_bytes = clean_host.encode("idna")
        if len(host_bytes) > 255:
            raise ValueError(f'Target hostname too long for SOCKS5: "{target_host}"')
        return bytes([0x03, len(host_bytes)]) + host_bytes

    if addr.version == 4:
        return bytes([0x01]) + addr.packed
    return bytes([0x04]) + addr.packed


async def _read_exact(
    reader: asyncio.StreamReader, n: int, deadline: float
) -> bytes:
    try:
        return await asyncio.wait_for(
            reader.readexactly(n), timeout=_remaining(deadline)
        )
    except asyncio.IncompleteReadError as exc:
        raise ConnectionError(
            "Socket closed unexpectedly during proxy handshake"
        ) from exc
    except asyncio.TimeoutError as exc:
        raise TimeoutError("Proxy handshake timed out") from exc


async def connect_socks5(
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    timeout_ms: int = 8000,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    """Open a TCP tunnel through a SOCKS5/SOCKS5h proxy (RFC 1928 / RFC 1929)."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    reader, writer, tcp_ms = await _open_tcp(spec.host, spec.port, deadline)
    hs_started = time.monotonic()

    try:
        has_auth = spec.username is not None or spec.password is not None
        methods = bytes([0x00, 0x02]) if has_auth else bytes([0x00])
        writer.write(bytes([0x05, len(methods)]) + methods)
        await asyncio.wait_for(writer.drain(), timeout=_remaining(deadline))

        ver, chosen = await _read_exact(reader, 2, deadline)
        if ver != 0x05:
            raise ConnectionError(f"Invalid SOCKS5 version reply: 0x{ver:02x}")
        if chosen == 0xFF:
            raise ConnectionError("SOCKS5 proxy rejected all authentication methods")

        if chosen == 0x02:
            if not has_auth:
                raise ConnectionError(
                    "SOCKS5 proxy requires username/password authentication"
                )
            user_bytes = (spec.username or "").encode("utf-8")
            pass_bytes = (spec.password or "").encode("utf-8")
            if len(user_bytes) > 255 or len(pass_bytes) > 255:
                raise ValueError("SOCKS5 username/password exceeds 255 bytes")
            auth_pkt = (
                bytes([0x01, len(user_bytes)])
                + user_bytes
                + bytes([len(pass_bytes)])
                + pass_bytes
            )
            writer.write(auth_pkt)
            await asyncio.wait_for(writer.drain(), timeout=_remaining(deadline))

            auth_ver, status = await _read_exact(reader, 2, deadline)
            if auth_ver != 0x01 or status != 0x00:
                raise PermissionError("SOCKS5 authentication failed")
        elif chosen != 0x00:
            raise ConnectionError(f"Unsupported SOCKS5 auth method: 0x{chosen:02x}")

        addr_payload = _encode_socks5_addr(target_host)
        req = bytes([0x05, 0x01, 0x00]) + addr_payload + struct.pack("!H", target_port)
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_remaining(deadline))

        rep_ver, rep_code, _, atyp = await _read_exact(reader, 4, deadline)
        if rep_ver != 0x05:
            raise ConnectionError(f"Invalid SOCKS5 CONNECT reply version: 0x{rep_ver:02x}")
        if rep_code != 0x00:
            detail = SOCKS5_ERRORS.get(rep_code, f"SOCKS5 error (0x{rep_code:02x})")
            raise ConnectionError(detail)

        if atyp == 0x01:
            await _read_exact(reader, 4 + 2, deadline)
        elif atyp == 0x04:
            await _read_exact(reader, 16 + 2, deadline)
        elif atyp == 0x03:
            (domain_len,) = await _read_exact(reader, 1, deadline)
            await _read_exact(reader, domain_len + 2, deadline)
        else:
            raise ConnectionError(f"Unsupported SOCKS5 reply address type: 0x{atyp:02x}")

        hs_ms = round((time.monotonic() - hs_started) * 1000)
        return reader, writer, {"tcp_ms": tcp_ms, "handshake_ms": hs_ms}
    except Exception:
        await _close_quietly(writer)
        raise


async def connect_socks4(
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    timeout_ms: int = 8000,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    """Open a TCP tunnel through a SOCKS4 or SOCKS4a proxy."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    reader, writer, tcp_ms = await _open_tcp(spec.host, spec.port, deadline)
    hs_started = time.monotonic()

    try:
        clean_host = target_host.strip("[]")
        user_bytes = (spec.username or "").encode("utf-8") + b"\x00"
        use_4a = False
        dst_ip: bytes

        try:
            addr = ipaddress.ip_address(clean_host)
            if addr.version != 4:
                raise ValueError("SOCKS4 only supports IPv4 targets")
            dst_ip = addr.packed
        except ValueError:
            if spec.protocol == "socks4a" or spec.remote_dns:
                use_4a = True
                dst_ip = b"\x00\x00\x00\x01"
            else:
                loop = asyncio.get_running_loop()
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(
                        clean_host,
                        target_port,
                        family=socket.AF_INET,
                        type=socket.SOCK_STREAM,
                    ),
                    timeout=_remaining(deadline),
                )
                if not infos:
                    raise ConnectionError(f"Could not resolve IPv4 address for {clean_host}")
                dst_ip = socket.inet_aton(infos[0][4][0])

        req = bytes([0x04, 0x01]) + struct.pack("!H", target_port) + dst_ip + user_bytes
        if use_4a:
            req += clean_host.encode("idna") + b"\x00"

        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=_remaining(deadline))

        reply = await _read_exact(reader, 8, deadline)
        if reply[0] != 0x00:
            raise ConnectionError(f"Invalid SOCKS4 reply byte: 0x{reply[0]:02x}")
        rep_code = reply[1]
        if rep_code != 0x5A:
            detail = SOCKS4_ERRORS.get(rep_code, f"SOCKS4 error (0x{rep_code:02x})")
            raise ConnectionError(detail)

        hs_ms = round((time.monotonic() - hs_started) * 1000)
        return reader, writer, {"tcp_ms": tcp_ms, "handshake_ms": hs_ms}
    except Exception:
        await _close_quietly(writer)
        raise


async def _read_http_headers(
    reader: asyncio.StreamReader, deadline: float
) -> bytes:
    buf = bytearray()
    while True:
        chunk = await asyncio.wait_for(
            reader.readuntil(b"\n"), timeout=_remaining(deadline)
        )
        buf.extend(chunk)
        if len(buf) > _MAX_HTTP_HEADER_BYTES:
            raise ConnectionError("Proxy HTTP response header exceeded maximum size")
        if buf.endswith(b"\r\n\r\n") or buf.endswith(b"\n\n"):
            return bytes(buf)


async def _negotiate_http_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    deadline: float,
    tcp_ms: int,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    hs_started = time.monotonic()
    clean_host = target_host.strip("[]")
    authority = f"[{clean_host}]:{target_port}" if ":" in clean_host else f"{clean_host}:{target_port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: keep-alive",
        "User-Agent: proxy-check-cli/0.1.1",
    ]
    if spec.username is not None or spec.password is not None:
        creds = f"{spec.username or ''}:{spec.password or ''}".encode("utf-8")
        token = base64.b64encode(creds).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    try:
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), timeout=_remaining(deadline))

        try:
            raw_headers = await _read_http_headers(reader, deadline)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError(
                "Socket closed unexpectedly during HTTP CONNECT handshake"
            ) from exc
        except asyncio.TimeoutError as exc:
            raise TimeoutError("HTTP CONNECT handshake timed out") from exc
        except asyncio.LimitOverrunError as exc:
            raise ConnectionError(
                "Proxy HTTP response header exceeded maximum size"
            ) from exc

        status_line = raw_headers.split(b"\r\n", 1)[0].split(b"\n", 1)[0].decode(
            "latin-1", errors="replace"
        )
        parts = status_line.split(None, 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise ConnectionError(f"Malformed proxy HTTP response: {status_line!r}")
        status_code = int(parts[1])
        if status_code == 407:
            raise PermissionError("HTTP proxy authentication failed (407)")
        if status_code < 200 or status_code >= 300:
            reason = parts[2].strip() if len(parts) >= 3 else ""
            raise ConnectionError(
                f"HTTP proxy CONNECT failed with status {status_code} {reason}".strip()
            )

        hs_ms = round((time.monotonic() - hs_started) * 1000)
        return reader, writer, {"tcp_ms": tcp_ms, "handshake_ms": hs_ms}
    except Exception:
        await _close_quietly(writer)
        raise


async def connect_http_proxy(
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    timeout_ms: int = 8000,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    """Open a TCP tunnel through an HTTP proxy using ``CONNECT``."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    reader, writer, tcp_ms = await _open_tcp(spec.host, spec.port, deadline)
    return await _negotiate_http_connect(
        reader, writer, spec, target_host, target_port, deadline, tcp_ms
    )


async def connect_https_proxy(
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    timeout_ms: int = 8000,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    """Open a TCP tunnel through an HTTPS proxy using TLS + ``CONNECT``."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    ctx = ssl_context or ssl.create_default_context()
    reader, writer, tcp_ms = await _open_tcp(
        spec.host,
        spec.port,
        deadline,
        ssl_context=ctx,
        server_hostname=spec.host,
    )
    return await _negotiate_http_connect(
        reader, writer, spec, target_host, target_port, deadline, tcp_ms
    )


async def connect_via_proxy(
    spec: ProxySpec,
    target_host: str,
    target_port: int,
    timeout_ms: int = 8000,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    """Dispatch tunnel creation for any supported :class:`ProxySpec` protocol."""
    proto = spec.protocol.lower()
    if proto == "socks5":
        return await connect_socks5(spec, target_host, target_port, timeout_ms=timeout_ms)
    if proto in ("socks4", "socks4a"):
        return await connect_socks4(spec, target_host, target_port, timeout_ms=timeout_ms)
    if proto == "http":
        return await connect_http_proxy(spec, target_host, target_port, timeout_ms=timeout_ms)
    if proto == "https":
        return await connect_https_proxy(
            spec,
            target_host,
            target_port,
            timeout_ms=timeout_ms,
            ssl_context=ssl_context,
        )
    raise ValueError(f'Unsupported proxy protocol "{spec.protocol}"')
