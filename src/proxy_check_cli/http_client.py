"""Minimal async HTTP/1.1 client over raw or tunneled asyncio streams."""

from __future__ import annotations

import asyncio
import gzip
import ssl
import time
import zlib
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlsplit

_MAX_HEADER_BYTES = 65536


@dataclass(slots=True)
class HttpResponse:
    """Decoded HTTP/1.1 response."""

    status_code: int
    headers: dict[str, str]
    body: str
    tls_ms: int | None = None
    ttfb_ms: int | None = None


def _remaining(deadline: float) -> float:
    return max(0.05, deadline - time.monotonic())


def _safe_close(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
    except OSError:
        pass


async def close_stream(writer: asyncio.StreamWriter | None) -> None:
    """Close an ``asyncio.StreamWriter`` quietly without leaking warnings."""
    if writer is None:
        return
    _safe_close(writer)
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except (OSError, asyncio.TimeoutError, Exception):
        pass


async def open_direct_stream(
    host: str, port: int, timeout_ms: int = 8000
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
    """Open a direct TCP stream bypassing environment proxies."""
    started = time.monotonic()
    clean_host = host.strip("[]")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(clean_host, port),
            timeout=max(0.1, timeout_ms / 1000.0),
        )
    except asyncio.TimeoutError as exc:
        raise TimeoutError(f"Direct TCP connection to {clean_host}:{port} timed out") from exc
    except OSError as exc:
        raise ConnectionError(f"Direct TCP connection to {clean_host}:{port} failed: {exc}") from exc
    return reader, writer, round((time.monotonic() - started) * 1000)


async def _upgrade_to_tls(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    server_hostname: str,
    ssl_context: ssl.SSLContext | None,
    deadline: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
    ctx = ssl_context or ssl.create_default_context()
    started = time.monotonic()

    if hasattr(writer, "start_tls"):
        await asyncio.wait_for(
            writer.start_tls(ctx, server_hostname=server_hostname),
            timeout=_remaining(deadline),
        )
        return reader, writer, round((time.monotonic() - started) * 1000)

    # Python 3.10 fallback using loop.start_tls
    loop = asyncio.get_running_loop()
    transport = writer.transport
    protocol = transport.get_protocol()
    new_transport = await asyncio.wait_for(
        loop.start_tls(transport, protocol, ctx, server_hostname=server_hostname),
        timeout=_remaining(deadline),
    )
    new_writer = asyncio.StreamWriter(new_transport, protocol, reader, loop)
    return reader, new_writer, round((time.monotonic() - started) * 1000)


async def _read_header_block(
    reader: asyncio.StreamReader, deadline: float
) -> bytes:
    buf = bytearray()
    while True:
        chunk = await asyncio.wait_for(
            reader.readuntil(b"\n"), timeout=_remaining(deadline)
        )
        buf.extend(chunk)
        if len(buf) > _MAX_HEADER_BYTES:
            raise ConnectionError("HTTP response headers exceeded maximum allowed size")
        if buf.endswith(b"\r\n\r\n") or buf.endswith(b"\n\n"):
            return bytes(buf)


async def _read_chunked_body(
    reader: asyncio.StreamReader, deadline: float, max_body_bytes: int
) -> bytes:
    out = bytearray()
    while True:
        size_line = await asyncio.wait_for(
            reader.readline(), timeout=_remaining(deadline)
        )
        if not size_line:
            break
        size_token = size_line.split(b";", 1)[0].strip()
        if not size_token:
            continue
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            # Consume trailing headers until blank line.
            while True:
                trailer = await asyncio.wait_for(
                    reader.readline(), timeout=_remaining(deadline)
                )
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        remaining = max_body_bytes - len(out)
        if remaining <= 0:
            break
        raw_chunk = await asyncio.wait_for(
            reader.readexactly(chunk_size), timeout=_remaining(deadline)
        )
        out.extend(raw_chunk[:remaining])
        # Consume trailing CRLF after chunk payload.
        await asyncio.wait_for(reader.readexactly(2), timeout=_remaining(deadline))
    return bytes(out)


async def _read_body_bytes(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    deadline: float,
    max_body_bytes: int,
    method: str,
    status_code: int,
) -> bytes:
    if method.upper() == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
        return b""

    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        return await _read_chunked_body(reader, deadline, max_body_bytes)

    content_length_raw = headers.get("content-length")
    if content_length_raw is not None:
        try:
            length = max(0, int(content_length_raw.strip()))
        except ValueError:
            length = 0
        to_read = min(length, max_body_bytes)
        buf = bytearray()
        while len(buf) < to_read:
            chunk = await asyncio.wait_for(
                reader.read(min(16384, to_read - len(buf))),
                timeout=_remaining(deadline),
            )
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    buf = bytearray()
    while len(buf) < max_body_bytes:
        try:
            chunk = await asyncio.wait_for(
                reader.read(min(16384, max_body_bytes - len(buf))),
                timeout=_remaining(deadline),
            )
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _decompress_body(raw: bytes, encoding: str) -> bytes:
    if not raw:
        return raw
    enc = encoding.strip().lower()
    if enc == "gzip":
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    if enc == "deflate":
        try:
            return zlib.decompress(raw)
        except zlib.error:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except zlib.error:
                return raw
    return raw


def _extract_charset(content_type: str) -> str:
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            charset = part.split("=", 1)[1].strip().strip('"').strip("'")
            if charset:
                return charset
    return "utf-8"


async def request_through_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    url: str,
    timeout_ms: int = 8000,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
    max_body_bytes: int = 262144,
    close_on_finish: bool = True,
) -> HttpResponse:
    """Send an HTTP/1.1 request over an established stream (upgrading to TLS for HTTPS)."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        if close_on_finish:
            await close_stream(writer)
        raise ValueError(f'Unsupported URL scheme "{parsed.scheme}"')
    hostname = parsed.hostname
    if not hostname:
        if close_on_finish:
            await close_stream(writer)
        raise ValueError(f'Invalid URL "{url}": missing hostname')
    port = parsed.port or (443 if scheme == "https" else 80)

    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    tls_ms: int | None = None
    active_writer = writer

    try:
        if scheme == "https":
            reader, active_writer, tls_ms = await _upgrade_to_tls(
                reader, active_writer, hostname, ssl_context, deadline
            )

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        default_port = 443 if scheme == "https" else 80
        host_header = f"[{hostname}]" if ":" in hostname else hostname
        if port != default_port:
            host_header = f"{host_header}:{port}"

        req_headers: dict[str, str] = {
            "Host": host_header,
            "User-Agent": "proxy-check-cli/0.1.1",
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if headers:
            for key, value in headers.items():
                req_headers[key] = str(value)

        lines = [f"{method.upper()} {path} HTTP/1.1"]
        for key, value in req_headers.items():
            lines.append(f"{key}: {value}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

        req_started = time.monotonic()
        active_writer.write(raw_req)
        await asyncio.wait_for(active_writer.drain(), timeout=_remaining(deadline))

        try:
            raw_headers = await _read_header_block(reader, deadline)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError("Server closed connection before sending HTTP headers") from exc
        except asyncio.TimeoutError as exc:
            raise TimeoutError("Timed out waiting for HTTP response headers") from exc
        except asyncio.LimitOverrunError as exc:
            raise ConnectionError("HTTP response headers exceeded maximum allowed size") from exc

        ttfb_ms = round((time.monotonic() - req_started) * 1000)
        header_lines = raw_headers.decode("latin-1", errors="replace").splitlines()
        if not header_lines:
            raise ConnectionError("Empty HTTP response")

        status_parts = header_lines[0].split(None, 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            raise ConnectionError(f"Malformed HTTP status line: {header_lines[0]!r}")
        status_code = int(status_parts[1])

        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if not line or ":" not in line:
                continue
            k, v = line.split(":", 1)
            key_lower = k.strip().lower()
            val = v.strip()
            if key_lower in resp_headers:
                resp_headers[key_lower] = f"{resp_headers[key_lower]}, {val}"
            else:
                resp_headers[key_lower] = val

        raw_body = await _read_body_bytes(
            reader, resp_headers, deadline, max_body_bytes, method, status_code
        )
        decompressed = _decompress_body(raw_body, resp_headers.get("content-encoding", ""))
        charset = _extract_charset(resp_headers.get("content-type", ""))
        try:
            body_text = decompressed.decode(charset, errors="replace")
        except LookupError:
            body_text = decompressed.decode("utf-8", errors="replace")

        return HttpResponse(
            status_code=status_code,
            headers=resp_headers,
            body=body_text,
            tls_ms=tls_ms,
            ttfb_ms=ttfb_ms,
        )
    finally:
        if close_on_finish:
            await close_stream(active_writer)
