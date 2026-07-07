"""
TCP Monitor — inspects raw bytes on incoming connections to detect port scans
and non-HTTP probes before they reach the HTTP layer.

Supports PROXY Protocol v1 (text) and v2 (binary) for obtaining real client IPs
behind TCP proxies like FRP, HAProxy, Nginx, etc.

Architecture:
    Client → FRP → :8080 [TCP Monitor] → (if HTTP) → :8081 [uvicorn/FastAPI]
                                         (if non-HTTP) → log + alert + close

    PROXY Protocol: the first bytes of the connection contain the real client IP.
    The monitor strips the header before forwarding to uvicorn.
"""

import asyncio
import logging
import socket
import struct
import time
from typing import Optional, Tuple

logger = logging.getLogger("mocker.tcp")

# HTTP methods (first line of an HTTP request)
HTTP_METHOD_PREFIXES = tuple(
    f"{m} ".encode() for m in [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
        "CONNECT", "TRACE", "PRI",  # PRI = HTTP/2 preface
    ]
)

# PROXY Protocol v2 signature (12 bytes)
PROXY_V2_SIG = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"
PROXY_V1_PREFIX = b"PROXY "

# Common scan/probe signatures for better logging
SCAN_SIGNATURES = {
    b"\x16\x03": "TLS ClientHello (HTTPS on HTTP port)",
    b"SSH-": "SSH probe",
    b"\x05": "SOCKS5 probe",
    b"OPTIONS /": None,
    b"\x00": "NULL byte probe",
    b"GET /": None,
    b"POST /": None,
}


def _parse_proxy_v1(data: bytes) -> Tuple[Optional[str], bytes]:
    """Parse PROXY Protocol v1 text header.

    Format: PROXY <INET> <SRC_IP> <DST_IP> <SRC_PORT> <DST_PORT>\r\n
    Returns (real_ip, remaining_data) or (None, original_data).
    """
    if not data.startswith(PROXY_V1_PREFIX):
        return None, data

    # Find end of line
    idx = data.find(b"\n")
    if idx == -1:
        # Incomplete header, need more data — treat as raw
        return None, data

    line = data[:idx].decode("ascii", errors="replace")
    remaining = data[idx + 1:]  # skip \n

    parts = line.split()
    if len(parts) >= 3:
        # parts = ["PROXY", "TCP4"/"TCP6", "SRC_IP", "DST_IP", "SRC_PORT", "DST_PORT"]
        real_ip = parts[2]
        logger.debug("PROXY v1: real_ip=%s", real_ip)
        return real_ip, remaining

    return None, remaining


def _parse_proxy_v2(data: bytes) -> Tuple[Optional[str], bytes]:
    """Parse PROXY Protocol v2 binary header.

    Format:
        12 bytes: signature
        1 byte:   version (4 bits) | command (4 bits)  → 0x20 for v2 PROXY
        1 byte:   addr_family (4 bits) | transport (4 bits)
        2 bytes:  address length (big-endian)
        N bytes:  addresses and ports

    Returns (real_ip, remaining_data) or (None, original_data).
    """
    if not data.startswith(PROXY_V2_SIG):
        return None, data

    min_len = len(PROXY_V2_SIG) + 4  # sig + version/command + family/transport + 2-byte length
    if len(data) < min_len:
        return None, data

    offset = len(PROXY_V2_SIG)
    ver_cmd = data[offset]
    offset += 1

    # Only handle v2 PROXY command (0x21)
    if ver_cmd != 0x21:
        # LOCAL (0x20) or unknown — return proxied IP as None (use connection IP)
        return None, data  # Can't extract real IP from LOCAL

    family_proto = data[offset]
    offset += 1

    addr_len = struct.unpack("!H", data[offset:offset + 2])[0]
    offset += 2

    if len(data) < offset + addr_len:
        return None, data  # Incomplete

    addr_data = data[offset:offset + addr_len]
    remaining = data[offset + addr_len:]

    family = (family_proto >> 4) & 0x0F  # 0x1=IPv4, 0x2=IPv6

    if family == 0x1 and addr_len >= 12:
        # IPv4: src_addr(4) + dst_addr(4) + src_port(2) + dst_port(2)
        src_ip = socket.inet_ntop(socket.AF_INET, addr_data[0:4])
        logger.debug("PROXY v2: real_ip=%s (IPv4)", src_ip)
        return src_ip, remaining

    elif family == 0x2 and addr_len >= 36:
        # IPv6: src_addr(16) + dst_addr(16) + src_port(2) + dst_port(2)
        src_ip = socket.inet_ntop(socket.AF_INET6, addr_data[0:16])
        logger.debug("PROXY v2: real_ip=%s (IPv6)", src_ip)
        return src_ip, remaining

    # Unix socket (0x3) or unspecified (0x0) — no IP to extract
    return None, remaining


def parse_proxy_protocol(data: bytes) -> Tuple[Optional[str], bytes]:
    """Detect and parse PROXY Protocol header, return (real_ip, remaining_data).

    If no PROXY Protocol header is found, returns (None, original_data).
    The remaining_data is what comes after the header (HTTP request, scan data, etc.).
    """
    if data.startswith(PROXY_V1_PREFIX):
        return _parse_proxy_v1(data)
    if data.startswith(PROXY_V2_SIG):
        return _parse_proxy_v2(data)
    return None, data


class TcpMonitor:
    """Listens on a public port, inspects initial bytes, proxies HTTP or logs scans."""

    def __init__(
        self,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8080,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8081,
        on_scan: Optional[callable] = None,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.on_scan = on_scan
        self._server: Optional[asyncio.AbstractServer] = None
        self.scan_count: int = 0
        self.probe_count: int = 0

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_connection,
            host=self.listen_host,
            port=self.listen_port,
        )
        logger.info("🔍 TCP monitor listening on %s:%d → uvicorn %s:%d",
                     self.listen_host, self.listen_port,
                     self.proxy_host, self.proxy_port)

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def _fingerprint(self, data: bytes) -> str:
        """Try to identify the protocol/purpose of non-HTTP bytes."""
        for sig, label in SCAN_SIGNATURES.items():
            if data.startswith(sig):
                return f" ({label})" if label else ""
        try:
            text = data.decode("ascii", errors="strict")
            if text.isprintable() and len(text.strip()) > 0:
                return f" (ASCII: {text.strip()[:60]})"
        except UnicodeDecodeError:
            pass
        return ""

    async def _handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peername = writer.get_extra_info("peername")
        raw_ip = peername[0] if peername else "unknown"
        start_time = time.time()

        # Read initial bytes with a short timeout
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=3.0)
        except asyncio.TimeoutError:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | timeout=no data in 3s | %.0fms",
                self.probe_count, raw_ip, elapsed_ms,
            )
            self._maybe_alert_scan(raw_ip, "<timeout, no data>")
            writer.close()
            return
        except (ConnectionError, OSError) as e:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | error=%s | %.0fms",
                self.probe_count, raw_ip, e, elapsed_ms,
            )
            writer.close()
            return

        if not data:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | data=empty | %.0fms",
                self.probe_count, raw_ip, elapsed_ms,
            )
            self._maybe_alert_scan(raw_ip, "<empty connection>")
            writer.close()
            return

        # ── PROXY Protocol detection ──────────────────────
        real_ip, payload = parse_proxy_protocol(data)
        if real_ip:
            client_ip = real_ip
            logger.debug("PROXY Protocol: raw=%s → real=%s", raw_ip, real_ip)
        else:
            client_ip = raw_ip

        # ── Process the payload (after stripping PROXY header) ──
        data = payload if payload else data

        if not data:
            # PROXY header with no payload — wait briefly for more data
            try:
                more = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                if more:
                    data = more
                else:
                    self.probe_count += 1
                    logger.warning(
                        "🔍 TCP PROBE #%d | IP=%s | data=proxy-header-only | 0ms",
                        self.probe_count, client_ip,
                    )
                    writer.close()
                    return
            except asyncio.TimeoutError:
                self.probe_count += 1
                logger.warning(
                    "🔍 TCP PROBE #%d | IP=%s | timeout=no payload after proxy header",
                    self.probe_count, client_ip,
                )
                writer.close()
                return

        # Determine if this is HTTP
        is_http = data.startswith(HTTP_METHOD_PREFIXES)

        if is_http:
            await self._proxy_to_uvicorn(data, reader, writer, client_ip)
        else:
            self.scan_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            hex_dump = data[:256].hex()
            fingerprint = self._fingerprint(data)
            logger.warning(
                "🚨 PORT SCAN #%d | IP=%s | bytes=%d | hex=%s%s | %.0fms",
                self.scan_count, client_ip, len(data), hex_dump, fingerprint, elapsed_ms,
            )
            self._maybe_alert_scan(client_ip, f"hex:{hex_dump}{fingerprint}")
            writer.close()

    async def _proxy_to_uvicorn(
        self,
        initial_data: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        client_ip: str,
    ):
        """Forward the connection to the internal uvicorn server."""
        try:
            uv_reader, uv_writer = await asyncio.wait_for(
                asyncio.open_connection(self.proxy_host, self.proxy_port),
                timeout=5.0,
            )
        except (asyncio.TimeoutError, ConnectionError, OSError) as e:
            logger.error("Failed to connect to uvicorn backend: %s", e)
            client_writer.close()
            return

        # Inject X-Real-IP header so FastAPI can log the real client IP
        if b"\r\n" in initial_data and client_ip != "127.0.0.1":
            first_line, rest = initial_data.split(b"\r\n", 1)
            initial_data = first_line + f"\r\nX-Real-IP: {client_ip}\r\n".encode() + rest

        uv_writer.write(initial_data)

        async def relay(src_reader, dst_writer, direction: str):
            try:
                while True:
                    chunk = await src_reader.read(65536)
                    if not chunk:
                        break
                    dst_writer.write(chunk)
                    await dst_writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                try:
                    dst_writer.close()
                except OSError:
                    pass

        task1 = asyncio.create_task(relay(client_reader, uv_writer, "client→uvicorn"))
        task2 = asyncio.create_task(relay(uv_reader, client_writer, "uvicorn→client"))

        try:
            await asyncio.wait([task1, task2], return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in (task1, task2):
                if not t.done():
                    t.cancel()
            try:
                client_writer.close()
            except OSError:
                pass
            try:
                uv_writer.close()
            except OSError:
                pass

    def _maybe_alert_scan(self, client_ip: str, detail: str):
        """Fire scan alert via callback if configured."""
        if self.on_scan:
            try:
                self.on_scan(client_ip, detail)
            except Exception:
                pass
