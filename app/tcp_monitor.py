"""
TCP Monitor — inspects raw bytes on incoming connections to detect port scans
and non-HTTP probes before they reach the HTTP layer.

Architecture:
    Client → :8080 [TCP Monitor] → (if HTTP) → :8081 [uvicorn/FastAPI]
                                     (if non-HTTP) → log + alert + close
"""

import asyncio
import logging
import time
from typing import Optional

logger = logging.getLogger("mocker.tcp")

# HTTP methods (first line of an HTTP request)
HTTP_METHOD_PREFIXES = tuple(
    f"{m} ".encode() for m in [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
        "CONNECT", "TRACE", "PRI",  # PRI = HTTP/2 preface
    ]
)

# Common scan/probe signatures for better logging
SCAN_SIGNATURES = {
    b"\x16\x03": "TLS ClientHello (HTTPS on HTTP port)",
    b"SSH-": "SSH probe",
    b"\x05": "SOCKS5 probe",
    b"OPTIONS /": None,  # handled by HTTP check above
    b"\x00": "NULL byte probe",
    b"GET /": None,
    b"POST /": None,
}


class TcpMonitor:
    """Listens on a public port, inspects initial bytes, proxies HTTP or logs scans."""

    def __init__(
        self,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8080,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8081,
        on_scan: Optional[callable] = None,  # callback(ip, data_hex, fingerprint)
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
        # Check for printable ASCII
        try:
            text = data.decode("ascii", errors="strict")
            if text.isprintable() and len(text.strip()) > 0:
                return f" (ASCII: {text.strip()[:60]})"
        except UnicodeDecodeError:
            pass
        return ""

    async def _handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peername = writer.get_extra_info("peername")
        client_ip = peername[0] if peername else "unknown"
        start_time = time.time()

        # Read initial bytes with a short timeout (scan probes often send nothing or hang)
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=3.0)
        except asyncio.TimeoutError:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | timeout=no data in 3s | %.0fms",
                self.probe_count, client_ip, elapsed_ms,
            )
            self._maybe_alert_scan(client_ip, "<timeout, no data>")
            writer.close()
            return
        except (ConnectionError, OSError) as e:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | error=%s | %.0fms",
                self.probe_count, client_ip, e, elapsed_ms,
            )
            writer.close()
            return

        if not data:
            self.probe_count += 1
            elapsed_ms = (time.time() - start_time) * 1000
            logger.warning(
                "🔍 TCP PROBE #%d | IP=%s | data=empty | %.0fms",
                self.probe_count, client_ip, elapsed_ms,
            )
            self._maybe_alert_scan(client_ip, "<empty connection>")
            writer.close()
            return

        # Determine if this is HTTP
        is_http = data.startswith(HTTP_METHOD_PREFIXES)

        if is_http:
            # Transparent proxy to uvicorn
            await self._proxy_to_uvicorn(data, reader, writer, client_ip)
        else:
            # Non-HTTP scan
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

        # Send pre-read bytes to uvicorn
        uv_writer.write(initial_data)

        async def relay(src_reader, dst_writer, direction: str):
            """Relay data in one direction."""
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

        # Bidirectional relay — when either direction ends, close both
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
