import time
import asyncio
import logging
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse

from .config import load_config
from .models import AppConfig, RouteConfig
from .alert import AlertTracker

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("mocker")

app = FastAPI(title="Mocker", docs_url=None, redoc_url=None, openapi_url=None)

# Global state — loaded at startup
config: AppConfig = None  # type: ignore[assignment]
alert_tracker: AlertTracker = None  # type: ignore[assignment]


@app.on_event("startup")
async def startup():
    global config, alert_tracker
    config_path = Path(__file__).parent.parent / "config.yaml"
    config = load_config(config_path)
    alert_tracker = AlertTracker(config.alert)
    logger.info("Mocker started — %d routes configured, alert %s",
                 len(config.routes),
                 "enabled" if config.alert.enabled else "disabled")


@app.get("/health")
async def health():
    return {"status": "ok", "routes": len(config.routes)}


async def send_alert(payload: dict) -> None:
    """Send alert webhook asynchronously. Fire-and-forget — failures are logged."""
    alert_cfg = config.alert
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                alert_cfg.url,
                json=payload,
                headers={
                    "Authorization": f"Bearer {alert_cfg.token}",
                    "Content-Type": "application/json",
                },
            )
            logger.info("Alert sent to %s — status %d", alert_cfg.url, resp.status_code)
    except Exception as e:
        logger.error("Failed to send alert to %s: %s", alert_cfg.url, e)


def match_route(path: str) -> RouteConfig | None:
    """Find the best matching route for a path (longest prefix match)."""
    for route in config.routes:
        if path.startswith(route.path):
            return route
    return None


@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def catch_all(request: Request, full_path: str):
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"
    method = request.method
    path = f"/{full_path}"

    # Read body if present
    body_bytes = await request.body()
    body_str = body_bytes.decode("utf-8", errors="replace")[:1024] if body_bytes else ""

    # Match route or use default
    route = match_route(path)
    if route:
        status = route.status
        headers = route.headers or {}
        body = route.body
        delay = route.delay
        matched = route.path
    else:
        status = config.default.status
        headers = config.default.headers or {}
        body = config.default.body
        delay = 0.0
        matched = "default"

    # Apply delay (non-blocking for async server)
    if delay > 0:
        await asyncio.sleep(delay)

    elapsed = (time.time() - start_time) * 1000

    # Log request
    logger.info(
        "%s %s | IP=%s | matched=%s | status=%d | delay=%.2fs | body=%s | %.0fms",
        method, path, client_ip, matched, status, delay,
        body_str[:200] if body_str else "-", elapsed,
    )

    # Check alert threshold
    alert_payload = alert_tracker.record(client_ip, path)
    if alert_payload:
        # Fire-and-forget — don't block the response
        asyncio.create_task(send_alert(alert_payload))

    # Build and return response
    content_type = headers.pop("Content-Type", "text/plain")
    return Response(
        content=body,
        status_code=status,
        headers=headers,
        media_type=content_type,
    )
