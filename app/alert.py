import time
import logging
from collections import defaultdict
from .models import AlertConfig

logger = logging.getLogger("mocker.alert")


class AlertTracker:
    """Tracks requests per IP with a sliding window, triggers alerts on threshold."""

    def __init__(self, config: AlertConfig):
        self.config = config
        # {ip: [(timestamp, path), ...]}
        self._requests: dict[str, list[tuple[float, str]]] = defaultdict(list)
        # {ip: last_alert_timestamp}
        self._last_alert: dict[str, float] = {}

    def record(self, ip: str, path: str) -> dict | None:
        """Record a request. Returns alert payload dict if threshold exceeded, else None."""
        if not self.config.enabled:
            return None

        now = time.time()
        window_start = now - self.config.window_seconds

        # Evict expired entries
        entries = self._requests[ip]
        self._requests[ip] = [(ts, p) for ts, p in entries if ts > window_start]

        # Append current request
        self._requests[ip].append((now, path))

        count = len(self._requests[ip])

        if count < self.config.threshold:
            return None

        # Check cooldown
        last = self._last_alert.get(ip, 0)
        if now - last < self.config.cooldown_seconds:
            return None

        self._last_alert[ip] = now

        # Build top paths summary
        path_counts: dict[str, int] = defaultdict(int)
        for _, p in self._requests[ip]:
            path_counts[p] += 1
        top_paths = sorted(path_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        paths_str = ", ".join(f"{p}({c}x)" for p, c in top_paths)

        logger.warning(
            "ALERT: IP %s made %d requests in %ds window — paths: %s",
            ip, count, self.config.window_seconds, paths_str,
        )

        return {
            "title": "Brute Force Alert",
            "content": (
                f"IP {ip} made {count} requests in {self.config.window_seconds}s.\n"
                f"Top paths: {paths_str}"
            ),
            "type": "text",
        }
