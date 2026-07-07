import yaml
from pathlib import Path
from .models import AppConfig, AlertConfig, DefaultResponse, RouteConfig

DEFAULT_CONFIG_PATH = Path(__file__).parent.parent / "config.yaml"


def load_config(path: Path | None = None) -> AppConfig:
    """Load and validate config from YAML file."""
    config_path = path or DEFAULT_CONFIG_PATH

    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    alert = AlertConfig(**raw.get("alert", {}))
    default = DefaultResponse(**raw.get("default", {}))
    routes = [RouteConfig(**r) for r in raw.get("routes", [])]

    # Sort routes by path length descending for longest-prefix matching
    routes.sort(key=lambda r: len(r.path), reverse=True)

    return AppConfig(alert=alert, default=default, routes=routes)
