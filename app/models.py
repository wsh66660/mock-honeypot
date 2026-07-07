from pydantic import BaseModel, Field
from typing import Optional


class AlertConfig(BaseModel):
    enabled: bool = False
    url: str = "http://localhost/api/push"
    token: str = "your_token"
    threshold: int = Field(default=10, gt=0, description="Trigger alert after N requests in window")
    window_seconds: int = Field(default=60, gt=0, description="Sliding time window in seconds")
    cooldown_seconds: int = Field(default=300, gt=0, description="Don't re-alert same IP within this period")


class RouteConfig(BaseModel):
    path: str = Field(..., description="Path prefix to match")
    status: int = Field(default=200, ge=100, le=599)
    headers: Optional[dict[str, str]] = None
    body: str = ""
    delay: float = Field(default=0.0, ge=0, description="Response delay in seconds")


class DefaultResponse(BaseModel):
    status: int = Field(default=200, ge=100, le=599)
    headers: Optional[dict[str, str]] = None
    body: str = ""


class AppConfig(BaseModel):
    alert: AlertConfig = AlertConfig()
    default: DefaultResponse = DefaultResponse()
    routes: list[RouteConfig] = []
