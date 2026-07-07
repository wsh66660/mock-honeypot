# Mocker

Catch-all HTTP honeypot service designed to counter brute-force attacks. It accepts all incoming requests and returns configurable mock responses, wasting attackers' time while alerting you to suspicious activity.

## Features

- **Catch-all routing** — handles ALL HTTP methods (GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD) on ANY path
- **Configurable responses** — set custom status codes, headers, body, and response delay per path
- **Longest-prefix matching** — `/api/login` matches `/api/login`, `/api/login/admin`, etc.
- **Brute-force alerting** — sliding-window IP tracking with configurable threshold, fires webhook alerts
- **Alert cooldown** — prevents repeated alert spam for the same IP
- **Docker support** — ready-to-run with `docker-compose`

## Quick Start

### 1. Configure

Edit `config.yaml` to set your alert webhook and customize mock routes:

```yaml
alert:
  enabled: true
  url: "http://your-server/api/push"   # your alert webhook URL
  token: "your_token"                   # your Bearer token
  threshold: 10                         # alert after N requests in window
  window_seconds: 60                    # sliding time window
  cooldown_seconds: 300                 # don't re-alert same IP within this period

default:
  status: 200
  headers:
    Content-Type: application/json
  body: '{"status": "ok"}'

routes:
  - path: /api/login
    status: 200
    body: '{"token": "fake-jwt", "user": "admin"}'
    delay: 0.5          # optional: simulate processing time
```

### 2. Start with Docker

```bash
docker-compose up --build -d
```

### 3. Verify

```bash
# Health check
curl http://localhost:8080/health

# Matched route
curl -X POST http://localhost:8080/api/login -d '{"user":"admin","pass":"test"}'
# → {"token": "fake-jwt", "user": "admin"}

# Catch-all (unmatched path → default response)
curl http://localhost:8080/anything
# → {"status": "ok"}
```

## Alert Webhook Format

When an IP exceeds the threshold, the service sends:

```
POST {alert.url}
Authorization: Bearer {alert.token}
Content-Type: application/json

{
  "title": "Brute Force Alert",
  "content": "IP 192.168.1.100 made 15 requests in 60s.\nTop paths: /api/login(10x), /wp-admin(5x)",
  "type": "text"
}
```

## Configuration Reference

### `alert`

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Enable/disable alerting |
| `url` | string | `http://localhost/api/push` | Alert webhook URL |
| `token` | string | `your_token` | Bearer token for auth |
| `threshold` | int | `10` | Requests in window to trigger alert |
| `window_seconds` | int | `60` | Sliding time window |
| `cooldown_seconds` | int | `300` | Silence period per IP after alert |

### `default`

| Field | Type | Default | Description |
|---|---|---|---|
| `status` | int | `200` | HTTP status code |
| `headers` | dict | `{"Content-Type": "application/json"}` | Response headers |
| `body` | string | `""` | Response body |

### `routes[]`

| Field | Type | Required | Description |
|---|---|---|---|
| `path` | string | yes | Path prefix to match |
| `status` | int | no (200) | HTTP status code |
| `headers` | dict | no | Response headers |
| `body` | string | no | Response body |
| `delay` | float | no (0.0) | Response delay in seconds |

## Viewing Logs

```bash
docker logs -f mocker
```

Log output includes method, path, client IP, matched route, status code, delay, and request body.

## Local Development (without Docker)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```
