# Mocker

全能 HTTP 蜜罐服务，用于应对暴力破解攻击。接收所有请求，返回可配置的模拟响应，浪费攻击者时间，同时对可疑行为发送告警通知。

## 功能特性

- **全量拦截** — 处理所有 HTTP 方法（GET、POST、PUT、DELETE、PATCH、OPTIONS、HEAD）的全部路径
- **灵活配置响应** — 按路径设置自定义状态码、响应头、响应体和延迟时间
- **最长前缀匹配** — `/api/login` 可匹配 `/api/login`、`/api/login/admin` 等
- **暴力破解告警** — 基于 IP 的滑动窗口统计，超阈值自动触发 webhook 告警
- **告警冷却** — 同一 IP 在冷却期内不会重复告警，避免消息轰炸
- **Docker 部署** — 使用 `docker-compose` 一键启动

## 快速开始

### 1. 修改配置

编辑 `config.yaml`，设置告警 webhook 地址和 mock 路由：

```yaml
alert:
  enabled: true
  url: "http://your-server/api/push"   # 告警 webhook 地址
  token: "your_token"                   # Bearer 令牌
  threshold: 10                         # 时间窗口内请求数阈值
  window_seconds: 60                    # 滑动时间窗口（秒）
  cooldown_seconds: 300                 # 同一 IP 告警冷却时间（秒）

default:
  status: 200
  headers:
    Content-Type: application/json
  body: '{"status": "ok"}'

routes:
  - path: /api/login
    status: 200
    body: '{"token": "fake-jwt", "user": "admin"}'
    delay: 0.5          # 可选：模拟处理耗时，浪费攻击者资源
```

### 2. Docker 启动

```bash
docker-compose up --build -d
```

### 3. 验证

```bash
# 健康检查
curl http://localhost:8080/health

# 命中路由 — 返回配置的假数据
curl -X POST http://localhost:8080/api/login -d '{"user":"admin","pass":"test"}'
# → {"token": "fake-jwt", "user": "admin"}

# 未命中路由 — 返回默认响应
curl http://localhost:8080/anything
# → {"status": "ok"}
```

## 告警 Webhook 格式

当某个 IP 在时间窗口内的请求数超过阈值时，服务会自动发送告警：

```
POST {alert.url}
Authorization: Bearer {alert.token}
Content-Type: application/json

{
  "title": "Brute Force Alert",
  "content": "IP 192.168.1.100 在 60s 内发起了 15 次请求。\nTop paths: /api/login(10x), /wp-admin(5x)",
  "type": "text"
}
```

## 配置说明

### `alert` — 告警配置

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `enabled` | bool | `false` | 是否启用告警 |
| `url` | string | `http://localhost/api/push` | 告警 webhook 地址 |
| `token` | string | `your_token` | Bearer 认证令牌 |
| `threshold` | int | `10` | 触发告警的请求数阈值 |
| `window_seconds` | int | `60` | 滑动时间窗口大小（秒） |
| `cooldown_seconds` | int | `300` | 同一 IP 告警冷却时间（秒） |

### `default` — 默认响应

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `status` | int | `200` | HTTP 状态码 |
| `headers` | dict | `{"Content-Type": "application/json"}` | 响应头 |
| `body` | string | `""` | 响应体内容 |

### `routes[]` — 路由配置

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `path` | string | 是 | 匹配的路径前缀 |
| `status` | int | 否（默认 200） | HTTP 状态码 |
| `headers` | dict | 否 | 响应头 |
| `body` | string | 否 | 响应体内容 |
| `delay` | float | 否（默认 0） | 响应延迟（秒） |

## 查看日志

```bash
docker logs -f mocker
```

日志包含请求方法、路径、客户端 IP、匹配的路由、状态码、延迟和请求体内容。

## 应用场景

- **反扫描** — 部署在公网，诱骗端口扫描和目录爆破工具
- **反暴力破解** — 伪造登录接口，返回假 token，让攻击者误以为破解成功
- **威胁情报** — 收集攻击 IP 和攻击路径，通过告警实时推送
- **安全演示** — 用于安全培训中展示攻击者行为

## 本地开发（不使用 Docker）

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```
