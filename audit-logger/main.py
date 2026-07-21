"""
WSDL Shield — Audit Logger
Структурированное журналирование всех событий безопасности.
Принимает события от всех микросервисов, хранит в памяти и Redis,
экспортирует в stdout (совместим с ELK Stack через Filebeat).
"""
import os
import time
import json
import logging
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from collections import deque

import redis.asyncio as aioredis
from fastapi import FastAPI, Response, Query
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Gauge, generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel
from typing import Optional

class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "event_data"):
            log_entry.update(record.event_data)
        return json.dumps(log_entry, ensure_ascii=False)

handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
log = logging.getLogger("audit-logger")
log.addHandler(handler)
log.setLevel(logging.INFO)

REDIS_URL      = os.getenv("REDIS_URL",      "redis://redis:6379")
MAX_MEMORY_LOG = int(os.getenv("MAX_MEMORY_LOG", "1000"))
LOG_TTL        = int(os.getenv("LOG_TTL",    "86400"))

EVENTS_TOTAL = Counter(
    "audit_events_total",
    "Всего событий аудита",
    ["event_type", "severity"]
)
CRITICAL_EVENTS = Counter(
    "audit_critical_events_total",
    "Критических событий безопасности",
    ["event_type"]
)
EVENTS_PER_IP = Counter(
    "audit_events_per_ip_total",
    "Событий аудита по IP",
    ["event_type", "ip"]
)
LOG_QUEUE_SIZE = Gauge("audit_log_queue_size", "Размер буфера событий в памяти")

event_buffer: deque = deque(maxlen=MAX_MEMORY_LOG)

redis_client: aioredis.Redis = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
    log.info("✅ Audit Logger запущен")
    yield
    await redis_client.aclose()


app = FastAPI(title="WSDL Shield — Audit Logger", lifespan=lifespan)


class LogEvent(BaseModel):
    event_type: str
    client_ip: str
    timestamp: Optional[float] = None
    severity: str = "INFO"
    details: dict = {}


async def _persist_event(event: dict):
    """Сохраняем событие в Redis для последующей обработки."""
    key = f"audit:events:{event['event_type']}"
    score = event["timestamp"]
    await redis_client.zadd(key, {json.dumps(event, ensure_ascii=False): score})
    await redis_client.zremrangebyscore(key, "-inf", time.time() - LOG_TTL)
    await redis_client.expire(key, LOG_TTL + 3600)

    ip_key = f"audit:ip:{event['client_ip']}"
    await redis_client.zadd(ip_key, {json.dumps(event, ensure_ascii=False): score})
    await redis_client.expire(ip_key, 3600)


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    return {"status": "ok", "buffer_size": len(event_buffer)}


@app.post("/log", status_code=202)
async def log_event(event: LogEvent):
    """Принимает событие аудита от любого микросервиса."""
    ts = event.timestamp or time.time()
    dt = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    record = {
        "timestamp":   dt,
        "event_type":  event.event_type,
        "client_ip":   event.client_ip,
        "severity":    event.severity,
        "details":     event.details,
    }

    event_buffer.appendleft(record)
    LOG_QUEUE_SIZE.set(len(event_buffer))

    EVENTS_TOTAL.labels(event_type=event.event_type, severity=event.severity).inc()
    if event.severity == "CRITICAL":
        CRITICAL_EVENTS.labels(event_type=event.event_type).inc()
    if event.event_type in ("RATE_LIMIT_EXCEEDED", "ANOMALY_DETECTED", "UNKNOWN_OPERATION"):
        EVENTS_PER_IP.labels(event_type=event.event_type, ip=event.client_ip).inc()

    lvl_map = {"INFO": logging.INFO, "WARNING": logging.WARNING, "CRITICAL": logging.CRITICAL}
    lvl = lvl_map.get(event.severity, logging.INFO)
    log.log(lvl, json.dumps(record, ensure_ascii=False))

    record_with_ts = dict(record, timestamp=ts)
    asyncio.create_task(_persist_event(record_with_ts))

    return {"accepted": True}


@app.get("/events")
async def get_events(
    event_type: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    limit: int = Query(100, le=1000),
    severity: Optional[str] = Query(None),
):
    """Последние N событий с фильтрацией (для Kibana-альтернативы)."""
    result = list(event_buffer)

    if event_type:
        result = [e for e in result if e["event_type"] == event_type]
    if ip:
        result = [e for e in result if e["client_ip"] == ip]
    if severity:
        result = [e for e in result if e["severity"] == severity]

    return {
        "total": len(result),
        "events": result[:limit],
    }


@app.get("/events/ip/{ip}")
async def get_events_by_ip(ip: str):
    """Все события для конкретного IP из Redis."""
    key = f"audit:ip:{ip}"
    raw = await redis_client.zrange(key, 0, -1, withscores=True, rev=True)
    events = []
    for item, score in raw[:100]:
        try:
            events.append(json.loads(item))
        except Exception:
            pass
    return {"ip": ip, "events": events}


@app.get("/stats")
async def get_stats():
    """Сводная статистика за последний час."""
    now = time.time()
    one_hour_ago = now - 3600

    recent = [e for e in event_buffer
              ]

    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_ip: dict[str, int] = {}

    for e in recent:
        by_type[e["event_type"]] = by_type.get(e["event_type"], 0) + 1
        by_severity[e["severity"]] = by_severity.get(e["severity"], 0) + 1
        ip = e["client_ip"]
        by_ip[ip] = by_ip.get(ip, 0) + 1

    top_ips = sorted(by_ip.items(), key=lambda x: x[1], reverse=True)[:10]

    return {
        "buffer_size": len(event_buffer),
        "by_event_type": by_type,
        "by_severity": by_severity,
        "top_10_ips": dict(top_ips),
    }
