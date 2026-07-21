"""
WSDL Shield — Rate Limiter
Алгоритм скользящего окна (Sliding Window) на Redis.
Отдельные лимиты для WSDL-запросов и SOAP-запросов.
"""
import os
import time
import logging
from contextlib import asynccontextmanager

import redis.asyncio as aioredis
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("rate-limiter")

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379")

LIMITS = {
    "wsdl": {
        "max_requests": int(os.getenv("WSDL_LIMIT", "5")),
        "window_seconds": int(os.getenv("WSDL_WINDOW", "60")),
    },
    "soap": {
        "max_requests": int(os.getenv("SOAP_LIMIT", "100")),
        "window_seconds": int(os.getenv("SOAP_WINDOW", "60")),
    },
}

RATE_LIMIT_EXCEEDED = Counter(
    "rate_limit_exceeded_total",
    "Срабатывания Rate Limiter",
    ["request_type"]
)
RATE_LIMIT_CHECKS = Counter(
    "rate_limit_checks_total",
    "Всего проверок Rate Limiter",
    ["request_type", "result"]
)
CURRENT_REQUEST_RATE = Gauge(
    "rate_limiter_current_rate",
    "Текущее число запросов за окно",
    ["ip", "request_type"]
)
CHECK_LATENCY = Histogram(
    "rate_limit_check_duration_seconds",
    "Время проверки Rate Limiter"
)

redis_client: aioredis.Redis = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
    log.info(f"✅ Rate Limiter подключён к Redis: {REDIS_URL}")
    log.info(f"   WSDL лимит: {LIMITS['wsdl']['max_requests']} запросов / "
             f"{LIMITS['wsdl']['window_seconds']}с")
    log.info(f"   SOAP лимит: {LIMITS['soap']['max_requests']} запросов / "
             f"{LIMITS['soap']['window_seconds']}с")
    yield
    await redis_client.aclose()
    log.info("🛑 Rate Limiter остановлен")


app = FastAPI(title="WSDL Shield — Rate Limiter", lifespan=lifespan)


class CheckRequest(BaseModel):
    ip: str
    request_type: str = "soap"


async def sliding_window_check(ip: str, request_type: str) -> tuple[bool, int, int]:
    """
    Возвращает (allowed, current_count, retry_after_seconds).
    Использует Redis Sorted Set: ключ = rl:{ip}:{type}, score = timestamp.
    """
    cfg = LIMITS.get(request_type, LIMITS["soap"])
    max_req = cfg["max_requests"]
    window  = cfg["window_seconds"]

    key = f"rl:{ip}:{request_type}"
    now = time.time()
    window_start = now - window

    async with redis_client.pipeline() as pipe:
        pipe.zremrangebyscore(key, "-inf", window_start)
        pipe.zcard(key)
        pipe.zadd(key, {str(now): now})
        pipe.expire(key, window + 10)
        results = await pipe.execute()

    current_count = results[1]

    if current_count >= max_req:
        oldest = await redis_client.zrange(key, 0, 0, withscores=True)
        retry_after = window
        if oldest:
            retry_after = int(oldest[0][1] + window - now) + 1
        return False, current_count, max(retry_after, 1)

    return True, current_count + 1, 0


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    try:
        await redis_client.ping()
        return {"status": "ok", "redis": "connected"}
    except Exception:
        return JSONResponse({"status": "error", "redis": "disconnected"}, status_code=503)


@app.post("/check")
async def check_rate_limit(req: CheckRequest):
    t0 = time.time()
    try:
        allowed, count, retry_after = await sliding_window_check(req.ip, req.request_type)
    finally:
        CHECK_LATENCY.observe(time.time() - t0)

    result_label = "allowed" if allowed else "blocked"
    RATE_LIMIT_CHECKS.labels(request_type=req.request_type, result=result_label).inc()

    if not allowed:
        RATE_LIMIT_EXCEEDED.labels(request_type=req.request_type).inc()
        log.warning(f"RATE LIMIT: {req.ip} [{req.request_type}] count={count} retry={retry_after}s")
        return JSONResponse(
            {"allowed": False, "retry_after": retry_after, "current_count": count},
            status_code=429
        )

    return {"allowed": True, "current_count": count}


@app.get("/stats/{ip}")
async def get_stats(ip: str):
    """Статистика по конкретному IP (для отладки)."""
    result = {}
    for rt in ("wsdl", "soap"):
        key = f"rl:{ip}:{rt}"
        count = await redis_client.zcard(key)
        result[rt] = {"current_count": count, "limit": LIMITS[rt]["max_requests"]}
    return result


@app.delete("/reset/{ip}")
async def reset_ip(ip: str):
    """Сброс счётчиков IP (для тестирования)."""
    for rt in ("wsdl", "soap"):
        await redis_client.delete(f"rl:{ip}:{rt}")
    return {"reset": True, "ip": ip}
