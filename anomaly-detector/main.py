"""
WSDL Shield — Anomaly Detector
Поведенческий анализ SOAP-запросов на основе Isolation Forest.
Выявляет паттерны сканирования: перебор операций, высокая частота, неизвестные операции.
"""
import os
import time
import json
import math
import logging
import asyncio
import statistics
from contextlib import asynccontextmanager
from collections import defaultdict

import numpy as np
import redis.asyncio as aioredis
from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("anomaly-detector")

REDIS_URL          = os.getenv("REDIS_URL",           "redis://redis:6379")
WINDOW_SECONDS     = int(os.getenv("WINDOW_SECONDS",  "60"))
ANOMALY_THRESHOLD  = float(os.getenv("ANOMALY_THRESHOLD", "-0.3"))
MIN_EVENTS         = int(os.getenv("MIN_EVENTS",      "5"))
BLOCK_DURATION     = int(os.getenv("BLOCK_DURATION",  "300"))

ANOMALIES_DETECTED  = Counter("anomaly_detected_total", "Выявленных аномалий", ["reason"])
ANALYSIS_REQUESTS   = Counter("anomaly_analysis_requests_total", "Запросов на анализ")
ANOMALY_SCORE_HIST  = Histogram("anomaly_score_histogram", "Распределение оценок аномальности",
                                 buckets=[-1.0, -0.8, -0.6, -0.4, -0.2, 0.0, 0.2, 0.5, 1.0])
CURRENT_ANOMALY_SCORE = Gauge("anomaly_score_avg", "Средний балл аномальности за 5 мин")
BLOCKED_IPS_COUNT   = Gauge("anomaly_blocked_ips_total", "Текущее число заблокированных IP")
ANALYSIS_LATENCY    = Histogram("anomaly_analysis_duration_seconds", "Время анализа")


NORMAL_TRAINING_DATA = np.array([
    [  5,    2,        0.0,       0.05,      1.2,          0.1  ],
    [  8,    3,        0.0,       0.0,       1.5,          0.0  ],
    [ 12,    2,        0.0,       0.1,       0.9,          0.08 ],
    [ 15,    3,        0.0,       0.0,       1.1,          0.05 ],
    [  3,    1,        0.0,       0.0,       2.0,          0.0  ],
    [ 20,    2,        0.0,       0.05,      0.8,          0.0  ],
    [ 10,    3,        0.05,      0.0,       1.3,          0.1  ],
    [  6,    2,        0.0,       0.0,       1.7,          0.15 ],
    [ 25,    3,        0.0,       0.0,       0.7,          0.04 ],
    [ 18,    2,        0.0,       0.1,       1.0,          0.0  ],
])

model = IsolationForest(
    n_estimators=100,
    contamination=0.1,
    max_samples="auto",
    random_state=42
)
model.fit(NORMAL_TRAINING_DATA)
log.info("✅ Isolation Forest обучен на нормальном трафике")

blocked_ips: dict[str, float] = {}

redis_client: aioredis.Redis = None

recent_scores: list[float] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
    log.info(f"✅ Anomaly Detector запущен. Порог: {ANOMALY_THRESHOLD}, "
             f"Окно: {WINDOW_SECONDS}с, Мин. событий: {MIN_EVENTS}")
    asyncio.create_task(_metrics_updater())
    yield
    await redis_client.aclose()


app = FastAPI(title="WSDL Shield — Anomaly Detector", lifespan=lifespan)


async def _record_event(ip: str, event: dict):
    key = f"ad:events:{ip}"
    now = time.time()
    event["ts"] = now
    await redis_client.zadd(key, {json.dumps(event): now})
    await redis_client.zremrangebyscore(key, "-inf", now - WINDOW_SECONDS * 2)
    await redis_client.expire(key, WINDOW_SECONDS * 3)


async def _get_events(ip: str) -> list[dict]:
    key = f"ad:events:{ip}"
    now = time.time()
    window_start = now - WINDOW_SECONDS
    raw = await redis_client.zrangebyscore(key, window_start, "+inf", withscores=True)
    events = []
    for item, score in raw:
        try:
            e = json.loads(item)
            e["_score"] = score
            events.append(e)
        except Exception:
            pass
    return events


def _extract_features(events: list[dict]) -> np.ndarray:
    n = len(events)
    if n == 0:
        return np.array([[0, 0, 0, 0, 1.0, 0]])

    operations     = [e.get("operation", "unknown") for e in events]
    unknown_ops    = [e for e in events if e.get("is_unknown", False)]
    error_events   = [e for e in events if e.get("is_error", False)]
    wsdl_events    = [e for e in events if e.get("request_type") == "wsdl"]
    timestamps     = sorted([e.get("_score", e.get("ts", 0)) for e in events])

    if len(timestamps) > 2:
        intervals = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
        mean_iv   = statistics.mean(intervals) if intervals else 1
        std_iv    = statistics.stdev(intervals) if len(intervals) > 1 else 0
        cv_interval = std_iv / max(mean_iv, 0.001)
    else:
        cv_interval = 1.0

    features = np.array([[
        n,
        len(set(operations)),
        len(unknown_ops) / n,
        len(error_events) / n,
        cv_interval,
        len(wsdl_events) / n,
    ]])
    return features


async def _metrics_updater():
    while True:
        await asyncio.sleep(30)
        if recent_scores:
            avg = sum(recent_scores[-20:]) / len(recent_scores[-20:])
            CURRENT_ANOMALY_SCORE.set(avg)
        now = time.time()
        active_blocks = sum(1 for ts in blocked_ips.values() if ts > now)
        BLOCKED_IPS_COUNT.set(active_blocks)


class AnalyzeRequest(BaseModel):
    ip: str
    path: str = ""
    operation: str = "unknown"
    body: str = ""
    request_type: str = "soap"
    is_error: bool = False
    is_unknown: bool = False


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    blocked_count = sum(1 for ts in blocked_ips.values() if ts > time.time())
    return {"status": "ok", "blocked_ips": blocked_count, "threshold": ANOMALY_THRESHOLD}


@app.post("/analyze")
async def analyze(req: AnalyzeRequest):
    t0 = time.time()
    ANALYSIS_REQUESTS.inc()

    if req.ip in blocked_ips:
        if time.time() < blocked_ips[req.ip]:
            remaining = int(blocked_ips[req.ip] - time.time())
            return {
                "anomaly": True,
                "reason": "ip_blocked",
                "score": -1.0,
                "block_remaining_seconds": remaining,
                "features": []
            }
        else:
            del blocked_ips[req.ip]

    event = {
        "operation":    req.operation,
        "request_type": req.request_type,
        "is_error":     req.is_error,
        "is_unknown":   req.is_unknown,
    }
    await _record_event(req.ip, event)

    events = await _get_events(req.ip)

    if len(events) < MIN_EVENTS:
        ANALYSIS_LATENCY.observe(time.time() - t0)
        return {"anomaly": False, "reason": "insufficient_data",
                "score": 0.0, "features": []}

    features = _extract_features(events)
    score = float(model.score_samples(features)[0])
    recent_scores.append(score)

    ANOMALY_SCORE_HIST.observe(score)

    is_anomaly = score < ANOMALY_THRESHOLD
    reason = "normal"

    if is_anomaly:
        f = features[0]
        if f[2] > 0.5:           reason = "high_unknown_op_ratio"
        elif f[1] > 8:            reason = "too_many_unique_ops"
        elif f[4] < 0.1:          reason = "bot_like_regularity"
        elif f[5] > 0.5:          reason = "excessive_wsdl_requests"
        elif f[0] > 50:           reason = "high_request_rate"
        else:                     reason = "composite_anomaly"

        ANOMALIES_DETECTED.labels(reason=reason).inc()
        blocked_ips[req.ip] = time.time() + BLOCK_DURATION
        log.warning(
            f"🚨 АНОМАЛИЯ [{reason}] IP={req.ip} score={score:.3f} "
            f"features={features[0].tolist()}"
        )

    ANALYSIS_LATENCY.observe(time.time() - t0)
    return {
        "anomaly":  is_anomaly,
        "reason":   reason,
        "score":    score,
        "features": features[0].tolist(),
        "events_in_window": len(events),
    }


@app.get("/blocked")
async def list_blocked():
    now = time.time()
    return {
        ip: {"unblock_at": ts, "remaining_seconds": int(ts - now)}
        for ip, ts in blocked_ips.items() if ts > now
    }


@app.delete("/blocked/{ip}")
async def unblock_ip(ip: str):
    if ip in blocked_ips:
        del blocked_ips[ip]
        return {"unblocked": True, "ip": ip}
    return JSONResponse({"error": "IP not in block list"}, status_code=404)


@app.get("/features/{ip}")
async def get_features(ip: str):
    """Текущие признаки для IP (для отладки)."""
    events = await _get_events(ip)
    if not events:
        return {"ip": ip, "events": 0, "features": None}
    features = _extract_features(events)
    return {
        "ip": ip,
        "events_in_window": len(events),
        "features": {
            "requests_in_window":  float(features[0][0]),
            "unique_operations":   float(features[0][1]),
            "unknown_op_ratio":    float(features[0][2]),
            "error_ratio":         float(features[0][3]),
            "interval_regularity": float(features[0][4]),
            "wsdl_request_ratio":  float(features[0][5]),
        }
    }
