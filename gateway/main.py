"""
WSDL Shield — API Gateway
Единая точка входа. Маршрутизирует трафик через Rate Limiter и Anomaly Detector.
"""
import os
import time
import json
import logging
import asyncio
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

RATE_LIMITER_URL     = os.getenv("RATE_LIMITER_URL",     "http://rate-limiter:8001")
ANOMALY_DETECTOR_URL = os.getenv("ANOMALY_DETECTOR_URL", "http://anomaly-detector:8003")
OBFUSCATION_URL      = os.getenv("OBFUSCATION_URL",      "http://obfuscation:8002")
PROTECTED_URL        = os.getenv("PROTECTED_URL",        "http://protected-service:8080")
AUDIT_LOGGER_URL     = os.getenv("AUDIT_LOGGER_URL",     "http://audit-logger:8004")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("gateway")

REQUESTS_TOTAL = Counter(
    "gateway_requests_total",
    "Общее число входящих запросов",
    ["method", "path", "status"]
)
REQUEST_LATENCY = Histogram(
    "gateway_request_duration_seconds",
    "Время обработки запроса (сек)",
    ["path"]
)
BLOCKED_TOTAL = Counter(
    "gateway_blocked_requests_total",
    "Число заблокированных запросов",
    ["reason"]
)
WSDL_REQUESTS_TOTAL = Counter(
    "wsdl_requests_total",
    "Число запросов к WSDL-документу"
)
SOAP_REQUESTS_TOTAL = Counter(
    "soap_requests_total",
    "Число SOAP-запросов к защищаемому сервису",
    ["operation"]
)
ACTIVE_CONNECTIONS = Gauge(
    "gateway_active_connections",
    "Текущее число обрабатываемых запросов"
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("🚀 API Gateway запущен")
    yield
    log.info("🛑 API Gateway остановлен")

app = FastAPI(title="WSDL Shield — API Gateway", lifespan=lifespan)


def _is_wsdl_request(request: Request) -> bool:
    query = str(request.url.query).lower()
    return "wsdl" in query


def _extract_soap_action(request: Request, body: bytes) -> str:
    """
    Извлекаем имя операции из SOAPAction-заголовка или тела запроса.
    Псевдоним — это 24-символьная hex-строка (HMAC-SHA256).
    """
    import re

    action = request.headers.get("SOAPAction", "").strip('"').strip()
    if action:
        op = action.split("/")[-1].strip('"').strip()
        if op:
            return op

    m = re.search(
        rb"<(?:[a-zA-Z0-9_]+:)?Body[^>]*>\s*<(?:[a-zA-Z0-9_]+:)?([a-zA-Z0-9_]+)",
        body, re.IGNORECASE
    )
    if m:
        return m.group(1).decode(errors="replace")

    return "unknown"


async def _call_service(url: str, method: str, **kwargs) -> httpx.Response | None:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            fn = client.get if method == "GET" else client.post
            return await fn(url, **kwargs)
    except Exception as e:
        log.warning(f"Ошибка вызова {url}: {e}")
        return None


async def _log_event(event_type: str, ip: str, details: dict, severity: str = "INFO"):
    payload = {
        "event_type": event_type,
        "client_ip":  ip,
        "timestamp":  time.time(),
        "severity":   severity,
        "details":    details,
    }
    await _call_service(f"{AUDIT_LOGGER_URL}/log", "POST", json=payload)


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "gateway"}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def route_request(request: Request, path: str):
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    client_ip = forwarded_for.split(",")[0].strip() if forwarded_for else request.client.host
    start_time = time.time()
    ACTIVE_CONNECTIONS.inc()

    try:
        body = await request.body()
        is_wsdl = _is_wsdl_request(request)
        request_type = "wsdl" if is_wsdl else "soap"

        rl_resp = await _call_service(
            f"{RATE_LIMITER_URL}/check", "POST",
            json={"ip": client_ip, "request_type": request_type}
        )
        if rl_resp is None or rl_resp.status_code == 429:
            BLOCKED_TOTAL.labels(reason="rate_limit").inc()
            retry_after = "60"
            if rl_resp:
                try:
                    retry_after = str(rl_resp.json().get("retry_after", 60))
                except Exception:
                    pass
            await _log_event("RATE_LIMIT_EXCEEDED", client_ip,
                             {"request_type": request_type}, "WARNING")
            REQUESTS_TOTAL.labels(method=request.method, path=path, status="429").inc()
            return Response(
                content=json.dumps({"error": "Too Many Requests", "retry_after": int(retry_after)}),
                status_code=429,
                media_type="application/json",
                headers={"Retry-After": retry_after}
            )

        operation = _extract_soap_action(request, body) if not is_wsdl else "__wsdl__"
        log.info(f"[DEBUG] ip={client_ip} op='{operation}' type={request_type} "
                 f"SOAPAction='{request.headers.get('SOAPAction','—')}'")
        ad_resp = await _call_service(
            f"{ANOMALY_DETECTOR_URL}/analyze", "POST",
            json={"ip": client_ip, "path": path, "operation": operation,
                  "body": body.decode(errors="replace"), "request_type": request_type}
        )
        if ad_resp and ad_resp.status_code == 200:
            ad_data = ad_resp.json()
            if ad_data.get("anomaly"):
                BLOCKED_TOTAL.labels(reason="anomaly").inc()
                await _log_event("ANOMALY_DETECTED", client_ip,
                                 {"score": ad_data.get("score"), "operation": operation,
                                  "features": ad_data.get("features")}, "CRITICAL")
                REQUESTS_TOTAL.labels(method=request.method, path=path, status="403").inc()
                return Response(
                    content=json.dumps({"error": "Forbidden", "reason": "Anomalous behavior detected"}),
                    status_code=403,
                    media_type="application/json"
                )

        if is_wsdl:
            WSDL_REQUESTS_TOTAL.inc()
            wsdl_resp = await _call_service(f"{OBFUSCATION_URL}/wsdl", "GET")
            if not wsdl_resp or wsdl_resp.status_code != 200:
                return Response(content="Service Unavailable", status_code=503)
            await _log_event("WSDL_REQUEST", client_ip, {}, "INFO")
            REQUESTS_TOTAL.labels(method="GET", path="?wsdl", status="200").inc()
            return Response(content=wsdl_resp.content, media_type="text/xml; charset=utf-8")

        else:
            log.info(f"SOAP запрос от {client_ip}: операция='{operation}', path='{path}'")
            deobf_resp = await _call_service(
                f"{OBFUSCATION_URL}/deobfuscate", "POST",
                json={"pseudonym": operation}
            )
            real_op = operation
            is_unknown = True
            if deobf_resp and deobf_resp.status_code == 200:
                deobf_data = deobf_resp.json()
                log.info(f"[DEBUG] deobfuscate: pseudonym='{operation}' → {deobf_data}")
                if deobf_data.get("valid"):
                    real_op = deobf_data["real_name"]
                    is_unknown = False
                else:
                    BLOCKED_TOTAL.labels(reason="unknown_operation").inc()
                    await _log_event("UNKNOWN_OPERATION", client_ip,
                                     {"operation": operation}, "WARNING")
                    return Response(
                        content=json.dumps({"error": "Forbidden", "reason": "Unknown operation"}),
                        status_code=403,
                        media_type="application/json"
                    )

            SOAP_REQUESTS_TOTAL.labels(operation=real_op).inc()

            import re as _re
            real_body = body
            if operation != real_op:
                real_body = _re.sub(
                    rf'(</?){_re.escape(operation)}(\b[^>]*)>',
                    rf'\g<1>{real_op}\g<2>>',
                    body.decode(errors="replace")
                ).encode()
                log.info(f"[REWRITE] {operation} → {real_op}")

            forward_headers = {
                "Content-Type": request.headers.get("Content-Type", "text/xml"),
                "SOAPAction": f'"{real_op}"',
            }
            svc_resp = await _call_service(
                f"{PROTECTED_URL}/{path}", "POST",
                content=real_body, headers=forward_headers
            )
            if not svc_resp:
                return Response(content="Bad Gateway", status_code=502)

            await _log_event("SOAP_REQUEST", client_ip,
                             {"operation": real_op, "status": svc_resp.status_code}, "INFO")
            REQUESTS_TOTAL.labels(method="POST", path=path, status=str(svc_resp.status_code)).inc()
            return Response(
                content=svc_resp.content,
                status_code=svc_resp.status_code,
                media_type=svc_resp.headers.get("content-type", "text/xml")
            )

    except Exception as e:
        log.error(f"Необработанное исключение: {e}", exc_info=True)
        REQUESTS_TOTAL.labels(method=request.method, path=path, status="500").inc()
        return JSONResponse({"error": "Internal Server Error"}, status_code=500)

    finally:
        ACTIVE_CONNECTIONS.dec()
        latency = time.time() - start_time
        REQUEST_LATENCY.labels(path=path).observe(latency)
        log.info(f"{client_ip} {request.method} /{path} — {latency*1000:.1f}ms")
