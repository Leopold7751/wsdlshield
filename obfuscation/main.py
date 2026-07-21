"""
WSDL Shield — WSDL Obfuscation Service
Динамическая обфускация WSDL: заменяет имена операций на HMAC-псевдонимы.
Маппинг хранится в Redis и ротируется каждые 24 часа.
"""
import os
import time
import hmac
import hashlib
import json
import logging
import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy

import redis.asyncio as aioredis
from lxml import etree
from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("obfuscation")

REDIS_URL      = os.getenv("REDIS_URL",       "redis://redis:6379")
WSDL_PATH      = os.getenv("WSDL_PATH",       "/config/service.wsdl")
SECRET_KEY     = os.getenv("OBFUSCATION_KEY", "super-secret-key-change-in-prod-32chars!")
ROTATION_HOURS = int(os.getenv("ROTATION_HOURS", "24"))

WSDL_NAMESPACES = {
    "wsdl": "http://schemas.xmlsoap.org/wsdl/",
    "soap": "http://schemas.xmlsoap.org/wsdl/soap/",
    "soap12": "http://schemas.xmlsoap.org/wsdl/soap12/",
}

WSDL_SERVED      = Counter("obfuscation_wsdl_served_total", "Число отданных обфусцированных WSDL")
DEOBF_REQUESTS   = Counter("obfuscation_deobf_requests_total", "Запросы деобфускации", ["result"])
MAPPING_AGE      = Gauge("wsdl_mapping_age_seconds", "Возраст маппинга обфускации (сек)")
MAPPING_OPS      = Gauge("wsdl_mapping_operations_count", "Число операций в текущем маппинге")
UNKNOWN_OP_RATIO = Gauge("unknown_operation_ratio", "Доля неизвестных операций за последние 5 мин")
UNKNOWN_OPS_WINDOW = Counter("unknown_operations_window_total", "Неизвестные операции")
TOTAL_OPS_WINDOW   = Counter("operations_window_total", "Все запросы операций")
ROTATION_COUNTER   = Counter("wsdl_mapping_rotations_total", "Количество ротаций маппинга")

redis_client: aioredis.Redis = None
_cached_wsdl: bytes = None
_mapping_created_at: float = 0


def _pseudonym(operation_name: str, rotation_ts: int) -> str:
    """
    Генерирует детерминированный псевдоним для имени операции.
    Зависит от секретного ключа И метки времени ротации → при смене ротации псевдонимы меняются.
    """
    msg = f"{operation_name}:{rotation_ts}".encode()
    return hmac.new(SECRET_KEY.encode(), msg, hashlib.sha256).hexdigest()[:24]


def _parse_operations(wsdl_path: str) -> list[str]:
    """Извлекает список имён операций из WSDL-файла."""
    tree = etree.parse(wsdl_path)
    root = tree.getroot()
    ops = set()
    for ns in ["http://schemas.xmlsoap.org/wsdl/"]:
        for op in root.iter(f"{{{ns}}}operation"):
            name = op.get("name")
            if name:
                ops.add(name)
    return list(ops)


def _build_obfuscated_wsdl(wsdl_path: str, mapping: dict) -> bytes:
    """
    Создаёт копию WSDL с заменёнными именами операций.
    Обфусцируются: операции, сообщения, portType, binding, service.
    mapping: { псевдоним: реальное_имя }
    reverse: { реальное_имя: псевдоним }
    """
    reverse = {v: k for k, v in mapping.items()}
    tree = etree.parse(wsdl_path)
    root = tree.getroot()

    wsdl_ns = "http://schemas.xmlsoap.org/wsdl/"

    for op in root.iter(f"{{{wsdl_ns}}}operation"):
        name = op.get("name")
        if name and name in reverse:
            op.set("name", reverse[name])

    for msg in root.iter(f"{{{wsdl_ns}}}message"):
        name = msg.get("name")
        if name:
            for real, pseudo in reverse.items():
                if real in name:
                    msg.set("name", name.replace(real, pseudo))

    for part in root.iter(f"{{{wsdl_ns}}}part"):
        msg_ref = part.get("message", "")
        for real, pseudo in reverse.items():
            if real in msg_ref:
                part.set("message", msg_ref.replace(real, pseudo))

    for tag in ["input", "output", "fault"]:
        for el in root.iter(f"{{{wsdl_ns}}}{tag}"):
            msg_ref = el.get("message", "")
            for real, pseudo in reverse.items():
                if real in msg_ref:
                    el.set("message", msg_ref.replace(real, pseudo))

    for svc in root.iter(f"{{{wsdl_ns}}}service"):
        svc.set("name", "Service")
    for pt in root.iter(f"{{{wsdl_ns}}}portType"):
        pt.set("name", "PortType")
    for b in root.iter(f"{{{wsdl_ns}}}binding"):
        b_name = b.get("name", "")
        if b_name:
            b.set("name", "Binding")
        b_type = b.get("type", "")
        if b_type:
            b.set("type", "tns:PortType")

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")


async def _build_and_cache_mapping():
    global _cached_wsdl, _mapping_created_at

    rotation_ts = int(time.time())
    operations = _parse_operations(WSDL_PATH)

    mapping = {_pseudonym(op, rotation_ts): op for op in operations}
    mapping_json = json.dumps({"mapping": mapping, "created_at": rotation_ts})

    await redis_client.set("wsdl:mapping", mapping_json, ex=ROTATION_HOURS * 3600 + 600)

    _cached_wsdl = _build_obfuscated_wsdl(WSDL_PATH, mapping)
    _mapping_created_at = rotation_ts

    MAPPING_OPS.set(len(operations))
    ROTATION_COUNTER.inc()
    log.info(f"✅ Маппинг обновлён. Операций: {len(operations)}. "
             f"Псевдонимы: {list(mapping.keys())}")
    return mapping


async def _get_mapping() -> dict:
    raw = await redis_client.get("wsdl:mapping")
    if not raw:
        return await _build_and_cache_mapping()
    data = json.loads(raw)
    return data["mapping"]


async def _rotation_task():
    """Фоновая задача: ротация маппинга каждые ROTATION_HOURS часов."""
    while True:
        await asyncio.sleep(ROTATION_HOURS * 3600)
        log.info("♻️  Плановая ротация маппинга обфускации...")
        await _build_and_cache_mapping()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
    log.info(f"✅ Obfuscation Service запущен. WSDL: {WSDL_PATH}")
    await _build_and_cache_mapping()
    asyncio.create_task(_rotation_task())
    yield
    await redis_client.aclose()


app = FastAPI(title="WSDL Shield — Obfuscation Service", lifespan=lifespan)


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    mapping = await _get_mapping()
    return {"status": "ok", "operations": len(mapping), "mapping_age_s": int(time.time() - _mapping_created_at)}


@app.get("/wsdl")
async def get_obfuscated_wsdl():
    """Возвращает обфусцированный WSDL клиенту."""
    global _cached_wsdl
    if not _cached_wsdl:
        await _build_and_cache_mapping()
    WSDL_SERVED.inc()
    age = int(time.time() - _mapping_created_at)
    MAPPING_AGE.set(age)
    return Response(
        content=_cached_wsdl,
        media_type="text/xml; charset=utf-8",
        headers={"X-WSDL-Age": str(age), "Cache-Control": "no-store"}
    )


class DeobfuscateRequest(BaseModel):
    pseudonym: str


@app.post("/deobfuscate")
async def deobfuscate(req: DeobfuscateRequest):
    """
    Принимает псевдоним операции, возвращает реальное имя.
    Используется Gateway перед проксированием SOAP-запроса.
    """
    mapping = await _get_mapping()
    real_name = mapping.get(req.pseudonym)
    TOTAL_OPS_WINDOW.inc()

    if real_name:
        DEOBF_REQUESTS.labels(result="valid").inc()
        return {"valid": True, "real_name": real_name, "pseudonym": req.pseudonym}
    else:
        DEOBF_REQUESTS.labels(result="invalid").inc()
        UNKNOWN_OPS_WINDOW.inc()
        log.warning(f"⚠️  Неизвестный псевдоним операции: '{req.pseudonym}'")
        return {"valid": False, "real_name": None, "pseudonym": req.pseudonym}


@app.get("/mapping")
async def get_current_mapping():
    """Служебный: текущий маппинг (только для разработки, в проде отключить!)."""
    mapping = await _get_mapping()
    return {
        "mapping": mapping,
        "count": len(mapping),
        "mapping_age_s": int(time.time() - _mapping_created_at),
        "rotation_hours": ROTATION_HOURS,
    }


@app.post("/rotate")
async def force_rotate():
    """Принудительная ротация маппинга (для администратора)."""
    mapping = await _build_and_cache_mapping()
    return {"rotated": True, "operations": len(mapping)}
