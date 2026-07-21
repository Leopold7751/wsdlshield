"""
WSDL Shield — Автоматизированные тесты
Запуск: pytest tests/ -v
Требует запущенного стека: docker compose up -d
"""
import time
import json
import pytest
import httpx

GATEWAY_URL = "http://localhost:8443"
RATE_LIMITER_URL = "http://localhost:8001"
OBFUSCATION_URL  = "http://localhost:8002"

@pytest.fixture(scope="session")
def client():
    return httpx.Client(base_url=GATEWAY_URL, timeout=10.0)


@pytest.fixture(scope="session")
def obf_client():
    return httpx.Client(base_url=OBFUSCATION_URL, timeout=10.0)


@pytest.fixture(autouse=True)
def reset_rate_limit(client):
    """Сбрасываем счётчики перед каждым тестом."""
    try:
        httpx.delete(f"{RATE_LIMITER_URL}/reset/127.0.0.1", timeout=3)
        httpx.delete(f"{RATE_LIMITER_URL}/reset/testclient", timeout=3)
    except Exception:
        pass
    time.sleep(0.5)


class TestWSDLObfuscation:

    def test_wsdl_endpoint_returns_xml(self, client):
        """GET ?wsdl должен вернуть XML-документ."""
        resp = client.get("/?wsdl")
        assert resp.status_code == 200
        assert "text/xml" in resp.headers.get("content-type", "")

    def test_wsdl_does_not_contain_real_operations(self, client):
        """Обфусцированный WSDL НЕ должен содержать реальных имён операций."""
        resp = client.get("/?wsdl")
        assert resp.status_code == 200
        wsdl_content = resp.text

        real_operations = ["processPayment", "getAccountBalance", "authenticate"]
        for op in real_operations:
            assert op not in wsdl_content, \
                f"Реальная операция '{op}' найдена в обфусцированном WSDL!"

    def test_wsdl_contains_pseudonyms(self, client):
        """Обфусцированный WSDL должен содержать псевдонимы (длинные hex-строки)."""
        import re
        resp = client.get("/?wsdl")
        assert resp.status_code == 200
        pseudonyms = re.findall(r'name="([0-9a-f]{24})"', resp.text)
        assert len(pseudonyms) >= 3, \
            f"Найдено псевдонимов: {len(pseudonyms)}, ожидалось >= 3"

    def test_obfuscation_service_health(self):
        """Obfuscation Service должен быть доступен."""
        resp = httpx.get(f"{OBFUSCATION_URL}/health", timeout=5)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["operations"] >= 3

    def test_deobfuscation_valid_pseudonym(self, client):
        """Деобфускация корректного псевдонима должна вернуть реальное имя."""
        import re
        wsdl_resp = client.get("/?wsdl")
        pseudonyms = re.findall(r'name="([0-9a-f]{24})"', wsdl_resp.text)
        assert pseudonyms, "Не найдено псевдонимов в WSDL"

        resp = httpx.post(f"{OBFUSCATION_URL}/deobfuscate",
                          json={"pseudonym": pseudonyms[0]}, timeout=5)
        assert resp.status_code == 200
        data = resp.json()
        assert data["valid"] is True
        assert data["real_name"] in ["processPayment", "getAccountBalance", "authenticate"]

    def test_deobfuscation_invalid_pseudonym(self):
        """Деобфускация несуществующего псевдонима должна вернуть valid=False."""
        resp = httpx.post(f"{OBFUSCATION_URL}/deobfuscate",
                          json={"pseudonym": "deadbeefdeadbeefdeadbeef"}, timeout=5)
        assert resp.status_code == 200
        data = resp.json()
        assert data["valid"] is False
        assert data["real_name"] is None


class TestRateLimiter:

    def test_first_wsdl_requests_allowed(self, client):
        """Первые 5 запросов к WSDL должны проходить (лимит = 5/60с)."""
        for i in range(5):
            resp = client.get("/?wsdl")
            assert resp.status_code == 200, \
                f"Запрос #{i+1} заблокирован, ожидался 200"
            time.sleep(0.1)

    def test_wsdl_request_blocked_after_limit(self, client):
        """После превышения лимита должен возвращаться HTTP 429."""
        for _ in range(5):
            client.get("/?wsdl")
            time.sleep(0.05)

        resp = client.get("/?wsdl")
        assert resp.status_code == 429, \
            f"Ожидался 429, получен {resp.status_code}"
        assert "Retry-After" in resp.headers

    def test_rate_limit_returns_retry_after(self, client):
        """HTTP 429 должен содержать заголовок Retry-After."""
        for _ in range(6):
            resp = client.get("/?wsdl")
            time.sleep(0.05)

        assert resp.status_code == 429
        retry_after = resp.headers.get("Retry-After")
        assert retry_after is not None
        assert int(retry_after) > 0


class TestUnknownOperationBlocking:

    SOAP_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <{operation} xmlns="http://bank.example.com/payment">
      <accountId>12345</accountId>
    </{operation}>
  </soap:Body>
</soap:Envelope>"""

    def test_real_operation_name_blocked(self, client):
        """SOAP-запрос с реальным именем операции должен быть заблокирован (403)."""
        soap_body = self.SOAP_TEMPLATE.format(operation="getAccountBalance")
        resp = client.post(
            "/payment",
            content=soap_body.encode(),
            headers={"Content-Type": "text/xml",
                     "SOAPAction": '"getAccountBalance"'}
        )
        assert resp.status_code == 403, \
            f"Запрос с реальным именем операции не заблокирован! Код: {resp.status_code}"

    def test_pseudonym_operation_allowed(self, client):
        """SOAP-запрос с псевдонимом операции должен проходить (200 или 502 от mock)."""
        import re
        wsdl_resp = client.get("/?wsdl")
        pseudonyms = re.findall(r'name="([0-9a-f]{24})"', wsdl_resp.text)
        assert pseudonyms

        time.sleep(0.5)
        soap_body = self.SOAP_TEMPLATE.format(operation=pseudonyms[0])
        resp = client.post(
            "/payment",
            content=soap_body.encode(),
            headers={"Content-Type": "text/xml",
                     "SOAPAction": f'"{pseudonyms[0]}"'}
        )
        assert resp.status_code in (200, 502), \
            f"Неожиданный статус: {resp.status_code}"


class TestHealthChecks:

    def test_gateway_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_all_services_healthy(self):
        services = {
            "rate-limiter":     "http://localhost:8001/health",
            "obfuscation":      "http://localhost:8002/health",
            "anomaly-detector": "http://localhost:8003/health",
            "audit-logger":     "http://localhost:8004/health",
        }
        for name, url in services.items():
            try:
                resp = httpx.get(url, timeout=5)
                assert resp.status_code == 200, f"{name} вернул {resp.status_code}"
            except httpx.ConnectError:
                pytest.skip(f"{name} недоступен (порт не проброшен)")


class TestMetrics:

    def test_gateway_exposes_metrics(self, client):
        """Gateway должен отдавать метрики Prometheus."""
        resp = client.get("/metrics")
        assert resp.status_code == 200
        assert "wsdl_requests_total" in resp.text
        assert "gateway_blocked_requests_total" in resp.text
        assert "gateway_request_duration_seconds" in resp.text

    def test_wsdl_requests_counter_increments(self, client):
        """После WSDL-запроса счётчик должен увеличиться."""
        metrics_before = client.get("/metrics").text
        client.get("/?wsdl")
        time.sleep(0.3)
        metrics_after = client.get("/metrics").text

        def extract_counter(text, metric_name):
            import re
            m = re.search(rf'^{metric_name}\s+([\d.e+]+)', text, re.MULTILINE)
            return float(m.group(1)) if m else 0

        before = extract_counter(metrics_before, "wsdl_requests_total")
        after  = extract_counter(metrics_after,  "wsdl_requests_total")
        assert after > before, \
            f"Счётчик wsdl_requests_total не увеличился: {before} → {after}"
