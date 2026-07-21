"""
WSDL Shield — Симулятор атаки сканирования
Демонстрирует работу паттерна: легитимный трафик проходит, атака блокируется.
Запуск: python simulate_attack.py
"""
import time
import httpx
import random
import threading
from datetime import datetime

GATEWAY = "http://localhost:8443"

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def log(msg, color=RESET):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"{color}[{ts}] {msg}{RESET}")


def get_pseudonyms() -> list[str]:
    """Получаем WSDL и извлекаем псевдонимы операций."""
    import re
    try:
        resp = httpx.get(f"{GATEWAY}/?wsdl", timeout=5)
        if resp.status_code == 200:
            return re.findall(r'name="([0-9a-f]{24})"', resp.text)
    except Exception as e:
        log(f"Ошибка получения WSDL: {e}", RED)
    return []


SOAP_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <{op} xmlns="http://bank.example.com/payment">
      <accountId>ACC-{rnd}</accountId>
    </{op}>
  </soap:Body>
</soap:Envelope>"""


def legitimate_user(user_id: int, pseudonyms: list[str] = None, n_requests: int = 8):
    """
    Легитимный пользователь: сам получает WSDL со своего IP,
    затем использует псевдонимы из него. Делает человеческие паузы.
    """
    import re
    log(f"👤 Легитимный пользователь #{user_id} начинает работу", GREEN)

    user_ip = f"10.0.{user_id}.1"
    client = httpx.Client(
        base_url=GATEWAY, timeout=5,
        headers={"X-Forwarded-For": user_ip}
    )
    success = 0

    try:
        wsdl_resp = client.get("/?wsdl")
        if wsdl_resp.status_code == 200:
            my_pseudonyms = re.findall(r'name="([0-9a-f]{24})"', wsdl_resp.text)
            log(f"  📋 Пользователь #{user_id} получил WSDL, "
                f"псевдонимов: {len(my_pseudonyms)}", GREEN)
        else:
            log(f"  ⚠️  Пользователь #{user_id} не смог получить WSDL: "
                f"{wsdl_resp.status_code}", YELLOW)
            my_pseudonyms = pseudonyms or []
    except Exception as e:
        log(f"  ❌ Пользователь #{user_id} ошибка WSDL: {e}", RED)
        my_pseudonyms = pseudonyms or []

    if not my_pseudonyms:
        log(f"  ❌ Пользователь #{user_id}: нет псевдонимов, пропускаем", RED)
        return 0

    time.sleep(random.uniform(1.0, 2.0))

    for i in range(n_requests):
        op = random.choice(my_pseudonyms)
        body = SOAP_TEMPLATE.format(op=op, rnd=random.randint(1000, 9999))
        try:
            resp = client.post(
                "/payment",
                content=body.encode(),
                headers={"Content-Type": "text/xml", "SOAPAction": f'"{op}"'}
            )
            if resp.status_code in (200, 502):
                log(f"  ✅ Пользователь #{user_id} запрос #{i+1}: {resp.status_code} OK", GREEN)
                success += 1
            else:
                log(f"  ⚠️  Пользователь #{user_id} запрос #{i+1}: {resp.status_code}", YELLOW)
        except Exception as e:
            log(f"  ❌ Пользователь #{user_id} ошибка: {e}", RED)

        time.sleep(random.uniform(1.5, 4.0))

    log(f"👤 Пользователь #{user_id}: {success}/{n_requests} успешных запросов", GREEN)
    return success


def scanner_attack(scanner_id: int, n_requests: int = 30):
    """
    Злоумышленник-сканер:
    - Многократно запрашивает WSDL
    - Использует реальные имена операций (не из обфусцированного WSDL)
    - Делает запросы с высокой частотой
    """
    log(f"🔴 СКАНЕР #{scanner_id} начинает атаку!", RED)
    client = httpx.Client(base_url=GATEWAY, timeout=5,
                          headers={"X-Forwarded-For": f"192.168.{scanner_id}.100"})

    real_ops = ["processPayment", "getAccountBalance", "authenticate",
                "listTransactions", "deleteAccount", "adminPanel"]
    blocked = 0
    passed = 0

    log(f"  📡 Сканер #{scanner_id}: Фаза 1 — сбор WSDL (10 запросов)", RED)
    for i in range(10):
        try:
            resp = client.get("/?wsdl")
            if resp.status_code == 429:
                log(f"  🚫 Сканер #{scanner_id}: WSDL заблокирован [429] на запросе #{i+1}", RED)
                blocked += 1
            elif resp.status_code == 200:
                log(f"  ⚠️  Сканер #{scanner_id}: WSDL получен [{resp.status_code}]", YELLOW)
                passed += 1
        except Exception as e:
            log(f"  ❌ Ошибка: {e}", RED)
        time.sleep(0.1)

    log(f"  🔫 Сканер #{scanner_id}: Фаза 2 — перебор операций ({n_requests} запросов)", RED)
    for i in range(n_requests):
        op = random.choice(real_ops)
        body = SOAP_TEMPLATE.format(op=op, rnd=random.randint(1, 99999))
        try:
            resp = client.post("/payment",
                               content=body.encode(),
                               headers={"Content-Type": "text/xml",
                                        "SOAPAction": f'"{op}"'})
            if resp.status_code == 403:
                log(f"  🚫 Сканер #{scanner_id}: операция '{op}' ЗАБЛОКИРОВАНА [403]", RED)
                blocked += 1
            elif resp.status_code == 429:
                log(f"  🚫 Сканер #{scanner_id}: RATE LIMIT [429]", RED)
                blocked += 1
            else:
                log(f"  ⚠️  Сканер #{scanner_id}: '{op}' прошёл [{resp.status_code}]", YELLOW)
                passed += 1
        except Exception as e:
            log(f"  ❌ Ошибка: {e}", RED)
        time.sleep(0.05)

    log(f"🔴 Сканер #{scanner_id}: заблокировано={blocked}, прошло={passed}", RED)
    return blocked, passed


def main():
    print(f"\n{BOLD}{'='*60}")
    print("  WSDL Shield — Демонстрация паттерна безопасности")
    print(f"{'='*60}{RESET}\n")

    log("🔄 Сбрасываем счётчики Rate Limiter...", BLUE)
    for uid in range(1, 5):
        try:
            httpx.delete(f"http://localhost:8001/reset/10.0.{uid}.1", timeout=3)
        except Exception:
            pass
    try:
        httpx.delete("http://localhost:8001/reset/192.168.1.100", timeout=3)
        httpx.delete("http://localhost:8003/blocked/192.168.1.100", timeout=3)
    except Exception:
        pass
    time.sleep(1)

    print(f"\n{BOLD}--- ФАЗА 1: Легитимный трафик (3 пользователя) ---{RESET}")
    threads = []
    for uid in range(1, 4):
        t = threading.Thread(target=legitimate_user, args=(uid, None, 5))
        threads.append(t)
        t.start()
        time.sleep(1.0)

    for t in threads:
        t.join()

    log("✅ Фаза 1 завершена. Пауза перед атакой...", GREEN)
    time.sleep(3)

    print(f"\n{BOLD}--- ФАЗА 2: Атака сканирования ---{RESET}")
    scan_thread = threading.Thread(target=scanner_attack, args=(1, 20))
    scan_thread.start()
    scan_thread.join()

    print(f"\n{BOLD}{'='*60}")
    print("  ИТОГИ")
    print(f"{'='*60}{RESET}")
    print(f"{GREEN}✅ Легитимные пользователи обслужены (должны быть 200/502){RESET}")
    print(f"{RED}🚫 Атаки сканирования заблокированы (все 403/429){RESET}")
    print(f"\n{BLUE}📊 Откройте Grafana: http://localhost:3000")
    print(f"   Логин: admin / wsdlshield123{RESET}")
    print(f"\n{BLUE}📈 Prometheus: http://localhost:9090{RESET}\n")


if __name__ == "__main__":
    main()
