"""
Имитация защищаемого SOAP-сервиса (заглушка для демонстрации паттерна).
В реальном проекте это ваш существующий веб-сервис.
"""
import time
import uuid
from fastapi import FastAPI, Request, Response

app = FastAPI(title="Protected SOAP Service (Mock)")


SOAP_RESPONSE_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    {body}
  </soap:Body>
</soap:Envelope>"""


@app.get("/health")
async def health():
    return {"status": "ok", "service": "protected-service-mock"}


@app.post("/{path:path}")
async def handle_soap(request: Request, path: str):
    body_bytes = await request.body()
    body_str = body_bytes.decode(errors="replace").lower()

    soap_action = request.headers.get("soapaction", "").lower().strip('"').split("/")[-1]

    op = ""
    if soap_action:
        op = soap_action
    if "processpayment" in op or "processpayment" in body_str:
        body = f"""
        <ns:processPaymentResponse xmlns:ns="http://bank.example.com/payment">
          <transactionId>{uuid.uuid4()}</transactionId>
          <status>SUCCESS</status>
        </ns:processPaymentResponse>"""
    elif "getaccountbalance" in op or "getaccountbalance" in body_str:
        body = """
        <ns:getAccountBalanceResponse xmlns:ns="http://bank.example.com/payment">
          <balance>12500.00</balance>
          <currency>RUB</currency>
        </ns:getAccountBalanceResponse>"""
    elif "authenticate" in op or "authenticate" in body_str:
        body = f"""
        <ns:authenticateResponse xmlns:ns="http://bank.example.com/payment">
          <token>{uuid.uuid4()}</token>
          <expiresIn>3600</expiresIn>
        </ns:authenticateResponse>"""
    else:
        body = f"""
        <ns:genericResponse xmlns:ns="http://bank.example.com/payment">
          <requestId>{uuid.uuid4()}</requestId>
          <status>OK</status>
          <operation>{soap_action or "unknown"}</operation>
        </ns:genericResponse>"""

    return Response(
        content=SOAP_RESPONSE_TEMPLATE.format(body=body),
        media_type="text/xml",
        status_code=200
    )
