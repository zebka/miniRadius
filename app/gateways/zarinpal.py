"""ZarinPal API v4 adapter (production + sandbox).

Docs: https://docs.zarinpal.com/paymentGateway/
  POST /pg/v4/payment/request.json   -> data.code == 100, data.authority
  GET  /pg/StartPay/{authority}       -> user is redirected to the PSP
  POST /pg/v4/payment/verify.json    -> data.code == 100 (paid) or 101 (already verified)

Code 101 must NEVER credit quota again; the payment module treats it as a
duplicate and only reports it to the user.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from .base import PaymentRequest, PaymentVerify

log = logging.getLogger("miniradius.zarinpal")

PROD_BASE = "https://payment.zarinpal.com"
SANDBOX_BASE = "https://sandbox.zarinpal.com"
REQUEST_PATH = "/pg/v4/payment/request.json"
VERIFY_PATH = "/pg/v4/payment/verify.json"
START_PAY = "/pg/StartPay/"


class ZarinPalGateway:
    name = "zarinpal"

    def __init__(self, merchant_id: str, sandbox: bool = True,
                 timeout: int = 15, opener=None) -> None:
        self.merchant_id = merchant_id
        self.sandbox = sandbox
        self.base = SANDBOX_BASE if sandbox else PROD_BASE
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    # ------------------------------------------------------------------ http
    def _post(self, path: str, payload: dict) -> dict:
        if not self.merchant_id:
            return {"errors": {"message": "ZARINPAL_MERCHANT is not configured"}}
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.base + path, data=data,
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "User-Agent": "miniRadius/1.0"})
        try:
            with self._opener(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            log.warning("zarinpal %s failed: %s", path, exc)
            return {"errors": {"message": str(exc)}, "_transport_error": True}

    # --------------------------------------------------------------- public
    def request(self, amount_irr: int, description: str, callback_url: str,
                mobile: str = "") -> PaymentRequest:
        payload: dict[str, Any] = {
            "merchant_id": self.merchant_id,
            "amount": max(1000, int(amount_irr)),
            "callback_url": callback_url,
            "description": description[:250],
        }
        if mobile:
            payload["metadata"] = {"mobile": mobile}
        result = self._post(REQUEST_PATH, payload)
        if result.get("_transport_error"):
            return PaymentRequest(ok=False, code=0,
                                  message=_error_message(result),
                                  raw=result, transport_error=True)
        data = result.get("data") or {}
        code = int(data.get("code") or 0)
        if code == 100 and data.get("authority"):
            authority = str(data["authority"])
            return PaymentRequest(ok=True, authority=authority,
                                  url=f"{self.base}{START_PAY}{authority}",
                                  code=code, message=data.get("message", ""), raw=result)
        message = data.get("message") or _error_message(result)
        return PaymentRequest(ok=False, code=code, message=message, raw=result)

    def verify(self, authority: str, amount_irr: int) -> PaymentVerify:
        payload = {"merchant_id": self.merchant_id,
                   "amount": max(1000, int(amount_irr)),
                   "authority": authority}
        result = self._post(VERIFY_PATH, payload)
        if result.get("_transport_error"):
            return PaymentVerify(ok=False, code=0,
                                 message=_error_message(result),
                                 raw=result, transport_error=True)
        data = result.get("data") or {}
        code = int(data.get("code") or 0)
        if code in (100, 101):
            return PaymentVerify(ok=True, code=code,
                                 ref_id=str(data.get("ref_id") or ""),
                                 card_pan=str(data.get("card_pan") or ""),
                                 message=data.get("message", ""),
                                 already_verified=(code == 101), raw=result)
        return PaymentVerify(ok=False, code=code,
                             message=data.get("message") or _error_message(result),
                             raw=result)


def _error_message(result: dict) -> str:
    errors = result.get("errors")
    if isinstance(errors, dict):
        return str(errors.get("message") or "خطا در ارتباط با درگاه پرداخت")
    if isinstance(errors, list) and errors:
        first = errors[0]
        if isinstance(first, dict):
            return str(first.get("message") or first.get("code") or "خطا در درگاه")
    return "خطا در ارتباط با درگاه پرداخت"
