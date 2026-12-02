"""Gateway factory. One place to swap or add a PSP."""

from __future__ import annotations

from .base import Gateway, PaymentRequest, PaymentVerify
from .zarinpal import ZarinPalGateway

__all__ = ["Gateway", "PaymentRequest", "PaymentVerify", "ZarinPalGateway", "build"]


def build(cfg) -> Gateway:
    return ZarinPalGateway(cfg.zarinpal_merchant, sandbox=cfg.zarinpal_sandbox)
