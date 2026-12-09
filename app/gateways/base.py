"""Payment gateway adapter interface.

The portal only ever talks to this interface.  Adding another PSP means adding
one module and one entry in ``gateways/__init__.py``; nothing in the payment
flow changes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(slots=True)
class PaymentRequest:
    ok: bool
    authority: str = ""
    url: str = ""
    code: int = 0
    message: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    # True when the PSP was never reached (DNS/timeout/network). Callers must
    # not treat this as a PSP refusal: nothing was decided by the gateway.
    transport_error: bool = False


@dataclass(slots=True)
class PaymentVerify:
    ok: bool
    code: int = 0
    ref_id: str = ""
    card_pan: str = ""
    message: str = ""
    already_verified: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    # True when the PSP was never reached. A transport error must never mark
    # a paid transaction failed or discard a payment the PSP may have taken.
    transport_error: bool = False


class Gateway(Protocol):
    name: str

    def request(self, amount_irr: int, description: str, callback_url: str,
                mobile: str = "") -> PaymentRequest: ...

    def verify(self, authority: str, amount_irr: int) -> PaymentVerify: ...
