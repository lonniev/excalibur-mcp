"""Parse the millisatoshi amount from a BOLT-11 invoice's human-readable part.

Zap receipts (NIP-57 kind 9735) carry the paid invoice in a ``bolt11`` tag.
Harvest only needs the amount, not a full invoice decode: the HRP is
``ln`` + currency + optional amount + optional multiplier, then the ``1``
separator. Amountless invoices return ``None``.
"""

from __future__ import annotations

import re

# Longest currency prefixes first so ``bcrt`` wins over ``bc``.
_HRP_RE = re.compile(
    r"^ln(bcrt|tbs|bc|tb)(?:(\d+)([munp])?)?$",
    re.IGNORECASE,
)

# Multiplier → millisatoshis per unit of the amount field.
# 1 BTC = 100_000_000 sats = 100_000_000_000 msat.
_MSAT_PER_UNIT: dict[str, int] = {
    "": 100_000_000_000,  # whole bitcoin
    "m": 100_000_000,     # milli
    "u": 100_000,         # micro
    "n": 100,             # nano
    "p": 0,               # pico: 0.1 msat; only multiples of 10 are valid
}


def bolt11_amount_msat(invoice: str | None) -> int | None:
    """Millisatoshis encoded in ``invoice``, or ``None`` if unknown/amountless."""
    if not invoice or not isinstance(invoice, str):
        return None
    raw = invoice.strip()
    if not raw:
        return None
    sep = raw.rfind("1")
    if sep < 3:
        return None
    hrp = raw[:sep]
    m = _HRP_RE.match(hrp)
    if not m:
        return None
    digits, mult = m.group(2), (m.group(3) or "").lower()
    if digits is None:
        return None
    if digits.startswith("0") and digits != "0":
        return None
    try:
        amount = int(digits)
    except ValueError:
        return None
    if amount < 0:
        return None
    if mult == "p":
        # picoBTC = 0.1 msat; BOLT-11 requires the digit string × 10 to be whole msat
        # i.e. the amount in pico must be a multiple of 10.
        if amount % 10 != 0:
            return None
        return amount // 10
    factor = _MSAT_PER_UNIT.get(mult)
    if factor is None:
        return None
    return amount * factor


def bolt11_amount_sats(invoice: str | None) -> int | None:
    """Whole satoshis encoded in ``invoice``, or ``None`` if unknown/amountless.

    Sub-satoshi remainders are truncated toward zero so a harvest never invents
    a fraction of a sat.
    """
    msat = bolt11_amount_msat(invoice)
    if msat is None:
        return None
    return msat // 1000
