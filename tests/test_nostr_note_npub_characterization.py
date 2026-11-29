"""What a scribed note does with every shape of author npub, pinned as it is.

``nostr_note`` turns the author npub into the hex for the note's ``p`` tag with
pynostr's plain ``PublicKey.from_npub``. That decode checks the checksum and
nothing else: it ignores the bech32 prefix and the payload length. These tests
record that exactly — the ``p`` tag ``build_note_event`` writes, and the error
``publish_note`` returns — so moving the decode onto the wheel's
``tollbooth.npub`` provably changes nothing a patron sees.

Two of the pinned results are questionable and are kept on purpose, not
endorsed: a valid nsec decodes to its SECRET key's hex and lands in the public
``p`` tag, and a note id is tagged as if it were a pubkey. Today the author is
always the session's proven npub, so neither can arrive through the tools.
"""

from __future__ import annotations

import pytest
from pynostr.bech32 import Encoding, bech32_encode, convertbits  # type: ignore[import-untyped]

from excalibur_mcp.nostr_note import build_note_event, publish_note

SECRET_HEX = "07" * 32
HEX = "989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f"
NPUB = "npub1nzwqkakt2cuhrlwfhme3asrvx4s0xfyadm57tkpu2a39t9hqtahs7fsn89"
NSEC = "nsec1qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qursl6edet"


def _bech32(hrp: str, payload: bytes) -> str:
    return bech32_encode(hrp, convertbits(payload, 8, 5), Encoding.BECH32)


NOTE = _bech32("note", bytes([0x22] * 32))
NPUB_33_BYTES = _bech32("npub", bytes([0x33] * 33))
BAD_CHECKSUM = NPUB[:-1] + "q"

UNREADABLE = "'NoneType' object is not iterable"

# input -> the p-tag hex, or None where pynostr cannot decode it at all.
CASES: dict[str, tuple[str | None, str | None]] = {
    "valid": (NPUB, HEX),
    "uppercase": (NPUB.upper(), HEX),
    "nsec": (NSEC, SECRET_HEX),
    "note": (NOTE, "22" * 32),
    "npub_33_bytes": (NPUB_33_BYTES, "33" * 33),
    "hex": (HEX, None),
    "leading_space": (" " + NPUB, None),
    "trailing_whitespace": (NPUB + "\n", None),
    "bad_checksum": (BAD_CHECKSUM, None),
    "truncated": ("npub1abc123", None),
    "empty": ("", None),
    "none": (None, None),
}


def test_the_fixed_inputs_are_what_they_claim() -> None:
    from pynostr.key import PrivateKey  # type: ignore[import-untyped]

    secret = PrivateKey(bytes.fromhex(SECRET_HEX))
    # NSEC is NPUB's own secret key: the nsec case tags the secret, not HEX.
    assert secret.bech32() == NSEC
    assert secret.public_key.bech32() == NPUB
    assert secret.public_key.hex() == HEX


@pytest.mark.parametrize("name", list(CASES))
def test_build_note_event_p_tags_what_pynostr_decodes(name: str) -> None:
    author, tagged = CASES[name]
    if tagged is None:
        with pytest.raises(TypeError) as raised:
            build_note_event("gm", author)  # type: ignore[arg-type]
        assert type(raised.value) is TypeError
        assert str(raised.value) == UNREADABLE
        return
    signed, _ = build_note_event("gm", author)  # type: ignore[arg-type]
    assert [t for t in signed["tags"] if t[0] == "p"] == [["p", tagged]]


@pytest.mark.parametrize("name", [n for n, (_, tagged) in CASES.items() if tagged is None])
def test_publish_note_reports_an_unreadable_author_before_any_relay(name: str, monkeypatch) -> None:
    import tollbooth.nostr_profile

    def no_relays(*_a, **_k):
        raise AssertionError("an unreadable author must never reach a relay")

    monkeypatch.setattr(tollbooth.nostr_profile, "publish_event", no_relays)
    author, _ = CASES[name]
    assert publish_note("gm", author, relays=["wss://relay.test.invalid"]) == {  # type: ignore[arg-type]
        "success": False,
        "error": f"Invalid author npub: {author!r} ({UNREADABLE})",
    }
