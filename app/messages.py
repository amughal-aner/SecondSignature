"""Transaction model, signed bytes and the signed message (overview.md section 7)."""

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime

DOMAIN = "qsb-txn-v1"
TXN_FIELDS = ("id", "from", "to", "amount", "currency", "created_at", "nonce")

_AMOUNT = re.compile(r"(0|[1-9][0-9]*)\.[0-9]{2}")
_NONCE = re.compile(r"[0-9a-f]{32}")


class MessageError(ValueError):
    """The signed message or transaction is malformed. The gateway rejects it as MALFORMED."""


def validate_amount(amount) -> str:
    """Amounts are strings with exactly two decimals, never floats."""
    if not isinstance(amount, str) or not _AMOUNT.fullmatch(amount):
        raise MessageError(f"amount must be a string like '50000.00', got {amount!r}")
    return amount


def new_transaction(from_account: str, to_account: str, amount: str, currency: str = "INR") -> dict:
    """A fresh transaction with a random ID and a one-time nonce from os.urandom(16)."""
    txn = {
        "id": "TXN-" + os.urandom(4).hex(),
        "from": from_account,
        "to": to_account,
        "amount": amount,
        "currency": currency,
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "nonce": os.urandom(16).hex(),
    }
    return validate_transaction(txn)


def validate_transaction(txn) -> dict:
    if not isinstance(txn, dict) or set(txn) != set(TXN_FIELDS):
        raise MessageError(f"transaction must have exactly the fields {TXN_FIELDS}")
    for field in TXN_FIELDS:
        if not isinstance(txn[field], str) or not txn[field]:
            raise MessageError(f"transaction field {field!r} must be a non-empty string")
    validate_amount(txn["amount"])
    if not _NONCE.fullmatch(txn["nonce"]):
        raise MessageError("nonce must be 32 lowercase hex characters")
    return txn


def signed_bytes(algs: list[str], txn: dict) -> bytes:
    """Exactly the bytes every algorithm signs. The algs list is covered by the signatures."""
    return json.dumps(
        {"domain": DOMAIN, "algs": algs, "txn": txn}, sort_keys=True, separators=(",", ":")
    ).encode()


@dataclass(frozen=True)
class SignedMessage:
    txn: dict
    algs: list[str]
    sigs: dict[str, bytes]


def encode_message(txn: dict, algs: list[str], sigs: dict[str, bytes]) -> bytes:
    """The signed message as canonical JSON bytes, signatures in base64."""
    return json.dumps(
        {"txn": txn, "algs": algs, "sigs": {a: base64.b64encode(s).decode() for a, s in sigs.items()}},
        sort_keys=True, separators=(",", ":"),
    ).encode()


def parse_message(raw: bytes) -> SignedMessage:
    """Parse decrypted bytes into a SignedMessage, or raise MessageError.

    Unknown top-level fields (such as a public key an attacker attaches) are
    ignored: keys come only from the public_keys table.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise MessageError("message is not valid UTF-8 JSON") from e
    if not isinstance(data, dict):
        raise MessageError("message must be a JSON object")
    txn = validate_transaction(data.get("txn"))
    algs = data.get("algs")
    if not isinstance(algs, list) or not all(isinstance(a, str) for a in algs):
        raise MessageError("algs must be a list of strings")
    raw_sigs = data.get("sigs")
    if not isinstance(raw_sigs, dict):
        raise MessageError("sigs must be an object")
    sigs = {}
    for alg, value in raw_sigs.items():
        if not isinstance(value, str):
            raise MessageError(f"signature {alg!r} must be a base64 string")
        try:
            sigs[alg] = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as e:
            raise MessageError(f"signature {alg!r} is not valid base64") from e
    return SignedMessage(txn=txn, algs=algs, sigs=sigs)
