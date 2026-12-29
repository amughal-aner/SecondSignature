"""The 'Live cryptography' panel: real bytes from one message, so viewers can see it is not a mock-up.

For display only. It re-checks each signature against the bank's registered key and
reports what it finds; it never writes to the ledger, nonce or rejection tables, and
it never decides whether a payment is accepted (that is gateway.py).
"""

import base64
import binascii
import json

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as _openssl
from cryptography.hazmat.primitives import hashes

from app import store
from app.algorithms import CONVENTIONAL, REGISTRY
from app.messages import signed_bytes

HEAD_BYTES, TAIL_BYTES, EXCERPT_CHARS = 16, 8, 32


def _sha256_hex(data: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize().hex()


def _decoded_length(value) -> int | None:
    try:
        return len(base64.b64decode(value, validate=True))
    except (binascii.Error, TypeError, ValueError):
        return None


def _signature(alg: str, sig: bytes, account: str, data: bytes) -> dict:
    key = store.get_public_key(account, alg)
    return {
        "alg": alg,
        "kind": REGISTRY[alg].kind if alg in REGISTRY else "unknown",
        "bytes": len(sig),
        "head": sig[:HEAD_BYTES].hex(),
        "tail": sig[-TAIL_BYTES:].hex(),
        "public_key_bytes": len(key) if key else None,
        "public_key_sha256": _sha256_hex(key) if key else None,
        "verifies": bool(key) and alg in REGISTRY and REGISTRY[alg].verify(key, data, sig),
    }


def _envelope(envelope: bytes, txn: dict) -> dict:
    try:
        fields = json.loads(envelope)
    except ValueError:
        fields = {}
    if not isinstance(fields, dict):
        fields = {}
    view = {"bytes": len(envelope)}
    for name in ("kem_ct", "eph_pub", "iv", "body"):
        value = fields.get(name)
        view[name] = value[:EXCERPT_CHARS] if isinstance(value, str) else None
        view[f"{name}_bytes"] = _decoded_length(value) if isinstance(value, str) else None
    # Can the payment details be read straight out of the bytes that travel to the bank?
    secrets = [txn.get(k) for k in ("amount", "to", "from", "nonce") if isinstance(txn.get(k), str)]
    view["plaintext_visible"] = any(s.encode() in envelope for s in secrets)
    return view


def describe(message: dict, envelope: bytes) -> dict:
    """Real values from one signed message and its envelope, conventional signature first."""
    txn, algs = message["txn"], message["algs"]
    data = signed_bytes(algs, txn)
    order = sorted(message["sigs"], key=lambda a: (REGISTRY[a].kind != CONVENTIONAL) if a in REGISTRY else True)
    return {
        "library": {"cryptography": cryptography.__version__, "openssl": _openssl.openssl_version_text()},
        "signed_text": data.decode(),
        "signed_sha256": _sha256_hex(data),
        "signatures": [_signature(alg, message["sigs"][alg], txn["from"], data) for alg in order],
        "envelope": _envelope(envelope, txn),
    }
