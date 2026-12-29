"""Customer app: create, sign and encrypt a payment (proposal diagram steps 1-3)."""

import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from app import channel, store
from app.algorithms import REGISTRY, load_policy
from app.messages import encode_message, new_transaction, signed_bytes

CUSTOMER = "ACC-111"


def customer_key_path(account: str, alg: str) -> Path:
    return store.data_dir() / "customer" / account / f"{alg}.pem"


def load_private_key(account: str, alg: str):
    return serialization.load_pem_private_key(customer_key_path(account, alg).read_bytes(), password=None)


def _ms_since(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 3)


def sign(txn: dict, algs: list[str] | None = None, timings: dict | None = None) -> dict:
    """Sign a transaction with every algorithm in the policy (step 2: sign twice).

    If a timings dict is given, the time each signature took is put in timings["sign"][alg]
    (milliseconds, measured now; key loading not included). Raises PolicyError if the
    policy file is missing or invalid.
    """
    algs = load_policy() if algs is None else algs
    data = signed_bytes(algs, txn)
    sigs, sign_ms = {}, {}
    for alg in algs:
        key = load_private_key(txn["from"], alg)
        start = time.perf_counter()
        sigs[alg] = REGISTRY[alg].sign(key, data)
        sign_ms[alg] = _ms_since(start)
    if timings is not None:
        timings["sign"] = sign_ms
    return {"txn": txn, "algs": algs, "sigs": sigs}


def create_payment(to_account: str, amount: str, from_account: str = CUSTOMER,
                   timings: dict | None = None) -> dict:
    """Step 1 and 2: a new transaction with a one-time nonce, signed under the current policy."""
    return sign(new_transaction(from_account, to_account, amount), timings=timings)


def seal_message(message: dict, timings: dict | None = None) -> bytes:
    """Step 3: encrypt the signed message to the bank. Returns the envelope bytes.

    If a timings dict is given, timings["encrypt"] is the encryption time alone, in milliseconds.
    """
    x_pub, kem_pub = channel.load_bank_public_keys()
    raw = encode_message(message["txn"], message["algs"], message["sigs"])
    start = time.perf_counter()
    envelope = channel.seal(raw, x_pub, kem_pub)
    if timings is not None:
        timings["encrypt"] = _ms_since(start)
    return envelope


def pay(to_account: str, amount: str, timings: dict | None = None) -> tuple[dict, bytes]:
    """Create, sign and encrypt a payment from ACC-111. Returns (signed message, envelope).

    If a timings dict is given, it receives "sign" (per algorithm) and "encrypt", in milliseconds.
    """
    message = create_payment(to_account, amount, timings=timings)
    return message, seal_message(message, timings)
