"""Customer app: create, sign and encrypt a payment (proposal diagram steps 1-3)."""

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


def sign(txn: dict, algs: list[str] | None = None) -> dict:
    """Sign a transaction with every algorithm in the policy (step 2: sign twice).

    Raises PolicyError if the policy file is missing or invalid.
    """
    algs = load_policy() if algs is None else algs
    data = signed_bytes(algs, txn)
    sigs = {alg: REGISTRY[alg].sign(load_private_key(txn["from"], alg), data) for alg in algs}
    return {"txn": txn, "algs": algs, "sigs": sigs}


def create_payment(to_account: str, amount: str, from_account: str = CUSTOMER) -> dict:
    """Step 1 and 2: a new transaction with a one-time nonce, signed under the current policy."""
    return sign(new_transaction(from_account, to_account, amount))


def seal_message(message: dict) -> bytes:
    """Step 3: encrypt the signed message to the bank. Returns the envelope bytes."""
    x_pub, kem_pub = channel.load_bank_public_keys()
    return channel.seal(encode_message(message["txn"], message["algs"], message["sigs"]), x_pub, kem_pub)


def pay(to_account: str, amount: str) -> tuple[dict, bytes]:
    """Create, sign and encrypt a payment from ACC-111. Returns (signed message, envelope)."""
    message = create_payment(to_account, amount)
    return message, seal_message(message)
