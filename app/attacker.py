"""Attacker simulator: alter, forge, strip and replay (overview.md section 10).

Simulated attack: the attacker is given the customer's conventional (P-384)
private key, the key a quantum computer would recover. The attacker never has
an ML-DSA private key (section 3, rule 7). They may read the last genuine
signed message, as a compromised intermediary would (section 13), and they
reach the bank through the same encrypted channel as any customer.
"""

from cryptography.hazmat.primitives import serialization

from app import channel
from app.algorithms import REGISTRY
from app.customer import CUSTOMER, customer_key_path
from app.messages import encode_message, new_transaction, signed_bytes

STOLEN_ALG = "ecdsa-p384"
ATTACKER_ACCOUNT = "ACC-999"
FORGED_AMOUNT = "5000000.00"  # ₹50 lakh


def steal_conventional_key():
    """The customer's P-384 private key, and nothing else."""
    return serialization.load_pem_private_key(customer_key_path(CUSTOMER, STOLEN_ALG).read_bytes(), password=None)


def _seal(message: dict) -> bytes:
    """Anyone can encrypt to the bank: the channel gives privacy, not proof of sender."""
    return channel.seal(encode_message(message["txn"], message["algs"], message["sigs"]), *channel.load_bank_public_keys())


def alter(genuine: dict) -> tuple[dict, bytes]:
    """The genuine message with the amount changed to ₹50 lakh, signatures kept."""
    message = {**genuine, "txn": {**genuine["txn"], "amount": FORGED_AMOUNT}}
    return message, _seal(message)


def forge(genuine: dict, stolen_key=None) -> tuple[dict, bytes]:
    """A new ₹50 lakh payment to the attacker, signed with the stolen P-384 key,
    with the genuine message's old ML-DSA signature attached."""
    key = stolen_key or steal_conventional_key()
    txn = new_transaction(genuine["txn"]["from"], ATTACKER_ACCOUNT, FORGED_AMOUNT)
    algs = genuine["algs"]
    sigs = {alg: sig for alg, sig in genuine["sigs"].items() if alg != STOLEN_ALG}  # old, copied
    sigs[STOLEN_ALG] = REGISTRY[STOLEN_ALG].sign(key, signed_bytes(algs, txn))
    message = {"txn": txn, "algs": algs, "sigs": sigs}
    return message, _seal(message)


def strip(genuine: dict, stolen_key=None) -> tuple[dict, bytes]:
    """The forgery with the post-quantum signature removed. algs is left unchanged."""
    forged, _ = forge(genuine, stolen_key)
    message = {**forged, "sigs": {STOLEN_ALG: forged["sigs"][STOLEN_ALG]}}
    return message, _seal(message)


def replay(genuine_envelope: bytes) -> bytes:
    """The genuine envelope sent again, byte for byte."""
    return bytes(genuine_envelope)
