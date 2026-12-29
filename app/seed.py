"""Create the demo keys and database. Run: python -m app.seed

Re-running keeps existing keys, so a seeded demo never loses its identities.
Layout under the data folder:
    bank.db
    bank/x25519.pem, bank/mlkem768.pem          bank private keys
    bank/x25519.pub, bank/mlkem768.pub          bank public keys (raw bytes)
    customer/ACC-111/<alg>.pem                  customer private keys, one per algorithm
"""

from pathlib import Path

from cryptography.hazmat.primitives import serialization

from app import channel, store
from app.algorithms import REGISTRY

CUSTOMER = "ACC-111"


def bank_dir() -> Path:
    return store.data_dir() / "bank"


def customer_key_path(account: str, alg: str) -> Path:
    return store.data_dir() / "customer" / account / f"{alg}.pem"


def _to_pem(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _load_or_create(path: Path, generate):
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    key = generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_to_pem(key))
    return key


def seed() -> dict:
    store.init_db()

    # Bank channel keys: create both together, or reuse both.
    x_path, kem_path = bank_dir() / "x25519.pem", bank_dir() / "mlkem768.pem"
    if not (x_path.exists() and kem_path.exists()):
        x_key, kem_key = channel.generate_bank_keys()
        bank_dir().mkdir(parents=True, exist_ok=True)
        x_path.write_bytes(_to_pem(x_key))
        kem_path.write_bytes(_to_pem(kem_key))
    for name in ("x25519", "mlkem768"):
        key = serialization.load_pem_private_key(
            (bank_dir() / f"{name}.pem").read_bytes(), password=None
        )
        (bank_dir() / f"{name}.pub").write_bytes(key.public_key().public_bytes_raw())

    # Customer signature keys for all three algorithms, so a policy swap works at once.
    registered = {}
    for alg in REGISTRY.values():
        key = _load_or_create(customer_key_path(CUSTOMER, alg.id), alg.generate)
        public = alg.public_key_bytes(key)
        store.register_key(CUSTOMER, alg.id, public)
        registered[alg.id] = len(public)
    return {"database": str(store.db_path()), "account": CUSTOMER, "public_key_bytes": registered}


if __name__ == "__main__":
    summary = seed()
    print(f"Database: {summary['database']}")
    for alg, size in summary["public_key_bytes"].items():
        print(f"Registered {summary['account']} {alg}: {size}-byte public key")
