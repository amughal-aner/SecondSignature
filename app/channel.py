"""Hybrid encrypted channel (overview.md section 8).

X25519 + ML-KEM-768 agree the key, HKDF-SHA-256 derives it, AES-256-GCM encrypts.
The channel gives privacy, not proof of sender: anyone can encrypt to the bank.
"""

import base64
import binascii
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import store

VERSION = 1
INFO_PREFIX = b"qsb-channel-v1"
FIELDS = ("kem_ct", "eph_pub", "iv", "body")
KEM_CT_LEN, X25519_LEN, IV_LEN = 1088, 32, 12


class ChannelError(Exception):
    """The envelope could not be opened. The gateway rejects it as DECRYPT_FAILED."""


# ---------------------------------------------------------------- bank keys

def bank_dir() -> Path:
    return store.data_dir() / "bank"


def generate_bank_keys():
    """The bank's long-term keys: (X25519 private key, ML-KEM-768 private key)."""
    return x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()


def load_bank_public_keys() -> tuple[bytes, bytes]:
    """(X25519 public bytes, ML-KEM-768 public bytes), as published by seed.py."""
    return (bank_dir() / "x25519.pub").read_bytes(), (bank_dir() / "mlkem768.pub").read_bytes()


def load_bank_private_keys():
    """(X25519 private key, ML-KEM-768 private key). Only the gateway side opens envelopes."""
    def load(name):
        return serialization.load_pem_private_key((bank_dir() / f"{name}.pem").read_bytes(), password=None)
    return load("x25519"), load("mlkem768")


# ---------------------------------------------------------------- seal / open

def derive_key(kem_secret: bytes, x_secret: bytes, kem_ct: bytes, eph_pub: bytes,
               bank_x25519_pub: bytes, bank_mlkem_pub: bytes) -> bytes:
    """HKDF-SHA-256, length 32, no salt, input kem_secret + x_secret (section 8, step 3)."""
    info = INFO_PREFIX + kem_ct + eph_pub + bank_x25519_pub + bank_mlkem_pub
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(kem_secret + x_secret)


def seal(message: bytes, bank_x25519_pub: bytes, bank_mlkem_pub: bytes) -> bytes:
    """Encrypt a signed message to the bank. Returns the envelope as JSON bytes."""
    kem_secret, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(bank_mlkem_pub).encapsulate()
    ephemeral = x25519.X25519PrivateKey.generate()
    eph_pub = ephemeral.public_key().public_bytes_raw()
    x_secret = ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(bank_x25519_pub))
    key = derive_key(kem_secret, x_secret, kem_ct, eph_pub, bank_x25519_pub, bank_mlkem_pub)
    iv = os.urandom(IV_LEN)
    body = AESGCM(key).encrypt(iv, message, kem_ct + eph_pub)
    b64 = lambda b: base64.b64encode(b).decode()
    return json.dumps(
        {"v": VERSION, "kem_ct": b64(kem_ct), "eph_pub": b64(eph_pub), "iv": b64(iv), "body": b64(body)},
        separators=(",", ":"),
    ).encode()


def _decode_envelope(envelope: bytes) -> dict[str, bytes]:
    try:
        data = json.loads(envelope)
    except (UnicodeDecodeError, ValueError, TypeError) as e:
        raise ChannelError("envelope is not JSON") from e
    if not isinstance(data, dict) or data.get("v") != VERSION:
        raise ChannelError("envelope must be an object with v = 1")
    out = {}
    for field in FIELDS:
        value = data.get(field)
        if not isinstance(value, str):
            raise ChannelError(f"envelope field {field!r} is missing")
        try:
            out[field] = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as e:
            raise ChannelError(f"envelope field {field!r} is not base64") from e
    if (len(out["kem_ct"]), len(out["eph_pub"]), len(out["iv"])) != (KEM_CT_LEN, X25519_LEN, IV_LEN):
        raise ChannelError("envelope field has the wrong length")
    return out


def open_envelope(envelope: bytes, bank_keys=None) -> bytes:
    """Decrypt an envelope with the bank's private keys, or raise ChannelError.

    Every failure (bad JSON, bad base64, wrong length, tampered ciphertext)
    becomes ChannelError, never an unhandled exception.
    """
    x_key, kem_key = bank_keys if bank_keys is not None else load_bank_private_keys()
    e = _decode_envelope(envelope)
    try:
        # A tampered kem_ct gives a different secret rather than an error;
        # AES-GCM then fails on the tag (overview.md section 12).
        kem_secret = kem_key.decapsulate(e["kem_ct"])
        x_secret = x_key.exchange(x25519.X25519PublicKey.from_public_bytes(e["eph_pub"]))
        key = derive_key(
            kem_secret, x_secret, e["kem_ct"], e["eph_pub"],
            x_key.public_key().public_bytes_raw(), kem_key.public_key().public_bytes_raw(),
        )
        return AESGCM(key).decrypt(e["iv"], e["body"], e["kem_ct"] + e["eph_pub"])
    except (InvalidTag, ValueError, KeyError, TypeError) as err:
        raise ChannelError("envelope could not be decrypted") from err
