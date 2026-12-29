"""The hybrid encrypted channel (overview.md section 8)."""

import base64
import json

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.channel import (
    ChannelError, generate_bank_keys, load_bank_private_keys, load_bank_public_keys, open_envelope, seal,
)

MESSAGE = b'{"txn":{"amount":"50000.00"},"algs":[],"sigs":{}}'


@pytest.fixture
def bank():
    x_key, kem_key = generate_bank_keys()
    pubs = (x_key.public_key().public_bytes_raw(), kem_key.public_key().public_bytes_raw())
    return (x_key, kem_key), pubs


def fields(envelope: bytes) -> dict:
    return json.loads(envelope)


def decoded(envelope: bytes) -> dict:
    return {k: base64.b64decode(v) for k, v in fields(envelope).items() if k != "v"}


def with_field(envelope: bytes, name: str, value: bytes) -> bytes:
    data = fields(envelope)
    data[name] = base64.b64encode(value).decode()
    return json.dumps(data).encode()


def flip(b: bytes, index: int = 5) -> bytes:
    out = bytearray(b)
    out[index] ^= 0x01
    return bytes(out)


def test_seal_then_open_round_trip(bank):
    keys, pubs = bank
    assert open_envelope(seal(MESSAGE, *pubs), keys) == MESSAGE


def test_envelope_shape_and_sizes(bank):
    _, pubs = bank
    env = fields(seal(MESSAGE, *pubs))
    assert set(env) == {"v", "kem_ct", "eph_pub", "iv", "body"} and env["v"] == 1
    d = decoded(seal(MESSAGE, *pubs))
    assert (len(d["kem_ct"]), len(d["eph_pub"]), len(d["iv"])) == (1088, 32, 12)
    assert len(d["body"]) == len(MESSAGE) + 16  # AES-GCM tag


def test_body_is_not_plaintext(bank):
    _, pubs = bank
    assert b"50000.00" not in seal(MESSAGE, *pubs)
    assert b"50000.00" not in decoded(seal(MESSAGE, *pubs))["body"]


def test_every_envelope_uses_fresh_randomness(bank):
    _, pubs = bank
    a, b = decoded(seal(MESSAGE, *pubs)), decoded(seal(MESSAGE, *pubs))
    for name in ("kem_ct", "eph_pub", "iv", "body"):
        assert a[name] != b[name]


def test_key_derivation_follows_section_8_exactly(bank):
    """Re-derive the AES key independently from the spec and decrypt the body."""
    (x_key, kem_key), (x_pub, kem_pub) = bank
    d = decoded(seal(MESSAGE, x_pub, kem_pub))
    kem_secret = kem_key.decapsulate(d["kem_ct"])
    x_secret = x_key.exchange(x25519.X25519PublicKey.from_public_bytes(d["eph_pub"]))
    assert len(kem_secret) == 32
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"qsb-channel-v1" + d["kem_ct"] + d["eph_pub"] + x_pub + kem_pub,
    ).derive(kem_secret + x_secret)
    assert AESGCM(key).decrypt(d["iv"], d["body"], d["kem_ct"] + d["eph_pub"]) == MESSAGE
    with pytest.raises(InvalidTag):  # associated data really is kem_ct + eph_pub
        AESGCM(key).decrypt(d["iv"], d["body"], None)


@pytest.mark.parametrize("name", ["kem_ct", "eph_pub", "iv", "body"])
def test_one_flipped_byte_in_any_field_fails(bank, name):
    keys, pubs = bank
    env = seal(MESSAGE, *pubs)
    tampered = with_field(env, name, flip(decoded(env)[name]))
    with pytest.raises(ChannelError):
        open_envelope(tampered, keys)


@pytest.mark.parametrize("name", ["kem_ct", "eph_pub", "iv"])
def test_wrong_length_field_fails_as_channel_error(bank, name):
    keys, pubs = bank
    env = seal(MESSAGE, *pubs)
    with pytest.raises(ChannelError):
        open_envelope(with_field(env, name, decoded(env)[name][:-1]), keys)


def test_fields_from_another_envelope_fail(bank):
    keys, pubs = bank
    a, b = seal(MESSAGE, *pubs), seal(MESSAGE, *pubs)
    with pytest.raises(ChannelError):
        open_envelope(with_field(a, "kem_ct", decoded(b)["kem_ct"]), keys)
    with pytest.raises(ChannelError):
        open_envelope(with_field(a, "eph_pub", decoded(b)["eph_pub"]), keys)


def test_another_banks_keys_cannot_open(bank):
    _, pubs = bank
    other_keys = generate_bank_keys()
    with pytest.raises(ChannelError):
        open_envelope(seal(MESSAGE, *pubs), other_keys)


def test_all_zero_eph_pub_fails_as_channel_error(bank):
    keys, pubs = bank
    with pytest.raises(ChannelError):
        open_envelope(with_field(seal(MESSAGE, *pubs), "eph_pub", b"\x00" * 32), keys)


@pytest.mark.parametrize("raw", [
    b"", b"not json", b"\xff", b"[]", b'{"v":1}', b'{"v":2,"kem_ct":"","eph_pub":"","iv":"","body":""}',
])
def test_garbage_envelopes_fail_as_channel_error(bank, raw):
    keys, _ = bank
    with pytest.raises(ChannelError):
        open_envelope(raw, keys)


def test_wrong_version_fails(bank):
    keys, pubs = bank
    data = fields(seal(MESSAGE, *pubs))
    data["v"] = 2
    with pytest.raises(ChannelError):
        open_envelope(json.dumps(data).encode(), keys)


def test_bad_base64_fails(bank):
    keys, pubs = bank
    data = fields(seal(MESSAGE, *pubs))
    data["body"] = "***"
    with pytest.raises(ChannelError):
        open_envelope(json.dumps(data).encode(), keys)


def test_seeded_bank_keys_round_trip(seeded):
    env = seal(MESSAGE, *load_bank_public_keys())
    assert open_envelope(env) == MESSAGE
    assert open_envelope(env, load_bank_private_keys()) == MESSAGE
