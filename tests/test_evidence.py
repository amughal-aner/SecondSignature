"""The 'Live cryptography' evidence: real bytes from each message, recomputed for display only."""

import base64
import json

import cryptography
import pytest
from cryptography.hazmat.primitives import hashes

from app import attacker, evidence, store
from app.messages import signed_bytes
from helpers import count


def sha256_hex(data: bytes) -> str:
    h = hashes.Hash(hashes.SHA256())
    h.update(data)
    return h.finalize().hex()


def by_alg(ev: dict) -> dict:
    return {s["alg"]: s for s in ev["signatures"]}


def test_evidence_shows_the_real_signature_bytes_and_registered_keys(genuine):
    message, envelope = genuine
    ev = evidence.describe(message, envelope)
    assert [s["alg"] for s in ev["signatures"]] == ["ecdsa-p384", "ml-dsa-65"]  # conventional first
    for s in ev["signatures"]:
        sig = message["sigs"][s["alg"]]
        key = store.get_public_key("ACC-111", s["alg"])
        assert s["bytes"] == len(sig)
        assert s["head"] == sig[:16].hex() and s["tail"] == sig[-8:].hex()
        assert s["public_key_sha256"] == sha256_hex(key) and s["public_key_bytes"] == len(key)
        assert s["verifies"] is True


def test_evidence_shows_exactly_what_was_signed(genuine):
    message, envelope = genuine
    ev = evidence.describe(message, envelope)
    data = signed_bytes(message["algs"], message["txn"])
    assert ev["signed_text"] == data.decode()
    assert ev["signed_sha256"] == sha256_hex(data)


def test_evidence_shows_the_envelope_is_ciphertext(genuine):
    message, envelope = genuine
    ev = evidence.describe(message, envelope)["envelope"]
    fields = json.loads(envelope)
    assert ev["bytes"] == len(envelope)
    for name in ("kem_ct", "eph_pub", "iv", "body"):
        assert fields[name].startswith(ev[name]) and len(ev[name]) <= 32
    assert ev["body_bytes"] == len(base64.b64decode(fields["body"]))
    assert ev["kem_ct_bytes"] == 1088 and ev["eph_pub_bytes"] == 32 and ev["iv_bytes"] == 12
    assert ev["plaintext_visible"] is False


def test_evidence_would_notice_a_plaintext_envelope(genuine):
    message, _ = genuine
    plain = json.dumps({"txn": message["txn"]}).encode()
    assert evidence.describe(message, plain)["envelope"]["plaintext_visible"] is True


@pytest.mark.parametrize("case, expected", [
    ("alter", {"ecdsa-p384": False, "ml-dsa-65": False}),
    ("forge", {"ecdsa-p384": True, "ml-dsa-65": False}),
    ("strip", {"ecdsa-p384": True}),
])
def test_evidence_verifies_each_attack_signature_honestly(genuine, case, expected):
    message, _ = genuine
    forged, envelope = getattr(attacker, case)(message)
    ev = evidence.describe(forged, envelope)
    assert {alg: s["verifies"] for alg, s in by_alg(ev).items()} == expected


def test_evidence_for_an_unregistered_sender_shows_no_key(genuine):
    message, envelope = genuine
    stranger = {**message, "txn": {**message["txn"], "from": "ACC-404"}}
    for s in evidence.describe(stranger, envelope)["signatures"]:
        assert s["public_key_sha256"] is None and s["verifies"] is False


def test_evidence_names_the_library_that_did_the_work(genuine):
    lib = evidence.describe(*genuine)["library"]
    assert lib["cryptography"] == cryptography.__version__
    assert lib["openssl"].startswith("OpenSSL")


def test_evidence_never_writes_to_the_bank(genuine):
    before = {t: count(t) for t in ("ledger", "used_nonces", "rejections")}
    message, envelope = genuine
    evidence.describe(message, envelope)
    evidence.describe(*attacker.forge(message))
    assert {t: count(t) for t in before} == before
