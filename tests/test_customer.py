"""The customer app creates, signs and encrypts a payment (diagram steps 1-3).

Step 2 is done when a payment can be signed, sealed, opened and verified.
"""

import json

import pytest

from app import store
from app.algorithms import REGISTRY, PolicyError
from app.channel import open_envelope
from app.customer import create_payment, pay
from app.messages import MessageError, parse_message, signed_bytes


def verifies(message) -> dict:
    """Verify each signature against the key registered in public_keys."""
    if not isinstance(message, dict):  # a parsed SignedMessage
        message = {"txn": message.txn, "algs": message.algs, "sigs": message.sigs}
    data = signed_bytes(message["algs"], message["txn"])
    account = message["txn"]["from"]
    return {alg: REGISTRY[alg].verify(store.get_public_key(account, alg), data, sig)
            for alg, sig in message["sigs"].items()}


def test_payment_is_signed_with_exactly_the_policy_algorithms(seeded):
    msg = create_payment("ACC-222", "50000.00")
    assert msg["txn"]["from"] == "ACC-111" and msg["txn"]["to"] == "ACC-222"
    assert msg["txn"]["amount"] == "50000.00"
    assert msg["algs"] == ["ecdsa-p384", "ml-dsa-65"]
    assert set(msg["sigs"]) == {"ecdsa-p384", "ml-dsa-65"}
    assert verifies(msg) == {"ecdsa-p384": True, "ml-dsa-65": True}


def test_signatures_do_not_verify_for_a_changed_amount(seeded):
    msg = create_payment("ACC-222", "50000.00")
    altered = {**msg, "txn": {**msg["txn"], "amount": "5000000.00"}}
    assert verifies(altered) == {"ecdsa-p384": False, "ml-dsa-65": False}


def test_policy_switch_to_ml_dsa_87_changes_what_the_customer_signs(seeded, policy_file):
    policy_file.write_text(json.dumps({"required": ["ecdsa-p384", "ml-dsa-87"]}), encoding="utf-8")
    msg = create_payment("ACC-222", "50000.00")
    assert msg["algs"] == ["ecdsa-p384", "ml-dsa-87"]
    assert len(msg["sigs"]["ml-dsa-87"]) == 4627
    assert verifies(msg) == {"ecdsa-p384": True, "ml-dsa-87": True}


def test_customer_cannot_sign_under_an_invalid_policy(seeded, policy_file):
    policy_file.write_text('{"required": ["ecdsa-p384"]}', encoding="utf-8")
    with pytest.raises(PolicyError):
        create_payment("ACC-222", "50000.00")


def test_float_amount_is_refused(seeded):
    with pytest.raises(MessageError):
        create_payment("ACC-222", 50000.0)


def test_payment_end_to_end_signed_sealed_opened_verified(seeded):
    message, envelope = pay("ACC-222", "50000.00")
    assert b"ACC-222" not in envelope and b"50000.00" not in envelope
    opened = parse_message(open_envelope(envelope))
    assert opened.txn == message["txn"]
    assert opened.algs == message["algs"]
    assert opened.sigs == message["sigs"]
    assert verifies(opened) == {"ecdsa-p384": True, "ml-dsa-65": True}


def test_two_payments_have_different_nonces_and_envelopes(seeded):
    (m1, e1), (m2, e2) = pay("ACC-222", "1.00"), pay("ACC-222", "1.00")
    assert m1["txn"]["nonce"] != m2["txn"]["nonce"]
    assert e1 != e2
