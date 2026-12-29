"""The section 10 table: five cases, three checks, exact outcomes."""

import pytest

from app import attacker, gateway, store
from app.algorithms import REGISTRY
from app.channel import open_envelope
from app.messages import parse_message
from helpers import count, outcome

ACCEPT = "ACCEPT"
TABLE = {  # case: (conventional, lenient, strict)
    "genuine": (ACCEPT, ACCEPT, ACCEPT),
    "alter": ("BAD_SIGNATURE:ecdsa-p384", "BAD_SIGNATURE:ecdsa-p384", "BAD_SIGNATURE:ecdsa-p384"),
    "forge": (ACCEPT, "BAD_SIGNATURE:ml-dsa-65", "BAD_SIGNATURE:ml-dsa-65"),
    "strip": (ACCEPT, ACCEPT, "MISSING_SIGNATURE:ml-dsa-65"),
    "replay": (ACCEPT, ACCEPT, "REPLAY"),
}


def build(case, message, envelope) -> bytes:
    if case == "replay":
        return attacker.replay(envelope)
    return getattr(attacker, case)(message)[1]


@pytest.mark.parametrize("case", TABLE)
def test_section_10_table(genuine, case):
    message, envelope = genuine
    first = gateway.submit(envelope)
    if case == "genuine":
        result = first
    else:
        assert outcome(first) == TABLE["genuine"]
        result = gateway.submit(build(case, message, envelope))
    assert outcome(result) == TABLE[case]
    assert count("ledger") == 1  # only the genuine payment ever reaches the ledger


def test_demo_order_in_one_session(genuine):
    """The proposal's demo order against a single database gives the same table."""
    message, envelope = genuine
    assert outcome(gateway.submit(envelope)) == TABLE["genuine"]
    for case in ("alter", "forge", "strip", "replay"):
        assert outcome(gateway.submit(build(case, message, envelope))) == TABLE[case], case
    assert count("ledger") == 1
    assert [r["reason"] for r in store.list_rejections()] == [
        "BAD_SIGNATURE:ecdsa-p384", "BAD_SIGNATURE:ml-dsa-65", "MISSING_SIGNATURE:ml-dsa-65", "REPLAY",
    ]


# ---------------------------------------------------------------- how each attack is built

def opened(envelope):
    return parse_message(open_envelope(envelope))


def test_alter_changes_only_the_amount_and_keeps_the_signatures(genuine):
    message, _ = genuine
    m = opened(attacker.alter(message)[1])
    assert m.txn == {**message["txn"], "amount": "5000000.00"}
    assert m.algs == message["algs"] and m.sigs == message["sigs"]


def test_forge_is_a_new_50_lakh_payment_to_the_attacker_with_the_old_ml_dsa_signature(genuine):
    message, _ = genuine
    m = opened(attacker.forge(message)[1])
    assert (m.txn["from"], m.txn["to"], m.txn["amount"]) == ("ACC-111", "ACC-999", "5000000.00")
    assert m.txn["nonce"] != message["txn"]["nonce"] and m.txn["id"] != message["txn"]["id"]
    assert m.algs == message["algs"]
    assert m.sigs["ml-dsa-65"] == message["sigs"]["ml-dsa-65"]  # copied, not made
    assert m.sigs["ecdsa-p384"] != message["sigs"]["ecdsa-p384"]  # freshly made with the stolen key


def test_strip_is_forge_without_the_post_quantum_signature(genuine):
    message, _ = genuine
    m = opened(attacker.strip(message)[1])
    assert (m.txn["to"], m.txn["amount"]) == ("ACC-999", "5000000.00")
    assert set(m.sigs) == {"ecdsa-p384"}
    assert m.algs == message["algs"]  # algs unchanged (overview.md section 13)


def test_replay_is_byte_for_byte(genuine):
    _, envelope = genuine
    assert attacker.replay(envelope) == envelope


def test_attacker_is_given_only_the_conventional_key(seeded):
    assert attacker.STOLEN_ALG == "ecdsa-p384"
    key = attacker.steal_conventional_key()
    assert REGISTRY["ecdsa-p384"].public_key_bytes(key) == store.get_public_key("ACC-111", "ecdsa-p384")
