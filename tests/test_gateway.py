"""Gateway behaviour beyond the table: the six extra tests in overview.md section 10, and edge cases."""

import base64
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from app import attacker, gateway, store
from app.algorithms import REGISTRY
from app.channel import load_bank_public_keys, seal
from app.customer import pay, sign
from app.messages import encode_message, new_transaction, signed_bytes
from helpers import b64, count, outcome

ACCEPT = "ACCEPT"


def sealed(raw: bytes) -> bytes:
    return seal(raw, *load_bank_public_keys())


def envelope_for(message: dict) -> bytes:
    return sealed(encode_message(message["txn"], message["algs"], message["sigs"]))


def flip(b: bytes, index: int = 5) -> bytes:
    out = bytearray(b)
    out[index] ^= 0x01
    return bytes(out)


# ---------------------------------------------------------------- the six extra tests in section 10

def test_message_claiming_only_the_conventional_algorithm_is_rejected(seeded):
    """algs: ["ecdsa-p384"] with only that signature: strict gives MISSING_SIGNATURE."""
    stolen = attacker.steal_conventional_key()
    txn = new_transaction("ACC-111", "ACC-999", "5000000.00")
    algs = ["ecdsa-p384"]
    sig = REGISTRY["ecdsa-p384"].sign(stolen, signed_bytes(algs, txn))
    result = gateway.submit(sealed(encode_message(txn, algs, {"ecdsa-p384": sig})))
    assert outcome(result) == (ACCEPT, ACCEPT, "MISSING_SIGNATURE:ml-dsa-65")
    assert count("ledger") == 0


def test_attacker_signing_with_their_own_ml_dsa_key_and_attaching_it_is_rejected(seeded):
    """The attacker's own ML-DSA key and its public key in the message: strict gives BAD_SIGNATURE."""
    stolen = attacker.steal_conventional_key()
    own = REGISTRY["ml-dsa-65"].generate()
    own_pub = REGISTRY["ml-dsa-65"].public_key_bytes(own)
    txn = new_transaction("ACC-111", "ACC-999", "5000000.00")
    algs = ["ecdsa-p384", "ml-dsa-65"]
    data = signed_bytes(algs, txn)
    sigs = {"ecdsa-p384": REGISTRY["ecdsa-p384"].sign(stolen, data), "ml-dsa-65": REGISTRY["ml-dsa-65"].sign(own, data)}
    assert REGISTRY["ml-dsa-65"].verify(own_pub, data, sigs["ml-dsa-65"])  # valid under the attacker's key
    raw = json.loads(encode_message(txn, algs, sigs))
    raw["public_keys"] = {"ml-dsa-65": b64(own_pub)}
    raw["public_key"] = b64(own_pub)
    result = gateway.submit(sealed(json.dumps(raw).encode()))
    assert outcome(result) == (ACCEPT, "BAD_SIGNATURE:ml-dsa-65", "BAD_SIGNATURE:ml-dsa-65")
    assert count("ledger") == 0


@pytest.mark.parametrize("field", ["kem_ct", "eph_pub", "iv", "body"])
def test_one_flipped_byte_in_any_envelope_field_is_decrypt_failed(genuine, field):
    _, envelope = genuine
    data = json.loads(envelope)
    data[field] = b64(flip(base64.b64decode(data[field])))
    result = gateway.submit(json.dumps(data).encode())
    assert outcome(result) == ("DECRYPT_FAILED",) * 3
    assert count("ledger") == 0 and count("used_nonces") == 0
    assert [r["reason"] for r in store.list_rejections()] == ["DECRYPT_FAILED"]


def test_twenty_simultaneous_copies_exactly_one_accepted(genuine):
    _, envelope = genuine
    barrier = threading.Barrier(20)

    def send(_):
        barrier.wait()
        return gateway.submit(envelope).verdicts["strict"]

    with ThreadPoolExecutor(max_workers=20) as pool:
        verdicts = list(pool.map(send, range(20)))
    assert sum(v.accepted for v in verdicts) == 1
    assert sorted(v.reason for v in verdicts if not v.accepted) == ["REPLAY"] * 19
    assert count("ledger") == 1 and count("used_nonces") == 1


def test_policy_switch_to_ml_dsa_87_new_payment_accepted_old_policy_message_rejected(seeded, policy_file):
    old_message, old_envelope = pay("ACC-222", "50000.00")  # signed under ml-dsa-65, never sent
    policy_file.write_text(json.dumps({"required": ["ecdsa-p384", "ml-dsa-87"]}), encoding="utf-8")
    new_message, new_envelope = pay("ACC-222", "50000.00")
    assert new_message["algs"] == ["ecdsa-p384", "ml-dsa-87"]
    assert outcome(gateway.submit(new_envelope)) == (ACCEPT, ACCEPT, ACCEPT)
    assert gateway.submit(old_envelope).verdicts["strict"].reason == "MISSING_SIGNATURE:ml-dsa-87"
    assert count("ledger") == 1


@pytest.mark.parametrize("policy", [
    None, "", "not json", '{"required": ["ecdsa-p384"]}', '{"required": ["ml-dsa-65", "ml-dsa-87"]}',
    '{"required": ["ecdsa-p384", "rsa-2048"]}', '{"required": ["ecdsa-p384", "ml-dsa-65", "ml-dsa-87"]}',
])
def test_invalid_or_missing_policy_rejects_everything(genuine, policy_file, policy):
    message, envelope = genuine
    envelopes = [envelope, attacker.alter(message)[1], attacker.forge(message)[1],
                 attacker.strip(message)[1], attacker.replay(envelope)]
    if policy is None:
        policy_file.unlink()
    else:
        policy_file.write_text(policy, encoding="utf-8")
    for env in envelopes:
        assert outcome(gateway.submit(env)) == ("POLICY_INVALID",) * 3
    assert count("ledger") == 0 and count("used_nonces") == 0
    assert [r["reason"] for r in store.list_rejections()] == ["POLICY_INVALID"] * 5


# ---------------------------------------------------------------- other reasons and edge cases

def test_sender_with_no_registered_key_is_unknown_key(seeded):
    keys = {a: REGISTRY[a].generate() for a in ("ecdsa-p384", "ml-dsa-65")}
    txn = new_transaction("ACC-222", "ACC-999", "100.00")
    algs = list(keys)
    data = signed_bytes(algs, txn)
    sigs = {a: REGISTRY[a].sign(k, data) for a, k in keys.items()}
    result = gateway.submit(sealed(encode_message(txn, algs, sigs)))
    assert outcome(result) == ("UNKNOWN_KEY:ecdsa-p384",) * 3


def test_extra_signatures_never_count_towards_acceptance(seeded):
    """Valid ecdsa-p384 + ml-dsa-87 signatures do not satisfy a policy that requires ml-dsa-65."""
    message = sign(new_transaction("ACC-111", "ACC-222", "10.00"), algs=["ecdsa-p384", "ml-dsa-87"])
    result = gateway.submit(envelope_for(message))
    assert result.verdicts["strict"].reason == "MISSING_SIGNATURE:ml-dsa-65"


def test_extra_unknown_signatures_are_ignored(genuine):
    message, _ = genuine
    message = {**message, "sigs": {**message["sigs"], "rsa-2048": b"junk", "ml-dsa-87": b"junk"}}
    assert outcome(gateway.submit(envelope_for(message))) == (ACCEPT, ACCEPT, ACCEPT)


def test_valid_envelope_with_unparseable_content_is_malformed(seeded):
    for raw in (b"not json", b"[]", b'{"txn": {}, "algs": [], "sigs": {}}'):
        assert outcome(gateway.submit(sealed(raw))) == ("MALFORMED",) * 3
    assert count("ledger") == 0


@pytest.mark.parametrize("raw", [b"", b"garbage", b"\xff\xfe", b"{}", b'{"v":1}', b"[1,2,3]"])
def test_garbage_envelopes_are_decrypt_failed_never_an_exception(seeded, raw):
    assert outcome(gateway.submit(raw)) == ("DECRYPT_FAILED",) * 3


def test_unexpected_errors_fail_closed_as_internal_error(genuine):
    _, envelope = genuine
    store.db_path().unlink()  # the database disappears: key lookups now fail
    result = gateway.submit(envelope)
    assert result.verdicts["strict"].accepted is False
    assert result.verdicts["strict"].reason == "INTERNAL_ERROR"


def test_missing_bank_keys_fail_closed(genuine):
    from app.channel import bank_dir
    _, envelope = genuine
    (bank_dir() / "mlkem768.pem").unlink()
    assert gateway.submit(envelope).verdicts["strict"].reason == "INTERNAL_ERROR"


def test_accepted_payment_writes_the_ledger_row(genuine):
    message, envelope = genuine
    gateway.submit(envelope)
    [row] = store.list_ledger()
    assert row["txn_id"] == message["txn"]["id"]
    assert row["body"] == encode_message(message["txn"], message["algs"], message["sigs"]).decode()
    assert row["accepted_at"]
    assert store.list_rejections() == []


def test_every_strict_rejection_is_logged_with_txn_id_and_reason(genuine):
    message, envelope = genuine
    forged_message, forged_envelope = attacker.forge(message)
    gateway.submit(forged_envelope)
    [row] = store.list_rejections()
    assert (row["txn_id"], row["reason"]) == (forged_message["txn"]["id"], "BAD_SIGNATURE:ml-dsa-65")
    assert row["received_at"]


def test_steps_follow_the_diagram_and_stop_at_the_first_failure(genuine):
    message, envelope = genuine
    ok = gateway.submit(envelope)
    assert [(s.name, s.ok) for s in ok.steps] == [
        ("Decrypt", True), ("Parse", True), ("Policy", True), ("Signatures present", True),
        ("Keys registered", True), ("Verify ecdsa-p384", True), ("Verify ml-dsa-65", True),
        ("Nonce unused", True),
    ]
    stripped = gateway.submit(attacker.strip(message)[1])
    assert [(s.name, s.ok) for s in stripped.steps] == [
        ("Decrypt", True), ("Parse", True), ("Policy", True), ("Signatures present", False),
    ]
    assert gateway.submit(b"garbage").steps[-1].name == "Decrypt"


def test_result_carries_the_transaction_for_display(genuine):
    message, envelope = genuine
    assert gateway.submit(envelope).txn == message["txn"]
    assert gateway.submit(b"garbage").txn is None


# ---------------------------------------------------------------- step 5: timings measured at run time

def _numbers(values) -> bool:
    return all(isinstance(ms, float) and ms >= 0 for ms in values)


def test_timings_cover_decrypt_and_every_strict_verification(genuine):
    message, envelope = genuine
    result = gateway.submit(envelope)
    assert set(result.timings_ms) == {"decrypt", "verify"}
    assert set(result.timings_ms["verify"]) == {"ecdsa-p384", "ml-dsa-65"}
    assert _numbers([result.timings_ms["decrypt"], *result.timings_ms["verify"].values()])


def test_timings_only_list_verifications_that_ran(genuine):
    message, envelope = genuine
    _, strip_envelope = attacker.strip(message)
    assert gateway.submit(strip_envelope).timings_ms["verify"] == {}  # stopped at "Signatures present"
    _, alter_envelope = attacker.alter(message)
    assert set(gateway.submit(alter_envelope).timings_ms["verify"]) == {"ecdsa-p384"}  # stopped at the first


def test_timings_after_a_failed_decrypt(seeded):
    result = gateway.submit(b"not an envelope")
    assert set(result.timings_ms) == {"decrypt"} and _numbers([result.timings_ms["decrypt"]])
