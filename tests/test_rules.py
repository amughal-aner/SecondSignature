"""The security rules in overview.md section 3, each checked directly."""

import ast
import shutil
from pathlib import Path

from app import attacker, gateway, store
from app.algorithms import REGISTRY, load_policy
from app.channel import load_bank_public_keys, open_envelope, seal
from app.customer import customer_key_path, sign
from app.messages import encode_message, new_transaction, parse_message
from helpers import count, outcome

APP = Path(__file__).resolve().parent.parent / "app"


def imports_of(module_file: Path) -> set[str]:
    tree = ast.parse(module_file.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names.update(f"{node.module}.{a.name}" for a in node.names)
    return names


# Rule 1: the policy file decides which signatures are required, never the message's algs.
def test_rule_1_message_cannot_lower_the_requirement(seeded):
    message = sign(new_transaction("ACC-111", "ACC-222", "10.00"), algs=["ecdsa-p384"])
    env = seal(encode_message(message["txn"], message["algs"], message["sigs"]), *load_bank_public_keys())
    assert gateway.submit(env).verdicts["strict"].reason == "MISSING_SIGNATURE:ml-dsa-65"


# Rule 2: public keys come only from the public_keys table.
def test_rule_2_changing_the_registered_key_changes_the_verdict(genuine):
    _, envelope = genuine
    other = REGISTRY["ml-dsa-65"].generate()
    store.register_key("ACC-111", "ml-dsa-65", REGISTRY["ml-dsa-65"].public_key_bytes(other))
    assert gateway.submit(envelope).verdicts["strict"].reason == "BAD_SIGNATURE:ml-dsa-65"


# Rule 3: fail closed.
def test_rule_3_missing_key_row_is_rejected(genuine):
    _, envelope = genuine
    conn = store.connect()
    conn.execute("DELETE FROM public_keys WHERE alg = 'ml-dsa-65'")
    conn.close()
    assert gateway.submit(envelope).verdicts["strict"].reason == "UNKNOWN_KEY:ml-dsa-65"
    assert count("ledger") == 0


# Rule 4: a nonce is recorded only after every signature verifies.
def test_rule_4_failed_signatures_do_not_use_up_the_nonce(genuine):
    message, envelope = genuine
    alter_envelope = attacker.alter(message)[1]  # same nonce as the genuine payment
    assert gateway.submit(alter_envelope).verdicts["strict"].reason == "BAD_SIGNATURE:ecdsa-p384"
    assert count("used_nonces") == 0
    assert outcome(gateway.submit(envelope))[2] == "ACCEPT"  # the customer's payment still goes through


# Rule 5: replay protection is the nonce, inserted with the ledger row in one transaction.
def test_rule_5_a_different_message_reusing_a_nonce_is_a_replay(genuine):
    message, envelope = genuine
    assert outcome(gateway.submit(envelope))[2] == "ACCEPT"
    same_nonce = {**new_transaction("ACC-111", "ACC-222", "1.00"), "nonce": message["txn"]["nonce"]}
    resigned = sign(same_nonce)  # genuinely signed by the customer, but the nonce is spent
    env = seal(encode_message(resigned["txn"], resigned["algs"], resigned["sigs"]), *load_bank_public_keys())
    assert gateway.submit(env).verdicts["strict"].reason == "REPLAY"
    assert count("ledger") == 1


def test_rule_5_nonce_and_ledger_row_are_written_together(genuine):
    _, envelope = genuine
    gateway.submit(envelope)
    assert (count("used_nonces"), count("ledger")) == (1, 1)
    gateway.submit(envelope)
    assert (count("used_nonces"), count("ledger")) == (1, 1)


# Rule 6: the cryptography library for all cryptography.
def test_rule_6_no_other_crypto_or_randomness_modules():
    banned = {"hashlib", "hmac", "random", "secrets", "Crypto", "Cryptodome", "oqs", "pqcrypto", "nacl"}
    for path in APP.glob("*.py"):
        roots = {name.split(".")[0] for name in imports_of(path)}
        assert not roots & banned, f"{path.name} imports {roots & banned}"


# Rule 7: the gateway never imports customer private keys; the attacker gets only the P-384 key.
def test_rule_7_gateway_does_not_import_customer_attacker_or_seed():
    imports = imports_of(APP / "gateway.py")
    for forbidden in ("app.customer", "app.attacker", "app.seed"):
        assert not any(i == forbidden or i.startswith(forbidden + ".") for i in imports), forbidden
    assert not any(i.endswith((".customer", ".attacker", ".seed")) for i in imports)


def test_rule_7_gateway_works_with_no_customer_private_keys_on_disk(genuine):
    _, envelope = genuine
    shutil.rmtree(customer_key_path("ACC-111", "ecdsa-p384").parent)
    assert outcome(gateway.submit(envelope)) == ("ACCEPT", "ACCEPT", "ACCEPT")


def test_rule_7_attacker_works_with_no_ml_dsa_private_keys_on_disk(genuine):
    message, envelope = genuine
    for alg in ("ml-dsa-65", "ml-dsa-87"):
        customer_key_path("ACC-111", alg).unlink()
    for build in (attacker.alter, attacker.forge, attacker.strip):
        parse_message(open_envelope(build(message)[1]))
    assert attacker.replay(envelope) == envelope


def test_rule_7_attacker_does_not_import_the_customer_signing_code():
    imports = imports_of(APP / "attacker.py")
    assert "app.customer.load_private_key" not in imports
    assert "app.customer.sign" not in imports


# Rule 8: the lenient and conventional checks never write.
def test_rule_8_conventional_and_lenient_checks_write_nothing(genuine):
    message, envelope = genuine
    policy = load_policy()
    built = [envelope] + [b(message)[1] for b in (attacker.alter, attacker.forge, attacker.strip)]
    for env in built:
        m = parse_message(open_envelope(env))
        for _ in range(2):
            gateway.conventional_check(m, policy)
            gateway.lenient_check(m, policy)
    assert (count("ledger"), count("used_nonces"), count("rejections")) == (0, 0, 0)
