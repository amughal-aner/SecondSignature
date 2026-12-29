"""Seeding creates the database, the bank's channel keys and ACC-111's signature keys."""

import sqlite3

from cryptography.hazmat.primitives import serialization

from app import store
from app.algorithms import REGISTRY
from app.seed import bank_dir, customer_key_path, seed


def load_pem(path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def test_creates_database_with_four_tables(seeded):
    conn = sqlite3.connect(store.db_path())
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert tables == {"public_keys", "used_nonces", "ledger", "rejections"}


def test_only_acc_111_has_keys_for_all_three_algorithms(seeded):
    conn = sqlite3.connect(store.db_path())
    rows = conn.execute("SELECT account, alg, length(key) FROM public_keys").fetchall()
    conn.close()
    assert sorted(rows) == [
        ("ACC-111", "ecdsa-p384", 97),
        ("ACC-111", "ml-dsa-65", 1952),
        ("ACC-111", "ml-dsa-87", 2592),
    ]


def test_registered_public_keys_match_saved_private_keys(seeded):
    for alg in REGISTRY.values():
        private = load_pem(customer_key_path("ACC-111", alg.id))
        assert store.get_public_key("ACC-111", alg.id) == alg.public_key_bytes(private)
        sig = alg.sign(private, b"x")
        assert alg.verify(store.get_public_key("ACC-111", alg.id), b"x", sig)


def test_no_keys_for_other_accounts(seeded):
    assert store.get_public_key("ACC-222", "ecdsa-p384") is None
    assert store.get_public_key("ACC-999", "ml-dsa-65") is None


def test_bank_channel_keys_reload_and_public_files_match(seeded):
    for name, pub_len in (("x25519", 32), ("mlkem768", 1184)):
        private = load_pem(bank_dir() / f"{name}.pem")
        public = (bank_dir() / f"{name}.pub").read_bytes()
        assert len(public) == pub_len
        assert private.public_key().public_bytes_raw() == public


def test_reseeding_keeps_existing_keys(seeded):
    before = {a: store.get_public_key("ACC-111", a) for a in REGISTRY}
    bank_before = (bank_dir() / "mlkem768.pub").read_bytes()
    seed()
    assert {a: store.get_public_key("ACC-111", a) for a in REGISTRY} == before
    assert (bank_dir() / "mlkem768.pub").read_bytes() == bank_before


def test_seed_writes_only_inside_the_test_data_folder(seeded, isolated):
    assert store.data_dir() == isolated / "data"
    assert store.db_path().is_file()
