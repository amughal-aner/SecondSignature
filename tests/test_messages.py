"""Transaction model, signed bytes and message parsing (overview.md section 7)."""

import base64
import json
import re
from datetime import datetime

import pytest

from app.messages import (
    MessageError, encode_message, new_transaction, parse_message, signed_bytes, validate_amount,
    validate_transaction,
)

TXN = {
    "id": "TXN-7f3a91c2", "from": "ACC-111", "to": "ACC-222", "amount": "50000.00",
    "currency": "INR", "created_at": "2026-12-29T10:15:00+05:30", "nonce": "0" * 32,
}
ALGS = ["ecdsa-p384", "ml-dsa-65"]


def test_signed_bytes_are_exactly_the_section_7_formula():
    expected = json.dumps({"domain": "qsb-txn-v1", "algs": ALGS, "txn": TXN},
                          sort_keys=True, separators=(",", ":")).encode()
    assert signed_bytes(ALGS, TXN) == expected


def test_signed_bytes_literal():
    assert signed_bytes(ALGS, TXN) == (
        b'{"algs":["ecdsa-p384","ml-dsa-65"],"domain":"qsb-txn-v1","txn":{"amount":"50000.00",'
        b'"created_at":"2026-12-29T10:15:00+05:30","currency":"INR","from":"ACC-111",'
        b'"id":"TXN-7f3a91c2","nonce":"00000000000000000000000000000000","to":"ACC-222"}}'
    )


def test_signed_bytes_cover_the_algs_list():
    assert signed_bytes(["ecdsa-p384"], TXN) != signed_bytes(ALGS, TXN)


def test_new_transaction_fields():
    txn = new_transaction("ACC-111", "ACC-222", "50000.00")
    assert set(txn) == {"id", "from", "to", "amount", "currency", "created_at", "nonce"}
    assert (txn["from"], txn["to"], txn["amount"], txn["currency"]) == ("ACC-111", "ACC-222", "50000.00", "INR")
    assert re.fullmatch(r"TXN-[0-9a-f]{8}", txn["id"])
    assert re.fullmatch(r"[0-9a-f]{32}", txn["nonce"])
    assert datetime.fromisoformat(txn["created_at"]).tzinfo is not None


def test_every_transaction_gets_a_fresh_id_and_nonce():
    txns = [new_transaction("ACC-111", "ACC-222", "1.00") for _ in range(100)]
    assert len({t["nonce"] for t in txns}) == 100
    assert len({t["id"] for t in txns}) == 100


@pytest.mark.parametrize("amount", ["50000.00", "5000000.00", "0.50", "0.00"])
def test_valid_amounts(amount):
    assert validate_amount(amount) == amount


@pytest.mark.parametrize("amount", [50000.0, 50000, "50000", "50000.5", "50000.000", "-1.00",
                                    "1e5", "050.00", " 1.00", "1,000.00", "", None])
def test_invalid_amounts_including_floats_are_refused(amount):
    with pytest.raises(MessageError):
        validate_amount(amount)
    with pytest.raises(MessageError):
        new_transaction("ACC-111", "ACC-222", amount)


@pytest.mark.parametrize("change", [
    lambda t: t.pop("nonce"),
    lambda t: t.update(extra="x"),
    lambda t: t.update(amount=50000.0),
    lambda t: t.update(nonce="XYZ"),
    lambda t: t.update(nonce="A" * 32),
    lambda t: t.update(to=""),
    lambda t: t.update(to=222),
])
def test_invalid_transactions_are_refused(change):
    txn = dict(TXN)
    change(txn)
    with pytest.raises(MessageError):
        validate_transaction(txn)


def test_encode_then_parse_round_trip():
    sigs = {"ecdsa-p384": b"\x01" * 103, "ml-dsa-65": b"\x02" * 3309}
    msg = parse_message(encode_message(TXN, ALGS, sigs))
    assert (msg.txn, msg.algs, msg.sigs) == (TXN, ALGS, sigs)


def test_unknown_top_level_fields_are_ignored():
    data = json.loads(encode_message(TXN, ALGS, {"ecdsa-p384": b"sig"}))
    data["public_key"] = base64.b64encode(b"attacker key").decode()
    msg = parse_message(json.dumps(data).encode())
    assert msg.sigs == {"ecdsa-p384": b"sig"}
    assert not hasattr(msg, "public_key")


def good():
    return json.loads(encode_message(TXN, ALGS, {"ecdsa-p384": b"sig"}))


@pytest.mark.parametrize("raw", [
    b"", b"not json", b"\xff\xfe", b"[]", b'"text"',
    json.dumps({k: v for k, v in good().items() if k != "txn"}).encode(),
    json.dumps({**good(), "algs": "ecdsa-p384"}).encode(),
    json.dumps({**good(), "algs": ["ecdsa-p384", 1]}).encode(),
    json.dumps({**good(), "sigs": ["x"]}).encode(),
    json.dumps({**good(), "sigs": {"ecdsa-p384": 5}}).encode(),
    json.dumps({**good(), "sigs": {"ecdsa-p384": "not base64!"}}).encode(),
    json.dumps({**good(), "txn": {**TXN, "amount": 50000.0}}).encode(),
])
def test_malformed_messages_raise_message_error(raw):
    with pytest.raises(MessageError):
        parse_message(raw)
