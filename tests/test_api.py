"""The API and page (overview.md section 11), driven through FastAPI's test client."""

import ast
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.algorithms import DEFAULT_POLICY
from app.main import app
from helpers import ACCEPT, TABLE, count

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


@pytest.fixture
def client(isolated):
    with TestClient(app) as c:  # runs startup: seeds the temporary data folder, forgets old payments
        yield c


def outcome(body: dict) -> tuple:
    return tuple(ACCEPT if body["verdicts"][c]["accepted"] else body["verdicts"][c]["reason"]
                 for c in ("conventional", "lenient", "strict"))


def pay(client, to="ACC-222", amount="50000.00"):
    return client.post("/api/pay", json={"to": to, "amount": amount})


# ---------------------------------------------------------------- the page

def test_page_is_served_with_the_required_labels(client):
    r = client.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    html = r.text
    assert "Simulated attack: the attacker was given the conventional private key." in html
    assert 'id="reset"' in html
    for title in ("Conventional signature only", "Hybrid, lenient check", "Hybrid, strict check (ours)"):
        assert title in html
    for kind in ("alter", "forge", "strip", "replay"):
        assert f'data-attack="{kind}"' in html


def test_page_order_matches_section_11(client):
    html = client.get("/").text
    order = ["pay-form", "data-attack", 'data-check="conventional"', 'id="steps"', 'id="ledger"', 'id="rejections"']
    positions = [html.index(marker) for marker in order]
    assert positions == sorted(positions)


def test_static_files_are_served(client):
    for name in ("app.js", "style.css"):
        assert client.get(f"/static/{name}").status_code == 200


def test_no_external_urls_or_cdn_in_the_page():
    for path in STATIC.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"https?://|//cdn|@import", text), path.name


def test_page_never_hard_codes_sizes_or_timings():
    text = (STATIC / "app.js").read_text(encoding="utf-8") + (STATIC / "index.html").read_text(encoding="utf-8")
    for number in ("3309", "3,309", "4627", "4,627", "1952", "2592"):
        assert number not in text


def test_page_text_is_inserted_safely():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js


def test_main_has_no_cryptography():
    tree = ast.parse((Path(__file__).resolve().parent.parent / "app" / "main.py").read_text(encoding="utf-8"))
    modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m and m.startswith("cryptography") for m in modules)
    assert "app.channel" not in modules


# ---------------------------------------------------------------- pay and attacks

def test_attacks_before_any_payment_return_409(client):
    for kind in ("alter", "forge", "strip", "replay"):
        assert client.post(f"/api/attack/{kind}").status_code == 409


def test_unknown_attack_is_404(client):
    pay(client)
    assert client.post("/api/attack/teleport").status_code == 404


def test_pay_returns_the_section_11_shape(client):
    r = pay(client)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"case", "txn", "verdicts", "steps", "sizes", "timings_ms"}
    assert body["case"] == "genuine"
    assert (body["txn"]["from"], body["txn"]["to"], body["txn"]["amount"]) == ("ACC-111", "ACC-222", "50000.00")
    assert outcome(body) == TABLE["genuine"]
    assert all(set(v) == {"accepted", "reason"} for v in body["verdicts"].values())
    assert [s["name"] for s in body["steps"]][0] == "Decrypt" and all(s["ok"] for s in body["steps"])
    assert 101 <= body["sizes"]["signatures"]["ecdsa-p384"] <= 104
    assert body["sizes"]["signatures"]["ml-dsa-65"] == 3309
    assert body["sizes"]["envelope"] > 3309


def test_the_proposals_demo_steps_1_to_4_through_the_api(client):
    assert outcome(pay(client).json()) == TABLE["genuine"]
    for kind in ("alter", "forge", "strip", "replay"):
        r = client.post(f"/api/attack/{kind}")
        assert r.status_code == 200
        assert r.json()["case"] == kind
        assert outcome(r.json()) == TABLE[kind], kind
    ledger = client.get("/api/ledger").json()
    assert len(ledger) == 1 and json.loads(ledger[0]["body"])["txn"]["to"] == "ACC-222"
    assert [r["reason"] for r in client.get("/api/rejections").json()] == [
        "BAD_SIGNATURE:ecdsa-p384", "BAD_SIGNATURE:ml-dsa-65", "MISSING_SIGNATURE:ml-dsa-65", "REPLAY",
    ]


def test_attack_responses_show_the_attackers_transaction(client):
    pay(client)
    for kind in ("forge", "strip"):
        txn = client.post(f"/api/attack/{kind}").json()["txn"]
        assert (txn["to"], txn["amount"]) == ("ACC-999", "5000000.00")
    strip = client.post("/api/attack/strip").json()
    assert set(strip["sizes"]["signatures"]) == {"ecdsa-p384"}


def test_attacks_use_the_most_recent_genuine_payment(client):
    first = pay(client, amount="1.00").json()
    second = pay(client, amount="2.00").json()
    replay = client.post("/api/attack/replay").json()
    assert replay["txn"]["id"] == second["txn"]["id"] != first["txn"]["id"]
    assert replay["verdicts"]["strict"]["reason"] == "REPLAY"


@pytest.mark.parametrize("given, stored", [("50000", "50000.00"), ("50000.5", "50000.50"), ("50000.00", "50000.00"),
                                           (" 7 ", "7.00"), ("0.01", "0.01")])
def test_amount_is_normalised_to_two_decimals(client, given, stored):
    assert pay(client, amount=given).json()["txn"]["amount"] == stored


@pytest.mark.parametrize("body", [
    {"to": "ACC-222", "amount": 50000.0}, {"to": "ACC-222", "amount": 50000}, {"to": "ACC-222", "amount": "abc"},
    {"to": "ACC-222", "amount": "-5"}, {"to": "ACC-222", "amount": "0"}, {"to": "ACC-222", "amount": "1.234"},
    {"to": "ACC-222", "amount": "1e5"}, {"to": "ACC-222"}, {"amount": "1.00"}, {"to": "", "amount": "1.00"},
    {"to": "<script>", "amount": "1.00"}, {"to": 222, "amount": "1.00"}, {},
])
def test_bad_payment_requests_are_422_never_500(client, body):
    assert client.post("/api/pay", json=body).status_code == 422
    assert count("ledger") == 0


def test_pay_under_an_invalid_policy_is_409_not_500(client, policy_file):
    policy_file.write_text('{"required": ["ecdsa-p384"]}', encoding="utf-8")
    r = pay(client)
    assert r.status_code == 409 and "POLICY_INVALID" in r.json()["detail"]


def test_attacks_under_an_invalid_policy_are_rejected_by_every_check(client, policy_file):
    pay(client)
    policy_file.write_text("not json", encoding="utf-8")
    for kind in ("alter", "forge", "strip", "replay"):
        assert outcome(client.post(f"/api/attack/{kind}").json()) == ("POLICY_INVALID",) * 3


# ---------------------------------------------------------------- reset

def test_reset_clears_records_and_memory_restores_policy_and_keeps_keys(client, policy_file):
    pay(client)
    for kind in ("alter", "forge", "strip", "replay"):
        client.post(f"/api/attack/{kind}")
    keys_before = {a: store.get_public_key("ACC-111", a) for a in ("ecdsa-p384", "ml-dsa-65", "ml-dsa-87")}
    policy_file.write_text(json.dumps({"required": ["ecdsa-p384", "ml-dsa-87"]}), encoding="utf-8")

    r = client.post("/api/reset")
    assert r.status_code == 200
    assert client.get("/api/ledger").json() == [] and client.get("/api/rejections").json() == []
    assert count("used_nonces") == 0
    assert client.post("/api/attack/forge").status_code == 409  # remembered payment forgotten
    assert json.loads(policy_file.read_text(encoding="utf-8")) == DEFAULT_POLICY
    assert {a: store.get_public_key("ACC-111", a) for a in keys_before} == keys_before
    assert outcome(pay(client).json()) == TABLE["genuine"]  # the demo runs again


def test_reset_repairs_a_broken_policy_file(client, policy_file):
    policy_file.write_text("broken", encoding="utf-8")
    client.post("/api/reset")
    assert outcome(pay(client).json()) == TABLE["genuine"]
