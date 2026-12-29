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
    assert set(body) == {"case", "txn", "verdicts", "steps", "sizes", "timings_ms", "evidence"}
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


# ---------------------------------------------------------------- step 5: algorithm swap

ML_DSA_87 = {"required": ["ecdsa-p384", "ml-dsa-87"]}


def test_get_policy_returns_the_policy_and_the_algorithms_to_choose_from(client):
    body = client.get("/api/policy").json()
    assert body["required"] == ["ecdsa-p384", "ml-dsa-65"] and body["valid"] is True
    assert {(a["id"], a["kind"]) for a in body["algorithms"]} == {
        ("ecdsa-p384", "conventional"), ("ml-dsa-65", "post-quantum"), ("ml-dsa-87", "post-quantum")}


def test_swap_takes_effect_on_the_next_payment_without_a_restart(client, policy_file):
    r = client.put("/api/policy", json=ML_DSA_87)
    assert r.status_code == 200 and r.json()["required"] == ML_DSA_87["required"]
    assert json.loads(policy_file.read_text(encoding="utf-8")) == ML_DSA_87
    assert client.get("/api/policy").json()["required"] == ML_DSA_87["required"]

    body = pay(client).json()  # same running app, no restart
    assert outcome(body) == TABLE["genuine"]
    assert "Verify ml-dsa-87" in [s["name"] for s in body["steps"]]
    assert set(body["sizes"]["signatures"]) == {"ecdsa-p384", "ml-dsa-87"}

    client.put("/api/policy", json={"required": ["ml-dsa-65", "ecdsa-p384"]})  # and back, either order
    assert client.get("/api/policy").json()["required"] == ["ecdsa-p384", "ml-dsa-65"]
    assert "Verify ml-dsa-65" in [s["name"] for s in pay(client).json()["steps"]]


def test_after_a_swap_a_message_signed_under_the_old_policy_is_rejected(client):
    pay(client)
    client.put("/api/policy", json=ML_DSA_87)
    body = client.post("/api/attack/replay").json()
    assert body["verdicts"]["strict"] == {"accepted": False, "reason": "MISSING_SIGNATURE:ml-dsa-87"}
    assert len(client.get("/api/ledger").json()) == 1


@pytest.mark.parametrize("bad", [
    {"required": ["ecdsa-p384"]}, {"required": ["ml-dsa-65", "ml-dsa-87"]}, {"required": ["ecdsa-p384", "ecdsa-p384"]},
    {"required": ["ecdsa-p384", "rsa-2048"]}, {"required": ["ecdsa-p384", "ml-dsa-65", "ml-dsa-87"]},
    {"required": "ecdsa-p384"}, {"required": []}, {}, [], "ml-dsa-87", None,
])
def test_invalid_policy_is_400_and_is_not_written(client, policy_file, bad):
    before = policy_file.read_bytes()
    r = client.put("/api/policy", json=bad)
    assert r.status_code == 400 and "detail" in r.json()
    assert policy_file.read_bytes() == before
    assert outcome(pay(client).json()) == TABLE["genuine"]


def test_get_policy_reports_a_broken_file_instead_of_failing(client, policy_file):
    policy_file.write_text("not json", encoding="utf-8")
    r = client.get("/api/policy")
    assert r.status_code == 200
    assert r.json()["valid"] is False and r.json()["required"] is None and r.json()["error"]


def test_put_policy_repairs_a_broken_file(client, policy_file):
    policy_file.write_text("not json", encoding="utf-8")
    assert client.put("/api/policy", json=ML_DSA_87).status_code == 200
    assert client.get("/api/policy").json()["valid"] is True


# ---------------------------------------------------------------- step 5: sizes and timings

def test_pay_reports_measured_timings_for_every_stage(client):
    timings = pay(client).json()["timings_ms"]
    assert set(timings) == {"sign", "encrypt", "decrypt", "verify"}
    assert set(timings["sign"]) == set(timings["verify"]) == {"ecdsa-p384", "ml-dsa-65"}
    values = [*timings["sign"].values(), timings["encrypt"], timings["decrypt"], *timings["verify"].values()]
    assert all(isinstance(ms, (int, float)) and ms >= 0 for ms in values)


def test_attack_timings_are_the_banks_side_only(client):
    pay(client)
    timings = client.post("/api/attack/forge").json()["timings_ms"]
    assert set(timings) == {"decrypt", "verify"}
    assert client.post("/api/attack/strip").json()["timings_ms"]["verify"] == {}


def test_sizes_follow_the_policy(client):
    client.put("/api/policy", json=ML_DSA_87)
    sizes = pay(client).json()["sizes"]
    assert sizes["signatures"]["ml-dsa-87"] == 4627
    assert sizes["envelope"] > 4627


def test_page_has_the_policy_switch_and_the_measurements_panel(client):
    html = client.get("/").text
    assert 'id="policy"' in html and 'id="measured"' in html
    assert html.index('id="policy"') < html.index('data-attack')  # in the payment panel, above the attacks
    assert html.index('id="steps"') < html.index('id="measured"') < html.index('id="ledger"')


# ---------------------------------------------------------------- live cryptography evidence and caching

def test_pay_and_attacks_carry_the_live_evidence(client):
    ev = pay(client).json()["evidence"]
    assert [s["verifies"] for s in ev["signatures"]] == [True, True]
    assert ev["envelope"]["plaintext_visible"] is False and ev["library"]["openssl"]
    forge = client.post("/api/attack/forge").json()["evidence"]
    assert {s["alg"]: s["verifies"] for s in forge["signatures"]} == {"ecdsa-p384": True, "ml-dsa-65": False}
    assert '"to":"ACC-999"' in forge["signed_text"]


def test_two_payments_show_different_bytes(client):
    a, b = pay(client).json()["evidence"], pay(client).json()["evidence"]
    assert a["signatures"][1]["head"] != b["signatures"][1]["head"]
    assert a["envelope"]["body"] != b["envelope"]["body"]


@pytest.mark.parametrize("path", ["/", "/static/app.js", "/static/style.css"])
def test_page_files_are_never_served_stale(client, path):
    assert client.get(path).headers["cache-control"] == "no-cache"


def test_page_has_the_dashboard_and_evidence_tabs(client):
    html = client.get("/").text
    for marker in ('id="controls"', 'id="results"', 'id="evidence"', 'role="tablist"'):
        assert marker in html
    assert html.index('id="steps"') < html.index('id="evidence"') < html.index('id="measured"')


def test_the_slowed_replay_is_labelled_and_respects_reduced_motion(client):
    html = client.get("/").text
    assert "Replayed slowly for viewing. Real timings are in Size &amp; time." in html
    js = client.get("/static/app.js").text
    assert "prefers-reduced-motion" in js
