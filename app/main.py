"""FastAPI routes only. No cryptography here (overview.md sections 5 and 11).

Run with one worker: the last genuine payment is remembered in process memory.
    python -m uvicorn app.main:app --port 8000
"""

import logging
import re
import threading
from contextlib import asynccontextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictStr, field_validator

from app import attacker, customer, evidence, gateway, seed, store
from app.algorithms import DEFAULT_POLICY, REGISTRY, PolicyError, load_policy, write_policy

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

STATIC = Path(__file__).resolve().parent / "static"
ATTACKS = ("alter", "forge", "strip", "replay")

_lock = threading.Lock()
_last: dict = {"message": None, "envelope": None}  # the last genuine payment, for the attacks


def _forget() -> None:
    with _lock:
        _last.update(message=None, envelope=None)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed.seed()  # idempotent: creates missing keys and tables, keeps existing ones
    _forget()
    yield


app = FastAPI(title="Quantum-Safe Banking demo", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def _always_fresh_page(request, call_next):
    """The browser must recheck the page files on every load, so a changed page never shows stale."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


class PayRequest(BaseModel):
    to: StrictStr = Field(min_length=1, max_length=32)
    amount: StrictStr  # a string, never a float

    @field_validator("to")
    @classmethod
    def _account(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9-]{1,32}", value):
            raise ValueError("account must be letters, digits and dashes, like ACC-222")
        return value

    @field_validator("amount")
    @classmethod
    def _two_decimals(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[0-9]{1,13}(\.[0-9]{1,2})?", value):
            raise ValueError("amount must look like 50000 or 50000.00")
        amount = Decimal(value)
        if amount <= 0:
            raise ValueError("amount must be more than zero")
        return f"{amount:.2f}"


def _response(case: str, message: dict, envelope: bytes, result: gateway.Result,
              customer_timings: dict | None = None) -> dict:
    return {
        "case": case,
        "txn": message["txn"],
        "verdicts": {name: {"accepted": v.accepted, "reason": v.reason} for name, v in result.verdicts.items()},
        "steps": [{"name": s.name, "ok": s.ok} for s in result.steps],
        "sizes": {"signatures": {alg: len(sig) for alg, sig in message["sigs"].items()}, "envelope": len(envelope)},
        # Measured now by the customer app (sign, encrypt) and the gateway (decrypt, verify).
        "timings_ms": {**(customer_timings or {}), **result.timings_ms},
        # Real bytes from this message, for the "Live cryptography" panel. Display only.
        "evidence": evidence.describe(message, envelope),
    }


def _policy_view() -> dict:
    """The current policy, or why it is invalid, plus the algorithms the page can offer."""
    view = {"required": None, "valid": False, "error": None,
            "algorithms": [{"id": alg.id, "kind": alg.kind} for alg in REGISTRY.values()]}
    try:
        view.update(required=load_policy(), valid=True)
    except PolicyError as e:
        view["error"] = str(e) or "the policy file is missing or invalid"
    return view


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.post("/api/pay")
def pay(request: PayRequest) -> dict:
    """Create, sign, encrypt and submit a genuine payment from ACC-111. Remembered for the attacks."""
    timings: dict = {}
    try:
        message, envelope = customer.pay(request.to, request.amount, timings=timings)
    except PolicyError:
        raise HTTPException(409, "POLICY_INVALID: the bank's policy file is missing or invalid, "
                                 "so the customer app cannot sign.")
    result = gateway.submit(envelope)
    with _lock:
        _last.update(message=message, envelope=envelope)
    return _response("genuine", message, envelope, result, timings)


@app.post("/api/attack/{kind}")
def attack(kind: str) -> dict:
    """Simulated attack. The attacker was given the conventional private key."""
    if kind not in ATTACKS:
        raise HTTPException(404, f"unknown attack {kind!r}; use one of {', '.join(ATTACKS)}")
    with _lock:
        genuine, genuine_envelope = _last["message"], _last["envelope"]
    if genuine is None:
        raise HTTPException(409, "Send a genuine payment first: the attacks start from it.")
    if kind == "replay":
        message, envelope = genuine, attacker.replay(genuine_envelope)
    else:
        message, envelope = getattr(attacker, kind)(genuine)
    return _response(kind, message, envelope, gateway.submit(envelope))


@app.get("/api/policy")
def get_policy() -> dict:
    return _policy_view()


@app.put("/api/policy")
def put_policy(policy: Any = Body(None)) -> dict:
    """Swap the algorithms. Takes effect on the next payment, without a restart.
    An invalid policy is a 400 and is not written."""
    try:
        write_policy(policy)
    except PolicyError as e:
        raise HTTPException(400, f"POLICY_INVALID: {e}" if str(e) else "POLICY_INVALID")
    return _policy_view()


@app.get("/api/ledger")
def ledger() -> list[dict]:
    return store.list_ledger()


@app.get("/api/rejections")
def rejections() -> list[dict]:
    return store.list_rejections()


@app.post("/api/reset")
def reset() -> dict:
    """Clear the ledger, nonces, rejections and remembered payment; restore the default policy; keep keys."""
    store.clear_records()
    write_policy(DEFAULT_POLICY)
    _forget()
    return {"ok": True, "policy": DEFAULT_POLICY}
