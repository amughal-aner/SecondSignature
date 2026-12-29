"""Bank gateway: the strict check (ours) and two comparison checks (overview.md section 9).

Only the strict check writes, to the ledger, nonce and rejection tables. The
conventional and lenient checks run on the same decrypted message for
display, never write and never check replays.

Security rules (section 3): the policy file decides which signatures are
required; public keys come only from the public_keys table; any error means
reject; the nonce is recorded only after every signature verifies, in the
same transaction as the ledger row.
"""

import logging
import time
from dataclasses import dataclass, field

from app import channel, store
from app.algorithms import CONVENTIONAL, REGISTRY, PolicyError, load_policy
from app.messages import MessageError, SignedMessage, encode_message, parse_message, signed_bytes

log = logging.getLogger("qsb.gateway")

DECRYPT_FAILED = "DECRYPT_FAILED"
MALFORMED = "MALFORMED"
POLICY_INVALID = "POLICY_INVALID"
REPLAY = "REPLAY"
INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    reason: str | None = None


ACCEPTED = Verdict(True)


@dataclass(frozen=True)
class Step:
    name: str
    ok: bool


@dataclass
class Result:
    verdicts: dict[str, Verdict]  # "conventional", "lenient", "strict"
    steps: list[Step] = field(default_factory=list)  # the strict check's steps, up to the first failure
    txn: dict | None = None
    # Measured now, in milliseconds: "decrypt", and "verify" per algorithm for the strict
    # check's verifications that actually ran. For display only; never used in a decision.
    timings_ms: dict = field(default_factory=dict)


def _ms_since(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 3)


class _Reject(Exception):
    def __init__(self, reason: str, message: SignedMessage | None = None):
        super().__init__(reason)
        self.reason = reason
        self.message = message


# ---------------------------------------------------------------- entry point

def submit(envelope: bytes, bank_keys=None) -> Result:
    """Run all three checks on one envelope. Never raises; any error is a rejection."""
    steps: list[Step] = []
    timings: dict = {}
    try:
        message, policy = _open(envelope, bank_keys, steps, timings)
    except _Reject as r:
        return _shared_failure(r.reason, steps, r.message, timings)
    except Exception:
        log.exception("gateway error before signature checks")
        return _shared_failure(INTERNAL_ERROR, steps, None, timings)

    return Result(
        verdicts={
            "conventional": _safely(conventional_check, message, policy),
            "lenient": _safely(lenient_check, message, policy),
            "strict": _strict(message, policy, steps, timings),
        },
        steps=steps,
        txn=message.txn,
        timings_ms=timings,
    )


def _shared_failure(reason: str, steps: list[Step], message: SignedMessage | None, timings: dict) -> Result:
    """Before signatures are checked, all three checks report the same reason (section 13)."""
    txn = message.txn if message else None
    _log_rejection(txn, reason)
    verdict = Verdict(False, reason)
    return Result({"conventional": verdict, "lenient": verdict, "strict": verdict}, steps, txn, timings)


def _open(envelope: bytes, bank_keys, steps: list[Step], timings: dict) -> tuple[SignedMessage, list[str]]:
    """Steps 4 and 5: decrypt, parse, load the policy. Stops at the first failure."""
    keys = bank_keys if bank_keys is not None else channel.load_bank_private_keys()
    start = time.perf_counter()
    try:
        raw = channel.open_envelope(envelope, keys)
    except channel.ChannelError:
        timings["decrypt"] = _ms_since(start)
        steps.append(Step("Decrypt", False))
        raise _Reject(DECRYPT_FAILED)
    timings["decrypt"] = _ms_since(start)
    steps.append(Step("Decrypt", True))

    try:
        message = parse_message(raw)
    except MessageError:
        steps.append(Step("Parse", False))
        raise _Reject(MALFORMED)
    steps.append(Step("Parse", True))

    try:
        policy = load_policy()
    except PolicyError:
        steps.append(Step("Policy", False))
        raise _Reject(POLICY_INVALID, message)
    steps.append(Step("Policy", True))
    return message, policy


# ---------------------------------------------------------------- strict check (ours)

def _strict(message: SignedMessage, policy: list[str], steps: list[Step], timings: dict) -> Verdict:
    timings["verify"] = {}
    try:
        verdict = _strict_signatures_and_record(message, policy, steps, timings["verify"])
    except Exception:
        log.exception("strict check error")
        verdict = Verdict(False, INTERNAL_ERROR)
    if not verdict.accepted:
        _log_rejection(message.txn, verdict.reason)
    return verdict


def _strict_signatures_and_record(message: SignedMessage, policy: list[str], steps: list[Step],
                                  verify_ms: dict) -> Verdict:
    # Step 5: every signature the bank's policy requires is present. The message's
    # own algs list never lowers the requirement; extra signatures are ignored.
    for alg in policy:
        if alg not in message.sigs:
            steps.append(Step("Signatures present", False))
            return Verdict(False, f"MISSING_SIGNATURE:{alg}")
    steps.append(Step("Signatures present", True))

    # Steps 6 and 7: a registered key exists for the sender, from the table only.
    keys = {}
    for alg in policy:
        keys[alg] = store.get_public_key(message.txn["from"], alg)
        if keys[alg] is None:
            steps.append(Step("Keys registered", False))
            return Verdict(False, f"UNKNOWN_KEY:{alg}")
    steps.append(Step("Keys registered", True))

    data = signed_bytes(message.algs, message.txn)
    for alg in policy:
        start = time.perf_counter()
        ok = REGISTRY[alg].verify(keys[alg], data, message.sigs[alg])
        verify_ms[alg] = _ms_since(start)
        steps.append(Step(f"Verify {alg}", ok))
        if not ok:
            return Verdict(False, f"BAD_SIGNATURE:{alg}")

    # Step 8: only now record the nonce, together with the ledger row.
    body = encode_message(message.txn, message.algs, message.sigs).decode()
    recorded = store.record_acceptance(message.txn["from"], message.txn["nonce"], message.txn["id"], body)
    steps.append(Step("Nonce unused", recorded))
    return ACCEPTED if recorded else Verdict(False, REPLAY)


# ---------------------------------------------------------------- comparison checks (display only)

def conventional_check(message: SignedMessage, policy: list[str]) -> Verdict:
    """Comparison only: the policy's conventional signature is present and valid. Never writes."""
    alg = next(a for a in policy if REGISTRY[a].kind == CONVENTIONAL)
    return _check_one(message, alg, signed_bytes(message.algs, message.txn))


def lenient_check(message: SignedMessage, policy: list[str]) -> Verdict:
    """Comparison only, deliberately flawed: at least one policy signature is present,
    and every present one is valid. A missing signature is not noticed. Never writes."""
    present = [a for a in policy if a in message.sigs]
    if not present:
        return Verdict(False, f"MISSING_SIGNATURE:{policy[0]}")
    data = signed_bytes(message.algs, message.txn)
    for alg in present:
        verdict = _check_one(message, alg, data)
        if not verdict.accepted:
            return verdict
    return ACCEPTED


def _check_one(message: SignedMessage, alg: str, data: bytes) -> Verdict:
    if alg not in message.sigs:
        return Verdict(False, f"MISSING_SIGNATURE:{alg}")
    key = store.get_public_key(message.txn["from"], alg)
    if key is None:
        return Verdict(False, f"UNKNOWN_KEY:{alg}")
    if not REGISTRY[alg].verify(key, data, message.sigs[alg]):
        return Verdict(False, f"BAD_SIGNATURE:{alg}")
    return ACCEPTED


def _safely(check, message: SignedMessage, policy: list[str]) -> Verdict:
    try:
        return check(message, policy)
    except Exception:
        log.exception("%s error", check.__name__)
        return Verdict(False, INTERNAL_ERROR)


def _log_rejection(txn: dict | None, reason: str) -> None:
    log.info("rejected %s: %s", txn["id"] if txn else "-", reason)
    try:
        store.log_rejection(txn["id"] if txn else None, reason)
    except Exception:
        log.exception("could not record rejection")  # still rejected: fail closed
