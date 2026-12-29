"""Signature registry and policy loader (overview.md section 6).

This is the only module that names a signature algorithm class. Everything
else refers to algorithms by ID and calls the four functions here.
"""

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

CONVENTIONAL = "conventional"
POST_QUANTUM = "post-quantum"

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY = {"required": ["ecdsa-p384", "ml-dsa-65"]}


@dataclass(frozen=True)
class Algorithm:
    id: str
    kind: str
    generate: Callable[[], Any]                    # () -> private key
    public_key_bytes: Callable[[Any], bytes]       # private key -> public key bytes
    sign: Callable[[Any, bytes], bytes]            # (private key, data) -> signature
    verify: Callable[[bytes, bytes, bytes], bool]  # (public key bytes, data, signature) -> valid?


def _verify_safely(check: Callable[[], None]) -> bool:
    """Run a library verify call; any failure means 'not valid', never an exception."""
    try:
        check()
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ECDSA P-384 with SHA-384, DER signatures, X9.62 uncompressed public point.
_P384 = ec.SECP384R1()
_ECDSA_SHA384 = ec.ECDSA(hashes.SHA384())


def _p384_public(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _p384_verify(public: bytes, data: bytes, signature: bytes) -> bool:
    return _verify_safely(
        lambda: ec.EllipticCurvePublicKey.from_encoded_point(_P384, public).verify(
            signature, data, _ECDSA_SHA384
        )
    )


def _mldsa(alg_id: str, private_cls, public_cls) -> Algorithm:
    return Algorithm(
        id=alg_id,
        kind=POST_QUANTUM,
        generate=private_cls.generate,
        public_key_bytes=lambda sk: sk.public_key().public_bytes_raw(),
        sign=lambda sk, data: sk.sign(data),
        verify=lambda pub, data, sig: _verify_safely(
            lambda: public_cls.from_public_bytes(pub).verify(sig, data)
        ),
    )


REGISTRY: dict[str, Algorithm] = {
    a.id: a
    for a in (
        Algorithm(
            id="ecdsa-p384",
            kind=CONVENTIONAL,
            generate=lambda: ec.generate_private_key(_P384),
            public_key_bytes=_p384_public,
            sign=lambda sk, data: sk.sign(data, _ECDSA_SHA384),
            verify=_p384_verify,
        ),
        _mldsa("ml-dsa-65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        _mldsa("ml-dsa-87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    )
}


# ---------------------------------------------------------------- policy

class PolicyError(Exception):
    """The policy file is missing or invalid. The gateway must reject everything."""


def policy_path() -> Path:
    return Path(os.environ.get("QSB_POLICY") or REPO_ROOT / "config" / "policy.json")


def validate_policy(policy: Any) -> list[str]:
    """Return the required IDs, conventional first, or raise PolicyError.

    A valid policy has exactly one conventional and one post-quantum ID, both
    in the registry. Conventional comes first so verification runs in the
    proposal's order: step 6 (ECDSA), then step 7 (ML-DSA).
    """
    if not isinstance(policy, dict):
        raise PolicyError("policy is not a JSON object")
    required = policy.get("required")
    if not isinstance(required, list) or len(required) != 2:
        raise PolicyError("'required' must list exactly two algorithm IDs")
    if not all(isinstance(a, str) and a in REGISTRY for a in required):
        raise PolicyError("'required' names an unknown algorithm")
    kinds = sorted(REGISTRY[a].kind for a in required)
    if kinds != sorted([CONVENTIONAL, POST_QUANTUM]):
        raise PolicyError("need exactly one conventional and one post-quantum ID")
    return sorted(required, key=lambda a: REGISTRY[a].kind != CONVENTIONAL)


def write_policy(policy: Any) -> list[str]:
    """Validate, then replace the policy file atomically (temp file + os.replace).

    An invalid policy raises PolicyError and leaves the file untouched, and a
    reader never sees a half-written file.
    """
    required = validate_policy(policy)
    path = policy_path()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            # Same layout as the committed config/policy.json, so a reset leaves git clean.
            f.write('{ "required": ' + json.dumps(required) + " }\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return required


def load_policy() -> list[str]:
    """Read the policy file fresh (called on every request). Raises PolicyError."""
    try:
        policy = json.loads(policy_path().read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyError(f"cannot read policy: {e}") from e
    return validate_policy(policy)
