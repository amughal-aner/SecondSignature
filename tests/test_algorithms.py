"""The signature registry signs and verifies with the sizes in overview.md section 6."""

import pytest

from app.algorithms import CONVENTIONAL, POST_QUANTUM, REGISTRY

DATA = b'{"domain":"qsb-txn-v1"}'

SIZES = {  # alg: (public key bytes, allowed signature lengths)
    "ecdsa-p384": (97, range(101, 105)),
    "ml-dsa-65": (1952, range(3309, 3310)),
    "ml-dsa-87": (2592, range(4627, 4628)),
}


def test_registry_has_exactly_the_three_algorithms_with_their_kinds():
    assert {a: REGISTRY[a].kind for a in REGISTRY} == {
        "ecdsa-p384": CONVENTIONAL,
        "ml-dsa-65": POST_QUANTUM,
        "ml-dsa-87": POST_QUANTUM,
    }


@pytest.mark.parametrize("alg_id", SIZES)
def test_sign_then_verify(alg_id):
    alg = REGISTRY[alg_id]
    key = alg.generate()
    assert alg.verify(alg.public_key_bytes(key), DATA, alg.sign(key, DATA))


@pytest.mark.parametrize("alg_id", SIZES)
def test_changed_data_fails(alg_id):
    alg = REGISTRY[alg_id]
    key = alg.generate()
    sig = alg.sign(key, DATA)
    assert not alg.verify(alg.public_key_bytes(key), DATA + b" ", sig)


@pytest.mark.parametrize("alg_id", SIZES)
def test_someone_elses_key_fails(alg_id):
    alg = REGISTRY[alg_id]
    signer, other = alg.generate(), alg.generate()
    assert not alg.verify(alg.public_key_bytes(other), DATA, alg.sign(signer, DATA))


@pytest.mark.parametrize("alg_id", SIZES)
def test_garbage_key_or_signature_is_invalid_not_an_exception(alg_id):
    alg = REGISTRY[alg_id]
    key = alg.generate()
    pub, sig = alg.public_key_bytes(key), alg.sign(key, DATA)
    assert not alg.verify(pub[:-1], DATA, sig)
    assert not alg.verify(pub, DATA, sig[:-1])
    assert not alg.verify(pub, DATA, b"")
    assert not alg.verify(b"", DATA, sig)


@pytest.mark.parametrize("alg_id", SIZES)
def test_sizes_match_overview(alg_id):
    alg = REGISTRY[alg_id]
    pub_len, sig_lens = SIZES[alg_id]
    key = alg.generate()
    assert len(alg.public_key_bytes(key)) == pub_len
    for _ in range(50):
        assert len(alg.sign(key, DATA)) in sig_lens


def test_p384_public_key_is_uncompressed_point():
    alg = REGISTRY["ecdsa-p384"]
    assert alg.public_key_bytes(alg.generate())[0] == 0x04


def test_ml_dsa_65_key_does_not_verify_as_ml_dsa_87():
    a65, a87 = REGISTRY["ml-dsa-65"], REGISTRY["ml-dsa-87"]
    key = a65.generate()
    assert not a87.verify(a65.public_key_bytes(key), DATA, a65.sign(key, DATA))
