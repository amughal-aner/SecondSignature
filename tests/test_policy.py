"""The policy file decides the required algorithms; anything invalid raises PolicyError."""

import json

import pytest

from app.algorithms import DEFAULT_POLICY, REPO_ROOT, PolicyError, load_policy


def write(path, content):
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def test_default_policy_loads(policy_file):
    assert load_policy() == ["ecdsa-p384", "ml-dsa-65"]


def test_ml_dsa_87_policy_loads(policy_file):
    write(policy_file, {"required": ["ecdsa-p384", "ml-dsa-87"]})
    assert load_policy() == ["ecdsa-p384", "ml-dsa-87"]


def test_conventional_is_always_checked_first(policy_file):
    write(policy_file, {"required": ["ml-dsa-65", "ecdsa-p384"]})
    assert load_policy() == ["ecdsa-p384", "ml-dsa-65"]


def test_file_is_read_fresh_each_time(policy_file):
    assert load_policy()[1] == "ml-dsa-65"
    write(policy_file, {"required": ["ecdsa-p384", "ml-dsa-87"]})
    assert load_policy()[1] == "ml-dsa-87"


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        "[]",
        {},
        {"required": "ecdsa-p384"},
        {"required": []},
        {"required": ["ecdsa-p384"]},
        {"required": ["ml-dsa-65"]},
        {"required": ["ml-dsa-65", "ml-dsa-87"]},
        {"required": ["ecdsa-p384", "ecdsa-p384"]},
        {"required": ["ml-dsa-65", "ml-dsa-65"]},
        {"required": ["ecdsa-p384", "ml-dsa-44"]},
        {"required": ["ecdsa-p384", "ml-dsa-65", "ml-dsa-87"]},
        {"required": ["ecdsa-p384", 65]},
    ],
)
def test_invalid_policy_raises(policy_file, content):
    write(policy_file, content)
    with pytest.raises(PolicyError):
        load_policy()


def test_write_policy_replaces_the_file_atomically(policy_file):
    from app.algorithms import write_policy
    assert write_policy({"required": ["ml-dsa-87", "ecdsa-p384"]}) == ["ecdsa-p384", "ml-dsa-87"]
    assert load_policy() == ["ecdsa-p384", "ml-dsa-87"]
    assert [p.name for p in policy_file.parent.iterdir() if p.suffix == ".tmp"] == []


def test_writing_the_default_policy_matches_the_committed_file_byte_for_byte(policy_file):
    from app.algorithms import REPO_ROOT, write_policy
    write_policy(DEFAULT_POLICY)
    assert policy_file.read_bytes() == (REPO_ROOT / "config" / "policy.json").read_bytes()


@pytest.mark.parametrize("bad", [{"required": ["ecdsa-p384"]}, {"required": "x"}, [], None])
def test_write_policy_refuses_invalid_and_leaves_the_file_alone(policy_file, bad):
    from app.algorithms import write_policy
    before = policy_file.read_text(encoding="utf-8")
    with pytest.raises(PolicyError):
        write_policy(bad)
    assert policy_file.read_text(encoding="utf-8") == before


def test_missing_policy_file_raises(policy_file):
    policy_file.unlink()
    with pytest.raises(PolicyError):
        load_policy()


def test_repo_policy_file_is_the_default():
    repo_policy = json.loads((REPO_ROOT / "config" / "policy.json").read_text(encoding="utf-8"))
    assert repo_policy == DEFAULT_POLICY
