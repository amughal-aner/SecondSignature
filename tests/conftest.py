import json

import pytest

from app.algorithms import DEFAULT_POLICY


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets its own data folder and policy file; data/ and config/ are never touched."""
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(DEFAULT_POLICY), encoding="utf-8")
    monkeypatch.setenv("QSB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("QSB_POLICY", str(policy))
    return tmp_path


@pytest.fixture
def policy_file(isolated):
    return isolated / "policy.json"


@pytest.fixture
def seeded(isolated):
    from app.seed import seed

    return seed()
