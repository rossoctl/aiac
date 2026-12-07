"""Unit tests for aiac.shared.secrets: a secret from a file or the environment, never shown."""

from aiac.shared.secrets import secret_from_env

VALUE = "test-secret-value-3a9d"


def test_the_file_wins_over_the_env_and_is_read_again(monkeypatch, tmp_path):
    path = tmp_path / "token"
    path.write_text(VALUE + "\n")
    monkeypatch.setenv("AIAC_TEST_TOKEN", "from-env")
    monkeypatch.setenv("AIAC_TEST_TOKEN_FILE", str(path))
    secret = secret_from_env("AIAC_TEST_TOKEN")
    assert secret.value() == VALUE and secret.is_set
    path.write_text("rotated")
    assert secret.value() == "rotated"
    assert secret.source == f"file {path}"


def test_the_env_value_is_used_without_a_file_and_never_shown(monkeypatch):
    monkeypatch.delenv("AIAC_TEST_TOKEN_FILE", raising=False)
    monkeypatch.setenv("AIAC_TEST_TOKEN", VALUE)
    secret = secret_from_env("AIAC_TEST_TOKEN")
    assert secret.value() == VALUE
    assert VALUE not in repr(secret) and VALUE not in str(secret) and VALUE not in secret.source


def test_unset_is_empty(monkeypatch):
    monkeypatch.delenv("AIAC_TEST_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AIAC_TEST_TOKEN", raising=False)
    secret = secret_from_env("AIAC_TEST_TOKEN")
    assert not secret.is_set and secret.value() == "" and secret.source == "unset"
