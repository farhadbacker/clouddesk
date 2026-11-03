"""Tests for CloudDesk password utilities."""

import pytest

from app.security.passwords import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    hash_password,
    validate_password,
    verify_password,
)


def test_rejects_password_shorter_than_minimum() -> None:
    with pytest.raises(ValueError, match="at least 12"):
        validate_password("x" * (MIN_PASSWORD_LENGTH - 1))


def test_rejects_password_longer_than_maximum() -> None:
    with pytest.raises(ValueError, match="no more than 128"):
        validate_password("x" * (MAX_PASSWORD_LENGTH + 1))


@pytest.mark.parametrize(
    "password",
    ["a" * MIN_PASSWORD_LENGTH, "b" * MAX_PASSWORD_LENGTH],
)
def test_accepts_minimum_and_maximum_lengths(password: str) -> None:
    assert validate_password(password) == password
    password_hash = hash_password(password)
    assert verify_password(password, password_hash)


def test_correct_password_verifies_and_incorrect_password_does_not() -> None:
    password = "Case Sensitive Passphrase 7!"
    password_hash = hash_password(password)

    assert verify_password(password, password_hash)
    assert not verify_password("case sensitive passphrase 7!", password_hash)


def test_password_whitespace_is_preserved() -> None:
    password = "  Exact Password Text  "
    password_hash = hash_password(password)

    assert verify_password(password, password_hash)
    assert not verify_password(password.strip(), password_hash)


def test_identical_passwords_receive_different_salted_hashes() -> None:
    password = "Same password text"
    first_hash = hash_password(password)
    second_hash = hash_password(password)

    assert first_hash != second_hash
    assert verify_password(password, first_hash)
    assert verify_password(password, second_hash)


@pytest.mark.parametrize("password", [None, 123, b"password"])
def test_rejects_non_string_password_inputs(password: object) -> None:
    with pytest.raises(TypeError, match="password must be a string"):
        validate_password(password)
    with pytest.raises(TypeError, match="password must be a string"):
        hash_password(password)
    with pytest.raises(TypeError, match="password must be a string"):
        verify_password(password, "not-a-real-hash")


def test_rejects_non_string_hash_input() -> None:
    with pytest.raises(TypeError, match="password_hash must be a string"):
        verify_password("a valid but unrelated password", None)


def test_password_helpers_do_not_log_or_print_sensitive_values(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    password = "Do not expose this password 42!"
    password_hash = hash_password(password)
    verify_password(password, password_hash)

    captured = capsys.readouterr()
    assert password not in caplog.text
    assert password_hash not in caplog.text
    assert password not in captured.out
    assert password_hash not in captured.out
    assert password not in captured.err
    assert password_hash not in captured.err
