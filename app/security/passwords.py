"""Password validation, hashing, and verification."""

from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


def validate_password(password: object) -> str:
    """Validate a new password and return it unchanged."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    password_length = len(password)
    if password_length < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"password must be at least {MIN_PASSWORD_LENGTH} characters"
        )
    if password_length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"password must be no more than {MAX_PASSWORD_LENGTH} characters"
        )
    return password


def hash_password(password: object) -> str:
    """Validate and hash a password with Werkzeug's scrypt implementation."""
    validated_password = validate_password(password)
    return generate_password_hash(validated_password, method="scrypt")


def verify_password(password: object, password_hash: object) -> bool:
    """Verify a password without changing its case or whitespace."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not isinstance(password_hash, str):
        raise TypeError("password_hash must be a string")

    # Bound verification work for inputs that could never be set by this utility.
    if len(password) > MAX_PASSWORD_LENGTH:
        return False

    try:
        return check_password_hash(password_hash, password)
    except ValueError:
        # A malformed stored hash should fail closed rather than authenticate.
        return False
