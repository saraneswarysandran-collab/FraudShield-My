from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError


# Password hashing configuration
password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2
)


def hash_password(password: str) -> str:
    """
    Securely hash a password using Argon2.
    """

    return password_hasher.hash(password)


def verify_password(
    password: str,
    hashed_password: str
) -> bool:
    """
    Verify a password against its stored Argon2 hash.
    """

    try:
        return password_hasher.verify(
            hashed_password,
            password
        )

    except (VerifyMismatchError, VerificationError):
        return False


def password_needs_rehash(hashed_password: str) -> bool:
    """
    Check whether the password hash needs updating.
    """

    return password_hasher.check_needs_rehash(
        hashed_password
    )