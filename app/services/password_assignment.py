"""The only path to a newly chosen or provisioned user password."""

from secrets import token_urlsafe

from app.config import get_settings
from app.services.password_hashing import hash_user_password
from app.services.password_policy import PasswordCheckUnavailable, PasswordPolicyError, validate_password_strength


def new_password_hash(password: str, *, email: str | None = None, username: str | None = None) -> str:
    validate_password_strength(password, email=email, username=username)
    return hash_user_password(password)


def temporary_password(*, email: str | None, username: str | None) -> tuple[str, str]:
    length = max(32, get_settings().password_min_length)
    for _ in range(4):
        value = token_urlsafe((3 * length + 3) // 4)[:length]
        try:
            return value, new_password_hash(value, email=email, username=username)
        except PasswordCheckUnavailable:
            raise
        except PasswordPolicyError:
            continue
    raise PasswordCheckUnavailable()
