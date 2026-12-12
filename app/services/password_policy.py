"""Policy for setting a human password. Existing credential verification remains independent."""

import unicodedata

from app.config import get_settings
from app.services.password_blocklist import BlocklistUnavailable, entries, lookup_key


class PasswordPolicyError(ValueError):
    """Safe user-facing reason. Never include the submitted credential or identifier."""

    status_code = 400


class PasswordCheckUnavailable(PasswordPolicyError):
    status_code = 503

    def __init__(self) -> None:
        super().__init__("Проверка нового пароля временно недоступна. Попробуйте позже.")


def normalize_new_password(password: str) -> str:
    return unicodedata.normalize("NFC", password)


def validate_password_strength(password: str, *, email: str | None = None,
                               username: str | None = None, min_length: int | None = None) -> None:
    settings = get_settings()
    floor = max(15, settings.password_min_length, min_length or 0)
    if len(password) > 1024:
        raise PasswordPolicyError("Пароль слишком длинный")
    normalized = normalize_new_password(password)
    if len(normalized) < floor:
        raise PasswordPolicyError(f"Пароль должен быть не короче {floor} символов")
    if len(normalized) > 1024:
        raise PasswordPolicyError("Пароль слишком длинный")
    try:
        candidate = lookup_key(normalized)
        known = entries()
    except UnicodeEncodeError:
        raise PasswordPolicyError("Пароль содержит недопустимую последовательность Unicode") from None
    except BlocklistUnavailable:
        raise PasswordCheckUnavailable() from None
    contextual = (username, email, (email or "").partition("@")[0], settings.app_name)
    if candidate in known or any(candidate == lookup_key(value) for value in contextual if value):
        raise PasswordPolicyError("Этот пароль легко угадать. Выберите другую длинную фразу или используйте менеджер паролей.")
