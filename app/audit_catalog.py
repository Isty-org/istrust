


"""Адресуемый каталог событий аудита.

Каталог является машинно читаемой матрицей устойчивых ``action/status``.
Проверка в ``tests/test_audit_contracts.py`` разбирает все вызовы
``record_audit`` в приложении и не даёт добавить новый action молча.
Звёздочка в имени действия означает только динамический сегмент (например,
канал ``email``/``sms``), а не произвольное действие.
"""

from __future__ import annotations


from dataclasses import dataclass


AUDIT_STATUSES = frozenset({"success", "failed", "blocked", "neutral"})


@dataclass(frozen=True, slots=True)
class AuditEventDefinition:
    action_pattern: str
    statuses: frozenset[str]
    title: str

    def matches(self, action: str, status: str | None = None) -> bool:
        pattern_parts = self.action_pattern.split(".")
        action_parts = action.split(".")
        if len(pattern_parts) != len(action_parts) or any(
            pattern != "*" and pattern != actual for pattern, actual in zip(pattern_parts, action_parts)
        ):
            return False
        return status is None or status in self.statuses


def _event(action_pattern: str, statuses: set[str], title: str) -> AuditEventDefinition:
    unknown = statuses - AUDIT_STATUSES
    if unknown:
        raise ValueError(f"Неизвестные статусы аудита: {sorted(unknown)}")
    return AuditEventDefinition(action_pattern, frozenset(statuses), title)


# Список намеренно явный: читатель видит все устойчивые события, а AST-тест
# ниже обнаружит расхождение при добавлении нового вызова в коде.
AUDIT_EVENT_CATALOG: tuple[AuditEventDefinition, ...] = (
    _event("mail.suppression.release", {"success"}, "Явное восстановление почтового адреса"),
    _event("application_invitation.job.create", {"success"}, "Постановка приглашения"),
    _event("application_invitation.job.cancel", {"success"}, "Отмена приглашения"),
    _event("admin.invitation.policy.update", {"success"}, "Настройка приглашений приложения"),
    _event("admin.setup", {"success"}, "Первичная настройка администратора"),
    _event("admin.login", {"success", "failed"}, "Вход администратора"),
    _event("admin.login.mfa", {"failed"}, "Проверка MFA администратора"),

    _event("admin.session.revoke", {"success"}, "Завершение сеанса консоли"),
    _event("admin.webauthn.options", {"success", "failed", "blocked"}, "Подготовка passkey администратора"),
    _event("admin.webauthn.login", {"success", "failed", "blocked"}, "Вход администратора с passkey"),
    _event("admin.webauthn.register.options", {"success", "failed", "blocked"}, "Подготовка ключа администратора"),
    _event("admin.webauthn.register", {"success", "failed", "blocked"}, "Регистрация ключа администратора"),
    _event("admin.account.totp.setup", {"success"}, "Подготовка TOTP администратора"),
    _event("admin.account.totp.confirm", {"success"}, "Подтверждение TOTP администратора"),
    _event("admin.account.totp.revoke", {"success"}, "Отзыв TOTP администратора"),
    _event("admin.client.create", {"success"}, "Создание клиентского приложения"),
    _event("admin.client.update", {"success"}, "Изменение настроек клиентского приложения"),
    _event("admin.client.toggle", {"success"}, "Изменение состояния клиентского приложения"),
    _event("admin.client.delete", {"success"}, "Удаление клиентского приложения"),
    _event("admin.application_mail.grant.update", {"success"}, "Назначение почтовой аудитории сервисному клиенту"),
    _event("admin.user.toggle", {"success"}, "Изменение состояния пользователя"),
    _event("admin.user.update", {"success"}, "Изменение учётной записи пользователя"),
    _event("admin.user.client_access", {"success"}, "Назначение или отзыв доступа администратора к приложениям"),
    _event("admin.user.delete", {"success"}, "Необратимое удаление учётной записи пользователя"),
    _event("admin.webauthn.credential.revoke", {"success"}, "Отзыв ключа WebAuthn администратора"),
    _event("admin.mfa.backup_codes.revoke", {"success"}, "Отзыв резервных кодов администратора"),
    _event("admin.sms_provider.create", {"success"}, "Создание SMS-провайдера"),
    _event("admin.sms_provider.toggle", {"success"}, "Изменение состояния SMS-провайдера"),
    _event("admin.sms_provider.test", {"success", "failed"}, "Проверка SMS-провайдера"),
    _event("admin.provider.create", {"success"}, "Создание внешнего провайдера"),
    _event("admin.provider.discovery_preview", {"success"}, "Предпросмотр discovery внешнего провайдера"),
    _event("admin.provider.userinfo_preview", {"success"}, "Предпросмотр userinfo внешнего провайдера"),
    _event("admin.provider.create.wizard", {"success"}, "Создание OAuth-провайдера мастером"),
    _event("admin.provider.create.saml_wizard", {"success"}, "Создание SAML-провайдера мастером"),
    _event("admin.provider.create.esia_wizard", {"success"}, "Создание ЕСИА-провайдера мастером"),
    _event("admin.provider.toggle", {"success"}, "Изменение состояния внешнего провайдера"),
    _event("admin.provider.check", {"success", "failed"}, "Проверка внешнего провайдера"),
    _event("admin.provider.mfa", {"failed"}, "Отказ MFA перед изменением провайдера"),
    _event("admin.documents.update", {"success"}, "Изменение организационных документов"),
    _event("admin.settings.update", {"success"}, "Изменение общих настроек"),
    _event("admin.crypto.profile.create", {"success"}, "Создание криптографического профиля"),
    _event("admin.crypto.profile.toggle", {"success"}, "Изменение состояния криптопрофиля"),
    _event("admin.crypto.profile.check", {"success"}, "Проверка криптографического профиля"),
    _event("admin.mail_template.draft_saved", {"success"}, "Сохранение черновика письма"),
    _event("admin.mail_template.published", {"success"}, "Публикация шаблона письма"),
    _event("admin.mail_template.rolled_back", {"success"}, "Откат шаблона письма"),
    _event("admin.mail_template.test", {"success", "failed"}, "Тест шаблона письма"),
    _event("auth.login", {"success", "failed"}, "Прямой вход пользователя"),
    _event("auth.login.mfa_required", {"success"}, "Переход к MFA при входе"),
    _event("auth.mfa.verify", {"success", "failed", "blocked"}, "Проверка MFA пользователя"),
    _event("auth.mfa.confirmation", {"success", "failed"}, "Подтверждение права изменить факторы через API"),
    _event("auth.mfa.totp.setup", {"success"}, "Начало настройки TOTP через API"),
    _event("auth.mfa.totp.confirm", {"success"}, "Подтверждение TOTP пользователя"),
    _event("auth.mfa.backup_code.used", {"success"}, "Использование резервного кода"),
    _event("auth.mfa.backup_code.verify", {"failed", "blocked"}, "Проверка резервного кода"),
    _event("auth.mfa.backup_codes.generate", {"success"}, "Выпуск резервных кодов"),
    _event("auth.mfa.backup_codes.revoke", {"success"}, "Отзыв резервных кодов"),
    _event("auth.webauthn.register.options", {"success"}, "Подготовка регистрации WebAuthn"),
    _event("auth.webauthn.register", {"success", "failed"}, "Регистрация WebAuthn"),
    _event("auth.webauthn.login.options", {"success", "failed"}, "Подготовка входа WebAuthn"),
    _event("auth.webauthn.login", {"success", "failed", "blocked"}, "Вход WebAuthn"),
    _event("auth.webauthn.login.recovery_required", {"blocked"}, "Требование восстановления WebAuthn"),
    _event("auth.webauthn.sign_count_anomaly", {"blocked"}, "Аномалия счётчика WebAuthn"),
    _event("auth.webauthn.credential.rename", {"success"}, "Переименование ключа WebAuthn"),
    _event("auth.webauthn.credential.revoke", {"success"}, "Отзыв ключа WebAuthn"),
    _event("auth.password_reset.request", {"success", "failed", "blocked", "neutral"}, "Запрос сброса пароля"),
    _event("auth.password_reset.confirm", {"success"}, "Подтверждение сброса пароля"),
    _event("auth.password_change", {"success", "failed"}, "Изменение пароля"),
    _event("auth.magic_link.request", {"success", "failed", "blocked", "neutral"}, "Запрос ссылки входа"),
    _event("auth.magic_link.confirm", {"success"}, "Подтверждение ссылки входа"),
    _event("auth.email.verification.request", {"success", "failed", "blocked", "neutral"}, "Запрос ссылки подтверждения email"),
    _event("auth.otp.*.request", {"success", "failed", "blocked"}, "Запрос одноразового кода"),
    _event("auth.otp.*.confirm", {"success", "failed", "blocked"}, "Подтверждение одноразового кода"),
    _event("auth.email.verify", {"success"}, "Подтверждение email"),
    _event("auth.logout", {"success"}, "Выход пользователя"),
    _event("auth.refresh", {"success"}, "Обновление токена"),
    _event("auth.refresh.reuse_detected", {"blocked"}, "Повторное использование refresh-токена"),
    _event("auth.refresh.client_mismatch", {"blocked"}, "Несовпадение клиента refresh-токена"),
    _event("user.register", {"success"}, "Регистрация пользователя"),
    _event("auth.registration.isolate", {"success"}, "Изоляция прежних прав при подтверждении адреса"),
    _event("auth.registration.review", {"success"}, "Индивидуальная проверка регистрации"),
    _event("provisioning.user.create", {"success"}, "Создание учётной записи доверенным приложением"),
    _event("provisioning.password.reset", {"success"}, "Сброс пароля доверенным приложением"),
    _event("application_mail.job.create", {"success"}, "Создание технической рассылки приложения"),
    _event("application_mail.job.cancel", {"success"}, "Отмена технической рассылки приложения"),
    _event("application_mail.job.retry", {"success"}, "Повтор подтверждённых отказов рассылки"),
    _event("oauth.authorize", {"success"}, "Разрешение OAuth-запроса"),
    _event("oauth.token.authorization_code", {"success"}, "Обмен authorization code"),
    _event("oauth.token.refresh", {"success"}, "Обмен refresh-токена"),
    _event("oauth.token.refresh.reuse_detected", {"blocked"}, "Повторное использование OAuth refresh-токена"),
    _event("oauth.token.client_credentials", {"success"}, "Выдача client credentials"),
    _event("oauth.revoke", {"success"}, "Отзыв OAuth-токена"),
    _event("federation.callback", {"failed"}, "Ошибка федерационного callback"),
    _event("federation.login", {"success"}, "Федерационный вход"),
    _event("federation.link", {"success", "failed"}, "Привязка внешней личности"),
    _event("federation.unlink", {"success"}, "Отвязка внешней личности"),
    _event("saml.acs", {"failed"}, "Ошибка SAML ACS"),
    _event("saml.login", {"success"}, "Вход через SAML"),
    _event("saml.replay", {"failed"}, "Повтор SAML-утверждения"),
    _event("esia.callback", {"failed"}, "Ошибка ЕСИА callback"),
    _event("esia.login", {"success"}, "Вход через ЕСИА"),
    _event("esia.saml_callback", {"failed"}, "Ошибка ЕСИА SAML callback"),
    _event("esia.saml_replay", {"failed"}, "Повтор ЕСИА SAML-утверждения"),
    _event("ui.login", {"success", "failed"}, "Вход через hosted UI"),

    _event("ui.email.request", {"success"}, "Запрос hosted email-кода"),
    _event("ui.email.proof", {"failed"}, "Проверка hosted email-кода"),
    _event("ui.email.registration", {"success"}, "Создание аккаунта после proof и согласия"),
    _event("ui.email.confirm", {"success"}, "Подтверждение hosted email identity"),

    _event("ui.webauthn.options", {"success"}, "Подготовка веб-входа с passkey"),
    _event("ui.webauthn.login", {"success"}, "Веб-вход с passkey"),
    _event("ui.webauthn.mfa", {"failed", "blocked"}, "Второй шаг веб-входа с passkey"),
    _event("operator.auth_branding.update", {"success"}, "Настройка бренда технического кода"),
    _event("operator.auth_mail_design.update", {"success"}, "Выбор оформления письма с кодом"),
    _event("ui.register", {"success"}, "Регистрация через hosted UI"),
    _event("ui.password_reset.request", {"success", "failed", "blocked", "neutral"}, "Запрос сброса пароля через UI"),
    _event("ui.password_reset", {"success"}, "Подтверждение сброса пароля через UI"),
    _event("ui.magic_link.request", {"success", "failed", "blocked", "neutral"}, "Запрос ссылки через UI"),
    _event("ui.magic.login", {"success"}, "Вход по ссылке через UI"),
    _event("ui.otp.*.request", {"success", "failed", "blocked"}, "Запрос кода через UI"),
    _event("ui.otp.*.confirm", {"success", "failed", "blocked"}, "Подтверждение кода через UI"),
    _event("ui.password_change", {"success"}, "Изменение пароля через UI"),
    _event("ui.profile.update", {"success"}, "Изменение профиля"),
    _event("ui.account.export", {"success", "failed", "blocked"}, "Подготовка выгрузки данных аккаунта"),
    _event("ui.account.delete", {"success", "failed", "blocked"}, "Удаление собственного аккаунта"),
    _event("ui.profile.*.request", {"success", "failed"}, "Подтверждение нового контакта"),
    _event("ui.profile.phone.confirm", {"failed", "blocked"}, "Проверка нового телефона"),
    _event("ui.profile.contact.cancel", {"success"}, "Отмена изменения контакта"),
    _event("ui.mfa.requirement", {"success"}, "Настройка второго шага"),
    _event("oauth.consent.grant", {"success"}, "Выдача согласия сервису"),
    _event("ui.service.revoke", {"success"}, "Отзыв доступа к сервису"),
    _event("ui.step_up", {"success", "failed", "blocked"}, "Подтверждение важного действия"),
    _event("ui.session.revoke", {"success"}, "Завершение сеанса"),
    _event("ui.session.revoke_others", {"success"}, "Завершение остальных сеансов"),
    _event("ui.mfa.totp.setup", {"success"}, "Подготовка TOTP через UI"),
    _event("ui.mfa.totp.confirm", {"success"}, "Подтверждение TOTP через UI"),
    _event("ui.mfa.totp.revoke", {"success"}, "Отзыв TOTP через UI"),
    _event("ui.mfa.backup_codes.generate", {"success"}, "Выпуск резервных кодов через UI"),
    _event("ui.mfa.backup_codes.revoke", {"success"}, "Отзыв резервных кодов через UI"),
    _event("ui.external_identity.unlink", {"success"}, "Отвязка внешней личности через UI"),
    _event("ui.email.verify", {"success"}, "Подтверждение email через UI"),
    _event("ui.email.verification.request", {"success", "failed", "blocked", "neutral"}, "Запрос ссылки подтверждения email через UI"),
    _event("crypto.signed_operation.register", {"success"}, "Регистрация подписываемой операции"),
)


def find_audit_event(action: str, status: str | None = None) -> AuditEventDefinition | None:
    """Найти определение для события, включая динамические сегменты."""
    return next((event for event in AUDIT_EVENT_CATALOG if event.matches(action, status)), None)
