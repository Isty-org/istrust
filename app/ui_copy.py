from __future__ import annotations




from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuthMethodCopy:
    key: str
    label: str
    technical_name: str
    short_description: str
    required_setup: str
    optional_setup: str
    external_steps: str
    risk_note: str
    user_visible_result: str
    setup_url: str


AUTH_METHODS: dict[str, AuthMethodCopy] = {
    "password": AuthMethodCopy(
        key="password",
        label="Пароль",
        technical_name="password",
        short_description="Пользователь входит по email, телефону или логину и паролю.",
        required_setup="Политика длины пароля и ограничение частоты попыток уже включены сервисом.",
        optional_setup="Добавьте второй фактор для администраторов и важных пользователей.",
        external_steps="Внешних сервисов не требуется.",
        risk_note="Пароль проще украсть или подобрать, поэтому не оставляйте его единственной защитой для админов.",
        user_visible_result="На странице входа останется поле пароля.",
        setup_url="/admin/settings#basic",
    ),
    "magic_link": AuthMethodCopy(
        key="magic_link",
        label="Ссылка на email",
        technical_name="magic_link",
        short_description="Пользователь получает одноразовую ссылку и входит без запоминания пароля.",
        required_setup="Нужна рабочая отправка email.",
        optional_setup="Настройте короткий срок действия ссылки и нейтральные тексты писем.",
        external_steps="Проверьте SMTP или почтовый шлюз.",
        risk_note="Если почта пользователя скомпрометирована, вход тоже под угрозой.",
        user_visible_result="Появится сценарий запроса ссылки на email.",
        setup_url="/admin/integration-guide",
    ),
    "email_otp": AuthMethodCopy(
        key="email_otp",
        label="Код на email",
        technical_name="email_otp",
        short_description="Пользователь получает короткий одноразовый код на почту.",
        required_setup="Нужна рабочая отправка email.",
        optional_setup="Подберите срок действия кода и лимит попыток под поддержку.",
        external_steps="Проверьте SMTP или почтовый шлюз.",
        risk_note="Код нельзя писать в журналы и показывать повторно.",
        user_visible_result="Появится страница ввода email-кода.",
        setup_url="/admin/integration-guide",
    ),
    "sms_otp": AuthMethodCopy(
        key="sms_otp",
        label="Код по SMS",
        technical_name="sms_otp",
        short_description="Пользователь получает одноразовый код на телефон.",
        required_setup="Нужен опубликованный SMS-провайдер с успешной тестовой отправкой.",
        optional_setup="Ограничьте регионы, дневной бюджет и цену одного сообщения.",
        external_steps="Заключите договор с SMS-поставщиком и получите адрес API, секрет, шаблон.",
        risk_note="SMS зависит от оператора связи и не должен быть единственным фактором для админов.",
        user_visible_result="Появится вход или регистрация по телефону, если включена политика.",
        setup_url="/admin/sms",
    ),
    "totp": AuthMethodCopy(
        key="totp",
        label="Код из приложения",
        technical_name="TOTP",
        short_description="Пользователь вводит код из приложения-аутентификатора.",
        required_setup="Нужны включённые резервные коды или другой понятный способ восстановления.",
        optional_setup="Сделайте TOTP обязательным для администраторов.",
        external_steps="Пользователь сам добавляет код в приложение вроде Yandex Key, Google Authenticator или аналога.",
        risk_note="Без резервных кодов пользователь может потерять доступ при потере телефона.",
        user_visible_result="В кабинете безопасности появится настройка кода из приложения.",
        setup_url="/admin/settings#backup",
    ),
    "oauth2_oidc_provider": AuthMethodCopy(
        key="oauth2_oidc_provider",
        label="Вход для ваших сервисов",
        technical_name="OAuth2/OIDC issuer",
        short_description="{provider_name} становится единой точкой входа для ваших сервисов.",
        required_setup="Нужно создать сервис и указать точный адрес возврата.",
        optional_setup="Добавьте отдельные клиенты для разработки, теста и промышленной среды.",
        external_steps="В подключаемом приложении настройте переход на /oauth/authorize и обработчик callback.",
        risk_note="Неверный адрес возврата блокирует вход или создаёт риск подмены ответа.",
        user_visible_result="Пользователь будет входить на hosted login {provider_name} и возвращаться в продукт.",
        setup_url="/admin/clients",
    ),
    "client_credentials": AuthMethodCopy(
        key="client_credentials",
        label="Вход сервиса без человека",
        technical_name="client_credentials",
        short_description="Серверный сервис получает токен без участия пользователя.",
        required_setup="Нужен серверный клиент, который умеет безопасно хранить секрет.",
        optional_setup="Ограничьте права такого клиента минимальным набором.",
        external_steps="Передайте секрет только в защищённое хранилище подключаемого backend.",
        risk_note="Не используйте этот способ в браузере или мобильном приложении.",
        user_visible_result="Обычный пользователь этого способа не видит.",
        setup_url="/admin/clients",
    ),
    "external_oidc_adapter": AuthMethodCopy(
        key="external_oidc_adapter",
        label="Вход через другой сервис",
        technical_name="External OIDC/OAuth2",
        short_description="Пользователь входит через внешний сервис идентификации.",
        required_setup="Нужен провайдер с client ID, секретом, endpoint-ами и проверкой metadata.",
        optional_setup="Настройте доверие к email и автопривязку только после проверки источника.",
        external_steps="Создайте приложение на стороне внешнего провайдера и внесите callback {provider_name}.",
        risk_note="Публикуйте провайдера только после тестового входа.",
        user_visible_result="На странице входа появится кнопка внешнего сервиса.",
        setup_url="/admin/providers#oidc",
    ),
    "saml_adapter": AuthMethodCopy(
        key="saml_adapter",
        label="Корпоративный SAML-вход",
        technical_name="SAML 2.0",
        short_description="Пользователь входит через корпоративную систему единого входа.",
        required_setup="Нужны metadata IdP, сертификаты и передача SP metadata владельцу IdP.",
        optional_setup="Оставьте требования подписи Response и Assertion включёнными.",
        external_steps="Владелец IdP должен добавить ACS URL и metadata {provider_name}.",
        risk_note="Нельзя доверять неподписанным SAML-ответам без отдельного security review.",
        user_visible_result="На странице входа появится корпоративная кнопка.",
        setup_url="/admin/providers#saml",
    ),
    "esia_adapter": AuthMethodCopy(
        key="esia_adapter",
        label="Госуслуги",
        technical_name="ЕСИА",
        short_description="Пользователь входит через ЕСИА/Госуслуги.",
        required_setup="Нужны заявка, контур, сертификаты, основание обработки ПДн и успешная проверка.",
        optional_setup="Разделите тестовый и промышленный контуры.",
        external_steps="Зарегистрируйте ИС на стороне ЕСИА и получите параметры подключения.",
        risk_note="Тестовый контур нельзя публиковать для реальных пользователей.",
        user_visible_result="На странице входа появится кнопка Госуслуг.",
        setup_url="/admin/providers#esia",
    ),
    "webauthn_passkeys_adapter": AuthMethodCopy(
        key="webauthn_passkeys_adapter",
        label="Ключ входа на устройстве",
        technical_name="Passkeys/WebAuthn",
        short_description="Пользователь входит или подтверждает вход ключом устройства.",
        required_setup="Нужно правильно указать RP ID и разрешённые origin.",
        optional_setup="Разрешите синхронизируемые ключи, если это подходит модели угроз.",
        external_steps="Внешний сервис не нужен, но браузер должен видеть правильный домен.",
        risk_note="Неверный origin сделает регистрацию ключа невозможной.",
        user_visible_result="В кабинете безопасности появится настройка ключей входа.",
        setup_url="/admin/settings#webauthn",
    ),
}


AUTH_METHOD_GROUPS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "person",
        "Вход человека",
        "Пароль и одноразовые способы, которые человек использует сам.",
        ("password", "magic_link", "email_otp", "sms_otp"),
    ),
    (
        "protection",
        "Защита учётной записи",
        "Дополнительное подтверждение и ключи устройства.",
        ("totp", "webauthn_passkeys_adapter"),
    ),
    (
        "external",
        "Внешние сервисы",
        "Вход через провайдера идентификации или государственный сервис.",
        ("external_oidc_adapter", "saml_adapter", "esia_adapter"),
    ),
    (
        "integrations",
        "Для приложений и сервисов",
        "Подключение продуктов и обмен между серверными сервисами.",
        ("oauth2_oidc_provider", "client_credentials"),
    ),
)


def auth_method_copy(method: str) -> AuthMethodCopy:
    return AUTH_METHODS.get(
        method,
        AuthMethodCopy(
            key=method,
            label=method,
            technical_name=method,
            short_description="Метод входа из конфигурации сервиса.",
            required_setup="Проверьте техническую документацию этого метода.",
            optional_setup="Не включайте метод без понятного сценария использования.",
            external_steps="Зависит от метода.",
            risk_note="Проверьте модель угроз перед публикацией.",
            user_visible_result="Зависит от метода.",
            setup_url="/admin/settings",
        ),
    )


def auth_method_cards(enabled_methods: list[str] | set[str], readiness: dict[str, str] | None = None) -> list[dict[str, Any]]:
    enabled = set(enabled_methods)
    readiness = readiness or {}
    cards: list[dict[str, Any]] = []
    ordered = [key for key in AUTH_METHODS if key in enabled or key in readiness]
    ordered.extend(sorted(enabled - set(ordered)))
    for key in ordered:
        copy = auth_method_copy(key)
        status = readiness.get(key, "включено" if key in enabled else "выключено")
        cards.append({"method": copy, "enabled": key in enabled, "status": status})
    return cards



def grouped_auth_method_cards(
    enabled_methods: list[str] | set[str], readiness: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """Present every configured method once, including future methods outside the known groups."""

    cards = auth_method_cards(enabled_methods, readiness)
    by_key = {card["method"].key: card for card in cards}
    groups: list[dict[str, Any]] = []
    assigned: set[str] = set()
    for key, title, description, method_keys in AUTH_METHOD_GROUPS:
        members = [by_key[method_key] for method_key in method_keys if method_key in by_key]
        if members:
            groups.append({"key": key, "title": title, "description": description, "cards": members})
            assigned.update(card["method"].key for card in members)
    other = [card for card in cards if card["method"].key not in assigned]
    if other:
        groups.append(
            {
                "key": "other",
                "title": "Другие методы",
                "description": "Дополнительные способы из конфигурации сервиса.",
                "cards": other,
            }
        )
    return groups


def status_class(status: str) -> str:
    normalized = status.lower()
    if any(word in normalized for word in ("готов", "включ", "показывается", "можно тестировать", "успех")):
        return "ok"
    if any(word in normalized for word in ("нуж", "проверь", "чернов", "тест")):
        return "warn"
    return "off"



_MAIL_JOB_LABELS = {
    "queued": ("В очереди", "info"),
    "running": ("Выполняется", "info"),
    "completed": ("Завершено", "ok"),
    "partial": ("Частично принято", "warn"),
    "failed": ("Ошибка", "err"),
    "cancelled": ("Отменено", "off"),
}


def mail_job_label(status: str) -> str:
    return _MAIL_JOB_LABELS.get(status, (status, "off"))[0]


def mail_job_class(status: str) -> str:
    return _MAIL_JOB_LABELS.get(status, (status, "off"))[1]


def human_bool(value: bool) -> str:
    return "да" if value else "нет"


AUDIT_ACTION_LABELS = {
    "ui.webauthn.options": "Подготовка веб-входа с passkey",
    "ui.webauthn.login": "Веб-вход с passkey",
    "ui.webauthn.mfa": "Второй шаг веб-входа с passkey",
    "admin.login": "Вход администратора",
    "admin.login.mfa": "Проверка кода администратора",
    "admin.webauthn.options": "Подготовка passkey администратора",
    "admin.webauthn.login": "Вход администратора с passkey",
    "admin.webauthn.register.options": "Подготовка ключа администратора",
    "admin.webauthn.register": "Регистрация ключа администратора",
    "admin.logout": "Выход администратора",
    "admin.setup": "Первичная настройка",
    "admin.client.create": "Создание сервиса",
    "admin.client.update": "Изменение настроек сервиса",
    "admin.client.toggle": "Включение или отключение сервиса",
    "admin.client.delete": "Удаление сервиса",
    "admin.user.toggle": "Блокировка или разблокировка пользователя",
    "admin.provider.create": "Создание внешнего провайдера",
    "admin.provider.toggle": "Включение или публикация провайдера",
    "admin.provider.check": "Проверка провайдера",
    "admin.settings.update": "Изменение настроек",
    "admin.provider.mfa": "MFA-подтверждение админского изменения",
    "ui.login": "Пользовательский вход",
    "auth.login": "Пользовательский вход",
    "auth.mfa.verify": "Проверка второго шага",
    "auth.password_reset.request": "Запрос сброса пароля",
    "ui.register": "Регистрация пользователя",
    "ui.profile.update": "Изменение профиля",
    "ui.account.export": "Подготовка выгрузки данных аккаунта",
    "ui.account.delete": "Удаление собственного аккаунта",
    "ui.mfa.requirement": "Настройка второго шага",
    "ui.profile.email.request": "Подтверждение новой почты",
    "ui.profile.phone.request": "Подтверждение нового телефона",
    "ui.profile.phone.confirm": "Проверка нового телефона",
    "ui.profile.contact.cancel": "Отмена изменения контакта",
    "oauth.consent.grant": "Выдача согласия сервису",
    "ui.service.revoke": "Отзыв доступа к сервису",
    "ui.step_up": "Подтверждение важного действия",
    "ui.session.revoke": "Завершение сеанса",
    "ui.session.revoke_others": "Завершение остальных сеансов",
    "ui.password_reset.request": "Запрос сброса пароля",
    "ui.magic_link.request": "Запрос ссылки входа",
    "ui.otp.email_otp.request": "Запрос email-кода",
    "ui.otp.sms_otp.request": "Запрос SMS-кода",
    "auth.mfa.backup_code.used": "Использование резервного кода",
    "auth.mfa.backup_code.verify": "Проверка резервного кода",
}


def audit_action_label(action: str) -> str:
    return AUDIT_ACTION_LABELS.get(action, action.replace(".", " / "))



_AUDIT_STATUS_COPY = {
    "success": ("успех", "ok"),
    "failed": ("ошибка", "err"),
    "blocked": ("заблокировано", "warn"),
    "neutral": ("нейтрально", "off"),
}


def audit_status_label(status: str) -> str:
    return _AUDIT_STATUS_COPY.get(status, (status, "off"))[0]


def audit_status_class(status: str) -> str:
    return _AUDIT_STATUS_COPY.get(status, (status, "off"))[1]



def mail_readiness_label(state: str) -> str:
    return {
        "mail_active": "Действует управляемая ревизия SMTP.",
        "mail_test_failed": "Последняя проверка SMTP завершилась ошибкой.",
        "mail_environment_unverified": "SMTP из окружения требует проверки.",
        "mail_unconfigured": "SMTP не настроен.",
    }.get(state, "нужна проверка")


def human_error(error: object) -> str:
    text = str(error or "").strip()
    lowered = text.lower()
    if "temporary failure in name resolution" in lowered or "name or service not known" in lowered:
        return "Сервис отправки сейчас недоступен. Проверьте адрес поставщика, SMTP/SMS-настройки и сеть."
    if "connection refused" in lowered or "connect call failed" in lowered:
        return "Внешний сервис не принял соединение. Проверьте адрес, порт и доступность поставщика."
    if "timeout" in lowered or "timed out" in lowered:
        return "Внешний сервис слишком долго не отвечает. Проверьте сеть и таймауты."
    if "json" in lowered and ("decode" in lowered or "invalid" in lowered):
        return "В технической схеме есть ошибка формата. Откройте подробности для инженера."
    if text:
        return text
    return "Не удалось выполнить действие. Проверьте данные и попробуйте ещё раз."
