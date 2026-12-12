from __future__ import annotations



from typing import Any

from app.operator_runtime import component


_TEXT_FIELDS = (
    "operator_full_name", "operator_short_name", "inn", "ogrn", "legal_address",
    "actual_address", "site_url", "contact_email", "contact_phone", "approval_city",
    "approval_date", "approval_position", "approval_name", "pd_responsible_position",
    "pd_responsible_name", "ib_responsible_position", "ib_responsible_name", "system_name",
    "ispdn_name", "hosting_location", "database_location", "rkn_notice_ref", "threat_model_ref",
    "security_level",
)
_LIST_FIELDS = (
    "purposes", "subject_categories", "personal_data_categories", "legal_bases",
    "processing_actions", "retention_rules", "processors", "cross_border_transfers",
    "security_measures",
)


def default_document_profile() -> dict[str, Any]:
    if legal := component("legal"):
        return legal.organizational_examples()
    return {**dict.fromkeys(_TEXT_FIELDS, ""), **{key: [] for key in _LIST_FIELDS}}


def merge_document_profile(value: dict[str, Any] | None) -> dict[str, Any]:
    profile = default_document_profile()
    if not isinstance(value, dict):
        return profile
    for key, default in profile.items():
        current = value.get(key)
        if isinstance(default, list):
            profile[key] = _list_value(current) or default
        elif current not in (None, ""):
            profile[key] = str(current)
    return profile


def render_organizational_documents(profile_value: dict[str, Any] | None) -> list[dict[str, str]]:
    profile = merge_document_profile(profile_value)
    documents = [
        _document("personal-data-policy", "Политика обработки персональных данных", _policy(profile)),
        _document("personal-data-consent", "Согласие на обработку персональных данных", _consent(profile)),
        _document("processing-regulation", "Положение об обработке персональных данных", _processing_regulation(profile)),
        _document("responsible-order", "Приказ о назначении ответственного", _responsible_order(profile)),
        _document("access-regulation", "Регламент доступа к персональным данным", _access_regulation(profile)),
        _document("subject-requests", "Порядок работы с обращениями субъектов ПДн", _subject_requests(profile)),
        _document("incident-response", "Порядок реагирования на инциденты ПДн", _incident_response(profile)),
        _document("destruction-act", "Акт уничтожения персональных данных", _destruction_act(profile)),
        _document("processing-register", "Реестр процессов обработки ПДн", _processing_register(profile)),
        _document("threat-model-brief", "Паспорт модели угроз ИСПДн", _threat_model_brief(profile)),
    ]
    if not component("legal") and not (profile["operator_full_name"] and profile["approval_date"] and profile["approval_name"]):
        for document in documents:
            document["body"] = "Проект документа. Заполните сведения оператора и согласуйте содержание.\n\n" + document["body"]
    return documents


def document_by_slug(profile_value: dict[str, Any] | None, slug: str) -> dict[str, str] | None:
    return next((doc for doc in render_organizational_documents(profile_value) if doc["slug"] == slug), None)


def _document(slug: str, title: str, body: str) -> dict[str, str]:
    return {"slug": slug, "title": title, "filename": f"{slug}.md", "body": body.strip() + "\n"}


def _list_value(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip() for item in value.replace(";", "\n").splitlines() if item.strip()]
    return []


def _bullets(profile: dict[str, Any], key: str) -> str:
    return "\n".join(f"- {item}" for item in _list_value(profile.get(key)))


def _numbered(profile: dict[str, Any], key: str) -> str:
    return "\n".join(f"{index}. {item}" for index, item in enumerate(_list_value(profile.get(key)), start=1))


def _header(profile: dict[str, Any], title: str) -> str:
    return f"""# {title}

Утверждаю: {profile["approval_position"]} {profile["operator_short_name"]}

{profile["approval_name"]} ____________________

{profile["approval_city"]}, {profile["approval_date"]}
"""


def _operator_block(profile: dict[str, Any]) -> str:
    return f"""Оператор: {profile["operator_full_name"]}

ИНН: {profile["inn"]}

ОГРН: {profile["ogrn"]}

Юридический адрес: {profile["legal_address"]}

Фактический адрес: {profile["actual_address"]}

Сайт: {profile["site_url"]}

Контакт по вопросам ПДн: {profile["contact_email"]}, {profile["contact_phone"]}
"""


def _policy(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Политика обработки персональных данных")}

## 1. Сведения об операторе

{_operator_block(profile)}

## 2. Цели обработки

{_bullets(profile, "purposes")}

## 3. Категории субъектов

{_bullets(profile, "subject_categories")}

## 4. Категории персональных данных

{_bullets(profile, "personal_data_categories")}

## 5. Правовые основания обработки

{_bullets(profile, "legal_bases")}

## 6. Действия с персональными данными

{_bullets(profile, "processing_actions")}

## 7. Сроки хранения

{_bullets(profile, "retention_rules")}

## 8. Передача третьим лицам

Обработка может поручаться следующим категориям обработчиков:

{_bullets(profile, "processors")}

Трансграничная передача: {_numbered(profile, "cross_border_transfers")}

## 9. Меры защиты

{_bullets(profile, "security_measures")}

## 10. Права субъектов

Субъект персональных данных вправе получать сведения об обработке, требовать уточнения, блокирования или уничтожения данных, а также отзывать согласие в случаях, предусмотренных законом. Обращения направляются на {profile["contact_email"]}.
"""


def _consent(profile: dict[str, Any]) -> str:
    return f"""# Согласие на обработку персональных данных

Я, субъект персональных данных, даю согласие {profile["operator_full_name"]} на обработку моих персональных данных для следующих целей:

{_bullets(profile, "purposes")}

Перечень персональных данных:

{_bullets(profile, "personal_data_categories")}

Действия с персональными данными:

{_bullets(profile, "processing_actions")}

Согласие действует до достижения целей обработки, отзыва согласия или прекращения иного правового основания обработки. Отзыв направляется на {profile["contact_email"]}.

Субъект ПДн: ____________________

Дата: ____________________

Подпись: ____________________
"""


def _processing_regulation(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Положение об обработке персональных данных")}

## 1. Назначение

Документ определяет порядок обработки ПДн в {profile["operator_short_name"]} при эксплуатации системы {profile["system_name"]}.

## 2. Ответственные лица

- {profile["pd_responsible_position"]}: {profile["pd_responsible_name"]}.
- {profile["ib_responsible_position"]}: {profile["ib_responsible_name"]}.

## 3. Состав обработки

Цели:

{_bullets(profile, "purposes")}

Категории ПДн:

{_bullets(profile, "personal_data_categories")}

## 4. Хранение и уничтожение

{_bullets(profile, "retention_rules")}

## 5. Поручение обработки

{_bullets(profile, "processors")}

## 6. Контроль

Ответственный за организацию обработки ПДн не реже одного раза в год проверяет актуальность целей, состава данных, прав доступа и сроков хранения.
"""


def _responsible_order(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Приказ о назначении ответственного за организацию обработки ПДн")}

В целях организации обработки персональных данных и контроля соблюдения требований законодательства Российской Федерации приказываю:

1. Назначить {profile["pd_responsible_position"]}: {profile["pd_responsible_name"]}.
2. Назначить {profile["ib_responsible_position"]}: {profile["ib_responsible_name"]}.
3. Ответственному за ПДн обеспечить ведение локальных актов, контроль доступа, рассмотрение обращений субъектов ПДн и взаимодействие с уполномоченными органами.
4. Ответственному за ИБ обеспечить контроль технических и организационных мер защиты в системе {profile["system_name"]}.
5. Контроль исполнения приказа оставляю за собой.

{profile["approval_position"]} ____________________ {profile["approval_name"]}
"""


def _access_regulation(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Регламент доступа к персональным данным")}

## 1. Общие требования

Доступ к ПДн предоставляется только работникам и подрядчикам, которым он необходим для выполнения обязанностей.

## 2. Административный доступ

- Для администраторов системы {profile["system_name"]} применяется MFA.
- Критичные изменения фиксируются в журнале аудита и журнале изменений конфигурации.
- Права доступа пересматриваются при изменении должности, увольнении и не реже одного раза в год.

## 3. Запреты

Запрещается передавать учётные данные, выгружать ПДн без основания, хранить секреты в открытом виде и использовать личные каналы связи для передачи ПДн.
"""


def _subject_requests(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Порядок работы с обращениями субъектов персональных данных")}

Обращения субъектов ПДн принимаются по адресу {profile["contact_email"]} и по адресу оператора: {profile["legal_address"]}.

## Порядок обработки

1. Зарегистрировать обращение.
2. Проверить личность заявителя или полномочия представителя.
3. Определить состав запрашиваемых сведений.
4. Подготовить ответ, уточнение, блокирование, удаление или мотивированный отказ.
5. Зафиксировать результат обработки обращения.

Ответственный: {profile["pd_responsible_name"]}.
"""


def _incident_response(profile: dict[str, Any]) -> str:
    return f"""{_header(profile, "Порядок реагирования на инциденты с персональными данными")}

## 1. Выявление

Инцидентами считаются признаки неправомерного доступа, утраты, изменения, распространения или уничтожения ПДн.

## 2. Первичные действия

1. Ограничить распространение инцидента.
2. Сохранить журналы и технические следы.
3. Уведомить {profile["ib_responsible_name"]} и {profile["pd_responsible_name"]}.
4. Оценить затронутые категории ПДн и субъектов.
5. Подготовить решение об уведомлении уполномоченных органов и субъектов, если оно требуется.

## 3. Завершение

По итогам инцидента оформляется отчёт с причиной, влиянием, принятыми мерами и планом предотвращения повторения.
"""


def _destruction_act(profile: dict[str, Any]) -> str:
    return f"""# Акт уничтожения персональных данных

{profile["approval_city"]}, {profile["approval_date"]}

Комиссия {profile["operator_short_name"]} подтверждает уничтожение персональных данных в системе {profile["system_name"]}.

Основание уничтожения: ____________________________________________

Категории данных: ________________________________________________

Период обработки: ________________________________________________

Способ уничтожения: ______________________________________________

Ответственный: {profile["pd_responsible_name"]}

Члены комиссии:

1. ____________________
2. ____________________
3. ____________________
"""


def _processing_register(profile: dict[str, Any]) -> str:
    return f"""# Реестр процессов обработки персональных данных

Оператор: {profile["operator_full_name"]}

Система: {profile["system_name"]}

| Цель | Категории субъектов | Категории ПДн | Основания | Срок хранения |
| --- | --- | --- | --- | --- |
| {next(iter(_list_value(profile.get("purposes"))), "")} | {", ".join(_list_value(profile.get("subject_categories")))} | {", ".join(_list_value(profile.get("personal_data_categories")))} | {", ".join(_list_value(profile.get("legal_bases")))} | {", ".join(_list_value(profile.get("retention_rules")))} |

Обработчики:

{_bullets(profile, "processors")}
"""


def _threat_model_brief(profile: dict[str, Any]) -> str:
    return f"""# Паспорт модели угроз ИСПДн

ИСПДн: {profile["ispdn_name"]}

Система: {profile["system_name"]}

Размещение: {profile["hosting_location"]}

Размещение БД: {profile["database_location"]}

Предварительный уровень защищённости: {profile["security_level"]}

Ссылка на модель угроз: {profile["threat_model_ref"]}

## Активы

- персональные данные субъектов;
- учётные записи и факторы MFA;
- журналы аудита;
- секреты интеграций;
- ключи подписи токенов.

## Базовые меры

{_bullets(profile, "security_measures")}

Итоговая модель угроз и уровень защищённости утверждаются после обследования инфраструктуры, состава ПДн, нарушителей и актуальных угроз.
"""
