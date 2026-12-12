"""English copy for client application and user administration pages."""



EN: dict[str, str] = {
    "Управление пользователем": "Manage user",
    "Данные, полномочия и состояние входа выбранной учётной записи.": (
        "Identity, permissions, and sign-in status of the selected account."
    ),
    "К списку пользователей": "Back to users",
    # Client application list and setup guidance.
    "Приложения-клиенты": "Client applications",
    "Сайт, мобильное приложение, личный кабинет или сервер, которому разрешён вход через ISTRUST.": (
        "A website, mobile app, account portal, or server permitted to sign in through ISTRUST."
    ),
    "Что такое приложение": "About client applications",
    "Для каждого продукта или среды задаются адрес возврата, разрешённые источники запросов и права доступа.": (
        "Configure redirect URIs, allowed request origins, and access permissions for each product or environment."
    ),
    "Подключить продукт": "Connect a product",
    "Какой тип приложения выбрать": "Which application type should I choose?",
    "Памятка по подключению": "Connection checklist",
    "Создайте первое приложение во вкладке создания, затем вернитесь к мастеру подключения.": (
        "Create your first application in the create tab, then return to the integration guide."
    ),
    "Сайт или SPA": "Website or SPA",
    "Публичное приложение, точный callback и PKCE S256.": "Public application with an exact callback URL and PKCE S256.",
    "Секрет не нужен": "No secret required",
    "Мобильное приложение": "Mobile application",
    "Deep link или callback, публичный тип и PKCE S256.": "Deep link or callback URL, public client type, and PKCE S256.",
    "Проверить возврат": "Verify the redirect",
    "Серверный тип, секрет хранится только на backend.": "Server-side client; its secret is stored only on the backend.",
    "Секрет один раз": "Secret shown once",
    "Сервис без человека": "Service-to-service (no user)",
    "Минимальные права для обмена между сервисами.": "Minimum permissions for service-to-service exchanges.",
    "Без лишних scope": "No unnecessary scopes",
    "Создайте отдельную запись для каждой среды: разработка, тест, production. Обратный адрес не должен теряться.": (
        "Create a separate entry for each environment: development, test, and production. Keep the redirect URI handy."
    ),
    "Секрет приложения покажется один раз:": "The client secret will be shown only once:",
    "Сразу передайте его ответственному разработчику или сохраните в защищённом хранилище секретов.": (
        "Share it with the responsible developer right away or store it in a secure secrets manager."
    ),
    "Создать приложение": "Create an application",
    "Список приложений": "Application list",
    "Когда создавать": "When to create one",
    "Подготовьте подключение заранее": "Set up the connection in advance",
    "Создавайте запись перед подключением нового сайта, мобильного приложения или серверного сервиса к единому входу.": (
        "Create an entry before connecting a new website, mobile app, or server-side service to single sign-on."
    ),
    "После сохранения передайте выданный": "After saving, pass the issued",
    "разработчикам подключаемого продукта.": "to the developers of the connected product.",
    "Адреса и права": "Redirect URIs and permissions",
    "Проверьте границы доступа": "Check access boundaries",
    "Адрес возврата должен точно совпадать с настройкой приложения, включая путь и протокол": (
        "The redirect URI must exactly match the application settings, including the path and scheme"
    ),
    ". Разрешённые источники указываются как домены фронтенда без пути, по одному на строку.": (
        ". List allowed origins as frontend domains without paths, one per line."
    ),
    "нужен для входа через OIDC.": "is required for OIDC sign-in.",
    "и": "and",
    "открывают соответствующие данные профиля.": "provide access to the corresponding profile data.",
    "разрешает выдавать refresh token для долгой сессии.": "allows refresh tokens to be issued for long-lived sessions.",
    "используется для входа пользователя,": "is used for user sign-in,",
    "— для продления сессии.": "— to renew the session.",
    "нужен только для обмена между серверными сервисами без пользователя.": (
        "is only needed for exchanges between backend services with no user."
    ),
    "Тип и PKCE": "Client type and PKCE",
    "Выберите модель приложения": "Choose the application type",
    "Публичное": "Public",
    "— сайт в браузере, мобильное или настольное приложение: секрет не выдаётся.": (
        "— a browser-based website, mobile app, or desktop app; no secret is issued."
    ),
    "Серверное": "Confidential",
    "— backend или BFF, который умеет безопасно хранить секрет.": "— a backend or BFF that can store the secret securely.",
    "PKCE снижает риск перехвата кода входа. Для публичных приложений оставляйте PKCE S256 включённым; отключайте его только для старой интеграции, если понимаете последствия.": (
        "PKCE reduces the risk of authorization code interception. Keep PKCE S256 enabled for public applications; disable it only for a legacy integration if you understand the consequences."
    ),
    "Что заполнить здесь": "What to fill in here",
    "Название": "Name",
    "Чтобы команда понимала, какой продукт и среда подключены.": "Help your team identify the connected product and environment.",
    "Адрес возврата": "Redirect URI",
    "Куда вернуть пользователя после входа.": "Where to send the user after sign-in.",
    "Права доступа": "Access permissions",
    "Какие данные профиля приложение может запросить.": "Which profile data the application can request.",
    "Что сделать в продукте": "What to implement in your product",
    "Сделать callback": "Implement the callback",
    "Страница принимает код входа.": "The page receives the authorization code.",
    "Проверить state": "Validate state",
    "Защита от подмены ответа.": "Protects against response tampering.",
    "Назначать роли у себя": "Manage roles in your product",
    "ISTRUST не хранит бизнес-роли продукта.": "ISTRUST does not store your product's business roles.",
    "Создаём…": "Creating…",
    "Шаг 1": "Step 1",
    "Шаг 2": "Step 2",
    "Тип": "Type",
    "Публичное: сайт, мобильное или настольное приложение + PKCE": "Public: website, mobile, or desktop app + PKCE",
    "Серверное: backend, BFF или закрытый сервис": "Confidential: backend, BFF, or private service",
    "Шаг 3": "Step 3",
    "Адреса возврата": "Redirect URIs",
    "Точный адрес callback, один адрес на строку.": "Exact callback URL, one per line.",
    "Шаг 4": "Step 4",
    "Разрешённые источники запросов": "Allowed request origins",
    "Домены фронтенда без пути, по одному на строку.": "Frontend domains without a path, one per line.",
    "Шаг 5": "Step 5",
    "Шаг 6": "Step 6",
    "Способы получения токенов": "Grant types",
    "Требовать PKCE S256": "Require PKCE S256",
    "Создать": "Create",
    "Работа со списком": "Working with the list",
    "Передача и управление": "Sharing and management",
    "Передайте": "Share",
    "разработчикам подключаемого продукта. В карточке можно изменить разрешения, отключить приложение или удалить уже отключённое.": (
        "with the developers of the connected product. On its profile, you can change permissions, disable the application, or delete it after disabling it."
    ),
    "активно": "Active",
    "выключено": "Disabled",
    "публичное": "Public",
    "серверное": "Confidential",
    "включён": "Enabled",
    "выключен": "Disabled",
    "не указаны": "None configured",
    "Управлять": "Manage",
    "Инструкция": "Instructions",
    "Приложений пока нет.": "No applications yet.",
    "Вам пока не назначены приложения.": "No applications have been assigned to you yet.",
    "Создайте первое приложение выше, затем вернитесь к мастеру подключения.": (
        "Create your first application above, then return to the connection guide."
    ),
    "Попросите суперадминистратора назначить нужные приложения.": "Ask a superadministrator to assign the required applications.",

    # Client application details and high-impact actions.
    "Управление приложением": "Manage application",
    "Изменяйте границы доступа только после проверки настроек подключённого продукта.": (
        "Change access boundaries only after reviewing the connected product's settings."
    ),
    "Что произойдёт": "What will happen",
    "Изменение настроек или отключение отзывает коды входа и refresh-токены этого приложения. Уже выданный access token может действовать до окончания своего срока.": (
        "Changing the settings or disabling this application revokes its authorization codes and refresh tokens. Any access token already issued remains valid until it expires."
    ),
    "← Все приложения": "← All applications",
    "Публичное приложение": "Public application",
    "Серверное приложение": "Confidential application",
    "тип и client_id не меняются после создания. Для смены типа создайте отдельное приложение.": (
        "The type and client_id cannot be changed after creation. Create a separate application to change the type."
    ),
    "Обновить настройки": "Update settings",
    "После сохранения старые коды и refresh-токены будут отозваны. Проверьте адреса возврата в самом приложении.": (
        "Saving will revoke existing authorization codes and refresh tokens. Check the redirect URIs in the application itself."
    ),
    "Сохраняем…": "Saving…",
    "Адреса возврата — по одному на строку": "Redirect URIs — one per line",
    "Разрешённые источники — без пути": "Allowed origins — no path",
    "Права, способы получения токенов и PKCE изменяет только суперадминистратор.": (
        "Only a superadministrator can change access permissions, grant types, and PKCE."
    ),
    "Публичному приложению PKCE обязателен. Для серверного его можно оставить включённым.": (
        "PKCE is required for public applications. It may remain enabled for confidential applications."
    ),
    "Текущий пароль администратора": "Current administrator password",
    "Или подтверждённый MFA-код": "Or a verified MFA code",
    "Сохранить настройки": "Save settings",
    "Отключить": "Disable",
    "Включить": "Enable",
    "приложение": "application",
    "Новые входы и обмены токенов прекратятся; коды и refresh-токены будут отозваны. Уже выданный JWT может действовать до окончания срока.": (
        "New sign-ins and token exchanges will stop; authorization codes and refresh tokens will be revoked. An issued JWT may remain valid until it expires."
    ),
    "После включения новые входы снова станут доступны. Ранее отозванные коды и refresh-токены не восстановятся.": (
        "Enabling the application makes new sign-ins available again. Previously revoked codes and refresh tokens will not be restored."
    ),
    "Меняем состояние…": "Changing status…",
    "Подтверждаю изменение состояния этого приложения": "I confirm changing this application's status",
    "Текущий пароль": "Current password",
    "Или MFA-код": "Or MFA code",
    "Отключить приложение": "Disable application",
    "Включить приложение": "Enable application",
    "Удалить приложение": "Delete application",
    "Необратимое действие: сначала отключите приложение. Его настройки, коды входа и refresh-токены будут удалены. Учётные записи пользователей и история аудита сохранятся.": (
        "Irreversible action: disable the application first. Its settings, authorization codes, and refresh tokens will be deleted. User accounts and audit history will remain."
    ),
    "Сначала отключите приложение выше.": "Disable the application above first.",
    "Удаляем…": "Deleting…",
    "Введите client_id точно:": "Enter the exact client_id:",
    "Удалить приложение навсегда": "Delete application permanently",

    # User search, profiles, access, and account actions.
    "Ваш пароль администратора": "Your administrator password",
    "Подтвердите, что это вы.": "Confirm it's you.",
    "Или ваш код из приложения": "Or your authenticator app code",
    "Ваш код из приложения": "Your authenticator app code",
    "Выберите один способ подтверждения.": "Choose one way to confirm.",
    "Настройте код из приложения в своём аккаунте администратора.": (
        "Set up an authenticator app in your administrator account."
    ),
    "Не удалось подтвердить действие. Проверьте введённые данные и повторите попытку.": (
        "We couldn't confirm this action. Check your details and try again."
    ),
    "Пароль пользователя останется прежним.": "The user's password will stay the same.",
    "Подтвердите изменение данных": "Confirm account changes",
    "Подтвердите изменение доступа": "Confirm access changes",
    "Подтвердите отзыв ключа входа": "Confirm passkey revocation",
    "Подтвердите отзыв резервных кодов": "Confirm backup code revocation",
    "Отзыв затронет все неиспользованные коды, включая те, которыми уже нельзя войти.": (
        "All unused codes will be revoked, including any that can no longer be used to sign in."
    ),
    "Подтвердите блокировку входа": "Confirm blocking sign-in",
    "Подтвердите разблокировку входа": "Confirm unblocking sign-in",
    "Подтвердите удаление учётной записи": "Confirm account deletion",
    "Подтвердите изменение настроек": "Confirm settings changes",
    "Подтвердите отключение сервиса": "Confirm disabling this service",
    "Подтвердите включение сервиса": "Confirm enabling this service",
    "Подтвердите удаление сервиса": "Confirm service deletion",
    "Выбрано сервисов": "Services selected",
    "Пользователи": "Users",
    "Поиск, состояние доступа и управляемая карточка учётной записи.": "Search, access status, and a manageable account profile.",
    "Что здесь можно делать": "What you can do here",
    "Изменение данных, блокировка и удаление требуют повторного подтверждения паролем или MFA. Удаление необратимо.": (
        "Changes, blocking, and deletion require reauthentication with a password or MFA. Deletion is irreversible."
    ),
    "Карта доступа": "Access overview",
    "Найдено:": "Found:",
    "Поиск работает по email, логину, телефону и ID.": "Search by email, username, phone, and ID.",
    "Поиск": "Search",
    "email, username, телефон или ID": "email, username, phone, or ID",
    "На странице": "Per page",
    "Найти": "Search",
    "Сбросить": "Reset",
    "Пользователь без контакта": "User without contact details",
    "логин не задан": "No username set",
    "Суперадминистратор": "Superadministrator",
    "Администратор приложений": "Application administrator",
    "Пользователь": "User",
    "активен": "Active",
    "заблокирован": "Blocked",
    "нет": "none",
    "Телефон": "Phone",
    "не требуется": "Not required",
    "Ключи входа": "Passkeys",
    "Резервные коды": "Backup codes",
    "Открыть карточку": "Open profile",
    "Пользователи не найдены.": "No users found.",
    "Измените поисковый запрос или очистите фильтр.": "Update your search or clear the filter.",
    "Пагинация пользователей": "User pagination",
    "← Назад": "← Back",
    "Вперёд →": "Next →",
    "Карточка пользователя": "User profile",
    "Создано клиентом": "Created by client",
    "Ссылка клиента": "Client link",
    "подтверждён": "Verified",
    "Логин": "Username",
    "Роль": "Role",
    "Последний вход": "Last sign-in",
    "Неудачные входы": "Failed sign-ins",
    "Создан": "Created",
    "обязателен": "Required",
    "не обязателен": "Not required",
    "Изменить учётную запись": "Edit account",
    "Уровень доступа": "Access level",
    "Показать текущий пароль": "Show current password",
    "Показать": "Show",
    "MFA-код": "MFA code",
    "Сохранить изменения": "Save changes",
    "Приложения администратора": "Administrator applications",
    "Администратор видит только отмеченные приложения. Права OAuth, способы получения токенов и PKCE меняет только суперадминистратор.": (
        "Administrators can access only the applications selected here. Only a superadministrator can change OAuth permissions, grant types, and PKCE."
    ),
    "Подключённых приложений пока нет. Создайте приложение, затем вернитесь сюда.": (
        "No applications connected yet. Create an application, then return here."
    ),
    "Сохранить доступ к приложениям": "Save application access",
    "Состояние входа": "Sign-in status",
    "Блокировка запрещает вход и сохраняет историю пользователя.": "Blocking prevents sign-in and preserves the user's history.",
    "Подтверждаю изменение состояния": "I confirm changing the status",
    "Заблокировать вход": "Block sign-in",
    "Разблокировать вход": "Unblock sign-in",
    "Необратимое удаление": "Permanent deletion",
    "Физическое удаление необратимо и удаляет учётную запись вместе с доступными связанными данными.": (
        "Hard deletion is irreversible and removes the account and any associated data that can be deleted."
    ),
    "Введите точный ID для подтверждения": "Enter the exact ID to confirm",
    "Удалить учётную запись навсегда": "Permanently delete account",
    "Ключи входа и резервные коды": "Passkeys and backup codes",
    "Отзываем…": "Revoking…",
    "Отозвать ключ входа": "Revoke passkey",
    "Подтверждённых ключей входа нет.": "No confirmed passkeys.",
    "Резервные коды: остаток": "Backup codes remaining:",
    "выпуск:": "issued:",
    "последнее использование:": "last used:",
    "Отозвать резервные коды": "Revoke backup codes",
}
