"""Public, non-secret presentation values shared by hosted HTML surfaces."""



from importlib.metadata import PackageNotFoundError, version
from urllib.parse import quote, urlsplit

from fastapi import Request

from app.config import get_settings
from app.operator_runtime import enabled, setting_default
from app.services.admin_authentication import is_admin

PACKAGE_VERSION: str | None
try:
    PACKAGE_VERSION = version("istrust")
except PackageNotFoundError:
    PACKAGE_VERSION = None



def public_interface_context(_request: Request) -> dict[str, object]:
    """Use the configured origin instead of reflecting the request Host header."""
    settings = get_settings()
    email = settings.support_email or setting_default("support_email", "")
    return {"login_hostname": urlsplit(settings.public_base_url).hostname or "",
            "operator_console": enabled("console"),
            "is_admin": is_admin,
            "interface_name": settings.app_name,
            "interface_logo": settings.interface_logo_path,
            "interface_mark": settings.interface_logo_path or setting_default("interface_mark", ""),
            "support_link": "mailto:" + quote(email, safe="@.+-") if email else None,
            "download_prefix": setting_default("download_prefix", "account"),
            "operator_regional": enabled("regional"),
            "runtime_environment": settings.environment,
            "package_version": PACKAGE_VERSION,
            "password_min_length": settings.password_min_length,
            **getattr(_request.state, "login_presentation", {})}
