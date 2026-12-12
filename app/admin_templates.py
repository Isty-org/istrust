"""One template environment contract for every console router."""



from fastapi.templating import Jinja2Templates

from app import ui_copy
from app.localization import configure_templates
from app.ui_presentation import public_interface_context


def console_templates() -> Jinja2Templates:
    templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
    configure_templates(templates)
    templates.env.globals["copy"] = ui_copy
    return templates
