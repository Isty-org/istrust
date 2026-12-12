
"""Render a provisioning URI as passive local SVG without storing its secret."""
from markupsafe import Markup
import qrcode
from qrcode.exceptions import DataOverflowError
from qrcode.image.svg import SvgPathFillImage
from qrcode.util import create_data


def provisioning_qr(uri: str) -> Markup | None:
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4,
                         image_factory=SvgPathFillImage)
    code.add_data(uri)
    try:
        # qrcode 8.2's best-fit setter rejects version 41 before reporting overflow.
        # Check the largest valid symbol first so oversized input keeps manual setup.
        create_data(40, code.error_correction, code.data_list)
        code.make(fit=True)
    except DataOverflowError:
        return None
    image = code.make_image(attrib={"class": "account-totp-qr-code", "aria-hidden": "true",
        "focusable": "false", "shape-rendering": "crispEdges"})
    return Markup(image.to_string(encoding="unicode"))
