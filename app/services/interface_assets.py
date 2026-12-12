"""Validation of a local image published by the authentication server."""

from pathlib import Path
import re
import xml.etree.ElementTree as ET


_SVG = "{http://www.w3.org/2000/svg}"
_SVG_TAGS = {_SVG + name for name in (
    "svg", "g", "path", "circle", "ellipse", "line", "rect", "polygon", "polyline", "title", "desc",
)}
_SVG_MAX_BYTES = 256 * 1024
_NUMBERS = re.compile(r"[0-9eE.,+\-\s]+", re.ASCII)
_LENGTH = re.compile(r"[+\-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+\-]?\d+)?(?:px|%)?", re.ASCII)
_PAINT = re.compile(r"#[\da-fA-F]{3,8}|[a-zA-Z]+", re.ASCII)
_SVG_ATTRIBUTES = {
    **dict.fromkeys(("x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry",
                     "width", "height", "opacity", "fill-opacity", "stroke-opacity", "stroke-width",
                     "stroke-dashoffset", "stroke-miterlimit"), _LENGTH),
    **dict.fromkeys(("fill", "stroke", "color"), _PAINT),
    **dict.fromkeys(("viewBox", "points", "stroke-dasharray"), _NUMBERS),
    "d": re.compile(r"[MmZzLlHhVvCcSsQqTtAa0-9eE.,+\-\s]+", re.ASCII),
    "transform": re.compile(r"(?:(?:matrix|translate|scale|rotate|skewX|skewY)\([0-9eE.,+\-\s]+\)[,\s]*)+", re.ASCII),
    "fill-rule": re.compile(r"nonzero|evenodd"),
    "stroke-linecap": re.compile(r"butt|round|square"),
    "stroke-linejoin": re.compile(r"miter|round|bevel"),
    "preserveAspectRatio": re.compile(r"none|x(?:Min|Mid|Max)Y(?:Min|Mid|Max)(?: (?:meet|slice))?"),
}


def _check_svg(path: Path) -> None:
    try:
        with path.open("rb") as file:
            raw = file.read(_SVG_MAX_BYTES + 1)
        if len(raw) > _SVG_MAX_BYTES:
            raise ValueError
        source = raw.decode("utf-8-sig")
        # Only optional UTF-8 XML declarations; processing instructions and DTDs can affect browser parsing.
        source = re.sub(r"""^<\?xml\s+version=(["'])1\.0\1(?:\s+encoding=(["'])UTF-8\2)?\s*\?>""",
                        "", source, count=1, flags=re.IGNORECASE | re.ASCII)
        if "\0" in source or "<!" in source or "<?" in source:
            raise ValueError
        root = ET.fromstring(source)
        if root.tag != _SVG + "svg":
            raise ValueError
        for element in root.iter():
            if element.tag not in _SVG_TAGS:
                raise ValueError
            for name, value in element.attrib.items():
                pattern = _SVG_ATTRIBUTES.get(name)
                if pattern is None or not pattern.fullmatch(value.strip()):
                    raise ValueError
    except (ET.ParseError, UnicodeError, ValueError) as exc:
        raise ValueError("Логотип SVG должен быть статичным и не содержать внешних ресурсов") from exc


def _check_raster(path: Path, suffix: str) -> None:
    with path.open("rb") as file:
        header = file.read(12)
    if suffix == ".png":
        valid = header.startswith(b"\x89PNG\r\n\x1a\n")
    elif suffix == ".webp":
        valid = header[:4] == b"RIFF" and header[8:12] == b"WEBP"
    else:
        valid = header.startswith(b"\xff\xd8\xff")
    if not valid:
        raise ValueError("Логотип: допустимы SVG, PNG, WebP и JPEG")


def validate_static_logo(raw: str, static_root: Path) -> str | None:
    value = raw.strip()
    if not value:
        return None
    if not value.startswith("/static/") or len(value) > 255 or any(c in value for c in ("%", "\\", "?", "#")):
        raise ValueError("Логотип: укажите безопасный существующий файл в /static/")
    relative = value.removeprefix("/static/")
    path = (static_root / relative).resolve()
    if any(part in {".", "..", ""} for part in relative.split("/")) or not path.is_relative_to(static_root) or not path.is_file():
        raise ValueError("Логотип: укажите безопасный существующий файл в /static/")
    suffix = path.suffix.lower()
    if suffix not in {".svg", ".png", ".webp", ".jpg", ".jpeg"}:
        raise ValueError("Логотип: допустимы SVG, PNG, WebP и JPEG")
    if suffix == ".svg":
        _check_svg(path)
    else:
        _check_raster(path, suffix)
    return value
