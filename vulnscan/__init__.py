"""vulnscan: a self-contained vulnerability scanner with a web console."""
from __future__ import annotations

try:
    from importlib.metadata import version as _pkg_version, PackageNotFoundError
    try:
        __version__ = _pkg_version("vulnscan")
    except PackageNotFoundError:  # running from source without an install
        __version__ = "1.6.4"
except Exception:  # pragma: no cover - importlib always present on 3.10+
    __version__ = "1.6.4"

__all__ = ["__version__"]
