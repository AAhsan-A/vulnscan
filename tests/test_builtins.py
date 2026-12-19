import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.config import DEFAULT_RUNNERS
from vulnscan.runners.base import load_builtin_runners, get_runner
from vulnscan.runners.pyports import COMMON_PORTS

load_builtin_runners()


def test_builtin_runners_registered_and_available():
    for name in ("portscan", "tlscheck", "webcheck", "webdiscover"):
        r = get_runner(name)
        assert r is not None, f"{name} not registered"
        ok, why = r.is_available()
        assert ok is True, f"{name} should always be available ({why})"
        assert r.binary is None


def test_builtins_are_default_and_first():
    # built-ins run by default and ahead of the external tools
    assert DEFAULT_RUNNERS[:3] == ["portscan", "tlscheck", "webcheck"]


def test_common_ports_have_services():
    assert COMMON_PORTS[443][0] == "https"
    assert COMMON_PORTS[3389][0] == "rdp"
    assert all(isinstance(p, int) for p in COMMON_PORTS)


def test_pdf_support_probe_runs():
    # should return a (bool, str) without raising even if WeasyPrint is missing
    from vulnscan.report.render import pdf_supported
    ok, detail = pdf_supported()
    assert isinstance(ok, bool)
    assert isinstance(detail, str)
