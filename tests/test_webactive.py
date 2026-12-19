import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan.runners import webactive as wa


def test_sql_error_detection():
    assert wa.sql_error_present("...You have an error in your SQL syntax near...")
    assert wa.sql_error_present("Warning: mysql_fetch_array() expects")
    assert not wa.sql_error_present("totally normal page content")


def test_xss_reflection_detection():
    body = f"results for {wa._XSS_PAYLOAD} here"
    assert wa.xss_reflected(body)
    assert not wa.xss_reflected("results for vulnscanx9&lt;script&gt; (encoded)")


def test_open_redirect_detection():
    assert wa.is_open_redirect(302, wa._REDIR_PAYLOAD + "x")
    assert wa.is_open_redirect(301, "//" + wa._REDIR_HOST + "/x")
    assert not wa.is_open_redirect(200, wa._REDIR_PAYLOAD)
    assert not wa.is_open_redirect(302, "https://legitimate-site.local/next")


def test_registered_and_builtin():
    from vulnscan.runners.base import load_builtin_runners, get_runner, BUILTIN_RUNNERS
    load_builtin_runners()
    assert get_runner("webactive") is not None
    assert "webactive" in BUILTIN_RUNNERS
