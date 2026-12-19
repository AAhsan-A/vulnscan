"""Launch the vulnscan dashboard.

    vulnscan-gui                      # http://127.0.0.1:8000, opens a browser
    python -m vulnscan.web --port 8080
    vulnscan-gui --no-open            # do not open a browser (remote/WSL/servers)

Serves on the waitress production WSGI server when available, falling back to the
Flask development server otherwise. Everything the tool needs ships with the
package: the built-in scanning engine, the signature feed, the report templates
and the dashboard all work after a single install, with no external tools.
"""
from __future__ import annotations

import argparse
import os
import threading
import webbrowser

from .app import create_app


def _banner(url: str, served_by: str) -> None:
    from .. import __version__
    line = "=" * 52
    print(f"\n{line}\n  vulnscan security console  v{__version__}")
    print(f"  {url}")
    print(f"  server: {served_by}")
    print(f"  press Ctrl-C to stop\n{line}\n")


def main() -> None:
    from .. import __version__
    ap = argparse.ArgumentParser(prog="vulnscan-gui",
                                 description="vulnscan security console")
    ap.add_argument("--version", action="version", version=f"vulnscan {__version__}")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--config", default=os.environ.get("VULNSCAN_CONFIG"))
    ap.add_argument("--data", default=None)
    ap.add_argument("--no-open", action="store_true",
                    help="do not open a browser (use on remote, WSL or servers)")
    args = ap.parse_args()

    app = create_app(config_path=args.config, data_dir=args.data)
    url = f"http://{args.host}:{args.port}"

    if not args.no_open:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    try:
        from waitress import serve
        _banner(url, "waitress (production)")
        serve(app, host=args.host, port=args.port, threads=8, _quiet=True)
    except ImportError:
        _banner(url, "flask (development)")
        app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
