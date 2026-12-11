"""Entrypoint for Sub2API Pool Healer (WebUI + REST API)."""
from __future__ import annotations

import argparse
import logging

from waitress import serve

from src.config import load_settings
from src.webapp import create_app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="Sub2API Pool Healer — Pure-Protocol Sub2API Pool Sync & 2FA OAuth Self-Healing Workbench"
    )
    parser.add_argument("--host", default=None, help="Bind host (default from .env or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from .env or 5030)")
    parser.add_argument("--debug", action="store_true", help="Run Flask dev server")
    args = parser.parse_args()

    settings = load_settings(host=args.host, port=args.port)
    app = create_app(settings)
    print(f"Sub2API Pool Healer running at http://{settings.host}:{settings.port}", flush=True)

    if args.debug:
        app.run(host=settings.host, port=settings.port, debug=True, threaded=True)
    else:
        serve(app, host=settings.host, port=settings.port, threads=16, channel_timeout=120)


if __name__ == "__main__":
    main()
