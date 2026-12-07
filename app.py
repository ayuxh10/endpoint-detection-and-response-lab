"""Entrypoint to launch the local Windows EDR Lab web dashboard."""

from __future__ import annotations

import argparse
import sys
import webbrowser

from edr_lab.server import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Launch the local Windows Endpoint Detection & Response (EDR) Lab dashboard."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the web browser on startup",
    )
    args = parser.parse_args(argv)

    server = create_server(host=args.host, port=args.port)
    actual_port = server.server_address[1]
    url = f"http://{args.host}:{actual_port}"

    print(f"Windows EDR Lab running locally at {url}")
    print("All log parsing and rule evaluation stays 100% on this machine.")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Windows EDR Lab...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
