from __future__ import annotations

import argparse
import os
import signal
import sys
from collections.abc import Sequence

from .cassette import CassetteStore
from .faults import FaultEngine
from .server import DEFAULT_MAX_BODY_BYTES, ProxyConfig, VCRProxyServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vcr-proxy",
        description="Local HTTP record/replay proxy with sanitization and fault injection.",
    )
    parser.add_argument(
        "--mode",
        choices=("record", "replay", "passthrough"),
        default="replay",
        help="Proxy mode (default: replay).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Listen port (default: 8080).",
    )
    parser.add_argument(
        "--upstream",
        default=None,
        help="Upstream base URL (required for record and passthrough).",
    )
    parser.add_argument(
        "--cassette",
        default="cassette.db",
        help="Path to SQLite cassette database (default: cassette.db).",
    )
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help=f"Maximum request body size in bytes (default: {DEFAULT_MAX_BODY_BYTES}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Upstream connection timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--admin-token",
        default=os.environ.get("VCR_ADMIN_TOKEN"),
        help="Optional token protecting /__vcr/stats (or VCR_ADMIN_TOKEN env var).",
    )
    parser.add_argument(
        "--fault-config",
        default=None,
        help="Path to JSON file containing fault injection rules.",
    )
    parser.add_argument(
        "--fault",
        action="append",
        default=[],
        help="Inline fault rule, e.g. 'path=/api/orders,delay=250,status=503'.",
    )
    parser.add_argument(
        "--export-json",
        default=None,
        help="Export cassette database to JSON file and exit.",
    )
    parser.add_argument(
        "--import-json",
        default=None,
        help="Import cassette JSON file into database and exit.",
    )
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Replace existing cassette rows when importing JSON.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable HTTP request access logging.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.export_json and args.import_json:
        print("Use either --export-json or --import-json, not both.", file=sys.stderr)
        return 1

    if args.export_json:
        with CassetteStore(args.cassette) as store:
            count = store.export_json(args.export_json)
        print(f"Exported {count} interactions to {args.export_json}")
        return 0

    if args.import_json:
        with CassetteStore(args.cassette) as store:
            count = store.import_json(args.import_json, replace=args.replace)
        print(f"Imported {count} interactions into {args.cassette}")
        return 0

    if args.fault_config:
        engine = FaultEngine.from_json(args.fault_config)
    else:
        engine = FaultEngine()
    for spec in args.fault:
        engine.add_rule(FaultEngine.parse_inline_rule(spec))

    try:
        config = ProxyConfig(
            mode=args.mode,
            host=args.host,
            port=args.port,
            upstream=args.upstream,
            max_body_bytes=args.max_body_bytes,
            upstream_timeout=args.timeout,
            admin_token=args.admin_token,
            verbose=args.verbose,
        )
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    store = CassetteStore(args.cassette)
    server = VCRProxyServer(config=config, cassette=store, fault_engine=engine)

    def _stop(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    print(
        f"vcr-proxy listening on http://{config.host}:{config.port} "
        f"(mode={config.mode}, cassette={args.cassette})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
