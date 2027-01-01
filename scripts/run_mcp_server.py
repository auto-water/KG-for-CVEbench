#!/usr/bin/env python3
"""Run the CVE Knowledge Graph FastMCP server.

Supports Streamable HTTP (default) and stdio transports.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cve_kg import config  # noqa: E402
from cve_kg.mcp_server import create_mcp_server  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the CVE Knowledge Graph FastMCP server"
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=config.DEFAULT_DB_PATH,
        help="Path to the SQLite knowledge-graph database",
    )
    parser.add_argument(
        "--transport",
        choices=["streamable-http", "stdio"],
        default="streamable-http",
        help="MCP transport to serve",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind for streamable-http transport",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=18765,
        help="Port to bind for streamable-http transport",
    )
    parser.add_argument(
        "--path",
        default="/mcp",
        help="HTTP path for the MCP endpoint",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    mcp = create_mcp_server(db_path=args.db_path)
    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.run(
            transport="streamable-http",
            host=args.host,
            port=args.port,
            path=args.path,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
