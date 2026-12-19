"""Command-line interface: scan / pin / verify."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .models import Severity
from .pinning import pin, verify
from .report import render_json, render_sarif, render_text
from .scanner import scan

GRADE_MIN_SCORE = {"A": 90, "B": 75, "C": 60, "D": 40, "F": 0}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skilltrust",
        description="Offline, deterministic trust scanner for AI agent skills and MCP configs.",
    )
    parser.add_argument("--version", action="version", version=f"skilltrust {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser("scan", help="Scan a skill folder, MCP config, or single file")
    scan_parser.add_argument("path", help="Path to scan")
    scan_parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan_parser.add_argument(
        "--fail-under", choices=list(GRADE_MIN_SCORE), default=None, metavar="GRADE",
        help="Exit non-zero if the grade is below GRADE (default: fail on critical findings)",
    )

    pin_parser = sub.add_parser("pin", help="Write skilltrust.lock.json with sha256 of every file")
    pin_parser.add_argument("path")

    verify_parser = sub.add_parser("verify", help="Verify files against skilltrust.lock.json")
    verify_parser.add_argument("path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.path)
    try:
        if args.command == "scan":
            result = scan(target)
            renderer = {"text": render_text, "json": render_json, "sarif": render_sarif}[args.format]
            print(renderer(result))
            if args.fail_under:
                return 1 if result.score < GRADE_MIN_SCORE[args.fail_under] else 0
            return 1 if any(f.severity is Severity.CRITICAL for f in result.findings) else 0
        if args.command == "pin":
            lock_path = pin(target)
            print(f"Pinned {target} -> {lock_path}")
            return 0
        if args.command == "verify":
            problems = verify(target)
            if problems:
                print(f"Verification FAILED for {target}:")
                for problem in problems:
                    print(f"  {problem}")
                return 1
            print(f"Verification OK: {target} matches skilltrust.lock.json")
            return 0
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
