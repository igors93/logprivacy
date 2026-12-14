"""Command-line interface for LogPrivacy.

Exit codes:

- ``0``: success; for ``scan`` commands, nothing sensitive was found and the
  whole input was inspected.
- ``1``: a ``scan`` command found sensitive data or could not inspect the
  whole input.
- ``2``: usage error, invalid policy file, invalid JSONL, or unreadable input
  or output.
- ``3``: the policy refused the data (a blocked category or an input limit).
  Streaming ``clean`` replaces each refused line with a marker, finishes the
  stream, and then exits with ``3``.

Errors are reported on one ``stderr`` line without source content.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import IO, Any, TextIO

from logprivacy.cleaner import Cleaner
from logprivacy.exceptions import (
    InputLimitExceededError,
    JSONLProcessingError,
    LogBlockedError,
    LogPrivacyError,
    PolicyConfigurationError,
)
from logprivacy.files import clean_file, scan_file
from logprivacy.files.operations import (
    MAX_PHYSICAL_LINE_CHARS,
    iter_bounded_text_lines,
    scan_text_stream,
)
from logprivacy.internal.pipeline import DEFAULT_MAX_TEXT_CHARS
from logprivacy.jsonl import clean_jsonl, scan_jsonl
from logprivacy.policy import CleanerPolicy

EXIT_OK = 0
EXIT_UNSAFE = 1
EXIT_USAGE = 2
EXIT_REFUSED = 3

_STDIO = "-"
_POLICIES: dict[str, Callable[[], CleanerPolicy]] = {
    "default": CleanerPolicy.default,
    "strict": CleanerPolicy.strict,
    "web": CleanerPolicy.web,
    "production": CleanerPolicy.production,
}


class _UsageError(Exception):
    """A user-facing configuration or input problem (exit code 2)."""


def _version() -> str:
    from logprivacy import __version__

    return __version__


def _policy(name: str) -> CleanerPolicy:
    """Return a built-in policy by name (kept for backward compatibility)."""
    try:
        return _POLICIES[name]()
    except KeyError:
        raise ValueError(f"Unknown policy: {name}") from None


def _resolve_policy(args: argparse.Namespace) -> CleanerPolicy:
    policy_file: Path | None = args.policy_file
    if policy_file is None:
        return _policy(args.policy)
    try:
        text = policy_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _UsageError(f"cannot read policy file {str(policy_file)!r}: {exc}") from None
    return CleanerPolicy.from_json(text)


def _add_policy_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--policy",
        choices=sorted(_POLICIES),
        default="default",
        help="built-in policy (default: %(default)s)",
    )
    group.add_argument(
        "--policy-file",
        type=Path,
        metavar="PATH",
        help="JSON policy file (schema_version 1), see CleanerPolicy.from_json",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="logprivacy",
        description="Clean sensitive data from logs.",
        epilog="Exit codes: 0 ok, 1 sensitive data found, 2 usage or input error, "
        "3 refused by policy. Use '-' for stdin/stdout.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    text_parser = subcommands.add_parser("text", help="Clean a text value ('-' reads stdin).")
    text_parser.add_argument("value")
    _add_policy_arguments(text_parser)

    scan_parser = subcommands.add_parser(
        "scan", help="Scan a log file ('-' reads stdin) and report risk."
    )
    scan_parser.add_argument("path")
    scan_parser.add_argument("--format", choices=("text", "json"), default="text")
    _add_policy_arguments(scan_parser)

    clean_parser = subcommands.add_parser(
        "clean",
        help="Clean a log file. '-' as input reads stdin; '-' or no --output writes stdout.",
    )
    clean_parser.add_argument("path")
    clean_parser.add_argument("--output", default=_STDIO)
    _add_policy_arguments(clean_parser)

    jsonl_parser = subcommands.add_parser("jsonl", help="Scan or clean JSON Lines files.")
    jsonl_commands = jsonl_parser.add_subparsers(dest="jsonl_command", required=True)

    jsonl_scan = jsonl_commands.add_parser("scan", help="Report lines with sensitive values.")
    jsonl_scan.add_argument("path")
    jsonl_scan.add_argument("--format", choices=("text", "json"), default="text")
    jsonl_scan.add_argument("--on-error", choices=("raise", "skip"), default="raise")
    _add_policy_arguments(jsonl_scan)

    jsonl_clean = jsonl_commands.add_parser("clean", help="Write a sanitized JSON Lines file.")
    jsonl_clean.add_argument("path")
    jsonl_clean.add_argument("--output", required=True)
    jsonl_clean.add_argument(
        "--on-error", choices=("raise", "skip", "placeholder"), default="raise"
    )
    _add_policy_arguments(jsonl_clean)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the LogPrivacy CLI and return its exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        policy = _resolve_policy(args)
        if args.command == "text":
            return _run_text(args, policy)
        if args.command == "scan":
            return _run_scan(args, policy)
        if args.command == "clean":
            return _run_clean(args, policy)
        if args.command == "jsonl" and args.jsonl_command == "scan":
            return _run_jsonl_scan(args, policy)
        if args.command == "jsonl" and args.jsonl_command == "clean":
            return _run_jsonl_clean(args, policy)
    except (LogBlockedError, InputLimitExceededError) as exc:
        return _fail(EXIT_REFUSED, str(exc))
    except (PolicyConfigurationError, JSONLProcessingError, _UsageError) as exc:
        return _fail(EXIT_USAGE, str(exc))
    except LogPrivacyError as exc:
        return _fail(EXIT_USAGE, str(exc))
    except OSError as exc:
        return _fail(EXIT_USAGE, _describe_os_error(exc))

    parser.error("unknown command")
    return EXIT_USAGE


def _run_text(args: argparse.Namespace, policy: CleanerPolicy) -> int:
    value: str = args.value
    if value == _STDIO:
        value = sys.stdin.read(DEFAULT_MAX_TEXT_CHARS + 1)
    print(Cleaner(policy=policy).clean_text(value))
    return EXIT_OK


def _run_scan(args: argparse.Namespace, policy: CleanerPolicy) -> int:
    if args.path == _STDIO:
        report = scan_text_stream(sys.stdin, cleaner=Cleaner(policy=policy), source_name="<stdin>")
    else:
        report = scan_file(Path(args.path), policy=policy)

    if args.format == "json":
        _print_json({"summary": report.summary(), "findings": report.details()})
    else:
        print(report.describe())
    return EXIT_OK if report.safe else EXIT_UNSAFE


def _run_clean(args: argparse.Namespace, policy: CleanerPolicy) -> int:
    if args.path != _STDIO and args.output != _STDIO:
        output = clean_file(Path(args.path), output=Path(args.output), policy=policy)
        print(f"Wrote cleaned file: {output}", file=sys.stderr)
        return EXIT_OK

    cleaner = Cleaner(policy=policy)
    source: IO[str]
    if args.path == _STDIO:
        source = sys.stdin
        return _clean_stream(source, cleaner, args.output)
    with Path(args.path).open("r", encoding="utf-8", errors="replace", newline="") as source:
        return _clean_stream(source, cleaner, args.output)


def _clean_stream(source: IO[str], cleaner: Cleaner, output: str) -> int:
    if output == _STDIO:
        return _clean_lines(source, sys.stdout, cleaner)
    with Path(output).open("w", encoding="utf-8", newline="") as target:
        return _clean_lines(source, target, cleaner)


def _clean_lines(source: IO[str], target: TextIO, cleaner: Cleaner) -> int:
    """Clean a stream line by line, replacing refused lines with safe markers."""
    refused = 0
    for _, line, line_error in iter_bounded_text_lines(source):
        if line_error is not None:
            refused += 1
            target.write(
                f"[LOGPRIVACY INPUT LIMIT EXCEEDED limit={line_error} "
                f"maximum={MAX_PHYSICAL_LINE_CHARS}]\n"
            )
            continue
        assert line is not None
        try:
            target.write(cleaner.clean_text(line))
        except LogBlockedError as exc:
            refused += 1
            target.write(f"[LOGPRIVACY BLOCKED categories={','.join(exc.categories)}]\n")
        except InputLimitExceededError as exc:
            refused += 1
            target.write(f"[LOGPRIVACY INPUT LIMIT EXCEEDED limit={exc.limit}]\n")
        target.flush()
    if refused:
        return _fail(EXIT_REFUSED, f"{refused} line(s) were refused by the policy")
    return EXIT_OK


def _run_jsonl_scan(args: argparse.Namespace, policy: CleanerPolicy) -> int:
    source: Path | TextIO = sys.stdin if args.path == _STDIO else Path(args.path)
    records = list(scan_jsonl(source, policy=policy, on_error=args.on_error))

    if args.format == "json":
        _print_json(
            [
                {
                    "line": record.line_number,
                    "complete": record.complete,
                    "limitations": list(record.limitations),
                    "findings": [finding.to_dict() for finding in record.findings],
                }
                for record in records
            ]
        )
    else:
        for record in records:
            status = "" if record.complete else " (incomplete)"
            print(f"line {record.line_number}: {len(record.findings)} finding(s){status}")
        if not records:
            print("LogPrivacy JSONL scan: no sensitive values were found.")
    return EXIT_UNSAFE if records else EXIT_OK


def _run_jsonl_clean(args: argparse.Namespace, policy: CleanerPolicy) -> int:
    source: Path | TextIO = sys.stdin if args.path == _STDIO else Path(args.path)
    result = clean_jsonl(source, output=Path(args.output), policy=policy, on_error=args.on_error)
    stats = result.stats
    print(
        f"Wrote cleaned JSONL: {args.output} "
        f"(read={stats.lines_read} written={stats.lines_written} "
        f"invalid={stats.invalid_lines} complete={'yes' if result.complete else 'no'})",
        file=sys.stderr,
    )
    return EXIT_OK


def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _fail(code: int, message: str) -> int:
    print(f"logprivacy: error: {message}", file=sys.stderr)
    return code


def _describe_os_error(exc: OSError) -> str:
    reason = exc.strerror or type(exc).__name__
    if exc.filename is not None:
        return f"{reason}: {str(exc.filename)!r}"
    return reason


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
