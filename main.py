"""Démonstration en ligne de commande du traitement continu des logs."""

import argparse
import json
import os
import sys
import tempfile
from contextlib import ExitStack
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from log_engine.html_report import render_html
from log_engine.ingestion import read_sources
from log_engine.models import LogRecord
from log_engine.pipeline import run_pipeline
from log_engine.reporting import explain_alert, format_preview, render_report
from log_engine.security_rules import RuleExecutionError

ROOT = Path(__file__).resolve().parent


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "expected a positive integer"
        ) from error
    if not 1 <= number <= sys.maxsize - 2:
        raise argparse.ArgumentTypeError(
            f"expected an integer from 1 to {sys.maxsize - 2}"
        )
    return number


def load_blacklist(path: Path, limit: int) -> frozenset[str]:
    addresses: set[str] = set()
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            value = line.partition("#")[0].strip()
            if not value:
                continue
            try:
                addresses.add(str(ip_address(value)))
            except ValueError as error:
                raise ValueError(
                    f"invalid blacklist IP on line {number}"
                ) from error
            if len(addresses) > limit:
                raise ValueError("blacklist exceeds max_identities")
    return frozenset(addresses)


def display_limit(value: str) -> int:
    """Limite la taille des aperçus demandés depuis la ligne de commande."""
    number = positive_int(value)
    if number > 100:
        raise argparse.ArgumentTypeError("display limit must be at most 100")
    return number


def check_destinations(inputs: list[Path], destinations: list[Path]) -> None:
    """Empêche qu'un rapport écrase un fichier d'entrée ou un autre rapport."""
    for destination in destinations:
        for source in inputs:
            same_path = destination.resolve() == source.resolve()
            same_file = (
                destination.exists() and source.exists()
                and os.path.samefile(destination, source)
            )
            if same_path or same_file:
                raise ValueError(
                    f"output would overwrite an input: {destination}"
                )
    for index, destination in enumerate(destinations):
        check_pairs = destinations[:index]
        for other in check_pairs:
            if destination.resolve() == other.resolve() or (
                destination.exists() and other.exists()
                and os.path.samefile(destination, other)
            ):
                raise ValueError("output files must be distinct")


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stream, validate and analyze system/network log files.",
        epilog="Files are processed in the specified order, without sorting.",
    )
    parser.add_argument(
        "files", nargs="*", type=Path,
        help="UTF-8 log sources; use - once to read standard input",
    )
    parser.add_argument(
        "--blacklist", type=Path, default=ROOT / "data/blacklist.txt"
    )
    parser.add_argument("--threshold", type=positive_int, default=3)
    parser.add_argument("--max-identities", type=positive_int, default=100000)
    parser.add_argument("--max-line-length", type=positive_int, default=65536)
    parser.add_argument(
        "--strict", action="store_true", help="stop at first invalid line"
    )
    parser.add_argument("--output-dir", type=Path, default=Path("outputs"))
    parser.add_argument(
        "--preview", type=display_limit, default=0, metavar="N",
        help="show the first N normalized records (1-100; default: none)",
    )
    parser.add_argument(
        "--top", type=display_limit, default=5, metavar="N",
        help="ranking size and maximum displayed alerts (1-100; default: 5)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    sources = args.files or [
        ROOT / "data/demo_part1.log", ROOT / "data/demo_part2.log"
    ]
    if sources.count(Path("-")) > 1:
        parser.error("standard input (-) can appear only once")
    input_files = [path for path in sources if path != Path("-")]
    destinations = [args.output_dir / name for name in (
        "summary.json", "alerts.jsonl", "audit.json", "rapport.html"
    )]
    temporary: list[Path] = []
    previews: list[str] = []
    alert_examples: list[str] = []
    try:
        check_destinations(input_files + [args.blacklist], destinations)
        blacklist = load_blacklist(args.blacklist, args.max_identities)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        with ExitStack() as stack:
            # Les quatre rapports sont d'abord écrits dans des fichiers
            # temporaires : une erreur du pipeline préserve les anciens.
            streams = []
            for destination in destinations:
                stream = stack.enter_context(tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=args.output_dir,
                    prefix=f".{destination.name}.",
                    suffix=".tmp", delete=False,
                ))
                temporary.append(Path(stream.name))
                streams.append(stream)
            summary_stream, alerts_stream, audit_stream, html_stream = streams

            def emit_alert(alert: dict[str, Any]) -> None:
                alerts_stream.write(
                    json.dumps(alert, ensure_ascii=False) + "\n"
                )
                if len(alert_examples) < args.top:
                    alert_examples.append(explain_alert(alert))

            def preview_record(record: LogRecord) -> None:
                if len(previews) < args.preview:
                    previews.append(format_preview(record))

            input_sources = (
                sys.stdin if path == Path("-") else path for path in sources
            )
            lines = read_sources(input_sources, args.max_line_length)
            stack.callback(lines.close)
            result = run_pipeline(
                lines,
                blacklist=blacklist, threshold=args.threshold,
                max_identities=args.max_identities,
                max_line_length=args.max_line_length,
                strict=args.strict, alert_sink=emit_alert,
                record_sink=preview_record if args.preview else None,
            )
            audit = result.pop("audit")
            result["configuration"] = {
                "sources": [str(path) for path in sources],
                "threshold": args.threshold,
                "max_identities": args.max_identities,
                "max_line_length": args.max_line_length,
                "strict": args.strict,
                "preview": args.preview,
                "top": args.top,
                "ordering": "input order; naive timestamps interpreted as UTC",
            }
            json.dump(result, summary_stream, ensure_ascii=False, indent=2)
            summary_stream.write("\n")
            json.dump(audit, audit_stream, ensure_ascii=False, indent=2)
            audit_stream.write("\n")
            html_stream.write(render_html(
                result, top=args.top, preview=previews, alerts=alert_examples,
            ))
            console_report = render_report(
                result, top=args.top, preview=previews, alerts=alert_examples,
            )
        # La publication ne commence qu'après la réussite du pipeline.
        for temporary_path, destination in zip(temporary, destinations):
            temporary_path.replace(destination)
    except (OSError, UnicodeError, ValueError, RuleExecutionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    finally:
        for path in temporary:
            path.unlink(missing_ok=True)
    counts = result["ingestion"]
    print(
        f"Read {counts['lines']} lines: {counts['valid_lines']} valid, "
        f"{counts['blank_lines']} blank, {counts['invalid_lines']} invalid."
    )
    print(f"Security alerts: {result['total_alerts']}")
    print(console_report)
    print(f"Reports: {args.output_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
