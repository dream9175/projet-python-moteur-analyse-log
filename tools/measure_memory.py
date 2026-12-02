"""Mesure les allocations Python sur des flux de taille croissante.

Depuis la racine : python -m tools.measure_memory --output results.json
tracemalloc suit les allocations Python, pas toute la RAM du processus.
"""

import argparse
from contextlib import ExitStack
import gc
import json
from pathlib import Path
import platform
import sys
import tempfile
from time import perf_counter
import tracemalloc

from log_engine.pipeline import run_pipeline
from log_engine.ingestion import read_sources
from tools.generate_logs import generate_lines, positive_integer


def measure(
    count: int, identities: int, source: str = "iterator"
) -> dict[str, object]:
    """Génère le fichier avant de mesurer uniquement son traitement."""
    if source not in {"iterator", "file"}:
        raise ValueError("source must be iterator or file")
    with ExitStack() as stack:
        lines = generate_lines(count, identities)
        file_bytes = None
        if source == "file":
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            path = Path(directory) / "generated.jsonl"
            with path.open("w", encoding="utf-8", newline="\n") as stream:
                stream.writelines(lines)
            file_bytes = path.stat().st_size
            lines = read_sources([path])
        stack.callback(lines.close)
        gc.collect()
        tracemalloc.start()
        start = perf_counter()
        try:
            summary = run_pipeline(lines)
            elapsed = perf_counter() - start
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    return {
        "input_lines": count,
        "identities": identities,
        "source": source,
        "file_bytes": file_bytes,
        "elapsed_seconds": round(elapsed, 6),
        "current_bytes": current,
        "peak_bytes": peak,
        "summary": summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sizes", nargs="+", type=positive_integer, default=[10_000, 100_000]
    )
    parser.add_argument("--identities", type=positive_integer, default=32)
    parser.add_argument(
        "--source", choices=("iterator", "file"), default="iterator",
        help="Read a generated iterator or a real temporary UTF-8 file",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        results = [
            measure(count, args.identities, args.source)
            for count in args.sizes
        ]
        evidence = {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "measurement": (
                "tracemalloc peak traced Python allocations; not RSS"
            ),
            "input": (
                f"synthetic JSONL {args.source}; no input list or "
                "retained alerts; file generation excluded from measurement"
            ),
            "limitation": (
                "Fixed identity cardinality only. Exact IP/user aggregates "
                "and authentication state grow with the number of "
                "distinct identities."
            ),
            "results": results,
        }
        text = json.dumps(evidence, indent=2, ensure_ascii=False) + "\n"
        if args.output is None:
            sys.stdout.write(text)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"Memory measurement failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
