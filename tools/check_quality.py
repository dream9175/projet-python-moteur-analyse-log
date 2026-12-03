"""Lance tests, style et typage du code de production en une commande."""

import importlib.util
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    """Utilise cet interpréteur et s'arrête au premier contrôle en échec."""
    missing = [name for name in ("pytest", "flake8", "mypy")
               if importlib.util.find_spec(name) is None]
    if missing:
        print(
            "Missing quality tools: " + ", ".join(missing)
            + ". Install requirements-dev.txt in a development venv.",
            file=sys.stderr,
        )
        return 1
    commands = (
        ("pytest", "-q"),
        ("flake8", "main.py", "log_engine", "tools", "tests"),
        ("mypy", "--config-file", "setup.cfg"),
    )
    for arguments in commands:
        print(f"Checking: {' '.join(arguments)}", flush=True)
        completed = subprocess.run(
            [sys.executable, "-m", *arguments], cwd=ROOT, check=False,
        )
        if completed.returncode:
            return completed.returncode
    print("All quality checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
