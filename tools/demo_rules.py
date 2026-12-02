"""Démontre une règle supplémentaire : python -m tools.demo_rules."""

import json
from pathlib import Path
from typing import Any

from log_engine.ingestion import read_sources
from log_engine.pipeline import run_pipeline
from log_engine.security_rules import DEFAULT_RULES
from main import load_blacklist


ROOT = Path(__file__).resolve().parents[1]


def watched_user_rule(
    record: dict[str, Any], **config: Any,
) -> dict[str, Any] | None:
    """Montre une règle configurée par des paramètres nommés partagés."""
    watched = config.get("watched_users", frozenset())
    if not isinstance(watched, frozenset) or any(
        not isinstance(user, str) for user in watched
    ):
        raise ValueError("watched_users must be a frozenset of user IDs")
    if record["user"] not in watched:
        return None
    return {
        "type": "watched_user", "ip": record["ip"], "user": record["user"],
        "timestamp": record["timestamp"].isoformat(),
        "details": {"message": "User belongs to the configured watch set"},
    }


def main() -> int:
    sources = (ROOT / "data/demo_part1.log", ROOT / "data/demo_part2.log")
    lines = read_sources(sources)
    try:
        result = run_pipeline(
            lines, blacklist=load_blacklist(ROOT / "data/blacklist.txt", 100),
            rules=(*DEFAULT_RULES, watched_user_rule),
            rule_config={"watched_users": frozenset({"bob"})},
        )
    finally:
        lines.close()
    print(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
