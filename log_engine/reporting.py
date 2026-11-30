"""Présente les résultats en console avec des aperçus de taille bornée."""

from collections.abc import Mapping, Sequence
from heapq import nsmallest
from typing import Any
import unicodedata

from .models import LogRecord


def safe_text(value: object, limit: int = 72) -> str:
    """Tronque l'affichage et neutralise les caractères de contrôle."""
    text = str(value)
    cleaned = "".join(
        f"\\u{ord(char):04x}" if unicodedata.category(char).startswith("C")
        else char for char in text[:limit]
    )
    if len(text) > limit or len(cleaned) > limit:
        return cleaned[:limit - 3] + "..."
    return cleaned


def format_table(
    headers: Sequence[str], rows: Sequence[Sequence[object]],
) -> str:
    """Aligne un petit ensemble de lignes destinées à l'affichage."""
    cells = [list(map(safe_text, headers))]
    cells.extend(list(map(safe_text, row)) for row in rows)
    widths = [max(len(row[i]) for row in cells) for i in range(len(headers))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths))
             for row in cells]
    lines.insert(1, "  ".join("-" * width for width in widths))
    return "\n".join(lines) if rows else "No entries."


def top_counts(counts: Mapping[str, int], limit: int) -> list[tuple[str, int]]:
    """Garde N entrées ; départage les égalités par ordre alphabétique."""
    if limit < 1:
        raise ValueError("ranking limit must be positive")
    return nsmallest(
        limit, counts.items(), key=lambda item: (-item[1], item[0])
    )


def format_preview(record: LogRecord) -> str:
    """Produit un aperçu court sans conserver le log ou son payload."""
    category = record.get("category", "uncategorized")
    return f"[{category}] {safe_text(record.get('message', ''), 120)}"


def explain_alert(alert: Mapping[str, Any]) -> str:
    """Explique les alertes connues et prévoit le cas des règles ajoutées."""
    match alert:
        case {"type": "brute_force", "details": {
            "consecutive_failures": int() as count,
        }}:
            reason = f"At least {count} consecutive login failures"
        case {"type": "blacklist"}:
            reason = "Source IP is present in the blacklist"
        case {"type": "critical"}:
            reason = "Event severity is CRITICAL"
        case {"details": {"message": str() as message}}:
            reason = message
        case _:
            reason = "Security rule matched"
    return (
        f"{safe_text(alert.get('timestamp', ''), 40)} "
        f"[{safe_text(alert.get('type', 'unknown'), 32)}] "
        f"{safe_text(alert.get('user', ''), 32)}@"
        f"{safe_text(alert.get('ip', ''), 45)}: {safe_text(reason)}"
    )


def render_report(
    result: Mapping[str, Any], *, top: int = 5,
    preview: Sequence[str] = (), alerts: Sequence[str] = (),
) -> str:
    """Affiche compteurs et extraits ; les exports restent complets."""
    analysis = result["analysis"]
    ingestion = result["ingestion"]
    sections = []
    if preview:
        sections.append("NORMALIZED PREVIEW\n" + "\n".join(preview))
    sections.append("INPUT SUMMARY\n" + format_table(
        ("Status", "Lines"),
        [(name, ingestion[name]) for name in (
            "lines", "valid_lines", "blank_lines", "invalid_lines",
        )],
    ))
    for title, key in (("SEVERITY", "counts_by_level"),
                       ("EVENT CATEGORIES", "counts_by_category")):
        sections.append(title + "\n" + format_table(
            ("Category", "Events"), sorted(analysis[key].items()),
        ))
    for title, key in (("USERS", "counts_by_user"), ("IPS", "counts_by_ip")):
        sections.append(f"TOP {top} {title}\n" + format_table(
            ("Identity", "Events"), top_counts(analysis[key], top),
        ))
    sections.append("IP SETS\n" + format_table(
        ("Set", "Addresses"),
        [(name, len(analysis[name])) for name in (
            "active_ips", "error_ips", "blacklist",
        )] + [(name, len(values)) for name, values
              in analysis["set_operations"].items()],
    ))
    sections.append("ALERT COUNTS\n" + format_table(
        ("Type", "Alerts"), sorted(result["alerts_by_type"].items()),
    ))
    if alerts:
        sections.append(
            f"FIRST {len(alerts)} ALERTS (input order)\n" + "\n".join(alerts)
        )
        omitted = result["total_alerts"] - len(alerts)
        if omitted:
            sections.append(f"{omitted} more alerts in alerts.jsonl.")
    elif not result["total_alerts"]:
        sections.append("No security alerts.")
    return "\n\n".join(sections)
