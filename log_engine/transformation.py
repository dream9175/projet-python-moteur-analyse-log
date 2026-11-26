"""Chaîne paresseuse de validation, filtrage et normalisation."""

from collections.abc import Iterable, Iterator
from typing import cast

from .models import EventCategory, LogRecord, ParseStats
from .parsing import parse_line, route_structure


def classify_event(record: LogRecord) -> EventCategory:
    """Classe un log normalisé sans modifier les règles de détection.

    Authentification et connexion priment sur la gravité. Un code HTTP n'est
    interprété que si l'événement est explicitement HTTP ; un code applicatif
    quelconque ne devient donc pas une erreur HTTP.
    """
    match record:
        case {"event": "login_failed"}:
            return "auth_failure"
        case {"event": "login_success"}:
            return "auth_success"
        case {"event": "connection"}:
            return "connection"
        case {
            "event": "http_request" | "http_response",
            "payload": {"code": int() as code},
        } if type(code) is int and 400 <= code <= 499:
            return "http_client_error"
        case {
            "event": "http_request" | "http_response",
            "payload": {"code": int() as code},
        } if type(code) is int and 500 <= code <= 599:
            return "http_server_error"
        case {"event": "http_request" | "http_response"}:
            return "http_request"
        case {"level": "ERROR" | "CRITICAL"}:
            return "system_error"
        case {"payload": str() as text} if not text:
            return "empty"
        case {"payload": str()}:
            return "message"
        case {"payload": dict() as payload} if not payload:
            return "empty"
        case _:
            return "event"


def normalize_record(record: LogRecord) -> LogRecord:
    """Normalise un log validé sans modifier son dictionnaire d'origine.

    Le payload structuré est seulement lu. La casse de l'utilisateur est
    conservée, tandis que l'événement est uniformisé pour la détection.
    """
    result = record.copy()
    result["level"] = record["level"].strip().upper()
    result["user"] = record["user"].strip()
    ip, port, protocol = record["connection"]
    protocol = protocol.strip().upper()
    result["connection"] = (ip, port, protocol)
    source_payload = record["payload"]
    kind, content = route_structure(source_payload)
    match kind, content:
        case "raw", str() as text:
            cleaned = text.strip()
            result["payload"] = cleaned
            event = cleaned.lower()
            detail = cleaned or "raw"
        case "error", code if isinstance(source_payload, dict):
            event = source_payload.get("event", "").strip().lower()
            detail = f"{event or 'error'} (code={code})"
        case "connection", _:
            event = "connection"
            # Les métadonnées couvrent aussi les champs de tête et IPv6.
            detail = f"connection {protocol} {ip} port={port}"
        case "mapping", dict() as payload:
            event = payload.get("event", "").strip().lower()
            detail = event or "mapping"
        case _:
            raise ValueError(f"unsupported payload route: {kind}")
    result["event"] = event
    result["payload_kind"] = kind
    result["category"] = classify_event(result)
    result["message"] = (
        f"{record['timestamp'].isoformat()} [{result['level']}] "
        f"{result['user']}@{ip}: {detail}"
    )
    return result


def normalize_records(
    records: Iterable[LogRecord | None],
) -> Iterator[LogRecord]:
    """Écarte les rejets None, mais conserve les logs au payload vide."""
    valid = filter(lambda record: record is not None, records)
    # La lambda retire None ; mypy ne déduit pas ce raffinement via filter.
    return map(normalize_record, cast(Iterator[LogRecord], valid))


def transform_records(
    lines: Iterable[str], stats: ParseStats, *, strict: bool = False,
    max_line_length: int = 65536,
) -> Iterator[LogRecord]:
    """Garde map/filter paresseux : une ligne est traitée à chaque next()."""
    parsed = map(
        lambda line: parse_line(
            line, stats, strict=strict, max_line_length=max_line_length
        ),
        lines,
    )
    return normalize_records(parsed)
