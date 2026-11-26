"""Valide les lignes JSON ou séparées par | avant normalisation."""

import json
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any

from .models import LEVELS, PROTOCOLS, LogRecord, ParseStats, PayloadKind


class InvalidLog(ValueError):
    """Un log ne respecte pas le format d'entrée attendu."""


def route_structure(value: Any) -> tuple[PayloadKind, Any]:
    """Teste les motifs particuliers avant le dictionnaire générique."""
    match value:
        case {"level": str() as level, "code": code} if (
            level.strip().upper() == "ERROR"
        ):
            return "error", code
        case {
            "event": str() as event,
            "connection": (str() as ip, int() as port, str() as protocol),
        } if event.strip().lower() == "connection":
            # Le parseur enveloppe ici les tableaux JSON de connexion.
            return "connection", (ip, port, protocol)
        case dict():
            return "mapping", value
        case str():
            return "raw", value
        case (str() as ip, int() as port, str() as protocol):
            return "connection", (ip, port, protocol)
        case _:
            raise InvalidLog("unsupported_structure")


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise InvalidLog("invalid_timestamp")
    text = value.strip()
    if len(text) < 11 or text[10] not in ("T", " "):
        raise InvalidLog("invalid_timestamp")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise InvalidLog("invalid_timestamp") from error


def _reject_json_constant(value: str) -> None:
    """Refuse les constantes JavaScript que le décodeur Python tolère."""
    raise ValueError(f"nonstandard JSON constant: {value}")


_JSON_DECODER = json.JSONDecoder(parse_constant=_reject_json_constant)


def _decode_json(text: str) -> Any:
    """Réutilise le même décodeur configuré pour toutes les lignes."""
    try:
        return _JSON_DECODER.decode(text)
    except (ValueError, RecursionError) as error:
        raise InvalidLog("invalid_json") from error


def _decode(text: str) -> dict[str, Any]:
    if text.startswith(("{", "[")):
        value = _decode_json(text)
        if not isinstance(value, dict):
            # Un tableau de connexion seul n'a ni date ni utilisateur.
            if isinstance(value, list):
                route_structure(tuple(value))
            raise InvalidLog("incomplete_record")
        return value
    parts = text.split("|", 4)
    if len(parts) != 5:
        raise InvalidLog("invalid_raw_format")
    record = dict(zip(
        ("timestamp", "level", "ip", "user", "payload"), parts
    ))
    payload = parts[4].strip()
    if payload.startswith(("{", "[")):
        record["payload"] = _decode_json(payload)
    return record


def _validate(value: dict[str, Any]) -> LogRecord:
    if not {"timestamp", "level", "ip", "user"} <= value.keys():
        raise InvalidLog("missing_fields")
    timestamp = _timestamp(value["timestamp"])
    if not isinstance(value["level"], str):
        raise InvalidLog("invalid_level")
    level = value["level"].strip().upper()
    if level not in LEVELS:
        raise InvalidLog("invalid_level")
    if not isinstance(value["ip"], str):
        raise InvalidLog("invalid_ip")
    try:
        ip = str(ip_address(value["ip"].strip()))
    except ValueError as error:
        raise InvalidLog("invalid_ip") from error
    user = value["user"]
    if not isinstance(user, str) or not user.strip():
        raise InvalidLog("invalid_user")
    payload = value.get("payload", "")
    if isinstance(payload, list):
        kind, connection = route_structure(tuple(payload))
        if kind != "connection":
            raise InvalidLog("invalid_connection")
        payload = {"event": "connection", "connection": connection}
    if not isinstance(payload, (dict, str)):
        raise InvalidLog("invalid_payload")
    metadata = payload if isinstance(payload, dict) else {}
    port = value.get("port", metadata.get("port", 0))
    protocol = value.get("protocol", metadata.get("protocol", "UNKNOWN"))
    connection = value.get("connection", metadata.get("connection"))
    if connection is not None:
        if not isinstance(connection, (tuple, list)):
            raise InvalidLog("invalid_connection")
        kind, parts = route_structure(tuple(connection))
        if kind != "connection":
            raise InvalidLog("invalid_connection")
        connection_ip, port, protocol = parts
        try:
            connection_ip = str(ip_address(connection_ip.strip()))
        except ValueError as error:
            raise InvalidLog("invalid_connection") from error
        if connection_ip != ip:
            raise InvalidLog("connection_ip_mismatch")
    if type(port) is not int or not 0 <= port <= 65535:
        raise InvalidLog("invalid_port")
    if (
        not isinstance(protocol, str)
        or protocol.strip().upper() not in PROTOCOLS
    ):
        raise InvalidLog("invalid_protocol")
    if isinstance(payload, dict):
        event = payload.get("event", "")
        if not isinstance(event, str):
            raise InvalidLog("invalid_event")
    return {
        "timestamp": timestamp,
        "level": level,
        "ip": ip,
        "user": user,
        "payload": payload,
        "connection": (ip, port, protocol),
    }


def parse_line(
    line: str, stats: ParseStats | None = None, *, strict: bool = False,
    max_line_length: int = 65536,
) -> LogRecord | None:
    """Retourne un dictionnaire validé ou compte puis ignore le rejet."""
    if stats is None:
        stats = ParseStats()
    stats.lines += 1
    try:
        # Mesurer avant strip()/JSON évite de copier une ligne géante rejetée.
        content_length = len(line)
        if line.endswith("\r\n"):
            content_length -= 2
        elif line.endswith(("\r", "\n")):
            content_length -= 1
        if content_length > max_line_length:
            raise InvalidLog("line_too_long")
        text = line.strip()
        if not text:
            stats.blank_lines += 1
            return None
        record = _validate(_decode(text))
    except InvalidLog as error:
        stats.reject(str(error))
        if strict:
            raise InvalidLog(f"line {stats.lines}: {error}") from error
        return None
    stats.valid_lines += 1
    return record
