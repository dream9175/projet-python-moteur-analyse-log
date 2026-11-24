"""Schémas partagés des logs et compteurs d'ingestion."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, TypedDict

LEVELS = frozenset({"INFO", "WARNING", "ERROR", "CRITICAL"})
PROTOCOLS = frozenset({"TCP", "UDP", "UNKNOWN"})
PayloadKind = Literal["raw", "mapping", "error", "connection"]
EventCategory = Literal[
    "auth_failure", "auth_success", "connection", "http_client_error",
    "http_server_error", "http_request", "system_error", "message",
    "event", "empty",
]


class ParsedRecord(TypedDict):
    """Champs obligatoires d'un log parsé, stocké comme dictionnaire."""

    timestamp: datetime
    level: str
    ip: str
    user: str
    payload: dict[str, Any] | str
    connection: tuple[str, int, str]


class LogRecord(ParsedRecord, total=False):
    """Champs dérivés ajoutés lors de la normalisation."""

    event: str
    message: str
    payload_kind: PayloadKind
    category: EventCategory


@dataclass
class ParseStats:
    """Compte chaque ligne physique sans conserver les contenus rejetés."""

    lines: int = 0
    blank_lines: int = 0
    invalid_lines: int = 0
    valid_lines: int = 0
    rejected_by_reason: dict[str, int] = field(default_factory=dict)

    def reject(self, reason: str) -> None:
        self.invalid_lines += 1
        self.rejected_by_reason[reason] = (
            self.rejected_by_reason.get(reason, 0) + 1
        )
