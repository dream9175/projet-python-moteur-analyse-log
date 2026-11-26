"""Règles de sécurité composables, passées comme fonctions ordinaires."""

from collections.abc import Callable, Iterable
from datetime import datetime
from functools import lru_cache
from ipaddress import ip_address
import json
from typing import Any


SecurityRule = Callable[..., dict[str, Any] | None]
_ALERT_TEXT_FIELDS = ("type", "ip", "user", "timestamp")
_ALERT_FIELDS = frozenset((*_ALERT_TEXT_FIELDS, "details"))
_ALERT_ENCODER = json.JSONEncoder(allow_nan=False)


class RuleExecutionError(RuntimeError):
    """Une règle a échoué ; l'exception initiale reste accessible."""


def prepare_rules(rules: Iterable[SecurityRule]) -> tuple[SecurityRule, ...]:
    """Fixe l'ordre des règles et les valide avant de lire les logs."""
    try:
        prepared = tuple(rules)
    except TypeError as error:
        raise ValueError("rules must be an iterable of functions") from error
    for position, rule in enumerate(prepared, 1):
        if not callable(rule):
            raise ValueError(f"security rule {position} is not callable")
    return prepared


def _validate_record(record: Any) -> dict[str, Any]:
    """Vérifie les champs communs aux règles fournies."""
    if not isinstance(record, dict):
        raise ValueError("record must be a normalized log dictionary")
    for field in ("ip", "user", "level"):
        if not isinstance(record.get(field), str) or not record[field]:
            raise ValueError(f"record must contain a nonempty {field} string")
    if not isinstance(record.get("timestamp"), datetime):
        raise ValueError("record timestamp must be a datetime")
    return record


@lru_cache(maxsize=8)
def _checked_blacklist(blacklist: frozenset[Any]) -> frozenset[str]:
    """Valide la blacklist immuable une fois, pas à chaque ligne."""
    if any(not isinstance(ip, str) for ip in blacklist):
        raise ValueError("blacklist must contain only IP strings")
    try:
        return frozenset(str(ip_address(ip.strip())) for ip in blacklist)
    except ValueError as error:
        raise ValueError("blacklist contains an invalid IP address") from error


def _validate_blacklist(blacklist: Any) -> frozenset[str]:
    if not isinstance(blacklist, frozenset):
        raise ValueError("blacklist must be a frozenset of IP strings")
    return _checked_blacklist(blacklist)


def _alert(
    record: dict[str, Any], alert_type: str, details: dict[str, Any]
) -> dict[str, Any]:
    return {
        "type": alert_type,
        "ip": record["ip"],
        "user": record["user"],
        "timestamp": record["timestamp"].isoformat(),
        "details": details,
    }


def blacklist_rule(
    record: dict[str, Any], **config: Any
) -> dict[str, Any] | None:
    """Signale une IP source présente dans la blacklist configurée."""
    record = _validate_record(record)
    blacklist = _validate_blacklist(config.get("blacklist", frozenset()))
    if record["ip"] in blacklist:
        return _alert(
            record,
            "blacklist",
            {"message": "Source IP is present in the blacklist"},
        )
    return None


def critical_rule(
    record: dict[str, Any], **config: Any
) -> dict[str, Any] | None:
    """Signale un événement CRITICAL quelle que soit son IP source."""
    record = _validate_record(record)
    if record["level"] == "CRITICAL":
        return _alert(record, "critical", {"level": record["level"]})
    return None


DEFAULT_RULES = (blacklist_rule, critical_rule)


def _validate_alert(result: Any, rule_name: str) -> dict[str, Any]:
    """Attribue à la bonne règle tout résultat invalide ou non sérialisable."""
    prefix = f"security rule {rule_name!r}"
    if not isinstance(result, dict):
        raise ValueError(f"{prefix} must return a dictionary or None")
    if not _ALERT_FIELDS <= result.keys():
        raise ValueError(f"{prefix} returned an incomplete alert")
    if any(
        not isinstance(result[key], str) or not result[key].strip()
        for key in _ALERT_TEXT_FIELDS
    ):
        raise ValueError(f"{prefix} alert metadata must be nonempty strings")
    if not isinstance(result["details"], dict):
        raise ValueError(f"{prefix} alert details must be a dictionary")
    try:
        _ALERT_ENCODER.encode(result)
    except (TypeError, ValueError, OverflowError, RecursionError) as error:
        raise ValueError(f"{prefix} returned a non-JSON alert") from error
    return result


def apply_security_rules(
    *args: SecurityRule, **kwargs: Any,
) -> list[dict[str, Any]]:
    """Appelle chaque règle fournie avec le log et les paramètres dynamiques.

    Chaque règle retourne une alerte compatible JSON ou None. Elle vérifie les
    paramètres qu'elle utilise. Une liste vide est autorisée ; une exception
    d'une règle arrête le traitement en conservant sa cause initiale.
    """
    if "record" not in kwargs:
        raise ValueError("apply_security_rules requires record as a keyword")
    record = _validate_record(kwargs["record"])
    config = {key: value for key, value in kwargs.items() if key != "record"}
    if "blacklist" in config:
        config["blacklist"] = _validate_blacklist(config["blacklist"])
    rules = prepare_rules(args)

    alerts = []
    for rule in rules:
        name = getattr(rule, "__qualname__", type(rule).__qualname__)
        try:
            result = rule(record, **config)
        except MemoryError:
            raise
        except Exception as error:
            raise RuleExecutionError(
                f"security rule {name!r} failed ({type(error).__name__})"
            ) from error
        if result is None:
            continue
        alerts.append(_validate_alert(result, name))
    return alerts
