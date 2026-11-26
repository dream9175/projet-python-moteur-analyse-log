"""Relie l'ingestion, les transformations, les règles et l'agrégation."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict
from typing import Any

from .analysis import Analyzer
from .audit import build_audit
from .models import LogRecord, ParseStats
from .security_rules import (
    DEFAULT_RULES, SecurityRule, apply_security_rules, prepare_rules,
)
from .transformation import transform_records


def run_pipeline(
    sources: Iterable[str], *, blacklist: frozenset[str] = frozenset(),
    threshold: int = 3, max_identities: int = 100000,
    max_line_length: int = 65536, strict: bool = False,
    alert_sink: Callable[[dict[str, Any]], None] | None = None,
    rules: Iterable[SecurityRule] = DEFAULT_RULES,
    rule_config: Mapping[str, Any] | None = None,
    record_sink: Callable[[LogRecord], None] | None = None,
) -> dict[str, Any]:
    """Consomme le flux une fois et émet les alertes sans historique."""
    if type(max_line_length) is not int or max_line_length < 1:
        raise ValueError("max_line_length must be a positive integer")
    if record_sink is not None and not callable(record_sink):
        raise ValueError("record_sink must be callable")
    configured_rules = prepare_rules(rules)
    if rule_config is not None and not isinstance(rule_config, Mapping):
        raise ValueError("rule_config must be a mapping")
    config = dict(rule_config) if rule_config is not None else {}
    if any(not isinstance(key, str) for key in config):
        raise ValueError("rule_config keys must be strings")
    if {"record", "blacklist"} & config.keys():
        raise ValueError(
            "record and blacklist are reserved configuration keys"
        )
    analyzer = Analyzer(blacklist, threshold, max_identities)
    # Ensembles et règles doivent comparer les mêmes adresses IP normalisées.
    blacklist = analyzer.blacklist
    config["blacklist"] = blacklist
    stats = ParseStats()
    alerts_by_type: defaultdict[str, int] = defaultdict(int)
    counts_by_payload_kind: defaultdict[str, int] = defaultdict(int)
    total_alerts = 0
    records = transform_records(
        sources, stats, strict=strict, max_line_length=max_line_length
    )
    for record in records:
        counts_by_payload_kind[record["payload_kind"]] += 1
        alerts = analyzer.observe(record)
        alerts.extend(apply_security_rules(
            *configured_rules, record=record, **config
        ))
        if record_sink is not None:
            record_sink(record)
        for alert in alerts:
            total_alerts += 1
            alerts_by_type[alert["type"]] += 1
            if alert_sink is not None:
                alert_sink(alert)
    # Ces portées sont bien celles de ce module et de cet appel au pipeline.
    audit = build_audit(
        globals(), locals(), scope_name=f"{__name__}.run_pipeline"
    )
    return {
        "analysis": analyzer.summary(),
        "ingestion": asdict(stats),
        "transformation": {
            "counts_by_payload_kind": dict(
                sorted(counts_by_payload_kind.items())
            ),
        },
        "total_alerts": total_alerts,
        "alerts_by_type": dict(sorted(alerts_by_type.items())),
        "audit": audit,
    }
