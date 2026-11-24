"""Petits constructeurs d'entrées partagés entre les tests."""

import json


def raw_record(**changes):
    record = {
        "timestamp": "2026-11-23T08:00:00Z",
        "level": "ERROR",
        "ip": "192.0.2.10",
        "user": "Alice",
        "payload": {"event": "login_failed", "port": 22, "protocol": "TCP"},
    }
    record.update(changes)
    return record


def line(**changes):
    return json.dumps(raw_record(**changes))
