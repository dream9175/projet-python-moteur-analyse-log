"""Compte les logs au fil de l'eau et détecte les échecs de connexion."""

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
import sys
from typing import Any


@dataclass(slots=True)
class _LoginState:
    """Garde le cycle d'authentification en cours et son état d'alerte."""

    events: deque[str]
    alerted: bool = False


def _completed_failure_cycle(events: deque[str], threshold: int) -> bool:
    """Valide un cycle complet en éliminant les préfixes interrompus.

    Après une réussite, les anciens échecs ne comptent plus. Une série déjà
    signalée n'est pas réexaminée à chaque nouvel échec.
    """
    while len(events) >= threshold:
        for event in events:
            if event == "login_failed":
                continue
            break
        else:
            # Le else du for prouve que tous les événements étaient des échecs.
            return True

        # Une réussite coupe la série : seuls les événements suivants restent.
        while events:
            if events.popleft() == "login_success":
                break
    return False


class Analyzer:
    """Agrège le flux sans conserver les enregistrements eux-mêmes.

    Les compteurs exacts occupent une mémoire proportionnelle aux IP et aux
    utilisateurs distincts. Chaque identité conserve au plus ``threshold``
    événements d'authentification ; leur nombre est aussi limité.
    """

    def __init__(
        self,
        blacklist: frozenset[str],
        threshold: int = 3,
        max_identities: int = 100_000,
    ) -> None:
        if not isinstance(blacklist, frozenset):
            raise ValueError("blacklist must be a frozenset of IP strings")
        if any(not isinstance(ip, str) for ip in blacklist):
            raise ValueError("blacklist must contain only IP strings")
        if type(threshold) is not int or not 1 <= threshold <= sys.maxsize - 2:
            raise ValueError("threshold is outside the supported range")
        if type(max_identities) is not int or max_identities < 1:
            raise ValueError("max_identities must be a positive integer")
        if len(blacklist) > max_identities:
            raise ValueError("blacklist exceeds the max_identities limit")

        try:
            self.blacklist = frozenset(
                str(ip_address(ip.strip())) for ip in blacklist
            )
        except ValueError as error:
            raise ValueError(
                "blacklist contains an invalid IP address"
            ) from error
        self.threshold = threshold
        self.max_identities = max_identities
        self.total_records = 0
        self.counts_by_level: defaultdict[str, int] = defaultdict(int)
        self.counts_by_user: defaultdict[str, int] = defaultdict(int)
        self.counts_by_ip: defaultdict[str, int] = defaultdict(int)
        self.counts_by_category: defaultdict[str, int] = defaultdict(int)
        self.active_ips: set[str] = set()
        self.error_ips: set[str] = set()
        self._login_states: dict[tuple[str, str], _LoginState] = {}
        self._brute_force_alerts = 0

    def _check_capacity(self, ip: str, user: str, event: str) -> None:
        """Refuse une nouvelle identité avant de modifier les compteurs."""
        if (
            ip not in self.active_ips
            and len(self.active_ips) >= self.max_identities
        ):
            raise ValueError("unique IP count exceeds max_identities")
        if (
            user not in self.counts_by_user
            and len(self.counts_by_user) >= self.max_identities
        ):
            raise ValueError("unique user count exceeds max_identities")
        if (
            event in {"login_failed", "login_success"}
            and (ip, user) not in self._login_states
            and len(self._login_states) >= self.max_identities
        ):
            raise ValueError("authentication identities exceed max_identities")

    def observe(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Compte un log normalisé et détecte au plus une force brute.

        Une série appartient au couple (IP, utilisateur). Seule une connexion
        réussie réinitialise ce couple. Les autres événements ne coupent pas la
        série. ERROR et CRITICAL placent l'IP parmi les IP en erreur.
        """
        ip = record["ip"]
        user = record["user"]
        level = record["level"]
        event = record.get("event", "")
        self._check_capacity(ip, user, event)

        self.total_records += 1
        self.counts_by_level[level] += 1
        self.counts_by_user[user] += 1
        self.counts_by_ip[ip] += 1
        # Un appel direct peut fournir un log sans catégorie normalisée.
        self.counts_by_category[record.get("category", "uncategorized")] += 1
        self.active_ips.add(ip)
        if level in {"ERROR", "CRITICAL"}:
            self.error_ips.add(ip)

        if event not in {"login_failed", "login_success"}:
            return []

        identity = (ip, user)
        state = self._login_states.get(identity)
        if state is None:
            state = _LoginState(deque(maxlen=self.threshold))
            self._login_states[identity] = state

        if event == "login_success":
            # On oublie les anciens échecs ; un marqueur de réussite reste
            # pour que le validateur while/for voie l'interruption du cycle.
            state.events.clear()
            state.events.append(event)
            state.alerted = False
            return []
        if state.alerted:
            return []

        state.events.append(event)
        if not _completed_failure_cycle(state.events, self.threshold):
            return []

        state.alerted = True
        state.events.clear()
        self._brute_force_alerts += 1
        return [
            {
                "type": "brute_force",
                "ip": ip,
                "user": user,
                "timestamp": record["timestamp"].isoformat(),
                "details": {
                    "consecutive_failures": self.threshold,
                    "message": (
                        f"At least {self.threshold} consecutive login failures"
                    ),
                },
            }
        ]

    def summary(self) -> dict[str, Any]:
        """Retourne des résultats JSON stables sans inclure les logs bruts."""
        return {
            "total_records": self.total_records,
            "counts_by_level": dict(sorted(self.counts_by_level.items())),
            "counts_by_user": dict(sorted(self.counts_by_user.items())),
            "counts_by_ip": dict(sorted(self.counts_by_ip.items())),
            "counts_by_category": dict(
                sorted(self.counts_by_category.items())
            ),
            "active_ips": sorted(self.active_ips),
            "error_ips": sorted(self.error_ips),
            "blacklist": sorted(self.blacklist),
            "set_operations": {
                "union": sorted(self.active_ips | self.blacklist),
                "intersection": sorted(self.active_ips & self.blacklist),
                "difference": sorted(self.active_ips - self.blacklist),
                "symmetric_difference": sorted(
                    self.active_ips ^ self.blacklist
                ),
            },
            "brute_force": {
                "threshold": self.threshold,
                "alerts": self._brute_force_alerts,
                "tracked_identities": len(self._login_states),
            },
        }
