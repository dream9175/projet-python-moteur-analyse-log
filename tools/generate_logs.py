"""Génère un flux de test reproductible sans le garder en mémoire."""

import argparse
from bisect import bisect_right
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from random import Random
import sys


def generate_lines(
    count: int, identities: int = 32, *, varied: bool = False,
    seed: int = 42,
) -> Generator[str, None, None]:
    """Produit des logs dont les tentatives de connexion sont entrelacées.

    Les IP appartiennent aux plages TEST-NET réservées à la documentation.
    Chaque identité suit un cycle de quatre échecs, une réussite et sept
    événements ordinaires. Le mode varié mélange formats, gravités et IP ;
    il ajoute quelques lignes vides ou invalides. La graine rend ce mélange
    reproductible. Le nombre d'utilisateurs reste fixe.
    """
    if type(count) is not int or count < 0:
        raise ValueError("count must be a non-negative integer")
    if type(identities) is not int or identities < 1:
        raise ValueError("identities must be a positive integer")
    if type(varied) is not bool or type(seed) is not int:
        raise ValueError("varied must be a bool and seed must be an integer")

    start = datetime(2026, 11, 23, 8, 0, tzinfo=timezone.utc)
    networks = ("192.0.2", "198.51.100", "203.0.113")
    random = Random(seed)
    cumulative_weights: list[int] = []
    total_weight = 0
    visits = [0] * identities if varied else []
    if varied:
        # Une distribution pondérée rend quelques comptes bien plus actifs.
        for identity in range(identities):
            weight = 12 if identity < 3 else 4 if identity < 10 else 1
            total_weight += weight
            cumulative_weights.append(total_weight)
    for index in range(count):
        defect = 1000
        choice = -1
        if varied:
            # Ces cas vérifient que l'ingestion compte les rejets et continue.
            defect = random.randrange(1000)
            if defect < 4:
                yield "\n"
                continue
            if defect < 8:
                yield '{"timestamp":\n'
                continue
            identity = bisect_right(
                cumulative_weights, random.randrange(total_weight)
            )
            # Le cycle est propre à chaque utilisateur, malgré l'entrelacement.
            phase = visits[identity] % 12
            visits[identity] += 1
        else:
            identity = index % identities
            phase = (index // identities) % 12
        network = networks[(identity // 254) % len(networks)]
        ip = f"{network}.{1 + identity % 254}"
        if varied and identity == 4:
            ip = "198.51.100.20"
        elif varied and identity == 20:
            ip = "203.0.113.99"
        elif varied and identity in (1, 2) and random.randrange(4) == 0:
            ip = f"203.0.113.{100 + identity}"

        payload: dict[str, object] | list[object] | str
        if phase < 4:
            level, payload = "ERROR", {"event": "login_failed"}
        elif phase == 4:
            level, payload = "INFO", {"event": "login_success"}
        elif not varied:
            level, payload = "INFO", {"event": "request"}
        else:
            choice = random.randrange(8)
            variants: tuple[
                tuple[str, dict[str, object] | list[object] | str], ...
            ] = (
                ("INFO", {"event": "request"}),
                ("WARNING", {"event": "heartbeat"}),
                ("WARNING", {"event": "http_request", "code": 404}),
                ("ERROR", {"event": "http_response", "code": 503}),
                ("CRITICAL", {
                    "event": "service_failure", "level": "ERROR", "code": 503,
                }),
                ("WARNING", "disk usage high"),
                ("INFO", [ip, 443, "tcp"]),
                ("INFO", ""),
            )
            level, payload = variants[choice]

        if not varied and isinstance(payload, dict):
            payload.update({"port": 443, "protocol": "TCP"})

        timestamp = (start + timedelta(seconds=index)).isoformat()
        record: dict[str, object] = {
            "timestamp": timestamp,
            "level": level,
            "ip": ip,
            "user": f"user_{identity:06d}",
            "payload": payload,
        }
        if varied and phase >= 5 and choice != 6:
            record["port"] = (22, 443, 8080)[random.randrange(3)]
            record["protocol"] = ("TCP", "UDP")[random.randrange(2)]
        if varied and 8 <= defect < 12:
            record["level"] = "DEBUG"
        elif varied and 12 <= defect < 16:
            record["ip"] = "999.999.999.999"
        if varied and phase >= 5 and choice == 5:
            yield (
                f"{timestamp}|{record['level']}|{record['ip']}|"
                f"{record['user']}|{payload}\n"
            )
            continue
        yield json.dumps(record, separators=(",", ":")) + "\n"


def non_negative_integer(value: str) -> int:
    """Valide un entier de commande en refusant les valeurs négatives."""
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return number


def positive_integer(value: str) -> int:
    """Valide un entier strictement positif pour la ligne de commande."""
    number = non_negative_integer(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=non_negative_integer, default=100_000)
    parser.add_argument("--identities", type=positive_integer, default=32)
    parser.add_argument(
        "--varied", action="store_true",
        help="Sample identities with unequal volumes using a fixed seed",
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="Random seed for --varied (default: 42)",
    )
    parser.add_argument(
        "--output", type=Path, help="Write here instead of stdout"
    )
    args = parser.parse_args()

    try:
        lines = generate_lines(
            args.count, args.identities, varied=args.varied, seed=args.seed,
        )
        if args.output is None:
            for line in lines:
                sys.stdout.write(line)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open(
                "w", encoding="utf-8", newline="\n"
            ) as stream:
                stream.writelines(lines)
    except (OSError, ValueError) as error:
        print(f"Generation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
