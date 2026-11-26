"""Décrit les portées sans exporter de valeurs ni parcourir les objets."""

from collections.abc import Iterator, Mapping
from datetime import datetime, timezone
from heapq import nsmallest
from types import BuiltinFunctionType, FunctionType, MethodType
from typing import Any


DEFAULT_SCOPE_LIMIT = 200
SENSITIVE_NAMES = (
    "password", "token", "secret", "credential", "payload", "api_key",
    "private_key", "authorization", "cookie",
)
_SIZED_TYPES: tuple[type[Any], ...] = (
    dict, list, tuple, set, frozenset, str, bytes, bytearray,
)
_FUNCTION_TYPES = (FunctionType, BuiltinFunctionType, MethodType)


def _scope_inventory(
    scope: Mapping[str, Any], max_variables: int,
) -> tuple[dict[str, dict[str, Any]], int]:
    if type(max_variables) is not int or max_variables < 1:
        raise ValueError("max_variables must be a positive integer")
    if not isinstance(scope, Mapping):
        raise ValueError("scope must be a mapping of variable names")
    available = 0

    def public_names() -> Iterator[str]:
        nonlocal available
        for name in scope:
            if not isinstance(name, str):
                raise ValueError("scope variable names must be strings")
            if not name.startswith("__"):
                available += 1
                yield name

    # nsmallest ne conserve que la limite, même pour une grande portée.
    names = nsmallest(max_variables, public_names())
    result = {}
    for name in names:
        value = scope[name]
        description: dict[str, Any] = {"type": type(value).__name__}
        if any(word in name.lower() for word in SENSITIVE_NAMES):
            description["redacted"] = True
        elif isinstance(value, _FUNCTION_TYPES):
            module_name = value.__module__
            description["module"] = (
                module_name if isinstance(module_name, str) else None
            )
            description["qualified_name"] = value.__qualname__
        else:
            for container_type in _SIZED_TYPES:
                if isinstance(value, container_type):
                    # Appeler le type natif évite un __len__ personnalisé.
                    description["size"] = container_type.__len__(value)
                    break
        result[name] = description
    return result, available


def describe_scope(
    scope: Mapping[str, Any], *, max_variables: int = DEFAULT_SCOPE_LIMIT,
) -> dict[str, dict[str, Any]]:
    """Décrit les noms publics par ordre alphabétique, sans leurs valeurs."""
    description, _ = _scope_inventory(scope, max_variables)
    return description


def build_audit(
    global_scope: Mapping[str, Any], local_scope: Mapping[str, Any], *,
    scope_name: str = "caller-provided scopes",
    max_variables: int = DEFAULT_SCOPE_LIMIT,
) -> dict[str, Any]:
    """Inspecte les portées globals() et locals() fournies par l'appelant."""
    if not isinstance(scope_name, str) or not scope_name.strip():
        raise ValueError("scope_name must be a nonempty string")
    global_info, global_count = _scope_inventory(global_scope, max_variables)
    local_info, local_count = _scope_inventory(local_scope, max_variables)
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope_name,
        "policy": (
            "Names, types, sizes and function identifiers only; "
            "no variable values exported."
        ),
        "limit_per_scope": max_variables,
        "scope_counts": {
            "globals": {
                "available": global_count, "reported": len(global_info),
                "omitted": global_count - len(global_info),
            },
            "locals": {
                "available": local_count, "reported": len(local_info),
                "omitted": local_count - len(local_info),
            },
        },
        "globals": global_info,
        "locals": local_info,
    }
