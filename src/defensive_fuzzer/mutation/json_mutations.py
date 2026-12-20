"""Mutaciones sobre estructuras JSON: tipos, nulos, recursión y claves extrañas."""

from __future__ import annotations

from typing import Any

from ..models import Mutation, MutationKind

# Valores "normales" que un analizador debería aceptar sin problema.
NORMAL_VALUES: list[Any] = [0, 1, -1, 3.14, "", "texto", True, False, [], {}]

# Valores sospechosos pero legalmente JSON (para probar validación de tipos).
SUSPECT_JSON_VALUES: list[Any] = [
    None,
    2**53,
    2**63,
    2**127,
    -(2**63),
    1e308,
    "null",
    "undefined",
    "true",
    "[]",
    "{}",
]


def _swap_types(data: dict[str, Any]) -> list[Mutation]:
    """Sustituye cada valor escalares por tipos distintos."""
    mutations: list[Mutation] = []
    type_swaps: dict[type, Any] = {
        int: "string_instead_of_int",
        str: 42,
        float: True,
        bool: [],
        list: "string_instead_of_list",
        dict: "string_instead_of_object",
    }
    for key, value in data.items():
        for expected_type, replacement in type_swaps.items():
            if isinstance(value, expected_type) and not isinstance(value, bool):
                mutated = dict(data)
                mutated[key] = replacement
                mutations.append(
                    Mutation(
                        kind=MutationKind.JSON_TYPE_SWAP,
                        description=f"Clave {key!r}: tipo {type(value).__name__} "
                        f"sustituido por {type(replacement).__name__}",
                        payload=mutated,
                        base=key,
                        metadata={"key": key},
                    )
                )
    return mutations


def _inject_nulls(data: dict[str, Any]) -> list[Mutation]:
    """Reemplaza cada valor por None (JSON null)."""
    return [
        Mutation(
            kind=MutationKind.JSON_NULL,
            description=f"Clave {key!r} forzada a null",
            payload={**data, key: None},
            base=key,
            metadata={"key": key},
        )
        for key in data
    ]


def _empty_containers(data: dict[str, Any]) -> list[Mutation]:
    """Vacía contenedores: [] y {}."""
    mutations: list[Mutation] = []
    for key, value in data.items():
        if isinstance(value, (list, dict)) and value:
            mutations.append(
                Mutation(
                    kind=MutationKind.JSON_EMPTY,
                    description=f"Clave {key!r}: contenedor {type(value).__name__} vacío",
                    payload={**data, key: [] if isinstance(value, list) else {}},
                    base=key,
                    metadata={"key": key},
                )
            )
    return mutations


def _deep_nesting(data: dict[str, Any], depth: int = 64) -> Mutation:
    """Anida el payload `depth` niveles para probar recursión y límites de pila."""
    nested: Any = data
    for _ in range(depth):
        nested = {"nested": nested}
    return Mutation(
        kind=MutationKind.JSON_DEEP_NESTING,
        description=f"Anidamiento profundo de {depth} niveles",
        payload=nested,
        metadata={"depth": depth},
    )


def _extra_keys(data: dict[str, Any]) -> list[Mutation]:
    """Añade claves inesperadas con valores normales."""
    mutations: list[Mutation] = []
    for key in ("__proto__", "constructor", "prototype", "id", "admin", "role"):
        mutations.append(
            Mutation(
                kind=MutationKind.JSON_EXTRA_KEY,
                description=f"Clave extra {key!r} inyectada",
                payload={**data, key: "valor_inesperado"},
                metadata={"key": key},
            )
        )
    return mutations


def mutate_json(data: dict[str, Any]) -> list[Mutation]:
    """Genera todas las mutaciones estructurales de un JSON dado."""
    mutations: list[Mutation] = []
    mutations.extend(_swap_types(data))
    mutations.extend(_inject_nulls(data))
    mutations.extend(_empty_containers(data))
    mutations.append(_deep_nesting(data))
    mutations.extend(_extra_keys(data))
    return mutations
