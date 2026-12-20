"""Mutaciones numéricas: límites de enteros, overflow y flotantes especiales."""

from __future__ import annotations

from typing import Any

from ..models import Mutation, MutationKind

# Valores de referencia de límites de enteros en muchos parsers.
INT_BOUNDARIES: list[int] = [
    2**31 - 1,
    2**31,
    2**31 + 1,
    2**32 - 1,
    2**32,
    2**53,  # límite de precisión de float64 (JSON Number)
    2**53 + 1,
    2**63 - 1,
    2**63,
    -(2**63),
    -(2**63) - 1,
    0,
    -1,
]

# Flotantes "especiales" que un parser debe rechazar o manejar.
FLOAT_SPECIALS: list[str] = [
    "NaN",
    "-NaN",
    "Infinity",
    "-Infinity",
    "1e309",  # overflow a inf
    "1e-323",  # subnormal
    "0.1",
]


def _int_boundary_mutations(data: dict[str, Any]) -> list[Mutation]:
    """Reemplaza cada clave numérica por valores en los límites de enteros."""
    mutations: list[Mutation] = []
    for key, value in data.items():
        if isinstance(value, int) and not isinstance(value, bool):
            for boundary in INT_BOUNDARIES:
                mutations.append(
                    Mutation(
                        kind=MutationKind.INT_BOUNDARY,
                        description=f"Clave {key!r}: entero en límite {boundary}",
                        payload={**data, key: boundary},
                        base=key,
                        metadata={"key": key, "boundary": boundary},
                    )
                )
    return mutations


def _float_special_mutations(data: dict[str, Any]) -> list[Mutation]:
    """Inyecta flotantes especiales (NaN/Infinity) en campos numéricos o de texto.

    Nota: NaN/Infinity no son JSON estándar; los enviamos crudos para ver si el
    servidor los acepta (comportamiento peligroso) o los rechaza limpiamente.
    """
    mutations: list[Mutation] = []
    for special in FLOAT_SPECIALS:
        mutations.append(
            Mutation(
                kind=MutationKind.FLOAT_SPECIAL,
                description=f"Valor flotante especial {special} inyectado",
                payload=f'{{"__float_special__": {special}}}',
                metadata={"special": special},
            )
        )
    return mutations


def mutate_numbers(data: dict[str, Any] | bytes) -> list[Mutation]:
    """Genera mutaciones numéricas sobre un dict JSON o bytes crudos."""
    if isinstance(data, bytes):
        return _float_special_mutations({})
    mutations: list[Mutation] = []
    mutations.extend(_int_boundary_mutations(data))
    mutations.extend(_float_special_mutations(data))
    return mutations
