"""Motor de mutación de datos benignos.

Expone `generate_mutations(benign)` que devuelve una lista determinista de
`Mutation` a partir de un dato benigno de referencia (dict JSON o bytes).
"""

from __future__ import annotations

from typing import Any

from ..models import Mutation
from .json_mutations import mutate_json
from .number_mutations import mutate_numbers
from .string_mutations import mutate_strings


def generate_mutations(benign: dict[str, Any] | bytes | str, seed: int = 0) -> list[Mutation]:
    """Genera una batería de mutaciones controladas a partir de un dato benigno.

    Args:
        benign: Dato de referencia. Se aceptan dicts (se serializan a JSON y
            se aplican mutaciones de estructura, número y cadena) o bytes/str
            (mutaciones de bytes y texto plano).
        seed: Semilla para que la generación sea reproducible.

    Returns:
        Lista de mutaciones ordenadas de menor a mayor riesgo de carga.
    """
    mutations: list[Mutation] = []

    if isinstance(benign, (bytes, str)):
        mutations.extend(mutate_strings(benign))
        mutations.extend(mutate_numbers(benign if isinstance(benign, bytes) else benign.encode()))
        return mutations

    if not isinstance(benign, dict):
        raise TypeError("benign debe ser dict, bytes o str")

    mutations.extend(mutate_json(benign))
    mutations.extend(mutate_numbers(benign))
    mutations.extend(mutate_strings(benign))
    return mutations
