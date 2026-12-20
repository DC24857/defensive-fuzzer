"""Mutaciones de cadenas: UTF-8 malformado, secuencias de escape y blobs binarios."""

from __future__ import annotations

from typing import Any

from ..models import Mutation, MutationKind

# Cadenas benignas de referencia para mutar.
BENIGN_STRINGS: list[str] = [
    "hola mundo",
    "test@example.com",
    "2024-01-15T10:30:00Z",
    "a" * 64,
]

# Secuencias de escape y caracteres especiales.
ESCAPE_STRINGS: list[str] = [
    "\\u0000",
    "\\u001f",
    "\\",
    "\\\\",
    '"quoted"',
    "null",
    "true",
    "%00",
    "%2500",
    "<script>",
    "' OR '1'='1",
    "; DROP TABLE",
    "../../../etc/passwd",
]

# Strings Unicode problemáticos.
UNICODE_STRINGS: list[str] = [
    "ñáéíóú",  # acentos (normales)
    "你好世界",  # CJK
    "éxample",  # NFC
    "éxample",  # NFD (combinante)
    "​",  # zero-width space
    "﻿",  # BOM
    "‮",  # right-to-left override
]


def _utf8_invalid_mutations() -> list[Mutation]:
    """Bytes UTF-8 inválidos: secuencias truncadas y sobre-largas."""
    mutations: list[Mutation] = []
    invalid_bytes: list[tuple[str, bytes]] = [
        # Secuencia de 3 bytes truncada a 2 (final de secuencia multi-byte cortado)
        ("truncated_2byte", b"\xc3"),
        ("truncated_3byte", b"\xe2\x82"),
        # Sobre-larga: codificación de U+002F con 2 bytes (debería usar 1)
        ("overlong_2byte", b"\xc0\xaf"),
        # Byte de continuación huérfano
        ("orphan_continuation", b"\x80"),
        # 0xFF y 0xFE nunca aparecen en UTF-8 válido
        ("invalid_ff", b"\xff"),
        ("invalid_fe", b"\xfe"),
    ]
    for name, payload in invalid_bytes:
        mutations.append(
            Mutation(
                kind=MutationKind.UTF8_INVALID,
                description=f"UTF-8 inválido: {name}",
                payload=payload,
                metadata={"variant": name},
            )
        )
    return mutations


def _embedded_strings(data: dict[str, Any] | bytes) -> list[Mutation]:
    """Inyecta cadenas con escapes, Unicode raro y payloads de inyección."""
    mutations: list[Mutation] = []
    all_strings = ESCAPE_STRINGS + UNICODE_STRINGS
    for s in all_strings:
        mutations.append(
            Mutation(
                kind=MutationKind.STRING_EMBEDDED,
                description=f"Cadena especial incrustada: {s!r}",
                payload=s,
                metadata={"string": s},
            )
        )
    return mutations


def _binary_blobs(data: dict[str, Any] | bytes) -> list[Mutation]:
    """Blobs binarios aleatorios (no imprimibles) para probar parsers de bytes."""
    import os

    mutations: list[Mutation] = []
    for size in (1, 16, 256, 1024):
        blob = bytes(os.urandom(size))
        mutations.append(
            Mutation(
                kind=MutationKind.BINARY_BLOB,
                description=f"Blob binario de {size} bytes",
                payload=blob,
                metadata={"size": size},
            )
        )
    return mutations


def _overload_size(data: dict[str, Any]) -> list[Mutation]:
    """Arrays y objetos grandes para probar límites de tamaño y memoria."""
    mutations: list[Mutation] = []
    for size in (1_000, 10_000):
        mutations.append(
            Mutation(
                kind=MutationKind.OVERLOAD_SIZE,
                description=f"Array de {size} elementos",
                payload={"items": [i for i in range(size)]},
                metadata={"size": size},
            )
        )
    mutations.append(
        Mutation(
            kind=MutationKind.OVERLOAD_SIZE,
            description=f"Objeto con {1_000} claves",
            payload={f"key_{i}": i for i in range(1_000)},
            metadata={"size": 1_000},
        )
    )
    return mutations


def mutate_strings(data: dict[str, Any] | bytes | str) -> list[Mutation]:
    """Genera mutaciones de cadena/bytes sobre un dato dado."""
    mutations: list[Mutation] = []
    mutations.extend(_utf8_invalid_mutations())
    mutations.extend(_embedded_strings(data))
    mutations.extend(_binary_blobs(data))

    if isinstance(data, dict):
        mutations.extend(_overload_size(data))
    return mutations
