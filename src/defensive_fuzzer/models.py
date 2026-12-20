"""Modelos de datos del motor de fuzzing."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class MutationKind(StrEnum):
    """Familia de mutación aplicada a un dato benigno."""

    JSON_TYPE_SWAP = "json_type_swap"
    JSON_NULL = "json_null"
    JSON_EMPTY = "json_empty"
    JSON_DEEP_NESTING = "json_deep_nesting"
    JSON_EXTRA_KEY = "json_extra_key"
    INT_BOUNDARY = "int_boundary"
    FLOAT_SPECIAL = "float_special"
    UTF8_INVALID = "utf8_invalid"
    UTF8_OVERLONG = "utf8_overlong"
    STRING_EMBEDDED = "string_embedded"
    BINARY_BLOB = "binary_blob"
    OVERLOAD_SIZE = "overload_size"
    RAW = "raw"


class ResultStatus(StrEnum):
    """Clasificación del resultado de una prueba."""

    OK = "ok"  # 2xx / 3xx: el endpoint respondió como se esperaba
    CLIENT_ERROR = "4xx"  # validación de entrada: respuesta razonable
    SERVER_ERROR = "5xx"  # posible bug de manejo de errores
    TIMEOUT = "timeout"  # posible condición de DoS
    EXCEPTION = "exception"  # el cliente/proceso falló de forma inesperada
    CRASH = "crash"  # el proceso analizado murió (exit code anómalo)


@dataclass
class Mutation:
    """Una mutación concreta aplicada a un dato benigno."""

    kind: MutationKind
    description: str
    payload: bytes | str | dict[str, Any] | None
    base: str | None = None  # dato benigno original del que proviene
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_bytes(self) -> bytes:
        """Serializa el payload a bytes para su envío."""
        if isinstance(self.payload, bytes):
            return self.payload
        if isinstance(self.payload, str):
            return self.payload.encode("utf-8")
        if isinstance(self.payload, dict):
            import json

            return json.dumps(self.payload).encode("utf-8")
        return b""


@dataclass
class TestResult:
    """Resultado de una prueba individual."""

    __test__ = False  # evita que pytest recolecte esta dataclass como clase de test

    mutation: Mutation
    status: ResultStatus
    http_status: int | None = None
    elapsed_ms: float | None = None
    response_snippet: str | None = None
    error: str | None = None
    exit_code: int | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def is_failure(self) -> bool:
        """True si la prueba reveló un fallo relevante (no un 4xx esperado)."""
        return self.status in (
            ResultStatus.SERVER_ERROR,
            ResultStatus.TIMEOUT,
            ResultStatus.EXCEPTION,
            ResultStatus.CRASH,
        )


@dataclass
class FuzzRunResult:
    """Resultado agregado de una sesión de fuzzing."""

    target: str
    total: int = 0
    ok: int = 0
    failures: list[TestResult] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None

    @property
    def elapsed_s(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()
