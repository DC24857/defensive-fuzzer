"""Generador de reportes Markdown con resumen de fallos y sugerencias de sanitización."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from .models import FuzzRunResult, MutationKind, ResultStatus

# Sugerencias de validación por tipo de mutación (cómo debería sanitizar el endpoint).
SUGGESTIONS: dict[MutationKind, str] = {
    MutationKind.JSON_TYPE_SWAP: (
        "Validar el **tipo** de cada campo del JSON (esquema estricto) y rechazar "
        "con 400 si el tipo no coincide, en lugar de propagar el valor al parser."
    ),
    MutationKind.JSON_NULL: (
        "Tratar `null` como ausencia de campo o rechazarlo explícitamente según el "
        "contrato de la API; no asumir que el campo siempre viene presente."
    ),
    MutationKind.JSON_EMPTY: (
        "Definir comportamiento explícito para listas/objetos vacíos (valor por "
        "defecto o error 400); evitar iteraciones sobre contenedores no validados."
    ),
    MutationKind.JSON_DEEP_NESTING: (
        "Limitar la **profundidad de anidamiento** del JSON (ej. 32 niveles) y el "
        "tamaño total del body; usar parsers con límite de recursión."
    ),
    MutationKind.JSON_EXTRA_KEY: (
        "Rechazar claves desconocidas (`additionalProperties: false` en JSON Schema) "
        "o ignorarlas explícitamente; proteger contra prototype pollution."
    ),
    MutationKind.INT_BOUNDARY: (
        "Validar rangos de enteros (ej. 0..2^31-1) antes de usarlos; rechazar "
        "desbordamientos con 400 en lugar de hacer arithmetic overflow."
    ),
    MutationKind.FLOAT_SPECIAL: (
        "Rechazar `NaN`/`Infinity` (no son JSON estándar); usar tipos con rango "
        "definido y validar `isfinite()` antes de operar."
    ),
    MutationKind.UTF8_INVALID: (
        "Decodificar el body como UTF-8 con `errors='strict'` y responder 400 si "
        "la codificación es inválida; nunca pasar bytes decodificados a la lógica."
    ),
    MutationKind.UTF8_OVERLONG: (
        "Rechazar secuencias UTF-8 sobre-largas (no canónicas); usar la "
        "decodificación estándar de la plataforma."
    ),
    MutationKind.STRING_EMBEDDED: (
        "Sanitizar entradas de texto: escapar caracteres de control, validar "
        "longitud y usar consultas parametrizadas (nunca concatenar SQL/shell)."
    ),
    MutationKind.BINARY_BLOB: (
        "Validar la estructura del archivo antes de parsear (magic bytes, tamaño, "
        "checksum) y responder 415/400 para contenido binario no esperado."
    ),
    MutationKind.OVERLOAD_SIZE: (
        "Fijar límites de tamaño del body (`max_content_length`) y de cantidad de "
        "elementos en arrays/objetos para evitar consumo excesivo de memoria (DoS)."
    ),
    MutationKind.RAW: (
        "Revisar el manejo de errores del endpoint: los 5xx indican que la entrada "
        "corrupta llega a la lógica sin validación previa."
    ),
}


def _status_emoji(status: ResultStatus) -> str:
    return {
        ResultStatus.OK: "✅",
        ResultStatus.CLIENT_ERROR: "🟨",
        ResultStatus.SERVER_ERROR: "❌",
        ResultStatus.TIMEOUT: "⏱️",
        ResultStatus.EXCEPTION: "💥",
        ResultStatus.CRASH: "☠️",
    }[status]


def generate_markdown(result: FuzzRunResult) -> str:
    """Convierte un FuzzRunResult en un informe Markdown."""
    lines: list[str] = []
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    elapsed = f"{result.elapsed_s:.1f} s" if result.elapsed_s is not None else "—"

    lines.append("# Informe de Fuzzing Defensivo")
    lines.append("")
    lines.append(f"- **Objetivo:** `{result.target}`")
    lines.append(f"- **Fecha:** {now}")
    lines.append(f"- **Duración total:** {elapsed}")
    lines.append(f"- **Casos de prueba:** {result.total}")
    lines.append(f"- **Respuestas aceptables (ok/4xx):** {result.ok}")
    lines.append(f"- **Fallos detectados:** {len(result.failures)}")
    lines.append("")

    # Tabla de fallos
    lines.append("## Fallos detectados")
    lines.append("")
    if not result.failures:
        lines.append("✅ Ningún fallo detectado. El endpoint manejó todas las mutaciones.")
        lines.append("")
    else:
        lines.append("| # | Estado | Mutación | Descripción | Status HTTP | Tiempo (ms) |")
        lines.append("|---|--------|----------|-------------|-------------|-------------|")
        for i, f in enumerate(result.failures, start=1):
            m = f.mutation
            http = f.http_status if f.http_status is not None else "—"
            ms = f"{f.elapsed_ms:.1f}" if f.elapsed_ms is not None else "—"
            lines.append(
                f"| {i} | {_status_emoji(f.status)} {f.status.value} | `{m.kind.value}` "
                f"| {m.description} | {http} | {ms} |"
            )
        lines.append("")

    # Estadísticas por tipo
    if result.failures:
        counts = Counter(f.mutation.kind.value for f in result.failures)
        lines.append("## Fallos por tipo de mutación")
        lines.append("")
        for kind, count in counts.most_common():
            lines.append(f"- `{kind}`: {count} fallos")
        lines.append("")

        # Sugerencias de sanitización
        lines.append("## Sugerencias de validación de entrada")
        lines.append("")
        seen: set[str] = set()
        for kind, _ in counts.most_common():
            mutation_kind = MutationKind(kind)
            suggestion = SUGGESTIONS.get(mutation_kind)
            if suggestion and mutation_kind not in seen:
                seen.add(mutation_kind)
                lines.append(f"### {kind}")
                lines.append("")
                lines.append(suggestion)
                lines.append("")

    # Detalle de errores
    errors = [f for f in result.failures if f.error]
    if errors:
        lines.append("## Detalles de errores")
        lines.append("")
        for f in errors[:20]:
            lines.append(f"- **{f.mutation.description}**")
            lines.append(f"  - Estado: `{f.status.value}`")
            if f.error:
                lines.append(f"  - Error: `{f.error}`")
        lines.append("")

    lines.append("---")
    lines.append(
        "*Generado por `defensive-fuzzer`. Herramienta de uso defensivo: evalúa "
        "la resiliencia de aplicaciones propias ante entradas corruptas.*"
    )
    lines.append("")
    return "\n".join(lines)


def save_report(result: FuzzRunResult, path: str | Path) -> Path:
    """Genera y guarda el informe Markdown en `path`."""
    content = generate_markdown(result)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
