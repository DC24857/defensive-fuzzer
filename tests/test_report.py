"""Pruebas del generador de reportes Markdown."""

from __future__ import annotations

import pytest

from defensive_fuzzer.models import (
    FuzzRunResult,
    Mutation,
    MutationKind,
    ResultStatus,
    TestResult,
)
from defensive_fuzzer.report import generate_markdown, save_report


@pytest.fixture
def empty_result() -> FuzzRunResult:
    """Resultado sin fallos."""
    return FuzzRunResult(target="http://127.0.0.1:8000/api/test", total=10, ok=10)


@pytest.fixture
def result_with_failures() -> FuzzRunResult:
    """Resultado con varios fallos."""
    result = FuzzRunResult(target="http://127.0.0.1:8000/api/test", total=10, ok=6)

    mutations = [
        Mutation(MutationKind.INT_BOUNDARY, "entero en límite 2^63", {"x": 2**63}),
        Mutation(MutationKind.UTF8_INVALID, "UTF-8 truncado", b"\xc3"),
        Mutation(MutationKind.OVERLOAD_SIZE, "array grande", {"items": list(range(1000))}),
    ]
    for m in mutations:
        result.failures.append(
            TestResult(
                mutation=m,
                status=ResultStatus.SERVER_ERROR,
                http_status=500,
                elapsed_ms=120.5,
            )
        )
    return result


class TestGenerateMarkdown:
    """Pruebas de generate_markdown()."""

    def test_incluye_cabecera(self, empty_result):
        """El informe incluye el título y datos del objetivo."""
        md = generate_markdown(empty_result)
        assert "# Informe de Fuzzing Defensivo" in md
        assert "http://127.0.0.1:8000/api/test" in md

    def test_incluye_estadisticas(self, empty_result):
        """El informe incluye el número de casos y fallos."""
        md = generate_markdown(empty_result)
        assert "Casos de prueba:" in md
        assert "10" in md

    def test_sin_fallos_mensaje_ok(self, empty_result):
        """Sin fallos, el informe dice que no se detectó ninguno."""
        md = generate_markdown(empty_result)
        assert "Ningún fallo detectado" in md

    def test_con_fallos_incluye_tabla(self, result_with_failures):
        """Con fallos, el informe incluye una tabla de fallos."""
        md = generate_markdown(result_with_failures)
        assert "## Fallos detectados" in md
        assert "int_boundary" in md or "entero" in md

    def test_con_fallos_incluye_sugerencias(self, result_with_failures):
        """Con fallos, el informe incluye sugerencias de sanitización."""
        md = generate_markdown(result_with_failures)
        assert "## Sugerencias de validación de entrada" in md
        assert "Validar" in md or "sanitizar" in md.lower() or "límite" in md.lower()

    def test_con_fallos_incluye_estadisticas_por_tipo(self, result_with_failures):
        """Con fallos, el informe agrupa por tipo de mutación."""
        md = generate_markdown(result_with_failures)
        assert "## Fallos por tipo de mutación" in md

    def test_incluye_aviso_defensivo(self, empty_result):
        """El informe incluye el aviso de uso defensivo."""
        md = generate_markdown(empty_result)
        assert "defensivo" in md.lower() or "resiliencia" in md.lower()


class TestSaveReport:
    """Pruebas de save_report()."""

    def test_guarda_archivo(self, empty_result, tmp_path):
        """save_report() escribe el archivo Markdown."""
        path = tmp_path / "informe.md"
        saved = save_report(empty_result, path)
        assert saved.exists()
        assert "# Informe de Fuzzing Defensivo" in saved.read_text(encoding="utf-8")

    def test_crea_directorio_padre(self, empty_result, tmp_path):
        """save_report() crea el directorio padre si no existe."""
        path = tmp_path / "subdir" / "informe.md"
        saved = save_report(empty_result, path)
        assert saved.exists()

    def test_sobrescribe_archivo_existente(self, empty_result, tmp_path):
        """save_report() sobrescribe un archivo existente."""
        path = tmp_path / "informe.md"
        path.write_text("contenido viejo", encoding="utf-8")
        save_report(empty_result, path)
        content = path.read_text(encoding="utf-8")
        assert "contenido viejo" not in content
        assert "# Informe de Fuzzing Defensivo" in content
