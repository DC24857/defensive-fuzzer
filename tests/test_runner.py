"""Pruebas del ejecutor de pruebas (runner)."""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch

import pytest

from defensive_fuzzer.models import Mutation, MutationKind, ResultStatus
from defensive_fuzzer.runner import (
    _classify_http_status,
    _run_single_http,
    _run_single_subprocess,
    run_file_fuzz,
    run_http_fuzz,
)

# Mutación de prueba para pasar a los runners individuales.
MUTATION = Mutation(MutationKind.RAW, "mutación de prueba", b"payload")


class TestClassifyHttpStatus:
    """Pruebas de la clasificación de estados HTTP."""

    @pytest.mark.parametrize(
        "status,expected",
        [
            (200, ResultStatus.OK),
            (201, ResultStatus.OK),
            (302, ResultStatus.OK),
            (400, ResultStatus.CLIENT_ERROR),
            (404, ResultStatus.CLIENT_ERROR),
            (422, ResultStatus.CLIENT_ERROR),
            (500, ResultStatus.SERVER_ERROR),
            (502, ResultStatus.SERVER_ERROR),
            (503, ResultStatus.SERVER_ERROR),
        ],
    )
    def test_clasificacion(self, status: int, expected: ResultStatus):
        assert _classify_http_status(status) == expected


class TestRunSingleHttp:
    """Pruebas de una petición HTTP individual (con mock)."""

    def test_respuesta_200_es_ok(self):
        """Un 200 se clasifica como OK."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = '{"ok": true}'
        mock_client.request.return_value = mock_response

        result = _run_single_http(mock_client, "POST", "http://x", b"{}", {}, MUTATION)

        assert result.status is ResultStatus.OK
        assert result.http_status == 200
        assert result.elapsed_ms is not None

    def test_respuesta_500_es_server_error(self):
        """Un 500 se clasifica como SERVER_ERROR."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.text = "Internal Server Error"
        mock_client.request.return_value = mock_response

        result = _run_single_http(mock_client, "POST", "http://x", b"{}", {}, MUTATION)

        assert result.status is ResultStatus.SERVER_ERROR
        assert result.is_failure

    def test_timeout_es_timeout(self):
        """Un TimeoutException se clasifica como TIMEOUT."""
        import httpx

        mock_client = MagicMock()
        mock_client.request.side_effect = httpx.TimeoutException("timeout")

        result = _run_single_http(mock_client, "POST", "http://x", b"{}", {}, MUTATION)

        assert result.status is ResultStatus.TIMEOUT
        assert result.is_failure

    def test_excepcion_inesperada_es_exception(self):
        """Cualquier otra excepción se clasifica como EXCEPTION."""
        mock_client = MagicMock()
        mock_client.request.side_effect = RuntimeError("boom")

        result = _run_single_http(mock_client, "POST", "http://x", b"{}", {}, MUTATION)

        assert result.status is ResultStatus.EXCEPTION
        assert result.is_failure


class TestRunSingleSubprocess:
    """Pruebas de un proceso individual (con mock)."""

    def test_exit_code_0_es_ok(self):
        """Un exit code 0 se clasifica como OK."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stderr = b""

        with patch("subprocess.run", return_value=mock_proc):
            result = _run_single_subprocess(["cmd"], b"payload", 5.0, MUTATION)

        assert result.status is ResultStatus.OK

    def test_exit_code_1_es_ok(self):
        """Un exit code 1 (error controlado) se clasifica como OK."""
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stderr = b"invalid input"

        with patch("subprocess.run", return_value=mock_proc):
            result = _run_single_subprocess(["cmd"], b"payload", 5.0, MUTATION)

        assert result.status is ResultStatus.OK

    def test_exit_code_negativo_es_crash(self):
        """Un exit code negativo (señal) se clasifica como CRASH."""
        mock_proc = MagicMock()
        mock_proc.returncode = -11  # SIGSEGV
        mock_proc.stderr = b"Segmentation fault"

        with patch("subprocess.run", return_value=mock_proc):
            result = _run_single_subprocess(["cmd"], b"payload", 5.0, MUTATION)

        assert result.status is ResultStatus.CRASH
        assert result.is_failure

    def test_timeout_es_timeout(self):
        """Un TimeoutExpired se clasifica como TIMEOUT."""
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=5)):
            result = _run_single_subprocess(["cmd"], b"payload", 5.0, MUTATION)

        assert result.status is ResultStatus.TIMEOUT
        assert result.is_failure


class TestRunHttpFuzz:
    """Pruebas de la sesión completa de fuzzing HTTP (con mock)."""

    def test_sesion_completa_con_mock(self, benign_json):
        """run_http_fuzz procesa todas las mutaciones y agrega resultados."""
        from defensive_fuzzer.mutation import generate_mutations

        mutations = generate_mutations(benign_json)[:5]

        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = "ok"
        mock_client.request.return_value = mock_response
        mock_client.__enter__ = MagicMock(return_value=mock_client)
        mock_client.__exit__ = MagicMock(return_value=False)

        with patch("httpx.Client", return_value=mock_client):
            result = run_http_fuzz("http://x", mutations, timeout_s=1.0)

        assert result.total == 5
        assert result.ok == 5
        assert result.finished_at is not None


class TestRunFileFuzz:
    """Pruebas de la sesión completa de fuzzing de archivos (con mock)."""

    def test_sesion_completa_con_mock(self, benign_json):
        """run_file_fuzz procesa todas las mutaciones y agrega resultados."""
        from defensive_fuzzer.mutation import generate_mutations

        mutations = generate_mutations(benign_json)[:3]

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stderr = b""

        with patch("subprocess.run", return_value=mock_proc):
            result = run_file_fuzz(["cat"], mutations, timeout_s=1.0)

        assert result.total == 3
        assert result.ok == 3
        assert result.finished_at is not None
