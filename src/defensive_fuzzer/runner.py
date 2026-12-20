"""Ejecutor de pruebas: cliente HTTP instrumentado y modo subprocess.

Nota defensiva: los payloads se envían solo a endpoints locales/propuestos.
El cliente aplica timeouts estrictos para no colgar la sesión de fuzzing.
"""

from __future__ import annotations

import logging
import subprocess
import time

import httpx

from .models import FuzzRunResult, Mutation, ResultStatus, TestResult

logger = logging.getLogger(__name__)

# Umbrales por defecto
DEFAULT_TIMEOUT_S = 5.0
SLOW_REQUEST_THRESHOLD_MS = 1_000.0
MAX_SNIPPET = 200


def _classify_http_status(status: int) -> ResultStatus:
    if 200 <= status < 400:
        return ResultStatus.OK
    if 400 <= status < 500:
        return ResultStatus.CLIENT_ERROR
    return ResultStatus.SERVER_ERROR


def _snippet(response: httpx.Response) -> str:
    text = response.text[:MAX_SNIPPET]
    return text.replace("\n", " ")


def run_http_fuzz(
    target: str,
    mutations: list[Mutation],
    timeout_s: float = DEFAULT_TIMEOUT_S,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    verify_ssl: bool = False,
) -> FuzzRunResult:
    """Ejecuta una batería de mutaciones contra un endpoint HTTP.

    Args:
        target: URL del endpoint (ej. http://127.0.0.1:8000/api/upload).
        mutations: Mutaciones a probar.
        timeout_s: Timeout por petición.
        method: Método HTTP (POST/PUT/PATCH).
        headers: Cabeceras adicionales.
        verify_ssl: Verificación de certificado (False por defecto para locais).
    """
    result = FuzzRunResult(target=target, total=0)
    default_headers = {"Content-Type": "application/json", "Accept": "*/*"}
    if headers:
        default_headers.update(headers)

    with httpx.Client(timeout=timeout_s, verify=verify_ssl) as client:
        for i, mutation in enumerate(mutations, start=1):
            payload = mutation.to_bytes()
            logger.debug(
                "[%d/%d] probando %s: %s",
                i,
                len(mutations),
                mutation.kind.value,
                mutation.description,
            )
            test_result = _run_single_http(
                client, method, target, payload, default_headers, mutation
            )
            result.total += 1
            if test_result.status is ResultStatus.OK:
                result.ok += 1
            if test_result.is_failure:
                result.failures.append(test_result)
            logger.info(
                "[%d/%d] %s -> %s (%.1f ms)",
                i,
                len(mutations),
                mutation.description,
                test_result.status.value,
                test_result.elapsed_ms or -1.0,
            )

    result.finished_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    return result


def _run_single_http(
    client: httpx.Client,
    method: str,
    target: str,
    payload: bytes,
    headers: dict[str, str],
    mutation: Mutation,
) -> TestResult:
    """Ejecuta una petición única y clasifica la respuesta.

    La mutación original se conserva en el resultado para que el reporte
    muestre qué entrada corrupta provocó cada fallo.
    """
    start = time.perf_counter()
    try:
        response = client.request(method, target, content=payload, headers=headers)
    except httpx.TimeoutException:
        return TestResult(
            mutation=mutation,
            status=ResultStatus.TIMEOUT,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            error="Timeout: el endpoint no respondió dentro del límite",
        )
    except httpx.HTTPError as exc:
        return TestResult(
            mutation=mutation,
            status=ResultStatus.EXCEPTION,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            error=f"Error HTTP del cliente: {exc!r}",
        )
    except Exception as exc:  # noqa: BLE001 - defensivo: capturar todo
        return TestResult(
            mutation=mutation,
            status=ResultStatus.EXCEPTION,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            error=f"Error inesperado del cliente: {exc!r}",
        )

    elapsed_ms = (time.perf_counter() - start) * 1000
    status = _classify_http_status(response.status_code)

    test_result = TestResult(
        mutation=mutation,
        status=status,
        http_status=response.status_code,
        elapsed_ms=elapsed_ms,
        response_snippet=_snippet(response),
    )

    if status is ResultStatus.SERVER_ERROR:
        logger.warning(
            "5xx detectado (%d) en %s: posible fallo de manejo de errores",
            response.status_code,
            target,
        )
    if elapsed_ms > SLOW_REQUEST_THRESHOLD_MS:
        logger.warning(
            "Respuesta lenta (%.1f ms) en %s: posible condición de DoS",
            elapsed_ms,
            target,
        )
    return test_result


def run_file_fuzz(
    command: list[str],
    mutations: list[Mutation],
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> FuzzRunResult:
    """Ejecuta mutaciones contra un analizador de archivos local (stdin).

    Útil para probar parsers: cada mutación se pasa como contenido stdin y se
    observa el código de salida y el tiempo. Un exit code distinto de 0/1 o un
    timeout indican un fallo de manejo de entradas corruptas.
    """
    result = FuzzRunResult(target=" ".join(command), total=0)

    for i, mutation in enumerate(mutations, start=1):
        payload = mutation.to_bytes()
        logger.debug(
            "[%d/%d] analizando %s: %s",
            i,
            len(mutations),
            mutation.kind.value,
            mutation.description,
        )
        test_result = _run_single_subprocess(command, payload, timeout_s, mutation)
        result.total += 1
        if test_result.status is ResultStatus.OK:
            result.ok += 1
        if test_result.is_failure:
            result.failures.append(test_result)
        logger.info(
            "[%d/%d] %s -> %s (exit=%s, %.1f ms)",
            i,
            len(mutations),
            mutation.description,
            test_result.status.value,
            test_result.exit_code,
            test_result.elapsed_ms or -1.0,
        )

    result.finished_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    return result


def _run_single_subprocess(
    command: list[str],
    payload: bytes,
    timeout_s: float,
    mutation: Mutation,
) -> TestResult:
    """Ejecuta un proceso con el payload por stdin y clasifica el resultado.

    La mutación original se conserva en el resultado para que el reporte
    muestre qué entrada corrupta provocó cada fallo.
    """
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            command,
            input=payload,
            capture_output=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return TestResult(
            mutation=mutation,
            status=ResultStatus.TIMEOUT,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            error="Timeout: el analizador no terminó dentro del límite",
        )
    except OSError as exc:
        return TestResult(
            mutation=mutation,
            status=ResultStatus.EXCEPTION,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            error=f"Error del sistema operativo: {exc!r}",
        )

    elapsed_ms = (time.perf_counter() - start) * 1000
    exit_code = proc.returncode

    if exit_code in (0, 1):
        status = ResultStatus.OK  # 0: ok, 1: error controlado de entrada
    else:
        status = ResultStatus.CRASH  # señal, 2+: fallo no controlado

    return TestResult(
        mutation=mutation,
        status=status,
        elapsed_ms=elapsed_ms,
        exit_code=exit_code,
        response_snippet=proc.stderr.decode("utf-8", errors="replace")[:MAX_SNIPPET],
    )
