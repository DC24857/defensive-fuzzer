"""Interfaz de línea de comandos de defensive-fuzzer."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .logging_conf import setup_logging
from .mutation import generate_mutations
from .report import save_report
from .runner import run_file_fuzz, run_http_fuzz

console = Console()
logger = logging.getLogger(__name__)

# Dato benigno de referencia para el modo HTTP por defecto.
DEFAULT_BENIGN: dict = {
    "name": "usuario",
    "email": "test@example.com",
    "age": 30,
    "score": 4.5,
    "active": True,
    "tags": ["a", "b"],
    "meta": {"source": "local", "version": 1},
}


def _load_benign(source: str | None) -> dict:
    """Carga el dato benigno desde un archivo JSON o usa el por defecto."""
    if source is None:
        return DEFAULT_BENIGN
    try:
        return json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise click.BadParameter(f"No se pudo cargar el dato benigno: {exc}") from exc


def _print_summary_table(result) -> None:  # noqa: ANN001
    """Muestra un resumen en consola con rich."""
    table = Table(title="Resumen de la sesión de fuzzing")
    table.add_column("Métrica", style="cyan")
    table.add_column("Valor", justify="right")

    table.add_row("Objetivo", result.target)
    table.add_row("Casos de prueba", str(result.total))
    table.add_row("Respuestas aceptables", str(result.ok))
    table.add_row("Fallos detectados", str(len(result.failures)))
    if result.elapsed_s is not None:
        table.add_row("Duración", f"{result.elapsed_s:.1f} s")
    console.print(table)


@click.group()
@click.version_option(version=__version__, prog_name="defensive-fuzzer")
def main() -> None:
    """defensive-fuzzer: evalúa la resiliencia de APIs locales con mutaciones controladas."""


@main.command()
@click.argument("url")
@click.option("--cases", default=20, show_default=True, help="Número máximo de mutaciones.")
@click.option(
    "--timeout", "timeout_s", default=5.0, show_default=True, help="Timeout por petición (s)."
)
@click.option("--method", default="POST", show_default=True, help="Método HTTP.")
@click.option(
    "--benign", default=None, type=click.Path(exists=True), help="Archivo JSON con el dato benigno."
)
@click.option("--report", default=None, type=click.Path(), help="Ruta del informe Markdown.")
@click.option("--log-file", default=None, type=click.Path(), help="Archivo de log.")
@click.option("-v", "--verbose", is_flag=True, help="Logging detallado (DEBUG).")
def fuzz(
    url: str,
    cases: int,
    timeout_s: float,
    method: str,
    benign: str | None,
    report: str | None,
    log_file: str | None,
    verbose: bool,
) -> None:
    """Fuzzea un endpoint HTTP local con mutaciones controladas."""
    setup_logging(verbose=verbose, log_file=log_file)
    benign_data = _load_benign(benign)
    mutations = generate_mutations(benign_data)[:cases]

    console.print(f"[bold]Fuzzing[/bold] {url} [dim]({len(mutations)} mutaciones)[/dim]")
    result = run_http_fuzz(url, mutations, timeout_s=timeout_s, method=method)

    _print_summary_table(result)
    _print_failures(result)

    if report:
        path = save_report(result, report)
        console.print(f"[green]Informe guardado en:[/green] {path}")


@main.command(name="fuzz-file")
@click.argument("command", nargs=-1, required=True)
@click.option("--cases", default=20, show_default=True, help="Número máximo de mutaciones.")
@click.option(
    "--timeout", "timeout_s", default=5.0, show_default=True, help="Timeout por proceso (s)."
)
@click.option(
    "--benign", default=None, type=click.Path(exists=True), help="Archivo JSON con el dato benigno."
)
@click.option("--report", default=None, type=click.Path(), help="Ruta del informe Markdown.")
@click.option("--log-file", default=None, type=click.Path(), help="Archivo de log.")
@click.option("-v", "--verbose", is_flag=True, help="Logging detallado (DEBUG).")
def fuzz_file(
    command: tuple[str, ...],
    cases: int,
    timeout_s: float,
    benign: str | None,
    report: str | None,
    log_file: str | None,
    verbose: bool,
) -> None:
    """Fuzzea un analizador de archivos local (stdin) con mutaciones controladas.

    COMMAND es el ejecutable y sus argumentos, ej.: defensive-fuzzer fuzz-file ./parser --cases 10
    """
    setup_logging(verbose=verbose, log_file=log_file)
    benign_data = _load_benign(benign)
    mutations = generate_mutations(benign_data)[:cases]

    joined = " ".join(command)
    console.print(
        f"[bold]Fuzzing de archivo[/bold] {joined} [dim]({len(mutations)} mutaciones)[/dim]"
    )
    result = run_file_fuzz(list(command), mutations, timeout_s=timeout_s)

    _print_summary_table(result)
    _print_failures(result)

    if report:
        path = save_report(result, report)
        console.print(f"[green]Informe guardado en:[/green] {path}")


@main.command()
@click.option("--limit", default=10, show_default=True, help="Número de mutaciones a mostrar.")
@click.option(
    "--benign", default=None, type=click.Path(exists=True), help="Archivo JSON con el dato benigno."
)
@click.option(
    "--format", "fmt", default="table", type=click.Choice(["table", "json"]), show_default=True
)
def mutate(limit: int, benign: str | None, fmt: str) -> None:
    """Genera y muestra mutaciones sin enviarlas (modo inspección)."""
    benign_data = _load_benign(benign)
    mutations = generate_mutations(benign_data)[:limit]

    if fmt == "json":
        data = [
            {
                "kind": m.kind.value,
                "description": m.description,
                "payload": (
                    m.payload
                    if isinstance(m.payload, (dict, str, int, float, bool, type(None)))
                    else None
                ),
            }
            for m in mutations
        ]
        click.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))
        return

    table = Table(title=f"Mutaciones generadas ({len(mutations)})")
    table.add_column("Tipo", style="cyan")
    table.add_column("Descripción")
    for m in mutations:
        table.add_row(m.kind.value, m.description)
    console.print(table)


def _print_failures(result) -> None:  # noqa: ANN001
    """Imprime los fallos detectados en consola."""
    if not result.failures:
        console.print("[green]✅ Sin fallos detectados.[/green]")
        return
    console.print(f"[bold red]⚠ {len(result.failures)} fallos:[/bold red]")
    for f in result.failures:
        console.print(f"  - [{f.status.value}] {f.mutation.description}")


if __name__ == "__main__":
    sys.exit(main())
