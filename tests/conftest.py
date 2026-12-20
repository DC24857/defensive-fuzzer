"""Fixtures compartidas para las pruebas."""

from __future__ import annotations

import json

import pytest


@pytest.fixture
def benign_json() -> dict:
    """Dato benigno de referencia para las mutaciones."""
    return {
        "name": "usuario",
        "email": "test@example.com",
        "age": 30,
        "score": 4.5,
        "active": True,
        "tags": ["a", "b"],
        "meta": {"source": "local", "version": 1},
    }


@pytest.fixture
def benign_json_file(tmp_path, benign_json):
    """Escribe el dato benigno a un archivo JSON temporal."""
    path = tmp_path / "benign.json"
    path.write_text(json.dumps(benign_json), encoding="utf-8")
    return path
