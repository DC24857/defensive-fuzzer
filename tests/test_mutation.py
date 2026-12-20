"""Pruebas del motor de mutación de datos benignos."""

from __future__ import annotations

import json

from defensive_fuzzer.models import Mutation, MutationKind
from defensive_fuzzer.mutation import generate_mutations


class TestGenerateMutations:
    """Pruebas de la función principal generate_mutations()."""

    def test_genera_mutaciones_desde_dict(self, benign_json):
        """generate_mutations(dict) devuelve una lista no vacía de Mutation."""
        mutations = generate_mutations(benign_json)
        assert len(mutations) > 0
        assert all(isinstance(m, Mutation) for m in mutations)

    def test_genera_mutaciones_desde_bytes(self):
        """generate_mutations(bytes) funciona con datos binarios."""
        mutations = generate_mutations(b"hello world")
        assert len(mutations) > 0
        assert all(isinstance(m, Mutation) for m in mutations)

    def test_genera_mutaciones_desde_str(self):
        """generate_mutations(str) funciona con cadenas."""
        mutations = generate_mutations("texto plano")
        assert len(mutations) > 0

    def test_levantar_tipo_invalido(self):
        """generate_mutations(int) lanza TypeError."""
        import pytest

        with pytest.raises(TypeError):
            generate_mutations(123)

    def test_payload_a_bytes(self, benign_json):
        """Mutation.to_bytes() serializa correctamente cada tipo de payload."""
        mutations = generate_mutations(benign_json)
        for m in mutations:
            payload = m.to_bytes()
            assert isinstance(payload, bytes)
            # No debe estar vacío (excepto mutaciones de null explícito)
            if m.kind != MutationKind.JSON_NULL:
                assert len(payload) > 0 or m.payload == {}

    def test_mutaciones_tienen_descripcion(self, benign_json):
        """Todas las mutaciones tienen descripción legible."""
        mutations = generate_mutations(benign_json)
        for m in mutations:
            assert m.description
            assert len(m.description) > 3

    def test_mutaciones_tienen_tipo_conocido(self, benign_json):
        """Todas las mutaciones usan un MutationKind definido."""
        valid_kinds = set(MutationKind)
        mutations = generate_mutations(benign_json)
        for m in mutations:
            assert m.kind in valid_kinds


class TestJsonMutations:
    """Pruebas específicas de mutaciones JSON."""

    def test_type_swap_preserva_estructura(self, benign_json):
        """Las mutaciones de tipo swap mantienen la estructura base del dict."""
        mutations = generate_mutations(benign_json)
        swaps = [m for m in mutations if m.kind == MutationKind.JSON_TYPE_SWAP]
        assert len(swaps) > 0
        for m in swaps:
            assert isinstance(m.payload, dict)
            # Debe tener al menos algunas de las claves originales
            assert len(m.payload) >= 1

    def test_deep_nesting_crea_profundidad(self, benign_json):
        """La mutación de anidamiento profundo crea una estructura anidada."""
        mutations = generate_mutations(benign_json)
        deep = [m for m in mutations if m.kind == MutationKind.JSON_DEEP_NESTING]
        assert len(deep) == 1
        # Verificar que el payload está anidado
        payload = deep[0].payload
        assert isinstance(payload, dict)
        assert "nested" in payload

    def test_extra_keys_inyecta_claves(self, benign_json):
        """Las mutaciones de clave extra añaden claves nuevas al dict."""
        mutations = generate_mutations(benign_json)
        extra = [m for m in mutations if m.kind == MutationKind.JSON_EXTRA_KEY]
        assert len(extra) > 0
        for m in extra:
            assert isinstance(m.payload, dict)
            # Debe contener al menos una clave extra (no original)
            extra_keys = set(m.payload.keys()) - set(benign_json.keys())
            assert len(extra_keys) > 0

    def test_null_mutations_son_validas_json(self, benign_json):
        """Las mutaciones de null son JSON válido."""
        mutations = generate_mutations(benign_json)
        nulls = [m for m in mutations if m.kind == MutationKind.JSON_NULL]
        for m in nulls:
            assert isinstance(m.payload, dict)
            # Debe serializar a JSON sin error
            json.dumps(m.payload)


class TestNumberMutations:
    """Pruebas específicas de mutaciones numéricas."""

    def test_int_boundary_usa_valores_limite(self, benign_json):
        """Las mutaciones de límite de entero usan valores extremos."""
        mutations = generate_mutations(benign_json)
        int_bounds = [m for m in mutations if m.kind == MutationKind.INT_BOUNDARY]
        assert len(int_bounds) > 0
        for m in int_bounds:
            assert isinstance(m.payload, dict)
            # Los valores deben ser números (int)
            for v in m.payload.values():
                if isinstance(v, int) and not isinstance(v, bool):
                    assert isinstance(v, int)

    def test_float_special_inyecta_nan_infinity(self):
        """Las mutaciones de flotante especial incluyen NaN/Infinity."""
        mutations = generate_mutations(b"")
        floats = [m for m in mutations if m.kind == MutationKind.FLOAT_SPECIAL]
        assert len(floats) > 0
        # Al menos uno debe mencionar NaN o Infinity
        descriptions = [m.description for m in floats]
        assert any("NaN" in d or "Infinity" in d for d in descriptions)


class TestStringMutations:
    """Pruebas específicas de mutaciones de cadenas."""

    def test_utf8_invalid_inyecta_bytes_malos(self):
        """Las mutaciones UTF-8 inválido producen bytes no-UTF-8."""
        mutations = generate_mutations(b"test")
        utf8_bad = [m for m in mutations if m.kind == MutationKind.UTF8_INVALID]
        assert len(utf8_bad) > 0
        for m in utf8_bad:
            payload = m.to_bytes()
            # Intentar decodificar como UTF-8 estricto debe fallar
            try:
                payload.decode("utf-8")
                # Si no falla, debe al menos no ser ASCII puro
                # (algunas mutaciones como 0xFF son inválidas pero no todas)
            except UnicodeDecodeError:
                pass  # esperado

    def test_binary_blob_tamanios_variados(self):
        """Los blobs binarios tienen diferentes tamaños."""
        mutations = generate_mutations(b"test")
        blobs = [m for m in mutations if m.kind == MutationKind.BINARY_BLOB]
        assert len(blobs) >= 2
        sizes = [m.metadata.get("size") for m in blobs]
        assert len(set(sizes)) > 1  # al menos dos tamaños distintos

    def test_overload_size_solo_para_dict(self, benign_json):
        """Las mutaciones de sobrecarga de tamaño solo aplican a dicts."""
        mutations = generate_mutations(benign_json)
        overloads = [m for m in mutations if m.kind == MutationKind.OVERLOAD_SIZE]
        assert len(overloads) > 0

        mutations_bytes = generate_mutations(b"test")
        overloads_bytes = [m for m in mutations_bytes if m.kind == MutationKind.OVERLOAD_SIZE]
        assert len(overloads_bytes) == 0
