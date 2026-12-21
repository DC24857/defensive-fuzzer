<div align="center">

# 🛡️ defensive-fuzzer

CLI de fuzzing defensivo para evaluar la resiliencia de APIs locales ante mutaciones controladas de datos benignos.

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white) ![Pytest](https://img.shields.io/badge/Pytest-0A9EDC?style=flat&logo=pytest&logoColor=white) ![Security](https://img.shields.io/badge/Security-Defensive-orange?style=flat)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[![Part of DC's portfolio](https://img.shields.io/badge/Portfolio-DC24857-181717?style=flat&logo=github)](https://github.com/DC24857)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/david-c-273b7458/)

</div>

---

Herramienta CLI de **fuzzing defensivo** para evaluar la resiliencia de APIs locales
y analizadores de archivos mediante mutaciones controladas de datos benignos.

> **AVISO DE USO RESPONSABLE**: Esta herramienta está diseñada exclusivamente para
> probar aplicaciones **propias** o endpoints locales en los que tienes autorización
> expresa. No la uses contra sistemas de terceros.

## Características

- **Motor de mutación de datos benignos** (módulo `mutation`):
  - Mutación de estructuras JSON (tipos de valor, recursión profunda, claves extrañas)
  - Límites de enteros y números (overflow, NaN, infinity)
  - Codificaciones UTF-8 malformadas y strings binarios
  - Sobrecarga de volumen (arrays/objetos grandes)
- **Cliente HTTP con instrumentación** (módulo `runner`):
  - Registra códigos de estado HTTP, tiempos de respuesta, excepciones y crashes
  - Clasifica cada mutación como `ok`, `5xx`, `4xx`, `timeout` o `exception`
- **Reporte en Markdown** (módulo `report`):
  - Resumen de casos de prueba y fallos
  - Sugerencias de validación/sanitización de entrada por tipo de mutación
- **Logging detallado** (módulo `logging_conf`): trazas por mutación en archivo y consola

## Instalación

```bash
cd defensive-fuzzer
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso

```bash
# Fuzzear un endpoint local con 50 mutaciones, 3s de timeout
defensive-fuzzer fuzz http://127.0.0.1:8000/api/upload --cases 50 --timeout 3

# Guardar reporte Markdown
defensive-fuzzer fuzz http://127.0.0.1:8000/api/upload --report informe.md

# Solo generar mutaciones (sin red) para inspección
defensive-fuzzer mutate --format json --limit 5

# Probar un analizador de archivos local (stdin) en modo subprocess
defensive-fuzzer fuzz-file ./mi_analizador --format json
```

## Pruebas

```bash
pytest
pytest --cov=defensive_fuzzer
```

## Estructura

```
src/defensive_fuzzer/
├── __init__.py
├── cli.py            # Interfaz de línea de comandos (click)
├── models.py         # Mutation, TestResult, FuzzRunResult
├── mutation/         # Motor de mutación de datos benignos
│   ├── __init__.py
│   ├── json_mutations.py
│   ├── number_mutations.py
│   └── string_mutations.py
├── runner.py         # Cliente HTTP + ejecución de pruebas
├── report.py         # Generador de reportes Markdown
└── logging_conf.py   # Configuración de logging
```

## Licencia

MIT
---

<div align="center">

<sub>Parte de mi portafolio · [Ver más proyectos](https://github.com/DC24857) · [LinkedIn](https://www.linkedin.com/in/david-c-273b7458/)</sub>

</div>
