"""Genera automaticamente resultados.csv y log_pruebas.json al correr pytest.

Cada prueba se llama test_A1_01, test_A2_03, etc. (el guion del id "A1-01" no es
valido en Python, por eso se usa guion bajo). La fixture `registro` toma el valor
"esperado" de plantilla_resultados.csv y deja anotar el valor "obtenido".
"""
import csv
import json
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent
PLANTILLA = RAIZ / "plantilla_resultados.csv"
SALIDA_CSV = RAIZ / "resultados.csv"
SALIDA_LOG = RAIZ / "log_pruebas.json"

with open(PLANTILLA, newline="", encoding="utf-8") as f:
    LECTOR = csv.DictReader(f)
    ENCABEZADO = LECTOR.fieldnames
    FILAS = {fila["id_prueba"]: fila for fila in LECTOR}

_DATOS = {}  # id_prueba -> {"obtenido", "comentario", "estado"}


def _id_de(nombre: str) -> str:
    _, algoritmo, numero = nombre.split("_")[:3]
    return f"{algoritmo}-{numero}"


class Registro:
    def __init__(self, id_prueba: str):
        self.id = id_prueba
        self.datos = {"obtenido": "", "comentario": "", "estado": "FALLA"}

    @property
    def esperado(self) -> str:
        return FILAS[self.id]["esperado"]

    def anotar(self, obtenido: str, comentario: str = "") -> None:
        self.datos["obtenido"] = obtenido
        self.datos["comentario"] = comentario


@pytest.fixture
def registro(request):
    r = Registro(_id_de(request.node.name))
    _DATOS[r.id] = r.datos
    return r


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    resultado = yield
    rep = resultado.get_result()
    if rep.when != "call" or "registro" not in item.fixturenames:
        return
    datos = _DATOS.get(_id_de(item.name))
    if datos is None:
        return
    datos["estado"] = "OK" if rep.passed else "FALLA"
    if not rep.passed and not datos["obtenido"]:
        datos["obtenido"] = "error"
        datos["comentario"] = call.excinfo.exconly()[:200] if call.excinfo else ""


def pytest_sessionfinish(session, exitstatus):
    if not _DATOS:
        return
    with open(SALIDA_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=ENCABEZADO, lineterminator="\n")
        w.writeheader()
        for id_prueba, fila in FILAS.items():
            fila = dict(fila)
            if id_prueba in _DATOS:
                fila.update(_DATOS[id_prueba])
            w.writerow(fila)
    log = [
        {
            "prueba": i,
            "esperado": FILAS[i]["esperado"],
            "obtenido": d["obtenido"],
            "estado": d["estado"],
        }
        for i, d in sorted(_DATOS.items())
    ]
    SALIDA_LOG.write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")
