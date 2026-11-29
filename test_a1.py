"""Pruebas de A1. Una funcion por fila de la tabla de resultados (A1-01 ... A1-04)."""
import os

from a1_cadena import (
    CadenaClaves,
    borrar,
    cifrar,
    derivar_clave,
    descifrar,
)


def test_A1_01(registro):
    """Determinismo: misma cadena e indice -> misma clave."""
    cadena = os.urandom(32)
    k1, k2 = derivar_clave(cadena, 5), derivar_clave(cadena, 5)
    obtenido = "misma clave" if k1 == k2 else "claves distintas"
    registro.anotar(obtenido)
    assert obtenido == registro.esperado


def test_A1_02(registro):
    """Unicidad: 10 claves de mensaje consecutivas son todas distintas."""
    cadena = CadenaClaves(os.urandom(32))
    claves = set()
    for _ in range(10):
        k = cadena.siguiente_clave()
        claves.add(bytes(k))
        borrar(k)
    obtenido = f"{len(claves)} claves distintas"
    registro.anotar(obtenido)
    assert obtenido == registro.esperado


def test_A1_03(registro):
    """Cifrado: emisor y receptor (misma clave inicial) cifran y descifran 10 mensajes."""
    raiz = os.urandom(32)
    emisor, receptor = CadenaClaves(raiz), CadenaClaves(raiz)
    correctos = 0
    for i in range(10):
        texto = f"mensaje {i}: hola, sistemas distribuidos".encode()
        k_e = emisor.siguiente_clave()
        paquete = cifrar(k_e, texto)
        borrar(k_e)
        k_r = receptor.siguiente_clave()
        if descifrar(k_r, paquete) == texto:
            correctos += 1
        borrar(k_r)
    obtenido = f"{correctos}/10 correctos"
    registro.anotar(obtenido)
    assert obtenido == registro.esperado


def test_A1_04(registro):
    """Borrado: la clave usada y borrada no puede recuperarse desde el estado actual."""
    cadena = CadenaClaves(os.urandom(32))
    cadena_inicial = cadena._cadena          # referencia interna, solo para verificar el borrado
    k = cadena.siguiente_clave()
    copia = bytes(k)                          # copia del test para comparar despues
    cifrar(k, b"secreto")
    borrar(k)

    borradas = all(b == 0 for b in k) and all(b == 0 for b in cadena_inicial)
    estado_actual = bytes(cadena._cadena)     # lo que un atacante veria ahora
    recuperada = copia in estado_actual or any(
        derivar_clave(estado_actual, i) == copia for i in range(2000)
    )
    obtenido = "no recuperable" if borradas and not recuperada else "recuperable"
    registro.anotar(
        obtenido,
        "Clave y cadena anterior sobrescritas con ceros; HKDF es unidireccional. "
        "Limite: Python puede dejar copias temporales en memoria.",
    )
    assert obtenido == registro.esperado
