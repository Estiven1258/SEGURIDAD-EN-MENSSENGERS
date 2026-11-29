"""Pruebas de A2. Una funcion por fila de la tabla de resultados (A2-01 ... A2-05).

Escenario de 6 mensajes (A = Alice, B = Bob):
  m1, m2, m3: A -> B     m4: B -> A (cambio de direccion)     m5: A -> B     m6: B -> A
"""
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from a2_ratchet import (
    ErrorIntegridad,
    ErrorRepeticion,
    Mensaje,
    Ratchet,
    dh,
    generar_par,
    kdf_ck,
    kdf_rk,
    pub_bytes,
)

TEXTOS = [f"mensaje {i}".encode() for i in range(1, 7)]


@pytest.fixture
def esc():
    """Ejecuta el escenario completo y guarda mensajes, descifrados e instantaneas de estado."""
    sk = os.urandom(32)
    par_bob = generar_par()
    bob = Ratchet.receptor(sk, par_bob)
    alice = Ratchet.iniciador(sk, pub_bytes(par_bob))
    e = {"pub_inicial_bob": pub_bytes(par_bob), "alice": alice, "bob": bob}
    e["bob_inicial"] = bob.exportar_estado()
    e["alice_inicial"] = alice.exportar_estado()

    m, d = [], []
    for i in range(3):                              # m1, m2, m3: A -> B
        m.append(alice.enviar(TEXTOS[i]))
        d.append(bob.recibir(m[-1]))
    e["alice_tras_3"] = alice.exportar_estado()     # "robo" de estado tras el mensaje 3
    e["bob_tras_3"] = bob.exportar_estado()
    m.append(bob.enviar(TEXTOS[3]))                 # m4: B -> A (cambio de direccion)
    d.append(alice.recibir(m[-1]))
    m.append(alice.enviar(TEXTOS[4]))               # m5: A -> B
    d.append(bob.recibir(m[-1]))
    m.append(bob.enviar(TEXTOS[5]))                 # m6: B -> A
    d.append(alice.recibir(m[-1]))
    e["m"], e["d"] = m, d
    e["publicas"] = [e["pub_inicial_bob"]] + [x.dh_pub for x in m]
    return e


def atacante_descifra(estado: dict, msg: Mensaje, publicas, pasos: int = 20) -> bool:
    """Modelo de atacante: tiene una copia del estado y ve todas las claves publicas del canal.

    Prueba (1) avanzar sus cadenas de envio/recepcion y (2) hacer un paso DH con su
    clave privada robada y cada clave publica observada.
    """
    def claves_de(ck):
        for _ in range(pasos):
            mk, ck = kdf_ck(ck)
            yield mk

    candidatas = []
    for ck in (estado["cks"], estado["ckr"]):
        if ck:
            candidatas += list(claves_de(ck))
    priv = X25519PrivateKey.from_private_bytes(estado["dh_priv"])
    for pub in publicas:
        _, ckr = kdf_rk(estado["rk"], dh(priv, pub))
        candidatas += list(claves_de(ckr))
    for mk in candidatas:
        try:
            AESGCM(mk).decrypt(msg.nonce, msg.ciphertext, msg.cabecera)
            return True
        except Exception:
            continue
    return False


def test_A2_01(registro, esc):
    """Descifrado: los 6 mensajes se descifran correctamente."""
    correctos = sum(1 for d, t in zip(esc["d"], TEXTOS) if d == t)
    obtenido = f"{correctos}/6 correctos"
    registro.anotar(obtenido)
    assert obtenido == registro.esperado


def test_A2_02(registro):
    """Integridad: un byte alterado del ciphertext es rechazado y no corrompe el estado."""
    sk = os.urandom(32)
    par = generar_par()
    bob, alice = Ratchet.receptor(sk, par), Ratchet.iniciador(sk, pub_bytes(par))
    original = alice.enviar(b"hola")
    ct = bytearray(original.ciphertext)
    ct[0] ^= 0x01
    alterado = Mensaje(original.dh_pub, original.n, original.nonce, bytes(ct))
    try:
        bob.recibir(alterado)
        obtenido = "aceptado"
    except ErrorIntegridad:
        obtenido = "rechazado"
    intacto = bob.recibir(original) == b"hola"   # el estado no se danio por el intento
    registro.anotar(obtenido, f"Estado intacto tras el rechazo: {intacto}")
    assert obtenido == registro.esperado and intacto


def test_A2_03(registro, esc):
    """Repeticion: reenviar un mensaje ya recibido es rechazado (misma cadena y cadenas anteriores)."""
    m, bob, alice = esc["m"], esc["bob"], esc["alice"]
    rechazados = 0
    for receptor, mensaje in ((bob, m[2]), (bob, m[0]), (alice, m[3]), (alice, m[5])):
        try:
            receptor.recibir(mensaje)
        except ErrorRepeticion:
            rechazados += 1
    obtenido = "rechazado" if rechazados == 4 else "aceptado"
    registro.anotar(obtenido, f"{rechazados}/4 repeticiones rechazadas (m3, m1, m4, m6)")
    assert obtenido == registro.esperado


def test_A2_04(registro, esc):
    """Forward secrecy: el estado robado tras el mensaje 3 no descifra el mensaje 1."""
    m1, pubs = esc["m"][0], esc["publicas"]
    # Control: con el estado inicial de Bob (antes de recibir m1) el atacante SI descifra m1.
    assert atacante_descifra(esc["bob_inicial"], m1, pubs), "el modelo de atacante no funciona"
    assert atacante_descifra(esc["alice_inicial"], m1, pubs), "el modelo de atacante no funciona"
    puede = atacante_descifra(esc["bob_tras_3"], m1, pubs) or atacante_descifra(
        esc["alice_tras_3"], m1, pubs
    )
    obtenido = "descifrable" if puede else "no descifrable"
    registro.anotar(obtenido, "Probado con el estado de Alice y de Bob tras m3; control con estado inicial: m1 si se descifra.")
    assert obtenido == registro.esperado


def test_A2_05(registro, esc):
    """Post-compromise: el estado robado antes del cambio de direccion no descifra los mensajes posteriores."""
    m, pubs, robado = esc["m"], esc["publicas"], esc["alice_tras_3"]
    # Controles: m4 (primer mensaje tras el robo) SI es descifrable con ese estado.
    assert atacante_descifra(robado, m[3], pubs), "el modelo de atacante no funciona"
    puede_m5 = atacante_descifra(robado, m[4], pubs)
    puede_m6 = atacante_descifra(robado, m[5], pubs)
    obtenido = "descifrable" if (puede_m5 or puede_m6) else "no descifrable"
    registro.anotar(
        obtenido,
        "Estado de Alice robado tras m3. m4 si es descifrable (se cifro con claves que el atacante ya conocia); "
        "m5 y m6, posteriores al nuevo par X25519 de Alice, no.",
    )
    assert obtenido == registro.esperado
