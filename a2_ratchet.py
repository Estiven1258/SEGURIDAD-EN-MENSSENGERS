"""A2 - Double Ratchet reducido (en memoria, sin red ni servidor).

Combina dos "engranajes" (ratchets):
  * Simetrico: una clave nueva por mensaje (como en A1), la anterior se descarta.
  * Diffie-Hellman (X25519): cada vez que cambia la direccion de la conversacion
    se genera un NUEVO par de claves, lo que "cura" un compromiso pasado.

Simplificaciones respecto a Signal (ver informe.md): sin X3DH (el secreto inicial
se comparte directamente), sin mensajes fuera de orden y sin cifrado de cabeceras.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class ErrorRatchet(Exception):
    """Error general del protocolo."""


class ErrorIntegridad(ErrorRatchet):
    """El mensaje fue alterado (falla la autenticacion de AES-GCM)."""


class ErrorRepeticion(ErrorRatchet):
    """El mensaje ya fue procesado (repeticion / replay)."""


# ---------------------------------------------------------------- primitivas
def generar_par() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def pub_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def kdf_rk(rk: bytes, salida_dh: bytes) -> tuple[bytes, bytes]:
    """KDF de la clave raiz: (raiz anterior, salida DH) -> (raiz nueva, clave de cadena)."""
    out = HKDF(hashes.SHA256(), 64, salt=rk, info=b"A2|raiz").derive(salida_dh)
    return out[:32], out[32:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    """KDF de cadena: clave de cadena -> (clave de mensaje, clave de cadena siguiente)."""
    out = HKDF(hashes.SHA256(), 64, salt=None, info=b"A2|cadena").derive(ck)
    return out[:32], out[32:]


@dataclass(frozen=True)
class Mensaje:
    dh_pub: bytes      # clave publica DH actual del emisor (cabecera)
    n: int             # numero del mensaje dentro de la cadena de envio (cabecera)
    nonce: bytes
    ciphertext: bytes

    @property
    def cabecera(self) -> bytes:
        """Se autentica como datos asociados (AAD): alterarla invalida el mensaje."""
        return self.dh_pub + self.n.to_bytes(4, "big")


# ------------------------------------------------------------------ Ratchet
class Ratchet:
    """Un participante. Usar `Ratchet.iniciador(...)` o `Ratchet.receptor(...)`."""

    def __init__(self):
        self.dh_priv: X25519PrivateKey | None = None
        self.dh_remota: bytes | None = None
        self.rk: bytes | None = None
        self.cks: bytes | None = None   # cadena de envio
        self.ckr: bytes | None = None   # cadena de recepcion
        self.ns = 0
        self.nr = 0
        self._vistos: set[tuple[bytes, int]] = set()

    @classmethod
    def iniciador(cls, secreto_compartido: bytes, pub_remota: bytes) -> "Ratchet":
        """Quien escribe primero: conoce la clave publica inicial del otro."""
        r = cls()
        r.dh_priv = generar_par()
        r.dh_remota = pub_remota
        r.rk, r.cks = kdf_rk(secreto_compartido, dh(r.dh_priv, pub_remota))
        return r

    @classmethod
    def receptor(cls, secreto_compartido: bytes, par_inicial: X25519PrivateKey) -> "Ratchet":
        """Quien recibe primero: tiene el par inicial cuya publica conoce el iniciador."""
        r = cls()
        r.dh_priv = par_inicial
        r.rk = secreto_compartido
        return r

    @property
    def pub(self) -> bytes:
        return pub_bytes(self.dh_priv)

    # ---- enviar
    def enviar(self, texto) -> Mensaje:
        """Cifra `texto` con una clave de mensaje nueva y avanza la cadena de envio."""
        if self.cks is None:
            raise ErrorRatchet("aun no hay cadena de envio: primero hay que recibir un mensaje")
        if isinstance(texto, str):
            texto = texto.encode("utf-8")
        mk, self.cks = kdf_ck(self.cks)
        cab = self.pub + self.ns.to_bytes(4, "big")
        nonce = os.urandom(12)
        ct = AESGCM(mk).encrypt(nonce, texto, cab)
        msg = Mensaje(self.pub, self.ns, nonce, ct)
        self.ns += 1
        return msg

    # ---- cambio de direccion (paso DH del ratchet)
    def _paso_dh(self, pub_remota: bytes):
        rk1, ckr = kdf_rk(self.rk, dh(self.dh_priv, pub_remota))
        nuevo_priv = generar_par()                       # NUEVO par X25519
        rk2, cks = kdf_rk(rk1, dh(nuevo_priv, pub_remota))
        return rk2, ckr, nuevo_priv, cks

    def _aplicar_paso(self, pub_remota: bytes, paso) -> None:
        self.dh_remota = pub_remota
        self.rk, self.ckr, self.dh_priv, self.cks = paso  # la privada vieja se descarta
        self.ns = 0
        self.nr = 0

    def cambiar_direccion(self, pub_remota: bytes) -> None:
        """Ejecuta el paso DH: nueva cadena de recepcion + NUEVO par X25519 + nueva cadena de envio."""
        self._aplicar_paso(pub_remota, self._paso_dh(pub_remota))

    # ---- recibir
    def recibir(self, msg: Mensaje) -> bytes:
        """Descifra un mensaje. Rechaza alterados (ErrorIntegridad) y repetidos (ErrorRepeticion).

        El estado solo se modifica si el mensaje es valido.
        """
        if (msg.dh_pub, msg.n) in self._vistos:
            raise ErrorRepeticion("mensaje repetido")

        paso = None
        if msg.dh_pub != self.dh_remota:                 # cambio de direccion
            try:
                paso = self._paso_dh(msg.dh_pub)
            except ValueError as e:
                raise ErrorIntegridad("clave publica invalida") from e
            ckr, nr = paso[1], 0
        else:
            ckr, nr = self.ckr, self.nr
        if ckr is None:
            raise ErrorRatchet("no hay cadena de recepcion")
        if msg.n < nr:
            raise ErrorRepeticion("indice ya consumido")
        if msg.n > nr:
            raise ErrorRatchet("mensaje fuera de orden (no soportado en la version reducida)")

        mk, ckr_sig = kdf_ck(ckr)
        try:
            texto = AESGCM(mk).decrypt(msg.nonce, msg.ciphertext, msg.cabecera)
        except InvalidTag as e:
            raise ErrorIntegridad("autenticacion fallida: mensaje alterado") from e

        # confirmar el nuevo estado solo despues de descifrar con exito
        if paso is not None:
            self._aplicar_paso(msg.dh_pub, paso)
        self.ckr, self.nr = ckr_sig, nr + 1
        self._vistos.add((msg.dh_pub, msg.n))
        return texto

    # ---- solo para pruebas: simula "robar el estado" de un dispositivo
    def exportar_estado(self) -> dict:
        return {
            "dh_priv": self.dh_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ),
            "dh_remota": self.dh_remota,
            "rk": self.rk,
            "cks": self.cks,
            "ckr": self.ckr,
        }
