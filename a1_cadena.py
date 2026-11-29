"""A1 - Cadena de claves simetrica (version simplificada del "symmetric-key ratchet" de Signal).

Idea: cada mensaje se cifra con una clave NUEVA derivada de una clave de cadena
con HKDF-SHA256. Despues de usarla, la clave de cadena anterior se sobrescribe
con ceros y la cadena "avanza". Como HKDF es unidireccional, quien robe el estado
actual no puede reconstruir las claves de mensajes anteriores.

Solo se usan primitivas de la biblioteca estandar `cryptography` (HKDF y AES-GCM).
"""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LONGITUD_CLAVE = 32  # bytes (256 bits)
TAM_NONCE = 12       # bytes, tamano recomendado para AES-GCM


def _hkdf(material: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 con `info` como etiqueta de separacion de dominio."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=LONGITUD_CLAVE,
        salt=None,
        info=info,
    ).derive(bytes(material))


def derivar_clave(cadena: bytes, indice: int) -> bytes:
    """Deriva la clave del mensaje numero `indice` a partir de la clave de cadena.

    Args:
        cadena: clave de cadena actual (32 bytes).
        indice: numero del mensaje (entero >= 0). Se mezcla en `info` para que
            la misma cadena en posiciones distintas produzca claves distintas.

    Returns:
        Clave de mensaje de 32 bytes. Es determinista: mismos (cadena, indice)
        producen siempre la misma clave.
    """
    if not isinstance(indice, int) or indice < 0:
        raise ValueError("indice debe ser un entero >= 0")
    return _hkdf(cadena, b"A1|clave-mensaje|" + indice.to_bytes(8, "big"))


def avanzar_cadena(cadena: bytes, indice: int) -> bytes:
    """Calcula la siguiente clave de cadena (con una etiqueta distinta a la de mensaje)."""
    return _hkdf(cadena, b"A1|cadena-siguiente|" + indice.to_bytes(8, "big"))


def cifrar(clave: bytes, texto) -> bytes:
    """Cifra `texto` (str o bytes) con AES-256-GCM.

    Args:
        clave: clave de mensaje de 32 bytes (se usa una sola vez).
        texto: mensaje en claro; si es str se codifica en UTF-8.

    Returns:
        nonce (12 bytes) + texto cifrado + etiqueta de autenticacion.
    """
    if isinstance(texto, str):
        texto = texto.encode("utf-8")
    nonce = os.urandom(TAM_NONCE)
    return nonce + AESGCM(bytes(clave)).encrypt(nonce, texto, None)


def descifrar(clave: bytes, paquete: bytes) -> bytes:
    """Descifra un paquete producido por `cifrar`. Lanza InvalidTag si fue alterado."""
    nonce, cifrado = paquete[:TAM_NONCE], paquete[TAM_NONCE:]
    return AESGCM(bytes(clave)).decrypt(nonce, cifrado, None)


def borrar(secreto: bytearray) -> None:
    """Sobrescribe con ceros un bytearray (borrado "lo mejor posible" en Python)."""
    for i in range(len(secreto)):
        secreto[i] = 0


class CadenaClaves:
    """Cadena simetrica: entrega una clave nueva por mensaje y descarta la anterior."""

    def __init__(self, clave_cadena: bytes):
        if len(clave_cadena) != LONGITUD_CLAVE:
            raise ValueError("la clave de cadena debe tener 32 bytes")
        self._cadena = bytearray(clave_cadena)
        self._indice = 0

    @property
    def indice(self) -> int:
        return self._indice

    def siguiente_clave(self) -> bytearray:
        """Devuelve la clave del siguiente mensaje y avanza (y borra) la cadena.

        La clave devuelta es un bytearray para que quien la use pueda llamar a
        `borrar(clave)` apenas termine de cifrar/descifrar.
        """
        clave = bytearray(derivar_clave(self._cadena, self._indice))
        nueva = bytearray(avanzar_cadena(self._cadena, self._indice))
        borrar(self._cadena)       # la clave de cadena usada se destruye
        self._cadena = nueva
        self._indice += 1
        return clave
