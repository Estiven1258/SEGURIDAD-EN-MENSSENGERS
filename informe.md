# Informe: seguridad en mensajería (E2EE y forward secrecy)

## Qué se implementó
**A1 – Cadena de claves simétrica (`a1_cadena.py`).** `derivar_clave(cadena, indice)` usa HKDF-SHA256 para obtener una clave de 32 bytes por mensaje; `CadenaClaves` entrega una clave nueva en cada llamada, calcula la siguiente clave de cadena y **sobrescribe con ceros** la anterior. `cifrar`/`descifrar` usan AES-256-GCM. Todo con la biblioteca estándar `cryptography`.

**A2 – Double Ratchet reducido (`a2_ratchet.py`).** Clase `Ratchet` con `enviar`, `recibir` y `cambiar_direccion`. Combina la cadena simétrica (una clave por mensaje) con un ratchet Diffie-Hellman X25519: al cambiar la dirección de la conversación se genera un **nuevo par X25519** y se actualiza la clave raíz. La cabecera (clave pública y número de mensaje) va como datos asociados de AES-GCM, por lo que alterarla invalida el mensaje. Se rechazan mensajes alterados y repetidos, y el estado solo cambia si el mensaje es válido. Todo corre en un único proceso, sin red ni servidor.

**Pruebas.** `test_a1.py` y `test_a2.py` (una función por fila: `test_A1_01` … `test_A2_05`). El escenario de A2 son 6 mensajes: m1–m3 de Alice a Bob, m4 de Bob a Alice (cambio de dirección), m5 de Alice a Bob y m6 de Bob a Alice. Para forward secrecy y post-compromise se modela a un atacante que copia el estado de un participante y ve todas las claves públicas; cada prueba incluye un **control positivo** (el mismo atacante sí descifra lo que debería) para que "no descifrable" no sea un resultado vacío.

**Resultados.** 9 de 9 pruebas en OK (100 %); ver `resultados.csv` y `log_pruebas.json`. Ninguna fila quedó en FALLA, por lo que no hay justificaciones pendientes.

## Diferencias
Frente al protocolo Signal real:
- **Sin X3DH:** el secreto inicial se comparte directamente (se genera al azar en las pruebas) en lugar de acordarse con claves de identidad y prekeys.
- **Sin mensajes fuera de orden ni perdidos:** Signal guarda claves de mensajes saltados; aquí un mensaje con índice mayor al esperado se rechaza.
- **Sin cifrado de cabeceras:** la clave pública DH y el número viajan en claro (autenticados, no cifrados).
- **Sin red, servidor ni autenticación de identidad:** no hay verificación de huellas, por lo que no se cubre la suplantación.
- **KDF y cifrado:** se usa HKDF-SHA256 para ambas KDF y AES-256-GCM; Signal usa HMAC-SHA256 en la cadena y AES-CBC con HMAC.

## Limitaciones
- **Borrado de memoria en Python:** `bytes` es inmutable y el recolector de basura puede dejar copias temporales; solo se pueden sobrescribir los `bytearray` de A1. La propiedad se demuestra en el plano criptográfico (derivación unidireccional), no contra un análisis forense de memoria.
- **Post-compromise no es instantáneo:** con el estado de Alice robado tras m3, el atacante aún descifra m4, porque se cifró con material que ya conocía; la recuperación llega con el siguiente par X25519 de Alice (m5 y m6 ya no son descifrables). Es el comportamiento esperado del Double Ratchet.
- **Un atacante activo con el estado robado puede suplantar** al participante hasta que se recupere la conversación.
- **Prueba de repetición limitada** al conjunto de mensajes vistos en memoria; sin persistencia, un reinicio la pierde.
- **Tamaño del escenario:** 6 mensajes y un modelo de atacante de 20 pasos por cadena; no es una prueba formal de seguridad (para eso, ver Cohn-Gordon et al., 2017).
- **No es código de producción:** es un ejercicio académico; para mensajería real se debe usar una biblioteca auditada.
