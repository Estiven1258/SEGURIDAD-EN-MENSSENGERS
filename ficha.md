# Ficha: cifrado extremo a extremo (E2EE) y forward secrecy

## Definición
El **cifrado extremo a extremo** (E2EE) es un esquema en el que los mensajes se cifran en el dispositivo del emisor y solo se pueden descifrar en el del destinatario; el servidor que los transporta solo ve texto cifrado. Protege la **confidencialidad e integridad del contenido** frente al proveedor del servicio y frente a quien intercepte la red. **No protege**: los metadatos (quién habla con quién, cuándo y cuánto), un dispositivo ya comprometido (malware, copias de seguridad sin cifrar, capturas de pantalla), ni al usuario que reenvía el mensaje; además, sin verificar la huella de identidad del contacto, un atacante activo podría suplantarlo (ataque de intermediario).

## Amenaza
El **secreto hacia adelante** (*forward secrecy*) garantiza que, si en el futuro se filtra una clave (o el estado de un dispositivo), los mensajes **pasados** siguen siendo ilegibles. Mitiga el escenario de "capturar hoy y descifrar después": un atacante que guarda todo el tráfico cifrado y más tarde roba una clave. Su complemento es la **seguridad posterior al compromiso** (*post-compromise security*): tras un robo de estado, la conversación se "cura" cuando se intercambian nuevas claves efímeras.

## Mecanismo
Signal usa el algoritmo **Double Ratchet**, con dos engranajes:
1. **Cadena simétrica (KDF chain):** de una *clave de cadena* se deriva con una KDF una *clave de mensaje* distinta para cada mensaje y la siguiente clave de cadena; la clave de mensaje y la cadena anterior se borran. Como la KDF es unidireccional, el estado actual no permite recuperar claves anteriores (forward secrecy).
2. **Ratchet Diffie-Hellman (X25519):** cada vez que cambia la dirección de la conversación, el que recibe genera un **nuevo par de claves efímeras**, calcula un nuevo secreto compartido y lo mezcla en la clave raíz. El atacante que robó un estado antiguo no conoce la nueva clave privada y pierde acceso (post-compromise).
El secreto inicial se acuerda con X3DH. Este taller implementa A1 (cadena simétrica) y A2 (Double Ratchet reducido) con la biblioteca `cryptography`.

## Fuentes
1. Cohn-Gordon, K., Cremers, C., Dowling, B., Garratt, L. y Stebila, D. (2017). *A Formal Security Analysis of the Signal Messaging Protocol*. IEEE European Symposium on Security and Privacy (EuroS&P) 2017.
2. Perrin, T. y Marlinspike, M. (2016). *The Double Ratchet Algorithm*, revisión 1. Signal. https://signal.org/docs/specifications/doubleratchet/
3. Marlinspike, M. y Perrin, T. (2016). *The X3DH Key Agreement Protocol*, revisión 1. Signal. https://signal.org/docs/specifications/x3dh/
