# Taller individual: seguridad en messengers (Sistemas Distribuidos)

Implementación simplificada de E2EE con forward secrecy: **A1** (cadena de claves simétrica) y **A2** (Double Ratchet reducido). Todo corre en local y en memoria, con la biblioteca `cryptography`. No se usan datos ni cuentas reales.

## Requisitos
Python 3.11 o superior.

## Instalar dependencias
```bash
pip install -r requirements.txt
```

## Ejecutar las pruebas (un solo comando)
```bash
python -m pytest -q
```
Al terminar se generan `resultados.csv` y `log_pruebas.json` (se sobrescriben en cada ejecución).

## Archivos
- `ficha.md`: ficha del concepto (E2EE y forward secrecy).
- `a1_cadena.py`, `test_a1.py`: cadena de claves simétrica y sus pruebas.
- `a2_ratchet.py`, `test_a2.py`: Double Ratchet reducido y sus pruebas.
- `conftest.py`, `plantilla_resultados.csv`: generan `resultados.csv` y `log_pruebas.json` a partir de las pruebas.
- `informe.md`: qué se implementó, diferencias y limitaciones.

Nota: las funciones de prueba se llaman `test_A1_01`, `test_A2_03`, etc. (el id `A1-01` de la tabla, con guion bajo porque el guion no es válido en Python).

