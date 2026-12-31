"""
Resolución y migración de las rutas de datos del usuario.

Objetivo: los datos (base de datos, logs, carpeta vigilada) no deben vivir
dentro de la carpeta de instalación del programa, porque:
- La carpeta de instalación puede estar en Program Files (requiere admin).
- Un instalador puede sobrescribir o eliminar la carpeta de instalación
  al actualizar, perdiendo los datos del usuario.

Los datos de usuario viven en %LOCALAPPDATA%\\MiniSIEM\\.

Este módulo también contiene la lógica de migración: si se detecta una
instalación anterior con los datos dentro de la carpeta del programa,
se copian (nunca se mueven en el sentido destructivo) hacia la ubicación
nueva, verificando integridad antes de considerar la migración exitosa.
"""

import hashlib
import os
import shutil
import sqlite3
from pathlib import Path

NOMBRE_CARPETA_APP = "MiniSIEM"


def calcular_sha256(ruta: Path) -> str:
    """Calcula el hash SHA-256 de un archivo leyendolo en bloques."""
    hasher = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            hasher.update(bloque)
    return hasher.hexdigest()


def verificar_integridad_sqlite(ruta: Path) -> str:
    """
    Ejecuta PRAGMA integrity_check sobre un archivo SQLite y devuelve el resultado.

    Si el archivo no es una base de datos SQLite valida (por ejemplo, esta
    corrupto, truncado o es basura), devuelve una cadena descriptiva del
    error en lugar de propagar la excepcion. El unico valor que representa
    exito es exactamente "ok".
    """
    try:
        conexion = sqlite3.connect(f"file:{ruta}?mode=ro", uri=True)
        try:
            resultado = conexion.execute("PRAGMA integrity_check;").fetchone()[0]
            return resultado
        finally:
            conexion.close()
    except sqlite3.DatabaseError as error:
        return f"error_base_de_datos: {error}"
    except sqlite3.OperationalError as error:
        return f"error_operacional: {error}"


def directorio_datos_usuario() -> Path:
    """
    Devuelve la ruta de la carpeta de datos del usuario, creandola si no existe.

    En Windows usa %LOCALAPPDATA%\\MiniSIEM\\.
    Si la variable de entorno no esta definida (caso excepcional), recurre
    a la carpeta home del usuario como respaldo.
    """
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        base = str(Path.home())
    ruta = Path(base) / NOMBRE_CARPETA_APP
    ruta.mkdir(parents=True, exist_ok=True)
    return ruta


def migrar_archivo_sqlite_si_corresponde(ruta_vieja: Path, ruta_nueva: Path) -> str:
    """
    Migra una base de datos SQLite de una ubicacion antigua a una nueva,
    de forma segura y verificada.

    Devuelve una cadena describiendo la accion tomada:
    - "ya_existe_en_destino": no se hizo nada, ya habia datos en la ruta nueva.
    - "sin_datos_previos": no existia nada en ninguna ubicacion (instalacion nueva).
    - "migrado": se copio correctamente desde la ubicacion vieja.
    - "migracion_fallida": existia en la ubicacion vieja pero la copia no
      paso la verificacion; la ubicacion vieja NO se modifica en este caso.

    La ubicacion vieja nunca se borra: si la migracion es exitosa, se renombra
    agregando el sufijo ".migrado" para dejar evidencia y permitir revertir
    manualmente si fuera necesario.
    """
    if ruta_nueva.exists():
        return "ya_existe_en_destino"

    if not ruta_vieja.exists():
        return "sin_datos_previos"

    integridad_origen = verificar_integridad_sqlite(ruta_vieja)
    if integridad_origen != "ok":
        return "migracion_fallida"

    hash_origen = calcular_sha256(ruta_vieja)

    ruta_nueva.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ruta_vieja, ruta_nueva)

    integridad_destino = verificar_integridad_sqlite(ruta_nueva)
    hash_destino = calcular_sha256(ruta_nueva)

    copia_valida = (
        integridad_destino == "ok"
        and hash_origen == hash_destino
        and ruta_nueva.stat().st_size == ruta_vieja.stat().st_size
    )

    if not copia_valida:
        ruta_nueva.unlink(missing_ok=True)
        return "migracion_fallida"

    ruta_vieja.rename(ruta_vieja.with_suffix(ruta_vieja.suffix + ".migrado"))
    return "migrado"
