"""
Fecha y hora actuales en UTC, en el formato que usa la base de datos de la aplicacion.

Todas las columnas ``DateTime`` del esquema son "naive" (sin zona horaria) y guardan UTC (ver
``app.db.models``). Hasta la version 1.7.x se obtenian con ``datetime.utcnow()``, que Python
3.12 marca como obsoleta y retirara en una version futura. :func:`utcnow` devuelve exactamente
el mismo valor (UTC sin ``tzinfo``) sin usar esa API, de modo que el formato de los datos ya
guardados no cambia y las comparaciones con ellos siguen siendo validas.
"""

from __future__ import annotations

from datetime import UTC, datetime


def utcnow() -> datetime:
    """Instante actual en UTC como ``datetime`` naive (sin ``tzinfo``)."""
    return datetime.now(UTC).replace(tzinfo=None)
