"""
Base declarativa de SQLAlchemy compartida por todos los modelos ORM del proyecto.

Todos los modelos definidos en ``app.db.models`` deben heredar de esta clase
``Base`` para que ``Base.metadata`` conozca todas las tablas y las utilidades
de verificacion/creacion de esquema (``app.db.session.ensure_schema_up_to_date``)
puedan operar sobre ellas de forma centralizada.
"""

from sqlalchemy.orm import declarative_base

# Clase base declarativa unica para todo el proyecto. Se importa desde
# app.db.models (para definir las tablas) y desde app.db.session (para poder
# inspeccionar/completar el esquema en ensure_schema_up_to_date()).
Base = declarative_base()
