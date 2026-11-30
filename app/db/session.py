"""
Construccion del engine de SQLAlchemy y gestion de sesiones de base de datos.

El motor de base de datos (sqlite, mariadb o postgresql) se determina en
tiempo de ejecucion a partir de la seccion ``database`` de la configuracion
de la aplicacion (ver ``app.config.get_settings``). Este modulo expone:

- ``engine``: el ``Engine`` de SQLAlchemy ya construido.
- ``SessionLocal``: factoria de sesiones (``sessionmaker``).
- ``get_db()``: dependency de FastAPI que abre/cierra una sesion por peticion.
- ``ensure_schema_up_to_date()``: comprueba que existen todas las tablas e indices declarados
  en ``app.db.models`` y, si falta alguno, intenta crearlo -- pensada para ejecutarse una vez al
  arrancar la aplicacion, con cualquier motor (no solo sqlite; ver su docstring para el detalle
  completo, incluida la interaccion con el modelo de permisos de MariaDB/PostgreSQL).
"""

import logging
from pathlib import Path
from typing import Generator
from urllib.parse import quote_plus

from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.schema import Index

from app.config import AppConfig, get_settings
from app.db.base import Base

# Importamos el modulo de modelos para que las clases ApiKey, UserSession, AuditLog, TotpSeed,
# etc. queden registradas en Base.metadata antes de que ensure_schema_up_to_date() la consulte.
# El import no se usa directamente mas abajo, pero es necesario por su efecto secundario de
# registro de las clases mapeadas.
from app.db import models  # noqa: F401

logger = logging.getLogger(__name__)


def _build_database_url(config: AppConfig) -> str:
    """
    Construye la URL de conexion de SQLAlchemy en funcion del motor
    configurado en ``database.engine`` (sqlite, mariadb o postgresql).
    """
    engine_name = config.database.engine.lower()

    if engine_name == "sqlite":
        sqlite_cfg = config.database.sqlite
        db_path = Path(sqlite_cfg.path)
        # Nos asegura de que el directorio contenedor del fichero sqlite
        # exista antes de que SQLAlchemy intente abrir/crear el fichero.
        db_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{db_path}"

    if engine_name == "mariadb":
        mdb = config.database.mariadb
        # Se escapan usuario y password por si contienen caracteres
        # especiales de URL (":", "@", "/", etc.).
        user = quote_plus(mdb.username)
        password = quote_plus(mdb.password)
        return f"mysql+pymysql://{user}:{password}@{mdb.host}:{mdb.port}/{mdb.database}"

    if engine_name == "postgresql":
        pg = config.database.postgresql
        user = quote_plus(pg.username)
        password = quote_plus(pg.password)
        return (
            f"postgresql+psycopg2://{user}:{password}@{pg.host}:{pg.port}/{pg.database}"
            f"?sslmode={pg.sslmode}"
        )

    raise ValueError(
        f"Motor de base de datos no soportado: '{config.database.engine}'. "
        "Los valores admitidos son: sqlite, mariadb, postgresql."
    )


def _build_engine() -> Engine:
    """
    Crea el Engine de SQLAlchemy a partir de la configuracion actual de la
    aplicacion (``app.config.get_settings()``).
    """
    settings = get_settings()
    database_url = _build_database_url(settings)

    engine_kwargs: dict = {"pool_pre_ping": True}

    if settings.database.engine.lower() == "sqlite":
        # Necesario para poder reutilizar la misma conexion sqlite desde
        # distintos hilos dentro del mismo proceso, ya que FastAPI puede
        # atender peticiones concurrentes en hilos diferentes.
        engine_kwargs["connect_args"] = {"check_same_thread": False}

    return create_engine(database_url, **engine_kwargs)


# Engine y factoria de sesiones a nivel de modulo: se construyen una unica
# vez al importar este modulo, reutilizando la configuracion cacheada por
# app.config.get_settings().
engine: Engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """
    Dependency de FastAPI que proporciona una sesion de base de datos por
    peticion y garantiza su cierre al finalizar, incluso si se produce una
    excepcion durante el procesamiento de la peticion.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _tablas_faltantes(inspector) -> list[str]:
    """Nombres de tabla declarados en ``Base.metadata`` que no existen todavia en la BD."""
    tablas_existentes = set(inspector.get_table_names())
    return sorted(name for name in Base.metadata.tables if name not in tablas_existentes)


def _indices_faltantes(inspector, tablas_faltantes: set[str]) -> list[Index]:
    """
    Indices declarados (via ``Index(...)`` en ``__table_args__``, ver ``app.db.models``) sobre
    tablas que YA EXISTEN pero a las que les falta ese indice concreto.

    Se excluyen deliberadamente las tablas de ``tablas_faltantes``: sus indices se crean junto
    con la propia tabla (ver ``ensure_schema_up_to_date``), no aqui.
    """
    faltantes = []
    for table_name, table in Base.metadata.tables.items():
        if table_name in tablas_faltantes:
            continue
        indices_existentes = {ix["name"] for ix in inspector.get_indexes(table_name)}
        for index in table.indexes:
            if index.name not in indices_existentes:
                faltantes.append(index)
    return faltantes


def _ruta_script_sql(engine_name: str) -> str:
    """Ruta (relativa a la raiz del proyecto) del script de esquema versionado de un motor."""
    return f"sql/{engine_name}/01_schema_{engine_name}.sql"


def ensure_schema_up_to_date(
    config: AppConfig | None = None, db_engine: Engine | None = None
) -> None:
    """
    Comprueba que la base de datos configurada tiene todas las tablas e indices declarados en
    ``app.db.models`` y, si falta alguno, intenta crearlo automaticamente.

    Pensada para ejecutarse una vez al arrancar la aplicacion (ver ``app.main.on_startup``), con
    CUALQUIER motor (sqlite, mariadb o postgresql) -- a diferencia de la antigua ``init_db()``,
    que solo actuaba con sqlite. El objetivo es que una actualizacion de la imagen Docker que
    incorpore una tabla nueva (por ejemplo, "totp_seeds" en una version anterior de este
    proyecto) quede reflejada automaticamente en la base de datos existente, sin depender de que
    quien despliegue recuerde aplicar a mano el script SQL correspondiente.

    Solo gestiona la existencia de TABLAS e INDICES completos, nunca columnas: no anade columnas
    nuevas a una tabla ya existente ni modifica su tipo, y nunca elimina ni altera nada que ya
    exista. Un cambio de columna en una tabla existente sigue exigiendo aplicar manualmente el
    script SQL versionado correspondiente (o, en un proyecto que lo necesitara, una herramienta
    de migraciones dedicada como Alembic, que este proyecto no usa).

    Interaccion con el modelo de permisos de MariaDB/PostgreSQL (ver docs/DATABASE.md): el
    usuario de aplicacion recomendado en produccion para esos motores tiene, por defecto,
    permisos DML (``SELECT, INSERT, UPDATE, DELETE``) MAS los dos privilegios DDL minimos que
    esta funcion necesita (``CREATE``/``INDEX``, para poder autorepararse en cada actualizacion
    futura de la aplicacion) -- pero NUNCA ``ALTER``/``DROP``: ni un fallo de la propia
    aplicacion ni una API key/sesion comprometida pueden modificar ni eliminar nada que ya
    exista, solo faltaria por crear. Quien prefiera revocar tambien ``CREATE``/``INDEX`` (cero
    DDL en absoluto) puede hacerlo: esta funcion respeta igualmente esa barrera mas estricta si
    detecta algo desactualizado pero ``database.auto_create_missing_schema`` esta a ``false``,
    o si el intento de crear lo que falta fracasa (tipicamente por un "permission denied" al no
    tener ese DDL minimo): la aplicacion se niega a arrancar con un mensaje claro indicando
    exactamente que falta y que script aplicar, en lugar de arrancar en un estado a medias que
    fallaria de forma confusa en la primera peticion que tocara la tabla/indice ausente.

    Args:
        config: Configuracion a usar (inyectable para tests); si es ``None``, se usa
            ``get_settings()``.
        db_engine: ``Engine`` de SQLAlchemy contra el que comprobar/actuar (inyectable para
            tests); si es ``None``, se usa el ``engine`` de este modulo.

    Raises:
        RuntimeError: si el esquema esta desactualizado y, o bien la creacion automatica esta
            desactivada, o bien el intento de crear las tablas/indices que faltan fracasa (por
            ejemplo, por falta de permisos DDL).
    """
    settings = config if config is not None else get_settings()
    motor = settings.database.engine
    target_engine = db_engine if db_engine is not None else engine

    inspector = inspect(target_engine)
    tablas_faltantes = _tablas_faltantes(inspector)
    indices_faltantes = _indices_faltantes(inspector, set(tablas_faltantes))

    if not tablas_faltantes and not indices_faltantes:
        logger.info(
            "Esquema de base de datos verificado (motor: %s): las %d tablas declaradas ya "
            "existen, con todos sus indices.",
            motor,
            len(Base.metadata.tables),
        )
        return

    detalle_tablas = ", ".join(tablas_faltantes) or "ninguna"
    detalle_indices = (
        ", ".join(f"{ix.table.name}.{ix.name}" for ix in indices_faltantes) or "ninguno"
    )
    script_sql = _ruta_script_sql(motor)

    if not settings.database.auto_create_missing_schema:
        mensaje = (
            f"El esquema de base de datos (motor: {motor}) esta desactualizado y "
            "'database.auto_create_missing_schema' esta desactivado en la configuracion -- "
            f"tablas faltantes: {detalle_tablas}; indices faltantes: {detalle_indices}. Aplique "
            f"manualmente el script '{script_sql}' (o el que corresponda a los cambios "
            "pendientes) antes de volver a arrancar la aplicacion."
        )
        logger.critical(mensaje)
        raise RuntimeError(mensaje)

    logger.warning(
        "El esquema de base de datos (motor: %s) esta desactualizado -- tablas faltantes: %s; "
        "indices faltantes: %s. Se intentara actualizar automaticamente.",
        motor,
        detalle_tablas,
        detalle_indices,
    )

    try:
        if tablas_faltantes:
            Base.metadata.create_all(bind=target_engine, checkfirst=True)
        for index in indices_faltantes:
            index.create(bind=target_engine, checkfirst=True)
    except SQLAlchemyError as exc:
        mensaje = (
            f"No se ha podido actualizar automaticamente el esquema de base de datos (motor: "
            f"{motor}) -- tablas faltantes: {detalle_tablas}; indices faltantes: "
            f"{detalle_indices}. Esto es lo esperado si el usuario de aplicacion configurado en "
            "'database.mariadb'/'database.postgresql' no tiene permisos DDL (la configuracion "
            f"recomendada en produccion, ver docs/DATABASE.md): en tal caso, aplique "
            f"manualmente el script '{script_sql}' con un usuario administrador. "
            f"Detalle del error original: {exc}"
        )
        logger.critical(mensaje)
        raise RuntimeError(mensaje) from exc

    logger.info(
        "Esquema de base de datos actualizado (motor: %s): se han creado %d tabla(s) [%s] y "
        "%d indice(s) [%s] que faltaban.",
        motor,
        len(tablas_faltantes),
        detalle_tablas,
        len(indices_faltantes),
        detalle_indices,
    )
