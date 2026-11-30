"""
Tests de ``app.db.session.ensure_schema_up_to_date``: verificacion y actualizacion automatica
del esquema de base de datos al arrancar la aplicacion.

Cada test construye su PROPIO motor SQLite temporal (``tmp_path``), en lugar de usar el motor
compartido de toda la suite (``app.db.session.engine``, el mismo que usa la fixture ``client``):
estos tests necesitan poder empezar desde un esquema deliberadamente INCOMPLETO (sin una tabla o
un indice concreto), algo que no se puede hacer de forma segura sobre la base de datos
compartida sin arriesgarse a romper el resto de tests que se ejecuten en paralelo o despues.

``ensure_schema_up_to_date`` acepta ``config``/``db_engine`` inyectables precisamente para
permitir estos tests sin tener que recurrir a ``monkeypatch`` sobre variables de modulo.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from app.config import AppConfig
from app.db.base import Base
from app.db.session import ensure_schema_up_to_date

# Importa app.db.models para que TODAS las tablas (incluida "totp_seeds") esten registradas en
# Base.metadata antes de que estos tests la consulten; ya se importa transitivamente via
# app.db.session, pero se deja explicito aqui por claridad.
from app.db import models  # noqa: F401


def _motor_temporal(tmp_path: Path) -> Engine:
    """Construye un Engine de SQLAlchemy sobre un fichero SQLite temporal y vacio."""
    db_path = tmp_path / "esquema_test.db"
    return create_engine(f"sqlite:///{db_path}")


def _tablas_sin_totp_seeds() -> list:
    """Lista de tablas de ``Base.metadata`` EXCLUYENDO ``totp_seeds``, para simular una base de
    datos "antigua" (de antes de que esa tabla existiera) a la que le falta una tabla completa."""
    return [t for t in Base.metadata.sorted_tables if t.name != "totp_seeds"]


def test_no_hace_nada_si_el_esquema_ya_esta_completo(
    tmp_path: Path, test_settings: AppConfig, caplog: pytest.LogCaptureFixture
) -> None:
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor)

    with caplog.at_level("INFO"):
        ensure_schema_up_to_date(config=test_settings, db_engine=motor)

    assert "verificado" in caplog.text


def test_crea_una_tabla_completa_que_falta(tmp_path: Path, test_settings: AppConfig) -> None:
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor, tables=_tablas_sin_totp_seeds())

    assert "totp_seeds" not in inspect(motor).get_table_names()

    ensure_schema_up_to_date(config=test_settings, db_engine=motor)

    assert "totp_seeds" in inspect(motor).get_table_names()
    # El indice de la tabla recien creada debe llegar con ella, sin necesidad de un segundo paso.
    assert "idx_totp_seeds_username" in {
        ix["name"] for ix in inspect(motor).get_indexes("totp_seeds")
    }


def test_crea_un_indice_que_falta_en_una_tabla_ya_existente(
    tmp_path: Path, test_settings: AppConfig
) -> None:
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor)

    with motor.begin() as conn:
        conn.execute(text("DROP INDEX idx_totp_seeds_username"))

    assert "idx_totp_seeds_username" not in {
        ix["name"] for ix in inspect(motor).get_indexes("totp_seeds")
    }

    ensure_schema_up_to_date(config=test_settings, db_engine=motor)

    assert "idx_totp_seeds_username" in {
        ix["name"] for ix in inspect(motor).get_indexes("totp_seeds")
    }
    # La tabla en si no se ha tocado: sigue existiendo y sigue siendo la unica que faltaba.
    assert "totp_seeds" in inspect(motor).get_table_names()


def test_con_auto_create_desactivado_no_crea_nada_y_lanza_runtimeerror(
    tmp_path: Path, test_settings: AppConfig
) -> None:
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor, tables=_tablas_sin_totp_seeds())

    settings_sin_auto_create = test_settings.model_copy(deep=True)
    settings_sin_auto_create.database.auto_create_missing_schema = False

    with pytest.raises(RuntimeError, match="auto_create_missing_schema"):
        ensure_schema_up_to_date(config=settings_sin_auto_create, db_engine=motor)

    # No se ha intentado ninguna sentencia DDL: la tabla sigue faltando.
    assert "totp_seeds" not in inspect(motor).get_table_names()


def test_propaga_como_runtimeerror_un_fallo_al_crear_el_esquema(
    tmp_path: Path,
    test_settings: AppConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Simula el caso "permission denied" de un usuario de aplicacion sin permisos DDL en MariaDB/
    PostgreSQL (ver docs/DATABASE.md): si el intento de crear lo que falta lanza un
    ``SQLAlchemyError``, ``ensure_schema_up_to_date`` debe relanzarlo como ``RuntimeError`` con
    un mensaje claro (mencionando el script SQL a aplicar), sin dejar el proceso a medias de
    forma silenciosa.
    """
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor, tables=_tablas_sin_totp_seeds())

    def _create_all_falla_por_permisos(*args, **kwargs):
        raise SQLAlchemyError("permission denied for schema public (simulado)")

    monkeypatch.setattr(Base.metadata, "create_all", _create_all_falla_por_permisos)

    with pytest.raises(RuntimeError, match="01_schema_sqlite.sql"):
        ensure_schema_up_to_date(config=test_settings, db_engine=motor)


def test_es_idempotente_ejecutarlo_dos_veces_seguidas(
    tmp_path: Path, test_settings: AppConfig
) -> None:
    """Una segunda ejecucion, con el esquema ya corregido por la primera, no debe fallar ni
    intentar recrear nada."""
    motor = _motor_temporal(tmp_path)
    Base.metadata.create_all(bind=motor, tables=_tablas_sin_totp_seeds())

    ensure_schema_up_to_date(config=test_settings, db_engine=motor)
    ensure_schema_up_to_date(config=test_settings, db_engine=motor)  # no debe lanzar nada

    assert "totp_seeds" in inspect(motor).get_table_names()
