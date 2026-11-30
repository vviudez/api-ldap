"""
Tests unitarios de ``app.services.session_service.SessionService``, en particular del
comportamiento "best effort" de ``validate_session()`` ante un fallo TRANSITORIO de base de
datos al actualizar ``last_activity_at``.

Contexto real que motiva este test (ver el comentario en el propio ``validate_session()``): bajo
carga concurrente contra MariaDB (por ejemplo un cluster Galera, o simplemente un deadlock/
timeout de bloqueo con InnoDB), multiples peticiones reutilizando el mismo token de sesion casi a
la vez pueden hacer que el `UPDATE ... last_activity_at` falle con un
``sqlalchemy.exc.OperationalError`` transitorio. Antes de este fix, esa excepcion se propagaba
sin capturar y acababa convirtiendose en un 500 para el cliente, aunque la sesion en si fuera
perfectamente valida. El fallo se simula aqui directamente (monkeypatch de ``commit()``), sin
necesitar un cluster MariaDB real.
"""

from unittest.mock import patch

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.services.session_service import SessionService


def _operational_error_simulado() -> OperationalError:
    """Construye un ``OperationalError`` de SQLAlchemy valido para usar como ``side_effect``."""
    return OperationalError("UPDATE user_sessions ...", {}, BaseException("conflicto simulado"))


def test_validate_session_devuelve_el_registro_aunque_falle_la_actualizacion_de_last_activity_at(
    db_session: Session, test_settings: AppConfig
) -> None:
    """
    Si el commit que actualiza ``last_activity_at`` falla con un ``OperationalError``
    transitorio, ``validate_session()`` debe descartar la transaccion fallida (rollback) y
    devolver igualmente el registro de sesion (sigue siendo una sesion valida), en lugar de
    propagar la excepcion.
    """
    service = SessionService(db_session, test_settings)
    _record, token = service.create_session(
        "jdoe", ip_address="127.0.0.1", user_agent="pytest"
    )

    with patch.object(db_session, "commit", side_effect=_operational_error_simulado()):
        resultado = service.validate_session(token)

    assert resultado is not None
    assert resultado.username == "jdoe"


def test_validate_session_normal_sigue_funcionando_sin_conflicto(
    db_session: Session, test_settings: AppConfig
) -> None:
    """Caso base (sin ningun fallo de base de datos): ``validate_session()`` sigue devolviendo el registro y actualizando ``last_activity_at`` con normalidad."""
    service = SessionService(db_session, test_settings)
    _record, token = service.create_session(
        "jdoe", ip_address="127.0.0.1", user_agent="pytest"
    )

    resultado = service.validate_session(token)

    assert resultado is not None
    assert resultado.username == "jdoe"
    assert resultado.last_activity_at is not None
