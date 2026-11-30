"""
Tests unitarios de ``app.services.apikey_service.ApiKeyService``, en particular del
comportamiento "best effort" de ``validate_api_key()`` ante un fallo TRANSITORIO de base de
datos al actualizar ``last_used_at`` (misma clase de problema, y mismo fix, que
``SessionService.validate_session()``; ver ``tests/test_session_service.py`` y el comentario en
el propio metodo para el analisis completo).
"""

from unittest.mock import patch

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.services.apikey_service import ApiKeyService


def _operational_error_simulado() -> OperationalError:
    """Construye un ``OperationalError`` de SQLAlchemy valido para usar como ``side_effect``."""
    return OperationalError("UPDATE api_keys ...", {}, BaseException("conflicto simulado"))


def test_validate_api_key_devuelve_el_registro_aunque_falle_la_actualizacion_de_last_used_at(
    db_session: Session, test_settings: AppConfig
) -> None:
    """
    Si el commit que actualiza ``last_used_at`` falla con un ``OperationalError`` transitorio,
    ``validate_api_key()`` debe descartar la transaccion fallida (rollback) y devolver
    igualmente el registro (sigue siendo una clave valida), en lugar de propagar la excepcion.
    """
    service = ApiKeyService(db_session, test_settings)
    _record, full_key = service.create_api_key("jdoe")

    with patch.object(db_session, "commit", side_effect=_operational_error_simulado()):
        resultado = service.validate_api_key(full_key)

    assert resultado is not None
    assert resultado.username == "jdoe"


def test_validate_api_key_normal_sigue_funcionando_sin_conflicto(
    db_session: Session, test_settings: AppConfig
) -> None:
    """Caso base (sin ningun fallo de base de datos): ``validate_api_key()`` sigue devolviendo el registro y actualizando ``last_used_at`` con normalidad."""
    service = ApiKeyService(db_session, test_settings)
    _record, full_key = service.create_api_key("jdoe")

    resultado = service.validate_api_key(full_key)

    assert resultado is not None
    assert resultado.username == "jdoe"
    assert resultado.last_used_at is not None
