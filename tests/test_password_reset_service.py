"""
Tests unitarios de ``app.services.password_reset_service.PasswordResetService``, sin pasar por
el ``TestClient`` de FastAPI (a diferencia de ``tests/test_password_reset.py``, que testea a
nivel de router/HTTP).
"""

import pytest

from app.config import AppConfig
from app.services.password_reset_service import (
    PasswordResetService,
    PasswordResetTokenInvalidError,
)


def test_create_token_y_validar_y_consumir_devuelve_el_username(
    db_session, test_settings: AppConfig
) -> None:
    """Un token recien creado debe validarse correctamente y devolver el username asociado."""
    service = PasswordResetService(db_session, test_settings)
    token = service.create_token("jdoe", requested_ip="127.0.0.1")

    username = service.validate_and_consume_token(token)

    assert username == "jdoe"


def test_validar_token_ya_usado_lanza_error(db_session, test_settings: AppConfig) -> None:
    """Un token que ya se ha consumido no puede volver a validarse (uso unico)."""
    service = PasswordResetService(db_session, test_settings)
    token = service.create_token("jdoe", requested_ip=None)

    service.validate_and_consume_token(token)  # primer uso: correcto

    with pytest.raises(PasswordResetTokenInvalidError):
        service.validate_and_consume_token(token)  # segundo uso: debe fallar


def test_validar_token_inexistente_lanza_error(db_session, test_settings: AppConfig) -> None:
    """Un token que nunca se ha generado (o inventado) debe rechazarse."""
    service = PasswordResetService(db_session, test_settings)

    with pytest.raises(PasswordResetTokenInvalidError):
        service.validate_and_consume_token("token-que-no-existe-en-absoluto")


def test_validar_token_caducado_lanza_error(db_session, test_settings: AppConfig) -> None:
    """
    Un token cuyo 'expires_at' ya ha pasado debe rechazarse, aunque no se haya usado todavia.

    Se fuerza la caducidad reduciendo 'token_ttl_minutes' a un valor negativo antes de crear el
    token (mas simple y determinista que dormir el test un tiempo real).
    """
    test_settings.security.password_reset.token_ttl_minutes = -1
    service = PasswordResetService(db_session, test_settings)
    token = service.create_token("jdoe", requested_ip=None)

    with pytest.raises(PasswordResetTokenInvalidError):
        service.validate_and_consume_token(token)


def test_count_recent_tokens_for_username_cuenta_los_generados_en_la_ventana(
    db_session, test_settings: AppConfig
) -> None:
    """
    El contador de tokens recientes debe reflejar cuantos se han generado para ese usuario.

    Se usa un username EXCLUSIVO de este test (no "jdoe", que reutilizan otros tests de este
    fichero y de tests/test_password_reset.py) porque la base de datos de pruebas no se resetea
    entre tests (ver la fixture de sesion completa "_crear_esquema_de_base_de_datos" en
    conftest.py): una asercion de conteo ABSOLUTO sobre un username compartido seria fragil,
    dependiente de que otros tokens de otros tests no se hubieran creado ya para ese mismo
    usuario dentro de la misma ventana.
    """
    service = PasswordResetService(db_session, test_settings)
    username = "usuario_exclusivo_test_conteo"

    assert service.count_recent_tokens_for_username(username) == 0

    service.create_token(username, requested_ip=None)
    service.create_token(username, requested_ip=None)

    assert service.count_recent_tokens_for_username(username) == 2
    # Un usuario distinto no debe verse afectado.
    assert service.count_recent_tokens_for_username("otro_usuario_sin_tokens") == 0
