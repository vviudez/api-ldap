"""
Tests de las sesiones creadas con una API key (``POST /login`` con ``api_key``) y de la
revocacion de API keys en el restablecimiento de contrasena.

Escenarios de seguridad cubiertos:

- A1: una API key canjeada por una sesion en ``/login`` NO debe poder generar API keys nuevas
  (si pudiera, una clave filtrada bastaria para crear otras y conservar el acceso aunque se
  revocase la original), y esa sesion debe dejar de valer en cuanto la clave se revoca o caduca.
- A2: ``POST /password-reset/confirm`` (recuperacion de una cuenta posiblemente comprometida)
  debe revocar todas las API keys del usuario, y con ellas las sesiones creadas a partir de ellas.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.config import AppConfig
from app.core.time import utcnow
from app.db.models import ApiKey
from app.services.apikey_service import ApiKeyService
from app.services.password_reset_service import PasswordResetService
from app.services.session_service import SessionService

_BASE = "/api/v1/auth"


def _usuario_unico() -> str:
    """La BD de pruebas se comparte entre tests: cada test de servicio usa su propio usuario."""
    return f"u-{uuid.uuid4().hex[:12]}"


# -----------------------------------------------------------------------------
# SessionService / ApiKeyService
# -----------------------------------------------------------------------------


class TestOrigenDeLaSesion:
    def test_sesion_con_contrasena_no_tiene_api_key_de_origen(
        self, db_session, test_settings: AppConfig
    ) -> None:
        service = SessionService(db_session, test_settings)
        record, _token = service.create_session(_usuario_unico(), None, None)
        assert service.get_origin_api_key_id(record.id) is None

    def test_sesion_con_api_key_queda_enlazada_a_la_clave(
        self, db_session, test_settings: AppConfig
    ) -> None:
        usuario = _usuario_unico()
        clave, _ = ApiKeyService(db_session, test_settings).create_api_key(usuario, None, 1)
        service = SessionService(db_session, test_settings)
        record, token = service.create_session(usuario, None, None, api_key_id=clave.id)

        assert service.get_origin_api_key_id(record.id) == clave.id
        validada = service.validate_session_with_origin(token)
        assert validada is not None
        assert validada[0].id == record.id
        assert validada[1] == clave.id

    def test_validate_session_with_origin_de_sesion_con_contrasena(
        self, db_session, test_settings: AppConfig
    ) -> None:
        service = SessionService(db_session, test_settings)
        record, token = service.create_session(_usuario_unico(), None, None)
        validada = service.validate_session_with_origin(token)
        assert validada is not None
        assert validada[0].id == record.id
        assert validada[1] is None

    def test_sesion_con_api_key_deja_de_valer_al_revocar_la_clave(
        self, db_session, test_settings: AppConfig
    ) -> None:
        usuario = _usuario_unico()
        apikeys = ApiKeyService(db_session, test_settings)
        clave, _ = apikeys.create_api_key(usuario, None, 1)
        service = SessionService(db_session, test_settings)
        _record, token = service.create_session(usuario, None, None, api_key_id=clave.id)

        assert apikeys.revoke_api_key(clave.key_id, usuario) is True
        assert service.validate_session(token) is None

    def test_sesion_con_api_key_deja_de_valer_al_caducar_la_clave(
        self, db_session, test_settings: AppConfig
    ) -> None:
        usuario = _usuario_unico()
        clave, _ = ApiKeyService(db_session, test_settings).create_api_key(usuario, None, 1)
        service = SessionService(db_session, test_settings)
        _record, token = service.create_session(usuario, None, None, api_key_id=clave.id)

        clave.expires_at = utcnow() - timedelta(seconds=1)
        db_session.commit()
        assert service.validate_session(token) is None

    def test_revocar_una_clave_no_afecta_a_las_sesiones_de_contrasena(
        self, db_session, test_settings: AppConfig
    ) -> None:
        usuario = _usuario_unico()
        apikeys = ApiKeyService(db_session, test_settings)
        clave, _ = apikeys.create_api_key(usuario, None, 1)
        service = SessionService(db_session, test_settings)
        _record, token = service.create_session(usuario, None, None)

        apikeys.revoke_api_key(clave.key_id, usuario)
        assert service.validate_session(token) is not None


class TestRevocarTodasLasApiKeys:
    def test_revoca_solo_las_claves_activas_del_usuario(
        self, db_session, test_settings: AppConfig
    ) -> None:
        usuario, otro = _usuario_unico(), _usuario_unico()
        apikeys = ApiKeyService(db_session, test_settings)
        activa1, _ = apikeys.create_api_key(usuario, None, 1)
        activa2, _ = apikeys.create_api_key(usuario, None, 1)
        ya_revocada, _ = apikeys.create_api_key(usuario, None, 1)
        apikeys.revoke_api_key(ya_revocada.key_id, usuario)
        ajena, _ = apikeys.create_api_key(otro, None, 1)

        assert apikeys.revoke_all_user_api_keys(usuario) == 2

        db_session.expire_all()
        for clave in (activa1, activa2):
            assert db_session.get(ApiKey, clave.id).revoked is True
            assert db_session.get(ApiKey, clave.id).revoked_at is not None
        assert db_session.get(ApiKey, ajena.id).revoked is False

    def test_sin_claves_devuelve_cero(self, db_session, test_settings: AppConfig) -> None:
        assert ApiKeyService(db_session, test_settings).revoke_all_user_api_keys(
            _usuario_unico()
        ) == 0


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------


@pytest.fixture
def mock_ldap_get_user(mock_ldap_login_exitoso, mock_ldap_service: pytest.MonkeyPatch):
    """``POST /login`` con API key busca al usuario en LDAP con ``get_user``: se simula."""
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user",
        lambda self, username: mock_ldap_login_exitoso,
    )
    return mock_ldap_login_exitoso


def _login_con_password(client: TestClient) -> str:
    respuesta = client.post(f"{_BASE}/login", json={"username": "jdoe", "password": "x"})
    assert respuesta.status_code == 200
    return respuesta.json()["access_token"]


def _crear_api_key(client: TestClient, token_sesion: str) -> dict:
    respuesta = client.post(
        f"{_BASE}/apikeys",
        json={"description": "pruebas", "expiration_months": 1},
        headers={"Authorization": f"Bearer {token_sesion}"},
    )
    assert respuesta.status_code == 201, respuesta.text
    return respuesta.json()


def _login_con_api_key(client: TestClient, api_key: str) -> str:
    client.cookies.clear()
    respuesta = client.post(f"{_BASE}/login", json={"username": "jdoe", "api_key": api_key})
    assert respuesta.status_code == 200, respuesta.text
    return respuesta.json()["access_token"]


class TestApiKeyDirectaNoGeneraApiKeys:
    """La propia API key (sin pasar por /login) tampoco puede generar claves."""

    @pytest.mark.parametrize("cabecera", ["X-API-Key", "Authorization"])
    def test_responde_403(self, client: TestClient, mock_ldap_get_user, cabecera: str) -> None:
        clave = _crear_api_key(client, _login_con_password(client))
        client.cookies.clear()
        valor = clave["api_key"] if cabecera == "X-API-Key" else f"Bearer {clave['api_key']}"

        respuesta = client.post(
            f"{_BASE}/apikeys",
            json={"description": "encadenada", "expiration_months": 1},
            headers={cabecera: valor},
        )
        assert respuesta.status_code == 403


class TestSesionCreadaConApiKey:
    def test_una_sesion_de_contrasena_si_puede_generar_api_keys(
        self, client: TestClient, mock_ldap_get_user
    ) -> None:
        _crear_api_key(client, _login_con_password(client))

    def test_no_puede_generar_api_keys_con_bearer(
        self, client: TestClient, mock_ldap_get_user
    ) -> None:
        clave = _crear_api_key(client, _login_con_password(client))
        token = _login_con_api_key(client, clave["api_key"])
        client.cookies.clear()

        respuesta = client.post(
            f"{_BASE}/apikeys",
            json={"description": "encadenada", "expiration_months": 1},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert respuesta.status_code == 403

    def test_no_puede_generar_api_keys_con_la_cookie(
        self, client: TestClient, mock_ldap_get_user
    ) -> None:
        clave = _crear_api_key(client, _login_con_password(client))
        _login_con_api_key(client, clave["api_key"])  # deja la cookie de sesion en el cliente

        respuesta = client.post(
            f"{_BASE}/apikeys", json={"description": "encadenada", "expiration_months": 1}
        )
        assert respuesta.status_code == 403

    def test_puede_usar_el_resto_de_endpoints(
        self, client: TestClient, mock_ldap_get_user
    ) -> None:
        clave = _crear_api_key(client, _login_con_password(client))
        token = _login_con_api_key(client, clave["api_key"])
        client.cookies.clear()

        respuesta = client.get(f"{_BASE}/groups", headers={"Authorization": f"Bearer {token}"})
        assert respuesta.status_code == 200

    def test_deja_de_valer_al_revocar_la_clave(
        self, client: TestClient, mock_ldap_get_user
    ) -> None:
        token_password = _login_con_password(client)
        clave = _crear_api_key(client, token_password)
        token_api_key = _login_con_api_key(client, clave["api_key"])
        client.cookies.clear()

        respuesta = client.delete(
            f"{_BASE}/apikeys/{clave['key_id']}",
            headers={"Authorization": f"Bearer {token_password}"},
        )
        assert respuesta.status_code in (200, 204), respuesta.text

        respuesta = client.get(
            f"{_BASE}/groups", headers={"Authorization": f"Bearer {token_api_key}"}
        )
        assert respuesta.status_code == 401


class TestResetDePasswordRevocaApiKeys:
    def test_revoca_las_claves_y_las_sesiones_creadas_con_ellas(
        self,
        client: TestClient,
        mock_ldap_get_user,
        mock_ldap_service: pytest.MonkeyPatch,
        db_session,
        test_settings: AppConfig,
    ) -> None:
        clave = _crear_api_key(client, _login_con_password(client))
        token_api_key = _login_con_api_key(client, clave["api_key"])
        client.cookies.clear()

        mock_ldap_service.setattr(
            "app.services.ldap_service.LdapService.reset_password_as_service",
            lambda self, username, new_password: None,
        )
        token_reset = PasswordResetService(db_session, test_settings).create_token(
            "jdoe", requested_ip=None
        )
        respuesta = client.post(
            f"{_BASE}/password-reset/confirm",
            json={
                "token": token_reset,
                "new_password": "NuevaContrasena123",
                "new_password_confirmation": "NuevaContrasena123",
            },
        )
        assert respuesta.status_code == 200
        assert "API keys" in respuesta.json()["message"]

        # La API key ya no sirve, ni directamente ni para volver a iniciar sesion...
        assert (
            client.get(f"{_BASE}/groups", headers={"X-API-Key": clave["api_key"]}).status_code
            == 401
        )
        assert (
            client.post(
                f"{_BASE}/login", json={"username": "jdoe", "api_key": clave["api_key"]}
            ).status_code
            == 401
        )
        # ...y la sesion creada con ella tampoco.
        client.cookies.clear()
        assert (
            client.get(
                f"{_BASE}/groups", headers={"Authorization": f"Bearer {token_api_key}"}
            ).status_code
            == 401
        )
        # Ninguna clave de jdoe queda activa.
        db_session.expire_all()
        assert (
            db_session.query(ApiKey)
            .filter(ApiKey.username == "jdoe", ApiKey.revoked.is_(False))
            .count()
            == 0
        )
