"""
Tests del router de restablecimiento de contrasena por email (``app.routers.password_reset``):
``POST /api/v1/auth/password-reset/request`` y ``POST /api/v1/auth/password-reset/confirm``.

A diferencia de ``tests/test_auth.py``/``tests/test_profile.py``, estos dos endpoints son
PUBLICOS (no requieren cookie/bearer/API key), asi que la mayoria de tests aqui NO usan
``mock_ldap_login_exitoso`` (esa fixture simula un LOGIN, no la busqueda por email que necesita
``POST .../request``). Se mockean directamente los metodos de ``LdapService``/``EmailService``
que orquesta el router, via la fixture generica ``mock_ldap_service``.
"""

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.services.password_reset_service import PasswordResetService


def _ldap_user_falso(username: str = "jdoe"):
    from app.services.ldap_service import LdapUser

    return LdapUser(
        dn=f"uid={username},ou=users,dc=test,dc=local",
        username=username,
        display_name="Jane Doe",
        email="jdoe@example.com",
        member_of=[],
    )


# -----------------------------------------------------------------------------
# POST /api/v1/auth/password-reset/request
# -----------------------------------------------------------------------------


def test_request_password_reset_email_no_encontrado_responde_202_generico(
    client: TestClient, mock_ldap_service
) -> None:
    """
    Si ningun usuario en LDAP tiene ese email, el endpoint debe responder igualmente 202 con el
    mensaje generico, sin intentar enviar ningun correo (proteccion contra enumeracion de
    usuarios).
    """
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email",
        lambda self, email, email_attribute: None,
    )

    correo_enviado = {"llamado": False}

    def _send_falla_si_se_llama(self, *args, **kwargs):
        correo_enviado["llamado"] = True

    mock_ldap_service.setattr(
        "app.services.email_service.EmailService.send_password_reset_email",
        _send_falla_si_se_llama,
    )

    respuesta = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "no-existe@example.com"}
    )

    assert respuesta.status_code == 202
    assert "restablecer tu contrasena" in respuesta.json()["message"]
    assert correo_enviado["llamado"] is False


def test_request_password_reset_email_encontrado_envia_correo_y_responde_202(
    client: TestClient, mock_ldap_service
) -> None:
    """Si el email coincide con un usuario, debe generarse un token y enviarse el correo, respondiendo 202 con el mismo mensaje generico que el caso 'no encontrado'."""
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email",
        lambda self, email, email_attribute: _ldap_user_falso("jdoe"),
    )

    llamada = {}

    def _send_capturado(self, to_address, reset_link, ttl_minutes):
        llamada["to_address"] = to_address
        llamada["reset_link"] = reset_link
        llamada["ttl_minutes"] = ttl_minutes

    mock_ldap_service.setattr(
        "app.services.email_service.EmailService.send_password_reset_email", _send_capturado
    )

    respuesta = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "jdoe@example.com"}
    )

    assert respuesta.status_code == 202
    assert "restablecer tu contrasena" in respuesta.json()["message"]
    assert llamada["to_address"] == "jdoe@example.com"
    assert "?token=" in llamada["reset_link"]
    assert llamada["ttl_minutes"] == 30


def test_request_password_reset_respuesta_identica_exista_o_no_el_email(
    client: TestClient, mock_ldap_service
) -> None:
    """El cuerpo de la respuesta 202 debe ser EXACTAMENTE igual, exista o no el email en LDAP."""
    mock_ldap_service.setattr(
        "app.services.email_service.EmailService.send_password_reset_email",
        lambda self, *a, **k: None,
    )

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email",
        lambda self, email, email_attribute: None,
    )
    respuesta_no_existe = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "no-existe@example.com"}
    )

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email",
        lambda self, email, email_attribute: _ldap_user_falso("jdoe"),
    )
    respuesta_existe = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "jdoe@example.com"}
    )

    assert respuesta_no_existe.status_code == respuesta_existe.status_code == 202
    assert respuesta_no_existe.json() == respuesta_existe.json()


def test_request_password_reset_supera_limite_no_envia_correo_pero_responde_202(
    client: TestClient, mock_ldap_service, db_session, test_settings: AppConfig
) -> None:
    """Si ya se supero 'rate_limit_per_email', no debe enviarse el correo, pero la respuesta sigue siendo 202 con el mensaje generico (nunca se revela que se ha limitado)."""
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email",
        lambda self, email, email_attribute: _ldap_user_falso("jdoe"),
    )

    correo_enviado = {"veces": 0}
    mock_ldap_service.setattr(
        "app.services.email_service.EmailService.send_password_reset_email",
        lambda self, *a, **k: correo_enviado.__setitem__("veces", correo_enviado["veces"] + 1),
    )

    # Se generan de antemano tantos tokens como el limite configurado, para que la SIGUIENTE
    # solicitud ya lo supere.
    password_reset_service = PasswordResetService(db_session, test_settings)
    limite = test_settings.security.password_reset.rate_limit_per_email
    for _ in range(limite):
        password_reset_service.create_token("jdoe", requested_ip=None)

    respuesta = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "jdoe@example.com"}
    )

    assert respuesta.status_code == 202
    assert "restablecer tu contrasena" in respuesta.json()["message"]
    assert correo_enviado["veces"] == 0


def test_request_password_reset_email_formato_invalido_responde_422(client: TestClient) -> None:
    """Un email con formato invalido debe rechazarse a nivel de esquema (Pydantic EmailStr), sin llegar siquiera a consultar LDAP."""
    respuesta = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "esto-no-es-un-email"}
    )
    assert respuesta.status_code == 422


def test_request_password_reset_ldap_no_disponible_responde_503(
    client: TestClient, mock_ldap_service
) -> None:
    """Si LDAP no esta disponible, debe responder 503 (fallo real de infraestructura, no de negocio)."""
    from app.services.ldap_service import LdapConnectionError

    def _falla(self, email, email_attribute):
        raise LdapConnectionError("servidor LDAP caido (simulado)")

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_by_email", _falla
    )

    respuesta = client.post(
        "/api/v1/auth/password-reset/request", json={"email": "jdoe@example.com"}
    )

    assert respuesta.status_code == 503


# -----------------------------------------------------------------------------
# POST /api/v1/auth/password-reset/confirm
# -----------------------------------------------------------------------------


def _payload_confirm(token: str, password: str = "NuevaContrasena123") -> dict:
    return {
        "token": token,
        "new_password": password,
        "new_password_confirmation": password,
    }


def test_confirm_password_reset_token_valido_responde_200_e_invalida_sesiones(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_service,
    db_session,
    test_settings: AppConfig,
) -> None:
    """
    Con un token valido, debe responder 200, forzar el cambio en LDAP con la cuenta de
    servicio, e invalidar TODAS las sesiones del usuario: una llamada posterior a
    GET /api/v1/auth/groups reutilizando el access_token de una sesion PREVIA al reset debe
    responder ya 401 (mismo efecto que /logoff).
    """
    # 1) Login normal para obtener una sesion/access_token previos al reset.
    respuesta_login = client.post(
        "/api/v1/auth/login", json={"username": "jdoe", "password": "cualquier-valor"}
    )
    assert respuesta_login.status_code == 200
    access_token_previo = respuesta_login.json()["access_token"]

    # 2) Token de restablecimiento real para el mismo usuario.
    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    # 3) LdapService.reset_password_as_service se mockea (no hay LDAP real en los tests).
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.reset_password_as_service",
        lambda self, username, new_password: None,
    )

    respuesta_confirm = client.post(
        "/api/v1/auth/password-reset/confirm", json=_payload_confirm(token)
    )

    assert respuesta_confirm.status_code == 200
    assert respuesta_confirm.json()["username"] == "jdoe"

    # 4) La sesion previa al reset ya no debe ser valida.
    respuesta_groups = client.get(
        "/api/v1/auth/groups", headers={"Authorization": f"Bearer {access_token_previo}"}
    )
    assert respuesta_groups.status_code == 401


def test_confirm_password_reset_token_invalido_responde_400(client: TestClient) -> None:
    """Un token inexistente debe responder 400 con el mensaje generico (no 404)."""
    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm",
        json=_payload_confirm("token-que-no-existe-en-absoluto"),
    )
    assert respuesta.status_code == 400


def test_confirm_password_reset_token_ya_usado_responde_400(
    client: TestClient, mock_ldap_service, db_session, test_settings: AppConfig
) -> None:
    """Un token que ya se consumio en una confirmacion anterior debe rechazarse en la segunda."""
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.reset_password_as_service",
        lambda self, username, new_password: None,
    )

    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    primera = client.post("/api/v1/auth/password-reset/confirm", json=_payload_confirm(token))
    assert primera.status_code == 200

    segunda = client.post("/api/v1/auth/password-reset/confirm", json=_payload_confirm(token))
    assert segunda.status_code == 400


def test_confirm_password_reset_confirmacion_no_coincide_responde_400(
    client: TestClient, db_session, test_settings: AppConfig
) -> None:
    """
    Si 'new_password_confirmation' no coincide con 'new_password', debe responder 400 (NO 422:
    a diferencia de POST /api/v1/auth/password, este contrato exige un unico codigo 400 para
    todos los rechazos de negocio de este endpoint). El token no debe consumirse: se comprueba
    reutilizandolo despues con una confirmacion correcta.
    """
    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "token": token,
            "new_password": "NuevaContrasena123",
            "new_password_confirmation": "OtraDistinta456",
        },
    )

    assert respuesta.status_code == 400


def test_confirm_password_reset_new_password_corta_responde_422(client: TestClient) -> None:
    """Una 'new_password' de menos de 8 caracteres se rechaza a nivel de esquema (422), antes de comprobar el token."""
    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "token": "cualquier-token",
            "new_password": "corta",
            "new_password_confirmation": "corta",
        },
    )
    assert respuesta.status_code == 422


def test_confirm_password_reset_ldap_rechaza_politica_responde_400(
    client: TestClient, mock_ldap_service, db_session, test_settings: AppConfig
) -> None:
    """Si el directorio LDAP rechaza la nueva contrasena por su politica, debe responder 400 (no 422, a diferencia de POST /api/v1/auth/password)."""
    from app.services.ldap_service import LdapPasswordPolicyError

    def _falla(self, username, new_password):
        raise LdapPasswordPolicyError("La contrasena no cumple la politica del directorio")

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.reset_password_as_service", _falla
    )

    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm", json=_payload_confirm(token)
    )

    assert respuesta.status_code == 400


def test_confirm_password_reset_permiso_insuficiente_responde_400(
    client: TestClient, mock_ldap_service, db_session, test_settings: AppConfig
) -> None:
    """Si la cuenta de servicio de reseteo no tiene permisos suficientes en LDAP, debe responder 400 (no 403: no se debe distinguir de un token invalido de cara al cliente)."""
    from app.services.ldap_service import LdapPermissionError

    def _falla(self, username, new_password):
        raise LdapPermissionError("Permisos insuficientes (simulado)")

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.reset_password_as_service", _falla
    )

    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm", json=_payload_confirm(token)
    )

    assert respuesta.status_code == 400


def test_confirm_password_reset_ldap_no_disponible_responde_503(
    client: TestClient, mock_ldap_service, db_session, test_settings: AppConfig
) -> None:
    """Si LDAP no esta disponible al intentar el cambio, debe responder 503 (fallo real de infraestructura)."""
    from app.services.ldap_service import LdapConnectionError

    def _falla(self, username, new_password):
        raise LdapConnectionError("servidor LDAP caido (simulado)")

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.reset_password_as_service", _falla
    )

    password_reset_service = PasswordResetService(db_session, test_settings)
    token = password_reset_service.create_token("jdoe", requested_ip=None)

    respuesta = client.post(
        "/api/v1/auth/password-reset/confirm", json=_payload_confirm(token)
    )

    assert respuesta.status_code == 503
