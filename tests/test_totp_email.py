"""
Tests del endpoint ``POST /api/v1/auth/totp/seeds/{seed_id}/email`` (ver
``app.routers.totp.email_totp_seed``): envio por correo de los datos de una semilla TOTP ya
existente, a la direccion LDAP del usuario autenticado.

A diferencia del resto de ``tests/test_totp.py``, estos tests SI necesitan mockear
``LdapService.get_user`` (para resolver el email del destinatario) y
``EmailService.send_totp_seed_email`` (para no intentar ninguna conexion SMTP real).
"""

from __future__ import annotations

from fastapi.testclient import TestClient


def _login(client: TestClient) -> str:
    respuesta = client.post(
        "/api/v1/auth/login",
        json={"username": "jdoe", "password": "cualquier-valor"},
    )
    assert respuesta.status_code == 200
    return respuesta.json()["access_token"]


def _crear_semilla(client: TestClient, access_token: str, description: str, **kwargs) -> dict:
    respuesta = client.post(
        "/api/v1/auth/totp/seeds",
        json={"description": description, **kwargs},
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert respuesta.status_code == 201, respuesta.text
    return respuesta.json()


def _mockear_get_user_con_email(mock_ldap_service, email: str | None) -> None:
    from app.services.ldap_service import LdapUser

    def _get_user_falso(self, username: str) -> LdapUser:
        return LdapUser(
            dn="uid=jdoe,ou=users,dc=test,dc=local",
            username=username,
            display_name="Jane Doe",
            email=email,
            member_of=[],
        )

    mock_ldap_service.setattr("app.services.ldap_service.LdapService.get_user", _get_user_falso)


def _mockear_envio_correo_capturando_argumentos(monkeypatch) -> dict:
    """Sustituye ``EmailService.send_totp_seed_email`` por una funcion que solo captura sus
    argumentos (nunca abre una conexion SMTP real) y devuelve el dict donde se guardan."""
    capturado: dict = {}

    def _send_falso(self, to_address, description, algorithm, digits, period_seconds, secret_base32, qr_png):
        capturado["to_address"] = to_address
        capturado["description"] = description
        capturado["algorithm"] = algorithm
        capturado["digits"] = digits
        capturado["period_seconds"] = period_seconds
        capturado["secret_base32"] = secret_base32
        capturado["qr_png"] = qr_png

    monkeypatch.setattr(
        "app.services.email_service.EmailService.send_totp_seed_email", _send_falso
    )
    return capturado


def test_email_totp_seed_con_uri_correcta_y_email_registrado_devuelve_200(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service, monkeypatch
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla a enviar por correo")
    _mockear_get_user_con_email(mock_ldap_service, "jdoe@test.local")
    capturado = _mockear_envio_correo_capturando_argumentos(monkeypatch)

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/email",
        json={"otpauth_uri": seed_creada["otpauth_uri"]},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200, respuesta.text
    assert "correo" in respuesta.json()["message"].lower()

    assert capturado["to_address"] == "jdoe@test.local"
    assert capturado["description"] == "Semilla a enviar por correo"
    assert capturado["algorithm"] == "SHA1"
    assert capturado["digits"] == 6
    assert capturado["period_seconds"] == 30
    assert capturado["secret_base32"] == seed_creada["secret_base32"]
    assert capturado["qr_png"].startswith(b"\x89PNG\r\n\x1a\n")


def test_email_totp_seed_sin_autenticacion_devuelve_401(client: TestClient) -> None:
    respuesta = client.post(
        "/api/v1/auth/totp/seeds/1/email", json={"otpauth_uri": "otpauth://totp/x?secret=AAAA"}
    )
    assert respuesta.status_code == 401


def test_email_totp_seed_inexistente_devuelve_404(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/seeds/999999/email",
        json={"otpauth_uri": "otpauth://totp/x?secret=AAAA"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 404


def test_email_totp_seed_de_otro_usuario_devuelve_404_proteccion_idor(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service, db_session
) -> None:
    """Una semilla que existe pero pertenece a OTRO usuario debe tratarse como inexistente."""
    from app.config import get_settings
    from app.services.totp_service import TotpService

    otro_usuario_service = TotpService(db_session, get_settings())
    record, _secret, otpauth_uri = otro_usuario_service.create_seed(
        "otro_usuario_totalmente_distinto", "Semilla ajena"
    )

    access_token = _login(client)
    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{record.id}/email",
        json={"otpauth_uri": otpauth_uri},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 404


def test_email_totp_seed_con_uri_mal_formada_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla con URI mal formada")

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/email",
        json={"otpauth_uri": "esto no es una uri otpauth valida"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422


def test_email_totp_seed_con_secreto_de_otra_semilla_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    _seed_1 = _crear_semilla(client, access_token, "Semilla 1")
    seed_2 = _crear_semilla(client, access_token, "Semilla 2")

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_2['id']}/email",
        json={"otpauth_uri": _seed_1["otpauth_uri"]},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422


def test_email_totp_seed_sin_email_registrado_en_ldap_devuelve_409(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla sin email de destino")
    _mockear_get_user_con_email(mock_ldap_service, None)

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/email",
        json={"otpauth_uri": seed_creada["otpauth_uri"]},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 409


def test_email_totp_seed_con_ldap_no_disponible_devuelve_503(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    from app.services.ldap_service import LdapConnectionError

    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla con LDAP caido")

    def _get_user_falla(self, username: str):
        raise LdapConnectionError("Servidor LDAP no disponible (simulado)")

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user", _get_user_falla
    )

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/email",
        json={"otpauth_uri": seed_creada["otpauth_uri"]},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 503


def test_email_totp_seed_con_smtp_no_disponible_devuelve_503(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service, monkeypatch
) -> None:
    from app.services.email_service import EmailServiceError

    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla con SMTP caido")
    _mockear_get_user_con_email(mock_ldap_service, "jdoe@test.local")

    def _send_falla(self, *args, **kwargs):
        raise EmailServiceError("Servidor SMTP no disponible (simulado)")

    monkeypatch.setattr(
        "app.services.email_service.EmailService.send_totp_seed_email", _send_falla
    )

    respuesta = client.post(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/email",
        json={"otpauth_uri": seed_creada["otpauth_uri"]},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 503


def test_create_totp_seed_con_salto_de_linea_en_descripcion_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    """
    Defensa en profundidad relacionada con este endpoint: una descripcion con salto de linea se
    rechaza ya al CREAR la semilla (antes de que pueda llegar a usarse como asunto de un
    correo), ver ``app.schemas.totp.CreateTotpSeedRequest``.
    """
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/seeds",
        json={"description": "Foo\r\nBcc: atacante@evil.com"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422
