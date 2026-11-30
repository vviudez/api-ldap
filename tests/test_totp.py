"""
Tests del router de semillas TOTP (``app.routers.totp``): generar semillas
(``POST /api/v1/auth/totp/seeds``), listarlas (``GET /api/v1/auth/totp/seeds``), revocarlas
(``DELETE /api/v1/auth/totp/seeds/{seed_id}``) y verificar un codigo contra todas las semillas
activas del usuario autenticado (``POST /api/v1/auth/totp/verify``).

Al no tocar LDAP en absoluto (a diferencia de ``app.routers.profile``), solo se necesita
``mock_ldap_login_exitoso`` para obtener una sesion autenticada del usuario de pruebas 'jdoe';
no hace falta ``mock_ldap_profile_self_service``.
"""

from __future__ import annotations

import base64

from fastapi.testclient import TestClient

from app.services.security import generate_totp


def _login(client: TestClient) -> str:
    """Inicia sesion con el usuario de pruebas 'jdoe' y devuelve su 'access_token'."""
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


def _codigo_valido_para(seed_creada: dict) -> str:
    """Genera el codigo TOTP vigente a partir de la semilla en claro devuelta por la creacion."""
    secret_base32 = seed_creada["secret_base32"]
    relleno = "=" * (-len(secret_base32) % 8)
    secret = base64.b32decode(secret_base32 + relleno)
    return generate_totp(
        secret, algorithm=seed_creada["algorithm"], digits=seed_creada["digits"]
    )


def test_create_totp_seed_devuelve_201_con_la_semilla_en_claro(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/seeds",
        json={"description": "Google Authenticator - movil personal"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 201
    cuerpo = respuesta.json()
    assert cuerpo["description"] == "Google Authenticator - movil personal"
    assert cuerpo["algorithm"] == "SHA1"
    assert cuerpo["digits"] == 6
    assert cuerpo["period_seconds"] == 30
    assert cuerpo["secret_base32"]
    assert cuerpo["otpauth_uri"].startswith("otpauth://totp/")
    assert cuerpo["secret_base32"] in cuerpo["otpauth_uri"]


def test_create_totp_seed_sin_autenticacion_devuelve_401(client: TestClient) -> None:
    respuesta = client.post(
        "/api/v1/auth/totp/seeds", json={"description": "Sin autenticar"}
    )
    assert respuesta.status_code == 401


def test_create_totp_seed_con_algoritmo_sha256_se_respeta(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    cuerpo = _crear_semilla(client, access_token, "Semilla SHA256", algorithm="SHA256")

    assert cuerpo["algorithm"] == "SHA256"


def test_create_totp_seed_con_algoritmo_no_soportado_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/seeds",
        json={"description": "Algoritmo invalido", "algorithm": "MD5"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422


def test_create_totp_seed_sin_descripcion_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/seeds",
        json={},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422


def test_list_totp_seeds_no_incluye_la_semilla_y_solo_devuelve_las_del_usuario_autenticado(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    _crear_semilla(client, access_token, "Primera semilla del listado")

    respuesta = client.get(
        "/api/v1/auth/totp/seeds", headers={"Authorization": f"Bearer {access_token}"}
    )

    assert respuesta.status_code == 200
    seeds = respuesta.json()
    assert len(seeds) >= 1
    descripciones = {s["description"] for s in seeds}
    assert "Primera semilla del listado" in descripciones
    for seed in seeds:
        assert "secret_base32" not in seed
        assert "secret_encrypted" not in seed
        assert "otpauth_uri" not in seed


def test_list_totp_seeds_sin_autenticacion_devuelve_401(client: TestClient) -> None:
    assert client.get("/api/v1/auth/totp/seeds").status_code == 401


def test_revoke_totp_seed_propia_devuelve_200_y_queda_revocada(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla a revocar via API")

    respuesta = client.delete(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    assert respuesta.json()["revoked"] is True

    listado = client.get(
        "/api/v1/auth/totp/seeds", headers={"Authorization": f"Bearer {access_token}"}
    ).json()
    seed_en_listado = next(s for s in listado if s["id"] == seed_creada["id"])
    assert seed_en_listado["revoked"] is True


def test_revoke_totp_seed_inexistente_devuelve_404(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.delete(
        "/api/v1/auth/totp/seeds/999999",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 404


def test_delete_totp_seed_permanently_borra_la_fila_y_desaparece_del_listado(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla a eliminar definitivamente")

    respuesta = client.delete(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/permanent",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["deleted"] is True
    assert cuerpo["id"] == seed_creada["id"]

    listado = client.get(
        "/api/v1/auth/totp/seeds", headers={"Authorization": f"Bearer {access_token}"}
    ).json()
    # A diferencia de la revocacion (DELETE /seeds/{id}), la fila ya no aparece ni siquiera
    # en el historico.
    assert all(s["id"] != seed_creada["id"] for s in listado)


def test_delete_totp_seed_permanently_funciona_sobre_una_semilla_ya_revocada(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla revocada y luego eliminada")

    client.delete(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    respuesta = client.delete(
        f"/api/v1/auth/totp/seeds/{seed_creada['id']}/permanent",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    assert respuesta.json()["deleted"] is True


def test_delete_totp_seed_permanently_inexistente_devuelve_404(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.delete(
        "/api/v1/auth/totp/seeds/999999/permanent",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 404


def test_delete_totp_seed_permanently_sin_autenticacion_devuelve_401(client: TestClient) -> None:
    respuesta = client.delete("/api/v1/auth/totp/seeds/1/permanent")
    assert respuesta.status_code == 401


def test_verify_totp_token_con_codigo_valido_devuelve_valid_true_y_la_semilla_que_acepto(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla para verificar")
    codigo = _codigo_valido_para(seed_creada)

    respuesta = client.post(
        "/api/v1/auth/totp/verify",
        json={"token": codigo},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["valid"] is True
    assert cuerpo["seed_id"] == seed_creada["id"]
    assert cuerpo["description"] == "Semilla para verificar"


def test_verify_totp_token_con_codigo_incorrecto_devuelve_valid_false(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    _crear_semilla(client, access_token, "Semilla para verificar (codigo incorrecto)")

    respuesta = client.post(
        "/api/v1/auth/totp/verify",
        json={"token": "000000"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["valid"] is False
    assert cuerpo["seed_id"] is None


def test_verify_totp_token_no_acepta_el_mismo_codigo_dos_veces(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)
    seed_creada = _crear_semilla(client, access_token, "Semilla anti-reuso via API")
    codigo = _codigo_valido_para(seed_creada)

    primera = client.post(
        "/api/v1/auth/totp/verify",
        json={"token": codigo},
        headers={"Authorization": f"Bearer {access_token}"},
    )
    segunda = client.post(
        "/api/v1/auth/totp/verify",
        json={"token": codigo},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert primera.json()["valid"] is True
    assert segunda.json()["valid"] is False


def test_verify_totp_token_con_formato_invalido_devuelve_422(
    client: TestClient, mock_ldap_login_exitoso, mock_ldap_service
) -> None:
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/totp/verify",
        json={"token": "12ab56"},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 422


def test_verify_totp_token_sin_autenticacion_devuelve_401(client: TestClient) -> None:
    respuesta = client.post("/api/v1/auth/totp/verify", json={"token": "123456"})
    assert respuesta.status_code == 401
