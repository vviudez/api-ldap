"""
Tests del router de autoservicio de perfil (``app.routers.profile``): modificar atributos
propios en LDAP (``PATCH /api/v1/auth/me``), la foto de perfil
(``POST``/``GET /api/v1/auth/me/photo``) y cambiar la propia contrasena LDAP
(``POST /api/v1/auth/password``).

Todos los tests que necesitan una sesion autenticada previa se apoyan en la fixture
``mock_ldap_login_exitoso`` (login LDAP simulado para el usuario 'jdoe', ver ``conftest.py``) y,
para no depender de un servidor LDAP real al ejecutar las operaciones de autoservicio
propiamente dichas, en ``mock_ldap_profile_self_service`` (tambien en ``conftest.py``), que
mockea ``LdapService.change_password``, ``LdapService.update_user_attributes`` y
``LdapService.update_user_photo`` para simular exito sin tocar LDAP.
"""

from fastapi.testclient import TestClient

# Contenido minimo con cabecera JPEG/JFIF reconocible (ver _JPEG_MAGIC_BYTES en
# app.routers.profile): no es un JPEG estructuralmente valido (el router solo comprueba la
# cabecera, no decodifica la imagen), pero basta para superar esa validacion en los tests.
_FOTO_JPEG_VALIDA = b"\xff\xd8\xff\xe0" + b"\x00" * 100


def _login(client: TestClient) -> str:
    """Inicia sesion con el usuario de pruebas 'jdoe' y devuelve su 'access_token'."""
    respuesta = client.post(
        "/api/v1/auth/login",
        json={"username": "jdoe", "password": "cualquier-valor"},
    )
    assert respuesta.status_code == 200
    return respuesta.json()["access_token"]


def test_get_profile_devuelve_atributos_editables_mas_uid_y_cn(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_service,
) -> None:
    """
    ``GET /api/v1/auth/me`` debe devolver, en ``attributes``, el valor actual de los atributos
    editables (los mismos que acepta ``PATCH /me``) MAS ``uid`` y ``cn`` (de solo lectura aqui),
    y no debe exigir ``current_password``: a diferencia de ``PATCH /me``/``POST /password``, es
    de solo lectura, le basta con la autenticacion HTTP habitual.

    Mockea ``LdapService.get_user`` (no lo hace ``mock_ldap_login_exitoso``, que solo cubre
    ``authenticate``/``get_user_groups``) reutilizando el monkeypatch subyacente
    (``mock_ldap_service``) para no depender de un servidor LDAP real.
    """
    from app.services.ldap_service import LdapUser

    def _get_user_falso(self, username: str) -> LdapUser:
        assert username == "jdoe"
        return LdapUser(
            dn="uid=jdoe,ou=users,dc=test,dc=local",
            username="jdoe",
            display_name="Jane Doe",
            email="jdoe@test.local",
            member_of=[],
            attributes={
                "uid": "jdoe",
                "cn": "Jane Doe",
                "displayName": "Jane",
                "mail": "jdoe@test.local",
                "telephoneNumber": None,
                "st": "Barcelona",
                "o": "Mi Empresa",
                "l": "Barcelona",
                "modifyTimestamp": "05/08/26 16:30:12",
            },
        )

    mock_ldap_service.setattr("app.services.ldap_service.LdapService.get_user", _get_user_falso)

    access_token = _login(client)

    respuesta = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["username"] == "jdoe"
    assert cuerpo["attributes"]["uid"] == "jdoe"
    assert cuerpo["attributes"]["cn"] == "Jane Doe"
    assert cuerpo["attributes"]["displayName"] == "Jane"
    assert cuerpo["attributes"]["mail"] == "jdoe@test.local"
    assert cuerpo["attributes"]["telephoneNumber"] is None
    assert cuerpo["attributes"]["st"] == "Barcelona"
    assert cuerpo["attributes"]["o"] == "Mi Empresa"
    assert cuerpo["attributes"]["l"] == "Barcelona"
    # "modifyTimestamp" ya llega formateado desde el mock (el formateo real lo hace
    # _format_ldap_timestamp dentro de LdapService, testeado por separado en
    # tests/test_ldap_service.py); aqui solo se comprueba que el router lo devuelve tal cual.
    assert cuerpo["attributes"]["modifyTimestamp"] == "05/08/26 16:30:12"


def test_get_profile_sin_autenticacion_responde_401(client: TestClient) -> None:
    """``GET /api/v1/auth/me`` sin cookie/bearer/API key debe responder 401, igual que el resto de endpoints protegidos que dependen de ``get_current_user``."""
    respuesta = client.get("/api/v1/auth/me")
    assert respuesta.status_code == 401


def test_update_profile_con_atributo_permitido_responde_200(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    ``PATCH /api/v1/auth/me`` con un atributo permitido (``mail``, incluido en la lista por
    defecto de ``ldap.self_service_editable_attributes``) y la contrasena actual correcta debe
    responder 200, devolviendo en ``updated_attributes`` los mismos atributos enviados en la
    peticion.
    """
    access_token = _login(client)

    respuesta = client.patch(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "cualquier-valor",
            "attributes": {"mail": "jdoe-nuevo@test.local"},
        },
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["username"] == "jdoe"
    assert cuerpo["updated_attributes"] == {"mail": "jdoe-nuevo@test.local"}


def test_update_profile_con_atributo_no_permitido_responde_400(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    ``PATCH /api/v1/auth/me`` debe rechazar con 400 cualquier intento de modificar un atributo
    no permitido para autoservicio. ``memberOf`` esta, ademas, en el conjunto de atributos
    SIEMPRE prohibidos (red de seguridad en el propio codigo), independientemente de lo que diga
    la configuracion.
    """
    access_token = _login(client)

    respuesta = client.patch(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "cualquier-valor",
            "attributes": {"memberOf": "cn=administradores,ou=groups,dc=test,dc=local"},
        },
    )

    assert respuesta.status_code == 400


def test_update_profile_con_modify_timestamp_responde_400(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    ``PATCH /api/v1/auth/me`` debe rechazar con 400 cualquier intento de modificar
    ``modifyTimestamp``: es un atributo OPERACIONAL de solo lectura, mantenido automaticamente
    por el propio servidor LDAP (ver docs/LDAP.md), incluido en el conjunto de atributos SIEMPRE
    prohibidos independientemente de la configuracion.
    """
    access_token = _login(client)

    respuesta = client.patch(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "cualquier-valor",
            "attributes": {"modifyTimestamp": "05/08/26 16:30:12"},
        },
    )

    assert respuesta.status_code == 400


def test_change_password_correcto_invalida_todas_las_sesiones(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    ``POST /api/v1/auth/password`` con la contrasena actual correcta y una confirmacion que
    coincide debe responder 200 e invalidar TODAS las sesiones del usuario: una llamada
    posterior a ``GET /api/v1/auth/groups`` reutilizando el MISMO 'access_token' de antes del
    cambio de contrasena debe responder ya 401, exactamente igual que ocurriria tras un
    ``/logoff``.
    """
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "cualquier-valor",
            "new_password": "NuevaContrasena123",
            "new_password_confirmation": "NuevaContrasena123",
        },
    )
    assert respuesta.status_code == 200
    assert respuesta.json()["username"] == "jdoe"

    respuesta_groups = client.get(
        "/api/v1/auth/groups",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert respuesta_groups.status_code == 401


def test_change_password_confirmacion_no_coincide_responde_422(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    Si ``new_password_confirmation`` no coincide exactamente con ``new_password``, la
    validacion del esquema (``model_validator`` de ``ChangePasswordRequest``) debe rechazar la
    peticion con 422, sin llegar siquiera a invocar ``LdapService.change_password``.
    """
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "cualquier-valor",
            "new_password": "NuevaContrasena123",
            "new_password_confirmation": "OtraDistinta456",
        },
    )

    assert respuesta.status_code == 422


def test_change_password_con_password_actual_incorrecta_responde_401(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    Si ``LdapService.change_password`` lanza ``LdapAuthenticationError`` (porque el propio
    directorio LDAP rechaza el bind con la contrasena actual proporcionada), el router debe
    traducirlo en un 401, no en un 403 ni en un 500.

    Sobrescribe el mock de exito aplicado por ``mock_ldap_profile_self_service`` con una funcion
    que simula ese fallo concreto, siguiendo el patron documentado en ``conftest.py``.
    """
    from app.services.ldap_service import LdapAuthenticationError

    def _change_password_falla(self, username: str, old_password: str, new_password: str) -> None:
        raise LdapAuthenticationError("Contrasena actual incorrecta")

    mock_ldap_profile_self_service.setattr(
        "app.services.ldap_service.LdapService.change_password",
        _change_password_falla,
    )

    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "current_password": "contrasena-incorrecta",
            "new_password": "NuevaContrasena123",
            "new_password_confirmation": "NuevaContrasena123",
        },
    )

    assert respuesta.status_code == 401


def test_update_profile_photo_valida_responde_200(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    ``POST /api/v1/auth/me/photo`` con un fichero con cabecera JPEG valida y la contrasena
    actual correcta debe responder 200, devolviendo en ``size_bytes`` el tamano del fichero
    recibido.
    """
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
        data={"current_password": "cualquier-valor"},
        files={"photo": ("foto.jpg", _FOTO_JPEG_VALIDA, "image/jpeg")},
    )

    assert respuesta.status_code == 200
    cuerpo = respuesta.json()
    assert cuerpo["username"] == "jdoe"
    assert cuerpo["size_bytes"] == len(_FOTO_JPEG_VALIDA)


def test_update_profile_photo_vacia_responde_400(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """Un fichero vacio debe rechazarse con 400 antes de llegar a invocar a LDAP."""
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
        data={"current_password": "cualquier-valor"},
        files={"photo": ("foto.jpg", b"", "image/jpeg")},
    )

    assert respuesta.status_code == 400


def test_update_profile_photo_sin_cabecera_jpeg_responde_400(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    Un fichero sin la cabecera JPEG/JFIF (``_JPEG_MAGIC_BYTES``) debe rechazarse con 400,
    independientemente del 'Content-Type' declarado por el cliente (aqui, deliberadamente,
    'image/jpeg' aunque el contenido no lo sea: la API no confia en ese valor).
    """
    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
        data={"current_password": "cualquier-valor"},
        files={"photo": ("foto.jpg", b"esto no es una imagen JPEG", "image/jpeg")},
    )

    assert respuesta.status_code == 400


def test_update_profile_photo_supera_tamano_maximo_responde_413(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    Un fichero que supere ``ldap.self_service_photo_max_size_kb`` (200 KB por defecto, no
    sobrescrito por la configuracion de pruebas) debe rechazarse con 413.
    """
    access_token = _login(client)
    contenido_demasiado_grande = b"\xff\xd8\xff\xe0" + b"\x00" * (201 * 1024)

    respuesta = client.post(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
        data={"current_password": "cualquier-valor"},
        files={"photo": ("foto.jpg", contenido_demasiado_grande, "image/jpeg")},
    )

    assert respuesta.status_code == 413


def test_update_profile_photo_con_password_actual_incorrecta_responde_401(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_profile_self_service,
) -> None:
    """
    Si ``LdapService.update_user_photo`` lanza ``LdapAuthenticationError`` (el propio directorio
    rechaza el bind con la contrasena actual proporcionada), el router debe traducirlo en un
    401, siguiendo el mismo patron que ``PATCH /me`` y ``POST /password``.
    """
    from app.services.ldap_service import LdapAuthenticationError

    def _update_user_photo_falla(self, username: str, old_password: str, photo: bytes) -> None:
        raise LdapAuthenticationError("Contrasena actual incorrecta")

    mock_ldap_profile_self_service.setattr(
        "app.services.ldap_service.LdapService.update_user_photo",
        _update_user_photo_falla,
    )

    access_token = _login(client)

    respuesta = client.post(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
        data={"current_password": "contrasena-incorrecta"},
        files={"photo": ("foto.jpg", _FOTO_JPEG_VALIDA, "image/jpeg")},
    )

    assert respuesta.status_code == 401


def test_update_profile_photo_sin_autenticacion_responde_401(client: TestClient) -> None:
    """``POST /api/v1/auth/me/photo`` sin cookie/bearer/API key debe responder 401."""
    respuesta = client.post(
        "/api/v1/auth/me/photo",
        data={"current_password": "cualquier-valor"},
        files={"photo": ("foto.jpg", _FOTO_JPEG_VALIDA, "image/jpeg")},
    )
    assert respuesta.status_code == 401


def test_get_profile_photo_devuelve_la_imagen(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_service,
) -> None:
    """
    ``GET /api/v1/auth/me/photo`` debe devolver el contenido binario tal cual (Content-Type
    'image/jpeg'), sin envolverlo en ningun JSON, cuando ``LdapService.get_user_photo`` (aqui
    mockeado) devuelve una foto.
    """

    def _get_user_photo_falso(self, username: str) -> bytes:
        assert username == "jdoe"
        return _FOTO_JPEG_VALIDA

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_photo", _get_user_photo_falso
    )

    access_token = _login(client)

    respuesta = client.get(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 200
    assert respuesta.headers["content-type"] == "image/jpeg"
    assert respuesta.content == _FOTO_JPEG_VALIDA


def test_get_profile_photo_sin_foto_configurada_responde_404(
    client: TestClient,
    mock_ldap_login_exitoso,
    mock_ldap_service,
) -> None:
    """
    Si ``LdapService.get_user_photo`` devuelve ``None`` (el usuario no tiene foto configurada
    en el directorio), el endpoint debe responder 404, no un 200 con cuerpo vacio.
    """

    def _get_user_photo_falso(self, username: str) -> None:
        return None

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_photo", _get_user_photo_falso
    )

    access_token = _login(client)

    respuesta = client.get(
        "/api/v1/auth/me/photo",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert respuesta.status_code == 404


def test_get_profile_photo_sin_autenticacion_responde_401(client: TestClient) -> None:
    """``GET /api/v1/auth/me/photo`` sin cookie/bearer/API key debe responder 401."""
    respuesta = client.get("/api/v1/auth/me/photo")
    assert respuesta.status_code == 401
