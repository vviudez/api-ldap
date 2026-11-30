"""
Tests basicos del modulo de autenticacion de la API.

Estos tests comprueban el comportamiento observable de la API a traves de peticiones HTTP reales
(mediante el ``TestClient`` de la fixture ``client``, definida en ``conftest.py``), cubriendo
unicamente escenarios que NO requieren un servidor LDAP real: el endpoint de salud, la validacion
de la peticion de login cuando faltan credenciales, y el rechazo (401) de los endpoints
protegidos cuando no se envia ninguna autenticacion. Los tests que necesiten simular un login
LDAP correcto deberian apoyarse en la fixture ``mock_ldap_service`` (ver ``conftest.py``).
"""

from fastapi.testclient import TestClient


def test_health_responde_200(client: TestClient) -> None:
    """
    El endpoint de salud (``GET /api/v1/health``) debe responder siempre 200, sin necesidad de
    autenticacion ni de que la IP de origen figure en ``api.allowed_ips``, ya que su proposito es
    servir como comprobacion de vida del servicio (*health check*) para balanceadores de carga u
    orquestadores de contenedores.
    """
    respuesta = client.get("/api/v1/health")
    assert respuesta.status_code == 200


def test_login_sin_password_ni_api_key_responde_error_de_peticion(
    client: TestClient,
) -> None:
    """
    ``POST /api/v1/auth/login`` exige que el cuerpo de la peticion incluya ``password`` o
    ``api_key`` (el esquema ``LoginRequest`` los modela como opcionales a nivel de tipos, pero la
    logica de negocio debe rechazar una peticion que no aporte ninguno de los dos). Se admite
    tanto un 422 (si la restriccion se valida a nivel de esquema Pydantic) como un 400 (si se
    detecta como un error de negocio ya dentro del router), ya que el contrato del proyecto no
    fija cual de los dos codigos debe usarse en este caso.
    """
    respuesta = client.post(
        "/api/v1/auth/login",
        json={"username": "jdoe"},
    )
    assert respuesta.status_code in (400, 422)


def test_groups_sin_autenticacion_responde_401(client: TestClient) -> None:
    """
    ``GET /api/v1/auth/groups`` es un endpoint protegido: debe rechazar con 401 cualquier
    peticion que no incluya ni una cookie de sesion valida ni una cabecera ``X-API-Key`` valida
    (ver ``app.dependencies.get_current_user``).
    """
    respuesta = client.get("/api/v1/auth/groups")
    assert respuesta.status_code == 401


def test_listado_de_apikeys_sin_autenticacion_responde_401(client: TestClient) -> None:
    """
    ``GET /api/v1/auth/apikeys`` tambien depende de ``app.dependencies.get_current_user``: sin
    autenticacion valida debe responder 401, igual que el resto de endpoints protegidos.
    """
    respuesta = client.get("/api/v1/auth/apikeys")
    assert respuesta.status_code == 401


def test_logoff_sin_autenticacion_responde_401(client: TestClient) -> None:
    """
    ``POST /api/v1/auth/logoff`` exige tambien autenticacion previa: sin una sesion o una API key
    validas debe responder 401 en lugar de intentar cerrar una sesion inexistente.
    """
    respuesta = client.post("/api/v1/auth/logoff")
    assert respuesta.status_code == 401


def test_login_devuelve_access_token_y_permite_autenticar_con_bearer(
    client: TestClient,
    mock_ldap_login_exitoso,
) -> None:
    """
    Comprueba el nuevo mecanismo de autenticacion Bearer, anadido para poder usar el boton
    "Authorize" de Swagger UI (o clientes API/programaticos) sin depender de que el cliente HTTP
    gestione cookies.

    Pasos:
    1. Se hace ``POST /api/v1/auth/login`` con credenciales validas (usuario + contrasena; el
       login LDAP subyacente esta mockeado por la fixture ``mock_ldap_login_exitoso``, que no
       contacta ningun servidor LDAP real) y se comprueba que la respuesta 200 incluye los nuevos
       campos ``access_token`` (no vacio) y ``token_type`` igual a ``"bearer"``.
    2. Se limpian las cookies que el propio ``TestClient`` ya habria almacenado tras ese login
       (la cookie de sesion que fija ``Set-Cookie``), para garantizar que la siguiente peticion
       se autentica EXCLUSIVAMENTE mediante la cabecera ``Authorization`` y no "de rebote" por la
       cookie todavia presente en el cliente.
    3. Se invoca ``GET /api/v1/auth/groups`` enviando la cabecera
       ``Authorization: Bearer <access_token>`` (en vez de la cookie) y se comprueba que responde
       200, confirmando que ``app.dependencies.get_current_user`` acepta correctamente el nuevo
       mecanismo Bearer usando el mismo token que ya se usaba para la cookie de sesion.
    """
    respuesta_login = client.post(
        "/api/v1/auth/login",
        json={"username": "jdoe", "password": "cualquier-valor"},
    )
    assert respuesta_login.status_code == 200

    cuerpo_login = respuesta_login.json()
    assert cuerpo_login["access_token"]
    assert cuerpo_login["token_type"] == "bearer"

    access_token = cuerpo_login["access_token"]

    # Se descarta la cookie de sesion que el TestClient ya conserva tras el login anterior, para
    # que la peticion siguiente no pueda autenticarse "por casualidad" via cookie.
    client.cookies.clear()

    respuesta_groups = client.get(
        "/api/v1/auth/groups",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert respuesta_groups.status_code == 200
    assert respuesta_groups.json()["username"] == "jdoe"
