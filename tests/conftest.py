"""
Fixtures y configuracion compartidas por toda la suite de tests.

Este modulo se encarga de:

1. Preparar, ANTES de importar cualquier modulo de la aplicacion, un entorno de
   configuracion minimo y autocontenido: un fichero de configuracion YAML temporal que apunta a
   una base de datos SQLite en un fichero temporal, junto con las variables de entorno que ese
   YAML necesita interpolar (``API_SECRET_KEY``, ``LDAP_BIND_PASSWORD``, ``DB_PASSWORD``). De
   esta forma, ``app.config.get_settings()`` carga siempre esta configuracion de pruebas y nunca
   el ``config/config.yaml`` real del proyecto, ni requiere un servidor LDAP real para arrancar.
2. Exponer fixtures reutilizables: la configuracion de pruebas ya cargada (``AppConfig``), una
   sesion de base de datos SQLAlchemy independiente, y un ``TestClient`` de FastAPI sobre
   ``app.main.app``.

Nota importante sobre el orden de importacion: algunos modulos de la aplicacion (en particular
``app.db.session``) invocan ``app.config.get_settings()`` en el momento de importarse el modulo,
no solo como dependencia de FastAPI dentro de una peticion. Por eso el fichero de configuracion
de pruebas y las variables de entorno deben existir ANTES de que se importe ``app.main`` (o
cualquier submodulo de ``app``) por primera vez. La preparacion del entorno se hace aqui, a
nivel de modulo de ``conftest.py`` (no dentro de una fixture), precisamente porque pytest importa
``conftest.py`` antes de recolectar y ejecutar ningun test, lo que garantiza el orden correcto.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest

# -----------------------------------------------------------------------------
# 1. Preparacion del entorno de pruebas (se ejecuta al importar este modulo,
#    antes de que pytest recolecte o ejecute ningun test).
# -----------------------------------------------------------------------------

# Directorio temporal que vive durante toda la sesion de tests: contiene el fichero de
# configuracion YAML de pruebas, la base de datos SQLite de pruebas y el fichero de log.
_TEST_DIR = Path(tempfile.mkdtemp(prefix="api_ldap_tests_"))
_TEST_DB_PATH = _TEST_DIR / "test_api.db"
_TEST_LOG_PATH = _TEST_DIR / "test_api.log"
_TEST_CONFIG_PATH = _TEST_DIR / "config.test.yaml"

# Variables de entorno minimas necesarias para que app.config.load_config() pueda resolver las
# referencias ${VAR} del YAML de pruebas. Se usa setdefault() para no pisar valores que el
# entorno de ejecucion (por ejemplo, un pipeline de CI) ya hubiera definido explicitamente.
os.environ.setdefault("API_SECRET_KEY", "clave-secreta-de-pruebas-no-usar-en-produccion")
os.environ.setdefault("LDAP_BIND_PASSWORD", "password-servicio-ldap-de-pruebas")
os.environ.setdefault("DB_PASSWORD", "password-bd-de-pruebas-no-se-usa-con-sqlite")

# Plantilla de configuracion de pruebas: un unico servidor LDAP (no se contacta realmente salvo
# que un test concreto lo permita), motor de base de datos SQLite sobre un fichero temporal, y
# filtrado de IPs deshabilitado para no interferir con las peticiones del TestClient. Las rutas
# de base de datos y de log se sustituyen mas abajo con .replace() (no con un f-string ni con
# str.format()) para no entrar en conflicto con las llaves literales "{username}" del filtro de
# busqueda LDAP.
_TEST_CONFIG_TEMPLATE = """
api:
  host: "127.0.0.1"
  port: 8000
  debug: true
  default_language: "es"
  allowed_ips: []
  cors:
    enabled: true
    allowed_origins:
      - "http://testserver"
  swagger:
    enabled: true
    docs_url: "/docs"
    redoc_url: "/redoc"
    openapi_url: "/openapi.json"
  session:
    cookie_name: "api_session"
    cookie_secure: false
    cookie_httponly: true
    cookie_samesite: "lax"
    timeout_minutes: 60
  logging:
    level: "DEBUG"
    file: "__LOG_PATH__"

security:
  secret_key: "${API_SECRET_KEY}"
  api_key:
    default_expiration_months: 3
    prefix: "apk_"
  totp:
    # Muy por encima del valor por defecto de produccion (10): varios ficheros de test de
    # router (test_totp.py, test_totp_email.py...) autentican siempre como el mismo usuario
    # ficticio "jdoe" (ver mock_ldap_login_exitoso en este mismo modulo) y, al ejecutarse toda
    # la suite junta, sus semillas TOTP creadas se acumulan para ese unico usuario a lo largo
    # de toda la sesion de tests (sin rollback entre tests, ver mas abajo). Un limite bajo aqui
    # haria que tests_totp_*.py chocaran entre si de forma no relacionada con lo que cada uno
    # comprueba en realidad; el propio limite en si ya tiene su test dedicado
    # (test_create_seed_respeta_el_limite_maximo_de_semillas_por_usuario en
    # tests/test_totp_service.py), que construye su propia configuracion con un limite bajo
    # a proposito, sin depender de este valor global.
    max_seeds_per_user: 1000

ldap:
  connection_strategy: "ROUND_ROBIN"
  use_ssl: false
  use_tls: false
  timeout_seconds: 5
  pool_lifetime_seconds: 3600
  servers:
    - host: "ldap.test.local"
      port: 389
      priority: 1
  bind_dn: "cn=admin,dc=test,dc=local"
  bind_password: "${LDAP_BIND_PASSWORD}"
  base_dn: "dc=test,dc=local"
  user_search_base: "ou=users,dc=test,dc=local"
  user_search_filter: "(&(objectClass=inetOrgPerson)(uid={username}))"
  attributes:
    username: "uid"
    display_name: "cn"
    email: "mail"
    member_of: "memberOf"

database:
  engine: "sqlite"
  sqlite:
    path: "__DB_PATH__"
"""

_test_config_yaml = _TEST_CONFIG_TEMPLATE.replace(
    "__LOG_PATH__", _TEST_LOG_PATH.as_posix()
).replace("__DB_PATH__", _TEST_DB_PATH.as_posix())

_TEST_CONFIG_PATH.write_text(_test_config_yaml, encoding="utf-8")

# Se apunta la aplicacion al fichero de configuracion de pruebas ANTES de que nada importe
# app.config / app.db.session / app.main por primera vez.
os.environ["API_CONFIG_PATH"] = str(_TEST_CONFIG_PATH)

# -----------------------------------------------------------------------------
# 2. A partir de aqui ya es seguro importar la aplicacion: get_settings() cargara la
#    configuracion de pruebas preparada arriba.
# -----------------------------------------------------------------------------

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402

from app.config import AppConfig, get_settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import engine  # noqa: E402

# NOTA: app.main todavia puede no existir si este modulo se ejecuta antes de que otros agentes
# hayan terminado de crear app/main.py, app/routers/, app/schemas/, etc. (varios ficheros del
# proyecto se desarrollan en paralelo). Una vez completos, esta importacion expone la aplicacion
# FastAPI completa (con el router de autenticacion, el middleware de filtrado de IPs y CORS ya
# montados) sobre la que se construye la fixture `client` de mas abajo.
from app.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _crear_esquema_de_base_de_datos() -> Generator[None, None, None]:
    """
    Crea el esquema de base de datos completo (todas las tablas declaradas en
    ``app.db.models``) una unica vez al inicio de la sesion de tests, sobre el fichero SQLite
    temporal, y lo elimina al finalizar toda la suite.

    Se usa ``Base.metadata.create_all()`` directamente (el mismo mecanismo que emplea
    internamente ``app.db.session.ensure_schema_up_to_date`` para crear lo que falte) en lugar
    de ejecutar los scripts SQL versionados de ``sql/``, ya que en tests interesa un esquema
    rapido de crear y destruir; la gestion fina de permisos de usuario de base de datos
    (relevante en MariaDB/PostgreSQL, ver docs/DATABASE.md) no aplica a SQLite y no es objeto de
    estos tests. Ver ``tests/test_db_session.py`` para los tests especificos de
    ``ensure_schema_up_to_date``.
    """
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture(autouse=True)
def _vaciar_contadores_de_intentos() -> Generator[None, None, None]:
    """
    Vacia los contadores del limite de intentos (``auth_rate_limits``) antes de cada test: la
    base de datos de pruebas se comparte entre tests, y los fallos de login de unos (casi todos
    con el usuario ``jdoe``) podrian bloquear a otros segun el orden de ejecucion.
    """
    from sqlalchemy import delete

    from app.db.models import AuthRateLimit, AuthRateLimitLockout

    with engine.begin() as conexion:
        conexion.execute(delete(AuthRateLimit))
        conexion.execute(delete(AuthRateLimitLockout))
    yield


@pytest.fixture
def test_settings() -> AppConfig:
    """
    Devuelve la configuracion de pruebas (``AppConfig``) ya cargada y validada: la misma
    instancia cacheada que usa la aplicacion bajo test, apuntando a la base de datos SQLite
    temporal definida en este modulo.
    """
    return get_settings()


@pytest.fixture
def log_file_path() -> Path:
    """
    Ruta del fichero de log de la aplicacion durante los tests (``api.logging.file`` en el YAML
    de pruebas de mas arriba). Util para tests que necesitan comprobar el formato EXACTO de una
    linea de log tal y como queda escrita en disco (columnas, redaccion de secretos...), en
    lugar de solo el ``LogRecord`` en crudo que expone ``caplog`` (que no pasa por los mismos
    manejadores/filtros que configura ``app.core.logging_config.setup_logging`` -- ver
    ``tests/test_exceptions.py`` para un ejemplo).
    """
    return _TEST_LOG_PATH


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """
    Proporciona una sesion de SQLAlchemy independiente sobre la base de datos de pruebas, util
    para preparar datos previos (por ejemplo, insertar una sesion o una API key directamente
    antes de invocar un endpoint) o para comprobar el estado final en base de datos tras una
    llamada a la API.
    """
    testing_session_local = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = testing_session_local()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """
    Cliente de pruebas de FastAPI (``fastapi.testclient.TestClient``) sobre ``app.main.app``,
    listo para invocar cualquier endpoint de la API tal y como lo haria un cliente HTTP real
    (incluyendo el envio y la recepcion automatica de cookies entre peticiones dentro del mismo
    test).
    """
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def mock_ldap_service(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """
    Punto de extension para mockear ``app.services.ldap_service.LdapService`` sin depender de un
    servidor LDAP real.

    Esta suite de tests basica no necesita autenticar contra un LDAP real: los escenarios
    cubiertos en ``tests/test_auth.py`` (salud del servicio, validacion de peticiones y
    proteccion de endpoints sin autenticacion) no llegan a invocar ``LdapService``. Los tests que
    SI necesiten simular un login LDAP correcto (o un fallo concreto de autenticacion) deberian
    usar esta fixture y aplicar el mock sobre el metodo concreto que necesiten, por ejemplo:

        def test_login_correcto(client, mock_ldap_service):
            from app.services.ldap_service import LdapUser

            def _authenticate_falso(self, username, password):
                return LdapUser(
                    dn="uid=jdoe,ou=users,dc=test,dc=local",
                    username=username,
                    display_name="Jane Doe",
                    email="jdoe@test.local",
                    member_of=["cn=administradores,ou=groups,dc=test,dc=local"],
                )

            mock_ldap_service.setattr(
                "app.services.ldap_service.LdapService.authenticate",
                _authenticate_falso,
            )
            respuesta = client.post(
                "/api/v1/auth/login",
                json={"username": "jdoe", "password": "cualquier-valor"},
            )
            assert respuesta.status_code == 200

    Se deja como una fixture "vacia" (unicamente expone ``monkeypatch``) en lugar de aplicar un
    mock concreto de una vez por todas, porque cada test necesita simular un usuario LDAP
    distinto (o un tipo de fallo de autenticacion distinto): son los propios tests que la
    necesiten quienes deben decidir que metodo de ``LdapService`` sustituir y con que
    comportamiento.
    """
    return monkeypatch


@pytest.fixture
def mock_ldap_login_exitoso(mock_ldap_service: pytest.MonkeyPatch):
    """
    Fixture concreta (a diferencia de ``mock_ldap_service``, que es solo el punto de extension
    generico) que simula un login LDAP correcto para el usuario de pruebas ``jdoe``, sin
    contactar en ningun momento un servidor LDAP real.

    Monkeypatchea dos metodos de ``app.services.ldap_service.LdapService``:

    - ``authenticate``: es el que usa ``POST /api/v1/auth/login`` cuando se autentica con
      ``username`` + ``password``.
    - ``get_user_groups``: es el que usa ``GET /api/v1/auth/groups``. Se mockea tambien aqui
      porque, si no se hiciera, ese endpoint intentaria abrir una conexion de servicio real
      contra el servidor LDAP de pruebas (``ldap.test.local``, que no existe) y fallaria con un
      503 antes de poder comprobar lo que realmente interesa: que la autenticacion Bearer
      funciona.

    Devuelve el :class:`LdapUser` de pruebas usado, por si el test que la utilice necesita
    comprobar alguno de sus campos (por ejemplo, ``display_name`` en la respuesta del login).
    """
    from app.services.ldap_service import LdapUser

    ldap_user = LdapUser(
        dn="uid=jdoe,ou=users,dc=test,dc=local",
        username="jdoe",
        display_name="Jane Doe",
        email="jdoe@test.local",
        member_of=["cn=administradores,ou=groups,dc=test,dc=local"],
    )

    def _authenticate_falso(self, username: str, password: str) -> LdapUser:
        return ldap_user

    def _get_user_groups_falso(self, username: str) -> list[str]:
        return ["administradores"]

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.authenticate", _authenticate_falso
    )
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_groups", _get_user_groups_falso
    )

    return ldap_user


@pytest.fixture
def mock_ldap_profile_self_service(mock_ldap_service: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """
    Simula el exito de las tres operaciones de autoservicio de perfil que ESCRIBEN en LDAP
    (``LdapService.change_password``, ``LdapService.update_user_attributes`` y
    ``LdapService.update_user_photo``, ver ``app.routers.profile``) sin contactar en ningun
    momento un servidor LDAP real.

    Por defecto, los tres metodos mockeados no hacen absolutamente nada (ni comprueban
    ``old_password``, ni contactan LDAP) y simplemente terminan sin lanzar ninguna excepcion,
    que es el comportamiento esperado cuando la contrasena actual es correcta y el directorio
    acepta el cambio.

    Para testear el camino de error 401 (contrasena actual incorrecta segun el propio
    directorio), un test puede sobrescribir cualquiera de los mocks DESPUES de aplicar esta
    fixture, haciendo que la funcion sustituta lance ``LdapAuthenticationError``, por ejemplo:

        def test_cambio_password_con_password_actual_incorrecta(
            client, mock_ldap_login_exitoso, mock_ldap_profile_self_service
        ):
            from app.services.ldap_service import LdapAuthenticationError

            def _change_password_falla(self, username, old_password, new_password):
                raise LdapAuthenticationError("Contrasena actual incorrecta")

            mock_ldap_profile_self_service.setattr(
                "app.services.ldap_service.LdapService.change_password",
                _change_password_falla,
            )
            # ... el resto del test deberia esperar un 401 en la respuesta.

    El mismo patron aplica a ``update_user_attributes`` (``PATCH /api/v1/auth/me``) y a
    ``update_user_photo`` (``POST /api/v1/auth/me/photo``).
    """

    def _change_password_falso(self, username: str, old_password: str, new_password: str) -> None:
        return None

    def _update_user_attributes_falso(
        self, username: str, old_password: str, attributes: dict[str, str]
    ) -> None:
        return None

    def _update_user_photo_falso(self, username: str, old_password: str, photo: bytes) -> None:
        return None

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.change_password", _change_password_falso
    )
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.update_user_attributes",
        _update_user_attributes_falso,
    )
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.update_user_photo",
        _update_user_photo_falso,
    )

    return mock_ldap_service
