"""
Modulo de configuracion de la aplicacion.

Carga la configuracion de la API desde un fichero YAML externo (por defecto
``config/config.yaml``, ubicado fuera del paquete de codigo), resuelve las referencias a
variables de entorno con la sintaxis ``${NOMBRE_VAR}`` y valida el resultado con modelos
Pydantic v2. De esta forma, los secretos (contrasenas, claves) nunca se escriben en claro en el
fichero de configuracion versionado, sino que se inyectan en tiempo de ejecucion mediante
variables de entorno (o un fichero ``.env`` en desarrollo).

La configuracion final se expone cacheada en memoria a traves de :func:`get_settings`, que es
la forma recomendada de acceder a ella desde el resto de la aplicacion (routers, servicios,
dependencias de FastAPI, etc.), normalmente mediante ``Depends(get_settings)``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.tls import validate_ca_certs_file

# Carga las variables definidas en un fichero .env (si existe en el directorio de trabajo del
# proceso) al importar este modulo, de forma que esten disponibles en `os.environ` antes de
# resolver las referencias ${VAR} del YAML. En produccion las variables normalmente ya vendran
# inyectadas por el entorno de ejecucion (systemd, contenedor, etc.) y este fichero .env no
# existira, lo cual no supone ningun problema: load_dotenv() simplemente no hace nada.
load_dotenv()


# Expresion regular que detecta referencias a variables de entorno con la sintaxis ${NOMBRE_VAR}
# dentro de cualquier valor de tipo cadena del YAML de configuracion.
# ${VAR} o ${VAR:-valor_por_defecto} (misma sintaxis que el shell y docker compose).
_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

# Atributos LDAP que NUNCA pueden gestionarse a traves del mecanismo GENERICO de autoservicio de
# perfil (PATCH/GET /api/v1/auth/me, lista blanca configurable en
# "ldap.self_service_editable_attributes"), aunque se hubieran incluido alli por error:
#
# - "userPassword": tiene su propio endpoint dedicado (POST /password), con su propia
#   validacion de confirmacion y su propia auditoria.
# - "memberOf"/"uid"/"objectClass"/"dn": atributos estructurales o de pertenencia a grupos que
#   no deben poder modificarse nunca por autoservicio de perfil.
# - "modifyTimestamp": atributo OPERACIONAL de solo lectura, mantenido automaticamente por el
#   propio servidor LDAP.
# - "jpegPhoto": tiene su propio par de endpoints dedicados (POST/GET /api/v1/auth/me/photo, ver
#   app.routers.profile), porque es un atributo BINARIO (una imagen JPEG), no de texto: el
#   mecanismo generico de PATCH/GET /me asume valores de tipo "str", y tratar de leerlo o
#   escribirlo por ese camino corromperia el dato (o, en el caso de GET /me, expondria el
#   contenido binario completo de la foto en una respuesta JSON pensada para atributos de texto).
#
# Se usa tanto para validar el cuerpo de PATCH /me (ver app.routers.profile) como, mas abajo, en
# un validador de "LdapConfig.self_service_editable_attributes" que rechaza esta misma lista ya
# en el momento de cargar la configuracion, para detectar una configuracion invalida al arrancar
# la aplicacion en lugar de en tiempo de peticion.
PROHIBITED_SELF_SERVICE_ATTRIBUTES = frozenset(
    {"userPassword", "memberOf", "uid", "objectClass", "dn", "modifyTimestamp", "jpegPhoto"}
)


class ConfigError(Exception):
    """
    Excepcion lanzada cuando la configuracion no se puede cargar o no es valida.

    Cubre tanto errores de fichero (no existe, no es YAML valido) como errores de resolucion
    de variables de entorno (una referencia ${VAR} no tiene variable definida) y errores de
    validacion del esquema (Pydantic).
    """


def _resolve_env_vars(value: Any) -> Any:
    """
    Recorre recursivamente una estructura de datos (dict, list, str, u otros escalares)
    sustituyendo cualquier referencia ``${NOMBRE_VAR}`` encontrada en cadenas de texto por el
    valor correspondiente de ``os.environ``.

    ``${NOMBRE_VAR:-valor}`` usa ``valor`` si la variable no esta definida o esta vacia (igual
    que el shell y docker compose). Permite que un ajuste de ``config.yaml`` se pueda cambiar
    desde el ``docker-compose.yml``/``.env`` sin que sea obligatorio definir la variable.

    Args:
        value: Valor a procesar (tipicamente el resultado de ``yaml.safe_load``).

    Returns:
        Una copia de ``value`` con todas las referencias a variables de entorno resueltas.

    Raises:
        ConfigError: si alguna referencia ${VAR} apunta a una variable de entorno que no
            existe en el proceso actual.
    """
    if isinstance(value, dict):
        return {key: _resolve_env_vars(item) for key, item in value.items()}

    if isinstance(value, list):
        return [_resolve_env_vars(item) for item in value]

    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default = match.group(2)
            env_value = os.environ.get(var_name)
            if default is not None and not env_value:
                return default
            if env_value is None:
                raise ConfigError(
                    "La variable de entorno "
                    f"'{var_name}' referenciada en la configuracion no esta definida. "
                    "Defina dicha variable en el entorno del proceso o en un fichero .env."
                )
            return env_value

        return _ENV_VAR_PATTERN.sub(_replace, value)

    return value


# ---------------------------------------------------------------------------
# Seccion "api"
# ---------------------------------------------------------------------------


class ApiSessionConfig(BaseModel):
    """Configuracion de las cookies de sesion de usuario respaldadas por base de datos."""

    model_config = ConfigDict(extra="forbid")

    cookie_name: str = "api_session"
    cookie_secure: bool = True
    cookie_httponly: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    timeout_minutes: int = 60


class ApiSwaggerConfig(BaseModel):
    """Configuracion de la documentacion interactiva (Swagger UI / ReDoc / esquema OpenAPI)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    docs_url: str = "/docs"
    redoc_url: str = "/redoc"
    openapi_url: str = "/openapi.json"


class ApiCorsConfig(BaseModel):
    """Configuracion de CORS (Cross-Origin Resource Sharing)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    allowed_origins: list[str] = Field(default_factory=list)


class ApiLoggingConfig(BaseModel):
    """Configuracion del sistema de logging de la aplicacion."""

    model_config = ConfigDict(extra="forbid")

    level: str = "INFO"
    file: str = "logs/api.log"


class ApiConfig(BaseModel):
    """
    Configuracion general de la API: servidor HTTP, filtrado de IPs, CORS, documentacion,
    sesiones y logging.
    """

    model_config = ConfigDict(extra="forbid")

    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    default_language: str = "es"

    # Lista de IPs o redes CIDR permitidas. Una lista vacia (o ausente) significa "permitir
    # todas las IPs" (ver app.middleware.ip_filter.IPFilterMiddleware).
    allowed_ips: list[str] = Field(default_factory=list)

    # Proxies inversos de confianza (IPs o redes CIDR) cuyas cabeceras X-Forwarded-For/X-Real-IP
    # se aceptan para conocer la IP real del cliente (auditoria, log, limites de intentos por
    # IP). Ver app.core.client_ip.get_client_ip.
    #   - ["*"] (por defecto): se acepta cualquier origen, como en versiones anteriores. Si la API
    #     es accesible sin pasar por el proxy, cualquiera puede falsear su IP con esas cabeceras.
    #   - Lista de IPs/redes: solo se aceptan si la conexion viene de una de ellas.
    #   - [] o "none": nunca se aceptan; se usa siempre la IP de la conexion TCP.
    # Admite tambien una cadena separada por comas, para poder fijarlo con una variable de
    # entorno: trusted_proxies: "${API_TRUSTED_PROXIES:-*}".
    trusted_proxies: list[str] = Field(default_factory=lambda: ["*"])

    cors: ApiCorsConfig = Field(default_factory=ApiCorsConfig)
    swagger: ApiSwaggerConfig = Field(default_factory=ApiSwaggerConfig)
    session: ApiSessionConfig = Field(default_factory=ApiSessionConfig)
    logging: ApiLoggingConfig = Field(default_factory=ApiLoggingConfig)

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _normalizar_trusted_proxies(cls, value: Any) -> Any:
        """Acepta una cadena separada por comas ("10.0.0.1, 10.1.0.0/16", "*", "none")."""
        if isinstance(value, str):
            if value.strip().lower() == "none":
                return []
            return [parte.strip() for parte in value.split(",") if parte.strip()]
        return value

    @field_validator("trusted_proxies")
    @classmethod
    def _validar_trusted_proxies(cls, value: list[str]) -> list[str]:
        """Cada elemento debe ser "*" o una IP/red CIDR valida."""
        for entrada in value:
            if entrada == "*":
                continue
            try:
                ipaddress.ip_network(entrada, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"'api.trusted_proxies' contiene un valor no valido: '{entrada}' (debe ser "
                    "'*' o una IP/red CIDR)."
                ) from exc
        return value


# ---------------------------------------------------------------------------
# Seccion "security"
# ---------------------------------------------------------------------------


class SecurityApiKeyConfig(BaseModel):
    """Configuracion especifica de las API keys de larga duracion."""

    model_config = ConfigDict(extra="forbid")

    default_expiration_months: int = 3
    prefix: str = "apk_"


class SecurityPasswordPolicyConfig(BaseModel):
    """
    Politica de contrasenas aplicada, a nivel de esquema, por el endpoint de autoservicio
    ``POST /api/v1/auth/password`` (ver ``app.schemas.profile.ChangePasswordRequest``).

    Es unicamente una barrera minima defendible dentro de la propia API: la politica real de
    contrasenas (complejidad, historico, caducidad, etc.) la aplica siempre el propio directorio
    LDAP, que puede rechazar una contrasena nueva aunque cumpla este ``min_length``.
    """

    model_config = ConfigDict(extra="forbid")

    min_length: int = 8


class SecurityPasswordResetConfig(BaseModel):
    """
    Configuracion del flujo de restablecimiento de contrasena por email (ver
    ``app.routers.password_reset`` y ``app.services.password_reset_service``).

    Estos valores no afectan a ``POST /api/v1/auth/password`` (autoservicio, requiere la
    contrasena actual); son especificos del par ``POST /password-reset/request`` +
    ``POST /password-reset/confirm``, pensado para cuando el usuario NO tiene la contrasena
    actual.
    """

    model_config = ConfigDict(extra="forbid")

    # Vigencia del token de un solo uso, en minutos. Pasado ese tiempo,
    # POST /password-reset/confirm rechaza el token con 400 igual que si ya se hubiera usado.
    token_ttl_minutes: int = 30

    # Atributo LDAP donde se busca la direccion de correo indicada en
    # POST /password-reset/request (case-insensitive). Por defecto el mismo que
    # "ldap.attributes.email", pero configurable por separado por si un despliegue quisiera
    # usar un atributo distinto especificamente para este flujo.
    email_attribute: str = "mail"

    # Limite de solicitudes de restablecimiento por email y por IP de origen dentro de
    # "rate_limit_window_minutes". Al superarse cualquiera de los dos, la respuesta sigue
    # siendo 202 con el mismo mensaje generico (nunca se revela que se ha limitado); solo se
    # deja de enviar el correo y se registra internamente (ver docs/SECURITY.md).
    rate_limit_per_email: int = 3
    rate_limit_per_ip: int = 10
    rate_limit_window_minutes: int = 15


class SecurityTotpConfig(BaseModel):
    """
    Configuracion de las semillas TOTP (contrasenas de un solo uso basadas en tiempo, RFC 6238)
    de autoservicio (ver ``app.routers.totp`` y ``app.services.totp_service``).

    Un mismo usuario puede tener varias semillas activas simultaneamente (por ejemplo, una por
    cada aplicacion autenticadora o dispositivo que use), cada una con su propia descripcion y,
    opcionalmente, su propio algoritmo HMAC.
    """

    model_config = ConfigDict(extra="forbid")

    # Algoritmo HMAC usado para generar una semilla nueva cuando la peticion de creacion no
    # especifica uno explicitamente. HMAC-SHA1 es, con diferencia, el mas soportado por las
    # aplicaciones autenticadoras habituales (Google Authenticator, Microsoft Authenticator,
    # Authy...), muchas de las cuales ni siquiera implementan SHA256/SHA512 a pesar de que RFC
    # 6238 los permite; por eso sigue siendo el valor por defecto de este proyecto, aunque el
    # cliente puede pedir explicitamente "SHA256" o "SHA512" al crear una semilla.
    default_algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"

    # Numero de digitos del codigo TOTP generado/verificado. 6 es el estandar de facto de todas
    # las aplicaciones autenticadoras habituales.
    digits: int = 6

    # Duracion, en segundos, de cada "paso" de tiempo TOTP (RFC 6238 lo llama "time step"). 30
    # segundos es el valor estandar de facto usado por practicamente todas las aplicaciones
    # autenticadoras.
    period_seconds: int = 30

    # Numero de "pasos" de tiempo, a cada lado del instante actual, que se aceptan como validos
    # ademas del paso exacto, para tolerar un pequeno desajuste de reloj entre el cliente (o mas
    # bien la app autenticadora) y este servidor. Con el valor por defecto (1) y
    # "period_seconds"=30, se acepta un codigo generado hasta 30 segundos antes o despues del
    # instante actual del servidor (ventana total de 90 segundos: paso anterior, actual y
    # siguiente).
    valid_window: int = 1

    # Numero maximo de semillas TOTP (activas o revocadas; el historico cuenta igual que las
    # API keys, ver ApiKeyService.list_api_keys) que puede acumular un mismo usuario. Es
    # unicamente una salvaguarda para evitar un crecimiento sin limite de la tabla por un uso
    # abusivo (accidental o deliberado) del endpoint de creacion; no tiene ninguna motivacion
    # criptografica.
    max_seeds_per_user: int = 10

    # Nombre del emisor ("issuer") incluido en la URI "otpauth://" devuelta al crear una semilla
    # (ver TotpService.create_seed), que es la que normalmente codifica el codigo QR que el
    # usuario escanea con su aplicacion autenticadora. La mayoria de aplicaciones autenticadoras
    # lo muestran junto al nombre de usuario para identificar visualmente a que servicio
    # corresponde cada entrada.
    issuer: str = "API LDAP"


class SecurityAuthRateLimitConfig(BaseModel):
    """
    Limite de intentos de autenticacion (ver ``app.services.rate_limit_service``).

    Se aplica a las comprobaciones de contrasena (``POST /login`` y la ``current_password`` de
    ``PATCH /me``, ``POST /me/photo`` y ``POST /password``), al login con API key y a
    ``POST /totp/verify``. Tras ``max_attempts`` intentos fallidos de un usuario (o
    ``ip_max_attempts`` desde una misma IP, en el login) en ``lockout_seconds`` segundos, se
    bloquean los siguientes durante ``lockout_seconds`` (respuesta 429 con cabecera
    ``Retry-After``); pasado ese tiempo se vuelve a disponer de todos los intentos.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Intentos fallidos por usuario (y por usuario en TOTP).
    max_attempts: int = Field(default=3, ge=1)
    # Intentos fallidos de login por IP de origen. Mas alto que max_attempts porque una IP puede
    # agrupar a muchos usuarios (NAT, proxy): frena el "password spraying" sin que unos pocos
    # errores de tecleo de personas distintas bloqueen el login de todos los que comparten IP.
    ip_max_attempts: int = Field(default=30, ge=1)
    lockout_seconds: int = Field(default=60, ge=1)
    # Bloqueo progresivo (desactivado por defecto): cada bloqueo seguido de una misma clave dura
    # el doble que el anterior (lockout_seconds, x2, x4...), hasta max_lockout_seconds. La serie
    # se reinicia con una autenticacion correcta del usuario o tras 24 horas sin bloqueos. Ver
    # app.services.rate_limit_service.
    progressive_lockout: bool = False
    max_lockout_seconds: int = Field(default=3600, ge=1)


def _lista_separada_por_comas(value: Any) -> Any:
    """Acepta una lista o una cadena separada por comas (asi se puede fijar desde una variable de
    entorno, p. ej. ``WEBAUTHN_ORIGINS``); una cadena vacia es una lista vacia."""
    if isinstance(value, str):
        return [parte.strip() for parte in value.split(",") if parte.strip()]
    return value


def _host_de_origin(origin: str) -> str:
    """Valida un origin (``https://host[:puerto]``, sin ruta) y devuelve su host."""
    partes = urlsplit(origin)
    if partes.scheme not in ("https", "http") or not partes.hostname:
        raise ValueError(f"'{origin}' no es un origin valido (formato: https://host[:puerto]).")
    if partes.path not in ("", "/") or partes.query or partes.fragment or partes.username:
        raise ValueError(f"'{origin}' no es un origin valido: no puede llevar ruta ni parametros.")
    if partes.scheme == "http" and partes.hostname != "localhost":
        raise ValueError(
            f"'{origin}': WebAuthn solo funciona en HTTPS (http solo se admite con localhost)."
        )
    return partes.hostname


class SecurityWebauthnConfig(BaseModel):
    """
    Llaves de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkeys...) como segundo factor
    alternativo al TOTP y como acceso sin contrasena (ver ``app.routers.webauthn`` y
    ``app.services.webauthn_service``). Desactivado por defecto: es opcional, y quien no tenga
    llave sigue usando contrasena, TOTP y API keys exactamente igual.

    ``rp_id`` es el dominio al que quedan ligadas las llaves (el navegador solo las ofrece en ese
    dominio y sus subdominios); ``origins`` son las URLs exactas desde las que se permite usarlas
    -- todas las instancias de authservice y selfservice que usen esta API. Cambiar ``rp_id``
    despues obliga a volver a registrar todas las llaves.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    # Dominio comun a todos los origins (p. ej. "midominio.com" para auth.midominio.com y
    # selfservice.midominio.com). Obligatorio si enabled.
    rp_id: str = ""
    # Nombre que muestran el navegador y algunas llaves al registrar.
    rp_name: str = "API LDAP"
    # Origins exactos (esquema + host + puerto) de las paginas que usan las llaves.
    origins: list[str] = Field(default_factory=list)
    # Acceso sin contrasena (llave con PIN o biometria). Si es false, la llave solo sirve como
    # segundo factor tras la contrasena.
    passwordless_enabled: bool = True
    # AAGUID (modelo de autenticador) permitidos al registrar una llave. Vacio = cualquiera.
    allowed_aaguids: list[str] = Field(default_factory=list)
    # Fichero PEM con los certificados raiz de los fabricantes (p. ej. la CA de attestation de
    # Yubico) para comprobar que la llave es realmente del modelo que dice ser. Sin el, el AAGUID
    # de allowed_aaguids es el que declara la propia llave, no una prueba.
    attestation_root_certs_file: str | None = None
    # FIDO Metadata Service (MDS3, ver app.services.webauthn_mds): lista firmada por la FIDO
    # Alliance con los certificados raiz de attestation y el estado de seguridad de cada modelo.
    # Con mds_enabled y allowed_aaguids, cada llave se valida contra las raices de SU modelo y
    # se rechazan los modelos que la FIDO Alliance marca como comprometidos. Sin lista, solo se
    # usa para mostrar el modelo y rechazar los comprometidos (con el AAGUID que declara la llave).
    mds_enabled: bool = False
    mds_url: str = "https://mds3.fidoalliance.org/"
    # Copia local del ultimo fichero verificado: el servicio arranca sin red con ella. Debe
    # estar en un volumen persistente (p. ej. /data/webauthn-mds3.jwt). Vacio = solo en memoria.
    mds_cache_file: str | None = None
    # Cada cuantas horas se descarga de nuevo (la FIDO Alliance lo publica ~1 vez al mes).
    mds_refresh_hours: int = Field(default=24, ge=1, le=168)
    # PEM con la raiz que firma el MDS. Vacio = la incluida en la imagen (GlobalSign Root CA - R3,
    # app/resources/fido_mds_root.pem).
    mds_root_cert_file: str | None = None
    # Nombre que debe figurar en el certificado firmante (obligatorio: sin el, cualquier
    # certificado TLS emitido bajo la misma raiz podria firmar un fichero falso).
    mds_signer_hostname: str = "mds.fidoalliance.org"
    # Comprobar las listas de revocacion (CRL) de la cadena firmante al descargar.
    mds_check_crl: bool = True
    # Rechazar el registro de modelos cuyo estado actual en el MDS indica un compromiso.
    mds_reject_compromised: bool = True
    # Maximo de llaves (activas o revocadas) por usuario.
    max_credentials_per_user: int = Field(default=10, ge=1)
    # Vigencia de cada reto (y tiempo que el navegador espera a que se toque la llave).
    challenge_ttl_seconds: int = Field(default=180, ge=30, le=900)

    @field_validator("origins", "allowed_aaguids", mode="before")
    @classmethod
    def _normalizar_listas(cls, value: Any) -> Any:
        return _lista_separada_por_comas(value)

    @field_validator(
        "attestation_root_certs_file",
        "mds_cache_file",
        "mds_root_cert_file",
        mode="before",
    )
    @classmethod
    def _vacio_es_none(cls, value: Any) -> Any:
        return value or None

    @field_validator("mds_url")
    @classmethod
    def _validar_mds_url(cls, value: str) -> str:
        if not value.lower().startswith("https://"):
            raise ValueError("'security.webauthn.mds_url' debe ser una URL https://")
        return value

    @field_validator("allowed_aaguids")
    @classmethod
    def _validar_aaguids(cls, value: list[str]) -> list[str]:
        normalizados = []
        for aaguid in value:
            try:
                normalizados.append(str(uuid.UUID(aaguid)))
            except ValueError as exc:
                raise ValueError(
                    f"'security.webauthn.allowed_aaguids' contiene un AAGUID no valido: '{aaguid}'"
                ) from exc
        return normalizados

    @model_validator(mode="after")
    def _validar_rp_y_origins(self) -> SecurityWebauthnConfig:
        self.rp_id = self.rp_id.strip().lower()
        self.origins = [origin.rstrip("/").lower() for origin in self.origins]
        if not self.enabled:
            return self
        if not self.rp_id:
            raise ValueError("'security.webauthn.rp_id' es obligatorio si webauthn esta activo.")
        if not self.origins:
            raise ValueError("'security.webauthn.origins' es obligatorio si webauthn esta activo.")
        for origin in self.origins:
            try:
                host = _host_de_origin(origin)
            except ValueError as exc:
                raise ValueError(f"'security.webauthn.origins': {exc}") from exc
            if host != self.rp_id and not host.endswith("." + self.rp_id):
                raise ValueError(
                    f"'security.webauthn.origins': '{origin}' no pertenece al dominio "
                    f"'{self.rp_id}' (rp_id). El host de cada origin debe ser el rp_id o un "
                    "subdominio suyo."
                )
        if self.attestation_root_certs_file and not os.path.isfile(
            self.attestation_root_certs_file
        ):
            raise ValueError(
                "'security.webauthn.attestation_root_certs_file' no existe: "
                f"{self.attestation_root_certs_file}"
            )
        self.mds_signer_hostname = (self.mds_signer_hostname or "").strip().lower()
        if self.mds_enabled and not self.mds_signer_hostname:
            raise ValueError(
                "'security.webauthn.mds_signer_hostname' es obligatorio si mds_enabled esta activo."
            )
        if self.mds_root_cert_file and not os.path.isfile(self.mds_root_cert_file):
            raise ValueError(
                f"'security.webauthn.mds_root_cert_file' no existe: {self.mds_root_cert_file}"
            )
        return self


class SecurityConfig(BaseModel):
    """
    Configuracion de seguridad general de la aplicacion.

    ``secret_key`` se usa como "pepper" en los HMAC-SHA256 con los que se protegen tanto los
    secretos de las API keys como los tokens de sesion (ver app.services.security), y ademas
    como clave de cifrado (derivada, ver ``app.services.security.encrypt_totp_secret``) de las
    semillas TOTP persistidas en la tabla ``totp_seeds``.
    """

    model_config = ConfigDict(extra="forbid")

    secret_key: str
    api_key: SecurityApiKeyConfig = Field(default_factory=SecurityApiKeyConfig)
    password_policy: SecurityPasswordPolicyConfig = Field(
        default_factory=SecurityPasswordPolicyConfig
    )
    password_reset: SecurityPasswordResetConfig = Field(
        default_factory=SecurityPasswordResetConfig
    )
    totp: SecurityTotpConfig = Field(default_factory=SecurityTotpConfig)
    webauthn: SecurityWebauthnConfig = Field(default_factory=SecurityWebauthnConfig)
    auth_rate_limit: SecurityAuthRateLimitConfig = Field(
        default_factory=SecurityAuthRateLimitConfig
    )


# ---------------------------------------------------------------------------
# Seccion "ldap"
# ---------------------------------------------------------------------------


class LdapServerConfig(BaseModel):
    """Definicion de un servidor LDAP individual dentro del pool de servidores configurado."""

    model_config = ConfigDict(extra="forbid")

    host: str
    port: int = 636
    priority: int = 1


class LdapAttributesConfig(BaseModel):
    """Mapeo de los atributos LDAP del directorio a los campos usados internamente por la app."""

    model_config = ConfigDict(extra="forbid")

    username: str = "uid"
    display_name: str = "cn"
    email: str = "mail"
    member_of: str = "memberOf"


class LdapConfig(BaseModel):
    """
    Configuracion de conexion y busqueda contra el/los servidor(es) LDAP (o compatible).

    ``connection_strategy`` determina como se construye el ``ldap3.ServerPool``:
      - "ACTIVE_PASSIVE": estrategia activo/pasivo (failover ordenado por ``priority``).
      - "ROUND_ROBIN": reparto round-robin entre todos los servidores configurados.
    """

    model_config = ConfigDict(extra="forbid")

    connection_strategy: Literal["ACTIVE_PASSIVE", "ROUND_ROBIN"] = "ROUND_ROBIN"
    use_ssl: bool = True
    use_tls: bool = False
    # Validar el certificado del servidor LDAP (cadena y nombre de host) con LDAPS/STARTTLS.
    # Por defecto false (comportamiento de versiones anteriores): la conexion va cifrada pero se
    # acepta cualquier certificado, y quien se interponga en la red podria capturar las
    # contrasenas. Se recomienda true. Ver app.core.tls.
    verify_certificate: bool = False
    # Fichero PEM con la(s) CA(s) que firman el certificado del servidor LDAP, para una PKI
    # interna (solo se usa con verify_certificate: true). Si no se indica, se usa el almacen de
    # CAs publicas del sistema.
    ca_certs_file: str | None = None
    timeout_seconds: int = 5
    pool_lifetime_seconds: int = 3600
    servers: list[LdapServerConfig]
    bind_dn: str
    bind_password: str
    base_dn: str
    user_search_base: str
    user_search_filter: str
    attributes: LdapAttributesConfig = Field(default_factory=LdapAttributesConfig)

    # Lista de atributos LDAP DE TEXTO que un usuario puede modificar sobre si mismo mediante
    # PATCH /api/v1/auth/me (ver app.routers.profile). Ademas de esta lista blanca
    # configurable, el propio router rechaza SIEMPRE (aunque se hubieran incluido aqui por
    # error) los atributos de PROHIBITED_SELF_SERVICE_ATTRIBUTES (ver su definicion mas arriba
    # para el detalle de cada uno): esos cambios deben pasar por sus endpoints dedicados (POST
    # /password para la contrasena, POST/GET /me/photo para la foto) o no ser posibles nunca por
    # autoservicio. Aviso: si en el esquema LDAP del despliegue el atributo "cn" forma parte del
    # RDN del usuario (no es el caso habitual si el RDN es uid=..., que es lo que asume este
    # proyecto por defecto), incluirlo aqui puede fallar con el error LDAP "notAllowedOnRDN"; en
    # ese caso, quite "cn" de esta lista.
    self_service_editable_attributes: list[str] = Field(
        default_factory=lambda: ["cn", "mail", "telephoneNumber", "description"]
    )

    # Tamano maximo, en KB, admitido para la foto de perfil subida a traves de
    # POST /api/v1/auth/me/photo (atributo LDAP binario "jpegPhoto", ver app.routers.profile).
    # No es configurable como nombre de atributo (a diferencia de "attributes.*" o de la lista
    # anterior): "jpegPhoto" es el nombre estandar definido por el esquema "inetOrgPerson"
    # (RFC 2798) para este proposito, igual que "userPassword" para la contrasena, asi que no
    # tiene sentido hacerlo configurable. El limite por defecto (200 KB) es deliberadamente
    # moderado: algunos servidores LDAP limitan el tamano maximo de una entrada o de un valor de
    # atributo individual: si el directorio de un despliegue concreto admite entradas mas
    # grandes, este valor puede subirse sin ningun otro cambio.
    self_service_photo_max_size_kb: int = 200

    # Cuenta de servicio, OPCIONAL y distinta de "bind_dn"/"bind_password", usada
    # UNICAMENTE por POST /api/v1/auth/password-reset/confirm (ver
    # app.services.ldap_service.LdapService.reset_password_as_service) para forzar el cambio
    # de "userPassword" de OTRO usuario tras verificar su token de un solo uso -- a diferencia
    # de PATCH /me y POST /password, que siempre hacen bind como el propio usuario. Necesita
    # permiso de escritura en el directorio sobre "userPassword" de terceros, un privilegio muy
    # superior al que necesita la cuenta de "bind_dn" (que solo busca/lee). Idealmente debe ser
    # una cuenta de servicio DEDICADA y con el minimo privilegio necesario para esto (ver
    # docs/LDAP.md y docs/SECURITY.md). Si no se configura, se reutiliza "bind_dn"/
    # "bind_password" (debe entonces tener tambien ese permiso de escritura ampliado).
    password_reset_bind_dn: str | None = None
    password_reset_bind_password: str | None = None

    @field_validator("ca_certs_file")
    @classmethod
    def _validar_ca_certs_file(cls, value: str | None) -> str | None:
        """Comprueba al arrancar que el fichero de CA existe y es PEM valido (ver app.core.tls)."""
        return validate_ca_certs_file(value)

    @field_validator("servers")
    @classmethod
    def _validar_al_menos_un_servidor(cls, value: list[LdapServerConfig]) -> list[LdapServerConfig]:
        """Garantiza que se ha configurado al menos un servidor LDAP."""
        if not value:
            raise ValueError("Debe configurarse al menos un servidor en 'ldap.servers'.")
        return value

    @field_validator("self_service_editable_attributes")
    @classmethod
    def _validar_no_incluye_atributos_prohibidos(cls, value: list[str]) -> list[str]:
        """
        Rechaza, ya al cargar la configuracion, cualquier atributo de
        ``PROHIBITED_SELF_SERVICE_ATTRIBUTES`` (``userPassword``, ``memberOf``, ``uid``,
        ``objectClass``, ``dn``, ``modifyTimestamp``, ``jpegPhoto``) presente en esta lista.

        El router (``app.routers.profile``) ya rechaza estos mismos atributos como red de
        seguridad en tiempo de PETICION (ver ``_ATRIBUTOS_SIEMPRE_PROHIBIDOS``), pero validarlo
        tambien aqui detecta una configuracion invalida al ARRANCAR la aplicacion -- el momento
        mas util para detectarla -- en lugar de esperar a la primera peticion afectada. Ademas,
        sin esta validacion, incluir aqui "jpegPhoto" (un atributo BINARIO) haria que
        ``LdapService._search_user_entry`` lo solicitase en cada busqueda de usuario (impactando
        el rendimiento de operaciones tan frecuentes como el login) y que
        ``LdapService._entry_to_ldap_user`` intentara tratarlo como texto, corrompiendo el dato.
        """
        prohibidos = set(value) & PROHIBITED_SELF_SERVICE_ATTRIBUTES
        if prohibidos:
            raise ValueError(
                "'ldap.self_service_editable_attributes' no puede incluir los siguientes "
                f"atributos: {', '.join(sorted(prohibidos))}. Tienen su propio endpoint "
                "dedicado o son de solo lectura (ver docs/LDAP.md)."
            )
        return value


# ---------------------------------------------------------------------------
# Seccion "database"
# ---------------------------------------------------------------------------


class DatabaseSqliteConfig(BaseModel):
    """Configuracion especifica del motor SQLite."""

    model_config = ConfigDict(extra="forbid")

    path: str = "data/api.db"


class DatabaseMariadbConfig(BaseModel):
    """Configuracion especifica del motor MariaDB."""

    model_config = ConfigDict(extra="forbid")

    host: str = "localhost"
    port: int = 3306
    database: str = "api_ldap"
    username: str = "api_ldap_user"
    password: str = ""


class DatabasePostgresqlConfig(BaseModel):
    """Configuracion especifica del motor PostgreSQL."""

    model_config = ConfigDict(extra="forbid")

    host: str = "localhost"
    port: int = 5432
    database: str = "api_ldap"
    username: str = "api_ldap_user"
    password: str = ""
    sslmode: str = "prefer"


class DatabaseConfig(BaseModel):
    """
    Configuracion de acceso a la base de datos.

    ``engine`` selecciona que motor esta activo; los bloques ``sqlite``, ``mariadb`` y
    ``postgresql`` contienen los parametros especificos de cada motor y coexisten en el fichero
    de configuracion aunque solo se use el indicado por ``engine`` (ver app.db.session).
    """

    model_config = ConfigDict(extra="forbid")

    engine: Literal["sqlite", "mariadb", "postgresql"] = "sqlite"
    sqlite: DatabaseSqliteConfig = Field(default_factory=DatabaseSqliteConfig)
    mariadb: DatabaseMariadbConfig = Field(default_factory=DatabaseMariadbConfig)
    postgresql: DatabasePostgresqlConfig = Field(default_factory=DatabasePostgresqlConfig)

    # Si es "true" (por defecto), la aplicacion comprueba al arrancar (ver
    # app.db.session.ensure_schema_up_to_date) que existen todas las tablas e indices
    # declarados en app.db.models, y crea automaticamente los que falten -- pensado para que
    # una actualizacion de la imagen Docker que anada tablas nuevas (por ejemplo, "totp_seeds")
    # no exija recordar aplicar manualmente el script SQL correspondiente. Solo crea lo que
    # falta (nunca modifica ni elimina columnas/tablas existentes): no sustituye a una
    # herramienta de migraciones para cambios de columnas.
    #
    # El usuario de aplicacion de MariaDB/PostgreSQL debe tener, ademas de los permisos DML
    # habituales (SELECT/INSERT/UPDATE/DELETE), los privilegios CREATE e INDEX (nunca ALTER ni
    # DROP) para que esta comprobacion pueda crear las tablas/indices que falten -- ver los
    # scripts sql/mariadb/00_create_db_and_user_mariadb.sql y
    # sql/postgresql/01_schema_postgresql.sql, y docs/DATABASE.md.
    #
    # Puede desactivarse ("false") en despliegues donde se prefiera revocar tambien esos dos
    # privilegios DDL minimos (cero DDL en absoluto para el usuario de aplicacion): en ese caso
    # la comprobacion sigue ejecutandose (y la aplicacion se niega a arrancar si detecta algo
    # desactualizado, con un mensaje claro), pero nunca intenta emitir ella misma una sentencia
    # DDL contra la base de datos.
    auto_create_missing_schema: bool = True


# ---------------------------------------------------------------------------
# Seccion "smtp"
# ---------------------------------------------------------------------------


class SmtpConfig(BaseModel):
    """
    Configuracion del servidor SMTP usado UNICAMENTE para enviar el correo de
    restablecimiento de contrasena (ver ``app.services.email_service.EmailService``).

    Todos los campos tienen un valor por defecto (vacio/deshabilitado) para que un
    ``config.yaml`` existente que no incluya esta seccion siga cargando sin error: el fallo (un
    ``EmailServiceError``, traducido a 503 por el router) solo ocurre si de verdad se intenta
    enviar un correo sin ``host`` configurado, no al arrancar la aplicacion.
    """

    model_config = ConfigDict(extra="forbid")

    host: str = ""
    port: int = 587
    # STARTTLS sobre una conexion inicialmente en claro (puerto habitual 587). Para SMTPS
    # (TLS implicito, puerto habitual 465) esta seccion no distingue los dos mecanismos por
    # separado como si hace "ldap.use_ssl"/"ldap.use_tls": EmailService usa siempre STARTTLS
    # cuando "use_tls" es true, que es el mecanismo estandar de los relays SMTP habituales
    # (Office 365, Gmail SMTP relay, Postfix con submission, etc.).
    use_tls: bool = True
    # Validar el certificado del servidor SMTP (cadena y nombre de host) con STARTTLS. Por
    # defecto false, igual que ldap.verify_certificate (ver su comentario y app.core.tls).
    verify_certificate: bool = False
    # Fichero PEM con la(s) CA(s) que firman el certificado del servidor SMTP, para una PKI
    # interna (solo se usa con verify_certificate: true). Si no se indica, se usa el almacen de
    # CAs publicas del sistema.
    ca_certs_file: str | None = None
    username: str | None = None
    password: str | None = None
    # Cabecera "From" del correo, tal cual (por ejemplo
    # "No Responder <notificaciones@empresa.com>"). Se usa literalmente, sin validacion de
    # formato adicional: quien configure este valor es responsable de que sea una cabecera
    # "From" valida.
    from_address: str = ""
    # Timeout (segundos) de la conexion SMTP saliente.
    timeout_seconds: int = 10

    @field_validator("ca_certs_file")
    @classmethod
    def _validar_ca_certs_file(cls, value: str | None) -> str | None:
        """Comprueba al arrancar que el fichero de CA existe y es PEM valido (ver app.core.tls)."""
        return validate_ca_certs_file(value)


# ---------------------------------------------------------------------------
# Seccion "frontend"
# ---------------------------------------------------------------------------


class FrontendConfig(BaseModel):
    """
    URL publica del frontend que consume esta API, usada UNICAMENTE para construir el enlace
    de restablecimiento de contrasena que se envia por correo
    (``{frontend.public_url}/reset-password?token=<token>``).
    """

    model_config = ConfigDict(extra="forbid")

    public_url: str = ""


# ---------------------------------------------------------------------------
# Modelo raiz
# ---------------------------------------------------------------------------


class AppConfig(BaseModel):
    """Modelo raiz de la configuracion de la aplicacion, con una sub-seccion por cada area."""

    model_config = ConfigDict(extra="forbid")

    api: ApiConfig = Field(default_factory=ApiConfig)
    security: SecurityConfig
    ldap: LdapConfig
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    smtp: SmtpConfig = Field(default_factory=SmtpConfig)
    frontend: FrontendConfig = Field(default_factory=FrontendConfig)


def load_config(path: str) -> AppConfig:
    """
    Carga la configuracion de la aplicacion desde el fichero YAML indicado.

    El proceso es: 1) leer el fichero, 2) parsearlo como YAML, 3) resolver recursivamente las
    referencias ``${NOMBRE_VAR}`` contra ``os.environ``, y 4) validar el resultado contra el
    modelo :class:`AppConfig`.

    Args:
        path: Ruta al fichero de configuracion YAML, absoluta o relativa al directorio de
            trabajo del proceso.

    Returns:
        Instancia de :class:`AppConfig` ya validada.

    Raises:
        ConfigError: si el fichero no existe, no se puede leer, no es YAML valido, referencia
            variables de entorno inexistentes, o no cumple el esquema esperado.
    """
    config_path = Path(path)

    if not config_path.is_file():
        raise ConfigError(
            f"No se encontro el fichero de configuracion: '{config_path}'. "
            "Compruebe la ruta o la variable de entorno API_CONFIG_PATH."
        )

    try:
        raw_content = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(
            f"No se pudo leer el fichero de configuracion '{config_path}': {exc}"
        ) from exc

    try:
        raw_data = yaml.safe_load(raw_content) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(
            f"El fichero de configuracion '{config_path}' no contiene un YAML valido: {exc}"
        ) from exc

    if not isinstance(raw_data, dict):
        raise ConfigError(
            f"El fichero de configuracion '{config_path}' debe contener un mapeo YAML en su "
            "nivel raiz (secciones api, security, ldap, database)."
        )

    resolved_data = _resolve_env_vars(raw_data)

    try:
        return AppConfig.model_validate(resolved_data)
    except ConfigError:
        # Re-lanzamos tal cual los errores de resolucion de variables de entorno detectados
        # durante _resolve_env_vars (Pydantic los envolveria en una ValidationError generica).
        raise
    except Exception as exc:  # noqa: BLE001 - queremos capturar cualquier error de validacion
        raise ConfigError(
            f"La configuracion cargada desde '{config_path}' no es valida: {exc}"
        ) from exc


@lru_cache
def get_settings() -> AppConfig:
    """
    Devuelve la configuracion de la aplicacion, cacheada en memoria durante toda la vida del
    proceso (via ``functools.lru_cache``).

    La ruta del fichero de configuracion se obtiene de la variable de entorno
    ``API_CONFIG_PATH``; si no esta definida se usa por defecto ``config/config.yaml`` relativo
    al directorio de trabajo (cwd) del proceso.

    Pensada para usarse como dependencia de FastAPI, por ejemplo:
        ``settings: AppConfig = Depends(get_settings)``
    """
    config_path = os.environ.get("API_CONFIG_PATH", "config/config.yaml")
    return load_config(config_path)
