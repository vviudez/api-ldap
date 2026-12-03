"""
Modelos ORM de SQLAlchemy (estilo 2.0, con ``Mapped``/``mapped_column``).

Estos modelos deben reflejar EXACTAMENTE el esquema de base de datos descrito
en los scripts SQL de ``sql/sqlite``, ``sql/mariadb`` y ``sql/postgresql``.
Cualquier cambio de columna, tipo, indice o valor por defecto debe aplicarse
en los cuatro sitios a la vez para mantener la coherencia.

Todas las columnas de fecha/hora se almacenan como ``DateTime`` "naive" (sin
zona horaria) y se asume que la aplicacion trabaja siempre en UTC al generar
esos valores (ver ``app.services.security`` y los servicios que crean estos
registros).
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import BigInteger, Boolean, DateTime, Index, Integer, String, Text, false, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ApiKey(Base):
    """
    Representa una API key de larga duracion emitida para un usuario.

    Solo se persiste el hash HMAC-SHA256 del secreto (``key_hash``); el valor
    en claro de la API key unicamente se muestra al usuario en el momento de
    su creacion y nunca se guarda en base de datos.
    """

    __tablename__ = "api_keys"
    __table_args__ = (
        # Indices explicitos requeridos por el contrato del proyecto.
        Index("idx_api_keys_username", "username"),
        Index("idx_api_keys_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # Identificador publico y corto de la clave (ej. "apk_9f3a2b1c"). Es unico
    # y ya genera un indice implicito por la restriccion UNIQUE.
    key_id: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)

    # HMAC-SHA256 (en hexadecimal) del secreto completo de la API key. Nunca
    # se almacena el valor en claro.
    key_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    username: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<ApiKey id={self.id} key_id={self.key_id!r} username={self.username!r} "
            f"revoked={self.revoked} expires_at={self.expires_at!r}>"
        )


class UserSession(Base):
    """
    Representa una sesion de usuario respaldada por cookie.

    Solo se persiste el hash HMAC-SHA256 del token de sesion (``token_hash``);
    el token en claro se envia unicamente al navegador dentro de la cookie.
    """

    __tablename__ = "user_sessions"
    __table_args__ = (
        Index("idx_user_sessions_username", "username"),
        Index("idx_user_sessions_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # HMAC-SHA256 (en hexadecimal) del token de sesion. Nunca se almacena el
    # valor en claro del token.
    token_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)

    username: Mapped[str] = mapped_column(String(150), nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<UserSession id={self.id} username={self.username!r} "
            f"active={self.active} expires_at={self.expires_at!r}>"
        )


class ApiKeySession(Base):
    """
    Marca las sesiones creadas con ``POST /api/v1/auth/login`` usando una API key (en lugar de
    usuario + contrasena) y enlaza cada una con la clave que la origino.

    Una sesion sin fila aqui se creo con contrasena. Con fila, la sesion:
      - no puede generar API keys nuevas (``credential="api_key"`` en ``CurrentUser``), igual que
        la propia API key: si no, una clave filtrada bastaria para crear otras y conservar el
        acceso aunque se revocase la original;
      - deja de ser valida en cuanto su API key se revoca o caduca (ver
        ``SessionService.validate_session``).

    Es una tabla aparte, y no una columna nueva de ``user_sessions``, porque
    ``app.db.session.ensure_schema_up_to_date`` crea al arrancar las tablas que falten, pero nunca
    anade columnas a una tabla existente (el usuario de BD recomendado no tiene ``ALTER``): asi una
    instalacion existente se actualiza sola, sin aplicar SQL a mano. Sin claves foraneas, igual
    que el resto del esquema.
    """

    __tablename__ = "api_key_sessions"
    __table_args__ = (Index("idx_api_key_sessions_api_key_id", "api_key_id"),)

    # Mismo valor que user_sessions.id (relacion 1:1 opcional).
    session_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    # api_keys.id (clave interna, no el key_id publico).
    api_key_id: Mapped[int] = mapped_column(Integer, nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return f"<ApiKeySession session_id={self.session_id} api_key_id={self.api_key_id}>"


class AuthRateLimit(Base):
    """
    Contador de intentos de autenticacion por clave (usuario, IP o usuario+TOTP) para el limite
    de intentos de ``security.auth_rate_limit`` (ver ``app.services.rate_limit_service``).

    Se guarda en base de datos, y no en memoria, para que el limite sea comun a todos los
    workers/replicas de la API y sobreviva a un reinicio. Los contadores se actualizan con
    UPDATE atomicos (``attempts = attempts + 1``), de modo que peticiones simultaneas no pueden
    superar el limite.
    """

    __tablename__ = "auth_rate_limits"

    # "pwd:<usuario>", "ip:<ip>" o "totp:<usuario>" (usuario en minusculas). No se llama "key"
    # porque es palabra reservada en MariaDB/MySQL.
    bucket: Mapped[str] = mapped_column(String(200), primary_key=True)
    # Intentos fallidos o en curso dentro de la ventana actual.
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Inicio de la ventana de lockout_seconds en la que se cuentan los intentos.
    window_started_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Si no es nulo y es posterior al instante actual, la clave esta bloqueada hasta entonces.
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<AuthRateLimit bucket={self.bucket!r} attempts={self.attempts} "
            f"locked_until={self.locked_until!r}>"
        )


class AuthRateLimitLockout(Base):
    """
    Bloqueos seguidos de cada contador de ``auth_rate_limits``, para el bloqueo progresivo
    (``security.auth_rate_limit.progressive_lockout``, desactivado por defecto).

    Tabla aparte, y no una columna de ``auth_rate_limits``, porque la verificacion automatica del
    esquema crea tablas nuevas pero nunca anade columnas a una existente.
    """

    __tablename__ = "auth_rate_limit_lockouts"

    # Mismo valor que auth_rate_limits.bucket.
    bucket: Mapped[str] = mapped_column(String(200), primary_key=True)
    # Numero de bloqueos seguidos (sin autenticacion correcta ni 24 h de pausa entre medias).
    consecutive_lockouts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_lockout_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<AuthRateLimitLockout bucket={self.bucket!r} "
            f"consecutive_lockouts={self.consecutive_lockouts}>"
        )


class AuditLog(Base):
    """
    Registro de auditoria de eventos relevantes de seguridad de la API.

    ``action`` es un valor de texto libre pero limitado en la practica a un
    conjunto controlado de constantes (ver docstring del modulo
    ``app.services.audit_service``), por ejemplo: LOGIN_SUCCESS,
    LOGIN_FAILURE, LOGOFF, APIKEY_CREATED, APIKEY_DELETED, GROUPS_QUERY,
    PROFILE_QUERY, PROFILE_UPDATED, PROFILE_PHOTO_UPDATED, PASSWORD_CHANGED,
    PASSWORD_RESET_REQUESTED, PASSWORD_RESET_CONFIRMED, TOTP_SEED_CREATED,
    TOTP_SEED_DELETED (revocacion logica), TOTP_SEED_PERMANENTLY_DELETED (borrado fisico),
    TOTP_VERIFY_SUCCESS, TOTP_VERIFY_FAILURE, TOTP_SEED_EMAILED, TOTP_SEED_EMAIL_FAILED, AUTH_RATE_LIMITED,
    WEBAUTHN_CREDENTIAL_REGISTERED, WEBAUTHN_CREDENTIAL_REVOKED, WEBAUTHN_CREDENTIAL_DELETED,
    WEBAUTHN_VERIFY_SUCCESS, WEBAUTHN_VERIFY_FAILURE.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("idx_audit_log_username", "username"),
        Index("idx_audit_log_created_at", "created_at"),
        Index("idx_audit_log_action", "action"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    # Detalle adicional en texto libre (por ejemplo, motivo de un fallo).
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<AuditLog id={self.id} username={self.username!r} action={self.action!r} "
            f"success={self.success} created_at={self.created_at!r}>"
        )


class PasswordResetToken(Base):
    """
    Token de un solo uso para el flujo de restablecimiento de contrasena por email (ver
    ``app.routers.password_reset`` y ``app.services.password_reset_service``).

    Solo se persiste el hash HMAC-SHA256 del token (``token_hash``, calculado con
    ``app.services.security.hash_secret`` y el mismo "pepper" -- ``security.secret_key`` -- que
    protege los tokens de sesion y los secretos de API key); el valor en claro se envia
    UNICAMENTE dentro del enlace del correo y nunca se guarda en base de datos, exactamente
    igual que con los tokens de sesion (``UserSession.token_hash``) y los secretos de API key
    (``ApiKey.key_hash``). Ademas del propio hash, este token es de un SOLO uso y de vida muy
    corta (``security.password_reset.token_ttl_minutes``, 30 minutos por defecto), lo que limita
    drasticamente la ventana de exposicion de una fuga de la tabla.

    Nota de diseño: el contrato original de este endpoint sugeria un ``id`` de tipo ``TEXT``
    (UUID) como clave primaria; se ha mantenido en su lugar ``INTEGER AUTOINCREMENT`` por
    coherencia con el resto de tablas de este proyecto (``ApiKey``, ``UserSession``,
    ``AuditLog``), ya que el ``id`` nunca se expone en ninguna respuesta de la API (solo se usa
    internamente) y por tanto es un detalle de implementacion libre de adaptar a las
    convenciones ya existentes.
    """

    __tablename__ = "password_reset_tokens"
    __table_args__ = (
        Index("idx_password_reset_tokens_username", "username"),
        Index("idx_password_reset_tokens_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # SHA-256 (en hexadecimal) del token en claro. Unico y ya genera un indice implicito por la
    # restriccion UNIQUE.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)

    # Nombre de usuario LDAP (mismo valor que CurrentUser.username en el resto de la API, no el
    # DN completo) al que se aplicara el cambio de contrasena si el token se confirma.
    username: Mapped[str] = mapped_column(String(150), nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # IP de origen de la solicitud (POST /password-reset/request), unicamente con fines de
    # auditoria/deteccion de abuso; nunca se expone en ninguna respuesta de la API.
    requested_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<PasswordResetToken id={self.id} username={self.username!r} used={self.used} "
            f"expires_at={self.expires_at!r}>"
        )


class TotpSeed(Base):
    """
    Representa una semilla TOTP (contrasena de un solo uso basada en tiempo, RFC 6238) de
    autoservicio, con su propia descripcion elegida por el usuario (ver
    ``app.routers.totp``/``app.services.totp_service``).

    Un mismo usuario puede tener varias filas simultaneamente (por ejemplo, una por cada
    aplicacion autenticadora o dispositivo que use); ``POST /api/v1/auth/totp/verify`` comprueba
    un codigo recibido contra TODAS las semillas activas del usuario autenticado, no contra una
    unica semilla "la" del usuario.

    A diferencia de ``ApiKey.key_hash``/``UserSession.token_hash`` (un HASH sin retorno posible
    al valor original, suficiente porque solo hace falta COMPARAR), ``secret_encrypted``
    almacena la semilla CIFRADA (no un hash): verificar un codigo TOTP exige recalcular
    HMAC(semilla, contador_de_tiempo) en cada intento, lo que requiere poder recuperar la
    semilla en claro. Se cifra (en lugar de guardarla directamente en claro) con
    ``app.services.security.encrypt_totp_secret``, usando una clave derivada del mismo "pepper"
    de la aplicacion (``security.secret_key``) que protege el resto de secretos; sin ese pepper
    (que nunca se guarda en base de datos) una copia de esta tabla no basta para recuperar
    ninguna semilla utilizable.
    """

    __tablename__ = "totp_seeds"
    __table_args__ = (Index("idx_totp_seeds_username", "username"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    username: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)

    # Semilla TOTP cifrada (token Fernet, ver el docstring de la clase); nunca el valor en claro
    # ni un simple hash.
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)

    # Algoritmo HMAC con el que se genera/verifica el codigo para esta semilla concreta: "SHA1"
    # (por defecto, el mas soportado por las aplicaciones autenticadoras habituales), "SHA256" o
    # "SHA512". Se fija en el momento de creacion y no cambia despues: cambiar de algoritmo
    # exige generar una semilla nueva.
    algorithm: Mapped[str] = mapped_column(
        String(10), nullable=False, default="SHA1", server_default="SHA1"
    )

    digits: Mapped[int] = mapped_column(Integer, nullable=False, default=6, server_default="6")
    period_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=30, server_default="30"
    )

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    # Ultimo "contador de tiempo" (RFC 6238: numero de "time step" transcurridos desde el
    # epoch) que se ha aceptado como valido para esta semilla, y cuando. Sirve como proteccion
    # frente a reuso ("replay"): un mismo codigo, una vez aceptado, no puede volver a aceptarse
    # -- ni siquiera dentro de su propia ventana de validez -- porque
    # ``app.services.security.verify_totp`` rechaza cualquier contador menor o igual a este
    # valor (ver ``TotpService.verify_token``).
    last_used_counter: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<TotpSeed id={self.id} username={self.username!r} algorithm={self.algorithm!r} "
            f"revoked={self.revoked}>"
        )


class WebauthnCredential(Base):
    """
    Llave de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkey...) registrada por un usuario
    (ver ``app.services.webauthn_service``). Solo se guarda la clave PUBLICA: la privada nunca sale
    de la llave, asi que una copia de esta tabla no permite suplantar a nadie.

    ``credential_id`` puede medir hasta 1023 bytes (mas de 1300 caracteres en base64url), demasiado
    para un indice UNIQUE en MariaDB: se busca por ``credential_id_hash`` (SHA-256 en hexadecimal).
    """

    __tablename__ = "webauthn_credentials"
    __table_args__ = (Index("idx_webauthn_credentials_username", "username"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)

    # Id de la credencial en base64url, tal como lo devuelve el navegador.
    credential_id: Mapped[str] = mapped_column(Text, nullable=False)
    credential_id_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    # Clave publica COSE en base64url.
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    # Contador de firmas de la llave (deteccion de llaves clonadas). Hasta 2^32-1.
    sign_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    # Dominio (rp_id) para el que se registro: solo vale para ese dominio.
    rp_id: Mapped[str] = mapped_column(String(253), nullable=False)
    # Modelo de autenticador (puede ser todo ceros si la llave no lo revela).
    aaguid: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    # Formato de attestation recibido ("none", "packed", "fido-u2f"...).
    attestation_format: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    # Transportes declarados por el navegador ("usb,nfc"...), para indicarselos al pedir la llave.
    transports: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # True si la llave guarda la credencial (credencial "residente"/passkey) y por tanto sirve para
    # el acceso sin contrasena; None si el navegador no lo indico.
    discoverable: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - solo para depuracion
        return (
            f"<WebauthnCredential id={self.id} username={self.username!r} "
            f"revoked={self.revoked}>"
        )


class WebauthnModelVerification(Base):
    """
    Llaves cuyo modelo se comprobo al registrarlas: la cadena de attestation que envio la llave
    lleva a una raiz del fabricante de ESE modelo (FIDO MDS3 o
    ``attestation_root_certs_file``), y el certificado de la llave declara el mismo AAGUID.
    Sin fila, el modelo que se muestra es el que la llave dice ser, sin comprobar.

    Tabla aparte, y no una columna de ``webauthn_credentials``, porque la aplicacion solo crea las
    tablas que faltan (nunca ``ALTER``): asi la actualizacion no necesita intervencion manual.
    """

    __tablename__ = "webauthn_model_verifications"

    # webauthn_credentials.id.
    credential_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    # AAGUID comprobado (el de la llave en el momento del registro).
    aaguid: Mapped[str] = mapped_column(String(36), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class WebauthnUserHandle(Base):
    """
    Identificador opaco (``user.id`` de WebAuthn) de cada usuario. La especificacion pide que no
    contenga datos personales, porque la llave lo guarda y lo devuelve: por eso es aleatorio y no
    el nombre de usuario. En el acceso sin contrasena, la llave lo devuelve y se comprueba que
    coincide con el propietario de la credencial.
    """

    __tablename__ = "webauthn_user_handles"

    username: Mapped[str] = mapped_column(String(150), primary_key=True)
    # 32 bytes aleatorios en base64url.
    user_handle: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class WebauthnChallenge(Base):
    """
    Reto de un solo uso de una ceremonia WebAuthn (registro, segundo factor o acceso sin
    contrasena). Se borra al usarse (``DELETE`` atomico: no puede canjearse dos veces) y caduca a
    los ``security.webauthn.challenge_ttl_seconds``.
    """

    __tablename__ = "webauthn_challenges"
    __table_args__ = (Index("idx_webauthn_challenges_expires_at", "expires_at"),)

    # Identificador que se entrega al cliente para devolverlo con la respuesta de la llave.
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # Reto en base64url (lo que firma la llave, dentro de clientDataJSON).
    challenge: Mapped[str] = mapped_column(String(128), nullable=False)
    # "register", "second_factor" o "passwordless".
    purpose: Mapped[str] = mapped_column(String(20), nullable=False)
    # Usuario al que se ligo el reto (None en el acceso sin contrasena: aun no se sabe quien es).
    username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    # Origin desde el que se pidio: la respuesta de la llave debe venir exactamente de el.
    origin: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class WebauthnSession(Base):
    """
    Marca las sesiones abiertas con una llave de seguridad sin contrasena
    (``POST /api/v1/auth/webauthn/login/verify``) y las enlaza con la llave usada, igual que
    ``ApiKeySession`` con las API keys. Con fila aqui, la sesion:
      - tiene ``credential="webauthn"`` en ``CurrentUser``: para generar API keys debe enviar la
        contrasena del usuario (``current_password``);
      - deja de valer en cuanto se revoca o elimina su llave.
    """

    __tablename__ = "webauthn_sessions"
    __table_args__ = (Index("idx_webauthn_sessions_credential_id", "credential_id"),)

    # Mismo valor que user_sessions.id.
    session_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    # webauthn_credentials.id.
    credential_id: Mapped[int] = mapped_column(Integer, nullable=False)
