"""
Router de autenticacion: login, consulta de grupos LDAP, gestion de API keys
y logoff.

Todos los endpoints instancian los servicios (``LdapService``,
``ApiKeyService``, ``SessionService``) dentro de la propia funcion del
endpoint, nunca a nivel de modulo, porque dependen de una ``Session`` de
SQLAlchemy (``Depends(get_db)``) cuyo ciclo de vida debe limitarse
exclusivamente a la peticion en curso.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.config import AppConfig, get_settings
from app.core.exceptions import (
    ApiKeyNotFoundError,
    InvalidCredentialsError,
    LdapUnavailableError,
)
from app.db.session import get_db
from app.dependencies import CurrentUser, get_client_ip, get_current_user, get_ldap_service
from app.schemas.auth import (
    ApiKeyInfo,
    DeleteApiKeyResponse,
    GenerateApiKeyRequest,
    GenerateApiKeyResponse,
    GroupsResponse,
    LoginRequest,
    LoginResponse,
    LogoffResponse,
)
from app.schemas.common import ErrorResponse
from app.services.apikey_service import ApiKeyService
from app.services.audit_service import log_action
from app.services.ldap_service import LdapAuthenticationError, LdapConnectionError, LdapService
from app.services.rate_limit_service import AuthRateLimiter, clave_ip, clave_password
from app.services.session_service import SessionService

router = APIRouter(prefix="/api/v1/auth", tags=["Autenticacion"])


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Iniciar sesion",
    description=(
        "Autentica a un usuario mediante credenciales LDAP (usuario + contrasena) o "
        "mediante una API key de larga duracion previamente generada; debe indicarse "
        "exactamente uno de los dos metodos ('password' o 'api_key'). Si la "
        "autenticacion tiene exito, se crea una nueva sesion respaldada por base de "
        "datos y su token se entrega por DOS canales: como cookie de sesion httponly "
        "(igual que antes) y ademas en el cuerpo de la respuesta como 'access_token' "
        "(con 'token_type': 'bearer'). Este ultimo es el recomendado para usar el "
        "boton 'Authorize' de Swagger UI o para clientes API/programaticos que no "
        "gestionan cookies."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Peticion mal formada"},
        401: {"model": ErrorResponse, "description": "Credenciales invalidas"},
        429: {
            "model": ErrorResponse,
            "description": "Demasiados intentos fallidos (ver cabecera Retry-After)",
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> LoginResponse:
    """
    Autentica al usuario y crea una nueva sesion.

    - Si se proporciona ``password``, se autentica contra LDAP mediante
      ``LdapService.authenticate()``.
    - Si se proporciona ``api_key``, se valida la clave mediante
      ``ApiKeyService.validate_api_key()`` (que determina el usuario
      propietario) y despues se consultan sus datos de perfil en LDAP con
      ``LdapService.get_user()``.

    En ambos casos se crea una sesion con ``SessionService.create_session()``
    y se registra el resultado (exito o fallo) en la auditoria. El token en
    claro devuelto por ``create_session()`` se entrega por dos canales:
    como cookie de sesion (``response.set_cookie``, comportamiento existente
    sin cambios) y tambien como ``access_token`` en el cuerpo de la
    respuesta, para poder usarse como cabecera
    ``Authorization: Bearer <access_token>`` (boton "Authorize" de Swagger
    UI o clientes API/programaticos que no gestionan cookies).
    """
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    if not payload.password and not payload.api_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Debe proporcionar 'password' o 'api_key' para iniciar sesion.",
        )
    if payload.password and payload.api_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Debe proporcionar solo uno de 'password' o 'api_key', no ambos.",
        )

    # ApiKey.id de la clave usada en el login, o None si se usa contrasena.
    origen_api_key_id: int | None = None

    # Limite de intentos (security.auth_rate_limit): con contrasena, por usuario y por IP; con
    # API key, solo por IP (una API key no se puede adivinar, pero si probar en masa). Los
    # errores de LDAP (503) no cuentan como intento.
    limiter = AuthRateLimiter(db, settings)
    claves = (
        clave_password(payload.username) if payload.password else None,
        clave_ip(ip_address) if ip_address else None,
    )
    with limiter.intento(
        *claves, username=payload.username, ip_address=ip_address, accion="LOGIN"
    ) as intento:
        if payload.password:
            try:
                ldap_user = ldap_service.authenticate(payload.username, payload.password)
            except LdapAuthenticationError as exc:
                log_action(db, payload.username, "LOGIN_FAILURE", False, ip_address, str(exc))
                intento.fallo()
                raise InvalidCredentialsError(
                    detail="Usuario o contrasena incorrectos."
                ) from exc
            except LdapConnectionError as exc:
                log_action(db, payload.username, "LOGIN_FAILURE", False, ip_address, str(exc))
                raise LdapUnavailableError() from exc

            username = ldap_user.username
        else:
            apikey_service = ApiKeyService(db, settings)
            api_key_record = apikey_service.validate_api_key(payload.api_key)

            if api_key_record is None:
                log_action(
                    db, payload.username, "LOGIN_FAILURE", False, ip_address, "API key invalida"
                )
                intento.fallo()
                raise InvalidCredentialsError(detail="La API key proporcionada no es valida.")

            # Decision de diseno no cubierta explicitamente por el contrato: se exige que
            # el 'username' del cuerpo de la peticion coincida con el propietario real de
            # la API key, para evitar que se informe (aunque sea solo en el cuerpo de la
            # peticion) un usuario distinto del que realmente autentica la clave.
            if api_key_record.username != payload.username:
                log_action(
                    db,
                    payload.username,
                    "LOGIN_FAILURE",
                    False,
                    ip_address,
                    "La API key no pertenece al usuario indicado",
                )
                intento.fallo()
                raise InvalidCredentialsError(
                    detail="La API key proporcionada no pertenece al usuario indicado."
                )

            username = api_key_record.username
            origen_api_key_id = api_key_record.id

            try:
                ldap_user = ldap_service.get_user(username)
            except LdapConnectionError as exc:
                log_action(db, username, "LOGIN_FAILURE", False, ip_address, str(exc))
                raise LdapUnavailableError() from exc

            if ldap_user is None:
                log_action(
                    db,
                    username,
                    "LOGIN_FAILURE",
                    False,
                    ip_address,
                    "Usuario no encontrado en LDAP",
                )
                intento.fallo()
                raise InvalidCredentialsError(
                    detail="El usuario asociado a la API key no existe en el directorio LDAP."
                )
        intento.exito()

    session_service = SessionService(db, settings)
    # Si el login se hizo con API key, la sesion queda enlazada a ella: no podra generar API
    # keys y dejara de valer cuando la clave se revoque o caduque (ver ApiKeySession).
    session_record, token = session_service.create_session(
        username,
        ip_address,
        user_agent,
        api_key_id=origen_api_key_id,
    )

    session_cfg = settings.api.session
    response.set_cookie(
        key=session_cfg.cookie_name,
        value=token,
        max_age=session_cfg.timeout_minutes * 60,
        httponly=session_cfg.cookie_httponly,
        secure=session_cfg.cookie_secure,
        samesite=session_cfg.cookie_samesite,
        path="/",
    )

    log_action(db, username, "LOGIN_SUCCESS", True, ip_address)

    return LoginResponse(
        username=username,
        display_name=ldap_user.display_name,
        email=ldap_user.email,
        session_expires_at=session_record.expires_at,
        access_token=token,
        token_type="bearer",
    )


@router.get(
    "/groups",
    response_model=GroupsResponse,
    summary="Consultar los grupos LDAP del usuario autenticado",
    description=(
        "Devuelve los nombres (CN) de los grupos LDAP a los que pertenece el usuario "
        "actualmente autenticado, ya sea mediante cookie de sesion o mediante API key."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def get_user_groups(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> GroupsResponse:
    """Consulta en LDAP los grupos del usuario autenticado y registra la consulta en auditoria."""
    ip_address = get_client_ip(request)

    try:
        groups = ldap_service.get_user_groups(current_user.username)
    except LdapConnectionError as exc:
        raise LdapUnavailableError() from exc

    log_action(db, current_user.username, "GROUPS_QUERY", True, ip_address)

    return GroupsResponse(username=current_user.username, groups=groups)


@router.post(
    "/apikeys",
    response_model=GenerateApiKeyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generar una nueva API key",
    description=(
        "Genera una nueva API key de larga duracion para el usuario autenticado. "
        "IMPORTANTE: el valor completo de la clave (campo 'api_key') solo se muestra "
        "en esta respuesta y no puede recuperarse mas adelante; guardelo de forma "
        "segura de inmediato. Este endpoint solo puede invocarse con una sesion "
        "iniciada con usuario y contrasena: ni con una API key ni con una sesion "
        "obtenida haciendo login con una API key, para evitar que una clave pueda "
        "generar otras claves de forma encadenada. Con una sesion abierta con una llave "
        "de seguridad sin contrasena hay que enviar ademas 'current_password': generar "
        "una API key exige siempre haber demostrado la contrasena."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "No autenticado, o 'current_password' incorrecta",
        },
        403: {
            "model": ErrorResponse,
            "description": (
                "Una API key no puede utilizarse para generar otra API key, o falta "
                "'current_password' en una sesion abierta con llave de seguridad"
            ),
        },
        429: {"model": ErrorResponse, "description": "Demasiados intentos fallidos"},
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def generate_api_key(
    payload: GenerateApiKeyRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> GenerateApiKeyResponse:
    """Crea una nueva API key para el usuario autenticado mediante sesion (cookie)."""
    # Se comprueba la credencial ORIGINAL, no el transporte: una sesion obtenida canjeando una
    # API key en /login tambien llega como auth_method="session" (ver CurrentUser.credential).
    if current_user.credential == "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Una API key no puede utilizarse para generar otra API key. "
                "Inicie sesion con su usuario y contrasena para poder generar claves."
            ),
        )

    ip_address = get_client_ip(request)

    # Sesion abierta con una llave de seguridad sin contrasena: generar una API key (acceso de
    # meses, sin segundo factor) exige demostrar tambien la contrasena.
    if current_user.credential == "webauthn":
        if not payload.current_password:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Has entrado con una llave de seguridad: para generar una API key indica "
                    "tambien tu contrasena ('current_password')."
                ),
            )
        with AuthRateLimiter(db, settings).intento(
            clave_password(current_user.username),
            username=current_user.username,
            ip_address=ip_address,
            accion="APIKEY_CREATED",
        ) as intento:
            try:
                ldap_service.authenticate(current_user.username, payload.current_password)
            except LdapAuthenticationError as exc:
                log_action(
                    db, current_user.username, "APIKEY_CREATED", False, ip_address,
                    "Contrasena actual incorrecta",
                )
                intento.fallo()
                raise InvalidCredentialsError(
                    detail="La contrasena actual no es correcta."
                ) from exc
            except LdapConnectionError as exc:
                raise LdapUnavailableError() from exc
            intento.exito()

    apikey_service = ApiKeyService(db, settings)
    record, full_key = apikey_service.create_api_key(
        username=current_user.username,
        description=payload.description,
        expiration_months=payload.expiration_months,
    )

    log_action(
        db,
        current_user.username,
        "APIKEY_CREATED",
        True,
        ip_address,
        f"key_id={record.key_id}",
    )

    return GenerateApiKeyResponse(
        key_id=record.key_id,
        api_key=full_key,
        expires_at=record.expires_at,
        description=record.description,
    )


@router.get(
    "/apikeys",
    response_model=list[ApiKeyInfo],
    summary="Listar las API keys del usuario autenticado",
    description=(
        "Devuelve el historico completo (vigentes, caducadas y revocadas) de API keys "
        "generadas por el usuario autenticado. Nunca se incluye el secreto de ninguna "
        "clave, que en cualquier caso no se conserva en el servidor tras su creacion."
    ),
    responses={401: {"model": ErrorResponse, "description": "No autenticado"}},
)
def list_api_keys(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> list[ApiKeyInfo]:
    """Lista las API keys del usuario autenticado."""
    apikey_service = ApiKeyService(db, settings)
    records = apikey_service.list_api_keys(current_user.username)
    return [ApiKeyInfo.model_validate(record) for record in records]


@router.delete(
    "/apikeys/{key_id}",
    response_model=DeleteApiKeyResponse,
    summary="Revocar una API key",
    description=(
        "Revoca (invalida) la API key indicada, siempre que exista y pertenezca al "
        "usuario autenticado. Una vez revocada, la clave deja de poder usarse para "
        "autenticarse, aunque su registro se conserva en el historico."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "La API key no existe o no pertenece al usuario autenticado",
        },
    },
)
def revoke_api_key(
    key_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> DeleteApiKeyResponse:
    """Revoca una API key propiedad del usuario autenticado."""
    ip_address = get_client_ip(request)
    apikey_service = ApiKeyService(db, settings)
    revoked = apikey_service.revoke_api_key(key_id, current_user.username)

    if not revoked:
        raise ApiKeyNotFoundError()

    log_action(
        db,
        current_user.username,
        "APIKEY_DELETED",
        True,
        ip_address,
        f"key_id={key_id}",
    )

    return DeleteApiKeyResponse(
        key_id=key_id,
        revoked=True,
        message="La API key se ha revocado correctamente.",
    )


@router.post(
    "/logoff",
    response_model=LogoffResponse,
    summary="Cerrar sesion",
    description=(
        "Invalida TODAS las sesiones activas del usuario autenticado (no solo la "
        "sesion actual) y elimina la cookie de sesion del navegador."
    ),
    responses={401: {"model": ErrorResponse, "description": "No autenticado"}},
)
def logoff(
    request: Request,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> LogoffResponse:
    """Invalida todas las sesiones del usuario autenticado y borra la cookie de sesion."""
    ip_address = get_client_ip(request)
    session_service = SessionService(db, settings)
    invalidated_count = session_service.invalidate_all_user_sessions(current_user.username)

    session_cfg = settings.api.session
    response.delete_cookie(key=session_cfg.cookie_name, path="/")

    log_action(
        db,
        current_user.username,
        "LOGOFF",
        True,
        ip_address,
        f"sesiones_invalidadas={invalidated_count}",
    )

    return LogoffResponse(message="Sesion cerrada correctamente.")
