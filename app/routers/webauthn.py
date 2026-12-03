"""
Router de llaves de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkeys...).

Es opcional y nunca sustituye a lo existente (``security.webauthn.enabled``, desactivado por
defecto): quien no tenga llave sigue entrando con contrasena, TOTP o API key.

- Gestion (con sesion): registrar, listar, revocar y eliminar llaves. Registrar exige SIEMPRE la
  contrasena actual: una sesion robada no basta para anadir la llave de un atacante.
- Segundo factor (con sesion): ``/assertion/options`` + ``/assertion/verify``, el equivalente a
  ``POST /totp/verify`` con una llave. Lo usa authservice en su paso de verificacion.
- Acceso sin contrasena (publico): ``/login/options`` + ``/login/verify``. La llave identifica al
  usuario y exige PIN o biometria; abre una sesion igual que ``POST /login``.

Igual que en el resto de routers, los servicios se instancian dentro de cada endpoint.
"""

from __future__ import annotations

import logging

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from sqlalchemy.orm import Session

from app.config import AppConfig, get_settings
from app.core.exceptions import (
    InvalidCredentialsError,
    LdapUnavailableError,
    WebauthnCredentialNotFoundError,
    WebauthnDisabledError,
)
from app.db.models import WebauthnCredential
from app.db.session import get_db
from app.dependencies import CurrentUser, get_client_ip, get_current_user, get_ldap_service
from app.schemas.auth import LoginResponse
from app.schemas.common import ErrorResponse
from app.schemas.webauthn import (
    DeleteWebauthnCredentialResponse,
    PermanentlyDeleteWebauthnCredentialResponse,
    WebauthnConfigResponse,
    WebauthnCredentialInfo,
    WebauthnOptionsRequest,
    WebauthnOptionsResponse,
    WebauthnRegisterRequest,
    WebauthnRegistrationOptionsRequest,
    WebauthnVerifyRequest,
    WebauthnVerifyResponse,
)
from app.services.audit_service import log_action
from app.services.email_service import EmailService, EmailServiceError
from app.services.ldap_service import LdapAuthenticationError, LdapConnectionError, LdapService
from app.services.rate_limit_service import (
    AuthRateLimiter,
    clave_ip,
    clave_password,
    clave_webauthn,
)
from app.services.session_service import SessionService
from app.services.webauthn_service import (
    WebauthnBusyError,
    WebauthnCredentialLimitExceededError,
    WebauthnNoCredentialsError,
    WebauthnOriginNotAllowedError,
    WebauthnService,
    WebauthnVerificationError,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/auth/webauthn", tags=["Llaves de seguridad (WebAuthn)"])

_RESPUESTA_NO_ACTIVO = {
    404: {"model": ErrorResponse, "description": "Llaves de seguridad no activadas"},
}


def _exigir_activo(settings: AppConfig) -> None:
    if not settings.security.webauthn.enabled:
        raise WebauthnDisabledError()


def _rechazar_api_key(current_user: CurrentUser, accion: str) -> None:
    # Una API key filtrada (dura meses) no debe poder tocar las llaves, que son
    # tambien el medio de recuperar la cuenta.
    if current_user.credential == "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Una API key no puede {accion} llaves de seguridad.",
        )


def _origin_no_permitido(exc: WebauthnOriginNotAllowedError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/config",
    response_model=WebauthnConfigResponse,
    summary="Consultar si las llaves de seguridad estan activadas",
    description=(
        "Endpoint publico: indica a los clientes (selfservice, authservice) si deben ofrecer "
        "las llaves de seguridad y el acceso sin contrasena."
    ),
)
def get_webauthn_config(settings: AppConfig = Depends(get_settings)) -> WebauthnConfigResponse:
    cfg = settings.security.webauthn
    return WebauthnConfigResponse(
        enabled=cfg.enabled,
        passwordless_enabled=cfg.enabled and cfg.passwordless_enabled,
        rp_id=cfg.rp_id if cfg.enabled else None,
    )


# ---------------------------------------------------------------------------
# Gestion de llaves
# ---------------------------------------------------------------------------


@router.post(
    "/credentials/options",
    response_model=WebauthnOptionsResponse,
    summary="Iniciar el registro de una llave de seguridad",
    description=(
        "Comprueba la contrasena actual del usuario y devuelve las opciones para "
        "navigator.credentials.create(). La respuesta de la llave se envia despues a "
        "POST /credentials con el mismo 'challenge_id'. No admite API keys ni sesiones abiertas "
        "con una API key."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Origin no autorizado o limite de llaves"},
        401: {"model": ErrorResponse, "description": "No autenticado o contrasena incorrecta"},
        403: {"model": ErrorResponse, "description": "Autenticado con una API key"},
        429: {"model": ErrorResponse, "description": "Demasiados intentos fallidos"},
        503: {"model": ErrorResponse, "description": "Directorio LDAP no disponible"},
        **_RESPUESTA_NO_ACTIVO,
    },
)
def registration_options(
    payload: WebauthnRegistrationOptionsRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> WebauthnOptionsResponse:
    _exigir_activo(settings)
    if current_user.credential == "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Una API key no puede registrar llaves de seguridad.",
        )

    ip_address = get_client_ip(request)
    service = WebauthnService(db, settings)
    try:
        service.check_origin(payload.origin)
    except WebauthnOriginNotAllowedError as exc:
        raise _origin_no_permitido(exc) from exc

    # Mismo contador que el login: se adivina el mismo secreto.
    with AuthRateLimiter(db, settings).intento(
        clave_password(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="WEBAUTHN_CREDENTIAL_REGISTERED",
    ) as intento:
        try:
            ldap_user = ldap_service.authenticate(current_user.username, payload.current_password)
        except LdapAuthenticationError as exc:
            log_action(
                db, current_user.username, "WEBAUTHN_CREDENTIAL_REGISTERED", False, ip_address,
                "Contrasena actual incorrecta",
            )
            intento.fallo()
            raise InvalidCredentialsError(detail="La contrasena actual no es correcta.") from exc
        except LdapConnectionError as exc:
            raise LdapUnavailableError() from exc
        intento.exito()

    try:
        challenge_id, opciones = service.registration_options(
            current_user.username, ldap_user.display_name, payload.origin
        )
    except WebauthnCredentialLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return WebauthnOptionsResponse(challenge_id=challenge_id, public_key=opciones)


@router.post(
    "/credentials",
    response_model=WebauthnCredentialInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Completar el registro de una llave de seguridad",
    description=(
        "Verifica la respuesta de navigator.credentials.create() y guarda la llave. Si el "
        "usuario tiene correo en LDAP y hay SMTP configurado, se le avisa por correo."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Respuesta de la llave no valida"},
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Autenticado con una API key"},
        **_RESPUESTA_NO_ACTIVO,
    },
)
def register_credential(
    payload: WebauthnRegisterRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> WebauthnCredentialInfo:
    _exigir_activo(settings)
    if current_user.credential == "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Una API key no puede registrar llaves de seguridad.",
        )
    ip_address = get_client_ip(request)
    service = WebauthnService(db, settings)
    try:
        llave = service.register(
            current_user.username, payload.challenge_id, payload.credential, payload.description
        )
    except WebauthnVerificationError as exc:
        log_action(
            db, current_user.username, "WEBAUTHN_CREDENTIAL_REGISTERED", False, ip_address,
            str(exc),
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    log_action(
        db, current_user.username, "WEBAUTHN_CREDENTIAL_REGISTERED", True, ip_address,
        f"credential_id={llave.id},aaguid={llave.aaguid},fmt={llave.attestation_format}",
    )
    if settings.smtp.host:
        background_tasks.add_task(
            _avisar_llave_registrada, settings, current_user.username, llave.description
        )
    return _info(service, llave)


def _avisar_llave_registrada(settings: AppConfig, username: str, description: str) -> None:
    """
    Aviso por correo de llave nueva, en segundo plano: abre su propia conexion LDAP y nunca
    propaga errores (el registro ya esta hecho; un fallo solo queda en el log).
    """
    ldap_service = LdapService(settings.ldap)
    try:
        ldap_user = ldap_service.get_user(username)
        if ldap_user is None or not ldap_user.email:
            return
        EmailService(settings.smtp).send_webauthn_registered_email(ldap_user.email, description)
    except (LdapConnectionError, EmailServiceError) as exc:
        logger.warning("No se ha podido avisar por correo de la llave nueva de %s: %s", username, exc)
    except Exception:  # noqa: BLE001 - tarea en segundo plano: no debe romper nada
        logger.exception("Error inesperado al avisar por correo de una llave nueva")
    finally:
        ldap_service.close()


@router.get(
    "/credentials",
    response_model=list[WebauthnCredentialInfo],
    summary="Listar las llaves de seguridad del usuario autenticado",
    description="Historico completo (activas y revocadas).",
    responses={401: {"model": ErrorResponse, "description": "No autenticado"}},
)
def list_credentials(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> list[WebauthnCredentialInfo]:
    service = WebauthnService(db, settings)
    return [_info(service, llave) for llave in service.list_credentials(current_user.username)]


def _info(service: WebauthnService, llave: WebauthnCredential) -> WebauthnCredentialInfo:
    model, warning = service.model_info(llave.aaguid)
    return WebauthnCredentialInfo.model_validate(llave).model_copy(
        update={
            "model": model,
            "model_warning": warning,
            "model_verified": model is not None and service.is_model_verified(llave),
        }
    )


@router.delete(
    "/credentials/{credential_id}",
    response_model=DeleteWebauthnCredentialResponse,
    summary="Revocar una llave de seguridad",
    description=(
        "La llave deja de servir para entrar (y se cierran las sesiones abiertas con ella), "
        "aunque se conserva en el historico."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Autenticado con una API key"},
        404: {"model": ErrorResponse, "description": "La llave no existe o no es del usuario"},
    },
)
def revoke_credential(
    credential_id: int,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> DeleteWebauthnCredentialResponse:
    _rechazar_api_key(current_user, "revocar")
    service = WebauthnService(db, settings)
    if not service.revoke(current_user.username, credential_id):
        raise WebauthnCredentialNotFoundError()
    log_action(
        db, current_user.username, "WEBAUTHN_CREDENTIAL_REVOKED", True,
        get_client_ip(request), f"credential_id={credential_id}",
    )
    return DeleteWebauthnCredentialResponse(
        id=credential_id, revoked=True, message="La llave de seguridad se ha revocado."
    )


@router.delete(
    "/credentials/{credential_id}/permanent",
    response_model=PermanentlyDeleteWebauthnCredentialResponse,
    summary="Eliminar definitivamente una llave de seguridad",
    description="Borra la llave del historico. No se puede deshacer.",
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Autenticado con una API key"},
        404: {"model": ErrorResponse, "description": "La llave no existe o no es del usuario"},
    },
)
def delete_credential_permanently(
    credential_id: int,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> PermanentlyDeleteWebauthnCredentialResponse:
    _rechazar_api_key(current_user, "eliminar")
    service = WebauthnService(db, settings)
    if not service.delete_permanently(current_user.username, credential_id):
        raise WebauthnCredentialNotFoundError()
    log_action(
        db, current_user.username, "WEBAUTHN_CREDENTIAL_DELETED", True,
        get_client_ip(request), f"credential_id={credential_id}",
    )
    return PermanentlyDeleteWebauthnCredentialResponse(
        id=credential_id, deleted=True, message="La llave de seguridad se ha eliminado."
    )


# ---------------------------------------------------------------------------
# Segundo factor
# ---------------------------------------------------------------------------


@router.post(
    "/assertion/options",
    response_model=WebauthnOptionsResponse,
    summary="Pedir la llave como segundo factor",
    description=(
        "Devuelve las opciones para navigator.credentials.get() con las llaves activas del "
        "usuario autenticado. 404 si no tiene ninguna (el cliente no debe ofrecer la llave)."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Origin no autorizado"},
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "Llaves no activadas o el usuario no tiene ninguna",
        },
    },
)
def second_factor_options(
    payload: WebauthnOptionsRequest,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> WebauthnOptionsResponse:
    _exigir_activo(settings)
    service = WebauthnService(db, settings)
    try:
        challenge_id, opciones = service.second_factor_options(
            current_user.username, payload.origin
        )
    except WebauthnOriginNotAllowedError as exc:
        raise _origin_no_permitido(exc) from exc
    except WebauthnNoCredentialsError as exc:
        raise WebauthnCredentialNotFoundError(detail=str(exc)) from exc
    return WebauthnOptionsResponse(challenge_id=challenge_id, public_key=opciones)


@router.post(
    "/assertion/verify",
    response_model=WebauthnVerifyResponse,
    summary="Verificar la llave como segundo factor",
    description=(
        "Equivalente a POST /totp/verify con una llave de seguridad: comprueba la respuesta de "
        "navigator.credentials.get() contra las llaves activas del usuario autenticado. Una "
        "respuesta no valida devuelve 200 con 'valid': false; tras varios fallos seguidos "
        "(security.auth_rate_limit), 429."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        429: {"model": ErrorResponse, "description": "Demasiados intentos fallidos"},
        **_RESPUESTA_NO_ACTIVO,
    },
)
def second_factor_verify(
    payload: WebauthnVerifyRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> WebauthnVerifyResponse:
    _exigir_activo(settings)
    ip_address = get_client_ip(request)
    service = WebauthnService(db, settings)

    with AuthRateLimiter(db, settings).intento(
        clave_webauthn(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="WEBAUTHN_VERIFY",
    ) as intento:
        try:
            llave, user_verified = service.verify_second_factor(
                current_user.username, payload.challenge_id, payload.credential
            )
        except WebauthnVerificationError as exc:
            intento.fallo()
            log_action(
                db, current_user.username, "WEBAUTHN_VERIFY_FAILURE", False, ip_address, str(exc)
            )
            return WebauthnVerifyResponse(valid=False, message=str(exc))
        intento.exito()

    log_action(
        db, current_user.username, "WEBAUTHN_VERIFY_SUCCESS", True, ip_address,
        f"credential_id={llave.id}",
    )
    return WebauthnVerifyResponse(
        valid=True,
        credential_id=llave.id,
        description=llave.description,
        user_verified=user_verified,
        message="La llave de seguridad es valida.",
    )


# ---------------------------------------------------------------------------
# Acceso sin contrasena
# ---------------------------------------------------------------------------


def _exigir_sin_contrasena(settings: AppConfig) -> None:
    _exigir_activo(settings)
    if not settings.security.webauthn.passwordless_enabled:
        raise WebauthnDisabledError(
            detail="El acceso sin contrasena con llave de seguridad no esta activado."
        )


@router.post(
    "/login/options",
    response_model=WebauthnOptionsResponse,
    summary="Iniciar un acceso sin contrasena con llave de seguridad",
    description=(
        "Endpoint publico. Devuelve las opciones para navigator.credentials.get() sin lista de "
        "llaves (la llave ofrece las que guarda para este dominio) y con PIN o biometria "
        "obligatorios."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Origin no autorizado"},
        404: {"model": ErrorResponse, "description": "Acceso sin contrasena no activado"},
    },
)
def passwordless_options(
    payload: WebauthnOptionsRequest,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> WebauthnOptionsResponse:
    _exigir_sin_contrasena(settings)
    service = WebauthnService(db, settings)
    try:
        challenge_id, opciones = service.passwordless_options(payload.origin)
    except WebauthnOriginNotAllowedError as exc:
        raise _origin_no_permitido(exc) from exc
    except WebauthnBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)
        ) from exc
    return WebauthnOptionsResponse(challenge_id=challenge_id, public_key=opciones)


@router.post(
    "/login/verify",
    response_model=LoginResponse,
    summary="Completar un acceso sin contrasena con llave de seguridad",
    description=(
        "Endpoint publico. Verifica la respuesta de navigator.credentials.get() y, si es valida "
        "y el usuario sigue existiendo en LDAP (con 'ldap.user_search_filter'), abre una sesion "
        "igual que POST /login: cookie y 'access_token'. Esa sesion deja de valer si se revoca "
        "la llave, y para generar API keys debe enviar la contrasena del usuario."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "Llave no valida o usuario inexistente"},
        404: {"model": ErrorResponse, "description": "Acceso sin contrasena no activado"},
        429: {"model": ErrorResponse, "description": "Demasiados intentos fallidos"},
        503: {"model": ErrorResponse, "description": "Directorio LDAP no disponible"},
    },
)
def passwordless_verify(
    payload: WebauthnVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> LoginResponse:
    _exigir_sin_contrasena(settings)
    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    service = WebauthnService(db, settings)

    # Solo por IP: hasta verificar la llave no se sabe de que usuario es.
    with AuthRateLimiter(db, settings).intento(
        clave_ip(ip_address) if ip_address else None,
        username=None,
        ip_address=ip_address,
        accion="LOGIN",
    ) as intento:
        try:
            llave = service.verify_passwordless(payload.challenge_id, payload.credential)
        except WebauthnVerificationError as exc:
            intento.fallo()
            log_action(db, None, "LOGIN_FAILURE", False, ip_address, f"method=webauthn: {exc}")
            raise InvalidCredentialsError(detail=str(exc)) from exc

        username = llave.username
        try:
            ldap_user = ldap_service.get_user(username)
        except LdapConnectionError as exc:
            log_action(db, username, "LOGIN_FAILURE", False, ip_address, f"method=webauthn: {exc}")
            raise LdapUnavailableError() from exc
        if ldap_user is None:
            # Usuario eliminado del directorio, o excluido por ldap.user_search_filter (p. ej.
            # una cuenta bloqueada): la llave no basta para entrar.
            log_action(
                db, username, "LOGIN_FAILURE", False, ip_address,
                "method=webauthn: usuario no encontrado en LDAP",
            )
            intento.fallo()
            raise InvalidCredentialsError(detail="El usuario de esta llave no esta disponible.")
        intento.exito()

    session_record, token = SessionService(db, settings).create_session(
        ldap_user.username, ip_address, user_agent, webauthn_credential_id=llave.id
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
    log_action(
        db, ldap_user.username, "LOGIN_SUCCESS", True, ip_address,
        f"method=webauthn credential_id={llave.id}",
    )
    return LoginResponse(
        username=ldap_user.username,
        display_name=ldap_user.display_name,
        email=ldap_user.email,
        session_expires_at=session_record.expires_at,
        access_token=token,
        token_type="bearer",
    )

