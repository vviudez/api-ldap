"""
Router del flujo de restablecimiento de contrasena por email: dos endpoints PUBLICOS (sin
autenticacion previa -- el propio token de un solo uso hace de credencial en
``POST /password-reset/confirm``), bajo el mismo prefijo que el resto de autenticacion
(``app.routers.auth``).

Diferencia clave con ``POST /api/v1/auth/password`` (``app.routers.profile``): ese endpoint
exige la contrasena ACTUAL y hace bind como el propio usuario (las ACL de autoservicio del
directorio autorizan el cambio). Este flujo es para cuando el usuario NO TIENE la contrasena
actual (la ha olvidado), asi que el cambio se hace necesariamente con una cuenta de servicio con
permiso de escritura sobre ``userPassword`` de otros usuarios (ver
``LdapService.reset_password_as_service``), nunca con las ACL de autoservicio.

Proteccion contra enumeracion de usuarios (ver docs/SECURITY.md): ``POST .../request`` responde
SIEMPRE 202 con el mismo mensaje generico, exista o no el email en LDAP y se haya superado o no
el limite de solicitudes. Nunca hay una respuesta distinguible entre esos casos.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import AppConfig, get_settings
from app.core.exceptions import LdapUnavailableError
from app.core.time import utcnow
from app.db.session import SessionLocal, get_db
from app.dependencies import get_client_ip, get_ldap_service
from app.schemas.common import ErrorResponse
from app.schemas.password_reset import (
    PasswordResetConfirmRequest,
    PasswordResetConfirmResponse,
    PasswordResetRequestRequest,
    PasswordResetRequestResponse,
)
from app.services.apikey_service import ApiKeyService
from app.services.audit_service import count_recent_actions_by_ip, log_action
from app.services.email_service import EmailService, EmailServiceError
from app.services.ldap_service import (
    LdapAuthenticationError,
    LdapConnectionError,
    LdapPasswordPolicyError,
    LdapPermissionError,
    LdapService,
)
from app.services.password_reset_service import (
    PasswordResetService,
    PasswordResetTokenInvalidError,
)
from app.services.session_service import SessionService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/auth", tags=["Restablecimiento de contrasena"])

# Mensaje generico devuelto SIEMPRE por POST /password-reset/request, exista o no el email en
# LDAP y se haya superado o no el limite de solicitudes: es la proteccion contra enumeracion de
# usuarios (ver docstring del modulo y docs/SECURITY.md). Se define como constante para
# garantizar, literalmente al nivel del propio codigo, que los distintos caminos del endpoint no
# puedan devolver mensajes ligeramente distintos entre si.
_MENSAJE_GENERICO_SOLICITUD = (
    "Si el correo indicado existe en nuestro directorio, recibiras en breve un enlace para "
    "restablecer tu contrasena."
)

# Detalle generico devuelto SIEMPRE por POST /password-reset/confirm para cualquier motivo de
# rechazo relacionado con el propio token (inexistente, caducado o ya usado): un UNICO codigo/
# mensaje para los tres casos, para no dar pistas a quien intente adivinar o reutilizar tokens
# ajenos (ver docs/SECURITY.md).
_DETALLE_TOKEN_INVALIDO = "El enlace de restablecimiento no es valido o ha caducado."


@router.post(
    "/password-reset/request",
    response_model=PasswordResetRequestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Solicitar un restablecimiento de contrasena por email",
    description=(
        "Endpoint PUBLICO (sin autenticacion). El usuario indica su email; si existe en LDAP y "
        "no se ha superado el limite de solicitudes, se le envia un correo con un enlace de un "
        "solo uso para restablecer su contrasena. SIEMPRE responde 202 con el mismo mensaje "
        "generico, exista o no el email y se haya superado o no el limite -- es la proteccion "
        "contra enumeracion de usuarios. No existe un 404 para 'email no encontrado': eso es "
        "exactamente lo que no se debe revelar. El correo se envia despues de responder, de "
        "modo que ni el tiempo de respuesta ni un fallo del servidor SMTP lo delatan (el "
        "resultado del envio queda en la auditoria)."
    ),
    responses={
        503: {
            "model": ErrorResponse,
            "description": "El directorio LDAP no esta disponible",
        },
    },
)
def request_password_reset(
    payload: PasswordResetRequestRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> PasswordResetRequestResponse:
    """
    Busca ``payload.email`` en LDAP y, si existe y no se ha superado el limite de solicitudes,
    genera un token de un solo uso y envia el correo con el enlace de restablecimiento.

    Registra SIEMPRE una entrada de auditoria con la accion ``PASSWORD_RESET_REQUESTED``
    (exista o no el email, se haya limitado o no la solicitud), precisamente para que el
    limite de tasa por IP (``count_recent_actions_by_ip``) pueda contar tambien los intentos
    contra emails inexistentes -- de lo contrario, alguien podria probar emails al azar sin
    limite alguno, ya que no se crearia ningun ``PasswordResetToken`` para ellos.
    """
    ip_address = get_client_ip(request)
    reset_config = settings.security.password_reset

    try:
        ldap_user = ldap_service.get_user_by_email(payload.email, reset_config.email_attribute)
    except LdapConnectionError as exc:
        log_action(
            db, None, "PASSWORD_RESET_REQUESTED", False, ip_address,
            f"Directorio LDAP no disponible: {exc}",
        )
        raise LdapUnavailableError() from exc

    if ldap_user is None:
        log_action(
            db, None, "PASSWORD_RESET_REQUESTED", False, ip_address,
            "Ningun usuario en LDAP coincide con el email indicado",
        )
        return PasswordResetRequestResponse(message=_MENSAJE_GENERICO_SOLICITUD)

    username = ldap_user.username
    password_reset_service = PasswordResetService(db, settings)

    # Limitacion de tasa: por email (el usuario resuelto) y por IP de origen, cada una con su
    # propio limite/ventana configurados. Si se supera cualquiera de los dos, se sigue
    # respondiendo 202 con el MISMO mensaje generico -- nunca se revela que se ha limitado --
    # simplemente no se crea ningun token ni se envia ningun correo, y queda registrado en
    # auditoria para poder detectar el abuso internamente.
    limite_superado = (
        password_reset_service.count_recent_tokens_for_username(username)
        >= reset_config.rate_limit_per_email
    )

    if not limite_superado and ip_address:
        desde = utcnow() - timedelta(minutes=reset_config.rate_limit_window_minutes)
        if (
            count_recent_actions_by_ip(db, "PASSWORD_RESET_REQUESTED", ip_address, desde)
            >= reset_config.rate_limit_per_ip
        ):
            limite_superado = True

    if limite_superado:
        log_action(
            db, username, "PASSWORD_RESET_REQUESTED", False, ip_address,
            "Limite de solicitudes de restablecimiento superado",
        )
        return PasswordResetRequestResponse(message=_MENSAJE_GENERICO_SOLICITUD)

    token = password_reset_service.create_token(username, ip_address)
    reset_link = f"{settings.frontend.public_url}/reset-password?token={token}"

    # El correo se envia DESPUES de responder (BackgroundTasks). Si se enviase aqui, la respuesta
    # tardaria cientos de milisegundos mas cuando el email existe (negociacion SMTP) que cuando
    # no existe, y un fallo del SMTP daria 503 en lugar de 202: en ambos casos se podria saber
    # si un email esta registrado. El resultado del envio queda en la auditoria.
    background_tasks.add_task(
        _enviar_correo_de_restablecimiento,
        settings,
        payload.email,
        reset_link,
        username,
        ip_address,
    )

    return PasswordResetRequestResponse(message=_MENSAJE_GENERICO_SOLICITUD)


def _enviar_correo_de_restablecimiento(
    settings: AppConfig,
    email: str,
    reset_link: str,
    username: str,
    ip_address: str | None,
) -> None:
    """
    Envia el correo de restablecimiento y registra el resultado en la auditoria
    (``PASSWORD_RESET_REQUESTED``). Se ejecuta en segundo plano, tras enviar la respuesta: por eso
    abre su propia sesion de base de datos (FastAPI ya ha cerrado la de la peticion) y nunca
    propaga errores (no hay a quien devolverselos; un fallo del SMTP queda en la auditoria y en
    el log).
    """
    db = SessionLocal()
    try:
        try:
            EmailService(settings.smtp).send_password_reset_email(
                email, reset_link, settings.security.password_reset.token_ttl_minutes
            )
        except EmailServiceError as exc:
            logger.error("No se ha podido enviar el correo de restablecimiento: %s", exc)
            log_action(
                db, username, "PASSWORD_RESET_REQUESTED", False, ip_address,
                f"Envio de correo fallido: {exc}",
            )
            return
        log_action(db, username, "PASSWORD_RESET_REQUESTED", True, ip_address)
    except Exception:  # noqa: BLE001 - tarea en segundo plano: no debe romper nada
        logger.exception("Error inesperado al enviar el correo de restablecimiento")
    finally:
        db.close()


@router.post(
    "/password-reset/confirm",
    response_model=PasswordResetConfirmResponse,
    summary="Confirmar un restablecimiento de contrasena con el token recibido por email",
    description=(
        "Endpoint PUBLICO (sin autenticacion): el token de un solo uso recibido por email hace "
        "de credencial. Si es valido, fuerza el cambio de contrasena en LDAP con la cuenta de "
        "servicio de restablecimiento (nunca bind como el propio usuario, a diferencia de "
        "POST /password), invalida TODAS las sesiones activas del usuario (un reseteo por "
        "perdida de contrasena es un escenario de recuperacion de cuenta: cualquier sesion "
        "previa podria estar comprometida), revoca TODAS sus API keys (por el mismo motivo: una "
        "clave creada con la contrasena comprometida seguiria dando acceso) y marca el token "
        "como usado. Se usa deliberadamente "
        "un unico codigo (400) para 'token invalido/caducado/usado', para "
        "'new_password distinta de new_password_confirmation' y para 'LDAP rechaza la nueva "
        "contrasena por politica', en lugar de distinguirlos, para no dar pistas adicionales a "
        "quien intente adivinar tokens ajenos."
    ),
    responses={
        400: {
            "model": ErrorResponse,
            "description": (
                "Token invalido/caducado/usado, confirmacion de contrasena no coincidente, o "
                "LDAP rechaza la nueva contrasena por su politica"
            ),
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def confirm_password_reset(
    payload: PasswordResetConfirmRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> PasswordResetConfirmResponse:
    """
    Valida ``payload.token``, comprueba la confirmacion de la nueva contrasena, fuerza el
    cambio en LDAP con la cuenta de servicio de restablecimiento, invalida todas las sesiones
    del usuario y marca el token como usado.

    Orden deliberado de las comprobaciones (importante para la experiencia del usuario y para
    la semantica de "un solo uso" del token):

    1. Confirmacion de contrasena (``new_password`` == ``new_password_confirmation``) ANTES de
       tocar el token: si no coinciden, se rechaza con 400 sin consumir el token, para que el
       usuario pueda corregir un simple error de tecleo y reenviar la misma peticion con el
       MISMO token, sin necesidad de solicitar un enlace nuevo.
    2. Validacion y consumo del token (``PasswordResetService.validate_and_consume_token``):
       marca el token como usado INMEDIATAMENTE si es valido, ANTES de intentar el cambio en
       LDAP, de forma que, aunque el paso 3 fallara por cualquier motivo, el token quede
       igualmente invalidado (mejor pedir un enlace nuevo que permitir reintentos con el mismo).
    3. Cambio de contrasena en LDAP con la cuenta de servicio de restablecimiento.
    4. Revocacion de todas las API keys del usuario
       (``ApiKeyService.revoke_all_user_api_keys``) y, con ellas, de las sesiones creadas a
       partir de ellas.
    5. Invalidacion de todas las sesiones activas del usuario.
    """
    ip_address = get_client_ip(request)

    if payload.new_password != payload.new_password_confirmation:
        log_action(
            db, None, "PASSWORD_RESET_CONFIRMED", False, ip_address,
            "new_password_confirmation no coincide con new_password",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="La confirmacion de la nueva contrasena no coincide.",
        )

    password_reset_service = PasswordResetService(db, settings)
    try:
        username = password_reset_service.validate_and_consume_token(payload.token)
    except PasswordResetTokenInvalidError as exc:
        log_action(db, None, "PASSWORD_RESET_CONFIRMED", False, ip_address, str(exc))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=_DETALLE_TOKEN_INVALIDO
        ) from exc

    try:
        ldap_service.reset_password_as_service(username, payload.new_password)
    except LdapAuthenticationError as exc:
        # El usuario asociado al token ya no existe en el directorio (por ejemplo, se elimino
        # su cuenta despues de solicitar el restablecimiento). El token ya quedo consumido en
        # el paso anterior; se responde el mismo 400 generico, sin distinguir este caso de un
        # token simplemente invalido.
        log_action(db, username, "PASSWORD_RESET_CONFIRMED", False, ip_address, str(exc))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=_DETALLE_TOKEN_INVALIDO
        ) from exc
    except LdapPermissionError as exc:
        log_action(db, username, "PASSWORD_RESET_CONFIRMED", False, ip_address, str(exc))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No se ha podido completar el restablecimiento de contrasena.",
        ) from exc
    except LdapPasswordPolicyError as exc:
        log_action(db, username, "PASSWORD_RESET_CONFIRMED", False, ip_address, str(exc))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LdapConnectionError as exc:
        log_action(db, username, "PASSWORD_RESET_CONFIRMED", False, ip_address, str(exc))
        raise LdapUnavailableError() from exc

    # El restablecimiento es el flujo de recuperacion de una cuenta posiblemente comprometida:
    # cerrar sesiones no basta si quien tuvo la contrasena creo una API key con ella, porque la
    # clave le seguiria dando acceso (y permitiria iniciar sesion de nuevo con ella). Se revocan
    # todas; el usuario puede generar claves nuevas tras iniciar sesion con la nueva contrasena.
    # Las semillas TOTP NO se tocan: son el segundo factor de OTROS sistemas, que este servicio
    # solo verifica, y revocarlas dejaria al usuario sin acceso a ellos.
    # Se revocan ANTES de cerrar las sesiones: si algo fallara entre ambos pasos, lo que queda
    # hecho es lo que mas importa (una API key dura meses; una sesion, minutos).
    apikey_service = ApiKeyService(db, settings)
    revoked_keys_count = apikey_service.revoke_all_user_api_keys(username)

    session_service = SessionService(db, settings)
    invalidated_count = session_service.invalidate_all_user_sessions(username)

    log_action(
        db, username, "PASSWORD_RESET_CONFIRMED", True, ip_address,
        f"sesiones_invalidadas={invalidated_count} api_keys_revocadas={revoked_keys_count}",
    )

    return PasswordResetConfirmResponse(
        username=username,
        message=(
            "Tu contrasena se ha restablecido correctamente. Ya puedes iniciar sesion con ella. "
            "Por seguridad se han cerrado todas tus sesiones y revocado todas tus API keys; "
            "si las necesitas, genera claves nuevas tras iniciar sesion."
        ),
    )
