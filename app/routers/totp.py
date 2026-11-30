"""
Router de semillas TOTP (contrasenas de un solo uso basadas en tiempo, RFC 6238) de
autoservicio: generar semillas nuevas, listarlas, revocarlas o eliminarlas definitivamente, y
verificar un codigo contra todas las semillas activas del usuario autenticado.

A diferencia de ``app.routers.profile`` (cuyos endpoints modifican el directorio LDAP y por eso
exigen reenviar ``current_password``), este router no toca LDAP en absoluto: las semillas TOTP
son un dato exclusivamente local, respaldado por la tabla ``totp_seeds``. Por eso sus endpoints
solo exigen la autenticacion HTTP habitual (cookie de sesion, bearer o API key), igual que
``POST /api/v1/auth/apikeys`` y el resto del router ``app.routers.auth``.

Igual que en el resto de routers del proyecto, ``TotpService`` se instancia dentro de la propia
funcion del endpoint, nunca a nivel de modulo, porque depende de una ``Session`` de SQLAlchemy
(``Depends(get_db)``) cuyo ciclo de vida debe limitarse exclusivamente a la peticion en curso.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import AppConfig, get_settings
from app.core.exceptions import (
    EmailUnavailableError,
    LdapUnavailableError,
    NoRegisteredEmailError,
    TotpSeedNotFoundError,
)
from app.db.session import get_db
from app.dependencies import CurrentUser, get_client_ip, get_current_user, get_ldap_service
from app.schemas.common import ErrorResponse
from app.schemas.totp import (
    CreateTotpSeedRequest,
    CreateTotpSeedResponse,
    DeleteTotpSeedResponse,
    EmailTotpSeedRequest,
    EmailTotpSeedResponse,
    PermanentlyDeleteTotpSeedResponse,
    TotpSeedInfo,
    VerifyTotpRequest,
    VerifyTotpResponse,
)
from app.services.audit_service import log_action
from app.services.email_service import EmailService, EmailServiceError
from app.services.ldap_service import LdapConnectionError, LdapService
from app.services.qrcode_util import generate_qr_png
from app.services.rate_limit_service import AuthRateLimiter, clave_totp
from app.services.security import base32_encode_totp_secret, build_totp_otpauth_uri
from app.services.totp_service import (
    TotpSeedLimitExceededError,
    TotpSeedSecretMismatchError,
    TotpService,
)

router = APIRouter(prefix="/api/v1/auth/totp", tags=["TOTP"])


@router.post(
    "/seeds",
    response_model=CreateTotpSeedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generar una nueva semilla TOTP",
    description=(
        "Genera una nueva semilla TOTP para el usuario autenticado, con la descripcion "
        "indicada y el algoritmo HMAC solicitado (SHA1 por defecto; SHA256/SHA512 si se pide "
        "explicitamente, aunque no todas las aplicaciones autenticadoras los soportan). "
        "IMPORTANTE: los campos 'secret_base32' y 'otpauth_uri' de la respuesta contienen la "
        "semilla en claro y solo se muestran en esta respuesta; no puede recuperarse mas "
        "adelante. Un mismo usuario puede tener varias semillas simultaneamente (una por "
        "dispositivo/aplicacion autenticadora), hasta el limite configurado en el servidor."
    ),
    responses={
        400: {
            "model": ErrorResponse,
            "description": "El usuario ha alcanzado el numero maximo de semillas permitido",
        },
        401: {"model": ErrorResponse, "description": "No autenticado"},
        422: {
            "model": ErrorResponse,
            "description": "El cuerpo de la peticion no cumple el esquema 'CreateTotpSeedRequest'",
        },
    },
)
def create_totp_seed(
    payload: CreateTotpSeedRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> CreateTotpSeedResponse:
    """
    Crea una nueva semilla TOTP para el usuario autenticado (``TotpService.create_seed``) y
    registra el resultado en la auditoria con la accion ``TOTP_SEED_CREATED``. Nunca se registra
    en el log de la aplicacion ni en la auditoria la semilla en claro ni la URI 'otpauth://'.
    """
    ip_address = get_client_ip(request)
    totp_service = TotpService(db, settings)

    try:
        record, secret_base32, otpauth_uri = totp_service.create_seed(
            username=current_user.username,
            description=payload.description,
            algorithm=payload.algorithm,
        )
    except TotpSeedLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    log_action(
        db,
        current_user.username,
        "TOTP_SEED_CREATED",
        True,
        ip_address,
        f"seed_id={record.id},algorithm={record.algorithm}",
    )

    mensaje = (
        "La semilla TOTP se ha generado correctamente. Guarde 'secret_base32' u "
        "'otpauth_uri' de forma segura: no volveran a mostrarse."
    )
    if record.algorithm != "SHA1":
        # Aviso critico para evitar el fallo de verificacion mas habitual con SHA256/SHA512:
        # 'secret_base32' NO lleva codificado el algoritmo, asi que si el usuario lo introduce
        # a mano en su aplicacion autenticadora (en lugar de escanear un QR o importar la URI
        # completa), la aplicacion asumira SHA1 por defecto -- el mismo secreto, pero un
        # algoritmo distinto al almacenado aqui, produce codigos que NUNCA coincidiran con
        # POST /verify. Ver docs/API.md y docs/SECURITY.md para el detalle completo.
        mensaje += (
            f" IMPORTANTE: ha elegido el algoritmo {record.algorithm}, distinto del "
            "predeterminado (SHA1). Para que su aplicacion autenticadora calcule los codigos "
            "con ese mismo algoritmo, DEBE registrar la semilla escaneando el codigo QR "
            "generado a partir de 'otpauth_uri' (o importando esa URI completa), NO "
            "introduciendo 'secret_base32' a mano: la mayoria de aplicaciones asumen SHA1 "
            "por defecto en el formulario de entrada manual, salvo que cambie usted mismo el "
            "algoritmo en ese formulario para que coincida."
        )

    return CreateTotpSeedResponse(
        id=record.id,
        description=record.description,
        algorithm=record.algorithm,
        digits=record.digits,
        period_seconds=record.period_seconds,
        secret_base32=secret_base32,
        otpauth_uri=otpauth_uri,
        created_at=record.created_at,
        message=mensaje,
    )


@router.post(
    "/seeds/{seed_id}/email",
    response_model=EmailTotpSeedResponse,
    summary="Enviar por correo los datos de una semilla TOTP",
    description=(
        "Envia por correo, a la direccion YA REGISTRADA en LDAP del usuario autenticado (nunca "
        "a una direccion indicada en la peticion), los datos de la semilla indicada: "
        "descripcion, algoritmo, digitos, periodo, el secreto en Base32 y un codigo QR "
        "generado en el servidor. Como el secreto en claro no se conserva en el servidor tras "
        "la creacion de la semilla, debe reenviarse en 'otpauth_uri' el mismo valor devuelto "
        "por 'POST /totp/seeds' -- se usa UNICAMENTE para comprobar que corresponde realmente "
        "a esta semilla (nunca se reenvia tal cual por correo: el mensaje se reconstruye "
        "siempre a partir de los datos almacenados en el servidor)."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "La semilla no existe o no pertenece al usuario autenticado",
        },
        409: {
            "model": ErrorResponse,
            "description": "El usuario autenticado no tiene correo registrado en LDAP",
        },
        422: {
            "model": ErrorResponse,
            "description": (
                "'otpauth_uri' ausente/mal formado, o no corresponde a la semilla indicada"
            ),
        },
        503: {
            "model": ErrorResponse,
            "description": "El directorio LDAP o el servidor SMTP no estan disponibles",
        },
    },
)
def email_totp_seed(
    seed_id: int,
    payload: EmailTotpSeedRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> EmailTotpSeedResponse:
    """
    Comprueba que ``payload.otpauth_uri`` corresponde a la semilla ``seed_id`` del usuario
    autenticado (``TotpService.verify_seed_secret_matches``), busca su direccion de correo en
    LDAP (``LdapService.get_user``, igual que ``GET /me``: con la conexion de servicio, sin
    validar ninguna contrasena) y, si la tiene, le envia por correo los datos de la semilla
    (``EmailService.send_totp_seed_email``), con un codigo QR generado en el servidor
    (``app.services.qrcode_util.generate_qr_png``) a partir de una URI ``otpauth://``
    reconstruida desde los datos CANONICOS almacenados (nunca desde ``payload.otpauth_uri``).
    Registra el resultado (exito o fallo) en la auditoria con la accion
    ``TOTP_SEED_EMAILED``/``TOTP_SEED_EMAIL_FAILED``; nunca la semilla ni el correo del usuario.
    """
    ip_address = get_client_ip(request)
    totp_service = TotpService(db, settings)

    try:
        resultado = totp_service.verify_seed_secret_matches(
            seed_id, current_user.username, payload.otpauth_uri
        )
    except TotpSeedSecretMismatchError as exc:
        log_action(
            db, current_user.username, "TOTP_SEED_EMAIL_FAILED", False, ip_address,
            f"seed_id={seed_id}: {exc}",
        )
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    if resultado is None:
        raise TotpSeedNotFoundError()

    seed, secret = resultado

    try:
        ldap_user = ldap_service.get_user(current_user.username)
    except LdapConnectionError as exc:
        log_action(
            db, current_user.username, "TOTP_SEED_EMAIL_FAILED", False, ip_address,
            f"seed_id={seed_id}: directorio LDAP no disponible: {exc}",
        )
        raise LdapUnavailableError() from exc

    if ldap_user is None:
        # El usuario esta autenticado (tiene una sesion/API key valida) pero ya no existe en el
        # directorio LDAP -- mismo caso ya cubierto, con el mismo tratamiento, en GET /me.
        log_action(
            db, current_user.username, "TOTP_SEED_EMAIL_FAILED", False, ip_address,
            f"seed_id={seed_id}: el usuario autenticado ya no existe en el directorio LDAP",
        )
        raise LdapUnavailableError(
            detail="No se ha podido leer el perfil del usuario autenticado en el directorio LDAP."
        )

    if not ldap_user.email:
        log_action(
            db, current_user.username, "TOTP_SEED_EMAIL_FAILED", False, ip_address,
            f"seed_id={seed_id}: el usuario autenticado no tiene email registrado en LDAP",
        )
        raise NoRegisteredEmailError()

    secret_base32 = base32_encode_totp_secret(secret)
    otpauth_uri_canonico = build_totp_otpauth_uri(
        secret,
        username=current_user.username,
        issuer=settings.security.totp.issuer,
        algorithm=seed.algorithm,
        digits=seed.digits,
        period_seconds=seed.period_seconds,
    )
    qr_png = generate_qr_png(otpauth_uri_canonico)

    email_service = EmailService(settings.smtp)
    try:
        email_service.send_totp_seed_email(
            ldap_user.email,
            seed.description,
            seed.algorithm,
            seed.digits,
            seed.period_seconds,
            secret_base32,
            qr_png,
        )
    except EmailServiceError as exc:
        log_action(
            db, current_user.username, "TOTP_SEED_EMAIL_FAILED", False, ip_address,
            f"seed_id={seed_id}: envio de correo fallido: {exc}",
        )
        raise EmailUnavailableError() from exc

    log_action(
        db, current_user.username, "TOTP_SEED_EMAILED", True, ip_address, f"seed_id={seed_id}"
    )

    return EmailTotpSeedResponse(
        message="Se ha enviado un correo a tu direccion registrada con los datos de esta semilla."
    )


@router.get(
    "/seeds",
    response_model=list[TotpSeedInfo],
    summary="Listar las semillas TOTP del usuario autenticado",
    description=(
        "Devuelve el historico completo (activas y revocadas) de semillas TOTP generadas por "
        "el usuario autenticado. Nunca se incluye la semilla, ni en claro ni cifrada, que en "
        "cualquier caso no puede recuperarse en claro a traves de la API una vez creada."
    ),
    responses={401: {"model": ErrorResponse, "description": "No autenticado"}},
)
def list_totp_seeds(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> list[TotpSeedInfo]:
    """Lista las semillas TOTP del usuario autenticado."""
    totp_service = TotpService(db, settings)
    records = totp_service.list_seeds(current_user.username)
    return [TotpSeedInfo.model_validate(record) for record in records]


@router.delete(
    "/seeds/{seed_id}",
    response_model=DeleteTotpSeedResponse,
    summary="Revocar una semilla TOTP",
    description=(
        "Revoca (invalida) la semilla TOTP indicada, siempre que exista y pertenezca al "
        "usuario autenticado. Una vez revocada, deja de aceptarse en "
        "'POST /api/v1/auth/totp/verify', aunque su registro se conserva en el historico."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "La semilla no existe o no pertenece al usuario autenticado",
        },
    },
)
def revoke_totp_seed(
    seed_id: int,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> DeleteTotpSeedResponse:
    """Revoca una semilla TOTP propiedad del usuario autenticado."""
    ip_address = get_client_ip(request)
    totp_service = TotpService(db, settings)
    revoked = totp_service.revoke_seed(seed_id, current_user.username)

    if not revoked:
        raise TotpSeedNotFoundError()

    log_action(
        db,
        current_user.username,
        "TOTP_SEED_DELETED",
        True,
        ip_address,
        f"seed_id={seed_id}",
    )

    return DeleteTotpSeedResponse(
        id=seed_id,
        revoked=True,
        message="La semilla TOTP se ha revocado correctamente.",
    )


@router.delete(
    "/seeds/{seed_id}/permanent",
    response_model=PermanentlyDeleteTotpSeedResponse,
    summary="Eliminar definitivamente una semilla TOTP (sin posibilidad de recuperacion)",
    description=(
        "Elimina POR COMPLETO la semilla TOTP indicada, siempre que exista y pertenezca al "
        "usuario autenticado. A diferencia de 'DELETE /totp/seeds/{seed_id}' (revocacion "
        "logica: la fila se conserva en el historico con 'revoked=true'), esta operacion borra "
        "la fila de la base de datos y NO puede revertirse: a partir de este momento deja de "
        "aparecer incluso en 'GET /totp/seeds'. Funciona igual sobre una semilla activa o ya "
        "revocada; no es necesario revocarla antes."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "La semilla no existe o no pertenece al usuario autenticado",
        },
    },
)
def delete_totp_seed_permanently(
    seed_id: int,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> PermanentlyDeleteTotpSeedResponse:
    """
    Elimina definitivamente (``TotpService.delete_seed_permanently``, borrado fisico de la
    fila) una semilla TOTP propiedad del usuario autenticado, y registra el resultado en la
    auditoria con la accion ``TOTP_SEED_PERMANENTLY_DELETED`` (distinta de
    ``TOTP_SEED_DELETED``, que corresponde a la revocacion logica de ``DELETE /seeds/{seed_id}``).
    """
    ip_address = get_client_ip(request)
    totp_service = TotpService(db, settings)
    eliminada = totp_service.delete_seed_permanently(seed_id, current_user.username)

    if not eliminada:
        raise TotpSeedNotFoundError()

    log_action(
        db,
        current_user.username,
        "TOTP_SEED_PERMANENTLY_DELETED",
        True,
        ip_address,
        f"seed_id={seed_id}",
    )

    return PermanentlyDeleteTotpSeedResponse(
        id=seed_id,
        deleted=True,
        message="La semilla TOTP se ha eliminado definitivamente.",
    )


@router.post(
    "/verify",
    response_model=VerifyTotpResponse,
    summary="Verificar un codigo TOTP contra todas las semillas del usuario autenticado",
    description=(
        "Comprueba si el codigo TOTP indicado es valido para ALGUNA de las semillas activas "
        "(no revocadas) del usuario autenticado, dentro de la ventana de validez configurada "
        "en el servidor. Un mismo codigo, una vez aceptado, no puede volver a aceptarse para la "
        "misma semilla (proteccion frente a reuso), aunque siga dentro de su ventana de "
        "validez temporal. Tras varios codigos incorrectos seguidos "
        "(security.auth_rate_limit) responde 429 durante un tiempo."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        429: {
            "model": ErrorResponse,
            "description": "Demasiados codigos incorrectos (ver cabecera Retry-After)",
        },
    },
)
def verify_totp_token(
    payload: VerifyTotpRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
) -> VerifyTotpResponse:
    """
    Verifica ``payload.token`` contra todas las semillas activas del usuario autenticado
    (``TotpService.verify_token``) y registra el resultado (exito o fallo) en la auditoria con
    la accion ``TOTP_VERIFY_SUCCESS``/``TOTP_VERIFY_FAILURE``. El codigo recibido nunca se
    registra en el log de la aplicacion ni en la auditoria.
    """
    ip_address = get_client_ip(request)
    totp_service = TotpService(db, settings)

    # Limite de intentos (security.auth_rate_limit) por usuario: sin el, unas decenas de miles
    # de peticiones bastaban para acertar un codigo de 6 digitos por fuerza bruta.
    with AuthRateLimiter(db, settings).intento(
        clave_totp(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="TOTP_VERIFY",
    ) as intento:
        seed = totp_service.verify_token(current_user.username, payload.token)
        if seed is None:
            intento.fallo()
        else:
            intento.exito()

    if seed is None:
        log_action(db, current_user.username, "TOTP_VERIFY_FAILURE", False, ip_address)
        return VerifyTotpResponse(
            valid=False,
            message="El codigo TOTP no es valido para ninguna semilla activa del usuario.",
        )

    log_action(
        db,
        current_user.username,
        "TOTP_VERIFY_SUCCESS",
        True,
        ip_address,
        f"seed_id={seed.id}",
    )

    return VerifyTotpResponse(
        valid=True,
        seed_id=seed.id,
        description=seed.description,
        message="El codigo TOTP es valido.",
    )
