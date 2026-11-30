"""
Router de autoservicio de perfil: modificar atributos propios en LDAP y cambiar la propia
contrasena LDAP.

Decision de diseño clave (comun a los dos endpoints de este router): autorizar cualquiera de
estos dos cambios exige, ADEMAS de la autenticacion HTTP habitual resuelta por
``Depends(get_current_user)`` (cookie de sesion, bearer o API key), que el usuario reenvie su
``current_password`` (contrasena LDAP actual) en el cuerpo de la peticion. Esa contrasena se usa
en ``LdapService`` para abrir una conexion LDAP NUEVA haciendo bind como el PROPIO usuario (nunca
con la cuenta de servicio) antes de realizar la modificacion, de forma que son las ACL de
autoservicio del propio directorio OpenLDAP las que en ultima instancia autorizan o rechazan el
cambio. Esta exigencia es independiente de si la peticion HTTP llego autenticada por sesion o por
API key (ver docs/SECURITY.md).

Igual que en ``app.routers.auth``, los servicios (``LdapService``, ``SessionService``) se
instancian dentro de la propia funcion del endpoint, nunca a nivel de modulo, porque
``SessionService`` depende de una ``Session`` de SQLAlchemy (``Depends(get_db)``) cuyo ciclo de
vida debe limitarse exclusivamente a la peticion en curso.
"""

from __future__ import annotations

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.config import AppConfig, PROHIBITED_SELF_SERVICE_ATTRIBUTES, get_settings
from app.core.exceptions import (
    InvalidCredentialsError,
    LdapPermissionDeniedError,
    LdapUnavailableError,
    PasswordPolicyViolationError,
)
from app.db.session import get_db
from app.dependencies import CurrentUser, get_client_ip, get_current_user, get_ldap_service
from app.schemas.common import ErrorResponse
from app.schemas.profile import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    UpdatePhotoResponse,
    UpdateProfileRequest,
    UpdateProfileResponse,
    UserAttributesResponse,
)
from app.services.audit_service import log_action
from app.services.ldap_service import (
    LdapAuthenticationError,
    LdapConnectionError,
    LdapPasswordPolicyError,
    LdapPermissionError,
    LdapService,
)
from app.services.rate_limit_service import AuthRateLimiter, clave_password
from app.services.session_service import SessionService

router = APIRouter(prefix="/api/v1/auth", tags=["Perfil de usuario"])

# Atributos que NUNCA pueden modificarse a traves de PATCH /me, aunque alguien los hubiera
# incluido por error en 'ldap.self_service_editable_attributes' (red de seguridad en el propio
# codigo, no solo por configuracion). Ver la definicion completa, con el detalle de cada uno
# (incluido 'jpegPhoto', que tiene su propio par de endpoints dedicados mas abajo en este mismo
# router), en 'app.config.PROHIBITED_SELF_SERVICE_ATTRIBUTES' -- se reutiliza la MISMA constante
# (en lugar de mantener una lista duplicada aqui) para que este router y el validador de
# 'LdapConfig.self_service_editable_attributes' (que rechaza estos mismos atributos ya al cargar
# la configuracion) nunca puedan desincronizarse.
_ATRIBUTOS_SIEMPRE_PROHIBIDOS = PROHIBITED_SELF_SERVICE_ATTRIBUTES

# Cabecera de bytes ("magic number") comun a todo fichero JPEG/JFIF (marcador SOI seguido del
# inicio de un marcador APPn u otro segmento): se comprueba en POST /me/photo para rechazar de
# forma temprana un fichero que no sea realmente una imagen JPEG, en lugar de confiar unicamente
# en el 'Content-Type' declarado por el cliente (que no es de fiar: cualquiera puede enviar
# cualquier valor). No sustituye una validacion completa de que el fichero es un JPEG
# estructuralmente valido (decodificarlo exigiria anadir una dependencia de imagenes, por
# ejemplo Pillow, que este proyecto evita cuando la libreria estandar basta para el resto de
# validaciones); es, deliberadamente, solo una comprobacion barata de la cabecera.
_JPEG_MAGIC_BYTES = b"\xff\xd8\xff"


@router.get(
    "/me",
    response_model=UserAttributesResponse,
    summary="Consultar los atributos propios en LDAP (editables + uid/cn)",
    description=(
        "Devuelve el valor ACTUAL, leido directamente de LDAP, de todos los atributos "
        "configurados en 'ldap.self_service_editable_attributes' (los mismos que acepta "
        "PATCH /me), mas los atributos de nombre de usuario y de nombre para mostrar "
        "(tipicamente 'uid' y 'cn'), aunque estos dos ultimos sean de solo lectura: no se "
        "pueden modificar por autoservicio de perfil. A diferencia de PATCH /me y POST "
        "/password, este endpoint es de SOLO LECTURA y por tanto no exige 'current_password': "
        "basta con la autenticacion HTTP habitual (cookie de sesion, bearer o API key)."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def get_profile(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> UserAttributesResponse:
    """
    Consulta en LDAP (via ``LdapService.get_user``, con la conexion de servicio: no requiere ni
    valida ninguna contrasena, a diferencia de ``update_profile``/``change_password``) los
    atributos actuales del usuario autenticado y registra la consulta en auditoria.
    """
    ip_address = get_client_ip(request)

    try:
        user = ldap_service.get_user(current_user.username)
    except LdapConnectionError as exc:
        raise LdapUnavailableError() from exc

    if user is None:
        # El usuario esta autenticado (tiene una sesion/API key valida en nuestra base de
        # datos) pero ya no existe en el directorio LDAP -- por ejemplo, se ha eliminado su
        # cuenta despues de haber iniciado sesion. Se trata como indisponibilidad del
        # directorio para consultar el dato solicitado, no como un 404 (el "recurso" que no
        # se encuentra aqui es la propia identidad del usuario autenticado, una situacion
        # anomala que conviene loguear igual que cualquier otro fallo de LDAP).
        log_action(
            db,
            current_user.username,
            "PROFILE_QUERY",
            False,
            ip_address,
            "El usuario autenticado ya no existe en el directorio LDAP",
        )
        raise LdapUnavailableError(
            detail="No se ha podido leer el perfil del usuario autenticado en el directorio LDAP."
        )

    log_action(db, current_user.username, "PROFILE_QUERY", True, ip_address)

    return UserAttributesResponse(username=current_user.username, attributes=user.attributes)


@router.patch(
    "/me",
    response_model=UpdateProfileResponse,
    summary="Modificar atributos propios en LDAP",
    description=(
        "Modifica uno o mas atributos propios del usuario autenticado en el directorio LDAP "
        "(por ejemplo 'mail', 'telephoneNumber', 'cn' o 'description'). Solo se permiten las "
        "claves incluidas en la configuracion del servidor "
        "('ldap.self_service_editable_attributes'); ademas, un conjunto fijo de atributos "
        "sensibles ('userPassword', 'memberOf', 'uid', 'objectClass', 'dn') se rechaza SIEMPRE, "
        "independientemente de esa configuracion. Requiere reenviar 'current_password' (la "
        "contrasena LDAP actual del usuario) en el cuerpo de la peticion, independientemente "
        "del mecanismo usado para autenticar la peticion HTTP (cookie, bearer o API key): esa "
        "contrasena se usa para abrir una conexion LDAP nueva haciendo bind como el propio "
        "usuario, de forma que son las ACL de autoservicio del directorio las que autorizan o "
        "rechazan el cambio, nunca la propia API."
    ),
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Se ha solicitado modificar algun atributo no permitido",
        },
        401: {
            "model": ErrorResponse,
            "description": "No autenticado, o 'current_password' incorrecta",
        },
        429: {
            "model": ErrorResponse,
            "description": "Demasiados intentos fallidos (ver cabecera Retry-After)",
        },
        403: {
            "model": ErrorResponse,
            "description": "El directorio LDAP ha rechazado el cambio por permisos insuficientes",
        },
        422: {
            "model": ErrorResponse,
            "description": "El cuerpo de la peticion no cumple el esquema 'UpdateProfileRequest'",
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def update_profile(
    payload: UpdateProfileRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> UpdateProfileResponse:
    """
    Valida las claves de ``payload.attributes`` contra el conjunto fijo de atributos siempre
    prohibidos y contra la lista blanca configurada en
    ``settings.ldap.self_service_editable_attributes``, y solo si supera ambas comprobaciones
    delega la modificacion en ``LdapService.update_user_attributes`` (bind como el propio
    usuario). Registra el resultado (exito o fallo) en la auditoria con la accion
    ``PROFILE_UPDATED``.
    """
    ip_address = get_client_ip(request)

    claves_solicitadas = set(payload.attributes.keys())

    claves_prohibidas = claves_solicitadas & _ATRIBUTOS_SIEMPRE_PROHIBIDOS
    if claves_prohibidas:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Los siguientes atributos no pueden modificarse a traves de este endpoint: "
                f"{', '.join(sorted(claves_prohibidas))}."
            ),
        )

    claves_permitidas = set(settings.ldap.self_service_editable_attributes)
    claves_no_permitidas = claves_solicitadas - claves_permitidas
    if claves_no_permitidas:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Los siguientes atributos no estan permitidos para autoservicio: "
                f"{', '.join(sorted(claves_no_permitidas))}. Atributos permitidos: "
                f"{', '.join(sorted(claves_permitidas)) or '(ninguno configurado)'}."
            ),
        )


    # Limite de intentos (security.auth_rate_limit): current_password comparte contador con
    # POST /login, porque se adivina el mismo secreto. Los errores de LDAP no cuentan.
    with AuthRateLimiter(db, settings).intento(
        clave_password(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="PROFILE_UPDATED",
    ) as intento:
        try:
            ldap_service.update_user_attributes(
                current_user.username, payload.current_password, payload.attributes
            )
        except LdapAuthenticationError as exc:
            log_action(db, current_user.username, "PROFILE_UPDATED", False, ip_address, str(exc))
            intento.fallo()
            raise InvalidCredentialsError(detail="La contrasena actual no es correcta.") from exc
        except LdapPermissionError as exc:
            log_action(db, current_user.username, "PROFILE_UPDATED", False, ip_address, str(exc))
            raise LdapPermissionDeniedError() from exc
        except LdapConnectionError as exc:
            log_action(db, current_user.username, "PROFILE_UPDATED", False, ip_address, str(exc))
            raise LdapUnavailableError() from exc
        intento.exito()

    log_action(
        db,
        current_user.username,
        "PROFILE_UPDATED",
        True,
        ip_address,
        f"attributes={','.join(sorted(payload.attributes.keys()))}",
    )

    return UpdateProfileResponse(
        username=current_user.username,
        updated_attributes=payload.attributes,
        message="Los atributos indicados se han actualizado correctamente.",
    )


@router.post(
    "/me/photo",
    response_model=UpdatePhotoResponse,
    summary="Subir o reemplazar la foto de perfil (atributo LDAP 'jpegPhoto')",
    description=(
        "Sube una nueva foto de perfil (formato JPEG) para el usuario autenticado, "
        "reemplazando la anterior si ya tenia una. A diferencia de PATCH /me (atributos de "
        "texto en un cuerpo JSON), este endpoint recibe el fichero como 'multipart/form-data': "
        "el campo 'photo' con el propio fichero y el campo 'current_password' con la contrasena "
        "LDAP actual del usuario, exigida por el mismo motivo que en PATCH /me y POST "
        "/password -- se usa para abrir una conexion LDAP nueva haciendo bind como el propio "
        "usuario, de forma que son las ACL de autoservicio del directorio las que autorizan o "
        "rechazan el cambio, nunca la propia API. El tamano maximo admitido lo fija "
        "'ldap.self_service_photo_max_size_kb' (200 KB por defecto)."
    ),
    responses={
        400: {
            "model": ErrorResponse,
            "description": (
                "El fichero esta vacio, no parece ser una imagen JPEG valida, o no se ha "
                "proporcionado ningun fichero"
            ),
        },
        401: {
            "model": ErrorResponse,
            "description": "No autenticado, o 'current_password' incorrecta",
        },
        429: {
            "model": ErrorResponse,
            "description": "Demasiados intentos fallidos (ver cabecera Retry-After)",
        },
        403: {
            "model": ErrorResponse,
            "description": "El directorio LDAP ha rechazado el cambio por permisos insuficientes",
        },
        413: {
            "model": ErrorResponse,
            "description": "El fichero supera 'ldap.self_service_photo_max_size_kb'",
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
async def update_profile_photo(
    request: Request,
    current_password: str = Form(
        ...,
        description=(
            "Contrasena LDAP actual del usuario autenticado, igual que en PATCH /me y POST "
            "/password."
        ),
    ),
    photo: UploadFile = File(..., description="Fichero de imagen en formato JPEG."),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> UpdatePhotoResponse:
    """
    Lee el fichero recibido, lo valida (no vacio, dentro del tamano maximo configurado, con
    cabecera JPEG reconocible) y, solo si supera esas comprobaciones, delega la escritura en
    ``LdapService.update_user_photo`` (bind como el propio usuario, igual que
    ``update_profile``). Registra el resultado (exito o fallo) en la auditoria con la accion
    ``PROFILE_PHOTO_UPDATED``.
    """
    ip_address = get_client_ip(request)

    max_size_kb = settings.ldap.self_service_photo_max_size_kb
    # Se lee como maximo el limite + 1 byte: basta para saber si lo supera, sin cargar en
    # memoria un fichero arbitrariamente grande enviado por un usuario autenticado.
    contenido = await photo.read(max_size_kb * 1024 + 1)

    if not contenido:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El fichero de la foto esta vacio.",
        )

    if len(contenido) > max_size_kb * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"La foto supera el tamano maximo permitido ({max_size_kb} KB).",
        )

    if not contenido.startswith(_JPEG_MAGIC_BYTES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "El fichero no parece ser una imagen JPEG valida (falta la cabecera JPEG/JFIF)."
            ),
        )


    # Limite de intentos (security.auth_rate_limit): current_password comparte contador con
    # POST /login, porque se adivina el mismo secreto. Los errores de LDAP no cuentan.
    with AuthRateLimiter(db, settings).intento(
        clave_password(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="PROFILE_PHOTO_UPDATED",
    ) as intento:
        try:
            ldap_service.update_user_photo(current_user.username, current_password, contenido)
        except LdapAuthenticationError as exc:
            log_action(
                db, current_user.username, "PROFILE_PHOTO_UPDATED", False, ip_address, str(exc)
            )
            intento.fallo()
            raise InvalidCredentialsError(detail="La contrasena actual no es correcta.") from exc
        except LdapPermissionError as exc:
            log_action(
                db, current_user.username, "PROFILE_PHOTO_UPDATED", False, ip_address, str(exc)
            )
            raise LdapPermissionDeniedError() from exc
        except LdapConnectionError as exc:
            log_action(
                db, current_user.username, "PROFILE_PHOTO_UPDATED", False, ip_address, str(exc)
            )
            raise LdapUnavailableError() from exc
        intento.exito()

    log_action(
        db,
        current_user.username,
        "PROFILE_PHOTO_UPDATED",
        True,
        ip_address,
        f"size_bytes={len(contenido)}",
    )

    return UpdatePhotoResponse(
        username=current_user.username,
        size_bytes=len(contenido),
        message="La foto de perfil se ha actualizado correctamente.",
    )


@router.get(
    "/me/photo",
    summary="Consultar la foto de perfil (atributo LDAP 'jpegPhoto')",
    description=(
        "Devuelve el contenido binario (Content-Type 'image/jpeg') de la foto de perfil "
        "ACTUAL del usuario autenticado, leida directamente de LDAP -- pensado para usarse "
        "tal cual como 'src' de una etiqueta <img> en un cliente web (por ejemplo "
        "'<img src=\"/api/v1/auth/me/photo\">'), reutilizando la cookie de sesion habitual. Con "
        "autenticacion exclusivamente Bearer/API key (sin cookie), un <img> no puede adjuntar "
        "la cabecera 'Authorization': el cliente debe entonces obtener la imagen con una "
        "peticion propia (por ejemplo 'fetch') y construir una URL de tipo 'blob:' para el "
        "<img>. Igual que GET /me, es de solo lectura y no exige 'current_password'."
    ),
    responses={
        200: {"content": {"image/jpeg": {}}, "description": "Foto de perfil actual"},
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {
            "model": ErrorResponse,
            "description": "El usuario autenticado no tiene foto de perfil configurada",
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def get_profile_photo(
    current_user: CurrentUser = Depends(get_current_user),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> Response:
    """
    Consulta en LDAP (via ``LdapService.get_user_photo``, con la conexion de servicio: no
    requiere ni valida ninguna contrasena, igual que ``get_profile``) el contenido binario
    actual de la foto de perfil del usuario autenticado.

    A diferencia del resto de endpoints de este router, NO registra la consulta en auditoria:
    una foto de perfil se solicita con mucha frecuencia (cada vez que un cliente web renderiza
    un <img>) y, a diferencia de una consulta de atributos de texto, no revela ninguna
    informacion sensible nueva mas alla de lo que ya implica estar autenticado, por lo que
    registrar cada peticion aportaria poco valor de auditoria a cambio de mucho ruido en
    ``audit_log``.
    """

    try:
        photo = ldap_service.get_user_photo(current_user.username)
    except LdapConnectionError as exc:
        raise LdapUnavailableError() from exc

    if photo is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="El usuario autenticado no tiene foto de perfil configurada.",
        )

    return Response(content=photo, media_type="image/jpeg")


@router.post(
    "/password",
    response_model=ChangePasswordResponse,
    summary="Cambiar la propia contrasena LDAP",
    description=(
        "Cambia la contrasena LDAP del usuario autenticado. Requiere reenviar "
        "'current_password' (la contrasena actual) ademas de 'new_password' y "
        "'new_password_confirmation' (que deben coincidir exactamente), independientemente del "
        "mecanismo usado para autenticar la peticion HTTP. El cambio se realiza mediante bind "
        "como el propio usuario (nunca con la cuenta de servicio), intentando primero la "
        "operacion extendida RFC 3062 y, si el servidor no la soporta, con un fallback a "
        "MODIFY_REPLACE del atributo 'userPassword' con un hash SSHA. Si el cambio tiene exito, "
        "se invalidan TODAS las sesiones activas del usuario (igual que /logoff) y se borra la "
        "cookie de sesion de esta misma respuesta, para forzar a reautenticarse con la "
        "contrasena nueva en todas partes; las API keys existentes NO se revocan, ya que son "
        "credenciales independientes de la contrasena LDAP por diseño."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "No autenticado, o 'current_password' incorrecta",
        },
        429: {
            "model": ErrorResponse,
            "description": "Demasiados intentos fallidos (ver cabecera Retry-After)",
        },
        403: {
            "model": ErrorResponse,
            "description": "El directorio LDAP ha rechazado el cambio por permisos insuficientes",
        },
        422: {
            "model": ErrorResponse,
            "description": (
                "El cuerpo de la peticion no cumple el esquema 'ChangePasswordRequest' (por "
                "ejemplo, 'new_password_confirmation' no coincide con 'new_password'), o el "
                "directorio LDAP ha rechazado la nueva contrasena por su politica de "
                "contrasenas"
            ),
        },
        503: {"model": ErrorResponse, "description": "El directorio LDAP no esta disponible"},
    },
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    ldap_service: LdapService = Depends(get_ldap_service),
) -> ChangePasswordResponse:
    """
    Cambia la contrasena LDAP del usuario autenticado (``LdapService.change_password``, bind
    como el propio usuario) y, si tiene exito, invalida TODAS sus sesiones activas
    (``SessionService.invalidate_all_user_sessions``, igual que ``/logoff``) y borra la cookie de
    sesion de la respuesta actual, para forzar a reautenticarse en todas partes con la
    contrasena nueva. Las API keys existentes no se ven afectadas: son credenciales
    independientes de la contrasena LDAP por diseño. Registra el resultado (exito o fallo) en la
    auditoria con la accion ``PASSWORD_CHANGED``.
    """
    ip_address = get_client_ip(request)

    # Limite de intentos (security.auth_rate_limit): current_password comparte contador con
    # POST /login, porque se adivina el mismo secreto. Los errores de LDAP no cuentan.
    with AuthRateLimiter(db, settings).intento(
        clave_password(current_user.username),
        username=current_user.username,
        ip_address=ip_address,
        accion="PASSWORD_CHANGED",
    ) as intento:
        try:
            ldap_service.change_password(
                current_user.username, payload.current_password, payload.new_password
            )
        except LdapAuthenticationError as exc:
            log_action(db, current_user.username, "PASSWORD_CHANGED", False, ip_address, str(exc))
            intento.fallo()
            raise InvalidCredentialsError(detail="La contrasena actual no es correcta.") from exc
        except LdapPermissionError as exc:
            log_action(db, current_user.username, "PASSWORD_CHANGED", False, ip_address, str(exc))
            raise LdapPermissionDeniedError() from exc
        except LdapPasswordPolicyError as exc:
            log_action(db, current_user.username, "PASSWORD_CHANGED", False, ip_address, str(exc))
            raise PasswordPolicyViolationError(detail=str(exc)) from exc
        except LdapConnectionError as exc:
            log_action(db, current_user.username, "PASSWORD_CHANGED", False, ip_address, str(exc))
            raise LdapUnavailableError() from exc
        intento.exito()

    session_service = SessionService(db, settings)
    invalidated_count = session_service.invalidate_all_user_sessions(current_user.username)

    session_cfg = settings.api.session
    response.delete_cookie(key=session_cfg.cookie_name, path="/")

    log_action(
        db,
        current_user.username,
        "PASSWORD_CHANGED",
        True,
        ip_address,
        f"sesiones_invalidadas={invalidated_count}",
    )

    return ChangePasswordResponse(
        username=current_user.username,
        message=(
            "La contrasena se ha cambiado correctamente. Se han cerrado todas las sesiones "
            "activas (incluida la actual); debera volver a iniciar sesion con la nueva "
            "contrasena. Las API keys existentes no se han visto afectadas."
        ),
    )
