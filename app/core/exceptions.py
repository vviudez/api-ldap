"""
Excepciones HTTP personalizadas y reutilizables de la aplicacion.

Todas heredan de ``fastapi.HTTPException`` para poder lanzarse directamente
desde routers, dependencias y servicios: FastAPI las traduce automaticamente
en una respuesta HTTP con el codigo de estado indicado. El cuerpo de la
respuesta sigue siempre la forma ``{"detail": "..."}``, compatible con
``app.schemas.common.ErrorResponse``.

Se incluye ademas un manejador de excepciones generico (``http_exception_handler``)
pensado para registrarse en ``app.main``, que homogeneiza el formato de
respuesta de error y registra el incidente en el log de la aplicacion.
"""

from __future__ import annotations

import logging

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


class InvalidCredentialsError(HTTPException):
    """
    Las credenciales de usuario proporcionadas (usuario/contrasena contra
    LDAP, o API key) no son validas.
    """

    def __init__(self, detail: str = "Las credenciales proporcionadas no son validas.") -> None:
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


class NotAuthenticatedError(HTTPException):
    """
    La peticion no incluye ninguna credencial de autenticacion valida: ni una
    cookie de sesion valida ni una cabecera ``X-API-Key`` valida.
    """

    def __init__(self, detail: str = "No se ha proporcionado autenticacion valida.") -> None:
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


class SessionExpiredError(HTTPException):
    """La sesion de usuario (cookie) ha caducado o ha sido invalidada."""

    def __init__(
        self, detail: str = "La sesion ha caducado, por favor inicie sesion de nuevo."
    ) -> None:
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


class ApiKeyExpiredError(HTTPException):
    """La API key utilizada ha caducado o ha sido revocada."""

    def __init__(self, detail: str = "La API key ha caducado o ha sido revocada.") -> None:
        super().__init__(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


class ApiKeyNotFoundError(HTTPException):
    """
    Se ha intentado consultar o revocar una API key que no existe, o que no
    pertenece al usuario autenticado.
    """

    def __init__(self, detail: str = "La API key indicada no existe.") -> None:
        super().__init__(status_code=status.HTTP_404_NOT_FOUND, detail=detail)


class NoRegisteredEmailError(HTTPException):
    """
    El usuario autenticado no tiene ninguna direccion de correo registrada en LDAP (atributo
    ``mail`` vacio o ausente), necesaria para una operacion que solo puede entregarse por email
    (por ejemplo, ``POST /api/v1/auth/totp/seeds/{seed_id}/email``).
    """

    def __init__(
        self,
        detail: str = "No tiene ninguna direccion de correo registrada en el directorio LDAP.",
    ) -> None:
        super().__init__(status_code=status.HTTP_409_CONFLICT, detail=detail)


class TotpSeedNotFoundError(HTTPException):
    """
    Se ha intentado consultar o revocar una semilla TOTP que no existe, o que no pertenece al
    usuario autenticado.
    """

    def __init__(self, detail: str = "La semilla TOTP indicada no existe.") -> None:
        super().__init__(status_code=status.HTTP_404_NOT_FOUND, detail=detail)


class IpNotAllowedError(HTTPException):
    """
    La direccion IP del cliente no esta incluida en la lista blanca
    configurada (``api.allowed_ips``).
    """

    def __init__(
        self, detail: str = "Su direccion IP no tiene permitido el acceso a este servicio."
    ) -> None:
        super().__init__(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


class LdapUnavailableError(HTTPException):
    """No se ha podido establecer conexion con ningun servidor LDAP configurado."""

    def __init__(
        self, detail: str = "El servicio de autenticacion no esta disponible en este momento."
    ) -> None:
        super().__init__(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)


class LdapPermissionDeniedError(HTTPException):
    """
    El directorio LDAP ha rechazado una operacion de autoservicio (cambio de
    contrasena o de atributos propios) por permisos insuficientes segun sus
    propias ACL (Access Control Lists) de autoservicio, aunque el bind como
    el propio usuario se haya realizado correctamente con su contrasena
    actual.
    """

    def __init__(
        self,
        detail: str = (
            "El directorio LDAP ha rechazado el cambio por permisos insuficientes de "
            "autoservicio."
        ),
    ) -> None:
        super().__init__(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


class PasswordPolicyViolationError(HTTPException):
    """
    La nueva contrasena propuesta en un cambio de contrasena de autoservicio
    no cumple la politica de contrasenas exigida por el propio directorio
    LDAP (por ejemplo, longitud minima, historico de contrasenas o
    complejidad impuestos por un overlay como ``ppolicy`` en OpenLDAP).

    Acepta un ``detail`` personalizable porque, a diferencia del resto de
    excepciones de este modulo, aqui interesa mostrar el mensaje concreto
    devuelto por el servidor LDAP (el unico que conoce realmente el motivo
    exacto del rechazo), en lugar de un texto generico.
    """

    def __init__(
        self,
        detail: str = (
            "La nueva contrasena no cumple la politica de contrasenas del directorio LDAP."
        ),
    ) -> None:
        super().__init__(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=detail)


class TooManyAttemptsError(HTTPException):
    """
    Demasiados intentos de autenticacion fallidos: la clave (usuario, IP o TOTP) esta bloqueada
    temporalmente (ver ``security.auth_rate_limit`` y ``app.services.rate_limit_service``).
    Incluye la cabecera ``Retry-After`` con los segundos que faltan para poder reintentar.
    """

    def __init__(self, retry_after_seconds: int) -> None:
        segundos = max(1, int(retry_after_seconds))
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Demasiados intentos fallidos. Vuelva a intentarlo dentro de "
                f"{segundos} segundos."
            ),
            headers={"Retry-After": str(segundos)},
        )


class EmailUnavailableError(HTTPException):
    """
    No se ha podido enviar un correo a traves del servidor SMTP configurado (ver
    ``app.services.email_service.EmailService``).

    Analoga a ``LdapUnavailableError`` pero para el dominio de envio de correo, usada
    UNICAMENTE por ``POST /api/v1/auth/password-reset/request`` (ver
    ``app.routers.password_reset``): cubre tanto un problema de configuracion (``smtp.host``
    vacio) como de comunicacion (servidor SMTP caido, credenciales incorrectas, timeout).
    """

    def __init__(
        self,
        detail: str = "El servicio de envio de correo no esta disponible en este momento.",
    ) -> None:
        super().__init__(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)


async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """
    Manejador de excepciones generico para ``HTTPException`` (y las
    subclases definidas en este modulo).

    Registra el incidente en el log de la aplicacion (a nivel WARNING) y devuelve una respuesta
    JSON con el cuerpo homogeneo ``{"detail": "..."}``, compatible con
    ``app.schemas.common.ErrorResponse``.

    La linea de log resultante incluye automaticamente la IP de origen de la peticion, en su
    propia columna ``ip`` -- no hace falta anadirla aqui explicitamente: la rellena
    ``app.core.client_ip.RequestIpFilter`` para CUALQUIER linea de log emitida durante esta
    peticion, a partir del contexto que fija ``app.middleware.request_context.
    RequestContextMiddleware`` (ver ``app.core.logging_config`` para el formato completo de las
    columnas del log).

    Pensado para registrarse en ``app.main`` con, por ejemplo:
        ``app.add_exception_handler(HTTPException, http_exception_handler)``

    Args:
        request: Peticion HTTP que provoco la excepcion.
        exc: Excepcion HTTP capturada.

    Returns:
        Respuesta JSON con el codigo de estado y el detalle de la excepcion.
    """
    causa = exc.__cause__
    if causa is not None:
        # Para errores 5xx (y en general cualquier excepcion propia lanzada con
        # "raise X from exc") interesa registrar tambien la causa original: el
        # 'detail' que se devuelve al cliente es deliberadamente generico (para no
        # filtrar detalles internos del directorio LDAP, la base de datos, etc.),
        # pero sin la causa el log no permite diagnosticar el problema real.
        logger.warning(
            "Excepcion HTTP %s en %s %s: %s (causa original: %s: %s)",
            exc.status_code,
            request.method,
            request.url.path,
            exc.detail,
            type(causa).__name__,
            causa,
        )
    else:
        logger.warning(
            "Excepcion HTTP %s en %s %s: %s",
            exc.status_code,
            request.method,
            request.url.path,
            exc.detail,
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )


class WebauthnDisabledError(HTTPException):
    """Las llaves de seguridad (``security.webauthn``) o el acceso sin contrasena estan desactivados."""

    def __init__(
        self, detail: str = "Las llaves de seguridad no estan activadas en este servidor."
    ) -> None:
        super().__init__(status_code=status.HTTP_404_NOT_FOUND, detail=detail)


class WebauthnCredentialNotFoundError(HTTPException):
    """La llave de seguridad indicada no existe o no pertenece al usuario autenticado."""

    def __init__(self, detail: str = "La llave de seguridad indicada no existe.") -> None:
        super().__init__(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
