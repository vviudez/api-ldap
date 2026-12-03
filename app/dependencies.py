"""
Dependencias de FastAPI compartidas por los routers de la aplicacion.

Este modulo centraliza dos dependencias transversales:

- :func:`get_current_user`: resuelve la identidad del cliente que realiza la
  peticion, aceptando tres mecanismos de autenticacion (cabecera
  ``Authorization: Bearer <valor>``, cookie de sesion o cabecera
  ``X-API-Key``) y devolviendo siempre el mismo tipo de objeto
  (:class:`CurrentUser`) independientemente de cual se haya usado.
- :func:`get_client_ip` (re-exportada desde ``app.core.client_ip``, ver ese modulo para el
  detalle completo): obtiene la direccion IP "real" del cliente, teniendo en cuenta que la
  aplicacion puede desplegarse detras de un proxy inverso que anada la cabecera
  ``X-Forwarded-For`` o ``X-Real-IP``.

``get_client_ip`` vive en ``app.core.client_ip``, no en este modulo, para evitar un import
circular: este modulo ya importa ``app.core.exceptions`` (para ``NotAuthenticatedError``), asi
que ``app.core.exceptions`` no podria importar de vuelta de aqui si necesitara tambien resolver
la IP de una peticion (como hace, para el log de texto, ``http_exception_handler``). Se
mantiene la re-exportacion aqui para no obligar a los routers existentes a cambiar su import
(``from app.dependencies import get_client_ip``).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import AppConfig, get_settings
from app.core.client_ip import get_client_ip  # noqa: F401 - re-exportada para los routers
from app.core.exceptions import NotAuthenticatedError
from app.db.models import UserSession
from app.db.session import get_db
from app.services.apikey_service import ApiKeyService
from app.services.ldap_service import LdapService
from app.services.session_service import SessionService

# Esquema Bearer opcional (``auto_error=False``): si la cabecera ``Authorization``
# no esta presente o no tiene el formato "Bearer <valor>", esta dependencia
# simplemente devuelve ``None`` en lugar de lanzar un 403 automatico, de forma que
# el flujo pueda seguir cayendo al mecanismo existente de cookie/``X-API-Key`` (ver
# :func:`get_current_user`). Se declara a nivel de modulo, igual que el resto de
# dependencias transversales, para que FastAPI la reutilice como el esquema de
# seguridad mostrado en el boton "Authorize" de Swagger UI.
bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Pegue aqui el access_token devuelto por /login o una API key generada en /apikeys.",
)


@dataclass
class CurrentUser:
    """
    Representa al usuario autenticado que realiza la peticion actual,
    independientemente del mecanismo de autenticacion utilizado.

    Attributes:
        username: Nombre de usuario LDAP autenticado.
        auth_method: Mecanismo de autenticacion empleado en esta peticion:
            ``"session"`` si se autentico mediante la cookie de sesion, o
            ``"api_key"`` si se autentico mediante la cabecera ``X-API-Key``.
        credential: Credencial con la que se autentico ORIGINALMENTE el usuario:
            ``"password"`` (sesion creada con usuario y contrasena) o ``"api_key"``
            (cabecera ``X-API-Key``/Bearer con una API key, o una sesion creada con
            ``POST /login`` usando una API key). Es lo que deben comprobar los
            endpoints reservados a quien conoce la contrasena, como la generacion de
            API keys: ``auth_method`` no basta, porque una API key puede canjearse en
            ``/login`` por una sesion (``auth_method="session"``), y sin esta
            distincion una clave filtrada bastaria para crear otras y conservar el
            acceso aunque se revocase la original. ``"webauthn"``: sesion abierta con una
            llave de seguridad sin contrasena (``POST /webauthn/login/verify``); para generar
            API keys debe enviar ademas la contrasena.
    """

    username: str
    auth_method: Literal["session", "api_key"]
    credential: Literal["password", "api_key", "webauthn"]


def _current_user_from_session(
    session_record: UserSession,
    origin_api_key_id: int | None,
    origin_webauthn_credential_id: int | None = None,
) -> CurrentUser:
    """Construye el :class:`CurrentUser` de una sesion ya validada, segun como se creo."""
    credential: Literal["password", "api_key", "webauthn"] = "password"
    if origin_api_key_id is not None:
        credential = "api_key"
    elif origin_webauthn_credential_id is not None:
        credential = "webauthn"
    return CurrentUser(
        username=session_record.username, auth_method="session", credential=credential
    )


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    settings: AppConfig = Depends(get_settings),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> CurrentUser:
    """
    Resuelve la identidad del usuario autenticado a partir de la peticion
    actual, probando primero la cabecera ``Authorization: Bearer <valor>``
    y, si no esta presente o no es valida, cayendo al mecanismo existente de
    cookie de sesion y, en su defecto, cabecera ``X-API-Key``.

    Orden de comprobacion:
        1. Cabecera ``Authorization: Bearer <valor>``: si esta presente, el
           valor tras "Bearer " se prueba primero como token de sesion
           (``SessionService.validate_session``) y, si no lo es, como API
           key (``ApiKeyService.validate_api_key``). Este es el mecanismo
           pensado para el boton "Authorize" de Swagger UI y para clientes
           API/programaticos.
        2. Cookie de sesion (con el nombre configurado en
           ``api.session.cookie_name``): si no hubo credenciales Bearer
           validas, y la cookie esta presente y
           ``SessionService.validate_session`` la acepta, se devuelve un
           :class:`CurrentUser` con ``auth_method="session"``.
        3. Cabecera ``X-API-Key``: si tampoco hubo cookie valida, y esta
           cabecera esta presente y ``ApiKeyService.validate_api_key`` la
           acepta, se devuelve un :class:`CurrentUser` con
           ``auth_method="api_key"``.

    Si ninguno de los tres mecanismos produce una identidad valida, se lanza
    un error 401.

    Args:
        request: Peticion HTTP actual.
        db: Sesion de base de datos (inyectada via ``Depends(get_db)``).
        settings: Configuracion de la aplicacion (inyectada via
            ``Depends(get_settings)``).
        credentials: Credenciales Bearer extraidas de la cabecera
            ``Authorization`` (inyectadas via ``Depends(bearer_scheme)``),
            o ``None`` si la peticion no incluye esa cabecera con el
            formato "Bearer <valor>".

    Returns:
        El :class:`CurrentUser` resuelto.

    Raises:
        NotAuthenticatedError: si no hay credenciales Bearer, cookie de
            sesion ni cabecera ``X-API-Key`` validas en la peticion (error
            401).
    """
    if credentials is not None:
        bearer_value = credentials.credentials

        session_service = SessionService(db, settings)
        validada = session_service.validate_session_with_origin(bearer_value)
        if validada is not None:
            return _current_user_from_session(*validada)

        apikey_service = ApiKeyService(db, settings)
        api_key_record = apikey_service.validate_api_key(bearer_value)
        if api_key_record is not None:
            return CurrentUser(
                username=api_key_record.username, auth_method="api_key", credential="api_key"
            )

    cookie_name = settings.api.session.cookie_name
    session_token = request.cookies.get(cookie_name)

    if session_token:
        session_service = SessionService(db, settings)
        validada = session_service.validate_session_with_origin(session_token)
        if validada is not None:
            return _current_user_from_session(*validada)

    api_key_value = request.headers.get("X-API-Key")

    if api_key_value:
        apikey_service = ApiKeyService(db, settings)
        api_key_record = apikey_service.validate_api_key(api_key_value)
        if api_key_record is not None:
            return CurrentUser(
                username=api_key_record.username, auth_method="api_key", credential="api_key"
            )

    raise NotAuthenticatedError(detail="No autenticado")


def get_ldap_service(settings: AppConfig = Depends(get_settings)) -> Iterator[LdapService]:
    """
    Dependencia de FastAPI que entrega un :class:`LdapService` para la peticion actual y cierra
    su conexion de servicio al terminar (ver ``LdapService.close``), tanto si la peticion acaba
    bien como con error.
    """
    service = LdapService(settings.ldap)
    try:
        yield service
    finally:
        service.close()
