"""
Resolucion de la direccion IP y los puertos de origen/destino de una peticion HTTP.

Vive en su propio modulo (en lugar de en ``app.dependencies``, donde vivia originalmente
``get_client_ip``) para que tanto ``app.dependencies`` como ``app.core.exceptions`` puedan
importar estas funciones sin crear un import circular: ``app.dependencies`` ya importa
``app.core.exceptions`` (para ``NotAuthenticatedError``), asi que ``app.core.exceptions`` no
puede importar de vuelta desde ``app.dependencies``. ``app.dependencies`` sigue re-exportando
``get_client_ip`` para no romper los routers existentes (``from app.dependencies import
get_client_ip``).

Expone dos conceptos de IP deliberadamente distintos:

- :func:`get_direct_ip`: la IP de la conexion TCP directa (``request.client.host``). No puede
  falsificarse desde fuera, pero si la aplicacion esta detras de un proxy inverso sera la IP de
  ESE proxy, no la del cliente final.
- :func:`get_client_ip`: la IP "real" del cliente, resuelta a partir de las cabeceras
  ``X-Forwarded-For``/``X-Real-IP`` cuando estan presentes (tipicamente anadidas por ese proxy
  inverso), con `get_direct_ip` como ultimo recurso. Es la que se usa como
  ``audit_log.ip_address`` en todos los routers.

:func:`describe_client_ip` combina ambas en una cadena lista para mostrar en el log de texto de
la aplicacion, mostrando la IP "real" ADEMAS de la directa unicamente cuando difieren (es decir,
cuando la peticion trajo alguna de esas cabeceras).

Ademas expone los puertos de la conexion TCP:

- :func:`get_source_port`: el puerto efimero del CLIENTE que abrio la conexion
  (``request.client.port``). Igual que :func:`get_direct_ip`, si la aplicacion esta detras de un
  proxy inverso este es el puerto del PROXY, no el del cliente final -- no existe una cabecera
  estandar equivalente a ``X-Forwarded-For`` para el puerto de origen, asi que, a diferencia de
  la IP, aqui no hay una version "real" alternativa que resolver.
- :func:`get_destination_port`: el puerto en el que ESTE proceso acepto la conexion
  (``request.scope["server"]``, el puerto en el que escucha ``uvicorn``). Practicamente
  constante durante toda la vida de un proceso (coincide con ``api.port``, ver
  ``app.config``), pero se lee del propio ``scope`` de cada peticion, no de la configuracion,
  para que refleje fielmente lo que ha ocurrido a nivel de red en cada caso.

Ademas, este modulo expone el mecanismo que permite que las columnas "ip", "puerto_origen" y
"puerto_destino" del log de texto (ver ``app.core.logging_config``) aparezcan en CUALQUIER
registro emitido durante una peticion, no solo en los que reciben expresamente el objeto
``Request`` (por ejemplo, el eco de SQL de SQLAlchemy en modo DEBUG, o cualquier
``logger.info``/``logger.warning`` de un servicio que no tiene forma de recibir la peticion
actual): unas ``contextvars.ContextVar`` que
``app.middleware.request_context.RequestContextMiddleware`` fija al principio de cada peticion
(con :func:`bind_request_ip`) y que :class:`RequestIpFilter` lee para cada registro de log. Los
``ContextVar`` de Python se propagan correctamente a traves de ``anyio.to_thread.run_sync``
(usado por Starlette para ejecutar los endpoints y dependencias sincronos, la mayoria de los de
este proyecto, en un hilo distinto), asi que esto funciona igual para rutas ``def`` que ``async
def``.
"""

from __future__ import annotations

import contextvars
import ipaddress
import logging
from contextlib import contextmanager
from functools import lru_cache
from typing import Iterator

from fastapi import Request

# ContextVars con la IP y los puertos de origen/destino (ver describe_client_ip/get_source_port/
# get_destination_port) de la peticion HTTP actualmente en curso, fijadas por
# RequestContextMiddleware para toda la duracion de la peticion. Cadena vacia por defecto: ese
# es precisamente el valor que deben mostrar estas columnas del log para cualquier mensaje
# emitido FUERA del ciclo de vida de una peticion (por ejemplo, el mensaje de arranque de la
# aplicacion en app.main), en lugar de "None" o cualquier otro relleno.
_current_request_ip: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_request_ip", default=""
)
_current_source_port: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_source_port", default=""
)
_current_destination_port: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_destination_port", default=""
)


def get_current_request_ip() -> str:
    """
    Devuelve la IP de origen de la peticion HTTP actualmente en curso (ver
    :func:`describe_client_ip`), o una cadena vacia si no hay ninguna peticion en curso en este
    contexto (por ejemplo, durante el arranque de la aplicacion).

    Pensada para usarse desde :class:`RequestIpFilter`; el resto del codigo no deberia necesitar
    llamarla directamente.
    """
    return _current_request_ip.get()


def get_current_source_port() -> str:
    """
    Devuelve el puerto de origen (``get_source_port``) de la peticion HTTP actualmente en curso,
    como cadena, o una cadena vacia si no hay ninguna peticion en curso. Ver
    :func:`get_current_request_ip` para el mismo mecanismo aplicado a la IP.
    """
    return _current_source_port.get()


def get_current_destination_port() -> str:
    """
    Devuelve el puerto de destino (``get_destination_port``) de la peticion HTTP actualmente en
    curso, como cadena, o una cadena vacia si no hay ninguna peticion en curso. Ver
    :func:`get_current_request_ip` para el mismo mecanismo aplicado a la IP.
    """
    return _current_destination_port.get()


@contextmanager
def bind_request_ip(request: Request) -> Iterator[None]:
    """
    Fija, durante el bloque ``with``, la IP y los puertos de origen/destino de ``request`` (ver
    :func:`describe_client_ip`, :func:`get_source_port` y :func:`get_destination_port`) como los
    que devolveran :func:`get_current_request_ip`, :func:`get_current_source_port` y
    :func:`get_current_destination_port` -- y, por tanto, los que :class:`RequestIpFilter`
    anadira a cualquier registro de log emitido durante ese bloque, sea cual sea el logger de
    origen.

    Pensado para usarse desde ``app.middleware.request_context.RequestContextMiddleware``,
    envolviendo la peticion completa (desde antes del filtrado de IPs hasta la respuesta final).
    Restaura los valores anteriores de las ``ContextVar`` al salir del bloque (relevante sobre
    todo en tests, donde varias peticiones pueden compartir el mismo proceso).
    """
    token_ip = _current_request_ip.set(describe_client_ip(request))
    token_source_port = _current_source_port.set(_str_or_empty(get_source_port(request)))
    token_destination_port = _current_destination_port.set(
        _str_or_empty(get_destination_port(request))
    )
    try:
        yield
    finally:
        _current_request_ip.reset(token_ip)
        _current_source_port.reset(token_source_port)
        _current_destination_port.reset(token_destination_port)


class RequestIpFilter(logging.Filter):
    """
    Filtro de logging que anade a CUALQUIER registro los atributos ``ip``, ``source_port`` y
    ``destination_port`` de la peticion HTTP actualmente en curso (ver
    :func:`get_current_request_ip`, :func:`get_current_source_port` y
    :func:`get_current_destination_port`), o una cadena vacia en cada uno si no hay ninguna
    peticion en curso.

    Se instala sobre los manejadores del logger raiz (ver ``app.core.logging_config``), igual
    que ``app.core.log_redaction.SensitiveDataFilter``: asi ``%(ip)s``/``%(source_port)s``/
    ``%(destination_port)s`` pueden usarse en el formato de log (``_LOG_FORMAT``) como columnas
    mas, presentes en TODAS las lineas del log (vacias cuando no aplican) con independencia de
    si el logger de origen tuvo alguna vez acceso al objeto ``Request`` (por ejemplo,
    ``sqlalchemy.engine`` no lo tiene).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        record.ip = get_current_request_ip()
        record.source_port = get_current_source_port()
        record.destination_port = get_current_destination_port()
        return True


def _str_or_empty(value: int | None) -> str:
    """Convierte ``value`` a cadena, o devuelve una cadena vacia si es ``None``."""
    return str(value) if value is not None else ""


def get_source_port(request: Request) -> int | None:
    """
    Devuelve el puerto efimero desde el que el CLIENTE abrio la conexion TCP
    (``request.client.port``).

    Igual que :func:`get_direct_ip`, si la aplicacion esta desplegada detras de un proxy inverso
    o balanceador, este es el puerto del PROXY, no el del cliente final: a diferencia de la IP,
    no existe una cabecera estandar equivalente a ``X-Forwarded-For`` que permita resolver el
    puerto de origen "real" del cliente detras de un proxy, asi que esta funcion no ofrece un
    equivalente a :func:`get_client_ip` para el puerto.

    Args:
        request: Peticion HTTP actual.

    Returns:
        El puerto de origen de la conexion TCP, o ``None`` si no hay informacion de cliente
        disponible (por ejemplo, en algunos entornos de test sin cliente real conectado).
    """
    return request.client.port if request.client is not None else None


def get_destination_port(request: Request) -> int | None:
    """
    Devuelve el puerto en el que ESTE proceso acepto la conexion (``request.scope["server"]``,
    el puerto en el que escucha ``uvicorn``).

    Practicamente constante durante toda la vida de un proceso (coincide con ``api.port``, ver
    ``app.config``, salvo despliegues atipicos con varios puertos), pero se lee del propio
    ``scope`` ASGI de cada peticion en lugar de la configuracion cargada, para que refleje
    fielmente lo ocurrido a nivel de red en cada caso, no lo que se pretendia configurar.

    Args:
        request: Peticion HTTP actual.

    Returns:
        El puerto de destino de la conexion TCP, o ``None`` si el servidor ASGI no expone esa
        informacion en el ``scope`` (poco habitual, pero permitido por la especificacion ASGI).
    """
    server = request.scope.get("server")
    if not server:
        return None
    return server[1]


def get_direct_ip(request: Request) -> str | None:
    """
    Devuelve la IP de la conexion TCP directa (``request.client.host``), SIN aplicar ningun
    procesamiento de cabeceras de proxy inverso.

    A diferencia de :func:`get_client_ip`, este valor no puede falsificarse desde fuera (es la
    IP con la que el sistema operativo acepto la conexion TCP, no un dato que el propio cliente
    proporciona en una cabecera de peticion), pero, si la aplicacion esta desplegada detras de
    un proxy inverso o balanceador, sera la IP de ESE proxy, no la del cliente final.

    Args:
        request: Peticion HTTP actual.

    Returns:
        La IP de la conexion TCP directa, o ``None`` si no hay informacion de cliente
        disponible (por ejemplo, en algunos entornos de test sin cliente real conectado).
    """
    return request.client.host if request.client is not None else None


# Redes de proxies de confianza ya parseadas; None significa "cualquiera" ("*").
_Redes = tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None


@lru_cache(maxsize=8)
def _redes_de_confianza(trusted_proxies: tuple[str, ...]) -> _Redes:
    if "*" in trusted_proxies:
        return None
    return tuple(ipaddress.ip_network(entrada, strict=False) for entrada in trusted_proxies)


def _es_de_confianza(ip: str | None, redes: _Redes) -> bool:
    if redes is None:
        return True
    if ip is None:
        return False
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(direccion in red for red in redes)


def _normalizar_ip(valor: str) -> str | None:
    """
    Devuelve ``valor`` como IP normalizada, o ``None`` si no es una IP valida. Admite las formas
    con puerto que algunos proxies anaden ("203.0.113.5:4711", "[2001:db8::1]:4711").
    """
    valor = valor.strip()
    if valor.startswith("[") and "]" in valor:
        valor = valor[1 : valor.index("]")]
    elif valor.count(":") == 1:
        valor = valor.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(valor))
    except ValueError:
        return None


def get_client_ip(
    request: Request, trusted_proxies: list[str] | tuple[str, ...] | None = None
) -> str | None:
    """
    Obtiene la direccion IP "real" del cliente que origino la peticion, teniendo en cuenta que
    la aplicacion puede desplegarse detras de un proxy inverso o balanceador.

    Las cabeceras ``X-Forwarded-For``/``X-Real-IP`` solo se tienen en cuenta si la conexion TCP
    directa viene de un proxy de confianza (``api.trusted_proxies``, ``["*"]`` por defecto: de
    cualquiera). Si no, cualquier cliente podria falsear su IP enviandolas, y con ello la
    auditoria (``audit_log.ip_address``) y los limites de intentos por IP.

    Orden de resolucion:

    1. Si la IP directa (:func:`get_direct_ip`) no es de un proxy de confianza: la IP directa.
    2. ``X-Forwarded-For``: se recorre de DERECHA a IZQUIERDA (cada proxy anade al final la IP
       de quien le conecto) saltando los proxies de confianza; se devuelve la primera IP que no
       lo es. Con ``"*"`` todas lo son, asi que se devuelve la primera de la lista (la del
       cliente original), como en versiones anteriores. Un valor que no sea una IP valida
       detiene el recorrido y se usa la ultima IP valida vista.
    3. ``X-Real-IP``, si es una IP valida y no hay ``X-Forwarded-For``.
    4. La IP directa.

    Args:
        request: Peticion HTTP actual.
        trusted_proxies: Proxies de confianza; si es ``None``, se usa
            ``api.trusted_proxies`` de la configuracion.

    Returns:
        La direccion IP "real" del cliente como cadena (siempre una IP valida y normalizada), o
        ``None`` si no se puede determinar.
    """
    if trusted_proxies is None:
        from app.config import get_settings

        trusted_proxies = get_settings().api.trusted_proxies
    redes = _redes_de_confianza(tuple(trusted_proxies))

    direct_ip = get_direct_ip(request)
    if not _es_de_confianza(direct_ip, redes):
        return direct_ip

    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        candidata = direct_ip
        for salto in reversed([parte for parte in forwarded_for.split(",") if parte.strip()]):
            ip = _normalizar_ip(salto)
            if ip is None:
                break
            candidata = ip
            if not _es_de_confianza(ip, redes):
                return ip
        return candidata

    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        ip = _normalizar_ip(real_ip)
        if ip is not None:
            return ip

    return direct_ip


def describe_client_ip(request: Request) -> str:
    """
    Construye una descripcion de la IP de origen de una peticion pensada para el log de TEXTO
    de la aplicacion (a diferencia de :func:`get_client_ip`, pensada para el campo unico
    ``audit_log.ip_address``).

    Incluye SIEMPRE la IP de la conexion TCP directa (:func:`get_direct_ip`) y, UNICAMENTE si la
    peticion trae la cabecera ``X-Forwarded-For`` o ``X-Real-IP`` y su valor resuelto difiere de
    esa IP directa, anade tambien la IP "real" resuelta a partir de esas cabeceras
    (:func:`get_client_ip`): exactamente el caso en el que interesa ver ambas IPs por separado,
    la del proxy que conecto de verdad y la del cliente que ese proxy dice representar.

    Args:
        request: Peticion HTTP actual.

    Returns:
        Una cadena lista para mostrar en el log, por ejemplo ``"203.0.113.5"`` (sin cabeceras de
        proxy), ``"203.0.113.5 (IP real segun X-Forwarded-For/X-Real-IP: 198.51.100.9)"``, o una
        cadena vacia si no hay ninguna IP disponible (por ejemplo, en algunos entornos de test
        sin cliente real conectado) -- nunca la cadena literal ``"None"``.
    """
    direct_ip = get_direct_ip(request)
    real_ip = get_client_ip(request)

    if real_ip is not None and real_ip != direct_ip:
        if direct_ip is None:
            return real_ip
        return f"{direct_ip} (IP real segun X-Forwarded-For/X-Real-IP: {real_ip})"

    return direct_ip or ""
