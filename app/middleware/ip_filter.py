"""
Middleware de filtrado de peticiones por direccion IP de origen.

Comprueba la IP del cliente que realiza cada peticion contra la lista
blanca configurada en ``api.allowed_ips`` (fichero de configuracion de la
aplicacion), que admite tanto direcciones IP sueltas como redes en notacion
CIDR (por ejemplo ``"10.0.0.0/8"``). Si esa lista esta vacia o no se ha
definido, el middleware no restringe nada: se permite el acceso desde
cualquier IP.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import get_settings


class IPFilterMiddleware(BaseHTTPMiddleware):
    """
    Middleware que rechaza con un 403 cualquier peticion cuya IP de origen
    (``request.client.host``) no coincida con ninguna entrada de
    ``api.allowed_ips``.

    La configuracion se lee en cada peticion mediante ``get_settings()``
    (cacheada internamente con ``functools.lru_cache``, por lo que esta
    lectura es practicamente gratuita) en lugar de fijarse una sola vez en
    ``__init__``, de forma que un cambio de configuracion en caliente (por
    ejemplo, recargando el proceso) se refleje sin tener que reconstruir el
    middleware.
    """

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """
        Comprueba la IP de origen de la peticion antes de dejarla continuar.

        Args:
            request: Peticion HTTP entrante.
            call_next: Siguiente manejador de la cadena de middlewares.

        Returns:
            La respuesta generada por ``call_next`` si la IP esta permitida,
            o una respuesta JSON 403 en caso contrario.
        """
        settings = get_settings()
        allowed_ips = settings.api.allowed_ips

        # Una lista vacia (o ausente en la configuracion) significa
        # "permitir todas las IPs": el filtro queda deshabilitado.
        if not allowed_ips:
            return await call_next(request)

        client_host = request.client.host if request.client is not None else None

        if client_host is None or not self._is_allowed(client_host, allowed_ips):
            return JSONResponse(
                status_code=403,
                content={"detail": "Origen no autorizado"},
            )

        return await call_next(request)

    @staticmethod
    def _is_allowed(client_host: str, allowed_entries: Iterable[str]) -> bool:
        """
        Comprueba si ``client_host`` coincide con alguna de las entradas de
        ``allowed_entries`` (direcciones IP sueltas o redes CIDR).

        Args:
            client_host: Direccion IP del cliente, tal como la reporta
                ``request.client.host``.
            allowed_entries: Lista de direcciones IP o redes CIDR
                permitidas (``api.allowed_ips``).

        Returns:
            ``True`` si ``client_host`` pertenece a alguna de las entradas,
            ``False`` en caso contrario (incluyendo el caso de que
            ``client_host`` no sea una direccion IP valida).
        """
        try:
            client_ip = ipaddress.ip_address(client_host)
        except ValueError:
            # Una IP de cliente que no se puede parsear (por ejemplo, un
            # nombre de host en entornos de test) nunca se considera
            # permitida: se prefiere fallar cerrado (denegar) por defecto.
            return False

        for entry in allowed_entries:
            try:
                # strict=False admite tanto una direccion IP suelta (que
                # ipaddress interpreta como una red /32 o /128) como una red
                # CIDR real (por ejemplo "10.0.0.0/8").
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                # Una entrada mal formada en la configuracion se ignora en
                # lugar de hacer fallar todo el filtrado.
                continue

            if client_ip in network:
                return True

        return False
