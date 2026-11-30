"""
Middleware con dos responsabilidades relacionadas, ambas sobre el log de texto de la aplicacion
(ver ``app.core.logging_config`` para el formato completo de columnas):

1. Fija, para toda la duracion de una peticion, el contexto necesario para que CUALQUIER linea
   de log (no solo las que un router construye explicitamente a partir del objeto ``Request``)
   pueda mostrar la IP de origen (ver ``app.core.client_ip``).
2. Registra una linea de "access log" propia por peticion (metodo, ruta y codigo de estado),
   sustituyendo al access log que ``uvicorn`` genera por defecto -- desactivado explicitamente
   con ``--no-access-log`` (ver ``Dockerfile`` y ``scripts/run_dev.sh``) precisamente porque el
   suyo tiene su propio formato, ajeno por completo al del resto de la aplicacion (sin fecha en
   columna propia, sin IP en columna propia...).
"""

from __future__ import annotations

import logging

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.client_ip import bind_request_ip
from app.core.logging_config import ACCESS_LOGGER_NAME

_access_logger = logging.getLogger(ACCESS_LOGGER_NAME)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """
    Envuelve toda la peticion en ``app.core.client_ip.bind_request_ip``, de forma que la columna
    "ip" del log de texto (``%(ip)s`` en ``_LOG_FORMAT``, ver ``app.core.logging_config``) quede
    rellena con la IP de origen de esta peticion para cualquier registro de log emitido mientras
    se procesa -- incluido el eco de SQL de SQLAlchemy en modo DEBUG, la traza de negociacion
    SMTP, o cualquier ``logger.warning``/``logger.info`` de un servicio que no recibe el objeto
    ``Request`` -- y, ya con ese contexto fijado, registra la linea de access log propia
    (``app.access``) al terminar de procesarla.

    Se registra como el middleware MAS EXTERNO de la aplicacion (anadido el ultimo en
    ``app.main``, ver el comentario alli sobre el orden de ``add_middleware``), para que el
    contexto quede fijado antes incluso del filtrado de IPs (``IPFilterMiddleware``) y de CORS,
    y por tanto cubra la maxima parte posible del ciclo de vida de la peticion.

    La linea de access log se registra dentro de un ``try``/``finally`` para que se emita
    SIEMPRE, incluso si ``call_next`` propaga una excepcion no controlada (no envuelta en una
    ``HTTPException`` gestionada por ``app.core.exceptions.http_exception_handler``): en ese
    caso se registra con el codigo 500, y la excepcion se relanza sin modificar para que el
    resto del *stack* (incluido el manejador de errores por defecto de Starlette) siga
    funcionando exactamente igual que sin este middleware.
    """

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        with bind_request_ip(request):
            status_code = 500
            try:
                response = await call_next(request)
                status_code = response.status_code
                return response
            finally:
                _access_logger.info(
                    "%s %s -> %s", request.method, request.url.path, status_code
                )
