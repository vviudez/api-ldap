"""
Configuracion del sistema de logging de la aplicacion.

Centraliza el formato, nivel y destino de los logs a partir de la seccion
``api.logging`` de la configuracion de la aplicacion (ver ``app.config``).
Se registran dos manejadores sobre el logger raiz: uno de consola (util en
desarrollo y contenedores) y otro de fichero (persistencia local del log).

Formato uniforme de las lineas de log
--------------------------------------
Todas las lineas del log (de cualquier logger: la propia aplicacion, ``sqlalchemy.engine``,
``uvicorn``...) siguen SIEMPRE las mismas columnas, separadas por ``" | "``:

    <fecha y hora> | <nivel> | <ip> | <puerto origen> | <puerto destino> | <modulo> | <mensaje>

Tres decisiones deliberadas para que esto sea cierto siempre, sin excepciones, para CUALQUIER
logger (incluido ``uvicorn``, que por defecto tiene su propio formato completamente distinto,
ver mas abajo):

- La columna ``<fecha y hora>`` la pone ``logging.Formatter`` de por si en cualquier registro:
  siempre esta presente, nunca vacia.
- Las columnas ``ip``, ``puerto origen`` y ``puerto destino`` (la IP y los puertos de origen y
  destino de la conexion TCP de la peticion que provoco el registro, ver
  ``app.core.client_ip``) estan presentes en TODAS las lineas, pero pueden estar VACIAS (no se
  omite la columna, ni se rellena con un valor de repuesto como ``"None"``) cuando el registro
  no esta asociado a ninguna peticion HTTP en curso (por ejemplo, el mensaje de arranque de la
  aplicacion). Las rellena ``app.core.client_ip.RequestIpFilter``, instalado sobre los dos
  manejadores igual que ``SensitiveDataFilter`` (ver mas abajo), a partir del contexto que fija
  ``app.middleware.request_context.RequestContextMiddleware`` para cada peticion -- por eso
  funciona incluso para loggers que nunca reciben el objeto ``Request`` (como
  ``sqlalchemy.engine``). La columna ``modulo`` (``%(name)s``, el nombre del logger de origen)
  tambien esta siempre presente: todo ``logging.Logger`` tiene un nombre por definicion.
- ``_SingleLineFormatter`` garantiza que cada REGISTRO de log ocupe exactamente UNA linea fisica
  del fichero, sustituyendo cualquier salto de linea que pudiera contener el mensaje (por
  ejemplo, una instruccion SQL de varias lineas ecoada por SQLAlchemy en modo DEBUG) por la
  secuencia literal de dos caracteres ``\\n``. Sin esto, esas lineas de continuacion apareceran
  en el fichero SIN ninguna de las columnas anteriores (ni fecha, ni nivel, ni IP), rompiendo la
  consistencia del formato para quien procese el log linea a linea (``grep``, un agregador de
  logs, etc.).

``uvicorn`` (el servidor ASGI): access log propio sustituido, resto redirigido
--------------------------------------------------------------------------------
Por defecto, ``uvicorn`` configura sus propios loggers (``"uvicorn"``, ``"uvicorn.error"``,
``"uvicorn.access"``) con su propio formato y sus propios manejadores, con independencia total
de todo lo anterior -- por ejemplo, una linea de acceso como
``INFO:     172.18.0.1:60064 - "GET /api/v1/auth/me/photo HTTP/1.1" 200 OK``, sin fecha, sin IP
en columna propia, sin ninguna de las columnas de arriba. Dos medidas para que esto no ocurra:

1. **El access log de ``uvicorn`` se desactiva** (``--no-access-log``, ver ``Dockerfile`` y
   ``scripts/run_dev.sh``) y se sustituye por uno propio, generado por
   ``app.middleware.request_context.RequestContextMiddleware`` (logger ``"app.access"``): una
   linea por peticion, con el mismo formato que cualquier otra, IP incluida (que en el access
   log de ``uvicorn`` viaja dentro del propio mensaje, no en una columna aparte).
2. **El resto de mensajes de ``uvicorn`` (arranque, parada...) se redirige** al logger raiz:
   ``setup_logging`` vacia los manejadores propios de ``"uvicorn"``/``"uvicorn.error"`` y activa
   su propagacion, para que pasen por los MISMOS manejadores, filtros y formato que el resto de
   la aplicacion (con la columna ``ip`` vacia, al no estar asociados a ninguna peticion
   concreta). ``"uvicorn.access"`` se deja deliberadamente FUERA de esta redireccion (ver
   ``_UVICORN_LOGGER_NAMES``): forma parte de la medida 1 anterior, no de esta.

Cuando el nivel configurado es ``DEBUG``, ademas:

- Se activa el eco de las consultas SQL ejecutadas por SQLAlchemy (instruccion mas parametros
  bind) -- ver ``_configure_sqlalchemy_echo``.
- ``app.services.email_service.EmailService`` registra la negociacion SMTP completa (conexion,
  EHLO, STARTTLS, envio) a traves de ``logger.isEnabledFor(logging.DEBUG)``, sin necesidad de
  ninguna configuracion adicional aqui.

En ambos casos, y en general para cualquier mensaje de log de la aplicacion, se instala tambien
``app.core.log_redaction.SensitiveDataFilter`` sobre los dos manejadores para evitar que
contrasenas u otros secretos conocidos por la configuracion aparezcan en claro (ver ese modulo
para el detalle de que se redacta y por que).
"""

from __future__ import annotations

import logging
from pathlib import Path

from app.config import AppConfig
from app.core.client_ip import RequestIpFilter
from app.core.log_redaction import SensitiveDataFilter, collect_known_secrets

# Formato de log: fecha y hora, nivel, IP de origen, puerto de origen y puerto de destino de la
# peticion (los tres vacios si no aplica, ver RequestIpFilter), nombre del logger ("modulo") y
# mensaje.
_LOG_FORMAT = (
    "%(asctime)s | %(levelname)-8s | %(ip)s | %(source_port)s | %(destination_port)s | "
    "%(name)s | %(message)s"
)
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Logger sobre el que SQLAlchemy emite el eco de las consultas SQL (instruccion + parametros
# bind) cuando su nivel efectivo es INFO o mas detallado (ver ``_configure_sqlalchemy_echo``).
_SQLALCHEMY_ENGINE_LOGGER_NAME = "sqlalchemy.engine"

# Loggers propios de uvicorn que, por defecto, tienen sus propios manejadores y su propio
# formato (ver ``_redirect_uvicorn_logging``): "uvicorn" (general) y "uvicorn.error" (arranque,
# parada, errores del propio servidor). Deliberadamente NO incluye "uvicorn.access" (el access
# log, una linea por peticion): ese se desactiva aparte con --no-access-log (ver el docstring
# del modulo) y se sustituye por el propio de la aplicacion, no se redirige. Redirigirlo tambien
# aqui (fijando "propagate = True") seria contraproducente: uvicorn decide si loguear cada
# peticion mirando "logging.getLogger('uvicorn.access').hasHandlers()", que con la propagacion
# activada encontraria los manejadores del logger raiz (los de esta aplicacion) y volveria a
# considerar el access log "activo" -- justo lo que --no-access-log pretende evitar --,
# duplicando cada peticion (una vez desde "uvicorn.access", otra desde el "app.access" propio).
_UVICORN_LOGGER_NAMES = ("uvicorn", "uvicorn.error")

# Nombre del logger dedicado al access log propio de la aplicacion (una linea por peticion, ver
# app.middleware.request_context.RequestContextMiddleware), que sustituye al de uvicorn.
ACCESS_LOGGER_NAME = "app.access"


class _SingleLineFormatter(logging.Formatter):
    """
    ``logging.Formatter`` que garantiza que la linea formateada final no contenga NINGUN salto
    de linea, sustituyendo cualquiera que hubiera (en el mensaje, o en una traza de excepcion si
    la hubiera) por la secuencia literal de dos caracteres ``\\n`` (una barra invertida seguida
    de una "n", NO un salto de linea real).

    Necesario porque algunos mensajes son, por naturaleza, multilinea -- el mas habitual en este
    proyecto es el eco de una instruccion SQL de varias lineas que SQLAlchemy emite en modo
    DEBUG-- y ``logging.Formatter`` normal los escribiria tal cual, partiendo un unico REGISTRO
    de log en varias lineas FISICAS del fichero, de las cuales solo la primera lleva el prefijo
    con fecha/nivel/logger/ip (ver el docstring del modulo). Al aplicarse aqui, sobre el
    resultado YA formateado (no sobre ``record.msg``), cubre por igual cualquier origen de saltos
    de linea, sin tener que localizar y arreglar cada mensaje multilinea uno por uno.
    """

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return formatted.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def setup_logging(config: AppConfig) -> None:
    """
    Configura el logging raiz de Python a partir de la seccion ``api.logging``
    de la configuracion de la aplicacion.

    Anade al logger raiz un manejador de consola (stdout) y un manejador de
    fichero cuya ruta viene dada por ``config.api.logging.file``; el
    directorio contenedor del fichero de log se crea automaticamente si no
    existe. Si la funcion se invoca varias veces (por ejemplo en tests), los
    manejadores previos se eliminan para evitar registros duplicados.

    Tambien instala el filtro de redaccion de secretos (ver modulo ``app.core.log_redaction``) y
    el que rellena la columna "ip" (``app.core.client_ip.RequestIpFilter``) sobre ambos
    manejadores, y activa o desactiva el eco de SQL de SQLAlchemy segun el nivel configurado
    (ver ``_configure_sqlalchemy_echo``).

    Args:
        config: Configuracion completa de la aplicacion, de la que se lee el
            nivel de log (``config.api.logging.level``) y la ruta del
            fichero de log (``config.api.logging.file``).
    """
    log_level_name = config.api.logging.level.upper()
    log_level = getattr(logging, log_level_name, logging.INFO)

    log_file_path = Path(config.api.logging.file)
    log_file_path.parent.mkdir(parents=True, exist_ok=True)

    formatter = _SingleLineFormatter(fmt=_LOG_FORMAT, datefmt=_DATE_FORMAT)
    sensitive_filter = SensitiveDataFilter(collect_known_secrets(config))
    request_ip_filter = RequestIpFilter()

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.addFilter(request_ip_filter)
    console_handler.addFilter(sensitive_filter)

    file_handler = logging.FileHandler(log_file_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.addFilter(request_ip_filter)
    file_handler.addFilter(sensitive_filter)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    # Se eliminan los manejadores existentes para evitar duplicar lineas de
    # log si setup_logging() se invoca mas de una vez durante la vida del
    # proceso (por ejemplo, en la suite de tests).
    root_logger.handlers.clear()
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    _configure_sqlalchemy_echo(log_level)
    _redirect_uvicorn_logging()


def _redirect_uvicorn_logging() -> None:
    """
    Hace que los loggers propios de ``uvicorn`` en ``_UVICORN_LOGGER_NAMES`` (``"uvicorn"`` y
    ``"uvicorn.error"``; deliberadamente NO ``"uvicorn.access"``, ver la constante) usen los
    MISMOS manejadores que el resto de la aplicacion, en lugar de los suyos propios (con su
    propio formato, completamente distinto, ver el docstring del modulo), vaciando sus
    manejadores propios y activando la propagacion hacia el logger raiz.

    Se invoca DESPUES de configurar los manejadores del logger raiz (ver ``setup_logging``), y
    ANTES de que ``uvicorn.Server`` registre sus propios mensajes de arranque: ``app.main`` debe
    invocar ``setup_logging`` al importarse el modulo (no solo dentro de un evento "startup" de
    FastAPI, que se dispara mas tarde, cuando ``uvicorn`` ya ha registrado sus primeros
    mensajes de arranque con su formato original) para que esto cubra tambien esos mensajes.

    No hace falta reconfigurar el NIVEL de estos loggers (a diferencia de
    ``_configure_sqlalchemy_echo``): con ``propagate = True`` y sin manejadores propios, el
    nivel efectivo que se aplica es el que ya tengan asignado (por defecto, ``NOTSET``, por lo
    que heredan el del logger raiz, igual que cualquier otro logger de la aplicacion).
    """
    for logger_name in _UVICORN_LOGGER_NAMES:
        uvicorn_logger = logging.getLogger(logger_name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True


def _configure_sqlalchemy_echo(log_level: int) -> None:
    """
    Activa o desactiva el eco de las consultas SQL de SQLAlchemy segun el nivel de log
    configurado, solo cuando este es ``DEBUG`` (o mas detallado).

    SQLAlchemy fija su propio logger ``"sqlalchemy"`` a ``WARNING`` en el momento en que se
    importa el paquete (ver ``sqlalchemy.log``), con independencia total del nivel del logger
    raiz de esta aplicacion. Sin esta funcion, activar el modo DEBUG de la aplicacion (seccion
    ``api.logging.level``) NO haria que se echoaran las consultas SQL: el logger
    ``"sqlalchemy.engine"`` seguiria heredando el ``WARNING`` de su logger padre ``"sqlalchemy"``
    en lugar del nivel DEBUG del logger raiz.

    Al activarse, SQLAlchemy registra tanto la instruccion SQL como sus parametros bind (via
    ``logging.getLogger("sqlalchemy.engine").info(...)``); esos parametros pasan igualmente por
    ``SensitiveDataFilter`` (instalado sobre los manejadores del logger raiz) antes de escribirse
    en el log, igual que cualquier otro mensaje.

    Se restaura explicitamente ``WARNING`` cuando el nivel configurado no es DEBUG, en lugar de
    limitarse a no tocar el logger, porque ``setup_logging`` puede invocarse mas de una vez
    durante la vida del proceso (por ejemplo, en la suite de tests, o si en el futuro se
    recargara la configuracion en caliente): sin este restablecimiento explicito, una invocacion
    previa en DEBUG dejaria el eco de SQL activo aunque una invocacion posterior bajara el nivel.
    """
    sqlalchemy_engine_logger = logging.getLogger(_SQLALCHEMY_ENGINE_LOGGER_NAME)
    if log_level <= logging.DEBUG:
        sqlalchemy_engine_logger.setLevel(logging.INFO)
    else:
        sqlalchemy_engine_logger.setLevel(logging.WARNING)
