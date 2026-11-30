"""
Redaccion de datos sensibles en los mensajes de log.

Usado por ``app.core.logging_config.setup_logging`` para evitar que contrasenas u otros
secretos aparezcan en claro en los logs. Cobra especial importancia en modo ``DEBUG``, donde se
registra informacion mucho mas detallada de lo habitual (eco de las consultas SQL de
SQLAlchemy, incluidos sus parametros bind; ver ``_configure_sqlalchemy_echo`` en
``logging_config.py``) que en condiciones normales podria arrastrar consigo un valor sensible.

Se aplican dos mecanismos, sobre el mensaje YA formateado de cada registro de log:

1. **Sustitucion literal de los secretos conocidos** de la configuracion cargada (contrasena de
   bind LDAP, de la cuenta de servicio de restablecimiento de contrasenas, de la base de datos y
   del servidor SMTP, y la "pepper" de ``security.secret_key``): si alguno de estos valores
   exactos aparece en cualquier mensaje, se sustituye por ``***``. Es el mecanismo mas fiable, ya
   que no depende de reconocer un patron: sustituye exactamente los secretos que esta instancia
   de la aplicacion sabe que son secretos.
2. **Un patron generico "clave=valor"** para nombres de campo habituales (``password``,
   ``passwd``, ``contrasena``, ``secret``...), como red de seguridad adicional para valores que
   no se conocen de antemano en el momento de arrancar la aplicacion (por ejemplo, si algun
   mensaje de error llegara a interpolar una contrasena nueva provista por el propio usuario en
   una peticion).

Ninguno de los dos mecanismos cubre valores codificados (no simplemente en claro) -- por
ejemplo, las credenciales que viaja en base64 durante la negociacion AUTH de SMTP, que no
contienen literalmente la palabra "password" ni el valor en claro de la contrasena. Ese caso se
trata por separado, ocultando directamente esas lineas antes de registrarlas (ver
``app.services.email_service._LoggingSMTP``).
"""

from __future__ import annotations

import logging
import re

from app.config import AppConfig

_MASCARA = "***"

# Patron generico "clave=valor" (estilo variable de entorno/query string) o JSON/dict
# "clave": "valor", para nombres de campo que habitualmente contienen un secreto.
#
# Deliberadamente NO se acepta "clave: valor" con la clave sin comillas: esta aplicacion registra
# constantemente lineas con el formato "<ruta o mensaje>: <detalle>" (por ejemplo
# "... POST /api/v1/auth/password: La contrasena actual no es correcta."), y la ruta
# "/api/v1/auth/password" seguida de ": " coincidiria con ese patron sin aportar ninguna
# proteccion real, censurando en cambio el mensaje de error legitimo que sigue. Exigir bien un
# "=" bien comillas alrededor de la clave (estilo JSON) elimina ese falso positivo: ninguna ruta
# ni frase normal en castellano escribe la palabra "password" entre comillas o seguida de "=".
_PATRON_SECRETO_GENERICO = re.compile(
    r"""
    \b(?P<clave_igual>password|passwd|pwd|contrase[nñ]a|secret)\s*=\s*
    (?P<valor_igual>[^\s"',)}\]]+)
    |
    ["'](?P<clave_json>password|passwd|pwd|contrase[nñ]a|secret)["']\s*:\s*
    ["'](?P<valor_json>[^"']*)["']
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _redactar_coincidencia_generica(match: re.Match[str]) -> str:
    """Reconstruye la coincidencia sustituyendo unicamente el valor por ``_MASCARA``."""
    if match.group("clave_igual") is not None:
        return f"{match.group('clave_igual')}={_MASCARA}"
    return f'"{match.group("clave_json")}": "{_MASCARA}"'


def collect_known_secrets(config: AppConfig) -> list[str]:
    """
    Recopila los valores secretos conocidos de la configuracion ya cargada, para sustituirlos
    literalmente en cualquier mensaje de log donde pudieran aparecer.

    Se descartan los valores vacios o ``None`` (campos opcionales sin configurar): no son
    secretos reales y, si se sustituyeran tal cual, una cadena vacia coincidiria con cualquier
    posicion de cualquier mensaje.
    """
    candidatos = [
        config.security.secret_key,
        config.ldap.bind_password,
        config.ldap.password_reset_bind_password,
        config.database.mariadb.password,
        config.database.postgresql.password,
        config.smtp.password,
    ]
    return [valor for valor in candidatos if valor]


class SensitiveDataFilter(logging.Filter):
    """
    Filtro de logging que sustituye por ``***`` cualquier secreto conocido (ver
    :func:`collect_known_secrets`) y cualquier patron generico de "clave=valor" sensible que
    aparezca en el mensaje ya formateado de un registro.

    Se instala sobre los MANEJADORES (``Handler``) del logger raiz, no sobre loggers concretos
    (ver ``setup_logging``): un filtro asociado a un logger solo se evalua para los registros
    emitidos directamente por ese logger, mientras que uno asociado a un manejador se evalua
    para todo registro que llegue hasta el por propagacion, sea cual sea el logger de origen
    (``app.services.email_service``, ``sqlalchemy.engine``, etc.). Esto permite proteger por
    igual los mensajes propios de la aplicacion, el eco de consultas SQL en modo DEBUG y la
    traza de negociacion SMTP con un unico punto de control.
    """

    def __init__(self, known_secrets: list[str]) -> None:
        super().__init__()
        self._known_secrets = known_secrets

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            mensaje_original = record.getMessage()
        except Exception:  # noqa: BLE001 - un registro mal formado no debe romper el logging
            return True

        redactado = mensaje_original
        for secreto in self._known_secrets:
            if secreto in redactado:
                redactado = redactado.replace(secreto, _MASCARA)

        redactado = _PATRON_SECRETO_GENERICO.sub(_redactar_coincidencia_generica, redactado)

        if redactado != mensaje_original:
            # El mensaje ya queda completamente formateado (sustituye %s/%r por sus valores):
            # se vacian los args para que un handler que vuelva a llamar a getMessage() no
            # intente aplicar el formateo %-style una segunda vez sobre una cadena que ya no
            # tiene los marcadores originales.
            record.msg = redactado
            record.args = ()

        return True
