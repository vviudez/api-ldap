"""
Contexto TLS de cliente compartido por las conexiones salientes de la aplicacion (LDAP y SMTP).

Ambas conexiones viajan cifradas (LDAPS/STARTTLS hacia el directorio, STARTTLS hacia el relay
SMTP) y transportan secretos: la contrasena de la cuenta de servicio LDAP y las de los usuarios
en cada bind, la contrasena SMTP, los enlaces de restablecimiento de contrasena y las semillas
TOTP enviadas por correo. Cifrar sin verificar la identidad del servidor no protege frente a
quien pueda interponerse en la red (ARP/DNS spoofing en la LAN o la VLAN de servidores): basta
con presentar un certificado propio para descifrarlo todo.

``verify_certificate`` (en ``ldap`` y ``smtp``) decide si se valida el certificado del servidor
(cadena de confianza + nombre de host). Por defecto es ``false``: la conexion va cifrada pero se
acepta cualquier certificado, igual que en las versiones anteriores a la 1.8, para que una
instalacion existente no deje de funcionar al actualizar. Se recomienda activarlo
(``verify_certificate: true``); la aplicacion avisa en el log al arrancar mientras este
desactivado (ver ``app.main``).

``ca_certs_file`` (en las secciones ``ldap`` y ``smtp`` de la configuracion) permite confiar en
una CA interna/corporativa en lugar de en el almacen de CAs publicas del sistema:

  - Sin ``ca_certs_file``: se usa el almacen del sistema (paquete ``ca-certificates`` de
    Debian dentro de la imagen Docker). Valido para certificados de una CA publica (Let's
    Encrypt, etc.).
  - Con ``ca_certs_file``: se confia UNICAMENTE en las CAs de ese fichero PEM (puede contener
    varias concatenadas), no en las del sistema. Es lo adecuado para una PKI interna: un
    certificado emitido por una CA publica cualquiera para ese mismo nombre ya no se aceptaria.
"""

from __future__ import annotations

import ssl
from pathlib import Path


def build_client_ssl_context(
    ca_certs_file: str | None = None, verify: bool = True
) -> ssl.SSLContext:
    """
    Devuelve un ``ssl.SSLContext`` de cliente para las conexiones salientes.

    ``ssl.create_default_context()`` fija ``verify_mode=CERT_REQUIRED`` y
    ``check_hostname=True``; aqui se elige el origen de las CAs de confianza, se exige como
    minimo TLS 1.2 (``create_default_context`` deja la version minima a la politica de OpenSSL
    del sistema) y, si ``verify`` es ``False``, se desactiva la validacion del certificado (la
    conexion sigue cifrada con TLS 1.2 o superior).

    Args:
        ca_certs_file: Ruta a un fichero PEM con la(s) CA(s) en las que confiar. ``None`` usa el
            almacen de CAs del sistema.
        verify: ``False`` acepta cualquier certificado (ver la advertencia del modulo).

    Raises:
        FileNotFoundError: si ``ca_certs_file`` no existe.
        ssl.SSLError: si el fichero no contiene ningun certificado PEM valido.
    """
    context = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=ca_certs_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        # El orden importa: check_hostname debe desactivarse antes que verify_mode.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def validate_ca_certs_file(value: str | None) -> str | None:
    """
    Normaliza y valida el campo ``ca_certs_file`` al CARGAR la configuracion.

    Un valor vacio (por ejemplo ``ca_certs_file: ""`` o una variable ``${VAR}`` definida pero
    vacia) se trata como "no configurado". Si se indica una ruta, se comprueba ya al arrancar que existe
    y que contiene certificados PEM validos: un error aqui se detecta al iniciar el servicio,
    en lugar de en el primer login o el primer correo enviado.

    Raises:
        ValueError: si la ruta no existe, no es un fichero o no contiene certificados validos.
    """
    if value is None or not value.strip():
        return None
    ruta = value.strip()
    if not Path(ruta).is_file():
        raise ValueError(f"El fichero de CA '{ruta}' no existe o no es un fichero.")
    try:
        build_client_ssl_context(ruta)
    except ssl.SSLError as exc:
        raise ValueError(
            f"El fichero de CA '{ruta}' no contiene certificados PEM validos: {exc}"
        ) from exc
    except OSError as exc:
        raise ValueError(f"No se puede leer el fichero de CA '{ruta}': {exc}") from exc
    return ruta
