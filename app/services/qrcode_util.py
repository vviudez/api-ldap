"""
Generacion de codigos QR (imagen PNG) a partir de una cadena de texto.

Usado UNICAMENTE por ``POST /api/v1/auth/totp/seeds/{seed_id}/email`` (ver
``app.routers.totp``) para embeber, como imagen dentro del correo que se envia al usuario, el
mismo codigo QR que el propio cliente (frontend) ya genera hoy en el navegador -- con la
libreria "qrcode" de JavaScript -- a partir de la URI ``otpauth://totp/...`` de una semilla.

Se recurre a la libreria "qrcode" (con Pillow como motor de generacion de imagenes) en lugar de
implementar la codificacion QR a mano: es un formato estandarizado (ISO/IEC 18004), con un
algoritmo de correccion de errores no trivial, sin ningun beneficio de seguridad en
reimplementarlo -- a diferencia de, por ejemplo, TOTP/HOTP en ``app.services.security``, donde
si importa controlar la implementacion exacta byte a byte.
"""

from __future__ import annotations

import io

import qrcode


def generate_qr_png(data: str) -> bytes:
    """
    Genera un codigo QR en formato PNG a partir de ``data``.

    Usa correccion de errores de nivel "M" (recuperacion de hasta aproximadamente un 15% de la
    imagen dañada/sucia), el nivel intermedio recomendado para codigos QR pensados para
    escanearse desde la pantalla de un movil (el caso de uso de este proyecto: escanear el
    codigo embebido en un correo electronico).

    Args:
        data: Contenido a codificar (en el unico uso actual de este proyecto, una URI
            ``otpauth://totp/...``, ver ``app.services.security.build_totp_otpauth_uri``).

    Returns:
        Contenido del fichero PNG resultante, en bytes.
    """
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()
