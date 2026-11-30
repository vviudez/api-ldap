"""Tests de ``app.services.qrcode_util.generate_qr_png``."""

from __future__ import annotations

import io

from PIL import Image

from app.services.qrcode_util import generate_qr_png

# Cabecera de bytes ("magic number") estandar de cualquier fichero PNG valido.
_PNG_MAGIC_BYTES = b"\x89PNG\r\n\x1a\n"


def test_generate_qr_png_devuelve_un_png_valido() -> None:
    png = generate_qr_png("otpauth://totp/API%20LDAP:jdoe?secret=JBSWY3DPEHPK3PXP")

    assert isinstance(png, bytes)
    assert png.startswith(_PNG_MAGIC_BYTES)

    # Se decodifica con Pillow para comprobar que es una imagen PNG estructuralmente valida,
    # no solo que empieza por la cabecera correcta.
    imagen = Image.open(io.BytesIO(png))
    assert imagen.format == "PNG"
    assert imagen.width > 0
    assert imagen.height > 0


def test_generate_qr_png_es_deterministico_para_el_mismo_contenido() -> None:
    """El mismo texto de entrada debe producir siempre el mismo PNG (sin aleatoriedad)."""
    datos = "otpauth://totp/API%20LDAP:jdoe?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
    assert generate_qr_png(datos) == generate_qr_png(datos)


def test_generate_qr_png_contenidos_distintos_producen_pngs_distintos() -> None:
    png_1 = generate_qr_png("otpauth://totp/x:a?secret=AAAAAAAAAAAAAAAA")
    png_2 = generate_qr_png("otpauth://totp/x:b?secret=BBBBBBBBBBBBBBBB")
    assert png_1 != png_2
