"""
Tests de ``app.services.email_service._LoggingSMTP``: la traza de depuracion de la negociacion
SMTP (activada solo en modo DEBUG, ver ``EmailService._enviar``) debe mostrar los comandos
habituales de la negociacion tal cual, pero ocultar siempre el intercambio de credenciales
(comando AUTH y lo que le sigue) y cualquier contenido no reconocido como comando (en la
practica, el cuerpo del mensaje, que contiene el enlace de restablecimiento con el token en
claro).

No se abre ninguna conexion de red real: ``_LoggingSMTP()`` sin argumentos no intenta conectar
(``smtplib.SMTP.__init__`` solo llama a ``connect()`` si se le pasa un host), lo que permite
invocar ``_print_debug`` directamente con argumentos sinteticos que emulan lo que ``smtplib``
le pasaria durante una negociacion real.
"""

from __future__ import annotations

import logging
from unittest.mock import patch

import pytest

from app.config import SmtpConfig
from app.services.email_service import EmailService, _LoggingSMTP
from app.services.qrcode_util import generate_qr_png


@pytest.fixture
def smtp_debug() -> _LoggingSMTP:
    """Instancia de ``_LoggingSMTP`` sin conexion real, lista para invocar ``_print_debug``."""
    return _LoggingSMTP()


def _mensajes_debug(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        registro.getMessage()
        for registro in caplog.records
        if registro.name == "app.services.email_service"
    ]


class TestPrintDebug:
    def test_comandos_seguros_se_registran_tal_cual(
        self, smtp_debug: _LoggingSMTP, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger="app.services.email_service"):
            smtp_debug._print_debug("send:", "'EHLO cliente.example.com\\r\\n'")
            smtp_debug._print_debug("reply:", "'250 smtp.example.com at your service\\r\\n'")

        mensajes = " ".join(_mensajes_debug(caplog))
        assert "EHLO cliente.example.com" in mensajes
        assert "250 smtp.example.com" in mensajes

    def test_comando_auth_se_oculta(
        self, smtp_debug: _LoggingSMTP, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger="app.services.email_service"):
            smtp_debug._print_debug("send:", "'AUTH PLAIN AGpvaG4AaHVudGVyMg==\\r\\n'")

        mensajes = " ".join(_mensajes_debug(caplog))
        assert "AGpvaG4AaHVudGVyMg==" not in mensajes
        assert "omitido" in mensajes.lower()

    def test_intercambio_auth_login_completo_se_oculta(
        self, smtp_debug: _LoggingSMTP, caplog: pytest.LogCaptureFixture
    ) -> None:
        # Secuencia real de AUTH LOGIN: comando, challenge (334) + usuario en base64,
        # challenge (334) + contrasena en base64, y respuesta final (235).
        with caplog.at_level(logging.DEBUG, logger="app.services.email_service"):
            smtp_debug._print_debug("send:", "'AUTH LOGIN\\r\\n'")
            smtp_debug._print_debug("reply:", "'334 VXNlcm5hbWU6\\r\\n'")
            smtp_debug._print_debug("send:", "'anNtaXRo\\r\\n'")
            smtp_debug._print_debug("reply:", "'334 UGFzc3dvcmQ6\\r\\n'")
            smtp_debug._print_debug("send:", "'aHVudGVyMg==\\r\\n'")
            smtp_debug._print_debug("reply:", "'235 2.7.0 Authentication successful\\r\\n'")

        mensajes = " ".join(_mensajes_debug(caplog))
        assert "anNtaXRo" not in mensajes
        assert "aHVudGVyMg==" not in mensajes
        # Tras la respuesta 235 (fin de la negociacion AUTH), el estado se resetea.
        assert smtp_debug._auth_en_curso is False

    def test_despues_de_auth_los_comandos_vuelven_a_mostrarse(
        self, smtp_debug: _LoggingSMTP, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger="app.services.email_service"):
            smtp_debug._print_debug("send:", "'AUTH LOGIN\\r\\n'")
            smtp_debug._print_debug("reply:", "'334 VXNlcm5hbWU6\\r\\n'")
            smtp_debug._print_debug("send:", "'anNtaXRo\\r\\n'")
            smtp_debug._print_debug("reply:", "'235 2.7.0 Authentication successful\\r\\n'")
            smtp_debug._print_debug("send:", "'MAIL FROM:<no-responder@example.com>\\r\\n'")

        mensajes = " ".join(_mensajes_debug(caplog))
        assert "MAIL FROM:<no-responder@example.com>" in mensajes

    def test_cuerpo_del_mensaje_se_oculta(
        self, smtp_debug: _LoggingSMTP, caplog: pytest.LogCaptureFixture
    ) -> None:
        cuerpo = repr(
            b"Subject: Restablecimiento\r\n\r\n"
            b"https://frontend.example.com/reset-password?token=SECRETO-EN-CLARO\r\n.\r\n"
        )
        with caplog.at_level(logging.DEBUG, logger="app.services.email_service"):
            smtp_debug._print_debug("send:", cuerpo)

        mensajes = " ".join(_mensajes_debug(caplog))
        assert "SECRETO-EN-CLARO" not in mensajes
        assert "omitido" in mensajes.lower()


def _capturar_mensaje_construido(service: EmailService, **kwargs):
    """
    Invoca ``send_totp_seed_email`` sustituyendo ``_entregar`` por una funcion que solo captura
    el ``EmailMessage`` construido, sin intentar ninguna conexion SMTP real, y lo devuelve.
    """
    capturado: dict = {}

    def _entregar_falso(self, mensaje):
        capturado["mensaje"] = mensaje

    with patch.object(EmailService, "_entregar", _entregar_falso):
        service.send_totp_seed_email(**kwargs)

    return capturado["mensaje"]


class TestSendTotpSeedEmail:
    """Tests de ``EmailService.send_totp_seed_email``: construccion del mensaje MIME (nunca se
    abre ninguna conexion SMTP real, ``_entregar`` se sustituye por una funcion que solo
    captura el mensaje construido)."""

    def _service(self) -> EmailService:
        return EmailService(SmtpConfig(host="smtp.test.local", from_address="no-responder@test.local"))

    def test_construye_un_mensaje_multipart_alternative_con_imagen_relacionada(self) -> None:
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        mensaje = _capturar_mensaje_construido(
            self._service(),
            to_address="jdoe@test.local",
            description="Google Authenticator - movil personal",
            algorithm="SHA1",
            digits=6,
            period_seconds=30,
            secret_base32="JBSWY3DPEHPK3PXP",
            qr_png=qr_png,
        )

        assert mensaje["To"] == "jdoe@test.local"
        assert "Google Authenticator - movil personal" in mensaje["Subject"]
        assert mensaje.get_content_type() == "multipart/alternative"

        tipos = [parte.get_content_type() for parte in mensaje.walk()]
        assert "text/plain" in tipos
        assert "text/html" in tipos
        assert "multipart/related" in tipos
        assert "image/png" in tipos

    def test_el_codigo_qr_incrustado_coincide_con_el_proporcionado(self) -> None:
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        mensaje = _capturar_mensaje_construido(
            self._service(),
            to_address="jdoe@test.local",
            description="Semilla",
            algorithm="SHA1",
            digits=6,
            period_seconds=30,
            secret_base32="JBSWY3DPEHPK3PXP",
            qr_png=qr_png,
        )

        parte_imagen = next(p for p in mensaje.walk() if p.get_content_type() == "image/png")
        assert parte_imagen.get_payload(decode=True) == qr_png

    def test_la_imagen_esta_referenciada_desde_el_html_via_cid(self) -> None:
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        mensaje = _capturar_mensaje_construido(
            self._service(),
            to_address="jdoe@test.local",
            description="Semilla",
            algorithm="SHA1",
            digits=6,
            period_seconds=30,
            secret_base32="JBSWY3DPEHPK3PXP",
            qr_png=qr_png,
        )

        parte_html = next(p for p in mensaje.walk() if p.get_content_type() == "text/html")
        parte_imagen = next(p for p in mensaje.walk() if p.get_content_type() == "image/png")

        cid_en_html = parte_html.get_content()
        content_id = parte_imagen["Content-ID"].strip("<>")
        assert f"cid:{content_id}" in cid_en_html

    def test_la_descripcion_se_escapa_en_el_cuerpo_html(self) -> None:
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        mensaje = _capturar_mensaje_construido(
            self._service(),
            to_address="jdoe@test.local",
            description="<script>alert(1)</script>",
            algorithm="SHA1",
            digits=6,
            period_seconds=30,
            secret_base32="JBSWY3DPEHPK3PXP",
            qr_png=qr_png,
        )

        parte_html = next(p for p in mensaje.walk() if p.get_content_type() == "text/html")
        contenido_html = parte_html.get_content()
        assert "<script>" not in contenido_html
        assert "&lt;script&gt;" in contenido_html

    def test_una_descripcion_con_salto_de_linea_no_rompe_la_cabecera_subject(self) -> None:
        """
        Defensa en profundidad (ver ``app.schemas.totp.CreateTotpSeedRequest``, que ya impide
        crear una semilla asi): una descripcion con un salto de linea no debe hacer que
        ``EmailMessage`` rechace la cabecera 'Subject' con un ``ValueError`` sin control.
        """
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        mensaje = _capturar_mensaje_construido(
            self._service(),
            to_address="jdoe@test.local",
            description="Foo\r\nBcc: atacante@evil.com",
            algorithm="SHA1",
            digits=6,
            period_seconds=30,
            secret_base32="JBSWY3DPEHPK3PXP",
            qr_png=qr_png,
        )

        assert "\r" not in mensaje["Subject"]
        assert "\n" not in mensaje["Subject"]
        assert "Bcc:" in mensaje["Subject"]  # queda como texto inerte, no como cabecera nueva

    def test_el_secreto_nunca_se_registra_en_el_log_ni_en_modo_debug(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        qr_png = generate_qr_png("otpauth://totp/x:jdoe?secret=JBSWY3DPEHPK3PXP")

        with caplog.at_level(logging.DEBUG):
            _capturar_mensaje_construido(
                self._service(),
                to_address="jdoe@test.local",
                description="Semilla",
                algorithm="SHA1",
                digits=6,
                period_seconds=30,
                secret_base32="SECRETO-EN-CLARO-DE-PRUEBA",
                qr_png=qr_png,
            )

        assert "SECRETO-EN-CLARO-DE-PRUEBA" not in caplog.text
