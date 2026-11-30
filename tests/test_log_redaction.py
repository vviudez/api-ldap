"""
Tests de ``app.core.log_redaction``: recopilacion de secretos conocidos a partir de la
configuracion cargada, y el filtro de logging que los sustituye (junto con el patron generico
"clave=valor") por "***" en cualquier mensaje ya formateado.
"""

from __future__ import annotations

import logging

from app.config import AppConfig
from app.core.log_redaction import SensitiveDataFilter, collect_known_secrets


def _crear_registro(msg: str, args: tuple = ()) -> logging.LogRecord:
    """Construye un ``LogRecord`` minimo, equivalente al que generaria un ``logger.debug(...)``."""
    return logging.LogRecord(
        name="test.logger",
        level=logging.DEBUG,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=args,
        exc_info=None,
    )


class TestCollectKnownSecrets:
    def test_incluye_los_secretos_no_vacios_de_la_configuracion(
        self, test_settings: AppConfig
    ) -> None:
        secretos = collect_known_secrets(test_settings)

        assert test_settings.security.secret_key in secretos
        assert test_settings.ldap.bind_password in secretos

    def test_descarta_campos_opcionales_no_configurados(self, test_settings: AppConfig) -> None:
        # La configuracion de pruebas no define smtp.password ni
        # ldap.password_reset_bind_password: ambos deben quedar fuera de la lista (ninguna
        # cadena vacia ni ningun None).
        secretos = collect_known_secrets(test_settings)

        assert "" not in secretos
        assert None not in secretos
        assert test_settings.smtp.password is None
        assert test_settings.ldap.password_reset_bind_password is None


class TestSensitiveDataFilter:
    def test_redacta_un_secreto_conocido_que_aparece_en_el_mensaje(self) -> None:
        filtro = SensitiveDataFilter(known_secrets=["s3cr3t0-de-prueba"])
        registro = _crear_registro("Conectando con credenciales s3cr3t0-de-prueba al servidor")

        assert filtro.filter(registro) is True
        assert "s3cr3t0-de-prueba" not in registro.getMessage()
        assert "***" in registro.getMessage()

    def test_redacta_secreto_conocido_interpolado_via_args_percent_s(self) -> None:
        filtro = SensitiveDataFilter(known_secrets=["clave-ldap-xyz"])
        registro = _crear_registro("Bind con password=%s", ("clave-ldap-xyz",))

        filtro.filter(registro)

        assert "clave-ldap-xyz" not in registro.getMessage()

    def test_redacta_secreto_conocido_dentro_de_una_repr_de_parametros_sql(self) -> None:
        # Emula el eco de SQLAlchemy en modo DEBUG: la instruccion y sus parametros bind se
        # registran como "[stats] %r" sobre una tupla/diccionario de valores.
        filtro = SensitiveDataFilter(known_secrets=["password-servicio-ldap-de-pruebas"])
        parametros = {"username": "jdoe", "bind_password": "password-servicio-ldap-de-pruebas"}
        registro = _crear_registro("[cached] %r", (parametros,))

        filtro.filter(registro)

        mensaje = registro.getMessage()
        assert "password-servicio-ldap-de-pruebas" not in mensaje
        assert "jdoe" in mensaje  # el resto del mensaje no se ve afectado
        assert "***" in mensaje

    def test_redacta_patron_generico_password_igual(self) -> None:
        filtro = SensitiveDataFilter(known_secrets=[])
        registro = _crear_registro("Intento de login con password=hunter2 rechazado")

        filtro.filter(registro)

        mensaje = registro.getMessage()
        assert "hunter2" not in mensaje
        assert "password=***" in mensaje

    def test_no_redacta_una_ruta_que_contiene_la_palabra_password_seguida_de_dos_puntos(
        self,
    ) -> None:
        # Regresion: "/api/v1/auth/password" seguido de ": " (formato habitual de esta
        # aplicacion, "<ruta>: <detalle>") no debe confundirse con "clave: valor" -- de lo
        # contrario se censuraria el propio mensaje de error, no ningun secreto real.
        filtro = SensitiveDataFilter(known_secrets=[])
        registro = _crear_registro(
            "Excepcion HTTP 401 en POST /api/v1/auth/password: La contrasena actual "
            "no es correcta."
        )

        filtro.filter(registro)

        assert registro.getMessage() == (
            "Excepcion HTTP 401 en POST /api/v1/auth/password: La contrasena actual "
            "no es correcta."
        )

    def test_redacta_patron_generico_estilo_json(self) -> None:
        filtro = SensitiveDataFilter(known_secrets=[])
        registro = _crear_registro('Payload recibido: {"password": "hunter2", "uid": "jdoe"}')

        filtro.filter(registro)

        mensaje = registro.getMessage()
        assert "hunter2" not in mensaje
        assert "jdoe" in mensaje

    def test_no_modifica_mensajes_sin_ningun_secreto(self) -> None:
        filtro = SensitiveDataFilter(known_secrets=["algo-que-no-aparece"])
        registro = _crear_registro("Sesion %s creada para %s", ("abc123", "jdoe"))

        assert filtro.filter(registro) is True
        assert registro.getMessage() == "Sesion abc123 creada para jdoe"

    def test_siempre_devuelve_true_para_no_descartar_ningun_registro(self) -> None:
        # SensitiveDataFilter redacta, nunca filtra (descarta) un registro: filter() debe
        # devolver siempre True.
        filtro = SensitiveDataFilter(known_secrets=["x"])
        registro = _crear_registro("mensaje con x dentro")

        assert filtro.filter(registro) is True
