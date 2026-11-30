"""
Tests de ``app.core.logging_config``: activacion/desactivacion del eco de SQL de SQLAlchemy
segun el nivel de log configurado, instalacion de los filtros (redaccion de secretos e IP de
origen) sobre los manejadores del logger raiz, y el formateador que garantiza una unica linea
fisica por registro (``_SingleLineFormatter``).
"""

from __future__ import annotations

import logging

from app.core.client_ip import RequestIpFilter
from app.core.log_redaction import SensitiveDataFilter
from app.core.logging_config import (
    _SQLALCHEMY_ENGINE_LOGGER_NAME,
    _UVICORN_LOGGER_NAMES,
    _configure_sqlalchemy_echo,
    _redirect_uvicorn_logging,
    _SingleLineFormatter,
    setup_logging,
)


class TestConfigureSqlalchemyEcho:
    def test_activa_el_eco_en_modo_debug(self) -> None:
        try:
            _configure_sqlalchemy_echo(logging.DEBUG)
            assert logging.getLogger(_SQLALCHEMY_ENGINE_LOGGER_NAME).level == logging.INFO
        finally:
            # La suite de tests arranca la aplicacion (app.main) con api.logging.level: DEBUG
            # (ver tests/conftest.py): se restaura ese estado para no afectar a otros tests.
            _configure_sqlalchemy_echo(logging.DEBUG)

    def test_restaura_warning_fuera_de_modo_debug(self) -> None:
        try:
            _configure_sqlalchemy_echo(logging.DEBUG)
            _configure_sqlalchemy_echo(logging.INFO)
            assert logging.getLogger(_SQLALCHEMY_ENGINE_LOGGER_NAME).level == logging.WARNING
        finally:
            _configure_sqlalchemy_echo(logging.DEBUG)


class TestSetupLoggingInstalaFiltroDeRedaccion:
    def test_los_manejadores_del_logger_raiz_incluyen_el_filtro(self, test_settings) -> None:
        setup_logging(test_settings)

        root_logger = logging.getLogger()
        for handler in root_logger.handlers:
            assert any(isinstance(f, SensitiveDataFilter) for f in handler.filters)

    def test_los_manejadores_del_logger_raiz_incluyen_el_filtro_de_ip(
        self, test_settings
    ) -> None:
        setup_logging(test_settings)

        root_logger = logging.getLogger()
        for handler in root_logger.handlers:
            assert any(isinstance(f, RequestIpFilter) for f in handler.filters)


class TestRedirectUvicornLogging:
    def test_vacia_los_manejadores_propios_de_los_loggers_de_uvicorn(self) -> None:
        for nombre in _UVICORN_LOGGER_NAMES:
            logging.getLogger(nombre).addHandler(logging.NullHandler())

        _redirect_uvicorn_logging()

        for nombre in _UVICORN_LOGGER_NAMES:
            assert logging.getLogger(nombre).handlers == []

    def test_activa_la_propagacion_de_los_loggers_de_uvicorn(self) -> None:
        for nombre in _UVICORN_LOGGER_NAMES:
            logging.getLogger(nombre).propagate = False

        _redirect_uvicorn_logging()

        for nombre in _UVICORN_LOGGER_NAMES:
            assert logging.getLogger(nombre).propagate is True

    def test_setup_logging_lo_invoca_automaticamente(self, test_settings) -> None:
        for nombre in _UVICORN_LOGGER_NAMES:
            logger_uvicorn = logging.getLogger(nombre)
            logger_uvicorn.addHandler(logging.NullHandler())
            logger_uvicorn.propagate = False

        setup_logging(test_settings)

        for nombre in _UVICORN_LOGGER_NAMES:
            logger_uvicorn = logging.getLogger(nombre)
            assert logger_uvicorn.handlers == []
            assert logger_uvicorn.propagate is True


def _crear_registro(msg: str, args: tuple = ()) -> logging.LogRecord:
    return logging.LogRecord(
        name="test.logger",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=args,
        exc_info=None,
    )


class TestSingleLineFormatter:
    def _formatear(self, msg: str, args: tuple = ()) -> str:
        formatter = _SingleLineFormatter(fmt="%(message)s")
        return formatter.format(_crear_registro(msg, args))

    def test_mensaje_de_una_sola_linea_no_cambia(self) -> None:
        assert self._formatear("BEGIN (implicit)") == "BEGIN (implicit)"

    def test_sustituye_saltos_de_linea_reales_por_la_secuencia_literal_dos_caracteres(
        self,
    ) -> None:
        # Emula el eco de una instruccion SQL de varias lineas de SQLAlchemy.
        resultado = self._formatear("SELECT a,\nb\nFROM tabla")

        assert "\n" not in resultado
        assert resultado == "SELECT a,\\nb\\nFROM tabla"

    def test_sustituye_tambien_saltos_de_linea_estilo_windows(self) -> None:
        resultado = self._formatear("linea1\r\nlinea2")

        assert "\r" not in resultado
        assert "\n" not in resultado
        assert resultado == "linea1\\nlinea2"
