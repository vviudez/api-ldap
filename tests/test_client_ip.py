"""
Tests de ``app.core.client_ip``: resolucion de la IP de origen de una peticion, distinguiendo
la IP de la conexion TCP directa (``get_direct_ip``) de la IP "real" resuelta a partir de las
cabeceras ``X-Forwarded-For``/``X-Real-IP`` (``get_client_ip``), la descripcion combinada de
ambas pensada para el log de texto (``describe_client_ip``), los puertos de origen y destino de
la conexion TCP (``get_source_port``/``get_destination_port``), y el mecanismo que hace que toda
esa informacion llegue a CUALQUIER registro de log durante una peticion (``bind_request_ip``,
``get_current_request_ip``/``get_current_source_port``/``get_current_destination_port``,
``RequestIpFilter``) -- ver ``tests/test_exceptions.py`` para la verificacion de extremo a
extremo, leyendo directamente el fichero de log.

No se usa el ``TestClient``/``client`` de la app (a diferencia del resto de tests HTTP de este
proyecto): estas funciones solo necesitan un ``starlette.requests.Request``, que aqui se
construye directamente a partir de un scope ASGI minimo, sin necesidad de levantar ninguna ruta
real.
"""

from __future__ import annotations

import logging

from starlette.requests import Request

from app.core.client_ip import (
    RequestIpFilter,
    bind_request_ip,
    describe_client_ip,
    get_client_ip,
    get_current_destination_port,
    get_current_request_ip,
    get_current_source_port,
    get_destination_port,
    get_direct_ip,
    get_source_port,
)


def _crear_request(
    headers: dict[str, str] | None = None,
    client: tuple[str, int] | None = ("203.0.113.5", 12345),
    server: tuple[str, int] | None = ("testserver", 80),
) -> Request:
    """Construye un ``Request`` minimo, con la IP/puerto de cliente, servidor y cabeceras dados."""
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/x",
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "client": client,
        "server": server,
        "scheme": "http",
        "http_version": "1.1",
    }
    return Request(scope)


class TestGetDirectIp:
    def test_devuelve_la_ip_de_la_conexion_tcp(self) -> None:
        request = _crear_request(client=("203.0.113.5", 12345))
        assert get_direct_ip(request) == "203.0.113.5"

    def test_ignora_las_cabeceras_de_proxy(self) -> None:
        # A diferencia de get_client_ip, get_direct_ip NUNCA debe verse afectado por
        # X-Forwarded-For/X-Real-IP: es literalmente la IP de la conexion TCP.
        request = _crear_request(
            headers={"X-Forwarded-For": "198.51.100.9"}, client=("203.0.113.5", 12345)
        )
        assert get_direct_ip(request) == "203.0.113.5"

    def test_devuelve_none_sin_cliente(self) -> None:
        request = _crear_request(client=None)
        assert get_direct_ip(request) is None


class TestGetClientIp:
    def test_sin_cabeceras_devuelve_la_ip_directa(self) -> None:
        request = _crear_request(client=("203.0.113.5", 12345))
        assert get_client_ip(request) == "203.0.113.5"

    def test_prefiere_x_forwarded_for_y_toma_la_primera_ip(self) -> None:
        request = _crear_request(
            headers={"X-Forwarded-For": "198.51.100.9, 10.0.0.1"},
            client=("203.0.113.5", 12345),
        )
        assert get_client_ip(request) == "198.51.100.9"

    def test_usa_x_real_ip_si_no_hay_x_forwarded_for(self) -> None:
        request = _crear_request(
            headers={"X-Real-IP": "198.51.100.9"}, client=("203.0.113.5", 12345)
        )
        assert get_client_ip(request) == "198.51.100.9"

    def test_x_forwarded_for_tiene_prioridad_sobre_x_real_ip(self) -> None:
        request = _crear_request(
            headers={"X-Forwarded-For": "198.51.100.9", "X-Real-IP": "198.51.100.42"},
            client=("203.0.113.5", 12345),
        )
        assert get_client_ip(request) == "198.51.100.9"


class TestDescribeClientIp:
    def test_sin_cabeceras_de_proxy_solo_muestra_la_ip_directa(self) -> None:
        request = _crear_request(client=("203.0.113.5", 12345))
        assert describe_client_ip(request) == "203.0.113.5"

    def test_con_x_forwarded_for_muestra_ambas_ips(self) -> None:
        request = _crear_request(
            headers={"X-Forwarded-For": "198.51.100.9"}, client=("203.0.113.5", 12345)
        )
        descripcion = describe_client_ip(request)
        assert "203.0.113.5" in descripcion
        assert "198.51.100.9" in descripcion

    def test_con_x_real_ip_muestra_ambas_ips(self) -> None:
        request = _crear_request(
            headers={"X-Real-IP": "198.51.100.9"}, client=("203.0.113.5", 12345)
        )
        descripcion = describe_client_ip(request)
        assert "203.0.113.5" in descripcion
        assert "198.51.100.9" in descripcion

    def test_si_la_cabecera_coincide_con_la_ip_directa_no_la_duplica(self) -> None:
        # Si el proxy reenvia la misma IP que ya es la de la conexion TCP directa (por
        # ejemplo, un proxy mal configurado, o el propio cliente conectando sin proxy pero
        # enviando la cabecera igualmente), no tiene sentido mostrar la "IP real" por
        # separado: es la misma.
        request = _crear_request(
            headers={"X-Forwarded-For": "203.0.113.5"}, client=("203.0.113.5", 12345)
        )
        assert describe_client_ip(request) == "203.0.113.5"

    def test_sin_ip_disponible_devuelve_cadena_vacia_no_none(self) -> None:
        # La columna "ip" del log debe quedar VACIA cuando no hay informacion de cliente, nunca
        # con el texto literal "None" (ver app.core.logging_config).
        request = _crear_request(client=None)
        assert describe_client_ip(request) == ""


class TestGetSourcePort:
    def test_devuelve_el_puerto_de_la_conexion_tcp(self) -> None:
        request = _crear_request(client=("203.0.113.5", 54321))
        assert get_source_port(request) == 54321

    def test_ignora_las_cabeceras_de_proxy(self) -> None:
        # No existe un equivalente a X-Forwarded-For para el puerto: get_source_port siempre
        # devuelve el de la conexion TCP directa, con independencia de las cabeceras.
        request = _crear_request(
            headers={"X-Forwarded-For": "198.51.100.9"}, client=("203.0.113.5", 54321)
        )
        assert get_source_port(request) == 54321

    def test_devuelve_none_sin_cliente(self) -> None:
        request = _crear_request(client=None)
        assert get_source_port(request) is None


class TestGetDestinationPort:
    def test_devuelve_el_puerto_en_el_que_escucha_el_servidor(self) -> None:
        request = _crear_request(server=("0.0.0.0", 8000))
        assert get_destination_port(request) == 8000

    def test_devuelve_none_sin_informacion_de_servidor(self) -> None:
        request = _crear_request(server=None)
        assert get_destination_port(request) is None


def _crear_registro(msg: str = "mensaje de prueba") -> logging.LogRecord:
    return logging.LogRecord(
        name="test.logger",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=(),
        exc_info=None,
    )


class TestBindRequestIpYGetCurrentRequestIp:
    def test_sin_ningun_bind_activo_devuelve_cadena_vacia(self) -> None:
        assert get_current_request_ip() == ""
        assert get_current_source_port() == ""
        assert get_current_destination_port() == ""

    def test_dentro_del_bloque_with_devuelve_la_ip_y_los_puertos_descritos(self) -> None:
        request = _crear_request(client=("203.0.113.5", 12345), server=("0.0.0.0", 8000))
        with bind_request_ip(request):
            assert get_current_request_ip() == "203.0.113.5"
            assert get_current_source_port() == "12345"
            assert get_current_destination_port() == "8000"

    def test_al_salir_del_bloque_with_se_restaura_el_valor_anterior(self) -> None:
        request = _crear_request(client=("203.0.113.5", 12345))
        with bind_request_ip(request):
            pass
        assert get_current_request_ip() == ""
        assert get_current_source_port() == ""
        assert get_current_destination_port() == ""

    def test_bloques_anidados_restauran_el_valor_del_bloque_exterior(self) -> None:
        # Relevante sobre todo en tests, donde varias "peticiones" (aqui, simuladas) pueden
        # anidarse dentro del mismo proceso.
        exterior = _crear_request(client=("203.0.113.5", 12345))
        interior = _crear_request(client=("198.51.100.9", 54321))
        with bind_request_ip(exterior):
            assert get_current_request_ip() == "203.0.113.5"
            assert get_current_source_port() == "12345"
            with bind_request_ip(interior):
                assert get_current_request_ip() == "198.51.100.9"
                assert get_current_source_port() == "54321"
            assert get_current_request_ip() == "203.0.113.5"
            assert get_current_source_port() == "12345"
        assert get_current_request_ip() == ""
        assert get_current_source_port() == ""

    def test_sin_cliente_ni_servidor_los_puertos_quedan_vacios_no_none(self) -> None:
        request = _crear_request(client=None, server=None)
        with bind_request_ip(request):
            assert get_current_source_port() == ""
            assert get_current_destination_port() == ""


class TestRequestIpFilter:
    def test_sin_bind_activo_anade_ip_y_puertos_vacios_al_registro(self) -> None:
        filtro = RequestIpFilter()
        registro = _crear_registro()

        assert filtro.filter(registro) is True
        assert registro.ip == ""
        assert registro.source_port == ""
        assert registro.destination_port == ""

    def test_con_bind_activo_anade_la_ip_y_los_puertos_correspondientes_al_registro(
        self,
    ) -> None:
        filtro = RequestIpFilter()
        request = _crear_request(client=("203.0.113.5", 12345), server=("0.0.0.0", 8000))

        with bind_request_ip(request):
            registro = _crear_registro()
            filtro.filter(registro)

        assert registro.ip == "203.0.113.5"
        assert registro.source_port == "12345"
        assert registro.destination_port == "8000"

    def test_siempre_devuelve_true_para_no_descartar_ningun_registro(self) -> None:
        filtro = RequestIpFilter()
        assert filtro.filter(_crear_registro()) is True
