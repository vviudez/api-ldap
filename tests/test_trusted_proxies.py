"""
Tests de ``api.trusted_proxies`` (``app.core.client_ip.get_client_ip``): las cabeceras
``X-Forwarded-For``/``X-Real-IP`` solo se aceptan si la conexion viene de un proxy de confianza.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.config import ApiConfig
from app.core.client_ip import get_client_ip

_PROXY = "10.0.0.5"
_CLIENTE = "198.51.100.9"


def _request(direct_ip: str | None, headers: dict[str, str] | None = None) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "query_string": b"",
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
            "client": (direct_ip, 4711) if direct_ip else None,
            "server": ("testserver", 80),
            "scheme": "http",
            "http_version": "1.1",
        }
    )


class TestComodin:
    """``["*"]`` (valor por defecto): comportamiento de versiones anteriores."""

    def test_acepta_x_forwarded_for_de_cualquiera_y_toma_la_primera(self) -> None:
        r = _request("203.0.113.1", {"X-Forwarded-For": f"{_CLIENTE}, 10.9.9.9"})
        assert get_client_ip(r, ["*"]) == _CLIENTE

    def test_acepta_x_real_ip(self) -> None:
        assert get_client_ip(_request("203.0.113.1", {"X-Real-IP": _CLIENTE}), ["*"]) == _CLIENTE

    def test_valor_que_no_es_una_ip_no_se_usa(self) -> None:
        basura = "x" * 300
        r = _request("203.0.113.1", {"X-Forwarded-For": basura})
        assert get_client_ip(r, ["*"]) == "203.0.113.1"
        r = _request("203.0.113.1", {"X-Real-IP": basura})
        assert get_client_ip(r, ["*"]) == "203.0.113.1"

    def test_admite_ip_con_puerto(self) -> None:
        r = _request(_PROXY, {"X-Forwarded-For": f"{_CLIENTE}:5555"})
        assert get_client_ip(r, ["*"]) == _CLIENTE
        r = _request(_PROXY, {"X-Forwarded-For": "[2001:db8::7]:5555"})
        assert get_client_ip(r, ["*"]) == "2001:db8::7"


class TestListaDeProxies:
    def test_conexion_directa_no_confiable_ignora_las_cabeceras(self) -> None:
        r = _request("203.0.113.66", {"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "1.2.3.4"})
        assert get_client_ip(r, [_PROXY]) == "203.0.113.66"

    def test_desde_un_proxy_de_confianza_usa_la_cabecera(self) -> None:
        r = _request(_PROXY, {"X-Forwarded-For": _CLIENTE})
        assert get_client_ip(r, [_PROXY]) == _CLIENTE

    def test_admite_redes_cidr(self) -> None:
        r = _request("10.0.3.4", {"X-Forwarded-For": _CLIENTE})
        assert get_client_ip(r, ["10.0.0.0/16"]) == _CLIENTE

    def test_ignora_lo_que_el_cliente_antepone_en_x_forwarded_for(self) -> None:
        # El cliente envia "X-Forwarded-For: 1.2.3.4" y el proxy anade su IP real al final: se
        # recorre de derecha a izquierda y se devuelve la primera IP que no es de confianza.
        r = _request(_PROXY, {"X-Forwarded-For": f"1.2.3.4, {_CLIENTE}"})
        assert get_client_ip(r, [_PROXY]) == _CLIENTE

    def test_salta_varios_proxies_de_confianza_encadenados(self) -> None:
        r = _request(_PROXY, {"X-Forwarded-For": f"1.2.3.4, {_CLIENTE}, 10.0.0.8"})
        assert get_client_ip(r, ["10.0.0.0/24"]) == _CLIENTE

    def test_x_real_ip_desde_proxy_de_confianza(self) -> None:
        assert get_client_ip(_request(_PROXY, {"X-Real-IP": _CLIENTE}), [_PROXY]) == _CLIENTE

    def test_lista_vacia_no_confia_en_nadie(self) -> None:
        r = _request(_PROXY, {"X-Forwarded-For": _CLIENTE})
        assert get_client_ip(r, []) == _PROXY

    def test_sin_cliente_y_sin_comodin_devuelve_none(self) -> None:
        assert get_client_ip(_request(None, {"X-Forwarded-For": _CLIENTE}), [_PROXY]) is None


class TestConfiguracion:
    def test_por_defecto_acepta_cualquiera(self) -> None:
        assert ApiConfig().trusted_proxies == ["*"]

    @pytest.mark.parametrize(
        ("valor", "esperado"),
        [
            ("*", ["*"]),
            ("10.0.0.5, 10.1.0.0/16", ["10.0.0.5", "10.1.0.0/16"]),
            ("none", []),
            ("NONE", []),
            (["10.0.0.5"], ["10.0.0.5"]),
            ([], []),
        ],
    )
    def test_acepta_lista_o_cadena_separada_por_comas(self, valor, esperado) -> None:
        assert ApiConfig(trusted_proxies=valor).trusted_proxies == esperado

    def test_rechaza_valores_no_validos(self) -> None:
        with pytest.raises(ValidationError, match="trusted_proxies"):
            ApiConfig(trusted_proxies="10.0.0.5, proxy.local")
