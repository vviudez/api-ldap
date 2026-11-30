"""
Tests de formato del log de texto de la aplicacion (``app.core.logging_config``,
``app.core.client_ip``, ``app.middleware.request_context``):

1. Toda linea de log tiene las mismas columnas, en el mismo orden
   (``fecha | nivel | ip | puerto_origen | puerto_destino | modulo | mensaje``), leyendo
   directamente el fichero de log tal y como queda escrito en disco (a diferencia de
   ``caplog``, que expone el ``LogRecord`` en crudo sin pasar por los manejadores/filtros
   reales de la aplicacion).
2. Las columnas "ip", "puerto_origen" y "puerto_destino" se rellenan con los datos de la
   conexion TCP de la peticion (incluyendo la IP "real" resuelta por
   X-Forwarded-For/X-Real-IP cuando difiere de la directa) para CUALQUIER logger, no solo para
   ``app.core.exceptions``, y quedan VACIAS (nunca "None" ni otro relleno) cuando el registro
   no esta asociado a ninguna peticion.
3. Ninguna linea del fichero queda nunca sin esas columnas, ni siquiera cuando el mensaje
   original es multilinea (el caso mas habitual: el eco de una instruccion SQL de varias
   lineas de SQLAlchemy en modo DEBUG).
4. El access log propio (``app.access``, generado por ``RequestContextMiddleware``) sustituye
   al de ``uvicorn``: una linea por peticion, con el mismo formato que el resto del log.

Bajo el ``TestClient`` de Starlette, la IP/puerto de la conexion TCP directa son siempre
``"testclient"``/``"50000"`` y el puerto de destino siempre ``"80"`` (valores fijos que usa el
propio ``TestClient`` internamente, ver ``starlette.testclient``); no representan la
configuracion real de la aplicacion (``api.port``), solo lo que ve cada peticion de prueba.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

_PREFIJO_LINEA_LOG = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \| ")


def _ultima_linea_que_contiene(log_file_path: Path, fragmento: str) -> str:
    contenido = log_file_path.read_text(encoding="utf-8")
    lineas = [linea for linea in contenido.splitlines() if fragmento in linea]
    assert lineas, f"No se encontro ninguna linea de log que contenga {fragmento!r}"
    return lineas[-1]


def _columnas(linea: str) -> list[str]:
    # maxsplit=6: la columna "mensaje" (la ultima) puede contener legitimamente la subcadena
    # " | " en su propio texto; solo interesa partir por los primeros 6 separadores, que
    # delimitan las 6 columnas anteriores de ancho fijo por construccion del formato.
    return linea.split(" | ", maxsplit=6)


def test_log_incluye_ip_puertos_y_modulo_sin_cabeceras_de_proxy(
    client: TestClient, log_file_path: Path
) -> None:
    respuesta = client.get("/api/v1/auth/me")
    assert respuesta.status_code == 401

    linea = _ultima_linea_que_contiene(
        log_file_path, "GET /api/v1/auth/me: No autenticado"
    )
    columnas = _columnas(linea)
    assert len(columnas) == 7
    assert columnas[2] == "testclient"
    assert columnas[3] == "50000"
    assert columnas[4] == "80"
    assert columnas[5] == "app.core.exceptions"


def test_log_incluye_la_ip_real_cuando_llega_x_forwarded_for(
    client: TestClient, log_file_path: Path
) -> None:
    respuesta = client.get(
        "/api/v1/auth/me", headers={"X-Forwarded-For": "198.51.100.9, 10.0.0.1"}
    )
    assert respuesta.status_code == 401

    linea = _ultima_linea_que_contiene(
        log_file_path, "GET /api/v1/auth/me: No autenticado"
    )
    ip = _columnas(linea)[2]
    assert ip == "testclient (IP real segun X-Forwarded-For/X-Real-IP: 198.51.100.9)"
    # La segunda IP de la cadena (un salto intermedio) nunca debe tomarse como la "real".
    assert "10.0.0.1" not in ip


def test_log_incluye_la_ip_real_cuando_llega_x_real_ip(
    client: TestClient, log_file_path: Path
) -> None:
    respuesta = client.get("/api/v1/auth/me", headers={"X-Real-IP": "198.51.100.9"})
    assert respuesta.status_code == 401

    linea = _ultima_linea_que_contiene(
        log_file_path, "GET /api/v1/auth/me: No autenticado"
    )
    ip = _columnas(linea)[2]
    assert ip == "testclient (IP real segun X-Forwarded-For/X-Real-IP: 198.51.100.9)"


def test_lineas_sin_peticion_asociada_dejan_ip_y_puertos_vacios(
    log_file_path: Path,
) -> None:
    # El mensaje de arranque de la aplicacion (app.main, fuera de cualquier peticion HTTP) debe
    # tener las columnas "ip"/"puerto_origen"/"puerto_destino" vacias -- ni "None" ni ningun
    # otro relleno.
    linea = _ultima_linea_que_contiene(log_file_path, "Aplicacion iniciada correctamente")
    columnas = _columnas(linea)
    assert columnas[2] == ""
    assert columnas[3] == ""
    assert columnas[4] == ""
    assert columnas[5] == "app.main"


def test_todas_las_lineas_del_log_mantienen_el_formato_aunque_el_mensaje_sea_multilinea(
    client: TestClient, log_file_path: Path, mock_ldap_login_exitoso
) -> None:
    """
    Un login real (con LDAP mockeado) dispara varias consultas SQL de mas de una linea (por
    ejemplo, los ``SELECT`` con muchas columnas de ``user_sessions``/``api_keys``), ecoadas por
    SQLAlchemy en modo DEBUG (activo en la configuracion de pruebas). Cada REGISTRO de log debe
    seguir ocupando una unica linea FISICA del fichero, con las columnas completas -- nunca una
    linea de continuacion suelta, sin fecha ni el resto de columnas, como ocurriria con un
    ``logging.Formatter`` que no escapase los saltos de linea del mensaje.
    """
    respuesta_login = client.post(
        "/api/v1/auth/login", json={"username": "jdoe", "password": "cualquier-valor"}
    )
    assert respuesta_login.status_code == 200
    access_token = respuesta_login.json()["access_token"]

    respuesta = client.get(
        "/api/v1/auth/groups", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert respuesta.status_code == 200

    contenido = log_file_path.read_text(encoding="utf-8")
    lineas_no_vacias = [linea for linea in contenido.splitlines() if linea.strip()]
    lineas_sin_prefijo = [
        linea for linea in lineas_no_vacias if not _PREFIJO_LINEA_LOG.match(linea)
    ]
    assert lineas_sin_prefijo == []
    # Confirma tambien que SI se ecoo alguna consulta SQL (si no, el test anterior no probaria
    # nada: pasaria trivialmente sin haber ejercitado el caso multilinea).
    assert any("SELECT" in linea for linea in lineas_no_vacias)


def test_access_log_propio_registra_metodo_ruta_y_codigo_de_estado(
    client: TestClient, log_file_path: Path
) -> None:
    """
    ``RequestContextMiddleware`` debe registrar, para cada peticion, una linea de access log
    propia (logger ``app.access``) con el mismo formato que el resto del log -- la que sustituye
    al access log de ``uvicorn`` (desactivado con ``--no-access-log``, ver ``Dockerfile`` y
    ``scripts/run_dev.sh``), que tiene un formato completamente distinto y ajeno a las columnas
    de esta aplicacion.
    """
    respuesta = client.get(
        "/api/v1/auth/me", headers={"X-Forwarded-For": "198.51.100.9"}
    )
    assert respuesta.status_code == 401

    linea = _ultima_linea_que_contiene(log_file_path, "GET /api/v1/auth/me -> 401")
    columnas = _columnas(linea)
    assert columnas[2] == "testclient (IP real segun X-Forwarded-For/X-Real-IP: 198.51.100.9)"
    assert columnas[3] == "50000"
    assert columnas[4] == "80"
    assert columnas[5] == "app.access"
    assert columnas[6] == "GET /api/v1/auth/me -> 401"


def test_access_log_propio_registra_peticiones_correctas_tambien(
    client: TestClient, log_file_path: Path
) -> None:
    respuesta = client.get("/api/v1/health")
    assert respuesta.status_code == 200

    linea = _ultima_linea_que_contiene(log_file_path, "GET /api/v1/health -> 200")
    columnas = _columnas(linea)
    assert columnas[3] == "50000"
    assert columnas[4] == "80"
    assert columnas[5] == "app.access"
