"""
Tests unitarios de funciones "puras" de ``app.services.ldap_service`` que no requieren un
servidor LDAP real ni pasar por el ``TestClient`` de FastAPI (a diferencia de
``tests/test_auth.py`` y ``tests/test_profile.py``, que testean a nivel de router/HTTP).
"""

from datetime import datetime, timezone

from app.services.ldap_service import _format_ldap_timestamp


def test_format_ldap_timestamp_con_datetime_ya_parseado() -> None:
    """
    Si ``ldap3`` ya ha reconocido la sintaxis "Generalized Time" del esquema (caso habitual,
    gracias a construir el ``Server`` con ``get_info=ALL``) y entrega un ``datetime.datetime``,
    debe formatearse como "dd/mm/aa hh:mm:ss".
    """
    valor = datetime(2026, 8, 5, 16, 30, 12, tzinfo=timezone.utc)
    assert _format_ldap_timestamp(valor) == "05/08/26 16:30:12"


def test_format_ldap_timestamp_con_cadena_generalized_time_en_crudo() -> None:
    """
    Si el servidor no expusiera informacion de esquema y ``ldap3`` devolviera la cadena LDAP
    "generalized time" sin parsear (por ejemplo "20260805143012Z"), debe reconocerse y
    formatearse igualmente.
    """
    assert _format_ldap_timestamp("20260805143012Z") == "05/08/26 14:30:12"


def test_format_ldap_timestamp_con_none_devuelve_none() -> None:
    """Si el usuario no tiene el atributo en el directorio, el valor de entrada es ``None``."""
    assert _format_ldap_timestamp(None) is None


def test_format_ldap_timestamp_con_formato_desconocido_devuelve_valor_original() -> None:
    """
    Si el valor no es ni un ``datetime`` ni una cadena "generalized time" reconocible, se
    devuelve tal cual (como mejor alternativa disponible) en lugar de perder el dato u
    lanzar una excepcion.
    """
    assert _format_ldap_timestamp("un-valor-inesperado") == "un-valor-inesperado"
