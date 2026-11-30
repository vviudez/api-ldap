"""
Tests de ``app.config``: validacion de ``LdapConfig.self_service_editable_attributes`` contra
el conjunto de atributos siempre prohibidos (``PROHIBITED_SELF_SERVICE_ATTRIBUTES``).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import LdapConfig, LdapServerConfig


def _construir_ldap_config(**overrides: object) -> LdapConfig:
    """Construye un ``LdapConfig`` minimo valido, aplicando ``overrides`` sobre los defaults."""
    base = {
        "servers": [LdapServerConfig(host="ldap.test.local", port=389, priority=1)],
        "bind_dn": "cn=admin,dc=test,dc=local",
        "bind_password": "secreto",
        "base_dn": "dc=test,dc=local",
        "user_search_base": "ou=users,dc=test,dc=local",
        "user_search_filter": "(&(objectClass=inetOrgPerson)(uid={username}))",
    }
    base.update(overrides)
    return LdapConfig(**base)


class TestSelfServiceEditableAttributesValidator:
    def test_acepta_atributos_de_texto_habituales(self) -> None:
        config = _construir_ldap_config(
            self_service_editable_attributes=["mail", "telephoneNumber", "description"]
        )
        assert config.self_service_editable_attributes == [
            "mail",
            "telephoneNumber",
            "description",
        ]

    def test_rechaza_jpegphoto(self) -> None:
        # jpegPhoto tiene su propio par de endpoints dedicados (POST/GET /me/photo): no debe
        # poder colarse en la lista generica de atributos de texto.
        with pytest.raises(ValidationError, match="jpegPhoto"):
            _construir_ldap_config(self_service_editable_attributes=["mail", "jpegPhoto"])

    def test_rechaza_userpassword(self) -> None:
        with pytest.raises(ValidationError, match="userPassword"):
            _construir_ldap_config(self_service_editable_attributes=["userPassword"])

    def test_rechaza_modifytimestamp(self) -> None:
        with pytest.raises(ValidationError, match="modifyTimestamp"):
            _construir_ldap_config(self_service_editable_attributes=["modifyTimestamp"])

    def test_acepta_lista_vacia(self) -> None:
        # Una lista vacia (ningun atributo editable configurado) es valida: simplemente
        # significa que PATCH /me rechazara cualquier atributo que se le solicite modificar.
        config = _construir_ldap_config(self_service_editable_attributes=[])
        assert config.self_service_editable_attributes == []
