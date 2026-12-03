"""
Tests de las llaves de seguridad FIDO2/WebAuthn (``app.routers.webauthn``,
``app.services.webauthn_service``), con un autenticador por software
(``tests/webauthn_soft_authenticator.py``) y la verificacion criptografica real de py_webauthn.
"""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError

from app.config import SecurityWebauthnConfig
from app.services.ldap_service import LdapAuthenticationError, LdapUser
from tests.webauthn_soft_authenticator import SoftAuthenticator

RP_ID = "example.test"
ORIGIN_AUTH = "https://auth.example.test"
ORIGIN_SELF = "https://selfservice.example.test"
AAGUID_PERMITIDO = "cb69481e-8ff7-4039-93ec-0a2729a154a8"
PASSWORD = "contrasena-correcta"

BASE = "/api/v1/auth/webauthn"


@pytest.fixture
def webauthn_on(test_settings):
    original = test_settings.security.webauthn
    test_settings.security.webauthn = SecurityWebauthnConfig(
        enabled=True, rp_id=RP_ID, origins=[ORIGIN_AUTH, ORIGIN_SELF]
    )
    yield test_settings.security.webauthn
    test_settings.security.webauthn = original


@pytest.fixture
def ldap_ficticio(mock_ldap_service):
    """LDAP simulado: cualquier usuario existe y su contrasena es PASSWORD."""

    def _usuario(username: str) -> LdapUser:
        return LdapUser(
            dn=f"uid={username},ou=users,dc=test,dc=local",
            username=username,
            display_name=f"Usuario {username}",
            email=None,
            member_of=[],
        )

    def _authenticate(self, username: str, password: str) -> LdapUser:
        if password != PASSWORD:
            raise LdapAuthenticationError("Credenciales invalidas")
        return _usuario(username)

    def _get_user(self, username: str) -> LdapUser | None:
        return None if username.startswith("borrado-") else _usuario(username)

    mock_ldap_service.setattr("app.services.ldap_service.LdapService.authenticate", _authenticate)
    mock_ldap_service.setattr("app.services.ldap_service.LdapService.get_user", _get_user)
    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.get_user_groups", lambda self, u: []
    )
    return mock_ldap_service


def _usuario_unico(prefijo: str = "wa") -> str:
    return f"{prefijo}-{uuid.uuid4().hex[:10]}"


def _login(client, username: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    client.cookies.clear()
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _registrar(client, headers, llave: SoftAuthenticator, origin=ORIGIN_SELF, **kwargs) -> dict:
    r = client.post(
        f"{BASE}/credentials/options",
        json={"origin": origin, "current_password": PASSWORD},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    opciones = r.json()
    r = client.post(
        f"{BASE}/credentials",
        json={
            "challenge_id": opciones["challenge_id"],
            "credential": llave.create(opciones["public_key"], origin, **kwargs),
            "description": "YubiKey de pruebas",
        },
        headers=headers,
    )
    return r


# ---------------------------------------------------------------------------
# Configuracion
# ---------------------------------------------------------------------------


class TestConfiguracion:
    def test_desactivado_por_defecto(self, client):
        r = client.get(f"{BASE}/config")
        assert r.status_code == 200
        assert r.json() == {"enabled": False, "passwordless_enabled": False, "rp_id": None}

    def test_desactivado_no_ofrece_acceso_sin_contrasena(self, client):
        r = client.post(f"{BASE}/login/options", json={"origin": ORIGIN_AUTH})
        assert r.status_code == 404

    def test_activo_expone_rp_id(self, client, webauthn_on):
        r = client.get(f"{BASE}/config")
        assert r.json() == {"enabled": True, "passwordless_enabled": True, "rp_id": RP_ID}

    def test_varios_origins_desde_variable_de_entorno(self):
        cfg = SecurityWebauthnConfig(
            enabled=True,
            rp_id="Example.Test",
            origins="https://auth.example.test, https://auth02.example.test/,https://example.test",
        )
        assert cfg.rp_id == "example.test"
        assert cfg.origins == [
            "https://auth.example.test",
            "https://auth02.example.test",
            "https://example.test",
        ]

    @pytest.mark.parametrize(
        "origins",
        [
            "https://auth.otro.test",  # fuera del rp_id
            "https://malexample.test",  # sufijo, pero no subdominio
            "http://auth.example.test",  # sin HTTPS
            "https://auth.example.test/login",  # con ruta
            "",  # vacio con webauthn activo
        ],
    )
    def test_origins_no_validos(self, origins):
        with pytest.raises(ValidationError):
            SecurityWebauthnConfig(enabled=True, rp_id=RP_ID, origins=origins)

    def test_http_localhost_permitido_para_desarrollo(self):
        cfg = SecurityWebauthnConfig(enabled=True, rp_id="localhost", origins="http://localhost:5173")
        assert cfg.origins == ["http://localhost:5173"]

    def test_aaguid_no_valido(self):
        with pytest.raises(ValidationError):
            SecurityWebauthnConfig(allowed_aaguids="no-es-un-uuid")


# ---------------------------------------------------------------------------
# Registro y gestion
# ---------------------------------------------------------------------------


class TestRegistro:
    def test_registro_y_listado(self, client, webauthn_on, ldap_ficticio):
        username = _usuario_unico()
        headers = _login(client, username)
        r = _registrar(client, headers, SoftAuthenticator(RP_ID))
        assert r.status_code == 201, r.text
        info = r.json()
        assert info["description"] == "YubiKey de pruebas"
        assert info["discoverable"] is True
        assert info["transports"] == "usb,nfc"
        assert "public_key" not in info and "credential_id" not in info

        listado = client.get(f"{BASE}/credentials", headers=headers).json()
        assert [llave["id"] for llave in listado] == [info["id"]]

    def test_opciones_no_contienen_el_nombre_como_user_id(self, client, webauthn_on, ldap_ficticio):
        username = _usuario_unico()
        headers = _login(client, username)
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        )
        opciones = r.json()["public_key"]
        assert opciones["rp"] == {"id": RP_ID, "name": "API LDAP"}
        assert opciones["user"]["name"] == username
        assert username not in opciones["user"]["id"]
        assert opciones["attestation"] == "none"
        assert opciones["extensions"] == {"credProps": True}

    def test_exige_contrasena_correcta(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": "incorrecta"},
            headers=headers,
        )
        assert r.status_code == 401

    def test_origin_no_autorizado(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": "https://phishing.test", "current_password": PASSWORD},
            headers=headers,
        )
        assert r.status_code == 400

    def test_respuesta_desde_otro_origin_rechazada(self, client, webauthn_on, ldap_ficticio):
        """El navegador escribe el origin real en clientDataJSON: debe ser el del reto."""
        headers = _login(client, _usuario_unico())
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        )
        opciones = r.json()
        credencial = SoftAuthenticator(RP_ID).create(opciones["public_key"], ORIGIN_AUTH)
        r = client.post(
            f"{BASE}/credentials",
            json={"challenge_id": opciones["challenge_id"], "credential": credencial, "description": "x"},
            headers=headers,
        )
        assert r.status_code == 400

    def test_reto_de_un_solo_uso(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        )
        opciones = r.json()
        llave = SoftAuthenticator(RP_ID)
        cuerpo = {
            "challenge_id": opciones["challenge_id"],
            "credential": llave.create(opciones["public_key"], ORIGIN_SELF),
            "description": "x",
        }
        assert client.post(f"{BASE}/credentials", json=cuerpo, headers=headers).status_code == 201
        assert client.post(f"{BASE}/credentials", json=cuerpo, headers=headers).status_code == 400

    def test_reto_de_otro_usuario_rechazado(self, client, webauthn_on, ldap_ficticio):
        headers_a = _login(client, _usuario_unico())
        headers_b = _login(client, _usuario_unico())
        opciones = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers_a,
        ).json()
        r = client.post(
            f"{BASE}/credentials",
            json={
                "challenge_id": opciones["challenge_id"],
                "credential": SoftAuthenticator(RP_ID).create(opciones["public_key"], ORIGIN_SELF),
                "description": "x",
            },
            headers=headers_b,
        )
        assert r.status_code == 400

    def test_api_key_no_puede_registrar(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        api_key = client.post("/api/v1/auth/apikeys", json={}, headers=headers).json()["api_key"]
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers={"X-API-Key": api_key},
        )
        assert r.status_code == 403

    def test_api_key_no_puede_revocar_ni_eliminar(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        llave_id = _registrar(client, headers, SoftAuthenticator(RP_ID)).json()["id"]
        api_key = client.post("/api/v1/auth/apikeys", json={}, headers=headers).json()["api_key"]
        con_key = {"X-API-Key": api_key}
        assert client.delete(f"{BASE}/credentials/{llave_id}", headers=con_key).status_code == 403
        r = client.delete(f"{BASE}/credentials/{llave_id}/permanent", headers=con_key)
        assert r.status_code == 403
        assert client.get(f"{BASE}/credentials", headers=headers).json()[0]["revoked"] is False

    def test_limite_de_llaves(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.max_credentials_per_user = 1
        headers = _login(client, _usuario_unico())
        assert _registrar(client, headers, SoftAuthenticator(RP_ID)).status_code == 201
        r = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        )
        assert r.status_code == 400

    def test_revocar_y_eliminar(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        llave_id = _registrar(client, headers, SoftAuthenticator(RP_ID)).json()["id"]
        otro = _login(client, _usuario_unico())
        assert client.delete(f"{BASE}/credentials/{llave_id}", headers=otro).status_code == 404

        r = client.delete(f"{BASE}/credentials/{llave_id}", headers=headers)
        assert r.status_code == 200 and r.json()["revoked"] is True
        assert client.get(f"{BASE}/credentials", headers=headers).json()[0]["revoked"] is True

        r = client.delete(f"{BASE}/credentials/{llave_id}/permanent", headers=headers)
        assert r.status_code == 200
        assert client.get(f"{BASE}/credentials", headers=headers).json() == []


class TestListaDeModelos:
    def test_sin_modelo_rechazada(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        r = _registrar(client, headers, SoftAuthenticator(RP_ID))
        assert r.status_code == 400

    def test_modelo_permitido(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        r = _registrar(
            client,
            headers,
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
        )
        assert r.status_code == 201, r.text
        assert r.json()["aaguid"] == AAGUID_PERMITIDO

    def test_autoatestacion_no_acredita_el_modelo(self, client, webauthn_on, ldap_ficticio):
        """Sin x5c el AAGUID lo declara la propia llave: no basta para pasar la lista."""
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        r = _registrar(
            client, headers, SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO), attestation="packed"
        )
        assert r.status_code == 400

    def test_modelo_no_permitido(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        r = _registrar(
            client,
            headers,
            SoftAuthenticator(RP_ID, aaguid=str(uuid.uuid4())),
            attestation="packed-x5c",
        )
        assert r.status_code == 400

    def test_pide_attestation_si_hay_lista(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        opciones = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        ).json()["public_key"]
        assert opciones["attestation"] == "direct"

    def test_pide_attestation_con_mds(self, client, webauthn_on, ldap_ficticio):
        # Sin "direct" el navegador anonimiza el AAGUID y el MDS no puede mostrar el modelo.
        webauthn_on.mds_enabled = True
        headers = _login(client, _usuario_unico())
        opciones = client.post(
            f"{BASE}/credentials/options",
            json={"origin": ORIGIN_SELF, "current_password": PASSWORD},
            headers=headers,
        ).json()["public_key"]
        assert opciones["attestation"] == "direct"


# ---------------------------------------------------------------------------
# Segundo factor
# ---------------------------------------------------------------------------


class TestSegundoFactor:
    def test_sin_llaves_404(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        r = client.post(f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers)
        assert r.status_code == 404

    def test_llave_valida_desde_otro_origin_del_mismo_dominio(
        self, client, webauthn_on, ldap_ficticio
    ):
        """Registrada en selfservice, usada en authservice: mismo rp_id, origins distintos."""
        headers = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        llave_id = _registrar(client, headers, llave).json()["id"]

        opciones = client.post(
            f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers
        ).json()
        assert opciones["public_key"]["userVerification"] == "discouraged"
        assert len(opciones["public_key"]["allowCredentials"]) == 1
        r = client.post(
            f"{BASE}/assertion/verify",
            json={
                "challenge_id": opciones["challenge_id"],
                "credential": llave.get(opciones["public_key"], ORIGIN_AUTH),
            },
            headers=headers,
        )
        assert r.status_code == 200
        assert r.json()["valid"] is True
        assert r.json()["credential_id"] == llave_id

    def test_firma_de_otra_llave_no_valida(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, headers, llave)
        impostora = SoftAuthenticator(RP_ID)
        impostora.credential_id = llave.credential_id  # mismo id, otra clave privada
        opciones = client.post(
            f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers
        ).json()
        r = client.post(
            f"{BASE}/assertion/verify",
            json={
                "challenge_id": opciones["challenge_id"],
                "credential": impostora.get(opciones["public_key"], ORIGIN_AUTH),
            },
            headers=headers,
        )
        assert r.json()["valid"] is False

    def test_llave_de_otro_usuario_no_valida(self, client, webauthn_on, ldap_ficticio):
        headers_a = _login(client, _usuario_unico())
        llave_a = SoftAuthenticator(RP_ID)
        _registrar(client, headers_a, llave_a)
        headers_b = _login(client, _usuario_unico())
        _registrar(client, headers_b, SoftAuthenticator(RP_ID))
        opciones = client.post(
            f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers_b
        ).json()
        r = client.post(
            f"{BASE}/assertion/verify",
            json={
                "challenge_id": opciones["challenge_id"],
                "credential": llave_a.get(opciones["public_key"], ORIGIN_AUTH),
            },
            headers=headers_b,
        )
        assert r.json()["valid"] is False

    def test_contador_que_retrocede_rechazado(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, headers, llave)

        def _verificar(sign_count):
            opciones = client.post(
                f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers
            ).json()
            return client.post(
                f"{BASE}/assertion/verify",
                json={
                    "challenge_id": opciones["challenge_id"],
                    "credential": llave.get(opciones["public_key"], ORIGIN_AUTH, sign_count=sign_count),
                },
                headers=headers,
            ).json()["valid"]

        assert _verificar(5) is True
        assert _verificar(3) is False  # posible clon

    def test_llave_revocada_no_valida(self, client, webauthn_on, ldap_ficticio):
        headers = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        llave_id = _registrar(client, headers, llave).json()["id"]
        opciones = client.post(
            f"{BASE}/assertion/options", json={"origin": ORIGIN_AUTH}, headers=headers
        ).json()
        client.delete(f"{BASE}/credentials/{llave_id}", headers=headers)
        r = client.post(
            f"{BASE}/assertion/verify",
            json={
                "challenge_id": opciones["challenge_id"],
                "credential": llave.get(opciones["public_key"], ORIGIN_AUTH),
            },
            headers=headers,
        )
        assert r.json()["valid"] is False

    def test_fallos_seguidos_bloquean(self, client, webauthn_on, ldap_ficticio, test_settings):
        headers = _login(client, _usuario_unico())
        _registrar(client, headers, SoftAuthenticator(RP_ID))
        for _ in range(test_settings.security.auth_rate_limit.max_attempts):
            r = client.post(
                f"{BASE}/assertion/verify",
                json={"challenge_id": "no-existe", "credential": {}},
                headers=headers,
            )
            assert r.json()["valid"] is False
        r = client.post(
            f"{BASE}/assertion/verify",
            json={"challenge_id": "no-existe", "credential": {}},
            headers=headers,
        )
        assert r.status_code == 429


# ---------------------------------------------------------------------------
# Acceso sin contrasena
# ---------------------------------------------------------------------------


def _acceso_sin_contrasena(client, llave: SoftAuthenticator, *, uv: bool = True, origin=ORIGIN_AUTH):
    opciones = client.post(f"{BASE}/login/options", json={"origin": origin}).json()
    assert opciones["public_key"]["userVerification"] == "required"
    assert opciones["public_key"]["allowCredentials"] == []
    return client.post(
        f"{BASE}/login/verify",
        json={
            "challenge_id": opciones["challenge_id"],
            "credential": llave.get(opciones["public_key"], origin, uv=uv),
        },
    )


class TestSinContrasena:
    def test_acceso_abre_sesion(self, client, webauthn_on, ldap_ficticio):
        username = _usuario_unico()
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, _login(client, username), llave)

        r = _acceso_sin_contrasena(client, llave)
        assert r.status_code == 200, r.text
        datos = r.json()
        assert datos["username"] == username
        assert datos["display_name"] == f"Usuario {username}"
        client.cookies.clear()

        headers = {"Authorization": f"Bearer {datos['access_token']}"}
        assert client.get("/api/v1/auth/groups", headers=headers).status_code == 200

    def test_sin_pin_rechazado(self, client, webauthn_on, ldap_ficticio):
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, _login(client, _usuario_unico()), llave)
        assert _acceso_sin_contrasena(client, llave, uv=False).status_code == 401

    def test_llave_no_residente_rechazada(self, client, webauthn_on, ldap_ficticio):
        llave = SoftAuthenticator(RP_ID, resident=False)
        _registrar(client, _login(client, _usuario_unico()), llave)
        assert _acceso_sin_contrasena(client, llave).status_code == 401

    def test_llave_desconocida(self, client, webauthn_on, ldap_ficticio):
        llave = SoftAuthenticator(RP_ID)
        llave.user_handle = "AAAA"
        assert _acceso_sin_contrasena(client, llave).status_code == 401

    def test_usuario_eliminado_de_ldap(self, client, webauthn_on, ldap_ficticio):
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, _login(client, _usuario_unico("borrado")), llave)
        assert _acceso_sin_contrasena(client, llave).status_code == 401

    def test_tope_de_retos_pendientes(self, client, webauthn_on, ldap_ficticio, monkeypatch):
        from app.services import webauthn_service

        monkeypatch.setattr(webauthn_service, "MAX_RETOS_SIN_CONTRASENA", 0)
        r = client.post(f"{BASE}/login/options", json={"origin": ORIGIN_AUTH})
        assert r.status_code == 429

    def test_desactivable(self, client, webauthn_on, ldap_ficticio):
        webauthn_on.passwordless_enabled = False
        assert client.post(f"{BASE}/login/options", json={"origin": ORIGIN_AUTH}).status_code == 404
        assert client.get(f"{BASE}/config").json()["passwordless_enabled"] is False

    def test_sesion_deja_de_valer_al_revocar_la_llave(self, client, webauthn_on, ldap_ficticio):
        headers_pwd = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        llave_id = _registrar(client, headers_pwd, llave).json()["id"]
        token = _acceso_sin_contrasena(client, llave).json()["access_token"]
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/v1/auth/groups", headers=headers).status_code == 200

        client.delete(f"{BASE}/credentials/{llave_id}", headers=headers_pwd)
        assert client.get("/api/v1/auth/groups", headers=headers).status_code == 401

    def test_sesion_cerrada_al_eliminar_la_llave(self, client, webauthn_on, ldap_ficticio):
        """Ni siquiera reutilizando el id de la llave vuelve a valer la sesion."""
        headers_pwd = _login(client, _usuario_unico())
        llave = SoftAuthenticator(RP_ID)
        llave_id = _registrar(client, headers_pwd, llave).json()["id"]
        token = _acceso_sin_contrasena(client, llave).json()["access_token"]
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {token}"}

        client.delete(f"{BASE}/credentials/{llave_id}/permanent", headers=headers_pwd)
        assert client.get("/api/v1/auth/groups", headers=headers).status_code == 401
        # Otro usuario registra una llave (en SQLite puede recibir el mismo id).
        _registrar(client, _login(client, _usuario_unico()), SoftAuthenticator(RP_ID))
        assert client.get("/api/v1/auth/groups", headers=headers).status_code == 401

    def test_api_key_exige_contrasena(self, client, webauthn_on, ldap_ficticio):
        llave = SoftAuthenticator(RP_ID)
        _registrar(client, _login(client, _usuario_unico()), llave)
        token = _acceso_sin_contrasena(client, llave).json()["access_token"]
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {token}"}

        assert client.post("/api/v1/auth/apikeys", json={}, headers=headers).status_code == 403
        r = client.post(
            "/api/v1/auth/apikeys", json={"current_password": "incorrecta"}, headers=headers
        )
        assert r.status_code == 401
        r = client.post("/api/v1/auth/apikeys", json={"current_password": PASSWORD}, headers=headers)
        assert r.status_code == 201

    def test_sesion_con_contrasena_genera_api_key_como_siempre(
        self, client, webauthn_on, ldap_ficticio
    ):
        headers = _login(client, _usuario_unico())
        assert client.post("/api/v1/auth/apikeys", json={}, headers=headers).status_code == 201
