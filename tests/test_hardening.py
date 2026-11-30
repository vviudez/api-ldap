"""
Tests de las correcciones de la revision de seguridad de la 1.8.0 que no tienen fichero propio:
sintaxis ``${VAR:-defecto}`` de la configuracion, aviso de arranque sin validacion de
certificados, dígitos Unicode en TOTP, condiciones de carrera (anti-reuso TOTP y token de
restablecimiento) y longitud maxima del ``username`` en el login.
"""

from __future__ import annotations

import base64
import logging
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.config import ConfigError, _resolve_env_vars
from app.db.models import PasswordResetToken, TotpSeed
from app.db.session import SessionLocal
from app.services import security, totp_service as totp_service_module
from app.services.password_reset_service import (
    PasswordResetService,
    PasswordResetTokenInvalidError,
)
from app.services.security import generate_totp, verify_totp
from app.services.totp_service import TotpService

_BASE = "/api/v1/auth"


class TestVariablesConValorPorDefecto:
    def test_usa_la_variable_si_existe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PRUEBA_VAR", "5")
        assert _resolve_env_vars("${PRUEBA_VAR:-3}") == "5"

    def test_usa_el_valor_por_defecto_si_no_existe_o_esta_vacia(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("PRUEBA_VAR", raising=False)
        assert _resolve_env_vars("${PRUEBA_VAR:-3}") == "3"
        monkeypatch.setenv("PRUEBA_VAR", "")
        assert _resolve_env_vars("${PRUEBA_VAR:-3}") == "3"
        assert _resolve_env_vars({"a": ["${PRUEBA_VAR:-*}"]}) == {"a": ["*"]}

    def test_sin_valor_por_defecto_sigue_siendo_obligatoria(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("PRUEBA_VAR", raising=False)
        with pytest.raises(ConfigError):
            _resolve_env_vars("${PRUEBA_VAR}")


class TestAvisoSinValidarCertificados:
    def test_avisa_al_arrancar_si_no_se_valida_el_certificado_ldap(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import app.main as main

        config = main.settings.model_copy(deep=True)
        config.ldap.use_tls = True
        config.ldap.verify_certificate = False
        monkeypatch.setattr(main, "settings", config)
        with caplog.at_level(logging.WARNING, logger="app.main"):
            main._avisar_si_no_se_validan_certificados()
        assert "ldap.verify_certificate=false" in caplog.text

    def test_no_avisa_si_se_valida(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import app.main as main

        config = main.settings.model_copy(deep=True)
        config.ldap.use_tls = True
        config.ldap.verify_certificate = True
        config.smtp.verify_certificate = True
        monkeypatch.setattr(main, "settings", config)
        with caplog.at_level(logging.WARNING, logger="app.main"):
            main._avisar_si_no_se_validan_certificados()
        assert "verify_certificate" not in caplog.text


class TestTotpDigitosUnicode:
    def test_verify_totp_rechaza_digitos_no_ascii_sin_excepcion(self) -> None:
        assert verify_totp(b"0" * 20, "١٢٣٤٥٦") is None

    def test_el_endpoint_responde_422_y_no_500(
        self, client: TestClient, mock_ldap_login_exitoso
    ) -> None:
        token = client.post(
            f"{_BASE}/login", json={"username": "jdoe", "password": "x"}
        ).json()["access_token"]
        client.cookies.clear()
        respuesta = client.post(
            f"{_BASE}/totp/verify",
            json={"token": "١٢٣٤٥٦"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert respuesta.status_code == 422


def _secret(secret_base32: str) -> bytes:
    return base64.b32decode(secret_base32 + "=" * (-len(secret_base32) % 8))


class TestCondicionesDeCarrera:
    def test_un_codigo_totp_consumido_en_paralelo_no_se_acepta_dos_veces(
        self, db_session, test_settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        usuario = f"carrera-{uuid.uuid4().hex[:8]}"
        service = TotpService(db_session, test_settings)
        record, secret_base32, _ = service.create_seed(usuario, "carrera")
        codigo = generate_totp(_secret(secret_base32))

        verify_original = security.verify_totp

        def verify_y_consumir_en_otra_peticion(*args, **kwargs):
            # Otra peticion simultanea valida el MISMO codigo y lo consume justo despues de que
            # esta lo haya comprobado, pero antes de que lo marque como usado.
            contador = verify_original(*args, **kwargs)
            otra = SessionLocal()
            try:
                otra.execute(
                    update(TotpSeed)
                    .where(TotpSeed.id == record.id)
                    .values(last_used_counter=contador)
                )
                otra.commit()
            finally:
                otra.close()
            return contador

        monkeypatch.setattr(totp_service_module, "verify_totp", verify_y_consumir_en_otra_peticion)
        assert service.verify_token(usuario, codigo) is None

    def test_un_token_de_reset_consumido_en_paralelo_no_vale_dos_veces(
        self, db_session, test_settings
    ) -> None:
        service = PasswordResetService(db_session, test_settings)
        token = service.create_token(f"carrera-{uuid.uuid4().hex[:8]}", requested_ip=None)
        # Esta peticion ya tiene el registro cargado (sin usar)...
        registro = db_session.query(PasswordResetToken).order_by(PasswordResetToken.id.desc()).first()
        assert registro.used is False
        # ...cuando otra peticion simultanea lo consume.
        otra = SessionLocal()
        try:
            otra.execute(
                update(PasswordResetToken)
                .where(PasswordResetToken.id == registro.id)
                .values(used=True)
            )
            otra.commit()
        finally:
            otra.close()

        with pytest.raises(PasswordResetTokenInvalidError):
            service.validate_and_consume_token(token)


class TestLongitudDelUsername:
    def test_username_demasiado_largo_responde_422(self, client: TestClient) -> None:
        respuesta = client.post(
            f"{_BASE}/login", json={"username": "u" * 151, "password": "x"}
        )
        assert respuesta.status_code == 422

    def test_username_vacio_responde_422(self, client: TestClient) -> None:
        assert client.post(f"{_BASE}/login", json={"username": "", "password": "x"}).status_code == 422


# -----------------------------------------------------------------------------
# Mejoras posteriores a la publicacion de la 1.8.0 (1.8.1)
# -----------------------------------------------------------------------------


class TestConexionLdapSeCierra:
    def test_close_hace_unbind_de_la_conexion_de_servicio(self, test_settings) -> None:
        from app.services.ldap_service import LdapService

        class _ConexionFalsa:
            def __init__(self) -> None:
                self.unbinds = 0

            def unbind(self) -> None:
                self.unbinds += 1

        service = LdapService(test_settings.ldap)
        conexion = _ConexionFalsa()
        service._service_connection = conexion
        service.close()
        service.close()  # idempotente
        assert conexion.unbinds == 1
        assert service._service_connection is None

    def test_la_dependencia_cierra_el_servicio_al_terminar_la_peticion(
        self, client: TestClient, mock_ldap_login_exitoso, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cierres: list[int] = []
        monkeypatch.setattr(
            "app.services.ldap_service.LdapService.close", lambda self: cierres.append(1)
        )
        respuesta = client.post(f"{_BASE}/login", json={"username": "jdoe", "password": "x"})
        assert respuesta.status_code == 200
        assert cierres == [1]


class TestResetSinEnumeracion:
    def test_un_fallo_del_smtp_no_cambia_la_respuesta_y_queda_en_la_auditoria(
        self, client: TestClient, mock_ldap_service: pytest.MonkeyPatch, db_session
    ) -> None:
        from app.db.models import AuditLog
        from app.services.email_service import EmailServiceError
        from app.services.ldap_service import LdapUser

        usuario = f"smtp-{uuid.uuid4().hex[:8]}"
        mock_ldap_service.setattr(
            "app.services.ldap_service.LdapService.get_user_by_email",
            lambda self, email, email_attribute: LdapUser(
                dn=f"uid={usuario},ou=users,dc=test,dc=local",
                username=usuario,
                display_name="X",
                email="x@example.com",
                member_of=[],
            ),
        )

        def _smtp_caido(self, to_address, reset_link, ttl_minutes):
            raise EmailServiceError("SMTP caido")

        mock_ldap_service.setattr(
            "app.services.email_service.EmailService.send_password_reset_email", _smtp_caido
        )
        respuesta = client.post(
            f"{_BASE}/password-reset/request", json={"email": "x@example.com"}
        )
        no_existe = client.post(
            f"{_BASE}/password-reset/request", json={"email": "nadie@example.com"}
        )
        assert respuesta.status_code == no_existe.status_code == 202
        assert respuesta.json() == no_existe.json()

        db_session.expire_all()
        registro = (
            db_session.query(AuditLog)
            .filter(AuditLog.username == usuario, AuditLog.action == "PASSWORD_RESET_REQUESTED")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert registro is not None
        assert registro.success is False
        assert "SMTP caido" in registro.details


class TestClaveIpV6:
    def test_ipv6_se_agrupa_por_64(self) -> None:
        from app.services.rate_limit_service import clave_ip

        assert clave_ip("2001:db8:1:2::1") == clave_ip("2001:db8:1:2:ffff:ffff:ffff:ffff")
        assert clave_ip("2001:db8:1:2::1") != clave_ip("2001:db8:1:3::1")
        assert clave_ip("::ffff:192.0.2.1") == clave_ip("192.0.2.1") == "ip:192.0.2.1"
