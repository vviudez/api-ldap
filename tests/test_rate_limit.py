"""
Tests del limite de intentos de autenticacion (``security.auth_rate_limit``,
``app.services.rate_limit_service``): servicio y endpoints (login, perfil, TOTP).
"""

from __future__ import annotations

import threading
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.config import AppConfig
from app.core.exceptions import TooManyAttemptsError
from app.core.time import utcnow
from app.db.models import AuditLog, AuthRateLimit
from app.db.session import SessionLocal
from app.services.ldap_service import LdapAuthenticationError, LdapConnectionError
from app.services.rate_limit_service import (
    AuthRateLimiter,
    clave_ip,
    clave_password,
    clave_totp,
)

_BASE = "/api/v1/auth"


def _clave() -> str:
    return f"pwd:test-{uuid.uuid4().hex[:10]}"


def _limiter(db_session, test_settings: AppConfig, **cambios) -> AuthRateLimiter:
    config = test_settings.model_copy(deep=True)
    for campo, valor in cambios.items():
        setattr(config.security.auth_rate_limit, campo, valor)
    return AuthRateLimiter(db_session, config)


def _fallar(limiter: AuthRateLimiter, clave: str) -> None:
    with limiter.intento(clave, username="u", ip_address=None, accion="TEST") as intento:
        intento.fallo()


def _acertar(limiter: AuthRateLimiter, clave: str) -> None:
    with limiter.intento(clave, username="u", ip_address=None, accion="TEST") as intento:
        intento.exito()


# -----------------------------------------------------------------------------
# Servicio
# -----------------------------------------------------------------------------


class TestAuthRateLimiter:
    def test_valores_por_defecto(self, test_settings: AppConfig) -> None:
        config = test_settings.security.auth_rate_limit
        assert (
            config.enabled,
            config.max_attempts,
            config.ip_max_attempts,
            config.lockout_seconds,
        ) == (True, 3, 30, 60)

    def test_bloquea_tras_tres_fallos_con_retry_after(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(3):
            _fallar(limiter, clave)

        with pytest.raises(TooManyAttemptsError) as excinfo:
            _fallar(limiter, clave)
        assert excinfo.value.status_code == 429
        assert 1 <= int(excinfo.value.headers["Retry-After"]) <= 61

    def test_el_bloqueo_se_registra_en_la_auditoria(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(3):
            _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            with limiter.intento(clave, username="victima", ip_address="198.51.100.7",
                                 accion="LOGIN"):
                pass
        registro = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "AUTH_RATE_LIMITED", AuditLog.username == "victima")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert registro is not None
        assert registro.ip_address == "198.51.100.7"
        assert "accion=LOGIN" in registro.details

    def test_tras_el_bloqueo_vuelve_a_haber_tres_intentos(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(3):
            _fallar(limiter, clave)

        # Se simula que ha pasado el minuto de bloqueo.
        fila = db_session.get(AuthRateLimit, clave)
        fila.locked_until = utcnow() - timedelta(seconds=1)
        db_session.commit()

        for _ in range(3):
            _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            _fallar(limiter, clave)

    def test_los_fallos_fuera_de_la_ventana_no_cuentan(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(2):
            _fallar(limiter, clave)
        fila = db_session.get(AuthRateLimit, clave)
        fila.window_started_at = utcnow() - timedelta(seconds=61)
        db_session.commit()

        for _ in range(3):  # la ventana ha caducado: vuelve a haber 3
            _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            _fallar(limiter, clave)

    def test_un_acierto_reinicia_el_contador_del_usuario(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        _fallar(limiter, clave)
        _fallar(limiter, clave)
        _acertar(limiter, clave)
        for _ in range(3):
            _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            _fallar(limiter, clave)

    def test_en_la_ip_un_acierto_no_borra_los_fallos_previos(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(db_session, test_settings, ip_max_attempts=3)
        clave = f"ip:203.0.113.{uuid.uuid4().int % 250}-{uuid.uuid4().hex[:6]}"
        _fallar(limiter, clave)
        _fallar(limiter, clave)
        _acertar(limiter, clave)  # un login valido intercalado no "limpia" la IP
        _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            _fallar(limiter, clave)

    def test_en_la_ip_los_aciertos_no_consumen_intentos(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(db_session, test_settings)
        clave = f"ip:{uuid.uuid4().hex[:12]}"
        for _ in range(10):
            _acertar(limiter, clave)
        assert db_session.get(AuthRateLimit, clave, populate_existing=True).attempts == 0

    def test_un_error_ajeno_a_la_credencial_no_cuenta(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(5):
            with pytest.raises(LdapConnectionError):
                with limiter.intento(clave, username="u", ip_address=None, accion="TEST"):
                    raise LdapConnectionError("LDAP caido")
        assert db_session.get(AuthRateLimit, clave, populate_existing=True).attempts == 0

    def test_el_bloqueo_de_una_clave_no_consume_intentos_de_las_demas(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(db_session, test_settings)
        bloqueada, otra = _clave(), _clave()
        for _ in range(3):
            _fallar(limiter, bloqueada)
        with pytest.raises(TooManyAttemptsError):
            with limiter.intento(otra, bloqueada, username="u", ip_address=None, accion="T"):
                pass
        assert db_session.get(AuthRateLimit, otra, populate_existing=True).attempts == 0

    def test_parametros_configurables(self, db_session, test_settings: AppConfig) -> None:
        limiter, clave = _limiter(db_session, test_settings, max_attempts=5), _clave()
        for _ in range(5):
            _fallar(limiter, clave)
        with pytest.raises(TooManyAttemptsError):
            _fallar(limiter, clave)

    def test_desactivado_no_limita(self, db_session, test_settings: AppConfig) -> None:
        limiter, clave = _limiter(db_session, test_settings, enabled=False), _clave()
        for _ in range(10):
            _fallar(limiter, clave)
        assert db_session.get(AuthRateLimit, clave) is None

    def test_las_mayusculas_no_eluden_el_contador_del_usuario(self) -> None:
        assert clave_password("JDoe") == clave_password(" jdoe ") == "pwd:jdoe"
        assert clave_totp("JDoe") == "totp:jdoe"
        assert clave_ip("192.0.2.1") == "ip:192.0.2.1"

    def test_peticiones_simultaneas_no_superan_el_limite(
        self, test_settings: AppConfig
    ) -> None:
        """
        Con 12 intentos lanzados a la vez (cada uno con su propia sesion de BD, como peticiones
        reales), solo 3 deben llegar a "probar la credencial": la reserva es atomica.
        """
        clave = _clave()
        barrera = threading.Barrier(12)
        probados: list[int] = []
        bloqueados: list[int] = []
        candado = threading.Lock()

        def peticion() -> None:
            db = SessionLocal()
            try:
                limiter = AuthRateLimiter(db, test_settings)
                barrera.wait()
                try:
                    with limiter.intento(clave, username="u", ip_address=None, accion="T") as i:
                        with candado:
                            probados.append(1)
                        i.fallo()
                except TooManyAttemptsError:
                    with candado:
                        bloqueados.append(1)
            finally:
                db.close()

        hilos = [threading.Thread(target=peticion) for _ in range(12)]
        for hilo in hilos:
            hilo.start()
        for hilo in hilos:
            hilo.join(timeout=30)

        assert len(probados) == 3
        assert len(bloqueados) == 9


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------


@pytest.fixture
def ldap_contrasena_incorrecta(mock_ldap_login_exitoso, mock_ldap_service: pytest.MonkeyPatch):
    """El login LDAP acepta solo la contrasena "buena"."""
    usuario = mock_ldap_login_exitoso
    llamadas: list[str] = []

    def _authenticate(self, username: str, password: str):
        llamadas.append(password)
        if password != "buena":
            raise LdapAuthenticationError("Credenciales invalidas")
        return usuario

    mock_ldap_service.setattr(
        "app.services.ldap_service.LdapService.authenticate", _authenticate
    )
    return llamadas


def _login(client: TestClient, password: str, username: str = "jdoe", ip: str | None = None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post(
        f"{_BASE}/login", json={"username": username, "password": password}, headers=headers
    )


class TestLoginLimitado:
    def test_cuarto_intento_responde_429_sin_contactar_ldap(
        self, client: TestClient, ldap_contrasena_incorrecta
    ) -> None:
        for _ in range(3):
            assert _login(client, "mala").status_code == 401
        respuesta = _login(client, "buena")  # ni siquiera la correcta pasa durante el bloqueo
        assert respuesta.status_code == 429
        assert int(respuesta.headers["Retry-After"]) >= 1
        assert ldap_contrasena_incorrecta == ["mala", "mala", "mala"]

    def test_variar_mayusculas_del_usuario_no_da_mas_intentos(
        self, client: TestClient, ldap_contrasena_incorrecta
    ) -> None:
        for usuario in ("jdoe", "JDoe", "JDOE"):
            assert _login(client, "mala", username=usuario).status_code == 401
        assert _login(client, "mala", username="jDoe").status_code == 429

    def test_limite_por_ip_frente_a_password_spraying(
        self, client: TestClient, ldap_contrasena_incorrecta
    ) -> None:
        ip = "198.51.100.23"
        for n in range(30):
            assert _login(client, "mala", username=f"usuario{n}", ip=ip).status_code == 401
        assert _login(client, "mala", username="pepe", ip=ip).status_code == 429

    def test_pocos_fallos_de_otros_usuarios_no_bloquean_una_ip_compartida(
        self, client: TestClient, ldap_contrasena_incorrecta
    ) -> None:
        # Una oficina tras un NAT: tres errores de tecleo de personas distintas no deben dejar
        # sin login a las demas.
        ip = "198.51.100.24"
        for usuario in ("ana", "luis", "eva"):
            assert _login(client, "mala", username=usuario, ip=ip).status_code == 401
        assert _login(client, "buena", username="jdoe", ip=ip).status_code == 200

    def test_login_correcto_no_consume_intentos(
        self, client: TestClient, ldap_contrasena_incorrecta
    ) -> None:
        for _ in range(6):
            assert _login(client, "buena").status_code == 200

    def test_login_con_api_key_invalida_tambien_limitado_por_ip(
        self, client: TestClient, mock_ldap_login_exitoso
    ) -> None:
        cabeceras = {"X-Forwarded-For": "198.51.100.77"}
        for _ in range(30):
            r = client.post(
                f"{_BASE}/login",
                json={"username": "jdoe", "api_key": "ak_noexiste_x"},
                headers=cabeceras,
            )
            assert r.status_code == 401
        r = client.post(
            f"{_BASE}/login", json={"username": "jdoe", "api_key": "ak_x_y"}, headers=cabeceras
        )
        assert r.status_code == 429


class TestPerfilYTotpLimitados:
    def test_current_password_comparte_contador_con_el_login(
        self,
        client: TestClient,
        mock_ldap_login_exitoso,
        mock_ldap_profile_self_service,
        mock_ldap_service: pytest.MonkeyPatch,
    ) -> None:
        token = _login(client, "x").json()["access_token"]
        client.cookies.clear()

        def _change_password(self, username, old_password, new_password):
            raise LdapAuthenticationError("Credenciales invalidas")

        mock_ldap_service.setattr(
            "app.services.ldap_service.LdapService.change_password", _change_password
        )
        cuerpo = {
            "current_password": "mala",
            "new_password": "NuevaContrasena123",
            "new_password_confirmation": "NuevaContrasena123",
        }
        cabeceras = {"Authorization": f"Bearer {token}"}
        for _ in range(3):
            r = client.post(f"{_BASE}/password", json=cuerpo, headers=cabeceras)
            assert r.status_code == 401, r.text
        assert client.post(f"{_BASE}/password", json=cuerpo, headers=cabeceras).status_code == 429
        # Y el bloqueo alcanza tambien al login con contrasena de ese usuario.
        assert _login(client, "x").status_code == 429

    def test_totp_verify_limitado(
        self, client: TestClient, mock_ldap_login_exitoso
    ) -> None:
        token = _login(client, "x").json()["access_token"]
        client.cookies.clear()
        cabeceras = {"Authorization": f"Bearer {token}"}
        for _ in range(3):
            r = client.post(f"{_BASE}/totp/verify", json={"token": "000000"}, headers=cabeceras)
            assert r.status_code == 200
            assert r.json()["valid"] is False
        r = client.post(f"{_BASE}/totp/verify", json={"token": "000000"}, headers=cabeceras)
        assert r.status_code == 429


# -----------------------------------------------------------------------------
# Bloqueo progresivo (opcional)
# -----------------------------------------------------------------------------


def _bloquear(limiter: AuthRateLimiter, clave: str, db_session) -> int:
    """Provoca un bloqueo de ``clave`` y devuelve su duracion en segundos."""
    for _ in range(limiter.config.max_attempts):
        _fallar(limiter, clave)
    fila = db_session.get(AuthRateLimit, clave, populate_existing=True)
    return round((fila.locked_until - utcnow()).total_seconds())


def _expirar_bloqueo(clave: str, db_session) -> None:
    fila = db_session.get(AuthRateLimit, clave, populate_existing=True)
    fila.locked_until = utcnow() - timedelta(seconds=1)
    db_session.commit()


class TestBloqueoProgresivo:
    def test_desactivado_por_defecto(self, db_session, test_settings: AppConfig) -> None:
        config = test_settings.security.auth_rate_limit
        assert config.progressive_lockout is False
        assert config.max_lockout_seconds == 3600

        limiter, clave = _limiter(db_session, test_settings), _clave()
        for _ in range(3):
            assert 58 <= _bloquear(limiter, clave, db_session) <= 60
            _expirar_bloqueo(clave, db_session)

    def test_cada_bloqueo_seguido_dura_el_doble_hasta_el_maximo(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(
            db_session, test_settings, progressive_lockout=True, max_lockout_seconds=300
        )
        clave = _clave()
        duraciones = []
        for _ in range(5):
            duraciones.append(_bloquear(limiter, clave, db_session))
            _expirar_bloqueo(clave, db_session)
        esperadas = [60, 120, 240, 300, 300]
        assert all(abs(d - e) <= 2 for d, e in zip(duraciones, esperadas)), duraciones

    def test_un_acierto_del_usuario_reinicia_la_serie(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(db_session, test_settings, progressive_lockout=True)
        clave = _clave()
        _bloquear(limiter, clave, db_session)
        _expirar_bloqueo(clave, db_session)
        _acertar(limiter, clave)
        assert 58 <= _bloquear(limiter, clave, db_session) <= 60

    def test_en_la_ip_un_acierto_no_reinicia_la_serie(
        self, db_session, test_settings: AppConfig
    ) -> None:
        limiter = _limiter(
            db_session, test_settings, progressive_lockout=True, ip_max_attempts=3
        )
        clave = f"ip:{uuid.uuid4().hex[:12]}"
        _bloquear(limiter, clave, db_session)
        _expirar_bloqueo(clave, db_session)
        _acertar(limiter, clave)
        assert 118 <= _bloquear(limiter, clave, db_session) <= 120

    def test_la_serie_se_reinicia_tras_24_horas_sin_bloqueos(
        self, db_session, test_settings: AppConfig
    ) -> None:
        from app.db.models import AuthRateLimitLockout

        limiter = _limiter(db_session, test_settings, progressive_lockout=True)
        clave = _clave()
        _bloquear(limiter, clave, db_session)
        _expirar_bloqueo(clave, db_session)
        registro = db_session.get(AuthRateLimitLockout, clave, populate_existing=True)
        registro.last_lockout_at = utcnow() - timedelta(hours=25)
        db_session.commit()
        assert 58 <= _bloquear(limiter, clave, db_session) <= 60
