"""
Tests de la validacion de certificados TLS en las conexiones salientes (LDAP y SMTP) y de la
opcion ``ca_certs_file`` (ver ``app.core.tls``).

Ademas de los tests unitarios de configuracion, se levantan servidores TLS reales en
127.0.0.1 con certificados emitidos por una CA de prueba generada al vuelo, para comprobar el
handshake de extremo a extremo: con la CA correcta la conexion se establece; con una CA
desconocida o con un certificado emitido para otro nombre de host, se rechaza.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ldap3 import Connection
from ldap3.core.exceptions import (
    LDAPException,
    LDAPSessionTerminatedByServerError,
    LDAPSocketOpenError,
    LDAPStartTLSError,
)
from pydantic import ValidationError

from app.config import LdapConfig, LdapServerConfig, SmtpConfig
from app.core.tls import build_client_ssl_context, validate_ca_certs_file
from app.services.email_service import EmailService, EmailServiceError
from app.services.ldap_service import LdapService

# ---------------------------------------------------------------------------
# PKI de prueba
# ---------------------------------------------------------------------------


@dataclass
class _Ca:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    pem_path: Path


def _nueva_ca(directorio: Path, nombre: str) -> _Ca:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)])
    ahora = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora - datetime.timedelta(minutes=5))
        .not_valid_after(ahora + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_path = directorio / f"{nombre}.pem"
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return _Ca(cert=cert, key=key, pem_path=pem_path)


def _cert_servidor(directorio: Path, ca: _Ca, nombre_dns: str) -> tuple[Path, Path]:
    """Emite un certificado de servidor para ``nombre_dns`` firmado por ``ca``."""
    key = ec.generate_private_key(ec.SECP256R1())
    ahora = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre_dns)]))
        .issuer_name(ca.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora - datetime.timedelta(minutes=5))
        .not_valid_after(ahora + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(nombre_dns)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()),
            critical=False,
        )
        .sign(ca.key, hashes.SHA256())
    )
    cert_path = directorio / f"{nombre_dns}-{ca.cert.subject.rfc4514_string()}.crt"
    key_path = cert_path.with_suffix(".key")
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@dataclass
class _Pki:
    ca_buena: _Ca
    ca_ajena: _Ca
    cert_localhost: tuple[Path, Path]
    cert_otro_host: tuple[Path, Path]


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> _Pki:
    directorio = tmp_path_factory.mktemp("pki")
    ca_buena = _nueva_ca(directorio, "CA-Interna-Prueba")
    ca_ajena = _nueva_ca(directorio, "CA-Ajena")
    return _Pki(
        ca_buena=ca_buena,
        ca_ajena=ca_ajena,
        cert_localhost=_cert_servidor(directorio, ca_buena, "localhost"),
        cert_otro_host=_cert_servidor(directorio, ca_buena, "otro-servidor.test"),
    )


# ---------------------------------------------------------------------------
# Servidores TLS de prueba
# ---------------------------------------------------------------------------


def _contexto_servidor(cert: tuple[Path, Path]) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert[0]), str(cert[1]))
    return ctx


@pytest.fixture
def servidor_tls() -> Iterator[Callable[[Callable[[socket.socket], None]], int]]:
    """
    Arranca un servidor TCP de un solo uso en 127.0.0.1 que delega cada conexion aceptada en
    ``manejador`` (en un hilo). Devuelve el puerto. Los hilos se recogen al terminar el test.
    """
    sockets: list[socket.socket] = []
    hilos: list[threading.Thread] = []

    def arrancar(manejador: Callable[[socket.socket], None]) -> int:
        srv = socket.create_server(("127.0.0.1", 0))
        srv.settimeout(10)
        sockets.append(srv)

        def bucle() -> None:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(10)
                try:
                    manejador(conn)
                except (OSError, ssl.SSLError):
                    # El cliente aborta el handshake cuando rechaza el certificado: es lo
                    # esperado en los tests negativos.
                    pass

        hilo = threading.Thread(target=bucle, daemon=True)
        hilo.start()
        hilos.append(hilo)
        return srv.getsockname()[1]

    yield arrancar
    for srv in sockets:
        srv.close()
    for hilo in hilos:
        hilo.join(timeout=5)


def _manejador_ldaps(cert: tuple[Path, Path]) -> Callable[[socket.socket], None]:
    """Hace el handshake TLS (LDAPS) y cierra: suficiente para probar la validacion."""

    def manejar(conn: socket.socket) -> None:
        with _contexto_servidor(cert).wrap_socket(conn, server_side=True):
            pass

    return manejar


def _leer_mensaje_ldap(conn: socket.socket) -> bytes:
    """Lee un LDAPMessage BER completo (SEQUENCE con longitud corta o larga)."""

    def leer(n: int) -> bytes:
        datos = b""
        while len(datos) < n:
            trozo = conn.recv(n - len(datos))
            if not trozo:
                raise ConnectionError("conexion cerrada")
            datos += trozo
        return datos

    cabecera = leer(2)
    longitud = cabecera[1]
    if longitud & 0x80:
        extra = leer(longitud & 0x7F)
        return cabecera + extra + leer(int.from_bytes(extra, "big"))
    return cabecera + leer(longitud)


def _message_id(mensaje: bytes) -> bytes:
    """Devuelve el messageID (INTEGER BER completo: tag+longitud+valor) de un LDAPMessage."""
    pos = 2 + (mensaje[1] & 0x7F if mensaje[1] & 0x80 else 0)
    assert mensaje[pos] == 0x02
    return mensaje[pos : pos + 2 + mensaje[pos + 1]]


def _manejador_ldap_starttls(cert: tuple[Path, Path]) -> Callable[[socket.socket], None]:
    """
    Servidor LDAP minimo en claro que acepta el ExtendedRequest de STARTTLS
    (1.3.6.1.4.1.1466.20037) con resultCode=success y a continuacion negocia TLS.
    """

    def manejar(conn: socket.socket) -> None:
        peticion = _leer_mensaje_ldap(conn)
        assert b"1.3.6.1.4.1.1466.20037" in peticion
        msg_id = _message_id(peticion)
        # extendedResp [APPLICATION 24]: resultCode=0, matchedDN="", diagnosticMessage=""
        respuesta_ext = bytes([0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])
        cuerpo = msg_id + respuesta_ext
        conn.sendall(bytes([0x30, len(cuerpo)]) + cuerpo)
        with _contexto_servidor(cert).wrap_socket(conn, server_side=True):
            pass

    return manejar


def _manejador_smtp_starttls(
    cert: tuple[Path, Path], recibidos: list[bytes]
) -> Callable[[socket.socket], None]:
    """
    Servidor SMTP minimo: anuncia STARTTLS, negocia TLS y acepta un mensaje. Lo que recibe tras
    el handshake se guarda en ``recibidos`` para comprobar que el correo llego cifrado.
    """

    def manejar(conn: socket.socket) -> None:
        f = conn.makefile("rwb")

        def responder(linea: bytes) -> None:
            f.write(linea + b"\r\n")
            f.flush()

        responder(b"220 smtp.prueba ESMTP")
        while True:
            linea = f.readline().strip().upper()
            if linea.startswith(b"EHLO"):
                f.write(b"250-smtp.prueba\r\n250 STARTTLS\r\n")
                f.flush()
            elif linea == b"STARTTLS":
                responder(b"220 Listo para TLS")
                break
            else:
                responder(b"500 Esperaba STARTTLS")
                return
        f.close()
        tls = _contexto_servidor(cert).wrap_socket(conn, server_side=True)
        g = tls.makefile("rwb")
        en_datos = False
        while True:
            linea = g.readline()
            if not linea:
                break
            recibidos.append(linea)
            if en_datos:
                if linea == b".\r\n":
                    en_datos = False
                    g.write(b"250 OK\r\n")
                    g.flush()
                continue
            comando = linea.strip().upper()
            if comando.startswith(b"EHLO"):
                g.write(b"250 smtp.prueba\r\n")
            elif comando == b"DATA":
                en_datos = True
                g.write(b"354 Fin con .\r\n")
            elif comando == b"QUIT":
                g.write(b"221 Adios\r\n")
                g.flush()
                break
            else:
                g.write(b"250 OK\r\n")
            g.flush()
        tls.close()

    return manejar


# ---------------------------------------------------------------------------
# validate_ca_certs_file / build_client_ssl_context
# ---------------------------------------------------------------------------


class TestValidateCaCertsFile:
    @pytest.mark.parametrize("valor", [None, "", "   "])
    def test_valores_vacios_equivalen_a_no_configurado(self, valor: str | None) -> None:
        assert validate_ca_certs_file(valor) is None

    def test_fichero_inexistente(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="no existe"):
            validate_ca_certs_file(str(tmp_path / "no-existe.pem"))

    def test_directorio_en_lugar_de_fichero(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="no es un fichero"):
            validate_ca_certs_file(str(tmp_path))

    def test_fichero_sin_certificados_pem(self, tmp_path: Path) -> None:
        basura = tmp_path / "basura.pem"
        basura.write_text("esto no es un certificado\n")
        with pytest.raises(ValueError, match="PEM validos"):
            validate_ca_certs_file(str(basura))

    def test_fichero_pem_valido(self, pki: _Pki) -> None:
        ruta = str(pki.ca_buena.pem_path)
        assert validate_ca_certs_file(f"  {ruta} ") == ruta

    def test_el_contexto_exige_certificado_y_nombre_de_host(self) -> None:
        ctx = build_client_ssl_context()
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True


class TestCaCertsFileEnConfiguracion:
    def _ldap(self, **overrides: object) -> LdapConfig:
        base: dict[str, object] = {
            "servers": [LdapServerConfig(host="ldap.test.local", port=389, priority=1)],
            "bind_dn": "cn=admin,dc=test,dc=local",
            "bind_password": "secreto",
            "base_dn": "dc=test,dc=local",
            "user_search_base": "ou=users,dc=test,dc=local",
            "user_search_filter": "(uid={username})",
        }
        base.update(overrides)
        return LdapConfig(**base)

    def test_por_defecto_no_hay_ca_propia(self) -> None:
        assert self._ldap().ca_certs_file is None
        assert SmtpConfig().ca_certs_file is None

    def test_ldap_rechaza_un_fichero_de_ca_inexistente_al_cargar(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="ca_certs_file"):
            self._ldap(ca_certs_file=str(tmp_path / "no-existe.pem"))

    def test_smtp_rechaza_un_fichero_de_ca_inexistente_al_cargar(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="ca_certs_file"):
            SmtpConfig(ca_certs_file=str(tmp_path / "no-existe.pem"))

    def test_acepta_un_fichero_de_ca_valido(self, pki: _Pki) -> None:
        ruta = str(pki.ca_buena.pem_path)
        assert self._ldap(ca_certs_file=ruta).ca_certs_file == ruta
        assert SmtpConfig(ca_certs_file=ruta).ca_certs_file == ruta


# ---------------------------------------------------------------------------
# LDAP: handshake real contra servidores LDAPS y STARTTLS de prueba
# ---------------------------------------------------------------------------


def _ldap_config(
    puerto: int,
    host: str,
    ca_certs_file: Path | None,
    *,
    starttls: bool = False,
    verify: bool = True,
) -> LdapConfig:
    return LdapConfig(
        servers=[LdapServerConfig(host=host, port=puerto, priority=1)],
        use_ssl=not starttls,
        use_tls=starttls,
        verify_certificate=verify,
        ca_certs_file=str(ca_certs_file) if ca_certs_file else None,
        timeout_seconds=5,
        bind_dn="cn=admin,dc=test,dc=local",
        bind_password="secreto",
        base_dn="dc=test,dc=local",
        user_search_base="ou=users,dc=test,dc=local",
        user_search_filter="(uid={username})",
    )


def _abrir_conexion_ldap(config: LdapConfig) -> None:
    pool = LdapService._build_server_pool(config)
    conexion = Connection(pool.servers[0], raise_exceptions=True)
    try:
        conexion.open()
    finally:
        conexion.unbind()


def _negociar_starttls(config: LdapConfig) -> bool:
    pool = LdapService._build_server_pool(config)
    conexion = Connection(pool.servers[0], raise_exceptions=True)
    try:
        conexion.open(read_server_info=False)
        return conexion.start_tls(read_server_info=False)
    finally:
        # Tras un handshake fallido el socket queda inutilizable y unbind() lanzaria su propio
        # error, tapando el de la validacion que es lo que el test comprueba.
        try:
            conexion.unbind()
        except LDAPException:
            pass


class TestLdapValidaCertificado:
    def test_el_pool_usa_validacion_obligatoria(self, pki: _Pki) -> None:
        config = _ldap_config(636, "localhost", pki.ca_buena.pem_path)
        tls = LdapService._build_server_pool(config).servers[0].tls
        assert tls.validate == ssl.CERT_REQUIRED
        assert tls.ca_certs_file == str(pki.ca_buena.pem_path)
        assert tls.sni == "localhost"

    def test_las_conexiones_no_siguen_referrals(self, pki: _Pki) -> None:
        # Una referral abriria una conexion a otro host con las mismas credenciales y sin
        # validar su certificado: deben estar desactivadas.
        service = LdapService(_ldap_config(636, "localhost", pki.ca_buena.pem_path))
        assert service._build_connection("cn=x", "y").auto_referrals is False

    def test_starttls_acepta_certificado_de_la_ca_configurada(
        self, pki: _Pki, servidor_tls
    ) -> None:
        puerto = servidor_tls(_manejador_ldap_starttls(pki.cert_localhost))
        config = _ldap_config(puerto, "localhost", pki.ca_buena.pem_path, starttls=True)
        assert _negociar_starttls(config) is True

    def test_starttls_rechaza_certificado_de_una_ca_no_configurada(
        self, pki: _Pki, servidor_tls
    ) -> None:
        puerto = servidor_tls(_manejador_ldap_starttls(pki.cert_localhost))
        config = _ldap_config(puerto, "localhost", pki.ca_ajena.pem_path, starttls=True)
        with pytest.raises(LDAPStartTLSError, match="certificate verify failed"):
            _negociar_starttls(config)

    def test_starttls_rechaza_certificado_emitido_para_otro_host(
        self, pki: _Pki, servidor_tls
    ) -> None:
        puerto = servidor_tls(_manejador_ldap_starttls(pki.cert_otro_host))
        config = _ldap_config(puerto, "localhost", pki.ca_buena.pem_path, starttls=True)
        with pytest.raises(LDAPStartTLSError, match="doesn't match any name"):
            _negociar_starttls(config)

    def test_acepta_certificado_de_la_ca_configurada(self, pki: _Pki, servidor_tls) -> None:
        # El servidor de prueba solo negocia TLS y cierra, asi que ldap3 falla DESPUES del
        # handshake (al pedir el rootDSE): que el error sea "sesion terminada por el servidor"
        # y no un fallo al abrir el socket TLS demuestra que el certificado se acepto.
        puerto = servidor_tls(_manejador_ldaps(pki.cert_localhost))
        with pytest.raises(LDAPSessionTerminatedByServerError):
            _abrir_conexion_ldap(_ldap_config(puerto, "localhost", pki.ca_buena.pem_path))

    def test_rechaza_certificado_de_una_ca_no_configurada(self, pki: _Pki, servidor_tls) -> None:
        puerto = servidor_tls(_manejador_ldaps(pki.cert_localhost))
        with pytest.raises(LDAPSocketOpenError, match="certificate verify failed"):
            _abrir_conexion_ldap(_ldap_config(puerto, "localhost", pki.ca_ajena.pem_path))

    def test_sin_ca_propia_rechaza_una_ca_interna(self, pki: _Pki, servidor_tls) -> None:
        # Sin ca_certs_file solo se confia en las CAs publicas del sistema.
        puerto = servidor_tls(_manejador_ldaps(pki.cert_localhost))
        with pytest.raises(LDAPSocketOpenError, match="certificate verify failed"):
            _abrir_conexion_ldap(_ldap_config(puerto, "localhost", None))

    def test_rechaza_certificado_emitido_para_otro_host(self, pki: _Pki, servidor_tls) -> None:
        puerto = servidor_tls(_manejador_ldaps(pki.cert_otro_host))
        with pytest.raises(LDAPSocketOpenError, match="doesn't match any name"):
            _abrir_conexion_ldap(_ldap_config(puerto, "localhost", pki.ca_buena.pem_path))


class TestLdapSinValidarCertificado:
    def test_por_defecto_no_se_valida(self) -> None:
        config = LdapConfig(
            servers=[LdapServerConfig(host="localhost", port=636, priority=1)],
            bind_dn="cn=admin,dc=test,dc=local",
            bind_password="secreto",
            base_dn="dc=test,dc=local",
            user_search_base="ou=users,dc=test,dc=local",
            user_search_filter="(uid={username})",
        )
        assert config.verify_certificate is False
        assert LdapService._build_server_pool(config).servers[0].tls.validate == ssl.CERT_NONE

    def test_ldaps_acepta_un_certificado_de_ca_desconocida(
        self, pki: _Pki, servidor_tls
    ) -> None:
        # Con verify_certificate=false el handshake se completa (el error llega despues, al
        # pedir el rootDSE al servidor de prueba, que solo negocia TLS y cierra).
        puerto = servidor_tls(_manejador_ldaps(pki.cert_otro_host))
        with pytest.raises(LDAPSessionTerminatedByServerError):
            _abrir_conexion_ldap(_ldap_config(puerto, "localhost", None, verify=False))

    def test_starttls_acepta_un_certificado_de_ca_desconocida(
        self, pki: _Pki, servidor_tls
    ) -> None:
        puerto = servidor_tls(_manejador_ldap_starttls(pki.cert_otro_host))
        config = _ldap_config(puerto, "localhost", None, starttls=True, verify=False)
        assert _negociar_starttls(config) is True


# ---------------------------------------------------------------------------
# SMTP: handshake STARTTLS real contra un servidor SMTP de prueba
# ---------------------------------------------------------------------------


def _email_service(
    puerto: int, ca_certs_file: Path | None, *, verify: bool = True
) -> EmailService:
    return EmailService(
        SmtpConfig(
            host="localhost",
            port=puerto,
            use_tls=True,
            verify_certificate=verify,
            ca_certs_file=str(ca_certs_file) if ca_certs_file else None,
            from_address="noreply@prueba.test",
            timeout_seconds=5,
        )
    )


def _enviar(service: EmailService) -> None:
    service.send_password_reset_email(
        to_address="usuario@prueba.test",
        reset_link="https://prueba.test/reset?token=abc",
        ttl_minutes=30,
    )


class TestSmtpValidaCertificado:
    def test_acepta_certificado_de_la_ca_configurada(self, pki: _Pki, servidor_tls) -> None:
        recibidos: list[bytes] = []
        puerto = servidor_tls(_manejador_smtp_starttls(pki.cert_localhost, recibidos))
        _enviar(_email_service(puerto, pki.ca_buena.pem_path))
        assert any(b"usuario@prueba.test" in linea for linea in recibidos)

    def test_rechaza_certificado_de_una_ca_no_configurada(self, pki: _Pki, servidor_tls) -> None:
        recibidos: list[bytes] = []
        puerto = servidor_tls(_manejador_smtp_starttls(pki.cert_localhost, recibidos))
        with pytest.raises(EmailServiceError, match="CERTIFICATE_VERIFY_FAILED"):
            _enviar(_email_service(puerto, pki.ca_ajena.pem_path))
        assert recibidos == []

    def test_sin_ca_propia_rechaza_una_ca_interna(self, pki: _Pki, servidor_tls) -> None:
        recibidos: list[bytes] = []
        puerto = servidor_tls(_manejador_smtp_starttls(pki.cert_localhost, recibidos))
        with pytest.raises(EmailServiceError, match="CERTIFICATE_VERIFY_FAILED"):
            _enviar(_email_service(puerto, None))
        assert recibidos == []

    def test_rechaza_certificado_emitido_para_otro_host(self, pki: _Pki, servidor_tls) -> None:
        recibidos: list[bytes] = []
        puerto = servidor_tls(_manejador_smtp_starttls(pki.cert_otro_host, recibidos))
        with pytest.raises(EmailServiceError, match="(?i)hostname mismatch"):
            _enviar(_email_service(puerto, pki.ca_buena.pem_path))
        assert recibidos == []


class TestSmtpSinValidarCertificado:
    def test_por_defecto_no_se_valida(self) -> None:
        assert SmtpConfig().verify_certificate is False

    def test_acepta_un_certificado_de_ca_desconocida(self, pki: _Pki, servidor_tls) -> None:
        recibidos: list[bytes] = []
        puerto = servidor_tls(_manejador_smtp_starttls(pki.cert_otro_host, recibidos))
        _enviar(_email_service(puerto, None, verify=False))
        assert any(b"usuario@prueba.test" in linea for linea in recibidos)

    def test_el_contexto_sin_validacion_sigue_exigiendo_tls_moderno(self) -> None:
        ctx = build_client_ssl_context(verify=False)
        assert ctx.verify_mode == ssl.CERT_NONE
        assert ctx.check_hostname is False
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
