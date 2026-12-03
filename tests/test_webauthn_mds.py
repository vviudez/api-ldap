"""
Tests del FIDO Metadata Service (``app.services.webauthn_mds``) y de su uso al registrar llaves.

Se monta una PKI de pruebas que imita la de la FIDO Alliance (raiz -> intermedia -> firmante
``mds.test``, con CRL) y un fichero MDS firmado con ella. Las llaves se simulan con
``SoftAuthenticator`` emitiendo su certificado de attestation desde la CA del modelo.
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.config import SecurityWebauthnConfig
from app.services import webauthn_mds
from app.services.webauthn_mds import (
    MdsError,
    MdsStore,
    load_anchors,
    set_mds_store,
    verify_attestation_chain,
    verify_blob,
)
from tests.test_webauthn import (  # noqa: F401 - fixtures reutilizados
    AAGUID_PERMITIDO,
    BASE,
    ORIGIN_SELF,
    RP_ID,
    _login,
    _registrar,
    _usuario_unico,
    ldap_ficticio,
    webauthn_on,
)
from tests.webauthn_soft_authenticator import SoftAuthenticator

AHORA = datetime.now(timezone.utc)
CRL_INTERMEDIA = "http://crl.test/intermedia.crl"
CRL_RAIZ = "http://crl.test/raiz.crl"
AAGUID_REVOCADO = "11111111-2222-4333-8444-555555555555"
AAGUID_PARCIAL = "66666666-7777-4888-9999-aaaaaaaaaaaa"


# ---------------------------------------------------------------------------
# PKI de pruebas
# ---------------------------------------------------------------------------


def _nombre(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    clave,
    emisor: x509.Certificate | None,
    clave_emisor,
    *,
    ca: bool,
    crl: str | None = None,
    san: str | None = None,
    serial: int | None = None,
    inicio: datetime | None = None,
    fin: datetime | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_nombre(subject))
        .issuer_name(emisor.subject if emisor else _nombre(subject))
        .public_key(clave.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(inicio or AHORA - timedelta(days=1))
        .not_valid_after(fin or AHORA + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(clave.public_key()), critical=False)
    )
    if emisor is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(emisor.public_key()), critical=False
        )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    if crl:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [x509.DistributionPoint([x509.UniformResourceIdentifier(crl)], None, None, None)]
            ),
            critical=False,
        )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(clave_emisor, hashes.SHA256())


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _crl(emisor: x509.Certificate, clave, revocados: tuple[int, ...] = (), *, caducada=False) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(emisor.subject)
        .last_update(AHORA - timedelta(days=2))
        .next_update(AHORA - timedelta(days=1) if caducada else AHORA + timedelta(days=7))
    )
    for serial in revocados:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(AHORA).build()
        )
    return builder.sign(clave, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class Pki:
    """Raiz -> intermedia -> firmante del MDS, y CA de attestation de dos modelos."""

    def __init__(self) -> None:
        self.clave_raiz = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.raiz = _cert("Raiz MDS", self.clave_raiz, None, self.clave_raiz, ca=True)
        self.clave_int = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.intermedia = _cert(
            "Intermedia MDS", self.clave_int, self.raiz, self.clave_raiz, ca=True, crl=CRL_RAIZ
        )
        self.clave_firmante = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.firmante = _cert(
            "mds.test",
            self.clave_firmante,
            self.intermedia,
            self.clave_int,
            ca=False,
            crl=CRL_INTERMEDIA,
            san="mds.test",
        )
        # CA de attestation del modelo permitido (raiz autofirmada).
        self.clave_att = ec.generate_private_key(ec.SECP256R1())
        self.att_raiz = _cert("Fabricante Root", self.clave_att, None, self.clave_att, ca=True)
        # Modelo cuya "raiz" en el MDS es un intermedio (no autofirmado).
        self.clave_att_r2 = ec.generate_private_key(ec.SECP256R1())
        self.att_r2 = _cert("Fabricante 2 Root", self.clave_att_r2, None, self.clave_att_r2, ca=True)
        self.clave_att_int = ec.generate_private_key(ec.SECP256R1())
        self.att_int = _cert(
            "Fabricante 2 Intermedia", self.clave_att_int, self.att_r2, self.clave_att_r2, ca=True
        )
        self.crls = {
            CRL_RAIZ: _crl(self.raiz, self.clave_raiz),
            CRL_INTERMEDIA: _crl(self.intermedia, self.clave_int),
        }

    @property
    def anchors(self) -> list[x509.Certificate]:
        return [self.raiz]

    def root_pem(self) -> bytes:
        return self.raiz.public_bytes(serialization.Encoding.PEM)

    def payload(self, numero: int = 10, **extra) -> dict:
        def b64(cert):
            return base64.b64encode(_der(cert)).decode()

        payload = {
            "legalHeader": "test",
            "no": numero,
            "nextUpdate": (AHORA + timedelta(days=30)).date().isoformat(),
            "entries": [
                {
                    "aaguid": AAGUID_PERMITIDO,
                    "metadataStatement": {
                        "description": "Llave de pruebas 5 NFC",
                        "attestationRootCertificates": [b64(self.att_raiz)],
                    },
                    "statusReports": [
                        {"status": "FIDO_CERTIFIED", "effectiveDate": "2025-01-01"},
                    ],
                },
                {
                    "aaguid": AAGUID_PARCIAL,
                    "metadataStatement": {
                        "description": "Llave con raiz intermedia",
                        "attestationRootCertificates": [b64(self.att_int)],
                    },
                    "statusReports": [{"status": "FIDO_CERTIFIED", "effectiveDate": "2025-01-01"}],
                },
                {
                    "aaguid": AAGUID_REVOCADO,
                    "metadataStatement": {
                        "description": "Llave revocada",
                        "attestationRootCertificates": [b64(self.att_raiz)],
                    },
                    "statusReports": [
                        {"status": "FIDO_CERTIFIED", "effectiveDate": "2024-01-01"},
                        {"status": "REVOKED", "effectiveDate": "2025-06-01"},
                    ],
                },
                # Entrada U2F (sin AAGUID): se ignora.
                {"attestationCertificateKeyIdentifiers": ["abc"], "metadataStatement": {}},
            ],
        }
        payload.update(extra)
        return payload

    def blob(self, payload: dict | None = None, *, clave=None, cadena=None, alg="RS256") -> bytes:
        cadena = cadena if cadena is not None else [self.firmante, self.intermedia]
        cabecera = {"alg": alg, "typ": "JWT", "x5c": [base64.b64encode(_der(c)).decode() for c in cadena]}

        def seg(datos) -> bytes:
            return base64.urlsafe_b64encode(json.dumps(datos).encode()).rstrip(b"=")

        firmado = seg(cabecera) + b"." + seg(payload or self.payload())
        clave = clave or self.clave_firmante
        if alg == "ES256":
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

            r, s = decode_dss_signature(clave.sign(firmado, ec.ECDSA(hashes.SHA256())))
            firma = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            from cryptography.hazmat.primitives.asymmetric import padding

            firma = clave.sign(firmado, padding.PKCS1v15(), hashes.SHA256())
        return firmado + b"." + base64.urlsafe_b64encode(firma).rstrip(b"=")

    def fetch_crl(self, url: str) -> bytes:
        return self.crls[url]


@pytest.fixture(scope="module")
def pki() -> Pki:
    return Pki()


def _verify(pki: Pki, blob: bytes, **kwargs):
    opciones = {"anchors": pki.anchors, "signer_hostname": "mds.test", "fetch_crl": pki.fetch_crl}
    opciones.update(kwargs)
    return verify_blob(blob, **opciones)


# ---------------------------------------------------------------------------
# Verificacion del fichero
# ---------------------------------------------------------------------------


class TestVerificacionDelFichero:
    def test_fichero_valido(self, pki):
        snap = _verify(pki, pki.blob())
        assert snap.number == 10
        assert set(snap.entries) == {AAGUID_PERMITIDO, AAGUID_PARCIAL, AAGUID_REVOCADO}
        entrada = snap.get(AAGUID_PERMITIDO.upper())
        assert entrada.description == "Llave de pruebas 5 NFC"
        assert entrada.status == "FIDO_CERTIFIED"
        assert not entrada.is_compromised()

    def test_estado_vigente_es_el_mas_reciente(self, pki):
        entrada = _verify(pki, pki.blob()).get(AAGUID_REVOCADO)
        assert entrada.status == "REVOKED" and entrada.status_date == "2025-06-01"
        assert entrada.is_compromised()

    def test_certificado_concreto_comprometido(self, pki):
        payload = pki.payload()
        payload["entries"][0]["statusReports"].append(
            {
                "status": "ATTESTATION_KEY_COMPROMISE",
                "effectiveDate": "2025-02-01",
                "certificate": base64.b64encode(b"cert-filtrado").decode(),
            }
        )
        entrada = _verify(pki, pki.blob(payload)).get(AAGUID_PERMITIDO)
        assert not entrada.model_compromised
        assert entrada.is_compromised([b"cert-filtrado"])
        assert not entrada.is_compromised([b"otro"])

    def test_empate_de_fecha_gana_el_compromiso(self, pki):
        """El MDS real publica los informes de mas reciente a mas antiguo, con fechas repetidas."""
        payload = pki.payload()
        payload["entries"][0]["statusReports"] = [
            {"status": "REVOKED", "effectiveDate": "2025-01-01"},
            {"status": "FIDO_CERTIFIED", "effectiveDate": "2025-01-01"},
        ]
        assert _verify(pki, pki.blob(payload)).get(AAGUID_PERMITIDO).model_compromised
        payload["entries"][0]["statusReports"] = [
            {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2025-03-01"},
            {"status": "FIDO_CERTIFIED", "effectiveDate": "2025-03-01"},
            {"status": "NOT_FIDO_CERTIFIED", "effectiveDate": "2024-01-01"},
        ]
        assert _verify(pki, pki.blob(payload)).get(AAGUID_PERMITIDO).status == "FIDO_CERTIFIED_L2"

    def test_crl_de_otro_punto_de_distribucion(self, pki):
        """Otra CRL legitima del mismo emisor que no cubre el certificado no vale."""
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(pki.intermedia.subject)
            .last_update(AHORA - timedelta(days=1))
            .next_update(AHORA + timedelta(days=7))
            .add_extension(
                x509.IssuingDistributionPoint(
                    full_name=[x509.UniformResourceIdentifier("http://crl.test/otra.crl")],
                    relative_name=None,
                    only_contains_user_certs=False,
                    only_contains_ca_certs=False,
                    only_some_reasons=None,
                    indirect_crl=False,
                    only_contains_attribute_certs=False,
                ),
                critical=True,
            )
            .sign(pki.clave_int, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        crls = dict(pki.crls)
        crls[CRL_INTERMEDIA] = crl
        with pytest.raises(MdsError, match="otro punto"):
            _verify(pki, pki.blob(), fetch_crl=crls.__getitem__)

    def test_crl_con_fecha_futura(self, pki):
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(pki.raiz.subject)
            .last_update(AHORA + timedelta(days=1))
            .next_update(AHORA + timedelta(days=7))
            .sign(pki.clave_raiz, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        crls = dict(pki.crls)
        crls[CRL_RAIZ] = crl
        with pytest.raises(MdsError, match="futura"):
            _verify(pki, pki.blob(), fetch_crl=crls.__getitem__)

    def test_sin_nombre_de_firmante(self, pki):
        with pytest.raises(MdsError, match="mds_signer_hostname"):
            _verify(pki, pki.blob(), signer_hostname="")

    def test_firma_alterada(self, pki):
        blob = pki.blob()
        cabecera, payload, firma = blob.split(b".")
        otro = base64.urlsafe_b64encode(json.dumps(pki.payload(numero=99)).encode()).rstrip(b"=")
        with pytest.raises(MdsError, match="firma"):
            _verify(pki, cabecera + b"." + otro + b"." + firma)

    def test_otra_raiz_de_confianza(self, pki):
        otra = Pki()
        with pytest.raises(MdsError, match="no es valida"):
            _verify(pki, pki.blob(), anchors=otra.anchors)

    def test_firmante_de_otro_dominio(self, pki):
        with pytest.raises(MdsError, match="subjectAltName"):
            _verify(pki, pki.blob(), signer_hostname="mds.fidoalliance.org")

    def test_firmado_por_quien_no_es_el_del_certificado(self, pki):
        intruso = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with pytest.raises(MdsError, match="firma"):
            _verify(pki, pki.blob(clave=intruso))

    def test_firmante_que_no_es_ca_no_puede_emitir(self, pki):
        # Un certificado hoja (no CA) "emitiendo" al firmante: se rechaza.
        clave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        falso = _cert("mds.test", clave, pki.firmante, pki.clave_firmante, ca=False, san="mds.test")
        with pytest.raises(MdsError, match="no es valida"):
            _verify(pki, pki.blob(clave=clave, cadena=[falso, pki.firmante, pki.intermedia]))

    def test_certificado_caducado(self, pki):
        clave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        caducado = _cert(
            "mds.test",
            clave,
            pki.intermedia,
            pki.clave_int,
            ca=False,
            san="mds.test",
            inicio=AHORA - timedelta(days=30),
            fin=AHORA - timedelta(days=1),
        )
        with pytest.raises(MdsError, match="no es valida"):
            _verify(pki, pki.blob(clave=clave, cadena=[caducado, pki.intermedia]))

    def test_firmante_revocado_en_la_crl(self, pki):
        crls = dict(pki.crls)
        crls[CRL_INTERMEDIA] = _crl(pki.intermedia, pki.clave_int, (pki.firmante.serial_number,))
        with pytest.raises(MdsError, match="revocado"):
            _verify(pki, pki.blob(), fetch_crl=crls.__getitem__)

    def test_crl_caducada(self, pki):
        crls = dict(pki.crls)
        crls[CRL_RAIZ] = _crl(pki.raiz, pki.clave_raiz, caducada=True)
        with pytest.raises(MdsError, match="caducada"):
            _verify(pki, pki.blob(), fetch_crl=crls.__getitem__)

    def test_crl_firmada_por_otro(self, pki):
        otra = Pki()
        crls = dict(pki.crls)
        crls[CRL_INTERMEDIA] = _crl(otra.intermedia, otra.clave_int)
        with pytest.raises(MdsError, match="CRL"):
            _verify(pki, pki.blob(), fetch_crl=crls.__getitem__)

    def test_crl_inaccesible(self, pki):
        def falla(url):
            raise OSError("sin red")

        with pytest.raises(MdsError, match="CRL"):
            _verify(pki, pki.blob(), fetch_crl=falla)

    def test_sin_comprobar_crl(self, pki):
        assert _verify(pki, pki.blob(), fetch_crl=None).number == 10

    def test_firma_ecdsa(self, pki):
        clave = ec.generate_private_key(ec.SECP256R1())
        firmante = _cert("mds.test", clave, pki.intermedia, pki.clave_int, ca=False, san="mds.test")
        snap = _verify(pki, pki.blob(clave=clave, cadena=[firmante, pki.intermedia], alg="ES256"), fetch_crl=None)
        assert snap.number == 10

    def test_algoritmo_none_rechazado(self, pki):
        blob = pki.blob()
        cabecera = json.loads(base64.urlsafe_b64decode(blob.split(b".")[0] + b"=="))
        cabecera["alg"] = "none"
        nueva = base64.urlsafe_b64encode(json.dumps(cabecera).encode()).rstrip(b"=")
        with pytest.raises(MdsError, match="Algoritmo"):
            _verify(pki, nueva + b"." + b".".join(blob.split(b".")[1:]))

    def test_basura(self, pki):
        for blob in (b"", b"a.b", b"no.es.jwt"):
            with pytest.raises(MdsError):
                _verify(pki, blob)


# ---------------------------------------------------------------------------
# Almacen: refresco, copia local, numero de secuencia
# ---------------------------------------------------------------------------


def _config(tmp_path, pki: Pki, **extra) -> SecurityWebauthnConfig:
    root_file = tmp_path / "root.pem"
    root_file.write_bytes(pki.root_pem())
    opciones = {
        "enabled": True,
        "rp_id": RP_ID,
        "origins": [ORIGIN_SELF],
        "mds_enabled": True,
        "mds_url": "https://mds.test/",
        "mds_root_cert_file": str(root_file),
        "mds_signer_hostname": "mds.test",
        "mds_cache_file": str(tmp_path / "mds.jwt"),
    }
    opciones.update(extra)
    return SecurityWebauthnConfig(**opciones)


class _Servidor:
    def __init__(self, pki: Pki, blob: bytes) -> None:
        self.pki = pki
        self.blob = blob
        self.descargas = 0

    def __call__(self, url: str, max_bytes: int) -> bytes:
        if url == "https://mds.test/":
            self.descargas += 1
            return self.blob
        return self.pki.fetch_crl(url)


class TestAlmacen:
    def test_refresco_guarda_copia_y_arranca_desde_ella(self, tmp_path, pki):
        config = _config(tmp_path, pki)
        servidor = _Servidor(pki, pki.blob())
        store = MdsStore(config, fetcher=servidor)
        assert store.refresh() is True
        assert store.entry(AAGUID_PERMITIDO).description == "Llave de pruebas 5 NFC"
        assert os.path.isfile(config.mds_cache_file)

        # Otro proceso / un reinicio sin red: arranca con la copia local.
        def sin_red(url, max_bytes):
            raise OSError("sin red")

        otro = MdsStore(config, fetcher=sin_red)
        assert otro.load_cache() is True
        assert otro.snapshot.number == 10

    def test_mismo_numero_no_cambia_nada(self, tmp_path, pki):
        store = MdsStore(_config(tmp_path, pki), fetcher=_Servidor(pki, pki.blob()))
        assert store.refresh() is True
        assert store.refresh() is False

    def test_fichero_anterior_rechazado(self, tmp_path, pki):
        servidor = _Servidor(pki, pki.blob(pki.payload(numero=10)))
        store = MdsStore(_config(tmp_path, pki), fetcher=servidor)
        store.refresh()
        servidor.blob = pki.blob(pki.payload(numero=9))
        with pytest.raises(MdsError, match="anterior"):
            store.refresh()
        assert store.snapshot.number == 10

    def test_fichero_invalido_conserva_el_anterior(self, tmp_path, pki):
        servidor = _Servidor(pki, pki.blob())
        store = MdsStore(_config(tmp_path, pki), fetcher=servidor)
        store.refresh()
        servidor.blob = pki.blob(pki.payload(numero=11), clave=rsa.generate_private_key(65537, 2048))
        with pytest.raises(MdsError):
            store.refresh()
        assert store.snapshot.number == 10
        # La copia local tampoco se ha sustituido.
        assert MdsStore(_config(tmp_path, pki)).load_cache() and store.snapshot.number == 10

    def test_copia_local_no_retrocede(self, tmp_path, pki):
        config = _config(tmp_path, pki)
        store = MdsStore(config, fetcher=_Servidor(pki, pki.blob(pki.payload(numero=12))))
        store.refresh()
        with open(config.mds_cache_file, "wb") as fichero:
            fichero.write(pki.blob(pki.payload(numero=5)))
        store.load_cache()
        assert store.snapshot.number == 12

    def test_copia_local_posterior_no_se_pisa(self, tmp_path, pki):
        """Un proceso con un fichero anterior (CDN atrasado) no sustituye la copia de otro."""
        config = _config(tmp_path, pki)
        MdsStore(config, fetcher=_Servidor(pki, pki.blob(pki.payload(numero=20)))).refresh()
        atrasado = MdsStore(config, fetcher=_Servidor(pki, pki.blob(pki.payload(numero=15))))
        atrasado.refresh()
        assert MdsStore(config)._cache_number() == 20

    def test_copia_local_anterior_se_renueva(self, tmp_path, pki):
        config = _config(tmp_path, pki)
        store = MdsStore(config, fetcher=_Servidor(pki, pki.blob(pki.payload(numero=20))))
        store.refresh()
        with open(config.mds_cache_file, "wb") as fichero:
            fichero.write(pki.blob(pki.payload(numero=3)))
        assert store.refresh() is False  # mismo numero en memoria...
        assert store._cache_number() == 20  # ...pero la copia local se rehace

    def test_copia_local_manipulada_se_ignora(self, tmp_path, pki):
        config = _config(tmp_path, pki)
        with open(config.mds_cache_file, "wb") as fichero:
            fichero.write(pki.blob(clave=rsa.generate_private_key(65537, 2048)))
        store = MdsStore(config)
        assert store.load_cache() is False
        assert store.snapshot is None

    def test_raiz_incluida_en_la_imagen(self):
        anchors = load_anchors(webauthn_mds.DEFAULT_ROOT_FILE.read_bytes())
        huella = anchors[0].fingerprint(hashes.SHA256()).hex().upper()
        assert huella == "CBB522D7B7F127AD6A0113865BDF1CD4102E7D0759AF635A7CF4720DC963C53B"


# ---------------------------------------------------------------------------
# Cadena de attestation de una llave
# ---------------------------------------------------------------------------


class TestCadenaDeAttestation:
    def _hoja(self, emisor, clave_emisor):
        clave = ec.generate_private_key(ec.SECP256R1())
        return _der(_cert("Llave", clave, emisor, clave_emisor, ca=False))

    def test_raiz_autofirmada(self, pki):
        verify_attestation_chain([self._hoja(pki.att_raiz, pki.clave_att)], [_der(pki.att_raiz)])

    def test_ancla_intermedia(self, pki):
        hoja = self._hoja(pki.att_int, pki.clave_att_int)
        verify_attestation_chain([hoja], [_der(pki.att_int)])

    def test_otra_ca(self, pki):
        with pytest.raises(MdsError):
            verify_attestation_chain([self._hoja(pki.att_r2, pki.clave_att_r2)], [_der(pki.att_raiz)])

    def test_devuelve_la_cadena_con_el_ancla(self, pki):
        cadena = verify_attestation_chain([self._hoja(pki.att_raiz, pki.clave_att)], [_der(pki.att_raiz)])
        assert cadena[-1] == _der(pki.att_raiz) and len(cadena) == 2

    def test_sin_anclas_validas(self, pki):
        with pytest.raises(MdsError, match="raiz"):
            verify_attestation_chain([self._hoja(pki.att_raiz, pki.clave_att)], [b"basura"])


# ---------------------------------------------------------------------------
# Registro de llaves con el MDS activo
# ---------------------------------------------------------------------------


@pytest.fixture
def mds(webauthn_on, pki, tmp_path):
    """MDS activo con el fichero de pruebas cargado."""
    webauthn_on.mds_enabled = True
    config = _config(tmp_path, pki)
    store = MdsStore(config, fetcher=_Servidor(pki, pki.blob()))
    store.refresh()
    set_mds_store(store)
    yield store
    set_mds_store(None)


class TestRegistroConMds:
    def test_modelo_permitido_y_verificado(self, client, webauthn_on, ldap_ficticio, mds, pki):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        headers = _login(client, _usuario_unico())
        r = _registrar(
            client,
            headers,
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
            aaguid_extension=AAGUID_PERMITIDO,
        )
        assert r.status_code == 201, r.text
        assert r.json()["model"] == "Llave de pruebas 5 NFC"
        assert r.json()["model_warning"] is None
        assert r.json()["model_verified"] is True
        lista = client.get(f"{BASE}/credentials", headers=headers).json()
        assert lista[0]["model"] == "Llave de pruebas 5 NFC"

    def test_certificado_autofirmado_rechazado(self, client, webauthn_on, ldap_ficticio, mds):
        """Sin MDS esto pasaba (la lista era solo una politica); con MDS, no."""
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
        )
        assert r.status_code == 400
        assert "modelo que dice ser" in r.json()["detail"]

    def test_certificado_de_otro_fabricante(self, client, webauthn_on, ldap_ficticio, mds, pki):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_r2, pki.clave_att_r2),
        )
        assert r.status_code == 400

    def test_ancla_intermedia_del_mds(self, client, webauthn_on, ldap_ficticio, mds, pki):
        webauthn_on.allowed_aaguids = [AAGUID_PARCIAL]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PARCIAL),
            attestation="packed-x5c",
            attestation_ca=(pki.att_int, pki.clave_att_int),
        )
        assert r.status_code == 201, r.text

    def test_extension_aaguid_que_no_coincide(self, client, webauthn_on, ldap_ficticio, mds, pki):
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
            aaguid_extension=str(uuid.uuid4()),
        )
        assert r.status_code == 400

    def test_modelo_permitido_pero_ausente_del_mds(self, client, webauthn_on, ldap_ficticio, mds, pki):
        otro = str(uuid.uuid4())
        webauthn_on.allowed_aaguids = [otro]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=otro),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
        )
        assert r.status_code == 400
        assert "FIDO Alliance" in r.json()["detail"]

    def test_raiz_del_fabricante_comprometida(self, client, webauthn_on, ldap_ficticio, mds, pki):
        """La raiz no viaja en x5c: aun asi, si el MDS la declara comprometida, se rechaza."""
        payload = pki.payload(numero=11)
        payload["entries"][0]["statusReports"].append(
            {
                "status": "ATTESTATION_KEY_COMPROMISE",
                "effectiveDate": "2025-02-01",
                "certificate": base64.b64encode(_der(pki.att_raiz)).decode(),
            }
        )
        mds._fetch = _Servidor(pki, pki.blob(payload))
        mds.refresh()
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
        )
        assert r.status_code == 400

    def test_sin_fichero_mds_todavia(self, client, webauthn_on, ldap_ficticio, mds, pki):
        # MDS activo pero sin ningun fichero valido aun (primer arranque sin red).
        set_mds_store(MdsStore(mds._config))
        webauthn_on.allowed_aaguids = [AAGUID_PERMITIDO]
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
        )
        assert r.status_code == 400
        assert "mas tarde" in r.json()["detail"]

    def test_modelo_revocado_sin_lista(self, client, webauthn_on, ldap_ficticio, mds):
        """Sin lista se admite cualquier llave, salvo los modelos que la FIDO Alliance revoca."""
        r = _registrar(
            client, _login(client, _usuario_unico()), SoftAuthenticator(RP_ID, aaguid=AAGUID_REVOCADO)
        )
        assert r.status_code == 400
        assert "problema de seguridad" in r.json()["detail"]

    def test_modelo_revocado_admitido_si_se_desactiva(self, client, webauthn_on, ldap_ficticio, mds):
        webauthn_on.mds_reject_compromised = False
        headers = _login(client, _usuario_unico())
        r = _registrar(client, headers, SoftAuthenticator(RP_ID, aaguid=AAGUID_REVOCADO))
        assert r.status_code == 201
        assert "problema de seguridad" in r.json()["model_warning"]

    def test_cualquier_llave_sin_lista(self, client, webauthn_on, ldap_ficticio, mds):
        r = _registrar(client, _login(client, _usuario_unico()), SoftAuthenticator(RP_ID))
        assert r.status_code == 201
        assert r.json()["model"] is None

    def test_modelo_verificado_sin_lista(self, client, webauthn_on, ldap_ficticio, mds, pki):
        """Sin lista, la cadena hasta la raiz de SU modelo marca el modelo como verificado."""
        headers = _login(client, _usuario_unico())
        r = _registrar(
            client,
            headers,
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
            aaguid_extension=AAGUID_PERMITIDO,
        )
        assert r.status_code == 201, r.text
        assert r.json()["model_verified"] is True
        listado = client.get(f"{BASE}/credentials", headers=headers).json()
        assert [k["model_verified"] for k in listado] == [True]

        # Al eliminarla del todo desaparece tambien su verificacion.
        llave_id = r.json()["id"]
        assert client.delete(f"{BASE}/credentials/{llave_id}/permanent", headers=headers).status_code == 200
        from app.db.models import WebauthnModelVerification
        from app.db.session import SessionLocal

        with SessionLocal() as db:
            assert db.get(WebauthnModelVerification, llave_id) is None

    def test_modelo_sin_verificar_se_admite_sin_lista(self, client, webauthn_on, ldap_ficticio, mds, pki):
        """Sin lista, una cadena que no lleva a la raiz de su modelo no impide registrarla."""
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_r2, pki.clave_att_r2),
        )
        assert r.status_code == 201, r.text
        assert r.json()["model"] == "Llave de pruebas 5 NFC"
        assert r.json()["model_verified"] is False

    def test_sin_attestation_no_se_verifica(self, client, webauthn_on, ldap_ficticio, mds):
        r = _registrar(
            client, _login(client, _usuario_unico()), SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO)
        )
        assert r.status_code == 201
        assert r.json()["model_verified"] is False

    def test_raiz_comprometida_sin_lista(self, client, webauthn_on, ldap_ficticio, mds, pki):
        """Sin lista, una raiz declarada comprometida no sirve para verificar: la llave se
        admite (cualquier autenticador vale), pero sin marcar el modelo como verificado."""
        payload = pki.payload(numero=12)
        payload["entries"][0]["statusReports"].append(
            {
                "status": "ATTESTATION_KEY_COMPROMISE",
                "effectiveDate": "2025-02-01",
                "certificate": base64.b64encode(_der(pki.att_raiz)).decode(),
            }
        )
        mds._fetch = _Servidor(pki, pki.blob(payload))
        mds.refresh()
        r = _registrar(
            client,
            _login(client, _usuario_unico()),
            SoftAuthenticator(RP_ID, aaguid=AAGUID_PERMITIDO),
            attestation="packed-x5c",
            attestation_ca=(pki.att_raiz, pki.clave_att),
        )
        assert r.status_code == 201, r.text
        assert r.json()["model_verified"] is False

    def test_mds_desactivado_no_muestra_modelo(self, client, webauthn_on, ldap_ficticio, mds):
        webauthn_on.mds_enabled = False
        r = _registrar(
            client, _login(client, _usuario_unico()), SoftAuthenticator(RP_ID, aaguid=AAGUID_REVOCADO)
        )
        assert r.status_code == 201
        assert r.json()["model"] is None


def test_config_mds_url_https():
    with pytest.raises(ValueError):
        SecurityWebauthnConfig(mds_url="http://mds3.fidoalliance.org/")


def test_config_mds_exige_nombre_de_firmante():
    with pytest.raises(ValueError):
        SecurityWebauthnConfig(
            enabled=True,
            rp_id=RP_ID,
            origins=[ORIGIN_SELF],
            mds_enabled=True,
            mds_signer_hostname="",
        )
