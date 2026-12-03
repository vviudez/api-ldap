"""
FIDO Metadata Service (MDS3): que modelos de llave existen, con que certificados raiz firman
su attestation y si la FIDO Alliance los considera comprometidos.

La FIDO Alliance publica en https://mds3.fidoalliance.org/ un JWT (unos 12 MB) firmado con un
certificado de ``mds.fidoalliance.org`` que encadena con GlobalSign Root CA - R3 (incluida en
``app/resources/fido_mds_root.pem``). Para cada modelo (AAGUID) trae su descripcion, sus
certificados raiz de attestation y su historial de estado (certificado, revocado, clave de
attestation comprometida...).

Al descargarlo se comprueba, en este orden y sin aceptar nada a medias:

1. la cadena ``x5c`` de la cabecera: cada certificado firmado por el siguiente, todos vigentes,
   los intermedios marcados como CA, y el ultimo emitido por (o igual a) la raiz de confianza;
2. que el certificado firmante es de ``mds_signer_hostname``;
3. las listas de revocacion (CRL) de cada certificado de la cadena (``mds_check_crl``);
4. la firma del JWT (RS256/PS256/ES256...);
5. que el numero de secuencia (``no``) no es anterior al del fichero vigente, para que nadie
   pueda volver a servir un fichero antiguo (anterior a una revocacion).

Si algo falla se conserva el fichero anterior y se reintenta mas tarde. El ultimo fichero
valido se guarda en ``mds_cache_file`` para arrancar sin red: al cargarlo se repiten 1, 2 y 4
(no las CRL, que ya se comprobaron al descargarlo y necesitan red).

Ademas, :func:`verify_attestation_chain` valida la cadena de attestation de una llave contra
las raices de su modelo. Se hace aqui (con pyOpenSSL y ``PARTIAL_CHAIN``) y no con py_webauthn
porque muchas de las "raices" del MDS son en realidad certificados intermedios, que el almacen
de py_webauthn no acepta como ancla de confianza.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import random
import tempfile
import threading
import time
import urllib.request
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ObjectIdentifier
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
from OpenSSL import crypto as ossl

from app.config import SecurityWebauthnConfig

logger = logging.getLogger(__name__)

DEFAULT_ROOT_FILE = Path(__file__).resolve().parent.parent / "resources" / "fido_mds_root.pem"
MAX_BLOB_BYTES = 32 * 1024 * 1024
MAX_CRL_BYTES = 16 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 60
# Tras un fallo de descarga, cuanto esperar antes de reintentar (como mucho).
RETRY_SECONDS = 3600
# Generico: no identifica la instalacion ante la FIDO Alliance ni ante GlobalSign.
_USER_AGENT = "api-ldap-webauthn-mds/1"

# Estados del MDS que indican que el modelo (o un certificado concreto) no es de fiar.
COMPROMISED_STATUSES = frozenset(
    {
        "REVOKED",
        "ATTESTATION_KEY_COMPROMISE",
        "USER_VERIFICATION_BYPASS",
        "USER_KEY_REMOTE_COMPROMISE",
        "USER_KEY_PHYSICAL_COMPROMISE",
    }
)

# id-fido-gen-ce-aaguid: extension con el AAGUID en los certificados de attestation.
_OID_FIDO_AAGUID = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

Fetcher = Callable[[str, int], bytes]


class MdsError(Exception):
    """El fichero MDS (o una cadena de attestation) no supera la verificacion."""


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MdsEntry:
    aaguid: str
    description: str
    # Certificados raiz de attestation del modelo (DER), tal como los publica el MDS.
    root_certs: tuple[bytes, ...]
    # Estado vigente (el informe mas reciente) y su fecha.
    status: str | None
    status_date: str | None
    # El estado vigente compromete al modelo entero.
    model_compromised: bool
    # Certificados de attestation concretos declarados comprometidos (DER).
    compromised_certificates: frozenset[bytes]

    def is_compromised(self, x5c: Iterable[bytes] = ()) -> bool:
        if self.model_compromised:
            return True
        return any(cert in self.compromised_certificates for cert in x5c)


@dataclass(frozen=True)
class MdsSnapshot:
    number: int
    next_update: date | None
    entries: dict[str, MdsEntry]

    def get(self, aaguid: str | None) -> MdsEntry | None:
        if not aaguid:
            return None
        return self.entries.get(aaguid.lower())


# ---------------------------------------------------------------------------
# Verificacion del fichero
# ---------------------------------------------------------------------------


def _b64url(value: bytes) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise MdsError("El fichero MDS no es un JWT valido (base64url).") from exc


def load_anchors(pem: bytes) -> list[x509.Certificate]:
    try:
        anchors = x509.load_pem_x509_certificates(pem)
    except ValueError as exc:
        raise MdsError("El fichero de raices del MDS no contiene certificados PEM validos.") from exc
    if not anchors:
        raise MdsError("El fichero de raices del MDS no contiene ningun certificado.")
    return anchors


def _verify_chain(
    chain: list[x509.Certificate], anchors: list[x509.Certificate], now: datetime, hostname: str
) -> list[tuple[x509.Certificate, x509.Certificate]]:
    """
    Valida la cadena del firmante con el verificador RFC 5280 de ``cryptography`` (vigencia,
    CA y KeyUsage de los emisores, longitud de ruta, restricciones de nombre, EKU serverAuth,
    extensiones criticas desconocidas) y que el certificado es de ``hostname``. Devuelve los
    pares (certificado, emisor) de la cadena construida, hasta la raiz de confianza.
    """
    try:
        verifier = (
            PolicyBuilder()
            .store(Store(anchors))
            .time(now)
            .build_server_verifier(x509.DNSName(hostname))
        )
        built = verifier.verify(chain[0], chain[1:])
    except (VerificationError, ValueError, TypeError) as exc:
        raise MdsError(f"La cadena del firmante del MDS no es valida: {exc}") from exc
    return list(zip(built, built[1:], strict=False))


def _crl_urls(cert: x509.Certificate) -> list[str]:
    try:
        cdp = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []
    urls = []
    for point in cdp:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier) and name.value.lower().startswith(
                ("http://", "https://")
            ):
                urls.append(name.value)
    return urls


def _load_crl(data: bytes) -> x509.CertificateRevocationList:
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            return x509.load_pem_x509_crl(data)
        return x509.load_der_x509_crl(data)
    except ValueError as exc:
        raise MdsError("CRL no valida.") from exc


def _check_crl_scope(
    crl: x509.CertificateRevocationList, cert: x509.Certificate, urls: list[str], url: str
) -> None:
    """Una CRL parcial (IssuingDistributionPoint) debe cubrir este certificado: si no, otra
    CRL legitima del mismo emisor (las CRL viajan por http) podria colarse sin incluirlo."""
    try:
        idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return
    es_ca = False
    try:
        es_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        pass
    if (idp.only_contains_ca_certs and not es_ca) or (idp.only_contains_user_certs and es_ca):
        raise MdsError(f"La CRL {url} no cubre este tipo de certificado.")
    if idp.only_contains_attribute_certs or idp.only_some_reasons or idp.indirect_crl:
        raise MdsError(f"La CRL {url} es parcial y no se admite.")
    if idp.full_name:
        nombres = {n.value for n in idp.full_name if isinstance(n, x509.UniformResourceIdentifier)}
        if not nombres & set(urls):
            raise MdsError(f"La CRL {url} corresponde a otro punto de distribucion.")


def _check_crls(
    pairs: list[tuple[x509.Certificate, x509.Certificate]], fetch_crl: Callable[[str], bytes], now: datetime
) -> None:
    for cert, issuer in pairs:
        urls = _crl_urls(cert)
        if not urls:
            continue
        errors = []
        for url in urls:
            try:
                crl = _load_crl(fetch_crl(url))
            except Exception as exc:  # noqa: BLE001 - se prueba la siguiente URL
                errors.append(f"{url}: {exc}")
                continue
            # Una CRL valida pero que no corresponde, caducada o que revoca el certificado es
            # un rechazo definitivo, no un motivo para probar otra URL.
            if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):  # type: ignore[arg-type]
                raise MdsError(f"La CRL {url} no esta firmada por el emisor esperado.")
            if crl.next_update_utc is not None and crl.next_update_utc < now:
                raise MdsError(f"La CRL {url} esta caducada.")
            if crl.last_update_utc > now:
                raise MdsError(f"La CRL {url} tiene fecha futura.")
            _check_crl_scope(crl, cert, urls, url)
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                raise MdsError(f"Certificado revocado en la cadena del MDS: {cert.subject.rfc4514_string()}")
            break
        else:
            raise MdsError("No se ha podido obtener la CRL: " + "; ".join(errors))


_JWS_HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def _verify_jws_signature(alg: object, public_key: object, signed: bytes, signature: bytes) -> None:
    if not isinstance(alg, str) or len(alg) != 5 or alg[2:] not in _JWS_HASHES:
        raise MdsError(f"Algoritmo de firma del MDS no admitido: {alg!r}")
    hash_alg = _JWS_HASHES[alg[2:]]()
    try:
        if alg.startswith("RS") and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, signed, padding.PKCS1v15(), hash_alg)
        elif alg.startswith("PS") and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                signed,
                padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size),
                hash_alg,
            )
        elif alg.startswith("ES") and isinstance(public_key, ec.EllipticCurvePublicKey):
            mitad = len(signature) // 2
            if len(signature) % 2 or not mitad:
                raise MdsError("Firma ECDSA del MDS mal formada.")
            der = encode_dss_signature(
                int.from_bytes(signature[:mitad], "big"), int.from_bytes(signature[mitad:], "big")
            )
            public_key.verify(der, signed, ec.ECDSA(hash_alg))
        else:
            raise MdsError(f"El algoritmo {alg} no corresponde a la clave del firmante del MDS.")
    except InvalidSignature as exc:
        raise MdsError("La firma del fichero MDS no es valida.") from exc


def _parse_entry(raw: dict) -> MdsEntry | None:
    aaguid = raw.get("aaguid")
    if not isinstance(aaguid, str):
        return None  # U2F/UAF: se identifican de otra forma y no aplican aqui
    try:
        aaguid = str(uuid.UUID(aaguid))
    except ValueError:
        return None
    statement = raw.get("metadataStatement") or {}
    roots = []
    for cert in statement.get("attestationRootCertificates") or []:
        try:
            roots.append(base64.b64decode(cert, validate=True))
        except (binascii.Error, ValueError, TypeError):
            continue
    reports = [r for r in raw.get("statusReports") or [] if isinstance(r, dict)]
    compromised_certs = set()
    for report in reports:
        if report.get("status") in COMPROMISED_STATUSES and report.get("certificate"):
            try:
                compromised_certs.add(base64.b64decode(report["certificate"], validate=True))
            except (binascii.Error, ValueError, TypeError):
                continue
    # Estado vigente: el de fecha mas reciente. El MDS real los publica casi siempre de mas
    # reciente a mas antiguo y con muchas fechas repetidas: a igual fecha, gana un compromiso
    # y, si no hay ninguno, el primero de la lista.
    current: dict = {}
    if reports:
        ultima = max(str(r.get("effectiveDate") or "") for r in reports)
        mismo_dia = [r for r in reports if str(r.get("effectiveDate") or "") == ultima]
        current = next((r for r in mismo_dia if r.get("status") in COMPROMISED_STATUSES), mismo_dia[0])
    status = current.get("status") if isinstance(current.get("status"), str) else None
    description = statement.get("description")
    if not isinstance(description, str) or not description.strip():
        description = aaguid
    return MdsEntry(
        aaguid=aaguid,
        description=" ".join(description.split())[:200],
        root_certs=tuple(roots),
        status=status,
        status_date=str(current.get("effectiveDate")) if current.get("effectiveDate") else None,
        model_compromised=status in COMPROMISED_STATUSES and not current.get("certificate"),
        compromised_certificates=frozenset(compromised_certs),
    )


def verify_blob(
    blob: bytes,
    *,
    anchors: list[x509.Certificate],
    signer_hostname: str,
    fetch_crl: Callable[[str], bytes] | None,
    now: datetime | None = None,
) -> MdsSnapshot:
    """Verifica el JWT del MDS y devuelve su contenido. Lanza :class:`MdsError` si no es valido."""
    now = now or datetime.now(timezone.utc)
    parts = blob.strip().split(b".")
    if len(parts) != 3:
        raise MdsError("El fichero MDS no es un JWT.")
    try:
        header = json.loads(_b64url(parts[0]))
    except ValueError as exc:
        raise MdsError("Cabecera del JWT del MDS no valida.") from exc
    x5c = header.get("x5c") if isinstance(header, dict) else None
    if not isinstance(x5c, list) or not x5c:
        raise MdsError("El JWT del MDS no trae la cadena de certificados (x5c).")
    try:
        chain = [x509.load_der_x509_certificate(base64.b64decode(c, validate=True)) for c in x5c]
    except (binascii.Error, ValueError, TypeError) as exc:
        raise MdsError("Certificado no valido en la cadena del MDS.") from exc

    if not signer_hostname:
        raise MdsError("Falta el nombre del firmante del MDS (mds_signer_hostname).")
    pairs = _verify_chain(chain, anchors, now, signer_hostname)
    if fetch_crl is not None:
        _check_crls(pairs, fetch_crl, now)
    _verify_jws_signature(header.get("alg"), chain[0].public_key(), parts[0] + b"." + parts[1], _b64url(parts[2]))

    try:
        payload = json.loads(_b64url(parts[1]))
    except ValueError as exc:
        raise MdsError("Contenido del JWT del MDS no valido.") from exc
    number = payload.get("no") if isinstance(payload, dict) else None
    if not isinstance(number, int) or isinstance(number, bool):
        raise MdsError("El fichero MDS no trae numero de secuencia ('no').")
    next_update = None
    try:
        next_update = date.fromisoformat(str(payload.get("nextUpdate")))
    except ValueError:
        pass
    entries = {}
    for raw in payload.get("entries") or []:
        if isinstance(raw, dict) and (entry := _parse_entry(raw)) is not None:
            entries[entry.aaguid] = entry
    return MdsSnapshot(number=number, next_update=next_update, entries=entries)


# ---------------------------------------------------------------------------
# Cadena de attestation de una llave
# ---------------------------------------------------------------------------


def verify_attestation_chain(x5c: list[bytes], anchors_der: Iterable[bytes]) -> list[bytes]:
    """
    Comprueba que la cadena de attestation ``x5c`` (hoja primero) encadena con alguna de las
    anclas (DER). Admite anclas que no son raices autofirmadas (``PARTIAL_CHAIN``). Devuelve la
    cadena construida (DER, hoja primero, ancla incluida), para comprobar si alguno de sus
    certificados esta comprometido.
    """
    if not x5c:
        raise MdsError("La llave no presenta certificado de attestation.")
    store = ossl.X509Store()
    anclas = 0
    for der in anchors_der:
        try:
            store.add_cert(ossl.load_certificate(ossl.FILETYPE_ASN1, der))
            anclas += 1
        except Exception:  # noqa: BLE001 - certificado ilegible o duplicado: se ignora
            continue
    if not anclas:
        raise MdsError("No hay certificados raiz con los que validar este modelo.")
    store.set_flags(ossl.X509StoreFlags.PARTIAL_CHAIN)
    try:
        leaf = ossl.load_certificate(ossl.FILETYPE_ASN1, x5c[0])
        intermedios = [ossl.load_certificate(ossl.FILETYPE_ASN1, der) for der in x5c[1:]]
        verificada = ossl.X509StoreContext(store, leaf, intermedios).get_verified_chain()
        return [
            cert.to_cryptography().public_bytes(serialization.Encoding.DER) for cert in verificada
        ]
    except Exception as exc:  # noqa: BLE001 - X509StoreContextError, certificados ilegibles...
        raise MdsError(f"La cadena de attestation no es valida para este modelo: {exc}") from exc


def check_aaguid_extension(leaf_der: bytes, aaguid: str) -> None:
    """Si el certificado de attestation lleva el AAGUID (id-fido-gen-ce-aaguid), debe coincidir."""
    try:
        cert = x509.load_der_x509_certificate(leaf_der)
        valor = cert.extensions.get_extension_for_oid(_OID_FIDO_AAGUID).value
    except x509.ExtensionNotFound:
        return
    except Exception as exc:  # noqa: BLE001 - extensiones duplicadas, DER ilegible...
        raise MdsError("Certificado de attestation ilegible.") from exc
    datos = getattr(valor, "value", b"")
    # OCTET STRING (0x04, longitud 16) con el AAGUID.
    if len(datos) != 18 or datos[:2] != b"\x04\x10" or str(uuid.UUID(bytes=datos[2:])) != aaguid:
        raise MdsError("El AAGUID del certificado de attestation no coincide con el de la llave.")


# ---------------------------------------------------------------------------
# Descarga y almacen en memoria
# ---------------------------------------------------------------------------


def http_get(url: str, max_bytes: int) -> bytes:
    """GET con limite de tamano y de tiempo TOTAL (no solo por lectura de socket)."""
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    limite = time.monotonic() + HTTP_TIMEOUT_SECONDS * 5
    trozos: list[bytes] = []
    leidos = 0
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:  # noqa: S310 - URL de la config
        while trozo := response.read(64 * 1024):
            trozos.append(trozo)
            leidos += len(trozo)
            if leidos > max_bytes:
                break
            if time.monotonic() > limite:
                raise MdsError(f"Descarga demasiado lenta desde {url}.")
    data = b"".join(trozos)
    if len(data) > max_bytes:
        raise MdsError(f"Respuesta demasiado grande de {url}.")
    return data


class MdsStore:
    """Fichero MDS vigente, con refresco periodico en un hilo propio."""

    def __init__(self, config: SecurityWebauthnConfig, *, fetcher: Fetcher = http_get) -> None:
        self._config = config
        self._fetch = fetcher
        root_file = Path(config.mds_root_cert_file) if config.mds_root_cert_file else DEFAULT_ROOT_FILE
        self._anchors = load_anchors(root_file.read_bytes())
        self._lock = threading.Lock()
        self._snapshot: MdsSnapshot | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def snapshot(self) -> MdsSnapshot | None:
        with self._lock:
            return self._snapshot

    def entry(self, aaguid: str | None) -> MdsEntry | None:
        snapshot = self.snapshot
        return snapshot.get(aaguid) if snapshot else None

    def _set(self, snapshot: MdsSnapshot, origen: str) -> None:
        with self._lock:
            self._snapshot = snapshot
        logger.info(
            "MDS3 (%s): fichero no=%s, %s modelos, proxima publicacion %s.",
            origen,
            snapshot.number,
            len(snapshot.entries),
            snapshot.next_update or "desconocida",
        )
        if snapshot.next_update and snapshot.next_update < date.today():
            logger.warning(
                "MDS3: el fichero vigente debia haberse actualizado el %s; se sigue usando hasta "
                "poder descargar uno nuevo.",
                snapshot.next_update,
            )

    def load_cache(self) -> bool:
        path = self._config.mds_cache_file
        if not path or not os.path.isfile(path):
            return False
        try:
            blob = Path(path).read_bytes()
            snapshot = verify_blob(
                blob, anchors=self._anchors, signer_hostname=self._config.mds_signer_hostname, fetch_crl=None
            )
        except (OSError, MdsError) as exc:
            logger.warning("MDS3: no se puede usar la copia local %s: %s", path, exc)
            return False
        current = self.snapshot
        if current is not None and snapshot.number <= current.number:
            return snapshot.number == current.number  # nunca se retrocede a un fichero anterior
        self._set(snapshot, f"copia local {path}")
        return True

    def refresh(self) -> bool:
        """Descarga y verifica el fichero. True si ha cambiado; lanza MdsError/OSError si falla."""
        blob = self._fetch(self._config.mds_url, MAX_BLOB_BYTES)
        fetch_crl = (lambda url: self._fetch(url, MAX_CRL_BYTES)) if self._config.mds_check_crl else None
        snapshot = verify_blob(
            blob, anchors=self._anchors, signer_hostname=self._config.mds_signer_hostname, fetch_crl=fetch_crl
        )
        current = self.snapshot
        if current is not None and snapshot.number < current.number:
            raise MdsError(
                f"El fichero descargado (no={snapshot.number}) es anterior al vigente "
                f"(no={current.number}); se descarta."
            )
        if current is not None and snapshot.number == current.number:
            logger.info("MDS3: sin cambios (no=%s).", current.number)
            # La copia local se renueva solo si es este mismo fichero; si no (escritura fallida,
            # otro proceso con uno anterior), se reescribe con el recien verificado.
            if self._cache_number() == snapshot.number:
                self._touch_cache()
            else:
                self._write_cache(blob, snapshot.number)
            return False
        self._write_cache(blob, snapshot.number)
        self._set(snapshot, self._config.mds_url)
        return True

    def _cache_number(self) -> int | None:
        """Numero de secuencia de la copia local, sin verificarla (solo para no retroceder)."""
        path = self._config.mds_cache_file
        if not path or not os.path.isfile(path):
            return None
        try:
            payload = json.loads(_b64url(Path(path).read_bytes().strip().split(b".")[1]))
            number = payload.get("no")
            return number if isinstance(number, int) and not isinstance(number, bool) else None
        except (OSError, IndexError, ValueError, MdsError, AttributeError):
            return None

    def _write_cache(self, blob: bytes, number: int) -> None:
        path = self._config.mds_cache_file
        if not path:
            return
        en_disco = self._cache_number()
        if en_disco is not None and en_disco > number:
            # Otro proceso ya guardo uno posterior: nunca se sustituye por uno anterior.
            return
        directory = os.path.dirname(os.path.abspath(path))
        try:
            fd, tmp = tempfile.mkstemp(prefix=".mds3-", dir=directory)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(blob)
                os.replace(tmp, path)
            except BaseException:
                os.unlink(tmp)
                raise
        except OSError as exc:
            logger.warning("MDS3: no se puede guardar la copia local %s: %s", path, exc)

    def _touch_cache(self) -> None:
        path = self._config.mds_cache_file
        if path and os.path.isfile(path):
            try:
                os.utime(path)
            except OSError:
                pass

    def _cache_age_seconds(self) -> float | None:
        path = self._config.mds_cache_file
        if not path or not os.path.isfile(path):
            return None
        try:
            return max(0.0, time.time() - os.path.getmtime(path))
        except OSError:
            return None

    def start(self) -> None:
        """Carga la copia local y lanza el refresco periodico en segundo plano."""
        self.load_cache()
        interval = self._config.mds_refresh_hours * 3600
        age = self._cache_age_seconds()
        first_delay = 0.0 if self.snapshot is None or age is None else max(0.0, interval - age)
        # Unos segundos al azar: varios procesos (workers, replicas con el mismo volumen) no
        # descargan a la vez, y el primero deja la copia local que reutilizan los demas.
        first_delay += random.uniform(0, 30)
        self._thread = threading.Thread(
            target=self._run, args=(first_delay, interval), name="webauthn-mds3", daemon=True
        )
        self._thread.start()

    def _run(self, delay: float, interval: int) -> None:
        while not self._stop.wait(delay):
            # Si otro proceso acaba de renovar la copia local, se usa esa (la FIDO Alliance
            # limita las descargas: responde 429 a quien repite).
            age = self._cache_age_seconds()
            if age is not None and age < interval:
                if self.load_cache():
                    delay = interval - age
                    continue
            try:
                self.refresh()
                delay = interval
            except Exception as exc:  # noqa: BLE001 - el hilo no debe morir nunca
                logger.warning("MDS3: no se ha podido actualizar desde %s: %s", self._config.mds_url, exc)
                snapshot = self.snapshot
                if snapshot is None:
                    logger.warning("MDS3: no hay ningun fichero valido; los modelos no se pueden comprobar.")
                elif snapshot.next_update and snapshot.next_update < date.today():
                    logger.warning(
                        "MDS3: el fichero vigente (no=%s) debia haberse renovado el %s y sigue sin "
                        "poder actualizarse.",
                        snapshot.number,
                        snapshot.next_update,
                    )
                delay = min(interval, RETRY_SECONDS)

    def stop(self) -> None:
        self._stop.set()


_store: MdsStore | None = None


def get_mds_store() -> MdsStore | None:
    return _store


def set_mds_store(store: MdsStore | None) -> None:
    global _store  # noqa: PLW0603 - un unico almacen por proceso
    if _store is not None and _store is not store:
        _store.stop()
    _store = store


def start_mds(config: SecurityWebauthnConfig) -> MdsStore | None:
    """Arranca el MDS si esta activado (y las llaves tambien)."""
    if not (config.enabled and config.mds_enabled):
        return None
    store = MdsStore(config)
    store.start()
    set_mds_store(store)
    return store
