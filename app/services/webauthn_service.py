"""
Servicio de llaves de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkeys...).

Tres ceremonias, cada una en dos pasos (opciones -> respuesta de la llave):

- **Registro** (``register``): el usuario, con sesion y su contrasena, da de alta una llave.
- **Segundo factor** (``second_factor``): tras la contrasena, la llave sustituye al codigo TOTP
  (lo usa authservice en su paso de verificacion). Basta con tocar la llave.
- **Acceso sin contrasena** (``passwordless``): la llave identifica al usuario por si sola y
  exige verificacion de usuario (PIN o biometria): son dos factores en uno. Solo sirve con llaves
  FIDO2 que guardan la credencial (las U2F antiguas solo valen como segundo factor).

La criptografia la hace ``webauthn`` (py_webauthn). Este servicio pone lo que depende del
despliegue: el ``rp_id`` y los origins permitidos (``security.webauthn``), los retos de un solo
uso en base de datos (``webauthn_challenges``) y la politica de modelos de llave (AAGUID).

El origin desde el que se usa la llave lo indica quien pide las opciones (authservice o el
navegador en selfservice) y se comprueba contra ``security.webauthn.origins``. La firma de la
llave cubre el origin que el NAVEGADOR escribe en ``clientDataJSON``, y se exige que sea
exactamente el del reto: una pagina de phishing en otro dominio no puede obtener una respuesta
valida, aunque comparta el ``rp_id`` (p. ej. otro subdominio del mismo dominio).
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from datetime import timedelta
from functools import lru_cache
from typing import Any, Literal

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, parse_attestation_object
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AttestationFormat,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import AppConfig, SecurityWebauthnConfig
from app.services.webauthn_mds import (
    MdsError,
    check_aaguid_extension,
    get_mds_store,
    verify_attestation_chain,
)
from app.core.time import utcnow
from app.db.models import (
    UserSession,
    WebauthnChallenge,
    WebauthnCredential,
    WebauthnModelVerification,
    WebauthnSession,
    WebauthnUserHandle,
)

logger = logging.getLogger(__name__)

Proposito = Literal["register", "second_factor", "passwordless"]

# Tope de retos de acceso sin contrasena vivos a la vez. El endpoint es publico: el tope
# acota lo que puede crecer la tabla aunque nadie limite peticiones por delante de la API.
# Un uso legitimo esta ordenes de magnitud por debajo.
MAX_RETOS_SIN_CONTRASENA = 5000

# AAGUID de una llave que no revela su modelo (attestation "none" o U2F).
_AAGUID_ANONIMO = "00000000-0000-0000-0000-000000000000"

_TRANSPORTES_VALIDOS = {t.value for t in AuthenticatorTransport}


class _CadenaComprometida(MdsError):
    """La cadena de attestation incluye un certificado que el MDS declara comprometido."""


class WebauthnError(Exception):
    """Error de una ceremonia WebAuthn, con un mensaje apto para mostrar al usuario."""


class WebauthnOriginNotAllowedError(WebauthnError):
    """El origin indicado no esta en ``security.webauthn.origins``."""


class WebauthnCredentialLimitExceededError(WebauthnError):
    """El usuario ya tiene ``max_credentials_per_user`` llaves registradas."""


class WebauthnNoCredentialsError(WebauthnError):
    """El usuario no tiene ninguna llave activa con la que verificarse."""


class WebauthnBusyError(WebauthnError):
    """Demasiados retos de acceso sin contrasena pendientes (posible inundacion)."""


class WebauthnVerificationError(WebauthnError):
    """La respuesta de la llave no es valida (reto caducado, firma incorrecta, llave revocada...)."""


def _cadena_x5c(attestation_object: bytes) -> list[bytes]:
    """Certificados x5c de la atestacion (hoja primero); vacio en "none" o autoatestacion."""
    try:
        return list(parse_attestation_object(attestation_object).att_stmt.x5c or [])
    except Exception:  # noqa: BLE001 - ante cualquier duda, se considera sin respaldo
        return []


def credential_id_hash(credential_id: str) -> str:
    """SHA-256 (hex) del id de credencial en base64url: clave de busqueda unica en BD."""
    return hashlib.sha256(credential_id.encode("ascii")).hexdigest()


@lru_cache(maxsize=4)
def _leer_certificados_raiz(path: str) -> tuple[bytes, ...]:
    """Certificados (DER) de un fichero PEM con uno o varios."""
    with open(path, "rb") as fichero:
        certificados = x509.load_pem_x509_certificates(fichero.read())
    return tuple(c.public_bytes(serialization.Encoding.DER) for c in certificados)


class WebauthnService:
    """Logica de las llaves de seguridad. Se instancia por peticion, como el resto de servicios."""

    def __init__(self, db: Session, config: AppConfig) -> None:
        self.db = db
        self.config: SecurityWebauthnConfig = config.security.webauthn

    # ------------------------------------------------------------------
    # Retos de un solo uso
    # ------------------------------------------------------------------

    def check_origin(self, origin: str) -> str:
        """Normaliza ``origin`` y comprueba que esta permitido."""
        normalizado = (origin or "").strip().rstrip("/").lower()
        if normalizado not in self.config.origins:
            raise WebauthnOriginNotAllowedError(
                f"El origin '{origin}' no esta autorizado para usar llaves de seguridad "
                "(security.webauthn.origins)."
            )
        return normalizado

    def _nuevo_reto(
        self, proposito: Proposito, username: str | None, origin: str
    ) -> tuple[str, bytes]:
        ahora = utcnow()
        # Purga de los retos caducados: la tabla no crece sin limite y no hace falta una tarea
        # programada (un indice sobre expires_at hace barato el DELETE).
        self.db.execute(delete(WebauthnChallenge).where(WebauthnChallenge.expires_at <= ahora))
        challenge_id = secrets.token_urlsafe(32)
        challenge = secrets.token_bytes(32)
        self.db.add(
            WebauthnChallenge(
                id=challenge_id,
                challenge=bytes_to_base64url(challenge),
                purpose=proposito,
                username=username,
                origin=origin,
                created_at=ahora,
                expires_at=ahora + timedelta(seconds=self.config.challenge_ttl_seconds),
            )
        )
        self.db.commit()
        return challenge_id, challenge

    def _consumir_reto(
        self, challenge_id: str, proposito: Proposito, username: str | None
    ) -> WebauthnChallenge:
        """
        Recupera y BORRA el reto (un solo uso). El borrado es atomico (``rowcount``): de dos
        peticiones simultaneas con el mismo reto, solo una lo obtiene.
        """
        reto = self.db.get(WebauthnChallenge, challenge_id or "")
        if reto is None:
            raise WebauthnVerificationError(
                "La solicitud ha caducado o ya se ha usado. Vuelve a intentarlo."
            )
        datos = (reto.challenge, reto.purpose, reto.username, reto.origin, reto.expires_at)
        resultado = self.db.execute(
            delete(WebauthnChallenge).where(WebauthnChallenge.id == challenge_id)
        )
        self.db.commit()
        if resultado.rowcount != 1:
            raise WebauthnVerificationError(
                "La solicitud ha caducado o ya se ha usado. Vuelve a intentarlo."
            )
        challenge, purpose, reto_username, origin, expires_at = datos
        if purpose != proposito or expires_at <= utcnow():
            raise WebauthnVerificationError(
                "La solicitud ha caducado o ya se ha usado. Vuelve a intentarlo."
            )
        if username is not None and (reto_username or "").casefold() != username.casefold():
            raise WebauthnVerificationError("La solicitud no corresponde a este usuario.")
        return WebauthnChallenge(
            id=challenge_id,
            challenge=challenge,
            purpose=purpose,
            username=reto_username,
            origin=origin,
            created_at=utcnow(),
            expires_at=expires_at,
        )

    # ------------------------------------------------------------------
    # Identificador opaco del usuario (user.id de WebAuthn)
    # ------------------------------------------------------------------

    def get_or_create_user_handle(self, username: str) -> bytes:
        registro = self.db.get(WebauthnUserHandle, username)
        if registro is not None:
            return base64url_to_bytes(registro.user_handle)
        handle = secrets.token_bytes(32)
        self.db.add(
            WebauthnUserHandle(
                username=username, user_handle=bytes_to_base64url(handle), created_at=utcnow()
            )
        )
        try:
            self.db.commit()
        except IntegrityError:
            # Otra peticion simultanea del mismo usuario lo creo antes: se usa el suyo.
            self.db.rollback()
            registro = self.db.get(WebauthnUserHandle, username)
            if registro is None:  # pragma: no cover - no deberia ocurrir
                raise
            return base64url_to_bytes(registro.user_handle)
        return handle

    def _username_de_handle(self, user_handle: bytes) -> str | None:
        registro = self.db.execute(
            select(WebauthnUserHandle).where(
                WebauthnUserHandle.user_handle == bytes_to_base64url(user_handle)
            )
        ).scalar_one_or_none()
        return registro.username if registro is not None else None

    # ------------------------------------------------------------------
    # Consultas
    # ------------------------------------------------------------------

    def _llaves_activas(self, username: str) -> list[WebauthnCredential]:
        return list(
            self.db.execute(
                select(WebauthnCredential)
                .where(
                    WebauthnCredential.username == username,
                    WebauthnCredential.revoked.is_(False),
                    WebauthnCredential.rp_id == self.config.rp_id,
                )
                .order_by(WebauthnCredential.created_at)
            ).scalars()
        )

    @staticmethod
    def _descriptor(llave: WebauthnCredential) -> PublicKeyCredentialDescriptor:
        transportes = [
            AuthenticatorTransport(t)
            for t in (llave.transports or "").split(",")
            if t in _TRANSPORTES_VALIDOS
        ]
        return PublicKeyCredentialDescriptor(
            id=base64url_to_bytes(llave.credential_id), transports=transportes or None
        )

    def list_credentials(self, username: str) -> list[WebauthnCredential]:
        """Historico completo (activas y revocadas) de llaves del usuario, mas recientes primero."""
        return list(
            self.db.execute(
                select(WebauthnCredential)
                .where(WebauthnCredential.username == username)
                .order_by(WebauthnCredential.created_at.desc(), WebauthnCredential.id.desc())
            ).scalars()
        )

    def has_active_credentials(self, username: str) -> bool:
        return bool(self._llaves_activas(username))

    def is_credential_active(self, credential_db_id: int) -> bool:
        llave = self.db.get(WebauthnCredential, credential_db_id)
        return llave is not None and not llave.revoked

    # ------------------------------------------------------------------
    # Registro
    # ------------------------------------------------------------------

    def registration_options(
        self, username: str, display_name: str, origin: str
    ) -> tuple[str, dict[str, Any]]:
        """Opciones para ``navigator.credentials.create()``. Devuelve ``(challenge_id, opciones)``."""
        origin = self.check_origin(origin)
        total = self.db.execute(
            select(func.count())
            .select_from(WebauthnCredential)
            .where(WebauthnCredential.username == username)
        ).scalar_one()
        if total >= self.config.max_credentials_per_user:
            raise WebauthnCredentialLimitExceededError(
                f"Has alcanzado el maximo de {self.config.max_credentials_per_user} llaves "
                "registradas (incluidas las revocadas). Elimina definitivamente alguna para "
                "registrar otra."
            )

        challenge_id, challenge = self._nuevo_reto("register", username, origin)
        opciones = generate_registration_options(
            rp_id=self.config.rp_id,
            rp_name=self.config.rp_name,
            user_name=username,
            user_id=self.get_or_create_user_handle(username),
            user_display_name=display_name or username,
            challenge=challenge,
            timeout=self.config.challenge_ttl_seconds * 1000,
            # El modelo de la llave (attestation) se pide si hay lista de modelos permitidos o
            # MDS: con "none", Chrome y Firefox ponen el AAGUID a ceros y el MDS no puede decir
            # que modelo es. Con "direct" algunos navegadores piden permiso al usuario; si lo
            # deniega, la llave se registra igual, sin modelo (salvo que haya lista).
            attestation=(
                AttestationConveyancePreference.DIRECT
                if self.config.allowed_aaguids or self.config.mds_enabled
                else AttestationConveyancePreference.NONE
            ),
            authenticator_selection=AuthenticatorSelectionCriteria(
                # "preferred": las llaves FIDO2 guardan la credencial (sirve para el acceso sin
                # contrasena); las U2F antiguas no pueden, pero se aceptan igual (segundo factor).
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
            exclude_credentials=[self._descriptor(llave) for llave in self._llaves_activas(username)],
        )
        datos = json.loads(options_to_json(opciones))
        # credProps: el navegador indica si la llave ha guardado la credencial (rk), para saber
        # si servira para el acceso sin contrasena.
        datos["extensions"] = {"credProps": True}
        return challenge_id, datos

    def register(
        self,
        username: str,
        challenge_id: str,
        credential: dict[str, Any],
        description: str,
    ) -> WebauthnCredential:
        """Verifica la respuesta de ``navigator.credentials.create()`` y guarda la llave."""
        reto = self._consumir_reto(challenge_id, "register", username)
        # La cadena de attestation no la valida py_webauthn (sin raices solo comprueba la firma
        # con el certificado de la llave): la valida _comprobar_modelo, contra las raices del
        # modelo concreto (MDS) o de attestation_root_certs_file.
        try:
            verificada = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(reto.challenge),
                expected_rp_id=self.config.rp_id,
                expected_origin=reto.origin,
                require_user_verification=False,
                pem_root_certs_bytes_by_fmt=None,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError) as exc:
            logger.info("Registro WebAuthn rechazado para %s: %s", username, exc)
            raise WebauthnVerificationError(
                "La respuesta de la llave de seguridad no es valida."
            ) from exc

        aaguid = str(verificada.aaguid)
        modelo_verificado = self._comprobar_modelo(
            username, aaguid, verificada.fmt, _cadena_x5c(verificada.attestation_object)
        )

        credential_id = bytes_to_base64url(verificada.credential_id)
        if self.db.execute(
            select(WebauthnCredential.id).where(
                WebauthnCredential.credential_id_hash == credential_id_hash(credential_id)
            )
        ).first():
            raise WebauthnVerificationError("Esta llave de seguridad ya esta registrada.")

        respuesta = credential.get("response") or {}
        transportes = [
            t for t in (respuesta.get("transports") or []) if t in _TRANSPORTES_VALIDOS
        ]
        cred_props = (credential.get("clientExtensionResults") or {}).get("credProps") or {}
        residente = cred_props.get("rk")

        llave = WebauthnCredential(
            username=username,
            description=description,
            credential_id=credential_id,
            credential_id_hash=credential_id_hash(credential_id),
            public_key=bytes_to_base64url(verificada.credential_public_key),
            sign_count=verificada.sign_count,
            rp_id=self.config.rp_id,
            aaguid=aaguid,
            attestation_format=str(getattr(verificada.fmt, "value", verificada.fmt)),
            transports=",".join(transportes) or None,
            discoverable=residente if isinstance(residente, bool) else None,
            created_at=utcnow(),
            revoked=False,
        )
        self.db.add(llave)
        try:
            if modelo_verificado:
                self.db.flush()
                self.db.add(
                    WebauthnModelVerification(
                        credential_id=llave.id, aaguid=aaguid, verified_at=utcnow()
                    )
                )
            self.db.commit()
        except IntegrityError as exc:
            self.db.rollback()
            raise WebauthnVerificationError("Esta llave de seguridad ya esta registrada.") from exc
        self.db.refresh(llave)
        return llave

    def _comprobar_modelo(
        self, username: str, aaguid: str, formato: Any, x5c: list[bytes]
    ) -> bool:
        """Politica de modelos: lista de AAGUID, raices de attestation y estado en el MDS.

        Devuelve si el modelo ha quedado comprobado (cadena de attestation hasta una raiz de
        ESE modelo). Sin ``allowed_aaguids`` la comprobacion es informativa: si falla, la
        llave se admite igual, sin marcar como verificada.
        """
        mds = get_mds_store() if self.config.mds_enabled else None
        entrada = mds.entry(aaguid) if mds else None

        if entrada is not None and self.config.mds_reject_compromised and entrada.is_compromised(x5c):
            logger.warning(
                "Registro WebAuthn rechazado para %s: el modelo %s (%r) figura en el MDS como %s.",
                username,
                aaguid,
                entrada.description,
                entrada.status,
            )
            raise WebauthnVerificationError(
                "Este modelo de llave tiene un problema de seguridad conocido (segun la FIDO "
                "Alliance) y no se admite. Prueba con otra llave."
            )

        if not self.config.allowed_aaguids:
            return self._verificar_modelo_informativo(username, aaguid, formato, x5c, mds, entrada)
        # Sin cadena x5c (formato "none" o autoatestacion "packed") el AAGUID lo
        # declara la propia llave sin que nada lo respalde: no sirve para filtrar.
        if formato == AttestationFormat.NONE or aaguid == _AAGUID_ANONIMO or not x5c:
            raise WebauthnVerificationError(
                "Este servidor solo admite determinados modelos de llave y esta no ha "
                "indicado su modelo. Prueba con otra llave."
            )
        if aaguid not in self.config.allowed_aaguids:
            raise WebauthnVerificationError(
                "Este modelo de llave de seguridad no esta permitido en este servidor."
            )

        anclas: list[bytes] = []
        if mds is not None:
            if mds.snapshot is None:
                logger.warning(
                    "Registro WebAuthn rechazado para %s: aun no hay ningun fichero MDS3 valido "
                    "con el que comprobar el modelo.",
                    username,
                )
                raise WebauthnVerificationError(
                    "Ahora mismo no se puede comprobar el modelo de la llave. Intentalo mas tarde."
                )
            if entrada is None or not entrada.root_certs:
                raise WebauthnVerificationError(
                    "Este modelo de llave no figura en el registro de la FIDO Alliance, asi que no "
                    "se puede comprobar. Prueba con otra llave."
                )
            # Una raiz declarada comprometida no sirve como ancla.
            anclas.extend(c for c in entrada.root_certs if c not in entrada.compromised_certificates)
        if self.config.attestation_root_certs_file:
            anclas.extend(_leer_certificados_raiz(self.config.attestation_root_certs_file))
        if mds is None and not self.config.attestation_root_certs_file:
            # Sin MDS ni raices propias: la lista es una politica, no una garantia (documentado).
            return False
        if not anclas:
            # Hay fuentes de raices pero ninguna sirve (p. ej. todas declaradas comprometidas):
            # nunca se cae a "solo politica".
            raise WebauthnVerificationError(
                "No se ha podido comprobar que la llave sea del modelo que dice ser."
            )
        try:
            self._verificar_cadena(aaguid, x5c, anclas, entrada)
        except MdsError as exc:
            logger.info("Registro WebAuthn rechazado para %s (modelo %s): %s", username, aaguid, exc)
            raise WebauthnVerificationError(
                "No se ha podido comprobar que la llave sea del modelo que dice ser."
            ) from exc
        return True

    def _anclas_del_modelo(self, mds: Any, entrada: Any) -> list[bytes]:
        """Raices del fabricante para el modelo: las del MDS (menos las comprometidas) y las
        de ``attestation_root_certs_file``."""
        anclas: list[bytes] = []
        if mds is not None and entrada is not None:
            anclas.extend(c for c in entrada.root_certs if c not in entrada.compromised_certificates)
        if self.config.attestation_root_certs_file:
            anclas.extend(_leer_certificados_raiz(self.config.attestation_root_certs_file))
        return anclas

    @staticmethod
    def _verificar_cadena(aaguid: str, x5c: list[bytes], anclas: list[bytes], entrada: Any) -> None:
        """Cadena x5c hasta una de ``anclas`` y AAGUID del certificado; MdsError si no."""
        cadena = verify_attestation_chain(x5c, anclas)
        check_aaguid_extension(x5c[0], aaguid)
        # La cadena completa, ancla incluida: un intermedio o la raiz del fabricante pueden
        # estar comprometidos sin que la llave los envie en x5c.
        if entrada is not None and entrada.is_compromised(cadena):
            raise _CadenaComprometida("un certificado de la cadena de attestation esta comprometido")

    def _verificar_modelo_informativo(
        self, username: str, aaguid: str, formato: Any, x5c: list[bytes], mds: Any, entrada: Any
    ) -> bool:
        """Sin lista de modelos: intenta comprobar el modelo solo para mostrarlo como
        verificado. Si no se puede, la llave se admite igual (cualquier autenticador vale)."""
        if formato == AttestationFormat.NONE or aaguid == _AAGUID_ANONIMO or not x5c:
            return False
        anclas = self._anclas_del_modelo(mds, entrada)
        if not anclas:
            return False
        try:
            self._verificar_cadena(aaguid, x5c, anclas, entrada)
        except MdsError as exc:
            if self.config.mds_reject_compromised and isinstance(exc, _CadenaComprometida):
                logger.warning(
                    "Registro WebAuthn rechazado para %s (modelo %s): %s", username, aaguid, exc
                )
                raise WebauthnVerificationError(
                    "Este modelo de llave tiene un problema de seguridad conocido (segun la FIDO "
                    "Alliance) y no se admite. Prueba con otra llave."
                ) from exc
            logger.info(
                "Modelo de la llave de %s sin verificar (%s): %s. Se registra igual.",
                username,
                aaguid,
                exc,
            )
            return False
        return True

    def is_model_verified(self, llave: WebauthnCredential) -> bool:
        """Si el modelo de la llave se comprobo al registrarla (y sigue siendo el mismo AAGUID)."""
        fila = self.db.get(WebauthnModelVerification, llave.id)
        return fila is not None and fila.aaguid == llave.aaguid

    def model_info(self, aaguid: str | None) -> tuple[str | None, str | None]:
        """(descripcion del modelo, aviso de seguridad) segun el MDS, si esta activo."""
        mds = get_mds_store() if self.config.mds_enabled else None
        entrada = mds.entry(aaguid) if mds else None
        if entrada is None:
            return None, None
        aviso = None
        if entrada.model_compromised:
            aviso = (
                f"La FIDO Alliance indica un problema de seguridad en este modelo ({entrada.status}"
                + (f", {entrada.status_date}" if entrada.status_date else "")
                + "). Se recomienda sustituir la llave."
            )
        return entrada.description, aviso

    # ------------------------------------------------------------------
    # Revocacion
    # ------------------------------------------------------------------

    def revoke(self, username: str, credential_db_id: int) -> bool:
        llave = self.db.get(WebauthnCredential, credential_db_id)
        if llave is None or llave.username != username:
            return False
        if not llave.revoked:
            llave.revoked = True
            llave.revoked_at = utcnow()
            self._cerrar_sesiones(llave.id)
            self.db.commit()
        return True

    def delete_permanently(self, username: str, credential_db_id: int) -> bool:
        llave = self.db.get(WebauthnCredential, credential_db_id)
        if llave is None or llave.username != username:
            return False
        self._cerrar_sesiones(llave.id)
        self.db.execute(
            delete(WebauthnModelVerification).where(
                WebauthnModelVerification.credential_id == llave.id
            )
        )
        self.db.delete(llave)
        self.db.commit()
        return True

    def _cerrar_sesiones(self, credential_db_id: int) -> None:
        """Desactiva las sesiones abiertas sin contrasena con esta llave."""
        self.db.execute(
            update(UserSession)
            .where(
                UserSession.id.in_(
                    select(WebauthnSession.session_id).where(
                        WebauthnSession.credential_id == credential_db_id
                    )
                )
            )
            .values(active=False)
        )

    # ------------------------------------------------------------------
    # Verificacion (segundo factor y acceso sin contrasena)
    # ------------------------------------------------------------------

    def second_factor_options(self, username: str, origin: str) -> tuple[str, dict[str, Any]]:
        """Opciones para ``navigator.credentials.get()`` con las llaves activas del usuario."""
        origin = self.check_origin(origin)
        llaves = self._llaves_activas(username)
        if not llaves:
            raise WebauthnNoCredentialsError("No tienes llaves de seguridad registradas.")
        challenge_id, challenge = self._nuevo_reto("second_factor", username, origin)
        opciones = generate_authentication_options(
            rp_id=self.config.rp_id,
            challenge=challenge,
            timeout=self.config.challenge_ttl_seconds * 1000,
            allow_credentials=[self._descriptor(llave) for llave in llaves],
            # Tras la contrasena basta con tocar la llave: no se pide el PIN.
            user_verification=UserVerificationRequirement.DISCOURAGED,
        )
        return challenge_id, json.loads(options_to_json(opciones))

    def passwordless_options(self, origin: str) -> tuple[str, dict[str, Any]]:
        """
        Opciones para el acceso sin contrasena: sin lista de llaves (la llave ofrece las que
        guarda para este dominio, y asi no se revela que usuarios existen) y con PIN/biometria
        obligatorios.
        """
        origin = self.check_origin(origin)
        vivos = self.db.scalar(
            select(func.count())
            .select_from(WebauthnChallenge)
            .where(
                WebauthnChallenge.purpose == "passwordless",
                WebauthnChallenge.expires_at > utcnow(),
            )
        )
        if (vivos or 0) >= MAX_RETOS_SIN_CONTRASENA:
            logger.warning(
                "WebAuthn: %s retos de acceso sin contrasena pendientes; se rechazan nuevos.", vivos
            )
            raise WebauthnBusyError(
                "Demasiadas solicitudes de acceso con llave. Vuelve a intentarlo en unos minutos."
            )
        challenge_id, challenge = self._nuevo_reto("passwordless", None, origin)
        opciones = generate_authentication_options(
            rp_id=self.config.rp_id,
            challenge=challenge,
            timeout=self.config.challenge_ttl_seconds * 1000,
            allow_credentials=[],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return challenge_id, json.loads(options_to_json(opciones))

    def _buscar_llave(self, credential: dict[str, Any]) -> WebauthnCredential | None:
        credential_id = credential.get("id") if isinstance(credential, dict) else None
        if not isinstance(credential_id, str) or not credential_id:
            return None
        return self.db.execute(
            select(WebauthnCredential).where(
                WebauthnCredential.credential_id_hash == credential_id_hash(credential_id)
            )
        ).scalar_one_or_none()

    def _verificar_firma(
        self,
        llave: WebauthnCredential,
        reto: WebauthnChallenge,
        credential: dict[str, Any],
        require_user_verification: bool,
    ) -> bool:
        try:
            verificada = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(reto.challenge),
                expected_rp_id=llave.rp_id,
                expected_origin=reto.origin,
                credential_public_key=base64url_to_bytes(llave.public_key),
                credential_current_sign_count=llave.sign_count,
                require_user_verification=require_user_verification,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError) as exc:
            if "sign count" in str(exc).lower():
                # El contador de la llave ha retrocedido: posible llave clonada.
                logger.warning(
                    "WebAuthn: contador de firmas no valido para la llave id=%s de %s "
                    "(posible llave clonada): %s",
                    llave.id,
                    llave.username,
                    exc,
                )
            else:
                logger.info("WebAuthn: verificacion rechazada (llave id=%s): %s", llave.id, exc)
            raise WebauthnVerificationError(
                "La respuesta de la llave de seguridad no es valida."
            ) from exc

        # Actualizacion condicional: dos verificaciones simultaneas de la misma llave no
        # pueden dejar el contador por debajo del ultimo valor visto.
        ahora = utcnow()
        self.db.execute(
            update(WebauthnCredential)
            .where(
                WebauthnCredential.id == llave.id,
                WebauthnCredential.sign_count < verificada.new_sign_count,
            )
            .values(sign_count=verificada.new_sign_count)
        )
        self.db.execute(
            update(WebauthnCredential)
            .where(WebauthnCredential.id == llave.id)
            .values(last_used_at=ahora)
        )
        self.db.commit()
        self.db.refresh(llave)
        _, aviso = self.model_info(llave.aaguid)
        if aviso:
            # No se bloquea (dejaria al usuario sin acceso de golpe), pero queda constancia.
            logger.warning(
                "WebAuthn: %s ha usado la llave id=%s de un modelo con problemas de seguridad "
                "segun el MDS (%s).",
                llave.username,
                llave.id,
                llave.aaguid,
            )
        return verificada.user_verified

    def verify_second_factor(
        self, username: str, challenge_id: str, credential: dict[str, Any]
    ) -> tuple[WebauthnCredential, bool]:
        """
        Verifica la llave como segundo factor de ``username``. Devuelve ``(llave,
        user_verified)``; lanza :class:`WebauthnVerificationError` si no es valida.
        """
        reto = self._consumir_reto(challenge_id, "second_factor", username)
        llave = self._buscar_llave(credential)
        if (
            llave is None
            or llave.revoked
            or llave.username != username
            or llave.rp_id != self.config.rp_id
        ):
            raise WebauthnVerificationError("Esta llave de seguridad no esta registrada.")
        user_verified = self._verificar_firma(llave, reto, credential, False)
        return llave, user_verified

    def verify_passwordless(
        self, challenge_id: str, credential: dict[str, Any]
    ) -> WebauthnCredential:
        """
        Verifica un acceso sin contrasena: identifica al usuario por la llave y exige
        verificacion de usuario (PIN/biometria). Lanza :class:`WebauthnVerificationError` si no
        es valido.
        """
        reto = self._consumir_reto(challenge_id, "passwordless", None)
        llave = self._buscar_llave(credential)
        if llave is None or llave.revoked or llave.rp_id != self.config.rp_id:
            raise WebauthnVerificationError("Esta llave de seguridad no esta registrada.")

        # La llave devuelve el user.id con el que se registro: debe ser el del propietario.
        user_handle_b64 = ((credential.get("response") or {}).get("userHandle")) or ""
        try:
            user_handle = base64url_to_bytes(user_handle_b64) if user_handle_b64 else b""
        except (ValueError, TypeError) as exc:
            raise WebauthnVerificationError(
                "La respuesta de la llave de seguridad no es valida."
            ) from exc
        if not user_handle or self._username_de_handle(user_handle) != llave.username:
            raise WebauthnVerificationError(
                "Esta llave no guarda la credencial y no sirve para entrar sin contrasena. "
                "Usa tu contrasena."
            )

        self._verificar_firma(llave, reto, credential, True)
        return llave
