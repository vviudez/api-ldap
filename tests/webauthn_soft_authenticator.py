"""
Autenticador WebAuthn por software, solo para tests: genera respuestas de registro y de
verificacion validas (clave EC P-256, ES256) sin una llave fisica, para probar de extremo a
extremo los endpoints de ``app.routers.webauthn`` con la verificacion criptografica real de
py_webauthn.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

_UP = 0x01
_UV = 0x04
_AT = 0x40


class SoftAuthenticator:
    def __init__(self, rp_id: str, *, resident: bool = True, aaguid: str | None = None) -> None:
        self.rp_id = rp_id
        self.resident = resident
        self.aaguid = uuid.UUID(aaguid).bytes if aaguid else bytes(16)
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.sign_count = 0
        self.user_handle: str | None = None

    @property
    def credential_id_b64(self) -> str:
        return bytes_to_base64url(self.credential_id)

    def _cose_public_key(self) -> bytes:
        numeros = self.private_key.public_key().public_numbers()
        return cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: numeros.x.to_bytes(32, "big"), -3: numeros.y.to_bytes(32, "big")}
        )

    def _client_data(self, tipo: str, challenge: str, origin: str) -> bytes:
        return json.dumps(
            {"type": tipo, "challenge": challenge, "origin": origin, "crossOrigin": False}
        ).encode()

    def _rp_id_hash(self, rp_id: str | None = None) -> bytes:
        return hashlib.sha256((rp_id or self.rp_id).encode()).digest()

    def create(
        self,
        public_key: dict,
        origin: str,
        *,
        attestation: str = "none",
        uv: bool = True,
        attestation_ca: tuple | None = None,
        chain_extra: tuple = (),
        aaguid_extension: str | None = None,
    ) -> dict:
        """Equivalente a navigator.credentials.create() + toJSON()."""
        self.user_handle = public_key["user"]["id"]
        client_data = self._client_data("webauthn.create", public_key["challenge"], origin)
        flags = _UP | _AT | (_UV if uv else 0)
        attested = (
            self.aaguid
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_public_key()
        )
        auth_data = (
            self._rp_id_hash(public_key["rp"]["id"])
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
            + attested
        )
        if attestation == "packed-x5c":
            # Atestacion "packed" completa: firmada con una clave de atestacion cuyo
            # certificado viaja en x5c, como hace una llave real. Autofirmado, o emitido por
            # attestation_ca=(certificado, clave) si se indica (chain_extra: intermedios DER).
            clave_att = ec.generate_private_key(ec.SECP256R1())
            nombre = x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "Soft authenticator"),
                ]
            )
            ahora = datetime.now(timezone.utc)
            emisor_nombre, emisor_clave = nombre, clave_att
            if attestation_ca is not None:
                emisor_nombre, emisor_clave = attestation_ca[0].subject, attestation_ca[1]
            builder = (
                x509.CertificateBuilder()
                .subject_name(nombre)
                .issuer_name(emisor_nombre)
                .public_key(clave_att.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(ahora - timedelta(days=1))
                .not_valid_after(ahora + timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            )
            if aaguid_extension is not None:
                builder = builder.add_extension(
                    x509.UnrecognizedExtension(
                        x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"),
                        b"\x04\x10" + uuid.UUID(aaguid_extension).bytes,
                    ),
                    critical=False,
                )
            cert = builder.sign(emisor_clave, hashes.SHA256())
            firma = clave_att.sign(
                auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
            )
            att_obj = cbor2.dumps(
                {
                    "fmt": "packed",
                    "attStmt": {
                        "alg": -7,
                        "sig": firma,
                        "x5c": [cert.public_bytes(serialization.Encoding.DER), *chain_extra],
                    },
                    "authData": auth_data,
                }
            )
        elif attestation == "packed":
            # Auto-attestation "packed" (sin x5c): firmada con la propia clave de la credencial.
            firma = self.private_key.sign(
                auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
            )
            att_obj = cbor2.dumps(
                {"fmt": "packed", "attStmt": {"alg": -7, "sig": firma}, "authData": auth_data}
            )
        else:
            att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": self.credential_id_b64,
            "rawId": self.credential_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "attestationObject": bytes_to_base64url(att_obj),
                "transports": ["usb", "nfc"],
            },
            "clientExtensionResults": {"credProps": {"rk": self.resident}},
        }

    def get(
        self,
        public_key: dict,
        origin: str,
        *,
        uv: bool = False,
        sign_count: int | None = None,
    ) -> dict:
        """Equivalente a navigator.credentials.get() + toJSON()."""
        self.sign_count = self.sign_count + 1 if sign_count is None else sign_count
        client_data = self._client_data("webauthn.get", public_key["challenge"], origin)
        auth_data = (
            self._rp_id_hash(public_key.get("rpId"))
            + bytes([_UP | (_UV if uv else 0)])
            + self.sign_count.to_bytes(4, "big")
        )
        firma = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": self.credential_id_b64,
            "rawId": self.credential_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(auth_data),
                "signature": bytes_to_base64url(firma),
                # Una llave U2F/no residente no devuelve userHandle.
                "userHandle": self.user_handle if self.resident else None,
            },
            "clientExtensionResults": {},
        }


__all__ = ["SoftAuthenticator", "base64url_to_bytes"]
