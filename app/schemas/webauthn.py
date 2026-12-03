"""
Esquemas Pydantic (v2) de las llaves de seguridad FIDO2/WebAuthn (ver ``app.routers.webauthn``).

Las opciones (``public_key``) y las respuestas de la llave (``credential``) viajan en el formato
JSON estandar de WebAuthn (binarios en base64url): el de ``PublicKeyCredential.toJSON()`` y
``PublicKeyCredential.parseCreationOptionsFromJSON()``/``parseRequestOptionsFromJSON()`` de los
navegadores, y el de librerias como ``@simplewebauthn/browser``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_ORIGIN_DESCRIPCION = (
    "Origin (esquema + host + puerto, p. ej. 'https://auth.midominio.com') de la pagina en la "
    "que el navegador usara la llave. Debe estar en security.webauthn.origins."
)


class WebauthnConfigResponse(BaseModel):
    """Lo que necesita saber un cliente para ofrecer (o no) las llaves de seguridad."""

    enabled: bool = Field(..., description="Llaves de seguridad activadas en el servidor.")
    passwordless_enabled: bool = Field(
        ..., description="Se puede entrar solo con la llave (con PIN o biometria)."
    )
    rp_id: str | None = Field(
        default=None, description="Dominio al que quedan ligadas las llaves (null si inactivo)."
    )


class WebauthnRegistrationOptionsRequest(BaseModel):
    """Inicio del registro de una llave: exige la contrasena actual del usuario."""

    origin: str = Field(..., max_length=255, description=_ORIGIN_DESCRIPCION)
    current_password: str = Field(
        ...,
        min_length=1,
        description=(
            "Contrasena actual del usuario. Se exige siempre: una sesion robada no basta para "
            "anadir una llave."
        ),
    )


class WebauthnOptionsRequest(BaseModel):
    """Peticion de opciones de verificacion (segundo factor o acceso sin contrasena)."""

    origin: str = Field(..., max_length=255, description=_ORIGIN_DESCRIPCION)


class WebauthnOptionsResponse(BaseModel):
    """Opciones para el navegador y el reto que hay que devolver con la respuesta de la llave."""

    challenge_id: str = Field(
        ..., description="Identificador del reto: devuelvalo tal cual junto a la respuesta."
    )
    public_key: dict[str, Any] = Field(
        ...,
        description=(
            "Opciones 'publicKey' para navigator.credentials.create()/get(), en JSON (binarios "
            "en base64url)."
        ),
    )


class WebauthnRegisterRequest(BaseModel):
    """Respuesta de navigator.credentials.create() para completar el registro."""

    challenge_id: str = Field(..., max_length=64)
    credential: dict[str, Any] = Field(
        ..., description="PublicKeyCredential en JSON (resultado de credential.toJSON())."
    )
    description: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="Nombre para reconocer la llave (p. ej. 'YubiKey del llavero').",
        examples=["YubiKey 5 NFC"],
    )


class WebauthnVerifyRequest(BaseModel):
    """Respuesta de navigator.credentials.get()."""

    challenge_id: str = Field(..., max_length=64)
    credential: dict[str, Any] = Field(
        ..., description="PublicKeyCredential en JSON (resultado de credential.toJSON())."
    )


class WebauthnCredentialInfo(BaseModel):
    """Datos publicos de una llave registrada (nunca su clave publica ni su id)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    description: str
    aaguid: str | None = Field(
        default=None, description="Modelo de autenticador (todo ceros si no lo revela)."
    )
    model: str | None = Field(
        default=None,
        description="Nombre del modelo segun el FIDO Metadata Service (solo con security.webauthn.mds_enabled).",
    )
    model_warning: str | None = Field(
        default=None,
        description="Aviso si la FIDO Alliance indica un problema de seguridad en el modelo.",
    )
    model_verified: bool = Field(
        default=False,
        description=(
            "El modelo se comprobo al registrar la llave: su certificado lleva a una raiz del "
            "fabricante de ese modelo (FIDO MDS3 o attestation_root_certs_file). Con false, el "
            "modelo es el que la llave dice ser."
        ),
    )
    transports: str | None = Field(default=None, description="Transportes: usb, nfc, ble...")
    discoverable: bool | None = Field(
        default=None,
        description=(
            "true si sirve para entrar sin contrasena (la llave guarda la credencial); null si "
            "el navegador no lo indico."
        ),
    )
    created_at: datetime
    last_used_at: datetime | None = None
    revoked: bool
    revoked_at: datetime | None = None


class WebauthnVerifyResponse(BaseModel):
    """Resultado de verificar una llave como segundo factor."""

    valid: bool
    credential_id: int | None = Field(default=None, description="Id de la llave usada.")
    description: str | None = None
    user_verified: bool | None = Field(
        default=None, description="La llave comprobo ademas el PIN o la biometria."
    )
    message: str


class DeleteWebauthnCredentialResponse(BaseModel):
    id: int
    revoked: bool
    message: str


class PermanentlyDeleteWebauthnCredentialResponse(BaseModel):
    id: int
    deleted: bool
    message: str
