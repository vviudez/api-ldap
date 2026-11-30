"""
Esquemas Pydantic (v2) del dominio de semillas TOTP: peticiones y respuestas de los endpoints
definidos en ``app.routers.totp``.

Al igual que en ``app.schemas.auth``/``app.schemas.profile``, todos los modelos se documentan
con ejemplos (``json_schema_extra``) en español para que la interfaz interactiva de
Swagger/ReDoc resulte clara para quien integre la API.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CreateTotpSeedRequest(BaseModel):
    """
    Datos necesarios para generar una nueva semilla TOTP para el usuario autenticado.

    ``algorithm`` es opcional: si se omite, se usa el algoritmo por defecto configurado en el
    servidor (``security.totp.default_algorithm``, ``"SHA1"`` salvo que se cambie), el mas
    ampliamente soportado por las aplicaciones autenticadoras habituales. Solicitar
    explicitamente ``"SHA256"`` o ``"SHA512"`` puede no funcionar con algunas aplicaciones
    autenticadoras que no implementen esos algoritmos (RFC 6238 los permite, pero no todos los
    clientes los soportan).
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "description": "Google Authenticator - movil personal",
                "algorithm": "SHA1",
            }
        }
    )

    description: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description=(
            "Descripcion libre, elegida por el usuario, para identificar esta semilla entre "
            "las demas (por ejemplo, el dispositivo o la aplicacion autenticadora en la que se "
            "va a registrar)."
        ),
        examples=["Google Authenticator - movil personal"],
    )
    algorithm: Literal["SHA1", "SHA256", "SHA512"] | None = Field(
        default=None,
        description=(
            "Algoritmo HMAC con el que se generara y verificara el codigo de esta semilla. Si "
            "se omite, se usa el valor por defecto del servidor "
            "('security.totp.default_algorithm', 'SHA1' salvo que se reconfigure)."
        ),
    )

    @field_validator("description")
    @classmethod
    def _validar_description_sin_saltos_de_linea(cls, value: str) -> str:
        """
        Rechaza una descripcion que contenga ``\\r``/``\\n``.

        ``description`` se reutiliza tal cual como asunto del correo enviado por
        ``POST /totp/seeds/{seed_id}/email`` (ver ``app.services.email_service.
        send_totp_seed_email``): un salto de linea ahi haria que ``EmailMessage`` rechazara la
        cabecera 'Subject' con un ``ValueError`` (proteccion propia de la libreria estandar
        contra inyeccion de cabeceras SMTP arbitrarias, por ejemplo un 'Bcc:' oculto), que de lo
        contrario se propagaria como un 500 sin control en lugar de rechazarse aqui, de forma
        clara, en el momento de crear la semilla.
        """
        if "\r" in value or "\n" in value:
            raise ValueError("La descripcion no puede contener saltos de linea.")
        return value


class CreateTotpSeedResponse(BaseModel):
    """
    Resultado de generar una nueva semilla TOTP.

    IMPORTANTE: los campos ``secret_base32`` y ``otpauth_uri`` contienen la semilla en claro (en
    dos formatos equivalentes) y UNICAMENTE se muestran en esta respuesta; no existe ningun
    endpoint para recuperarlos mas adelante -- a partir de este momento solo se conserva la
    semilla CIFRADA en el servidor. El cliente debe usarlos de inmediato para registrar la
    semilla en una aplicacion autenticadora (tipicamente convirtiendo ``otpauth_uri`` en un
    codigo QR) y no conservarlos mas de lo estrictamente necesario.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": 7,
                "description": "Google Authenticator - movil personal",
                "algorithm": "SHA1",
                "digits": 6,
                "period_seconds": 30,
                "secret_base32": "JBSWY3DPEHPK3PXP",
                "otpauth_uri": (
                    "otpauth://totp/API%20LDAP:jperez?secret=JBSWY3DPEHPK3PXP&issuer=API%20LDAP"
                    "&algorithm=SHA1&digits=6&period=30"
                ),
                "created_at": "2026-08-11T10:15:00",
                "message": (
                    "La semilla TOTP se ha generado correctamente. Guarde 'secret_base32' u "
                    "'otpauth_uri' de forma segura: no volveran a mostrarse."
                ),
            }
        }
    )

    id: int = Field(..., description="Identificador interno de la semilla, usado para revocarla.")
    description: str = Field(..., description="Descripcion asociada a la semilla.")
    algorithm: str = Field(..., description="Algoritmo HMAC de la semilla: SHA1, SHA256 o SHA512.")
    digits: int = Field(..., description="Numero de digitos del codigo TOTP.")
    period_seconds: int = Field(..., description="Duracion, en segundos, de cada paso de tiempo.")
    secret_base32: str = Field(
        ...,
        description=(
            "Semilla en claro, codificada en Base32 sin relleno, para introducirla manualmente "
            "en una aplicacion autenticadora. Solo se muestra en esta respuesta."
        ),
    )
    otpauth_uri: str = Field(
        ...,
        description=(
            "URI 'otpauth://totp/...' equivalente a 'secret_base32', pensada para convertirse "
            "en un codigo QR que la aplicacion autenticadora pueda escanear. Solo se muestra en "
            "esta respuesta."
        ),
    )
    created_at: datetime = Field(..., description="Fecha y hora de creacion de la semilla.")
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class TotpSeedInfo(BaseModel):
    """
    Informacion publica de una semilla TOTP, pensada para listados.

    Nunca incluye la semilla (ni en claro ni cifrada): una vez creada, esa informacion deja de
    poder consultarse por completo a traves de la API, igual que el secreto de una API key.
    """

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "id": 7,
                "description": "Google Authenticator - movil personal",
                "algorithm": "SHA1",
                "digits": 6,
                "period_seconds": 30,
                "created_at": "2026-08-11T10:15:00",
                "last_used_at": "2026-08-11T10:20:00",
                "revoked": False,
                "revoked_at": None,
            }
        },
    )

    id: int = Field(..., description="Identificador interno de la semilla.")
    description: str = Field(..., description="Descripcion asociada a la semilla.")
    algorithm: str = Field(..., description="Algoritmo HMAC de la semilla: SHA1, SHA256 o SHA512.")
    digits: int = Field(..., description="Numero de digitos del codigo TOTP.")
    period_seconds: int = Field(..., description="Duracion, en segundos, de cada paso de tiempo.")
    created_at: datetime = Field(..., description="Fecha y hora de creacion de la semilla.")
    last_used_at: datetime | None = Field(
        default=None,
        description="Fecha y hora del ultimo codigo aceptado para esta semilla, si se ha usado.",
    )
    revoked: bool = Field(..., description="Indica si la semilla ha sido revocada manualmente.")
    revoked_at: datetime | None = Field(
        default=None, description="Fecha y hora de revocacion, si aplica."
    )


class DeleteTotpSeedResponse(BaseModel):
    """Resultado de revocar (eliminar logicamente) una semilla TOTP."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": 7,
                "revoked": True,
                "message": "La semilla TOTP se ha revocado correctamente.",
            }
        }
    )

    id: int = Field(..., description="Identificador interno de la semilla revocada.")
    revoked: bool = Field(
        ..., description="Indica si la operacion de revocacion se ha completado con exito."
    )
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class PermanentlyDeleteTotpSeedResponse(BaseModel):
    """
    Resultado de eliminar DEFINITIVAMENTE (no revocar) una semilla TOTP.

    A diferencia de :class:`DeleteTotpSeedResponse` (revocacion logica: la fila se conserva en
    el historico con ``revoked=true``), esta operacion borra la fila por completo de
    ``totp_seeds``; a partir de este momento ``GET /totp/seeds`` ya no la incluye en absoluto y
    no existe ningun mecanismo para recuperarla.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": 7,
                "deleted": True,
                "message": "La semilla TOTP se ha eliminado definitivamente.",
            }
        }
    )

    id: int = Field(..., description="Identificador interno de la semilla eliminada.")
    deleted: bool = Field(
        ..., description="Indica si la operacion de borrado definitivo se ha completado con exito."
    )
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class EmailTotpSeedRequest(BaseModel):
    """
    Datos necesarios para enviar por correo los datos de una semilla TOTP ya existente
    (``POST /totp/seeds/{seed_id}/email``).

    Como el secreto en claro de la semilla no se conserva en el servidor tras su creacion (ver
    ``CreateTotpSeedResponse``), debe reenviarse aqui el mismo ``otpauth_uri`` que se recibio en
    aquella respuesta. Este valor se usa UNICAMENTE para comprobar que quien pide el envio
    conoce realmente el secreto de esa semilla (comparandolo contra el almacenado, cifrado, en
    el servidor): nunca se reenvia tal cual por correo, que se reconstruye siempre a partir de
    los datos canonicos ya almacenados.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "otpauth_uri": (
                    "otpauth://totp/API%20LDAP:jperez?secret=JBSWY3DPEHPK3PXP&issuer=API%20LDAP"
                    "&algorithm=SHA1&digits=6&period=30"
                )
            }
        }
    )

    otpauth_uri: str = Field(
        ...,
        min_length=1,
        description=(
            "El mismo 'otpauth_uri' devuelto por 'POST /totp/seeds' al crear esta semilla; se "
            "usa unicamente para comprobar que corresponde a ella, nunca se reenvia tal cual "
            "por correo."
        ),
    )


class EmailTotpSeedResponse(BaseModel):
    """Resultado de enviar por correo los datos de una semilla TOTP."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "message": (
                    "Se ha enviado un correo a tu direccion registrada con los datos de esta "
                    "semilla."
                )
            }
        }
    )

    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class VerifyTotpRequest(BaseModel):
    """Codigo TOTP a verificar contra todas las semillas activas del usuario autenticado."""

    model_config = ConfigDict(json_schema_extra={"example": {"token": "123456"}})

    token: str = Field(
        ...,
        min_length=6,
        max_length=8,
        # [0-9] y no \d: \d admite tambien digitos Unicode (arabigos, devanagari...), que
        # superarian esta validacion y despues provocarian un error 500 al compararlos.
        pattern=r"^[0-9]+$",
        description="Codigo TOTP introducido por el usuario, unicamente digitos (0-9).",
        examples=["123456"],
    )


class VerifyTotpResponse(BaseModel):
    """
    Resultado de verificar un codigo TOTP contra todas las semillas activas del usuario
    autenticado.

    ``valid`` indica si el codigo ha coincidido con ALGUNA semilla activa; en ese caso,
    ``seed_id`` y ``description`` identifican cual, para que el cliente pueda informar al
    usuario (por ejemplo, "codigo verificado correctamente mediante 'Google Authenticator -
    movil personal'"). Si ninguna semilla acepta el codigo, ambos campos son ``null``.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "valid": True,
                "seed_id": 7,
                "description": "Google Authenticator - movil personal",
                "message": "El codigo TOTP es valido.",
            }
        }
    )

    valid: bool = Field(..., description="Si el codigo recibido es valido para alguna semilla.")
    seed_id: int | None = Field(
        default=None,
        description="Identificador de la semilla que ha aceptado el codigo, si 'valid' es true.",
    )
    description: str | None = Field(
        default=None,
        description="Descripcion de la semilla que ha aceptado el codigo, si 'valid' es true.",
    )
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")
