"""
Esquemas Pydantic (v2) del flujo de restablecimiento de contrasena por email: peticiones y
respuestas de los endpoints definidos en ``app.routers.password_reset``.

Igual que en ``app.schemas.auth``/``app.schemas.profile``, todos los modelos se documentan con
ejemplos (``json_schema_extra``) en español para que la interfaz interactiva de Swagger/ReDoc
resulte clara. A diferencia de esos otros esquemas, estos dos endpoints son PUBLICOS (no
requieren autenticacion previa): el propio token de un solo uso hace de credencial en
``PasswordResetConfirmRequest``.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class PasswordResetRequestRequest(BaseModel):
    """Datos necesarios para solicitar un restablecimiento de contrasena por email."""

    model_config = ConfigDict(
        json_schema_extra={"example": {"email": "jperez@midominio.local"}}
    )

    email: EmailStr = Field(
        ...,
        description=(
            "Direccion de correo a buscar en LDAP (atributo configurado en "
            "'security.password_reset.email_attribute', tipicamente 'mail')."
        ),
    )


class PasswordResetRequestResponse(BaseModel):
    """
    Resultado de solicitar un restablecimiento de contrasena.

    Este mismo mensaje (y el mismo codigo 202) se devuelve exista o no el email en LDAP, y
    tambien si se ha superado el limite de solicitudes: es la proteccion contra enumeracion de
    usuarios, nunca debe haber una respuesta distinguible entre esos casos (ver docs/SECURITY.md).
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "message": (
                    "Si el correo indicado existe en nuestro directorio, recibiras en breve un "
                    "enlace para restablecer tu contrasena."
                )
            }
        }
    )

    message: str = Field(..., description="Mensaje generico, identico exista o no el email.")


class PasswordResetConfirmRequest(BaseModel):
    """
    Datos necesarios para confirmar un restablecimiento de contrasena con el token recibido por
    email.

    ``new_password`` exige una longitud minima de 8 caracteres a nivel de esquema, igual que en
    ``app.schemas.profile.ChangePasswordRequest`` (ver su docstring): es solo una barrera minima
    defendible en el propio servicio, la politica real de contrasenas la aplica siempre LDAP.

    A DIFERENCIA de ``app.schemas.profile.ChangePasswordRequest`` (donde la discrepancia entre
    ``new_password`` y su confirmacion se valida con un ``model_validator`` de Pydantic, y por
    tanto responde 422), aqui esa comprobacion se hace deliberadamente en el ROUTER
    (``app.routers.password_reset``), no en este esquema: el contrato de este endpoint concreto
    exige que una confirmacion que no coincide responda 400, no 422 (para mantener un unico
    codigo -400- en todos los casos de "la peticion no se puede completar", junto con token
    invalido/caducado/usado y rechazo de politica de contrasenas de LDAP), a diferencia de
    ``POST /api/v1/auth/password``, que sigue la convencion general de 422 para errores de
    esquema. Ver docs/API.md para la tabla completa de codigos de este endpoint.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "token": "Rt5w9F2q...(token recibido por email)",
                "new_password": "NuevaClaveSegura123",
                "new_password_confirmation": "NuevaClaveSegura123",
            }
        }
    )

    token: str = Field(
        ..., description="Token de un solo uso recibido en el enlace del correo."
    )
    new_password: str = Field(
        ...,
        min_length=8,
        description=(
            "Nueva contrasena deseada. La longitud minima aqui (8 caracteres) es solo una "
            "validacion defendible a nivel de esquema; la politica real de contrasenas la "
            "aplica el propio directorio LDAP, que puede rechazarla igualmente aunque supere "
            "esta validacion."
        ),
    )
    new_password_confirmation: str = Field(
        ...,
        description=(
            "Repeticion de 'new_password'; debe coincidir exactamente con ella. Si no "
            "coincide, la peticion se rechaza con 400 (comprobado en el router, no aqui; ver "
            "el docstring de esta clase)."
        ),
    )


class PasswordResetConfirmResponse(BaseModel):
    """Resultado de confirmar un restablecimiento de contrasena."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "message": (
                    "Tu contrasena se ha restablecido correctamente. Ya puedes iniciar sesion "
                    "con ella."
                ),
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario cuya contrasena se ha restablecido.")
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")
