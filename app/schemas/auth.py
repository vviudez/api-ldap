"""
Esquemas Pydantic (v2) del dominio de autenticacion: peticiones y respuestas
de los endpoints definidos en ``app.routers.auth``.

Todos los modelos se documentan con ejemplos (``json_schema_extra``) en
español para que la interfaz interactiva de Swagger/ReDoc resulte clara para
quien integre la API. Los modelos de solo lectura que corresponden 1:1 con
columnas de un modelo ORM (por ejemplo ``ApiKeyInfo``) declaran
``model_config = ConfigDict(from_attributes=True)`` para poder construirse
directamente a partir del objeto SQLAlchemy con ``Modelo.model_validate(orm_obj)``.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    """
    Datos necesarios para iniciar sesion.

    Debe proporcionarse exactamente uno de los dos mecanismos de
    autenticacion: ``password`` (credenciales LDAP) o ``api_key`` (una API
    key de larga duracion generada previamente). El campo ``username`` es
    siempre obligatorio: se usa para autenticar contra LDAP en el primer
    caso, y para comprobar que la API key proporcionada pertenece realmente
    a ese usuario en el segundo.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "username": "jperez",
                    "password": "MiContrasenaSegura123",
                },
                {
                    "username": "jperez",
                    "api_key": "apk_9f3a2b1c.k3f9A-9dqP7hZ1v2Q3rS4tU5wX6yZ",
                },
            ]
        }
    )

    # max_length=150: longitud de las columnas "username" de la base de datos. Sin el limite, un
    # nombre mas largo provocaria un error de BD (500) en MariaDB/PostgreSQL al registrar el
    # intento en la auditoria, y el intento quedaria sin registrar.
    username: str = Field(
        ...,
        min_length=1,
        max_length=150,
        description="Nombre de usuario LDAP con el que se desea iniciar sesion.",
        examples=["jperez"],
    )
    password: str | None = Field(
        default=None,
        description=(
            "Contrasena del usuario en el directorio LDAP. Obligatoria si no se "
            "proporciona 'api_key'."
        ),
    )
    api_key: str | None = Field(
        default=None,
        description=(
            "API key de larga duracion generada previamente. Obligatoria si no se "
            "proporciona 'password'."
        ),
    )


class LoginResponse(BaseModel):
    """Datos devueltos tras un inicio de sesion correcto."""

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "username": "jperez",
                "display_name": "Juan Perez Garcia",
                "email": "jperez@midominio.local",
                "session_expires_at": "2026-08-05T18:30:00",
                "access_token": "k3f9A-9dqP7hZ1v2Q3rS4tU5wX6yZ7aB8cD9eF0gH1i",
                "token_type": "bearer",
            }
        },
    )

    username: str = Field(..., description="Nombre de usuario autenticado.")
    display_name: str = Field(
        ..., description="Nombre completo para mostrar (atributo 'cn' de LDAP)."
    )
    email: str | None = Field(
        default=None,
        description="Direccion de correo electronico del usuario, si esta disponible en LDAP.",
    )
    session_expires_at: datetime = Field(
        ..., description="Fecha y hora en la que caducara la sesion recien creada."
    )
    access_token: str = Field(
        ...,
        description=(
            "Token de sesion en claro, identico al que se fija en la cookie de sesion. "
            "Se entrega tambien aqui para poder usarse como cabecera "
            "'Authorization: Bearer <access_token>', pensado para el boton 'Authorize' de "
            "Swagger UI o para clientes API/programaticos que no gestionan cookies."
        ),
    )
    token_type: str = Field(
        default="bearer",
        description="Tipo de token de 'access_token', siempre 'bearer'.",
    )


class GroupsResponse(BaseModel):
    """Grupos LDAP a los que pertenece un usuario."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "groups": ["administradores", "usuarios-finanzas"],
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario consultado.")
    groups: list[str] = Field(
        ..., description="Nombres (CN) de los grupos LDAP a los que pertenece el usuario."
    )


class GenerateApiKeyRequest(BaseModel):
    """Parametros opcionales para la generacion de una nueva API key."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "description": "Script de backups nocturno",
                "expiration_months": 6,
            }
        }
    )

    description: str | None = Field(
        default=None,
        description="Descripcion libre para identificar el proposito de la API key.",
        examples=["Script de backups nocturno"],
    )
    expiration_months: int | None = Field(
        default=None,
        description=(
            "Numero de meses de validez de la clave. Si se omite, se usa el valor por "
            "defecto configurado en el servidor "
            "(security.api_key.default_expiration_months)."
        ),
        examples=[6],
    )
    current_password: str | None = Field(
        default=None,
        description=(
            "Contrasena actual del usuario. Obligatoria si la sesion se abrio con una llave de "
            "seguridad sin contrasena; con una sesion abierta con contrasena se puede omitir."
        ),
    )


class GenerateApiKeyResponse(BaseModel):
    """
    Resultado de generar una nueva API key.

    IMPORTANTE: el campo ``api_key`` contiene el valor completo en claro de
    la clave y UNICAMENTE se muestra en esta respuesta; no existe ningun
    endpoint para recuperarlo mas adelante. El cliente debe guardarlo de
    forma segura de inmediato, ya que a partir de este momento solo se
    conserva su hash en el servidor.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "key_id": "apk_9f3a2b1c",
                "api_key": "apk_9f3a2b1c.k3f9A-9dqP7hZ1v2Q3rS4tU5wX6yZ",
                "expires_at": "2027-02-05T12:00:00",
                "description": "Script de backups nocturno",
            }
        }
    )

    key_id: str = Field(..., description="Identificador publico y corto de la clave.")
    api_key: str = Field(
        ...,
        description="Valor completo de la API key. Solo se muestra una vez, en esta respuesta.",
    )
    expires_at: datetime = Field(..., description="Fecha y hora de caducidad de la clave.")
    description: str | None = Field(
        default=None, description="Descripcion asociada a la clave, si se proporciono."
    )


class ApiKeyInfo(BaseModel):
    """
    Informacion publica de una API key, pensada para listados.

    Nunca incluye el secreto de la clave (que, de hecho, ni siquiera se
    conserva en el servidor una vez creada; solo se guarda su hash).
    """

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "key_id": "apk_9f3a2b1c",
                "description": "Script de backups nocturno",
                "created_at": "2026-08-05T12:00:00",
                "expires_at": "2027-02-05T12:00:00",
                "revoked": False,
                "last_used_at": "2026-08-05T13:45:00",
            }
        },
    )

    key_id: str = Field(..., description="Identificador publico y corto de la clave.")
    description: str | None = Field(
        default=None, description="Descripcion asociada a la clave, si se proporciono."
    )
    created_at: datetime = Field(..., description="Fecha y hora de creacion de la clave.")
    expires_at: datetime = Field(..., description="Fecha y hora de caducidad de la clave.")
    revoked: bool = Field(..., description="Indica si la clave ha sido revocada manualmente.")
    last_used_at: datetime | None = Field(
        default=None,
        description="Fecha y hora del ultimo uso valido de la clave, si se ha usado alguna vez.",
    )


class DeleteApiKeyResponse(BaseModel):
    """Resultado de revocar (eliminar logicamente) una API key."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "key_id": "apk_9f3a2b1c",
                "revoked": True,
                "message": "La API key se ha revocado correctamente.",
            }
        }
    )

    key_id: str = Field(..., description="Identificador publico de la clave revocada.")
    revoked: bool = Field(
        ..., description="Indica si la operacion de revocacion se ha completado con exito."
    )
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class LogoffResponse(BaseModel):
    """Resultado de cerrar sesion."""

    model_config = ConfigDict(
        json_schema_extra={"example": {"message": "Sesion cerrada correctamente."}}
    )

    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")
