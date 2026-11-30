"""
Esquemas Pydantic (v2) del dominio de autoservicio de perfil: peticiones y respuestas de los
endpoints definidos en ``app.routers.profile`` (modificar atributos propios en LDAP y cambiar la
propia contrasena LDAP).

Al igual que en ``app.schemas.auth``, todos los modelos se documentan con ejemplos
(``json_schema_extra``) en español para que la interfaz interactiva de Swagger/ReDoc resulte
clara para quien integre la API.

Decision de diseño clave, compartida por ``UpdateProfileRequest`` y ``ChangePasswordRequest``:
ambas exigen ``current_password`` en el cuerpo de la peticion, independientemente de que la
peticion HTTP ya llegue autenticada (cookie de sesion, bearer o API key). Esa contrasena la usa
``LdapService`` para abrir una conexion LDAP nueva haciendo bind como el propio usuario, de forma
que son las ACL de autoservicio del directorio las que en ultima instancia autorizan o rechazan
el cambio (ver docs/SECURITY.md y docs/LDAP.md).
"""

from __future__ import annotations

from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class UpdateProfileRequest(BaseModel):
    """
    Datos necesarios para modificar atributos propios del usuario autenticado en el directorio
    LDAP.

    ``attributes`` acepta nombres de atributo LDAP en crudo (tal cual se llaman en el directorio,
    por ejemplo ``"mail"``, ``"telephoneNumber"``, ``"cn"``, ``"description"``); el router valida
    ademas que cada clave este incluida en la lista blanca configurada en
    ``ldap.self_service_editable_attributes`` y que no forme parte del conjunto de atributos
    siempre prohibidos (``userPassword``, ``memberOf``, ``uid``, ``objectClass``, ``dn``).
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "current_password": "MiContrasenaActual123",
                "attributes": {
                    "mail": "jperez@midominio.local",
                    "telephoneNumber": "+34600000000",
                },
            }
        }
    )

    current_password: str = Field(
        ...,
        description=(
            "Contrasena LDAP actual del usuario autenticado. Se usa para abrir una conexion "
            "LDAP nueva haciendo bind como el propio usuario antes de modificar nada, "
            "independientemente de si la peticion HTTP llego autenticada por sesion o por "
            "API key."
        ),
    )
    attributes: dict[str, str] = Field(
        ...,
        description=(
            "Atributos LDAP a modificar: las claves son nombres de atributo LDAP en crudo (por "
            "ejemplo 'mail', 'telephoneNumber', 'cn', 'description') y los valores son el nuevo "
            "valor deseado para cada uno. Debe contener al menos una entrada; solo se aceptan "
            "claves incluidas en la configuracion del servidor "
            "('ldap.self_service_editable_attributes')."
        ),
        examples=[{"mail": "jperez@midominio.local"}],
    )

    @field_validator("attributes")
    @classmethod
    def _validar_attributes_no_vacio(cls, value: dict[str, str]) -> dict[str, str]:
        """Exige que se indique al menos un atributo a modificar."""
        if not value:
            raise ValueError(
                "Debe indicarse al menos un atributo en 'attributes' para poder actualizar el "
                "perfil."
            )
        return value


class UpdateProfileResponse(BaseModel):
    """Resultado de modificar atributos propios del usuario autenticado en el directorio LDAP."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "updated_attributes": {"mail": "jperez@midominio.local"},
                "message": "Los atributos indicados se han actualizado correctamente.",
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario cuyos atributos se han modificado.")
    updated_attributes: dict[str, str] = Field(
        ..., description="Atributos LDAP que se han modificado, con su nuevo valor."
    )
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class UserAttributesResponse(BaseModel):
    """
    Atributos LDAP actuales del usuario autenticado.

    ``attributes`` incluye el valor ACTUAL de todos los atributos configurados en
    ``ldap.self_service_editable_attributes`` (los mismos que acepta ``PATCH /api/v1/auth/me``),
    MAS tres grupos de atributos de SOLO LECTURA (no forman parte de la lista de editables, y
    ``PATCH /me`` los rechaza si se intentan modificar):

    - El atributo de nombre de usuario y el de nombre para mostrar (tipicamente ``uid`` y
      ``cn``): ``uid`` es la identidad del usuario y nunca debe cambiarse por autoservicio; ``cn``
      se excluye por defecto en este proyecto porque puede formar parte del RDN del usuario en
      algunos esquemas (ver docs/LDAP.md).
    - ``modifyTimestamp``: atributo OPERACIONAL mantenido automaticamente por el propio servidor
      LDAP (fecha/hora de la ultima modificacion de la entrada), devuelto ya formateado como
      ``"dd/mm/aa hh:mm:ss"`` (ver ``app.services.ldap_service._format_ldap_timestamp``) en lugar
      del formato "generalized time" en crudo que usa LDAP internamente.

    Las claves de este diccionario son siempre nombres de atributo LDAP en crudo, igual que en
    ``UpdateProfileRequest.attributes``, de forma que la respuesta de este endpoint pueda usarse
    directamente como punto de partida para construir una peticion a ``PATCH /me`` (quitando las
    claves de solo lectura, que ese endpoint rechazaria de todos modos).
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "attributes": {
                    "uid": "jperez",
                    "cn": "Juan Perez Garcia",
                    "displayName": "Juan Perez",
                    "mail": "jperez@midominio.local",
                    "telephoneNumber": "+34600000000",
                    "mobile": None,
                    "description": None,
                    "st": "Barcelona",
                    "o": "Mi Empresa",
                    "l": "Barcelona",
                    "modifyTimestamp": "05/08/26 16:30:12",
                },
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario autenticado consultado.")
    attributes: dict[str, str | None] = Field(
        ...,
        description=(
            "Valores actuales de los atributos LDAP del usuario: el de nombre de usuario y el "
            "de nombre para mostrar (por ejemplo 'uid' y 'cn'), 'modifyTimestamp' (formateado "
            "como 'dd/mm/aa hh:mm:ss'), y todos los configurados en "
            "'ldap.self_service_editable_attributes' (los editables via PATCH /me). Todas estas "
            "claves salvo las editables son de solo lectura. Un valor 'null' indica que el "
            "usuario no tiene ese atributo en el directorio."
        ),
    )


class UpdatePhotoResponse(BaseModel):
    """
    Resultado de subir/reemplazar la foto de perfil del usuario autenticado (atributo LDAP
    binario ``jpegPhoto``, ver ``POST /api/v1/auth/me/photo``).

    A diferencia de ``UpdateProfileResponse`` (que devuelve los atributos de texto modificados),
    no tendria sentido devolver aqui el contenido de la foto: ya la tiene el cliente, que es
    quien la ha subido. Se devuelve en su lugar ``size_bytes``, util para que el cliente
    confirme sin ambiguedad que el fichero recibido por el servidor coincide con el que envio.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "size_bytes": 45213,
                "message": "La foto de perfil se ha actualizado correctamente.",
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario cuya foto se ha modificado.")
    size_bytes: int = Field(..., description="Tamano, en bytes, de la foto ya almacenada en LDAP.")
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")


class ChangePasswordRequest(BaseModel):
    """
    Datos necesarios para cambiar la propia contrasena LDAP del usuario autenticado.

    ``new_password`` exige una longitud minima de 8 caracteres a nivel de esquema, como barrera
    minima defendible en el propio servicio; la politica real de contrasenas (complejidad,
    historico, caducidad, etc.) la aplica siempre el propio directorio LDAP, no este esquema
    (ver ``security.password_policy.min_length`` en ``app.config`` para el valor analogo
    documentado del lado de configuracion). ``new_password_confirmation`` debe coincidir
    exactamente con ``new_password``; si no coincide, se rechaza la peticion con 422 antes de
    llegar siquiera a contactar con LDAP.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "current_password": "MiContrasenaActual123",
                "new_password": "MiContrasenaNueva456",
                "new_password_confirmation": "MiContrasenaNueva456",
            }
        }
    )

    current_password: str = Field(
        ...,
        description=(
            "Contrasena LDAP actual del usuario autenticado. Se usa para abrir una conexion "
            "LDAP nueva haciendo bind como el propio usuario, independientemente de si la "
            "peticion HTTP llego autenticada por sesion o por API key."
        ),
    )
    new_password: str = Field(
        ...,
        min_length=8,
        description=(
            "Nueva contrasena deseada. La longitud minima aqui (8 caracteres) es solo una "
            "validacion defendible a nivel de esquema; la politica real de contrasenas "
            "(complejidad, historico, caducidad, etc.) la aplica el propio directorio LDAP, que "
            "puede rechazarla igualmente aunque supere esta validacion."
        ),
    )
    new_password_confirmation: str = Field(
        ...,
        description="Repeticion de 'new_password'; debe coincidir exactamente con ella.",
    )

    @model_validator(mode="after")
    def _validar_confirmacion_coincide(self) -> Self:
        """
        Comprueba que ``new_password`` y ``new_password_confirmation`` coinciden exactamente.

        Se implementa como un ``model_validator`` (en lugar de un ``field_validator`` sobre
        ``new_password_confirmation``) porque necesita acceder al valor de OTRO campo del mismo
        modelo (``new_password``) para poder compararlos.
        """
        if self.new_password != self.new_password_confirmation:
            raise ValueError(
                "La confirmacion de la nueva contrasena ('new_password_confirmation') no "
                "coincide con 'new_password'."
            )
        return self


class ChangePasswordResponse(BaseModel):
    """Resultado de cambiar la propia contrasena LDAP del usuario autenticado."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "username": "jperez",
                "message": (
                    "La contrasena se ha cambiado correctamente. Se han cerrado todas las "
                    "sesiones activas; debera volver a iniciar sesion con la nueva contrasena."
                ),
            }
        }
    )

    username: str = Field(..., description="Nombre de usuario cuya contrasena se ha cambiado.")
    message: str = Field(..., description="Mensaje descriptivo del resultado de la operacion.")
