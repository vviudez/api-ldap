"""
Esquemas Pydantic (v2) comunes, reutilizados por distintos endpoints de la API.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class ErrorResponse(BaseModel):
    """
    Cuerpo de respuesta estandar para los errores devueltos por la API.

    Todas las excepciones HTTP de la aplicacion (ver ``app.core.exceptions``)
    devuelven un cuerpo JSON con esta misma forma, de manera que el cliente
    pueda tratar los errores de forma homogenea independientemente del
    endpoint o del codigo de estado HTTP concreto.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"detail": "No se ha proporcionado autenticacion valida."}
        }
    )

    detail: str = Field(..., description="Descripcion legible del error, en español.")
