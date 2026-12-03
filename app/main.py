"""
Punto de entrada de la aplicacion FastAPI.

Carga la configuracion desde ``config/config.yaml`` (via ``app.config.get_settings``) y
configura el logging (``app.core.logging_config.setup_logging``) ya al importarse este modulo
-- antes de construir la instancia de ``FastAPI`` -- para que quede activo desde el primer
momento (incluidos los mensajes de arranque de ``uvicorn``, ver el comentario junto a esa
llamada). Despues monta los middlewares transversales (CORS, filtrado de IPs y el contexto de
IP/access log de ``RequestContextMiddleware``), registra el router de autenticacion, el router
de autoservicio de perfil, el router de restablecimiento de contrasena por email y el router de
semillas TOTP, y expone un endpoint de comprobacion de salud sin autenticacion.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.core.exceptions import http_exception_handler
from app.core.logging_config import setup_logging
from app.db.session import ensure_schema_up_to_date
from app.middleware.ip_filter import IPFilterMiddleware
from app.middleware.request_context import RequestContextMiddleware
from app.routers.auth import router as auth_router
from app.routers.password_reset import router as password_reset_router
from app.routers.profile import router as profile_router
from app.routers.totp import router as totp_router
from app.routers.webauthn import router as webauthn_router

settings = get_settings()

# Se configura el logging aqui, al importarse el modulo, en lugar de dentro del evento
# "startup" de FastAPI (donde estaba antes): ese evento se dispara DESPUES de que
# "uvicorn.Server" ya haya registrado sus primeros mensajes de arranque ("Started server
# process", "Waiting for application startup") con SU formato original, en lugar del de esta
# aplicacion (ver app.core.logging_config, que tambien redirige los loggers propios de
# uvicorn hacia el mismo formato). Configurando el logging ya en este punto -- durante la
# importacion del modulo, que "uvicorn" hace ANTES de arrancar el servidor -- esos mensajes
# tambien quedan cubiertos.
setup_logging(settings)

logger = logging.getLogger(__name__)


def on_startup() -> None:
    """
    Tareas de arranque de la aplicacion.

    Comprueba (con cualquier motor: sqlite, mariadb o postgresql) que la base de datos
    configurada tiene todas las tablas e indices declarados en ``app.db.models``, y crea
    automaticamente los que falten (ver ``app.db.session.ensure_schema_up_to_date`` para el
    detalle completo, incluida la interaccion con el modelo de permisos de MariaDB/PostgreSQL,
    que por defecto concede al usuario de aplicacion los privilegios ``CREATE``/``INDEX``
    necesarios para esto, nunca ``ALTER``/``DROP``). Esto evita que una actualizacion de la
    imagen Docker que incorpore una tabla nueva exija recordar aplicar a mano el script SQL
    correspondiente. Si el esquema esta
    desactualizado y no puede completarse automaticamente, la aplicacion NO llega a arrancar:
    ``ensure_schema_up_to_date`` lanza ``RuntimeError`` con un mensaje claro sobre que falta y
    como solucionarlo. El logging (``setup_logging``) ya se configura antes, al importarse este
    modulo -- ver el comentario junto a esa llamada, mas arriba.
    """
    ensure_schema_up_to_date()
    _avisar_si_no_se_validan_certificados()

    logger.info("Aplicacion iniciada correctamente (motor de base de datos: %s).", settings.database.engine)


def _avisar_si_no_se_validan_certificados() -> None:
    """
    Registra un aviso por cada conexion saliente cifrada (LDAP, SMTP) cuyo certificado no se
    valida (``verify_certificate: false``, el valor por defecto): esa conexion es vulnerable a
    que alguien en la red se haga pasar por el servidor y capture las credenciales.
    """
    ldap_cfg = settings.ldap
    if (ldap_cfg.use_ssl or ldap_cfg.use_tls) and not ldap_cfg.verify_certificate:
        logger.warning(
            "ldap.verify_certificate=false: no se valida el certificado del servidor LDAP. La "
            "conexion va cifrada, pero quien se interponga en la red podria capturar las "
            "contrasenas. Se recomienda activarlo (ver docs/LDAP.md)."
        )
    smtp_cfg = settings.smtp
    if smtp_cfg.host and smtp_cfg.use_tls and not smtp_cfg.verify_certificate:
        logger.warning(
            "smtp.verify_certificate=false: no se valida el certificado del servidor SMTP. Se "
            "recomienda activarlo (ver docs/CONFIGURATION.md)."
        )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """
    Ciclo de vida de la aplicacion: ejecuta :func:`on_startup` al arrancar. Sustituye al
    antiguo ``@app.on_event("startup")``, obsoleto en FastAPI/Starlette.
    """
    on_startup()
    # FIDO Metadata Service (llaves de seguridad), si esta activado: carga la copia local y
    # refresca en segundo plano. Nunca impide arrancar.
    from app.services.webauthn_mds import set_mds_store, start_mds

    try:
        start_mds(settings.security.webauthn)
    except Exception:  # noqa: BLE001 - p. ej. fichero de raiz ilegible: se registra y se sigue
        logger.exception("MDS3: no se ha podido iniciar el servicio de metadatos FIDO.")
    yield
    set_mds_store(None)


app = FastAPI(
    title="API de Autenticacion LDAP",
    description=(
        "Servicio API que autentica usuarios contra un directorio LDAP (o "
        "compatible), gestiona API keys de larga duracion como sustituto de las "
        "credenciales y gestiona sesiones de usuario respaldadas por base de datos."
    ),
    version="1.10.0",
    docs_url=settings.api.swagger.docs_url if settings.api.swagger.enabled else None,
    redoc_url=settings.api.swagger.redoc_url if settings.api.swagger.enabled else None,
    openapi_url=settings.api.swagger.openapi_url if settings.api.swagger.enabled else None,
    # Hace que el valor pegado en el boton "Authorize" de Swagger UI persista entre
    # recargas de /docs (util durante una sesion de pruebas manual), guardandolo en
    # el almacenamiento local del navegador en lugar de perderse en cada F5.
    swagger_ui_parameters={"persistAuthorization": True},
    lifespan=lifespan,
)

# Homogeneiza el formato de las respuestas de error de cualquier HTTPException
# (incluidas las excepciones personalizadas de app.core.exceptions) al esquema
# {"detail": "..."} usado por app.schemas.common.ErrorResponse.
app.add_exception_handler(HTTPException, http_exception_handler)

if settings.api.cors.enabled:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.api.cors.allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Para que un frontend en otro origen pueda leer cuanto esperar tras un 429.
        expose_headers=["Retry-After"],
    )

# Filtrado de IPs de origen (api.allowed_ips); se anade despues de CORS para
# que sea, en tiempo de ejecucion, el middleware mas externo (se evalua antes
# incluso de la logica de CORS, rechazando cuanto antes las peticiones de
# origenes no permitidos).
app.add_middleware(IPFilterMiddleware)

# Fija el contexto de IP de origen usado por la columna "ip" del log de texto (ver
# app.core.client_ip y app.core.logging_config). Se anade EL ULTIMO para que sea el middleware
# mas externo de todos (incluido IPFilterMiddleware): asi el contexto queda disponible durante
# la mayor parte posible del ciclo de vida de la peticion.
app.add_middleware(RequestContextMiddleware)

app.include_router(auth_router)
app.include_router(profile_router)
app.include_router(password_reset_router)
app.include_router(totp_router)
app.include_router(webauthn_router)


@app.get(
    "/api/v1/health",
    tags=["Salud"],
    summary="Comprobacion de salud del servicio",
    description="Endpoint publico, sin autenticacion, para comprobar que el servicio esta operativo.",
)
def health() -> dict[str, str]:
    """Devuelve un estado basico de salud del servicio, sin requerir autenticacion."""
    return {"status": "ok"}
