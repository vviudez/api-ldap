"""
Servicio de gestion de sesiones de usuario respaldadas por cookie.

Al iniciar sesion (LDAP o API key) la aplicacion no delega la gestion de
estado en un mecanismo de sesion firmado del lado del cliente (como una JWT
autocontenida), sino que emite un token de sesion opaco de alta entropia y
guarda su estado (usuario, caducidad, actividad, IP, etc.) en la tabla
``user_sessions``. Esto permite, entre otras cosas, invalidar sesiones de
forma inmediata y centralizada (por ejemplo, al hacer logoff o al detectar
actividad sospechosa), algo que un token autocontenido sin estado en
servidor no permite sin listas de revocacion adicionales.

Igual que con las API keys (ver ``app.services.apikey_service``), en base de
datos nunca se guarda el token de sesion en claro: se guarda unicamente su
HMAC-SHA256 (``token_hash``), calculado con el mismo "pepper"
(``security.secret_key``) que protege las API keys. Asi, una fuga de la
tabla ``user_sessions`` no permite a un atacante secuestrar sesiones activas
sin conocer tambien el "pepper" de la aplicacion.

``SessionService`` no obtiene la configuracion ni la sesion de base de datos
por si mismo: ambas se le inyectan por constructor, tipicamente desde la
capa de routers a traves de las dependencias de FastAPI.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import NamedTuple

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.core.time import utcnow
from app.db.models import (
    ApiKey,
    ApiKeySession,
    UserSession,
    WebauthnCredential,
    WebauthnSession,
)
from app.services.security import generate_session_token, hash_secret

logger = logging.getLogger(__name__)


class SesionValidada(NamedTuple):
    """Resultado de :meth:`SessionService.validate_session_with_origin`."""

    record: UserSession
    # ApiKey.id si la sesion se abrio con una API key; None si no.
    api_key_id: int | None
    # WebauthnCredential.id si la sesion se abrio con una llave sin contrasena; None si no.
    webauthn_credential_id: int | None = None


class SessionService:
    """
    Encapsula la logica de negocio de creacion, validacion e invalidacion de
    sesiones de usuario, respaldadas por la tabla ``user_sessions``.
    """

    def __init__(self, db: Session, config: AppConfig) -> None:
        """
        Args:
            db: Sesion de SQLAlchemy activa (inyectada por quien instancia
                el servicio, normalmente via ``Depends(get_db)`` en un router).
            config: Configuracion de la aplicacion ya cargada y validada
                (inyectada, normalmente via ``Depends(get_settings)``).
        """
        self.db = db
        self.config = config

    def create_session(
        self,
        username: str,
        ip_address: str | None,
        user_agent: str | None,
        api_key_id: int | None = None,
        webauthn_credential_id: int | None = None,
    ) -> tuple[UserSession, str]:
        """
        Crea y persiste una nueva sesion para ``username``.

        Genera un token de sesion aleatorio de alta entropia con
        :func:`generate_session_token` (usado como cookie por el cliente) y
        guarda unicamente su HMAC-SHA256 (``token_hash``) en base de datos,
        calculado con :func:`hash_secret` usando como "pepper" el
        ``secret_key`` de la configuracion. La caducidad de la sesion se fija
        en el momento de la creacion como ``ahora + api.session.timeout_minutes``
        y NO se renueva automaticamente en cada peticion: ``last_activity_at``
        se actualiza en cada validacion (ver :meth:`validate_session`) con
        fines de auditoria/monitorizacion, pero es ``expires_at`` quien
        determina de forma fija cuando la sesion deja de ser valida.

        ``ip_address`` y ``user_agent`` se guardan como metadatos
        informativos (utiles para que el usuario pueda revisar desde donde
        tiene sesiones abiertas, o para investigar incidentes de seguridad),
        pero no se usan para invalidar la sesion si cambian a mitad de uso.

        Args:
            username: Nombre de usuario LDAP propietario de la sesion.
            ip_address: Direccion IP del cliente en el momento del login, o
                ``None`` si no se pudo determinar.
            user_agent: Cabecera ``User-Agent`` del cliente en el momento
                del login, o ``None`` si no se envio.
            api_key_id: ``ApiKey.id`` de la API key usada en el login, si la sesion se crea con
                una API key en lugar de con contrasena. La sesion queda enlazada a esa clave
                (tabla ``api_key_sessions``, ver :class:`app.db.models.ApiKeySession`): no podra
                generar API keys y dejara de valer en cuanto la clave se revoque o caduque.
            webauthn_credential_id: ``WebauthnCredential.id`` de la llave de seguridad usada en
                un acceso sin contrasena. La sesion queda enlazada a ella (tabla
                ``webauthn_sessions``): para generar API keys tendra que enviar la contrasena, y
                dejara de valer en cuanto la llave se revoque o se elimine.

        Returns:
            Tupla ``(registro_orm, token_en_claro)``. El token en claro es
            la UNICA vez que esta disponible: debe entregarse al cliente
            inmediatamente (tipicamente dentro de una cookie) y no puede
            recuperarse mas adelante a partir de lo almacenado en base de
            datos.
        """
        token = generate_session_token()
        token_hash = hash_secret(token, pepper=self.config.security.secret_key)

        now = utcnow()
        expires_at = now + timedelta(minutes=self.config.api.session.timeout_minutes)

        record = UserSession(
            token_hash=token_hash,
            username=username,
            created_at=now,
            expires_at=expires_at,
            last_activity_at=now,
            ip_address=ip_address,
            user_agent=user_agent,
            active=True,
        )

        self.db.add(record)
        if api_key_id is not None or webauthn_credential_id is not None:
            # flush() asigna record.id sin cerrar la transaccion: la sesion y su enlace con la API
            # key se confirman juntos, de modo que nunca puede quedar una sesion creada con API
            # key sin marcar como tal (que se trataria como una sesion de contrasena).
            self.db.flush()
            if api_key_id is not None:
                self.db.add(ApiKeySession(session_id=record.id, api_key_id=api_key_id))
            if webauthn_credential_id is not None:
                self.db.add(
                    WebauthnSession(session_id=record.id, credential_id=webauthn_credential_id)
                )
        self.db.commit()
        self.db.refresh(record)

        return record, token

    def get_origin_api_key_id(self, session_id: int) -> int | None:
        """
        Devuelve el ``ApiKey.id`` de la API key con la que se creo la sesion, o ``None`` si la
        sesion se creo con usuario y contrasena.
        """
        link = self.db.get(ApiKeySession, session_id)
        return link.api_key_id if link is not None else None

    def get_origin_webauthn_credential_id(self, session_id: int) -> int | None:
        """
        Devuelve el ``WebauthnCredential.id`` de la llave con la que se abrio la sesion sin
        contrasena, o ``None`` si se abrio de otra forma.
        """
        link = self.db.get(WebauthnSession, session_id)
        return link.credential_id if link is not None else None

    def validate_session(self, token: str) -> UserSession | None:
        """
        Igual que :meth:`validate_session_with_origin`, pero devuelve solo el registro de la
        sesion (o ``None``), para los llamadores a los que no les importa como se creo.
        """
        resultado = self.validate_session_with_origin(token)
        return resultado[0] if resultado is not None else None

    def validate_session_with_origin(self, token: str) -> SesionValidada | None:
        """
        Valida un token de sesion recibido en claro (tipicamente desde la
        cookie configurada en ``api.session.cookie_name``) y, si es valido,
        actualiza su marca de ultima actividad.

        El token recibido nunca se compara directamente contra la base de
        datos: primero se recalcula su HMAC-SHA256 con :func:`hash_secret`
        (mismo "pepper" que en la creacion) y es ese hash el que se busca en
        la columna ``token_hash``. De esta forma, aunque el atacante tuviera
        acceso de lectura a la tabla ``user_sessions``, no podria construir
        un token valido a partir del hash almacenado sin conocer tambien el
        "pepper" de la aplicacion.

        Una vez localizado el registro, se comprueba que la sesion siga
        ``active`` (no se haya hecho logoff) y que ``expires_at`` sea
        posterior al instante actual (no haya caducado). Cualquiera de estas
        comprobaciones que falle hace que el metodo devuelva ``None`` sin
        distinguir el motivo exacto (sesion inexistente, inactiva o
        caducada se tratan igual de cara al llamador).

        Si la sesion se creo con una API key (ver :meth:`create_session`), ademas se exige que
        esa clave siga sin revocar y sin caducar.

        Si la sesion es valida, se actualiza ``last_activity_at`` con la
        fecha/hora actual (util para auditoria y para mostrar al usuario
        cuando estuvo activa por ultima vez cada sesion), sin modificar
        ``expires_at``. Esa actualizacion es deliberadamente "best effort":
        ver la nota sobre ``OperationalError`` mas abajo.

        Args:
            token: Token de sesion en claro tal como lo envia el cliente.

        Si se abrio con una llave de seguridad sin contrasena, se exige que esa llave siga
        registrada y sin revocar.

        Returns:
            :class:`SesionValidada` ``(registro, api_key_id, webauthn_credential_id)`` si la
            sesion es valida -- los dos ultimos indican con que se abrio (``None`` ambos:
            contrasena), y se devuelven aqui para no tener que volver a consultarlo --; ``None``
            si la sesion no es valida.
        """
        token_hash = hash_secret(token, pepper=self.config.security.secret_key)

        record = self.db.query(UserSession).filter(UserSession.token_hash == token_hash).first()

        if record is None:
            return None

        if not record.active:
            return None

        if record.expires_at <= utcnow():
            return None

        # Una sesion creada con una API key no puede sobrevivir a su clave: si la clave se ha
        # revocado (por el usuario, o en un restablecimiento de contrasena) o ha caducado, la
        # sesion deja de ser valida aunque no haya alcanzado su propio expires_at.
        api_key_id = self.get_origin_api_key_id(record.id)
        if api_key_id is not None:
            api_key = self.db.get(ApiKey, api_key_id)
            if api_key is None or api_key.revoked or api_key.expires_at <= utcnow():
                return None

        # Igual con una sesion abierta con una llave de seguridad sin contrasena.
        webauthn_credential_id = self.get_origin_webauthn_credential_id(record.id)
        if webauthn_credential_id is not None:
            llave = self.db.get(WebauthnCredential, webauthn_credential_id)
            # Tambien se comprueba el propietario: si la llave se eliminara y su id se
            # reutilizase (SQLite sin AUTOINCREMENT), la sesion no debe revivir.
            if llave is None or llave.revoked or llave.username != record.username:
                return None

        # Se captura el id ANTES del intento de commit (no se lee "record.id" dentro del except,
        # tras un posible rollback: por defecto SQLAlchemy expira los objetos de la sesion al
        # hacer rollback, lo que forzaria una relectura a base de datos justo al construir el
        # propio mensaje de log de un fallo de base de datos -- innecesario y evitable).
        session_id = record.id
        record.last_activity_at = utcnow()
        try:
            self.db.commit()
        except OperationalError as exc:
            # Esta actualizacion es puramente informativa (marca de "ultima actividad" para
            # auditoria/UX) y NUNCA debe impedir que una sesion, por lo demas valida, autorice
            # la peticion en curso. Se ha observado en produccion bajo carga concurrente
            # (multiples peticiones reutilizando el mismo token de sesion practicamente a la
            # vez, tipico de un test de carga) con MariaDB: tanto un cluster Galera
            # (certificacion fallida por escritura concurrente sobre la misma fila, codigo de
            # error 1020 "Record has changed since last read... try restarting transaction")
            # como, en general, un deadlock (1213) o un timeout de bloqueo (1205) bajo alta
            # concurrencia sobre la misma fila. Se descarta la transaccion fallida (rollback) y
            # se continua devolviendo el registro validado (con el "last_activity_at" ANTERIOR a
            # este intento, no el nuevo) en lugar de propagar un 500 al cliente por un problema
            # transitorio de base de datos ajeno a la validez de la sesion: la siguiente peticion
            # de este mismo usuario volvera a intentar la actualizacion.
            self.db.rollback()
            logger.warning(
                "No se ha podido actualizar 'last_activity_at' de la sesion (id=%s) por un "
                "conflicto transitorio de base de datos; se continua sin bloquear la peticion: %s",
                session_id,
                exc,
            )

        return SesionValidada(record, api_key_id, webauthn_credential_id)

    def invalidate_session(self, token: str) -> bool:
        """
        Invalida (logoff) la sesion identificada por ``token``, marcandola
        como ``active = False``.

        Igual que en :meth:`validate_session`, el token en claro se
        recalcula como hash antes de buscarlo, para no tener que comparar ni
        almacenar nunca el valor en claro. Solo se buscan sesiones
        actualmente activas: si el token no corresponde a ninguna sesion
        activa (porque no existe, o porque ya estaba invalidada), el metodo
        es un no-op y devuelve ``False``, evitando escrituras innecesarias
        en base de datos.

        Args:
            token: Token de sesion en claro a invalidar.

        Returns:
            ``True`` si se ha encontrado una sesion activa con ese token y
            se ha invalidado, ``False`` en caso contrario.
        """
        token_hash = hash_secret(token, pepper=self.config.security.secret_key)

        record = (
            self.db.query(UserSession)
            .filter(UserSession.token_hash == token_hash, UserSession.active.is_(True))
            .first()
        )

        if record is None:
            return False

        record.active = False
        self.db.commit()

        return True

    def invalidate_all_user_sessions(self, username: str) -> int:
        """
        Invalida TODAS las sesiones activas de ``username``, marcandolas
        como ``active = False`` en una unica operacion.

        Pensado para escenarios de "cerrar sesion en todos los
        dispositivos" (por ejemplo, tras detectar actividad sospechosa, o
        como parte de un logoff que quiera limpiar cualquier sesion
        residual del usuario y no solo la sesion actual), de forma que
        ninguna cookie de sesion emitida previamente para ``username``
        siga siendo valida a partir de este momento.

        Se realiza como una actualizacion masiva (``UPDATE`` a nivel de
        base de datos, con ``synchronize_session=False``) en lugar de
        cargar cada objeto en memoria y modificarlo uno a uno, por
        eficiencia cuando un usuario tiene muchas sesiones abiertas.

        Args:
            username: Nombre de usuario cuyas sesiones activas se quieren
                invalidar.

        Returns:
            Numero de sesiones que se han invalidado.
        """
        affected = (
            self.db.query(UserSession)
            .filter(UserSession.username == username, UserSession.active.is_(True))
            .update({"active": False}, synchronize_session=False)
        )
        self.db.commit()

        return affected
