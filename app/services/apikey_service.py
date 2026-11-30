"""
Servicio de gestion de API keys de larga duracion.

Las API keys son el sustituto de las credenciales LDAP para clientes que no
pueden (o no deben) mantener una sesion basada en cookie: un script, un
integrador, una tarea programada, etc. El valor completo en claro de la
clave (``full_key``) unicamente existe en memoria durante la peticion de
creacion y se devuelve una unica vez al usuario; a partir de ese instante
resulta imposible recuperarlo, ya que en base de datos solo se guarda un
HMAC-SHA256 del secreto (``key_hash``).

Este diseño (equivalente al de un "hash + pepper" de contrasenas) persigue
que una fuga de la base de datos no permita a un atacante utilizar las API
keys existentes: sin conocer el "pepper" (``security.secret_key``, que vive
unicamente en la configuracion del proceso, nunca en la base de datos) no es
posible recalcular un ``key_hash`` valido a partir de un secreto, ni por
tanto autenticarse suplantando una clave ajena.

``ApiKeyService`` no obtiene la configuracion ni la sesion de base de datos
por si mismo (no llama a ``get_settings()`` ni a ``get_db()``): ambas se le
inyectan por constructor, tipicamente desde la capa de routers a traves de
las dependencias de FastAPI.
"""

from __future__ import annotations

import logging

from dateutil.relativedelta import relativedelta
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.core.time import utcnow
from app.db.models import ApiKey
from app.services.security import build_api_key, hash_secret, parse_api_key, verify_secret

logger = logging.getLogger(__name__)


class ApiKeyService:
    """
    Encapsula la logica de negocio de creacion, validacion, revocacion y
    listado de API keys de larga duracion, respaldadas por la tabla
    ``api_keys``.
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

    def create_api_key(
        self,
        username: str,
        description: str | None = None,
        expiration_months: int | None = None,
    ) -> tuple[ApiKey, str]:
        """
        Genera y persiste una nueva API key para ``username``.

        El flujo es: 1) generar un ``key_id`` publico y un ``secret_part``
        privado con :func:`build_api_key` usando el prefijo configurado en
        ``security.api_key.prefix``; 2) calcular la fecha de caducidad
        sumando ``expiration_months`` (o, si no se indica, el valor por
        defecto ``security.api_key.default_expiration_months``) a la fecha
        actual mediante ``relativedelta`` (para que "3 meses" avance
        correctamente el mes/año, a diferencia de un ``timedelta`` fijo en
        dias); 3) calcular el HMAC-SHA256 del secreto con
        :func:`hash_secret`, usando como "pepper" el ``secret_key`` de la
        configuracion; y 4) persistir el registro ``ApiKey`` con ese hash
        (nunca con el secreto en claro).

        El valor devuelto en la segunda posicion de la tupla (``full_key``)
        es la UNICA vez que el secreto completo esta disponible: el llamador
        (el router) debe entregarselo al usuario inmediatamente y no puede
        recuperarse mas adelante a partir de lo almacenado en base de datos.

        Args:
            username: Nombre de usuario LDAP propietario de la clave.
            description: Descripcion libre y opcional para que el usuario
                identifique el proposito de la clave (por ejemplo, "script
                de backups nocturno").
            expiration_months: Numero de meses de validez de la clave. Si es
                ``None`` se usa ``security.api_key.default_expiration_months``.

        Returns:
            Tupla ``(registro_orm, full_key_en_claro)``.
        """
        prefix = self.config.security.api_key.prefix
        full_key, key_id, secret_part = build_api_key(prefix)

        months = expiration_months if expiration_months is not None else (
            self.config.security.api_key.default_expiration_months
        )

        now = utcnow()
        expires_at = now + relativedelta(months=months)

        key_hash = hash_secret(secret_part, pepper=self.config.security.secret_key)

        record = ApiKey(
            key_id=key_id,
            key_hash=key_hash,
            username=username,
            description=description,
            created_at=now,
            expires_at=expires_at,
            revoked=False,
        )

        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)

        return record, full_key

    def revoke_api_key(self, key_id: str, username: str) -> bool:
        """
        Revoca (invalida) la API key identificada por ``key_id``, siempre y
        cuando pertenezca a ``username``.

        Se filtra explicitamente por ``username`` ADEMAS de por ``key_id``
        (en lugar de buscar solo por ``key_id``) para evitar un fallo de
        control de acceso de tipo IDOR (Insecure Direct Object Reference):
        sin esta comprobacion, cualquier usuario autenticado que conociera
        (o adivinara) el ``key_id`` de otro usuario podria revocarle su
        clave. Al exigir la coincidencia de ``username``, si la clave existe
        pero pertenece a otro usuario, la consulta no devuelve resultados y
        el metodo se comporta igual que si la clave no existiera.

        Args:
            key_id: Identificador publico de la API key a revocar.
            username: Nombre de usuario autenticado que solicita la
                revocacion; debe coincidir con el propietario de la clave.

        Returns:
            ``True`` si se ha encontrado y revocado la clave, ``False`` si
            no existe una clave con ese ``key_id`` para ese ``username``.
        """
        record = (
            self.db.query(ApiKey)
            .filter(ApiKey.key_id == key_id, ApiKey.username == username)
            .first()
        )

        if record is None:
            return False

        record.revoked = True
        record.revoked_at = utcnow()
        self.db.commit()

        return True

    def revoke_all_user_api_keys(self, username: str) -> int:
        """
        Revoca TODAS las API keys todavia no revocadas de ``username`` en una sola operacion.

        Pensado para el restablecimiento de contrasena (``POST /password-reset/confirm``): es el
        flujo de recuperacion de una cuenta posiblemente comprometida, y una API key creada por
        quien tuviera la contrasena le seguiria dando acceso aunque la contrasena cambie. Las
        sesiones creadas a partir de estas claves dejan de ser validas automaticamente (ver
        ``SessionService.validate_session``).

        Returns:
            Numero de claves revocadas.
        """
        affected = (
            self.db.query(ApiKey)
            .filter(ApiKey.username == username, ApiKey.revoked.is_(False))
            .update({"revoked": True, "revoked_at": utcnow()}, synchronize_session=False)
        )
        self.db.commit()

        return affected

    def validate_api_key(self, full_key: str) -> ApiKey | None:
        """
        Valida una API key recibida en claro (tipicamente en la cabecera
        ``X-API-Key``) y, si es valida, actualiza su marca de ultimo uso.

        La validacion comprueba, en este orden, que: 1) el formato del
        ``full_key`` es parseable con el prefijo configurado; 2) existe un
        registro con ese ``key_id``; 3) la clave no ha sido revocada; 4) la
        clave no ha caducado; y 5) el ``secret_part`` recibido, al
        recalcular su HMAC-SHA256 con el mismo "pepper" usado en la
        creacion, coincide con el ``key_hash`` almacenado (comparacion en
        tiempo constante realizada dentro de :func:`verify_secret` mediante
        ``hmac.compare_digest``, para evitar ataques de temporizacion).

        Cualquier fallo en estos pasos hace que el metodo devuelva ``None``
        sin distinguir el motivo exacto al llamador (clave inexistente,
        revocada, caducada o con secreto incorrecto se tratan igual de
        cara afuera), lo cual evita filtrar informacion util a un posible
        atacante sobre por que una clave concreta no es valida.

        Si la validacion es correcta, se actualiza ``last_used_at`` con la
        fecha/hora actual antes de devolver el registro, de forma que el
        usuario pueda auditar cuando se uso por ultima vez cada clave. Esa
        actualizacion es deliberadamente "best effort": ver la nota sobre
        ``OperationalError`` mas abajo.

        Args:
            full_key: Valor completo de la API key tal como lo envia el
                cliente (incluye prefijo, ``key_id`` y ``secret_part``).

        Returns:
            El registro ``ApiKey`` correspondiente si la clave es valida, o
            ``None`` en caso contrario.
        """
        prefix = self.config.security.api_key.prefix
        parsed = parse_api_key(full_key, prefix)

        if parsed is None:
            return None

        key_id, secret_part = parsed

        record = self.db.query(ApiKey).filter(ApiKey.key_id == key_id).first()

        if record is None:
            return None

        if record.revoked:
            return None

        if record.expires_at <= utcnow():
            return None

        if not verify_secret(secret_part, record.key_hash, pepper=self.config.security.secret_key):
            return None

        # Se captura el key_id ANTES del intento de commit (ver el comentario analogo, mas
        # detallado, en SessionService.validate_session: se evita leer "record.key_id" tras un
        # posible rollback, que por defecto expira los objetos de la sesion en SQLAlchemy).
        key_id_para_log = record.key_id
        record.last_used_at = utcnow()
        try:
            self.db.commit()
        except OperationalError as exc:
            # Igual que en SessionService.validate_session (ver su comentario, mas detallado,
            # para el analisis completo): esta actualizacion es puramente informativa y NUNCA
            # debe impedir que una API key, por lo demas valida, autorice la peticion en curso.
            # Bajo carga concurrente con MariaDB (por ejemplo un cluster Galera, o un deadlock/
            # timeout de bloqueo con InnoDB bajo alta concurrencia sobre la misma fila) esta
            # transaccion puede fallar transitoriamente; se descarta (rollback) y se continua
            # devolviendo el registro validado en lugar de propagar un 500 al cliente.
            self.db.rollback()
            logger.warning(
                "No se ha podido actualizar 'last_used_at' de la API key (key_id=%s) por un "
                "conflicto transitorio de base de datos; se continua sin bloquear la peticion: %s",
                key_id_para_log,
                exc,
            )

        return record

    def list_api_keys(self, username: str) -> list[ApiKey]:
        """
        Devuelve todas las API keys (activas, caducadas o revocadas) que
        pertenecen a ``username``, ordenadas de mas reciente a mas antigua
        segun su fecha de creacion.

        No se filtra por estado (revocada/caducada) porque el usuario debe
        poder ver el historico completo de claves que ha generado, no solo
        las vigentes; el router que consuma este metodo es responsable de
        decidir que informacion mostrar (por ejemplo, nunca el secreto,
        que de todas formas no se almacena en ningun sitio).

        Args:
            username: Nombre de usuario cuyas claves se quieren listar.

        Returns:
            Lista de registros ``ApiKey``, ordenada por ``created_at``
            descendente.
        """
        return (
            self.db.query(ApiKey)
            .filter(ApiKey.username == username)
            .order_by(ApiKey.created_at.desc())
            .all()
        )
