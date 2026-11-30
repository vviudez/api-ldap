"""
Servicio de gestion de semillas TOTP (contrasenas de un solo uso basadas en tiempo, RFC 6238)
de autoservicio.

Un mismo usuario puede generar varias semillas (por ejemplo, una por cada aplicacion
autenticadora o dispositivo que use), cada una con su propia descripcion libre y, opcionalmente,
su propio algoritmo HMAC (``SHA1`` por defecto, o ``SHA256``/``SHA512`` si se solicita
explicitamente). ``verify_token`` comprueba un codigo recibido contra TODAS las semillas activas
del usuario, no contra una unica semilla "la" del usuario -- de ahi que el contrato del proyecto
hable de verificar "entre todas las semillas que tenga el usuario".

Igual que ``ApiKeyService``/``SessionService``, ``TotpService`` no obtiene la configuracion ni
la sesion de base de datos por si mismo: ambas se le inyectan por constructor, tipicamente desde
la capa de routers a traves de las dependencias de FastAPI.

Decision de diseño clave, heredada de ``app.services.security`` (ver su docstring): la semilla
se persiste CIFRADA (``TotpSeed.secret_encrypted``), no hasheada, porque la verificacion de un
codigo exige recuperarla en claro para poder recalcular HMAC(semilla, contador_de_tiempo). El
valor Base32 en claro de la semilla (y la URI ``otpauth://`` que lo incluye) solo se devuelve al
usuario en el momento de la creacion, exactamente igual que ``full_key`` en
``ApiKeyService.create_api_key``; a partir de ahi resulta imposible recuperarlo de nuevo sin el
"pepper" de la aplicacion (``security.secret_key``, que nunca se guarda en base de datos).
"""

from __future__ import annotations

import hmac
import logging

from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.core.time import utcnow
from app.db.models import TotpSeed
from app.services.security import (
    base32_encode_totp_secret,
    build_totp_otpauth_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    parse_totp_secret_from_otpauth_uri,
    verify_totp,
)

logger = logging.getLogger(__name__)


class TotpSeedLimitExceededError(Exception):
    """
    El usuario ya ha alcanzado el numero maximo de semillas TOTP permitido
    (``security.totp.max_seeds_per_user``).
    """


class TotpSeedSecretMismatchError(Exception):
    """
    El ``otpauth_uri`` proporcionado no corresponde a la semilla indicada: o esta mal formado
    (no es una URI ``otpauth://totp/...`` valida, o no incluye un ``secret`` decodificable en
    Base32), o el secreto que codifica no coincide con el que el servidor tiene almacenado
    (cifrado) para esa fila.

    Distinta, deliberadamente, de "la semilla no existe o no es tuya" (que en
    ``verify_seed_secret_matches`` se representa devolviendo ``None``, no lanzando esta
    excepcion): la semilla SI existe y SI es del usuario, pero la prueba de que conoce su
    secreto en claro no es valida. El router traduce esta excepcion en un 422, y la ausencia de
    la semilla en un 404 (ver ``app.routers.totp.email_totp_seed``).
    """


class TotpService:
    """
    Encapsula la logica de negocio de creacion, listado, revocacion y verificacion de semillas
    TOTP de autoservicio, respaldadas por la tabla ``totp_seeds``.
    """

    def __init__(self, db: Session, config: AppConfig) -> None:
        """
        Args:
            db: Sesion de SQLAlchemy activa (inyectada por quien instancia el servicio,
                normalmente via ``Depends(get_db)`` en un router).
            config: Configuracion de la aplicacion ya cargada y validada (inyectada,
                normalmente via ``Depends(get_settings)``).
        """
        self.db = db
        self.config = config

    def create_seed(
        self,
        username: str,
        description: str,
        algorithm: str | None = None,
    ) -> tuple[TotpSeed, str, str]:
        """
        Genera y persiste una nueva semilla TOTP para ``username``.

        El flujo es: 1) comprobar que el usuario no ha alcanzado ya
        ``security.totp.max_seeds_per_user``; 2) generar una semilla aleatoria de alta entropia
        con :func:`app.services.security.generate_totp_secret`, del tamano recomendado para el
        algoritmo elegido; 3) cifrarla con
        :func:`app.services.security.encrypt_totp_secret` usando el "pepper" de la aplicacion; y
        4) persistir el registro ``TotpSeed`` con ese valor cifrado (nunca con la semilla en
        claro).

        Los valores devueltos en la segunda y tercera posicion de la tupla (``secret_base32`` y
        ``otpauth_uri``) son la UNICA vez que la semilla en claro esta disponible: el llamador
        (el router) debe entregarsela al usuario inmediatamente (tipicamente como codigo QR a
        partir de ``otpauth_uri``) y no puede recuperarse mas adelante a partir de lo almacenado
        en base de datos.

        Args:
            username: Nombre de usuario LDAP propietario de la semilla.
            description: Descripcion libre, elegida por el usuario, para identificar el
                proposito de la semilla (por ejemplo, "Google Authenticator - movil personal").
            algorithm: Algoritmo HMAC a usar: ``"SHA1"``, ``"SHA256"`` o ``"SHA512"``. Si es
                ``None``, se usa ``security.totp.default_algorithm`` (``"SHA1"`` por defecto).

        Returns:
            Tupla ``(registro_orm, secret_base32_en_claro, otpauth_uri)``.

        Raises:
            TotpSeedLimitExceededError: si ``username`` ya tiene
                ``security.totp.max_seeds_per_user`` semillas (activas o revocadas: el
                historico cuenta igual que en ``ApiKeyService.list_api_keys``).
            ValueError: si ``algorithm`` no es uno de los soportados (propagada desde
                :func:`app.services.security.generate_totp_secret`).
        """
        totp_cfg = self.config.security.totp

        seeds_actuales = (
            self.db.query(TotpSeed).filter(TotpSeed.username == username).count()
        )
        if seeds_actuales >= totp_cfg.max_seeds_per_user:
            raise TotpSeedLimitExceededError(
                f"El usuario '{username}' ya tiene {seeds_actuales} semillas TOTP registradas "
                f"(limite: {totp_cfg.max_seeds_per_user})."
            )

        algorithm_final = algorithm or totp_cfg.default_algorithm

        secret = generate_totp_secret(algorithm_final)
        secret_encrypted = encrypt_totp_secret(secret, pepper=self.config.security.secret_key)

        record = TotpSeed(
            username=username,
            description=description,
            secret_encrypted=secret_encrypted,
            algorithm=algorithm_final,
            digits=totp_cfg.digits,
            period_seconds=totp_cfg.period_seconds,
            created_at=utcnow(),
            revoked=False,
        )

        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)

        secret_base32 = base32_encode_totp_secret(secret)
        otpauth_uri = build_totp_otpauth_uri(
            secret,
            username=username,
            issuer=totp_cfg.issuer,
            algorithm=algorithm_final,
            digits=totp_cfg.digits,
            period_seconds=totp_cfg.period_seconds,
        )

        return record, secret_base32, otpauth_uri

    def list_seeds(self, username: str) -> list[TotpSeed]:
        """
        Devuelve todas las semillas TOTP (activas o revocadas) que pertenecen a ``username``,
        ordenadas de mas reciente a mas antigua segun su fecha de creacion.

        No se filtra por estado (revocada o no) por el mismo motivo que
        ``ApiKeyService.list_api_keys``: el usuario debe poder ver el historico completo de
        semillas que ha generado. Nunca se incluye la semilla en claro ni cifrada en el
        resultado (ver ``app.schemas.totp.TotpSeedInfo``, que no expone esa columna).

        Args:
            username: Nombre de usuario cuyas semillas se quieren listar.

        Returns:
            Lista de registros ``TotpSeed``, ordenada por ``created_at`` descendente.
        """
        return (
            self.db.query(TotpSeed)
            .filter(TotpSeed.username == username)
            .order_by(TotpSeed.created_at.desc())
            .all()
        )

    def revoke_seed(self, seed_id: int, username: str) -> bool:
        """
        Revoca (invalida) la semilla TOTP identificada por ``seed_id``, siempre y cuando
        pertenezca a ``username``.

        Se filtra explicitamente por ``username`` ADEMAS de por ``seed_id`` (en lugar de buscar
        solo por ``seed_id``) por el mismo motivo, y con la misma proteccion IDOR, que
        ``ApiKeyService.revoke_api_key`` (ver su docstring para el analisis completo).

        Args:
            seed_id: Identificador interno de la semilla a revocar.
            username: Nombre de usuario autenticado que solicita la revocacion; debe coincidir
                con el propietario de la semilla.

        Returns:
            ``True`` si se ha encontrado y revocado la semilla, ``False`` si no existe una
            semilla con ese ``seed_id`` para ese ``username``.
        """
        record = (
            self.db.query(TotpSeed)
            .filter(TotpSeed.id == seed_id, TotpSeed.username == username)
            .first()
        )

        if record is None:
            return False

        record.revoked = True
        record.revoked_at = utcnow()
        self.db.commit()

        return True

    def delete_seed_permanently(self, seed_id: int, username: str) -> bool:
        """
        Elimina DEFINITIVAMENTE (borrado fisico de la fila, no revocacion logica) la semilla
        TOTP identificada por ``seed_id``, siempre y cuando pertenezca a ``username``.

        A diferencia de :meth:`revoke_seed` (que unicamente marca ``revoked=True`` y conserva
        la fila para que ``list_seeds`` siga mostrandola en el historico), este metodo borra la
        fila por completo de ``totp_seeds``: a partir de este momento deja de aparecer incluso
        en el historico y no existe ningun mecanismo para recuperarla. Funciona igual sobre una
        semilla activa o ya revocada; no exige haberla revocado antes.

        Misma proteccion IDOR, y por el mismo motivo, que :meth:`revoke_seed`: se filtra por
        ``username`` ADEMAS de por ``seed_id`` (ver el docstring de ese metodo para el analisis
        completo).

        Args:
            seed_id: Identificador interno de la semilla a eliminar.
            username: Nombre de usuario autenticado que solicita el borrado; debe coincidir con
                el propietario de la semilla.

        Returns:
            ``True`` si se ha encontrado y eliminado la semilla, ``False`` si no existe una
            semilla con ese ``seed_id`` para ese ``username``.
        """
        record = (
            self.db.query(TotpSeed)
            .filter(TotpSeed.id == seed_id, TotpSeed.username == username)
            .first()
        )

        if record is None:
            return False

        self.db.delete(record)
        self.db.commit()

        return True

    def verify_token(self, username: str, token: str) -> TotpSeed | None:
        """
        Comprueba si ``token`` es un codigo TOTP valido para CUALQUIERA de las semillas activas
        (no revocadas) de ``username``.

        Recorre las semillas activas del usuario y, para cada una, descifra su secreto
        (:func:`app.services.security.decrypt_totp_secret`) y comprueba el codigo con
        :func:`app.services.security.verify_totp`, usando el algoritmo/digitos/periodo propios
        de esa semilla y la ventana de validez configurada
        (``security.totp.valid_window``). En cuanto una semilla acepta el codigo, se detiene
        (no sigue comprobando el resto), se actualiza su proteccion frente a reuso
        (``last_used_counter``/``last_used_at``) y se devuelve esa semilla.

        Una semilla cuya columna ``secret_encrypted`` no se pueda descifrar (por ejemplo, tras
        rotar ``API_SECRET_KEY`` sin volver a cifrar las semillas existentes) se salta con un
        aviso en el log, en lugar de interrumpir la comprobacion del resto de semillas del
        usuario.

        Args:
            username: Nombre de usuario autenticado cuyas semillas se comprueban.
            token: Codigo TOTP recibido del usuario.

        Returns:
            La semilla ``TotpSeed`` que ha aceptado el codigo, o ``None`` si ninguna de las
            semillas activas del usuario lo acepta.
        """
        seeds_activas = (
            self.db.query(TotpSeed)
            .filter(TotpSeed.username == username, TotpSeed.revoked.is_(False))
            .all()
        )

        for seed in seeds_activas:
            try:
                secret = decrypt_totp_secret(
                    seed.secret_encrypted, pepper=self.config.security.secret_key
                )
            except ValueError as exc:
                logger.warning(
                    "No se ha podido descifrar la semilla TOTP id=%s del usuario '%s'; se "
                    "omite de la verificacion: %s",
                    seed.id,
                    username,
                    exc,
                )
                continue

            matched_counter = verify_totp(
                secret,
                token,
                algorithm=seed.algorithm,
                digits=seed.digits,
                period_seconds=seed.period_seconds,
                valid_window=self.config.security.totp.valid_window,
                min_counter=seed.last_used_counter or 0,
            )

            if matched_counter is not None:
                # Proteccion anti-reuso ATOMICA: se marca el contador como usado con un UPDATE
                # condicionado a que siga siendo anterior al que ha coincidido. Si dos peticiones
                # llegan a la vez con el mismo codigo (p. ej. un codigo capturado por phishing en
                # tiempo real), ambas lo validan arriba, pero solo una consigue actualizar la
                # fila; la otra obtiene rowcount 0 y el codigo se rechaza.
                resultado = self.db.execute(
                    update(TotpSeed)
                    .where(
                        TotpSeed.id == seed.id,
                        or_(
                            TotpSeed.last_used_counter.is_(None),
                            TotpSeed.last_used_counter < matched_counter,
                        ),
                    )
                    .values(last_used_counter=matched_counter, last_used_at=utcnow())
                    .execution_options(synchronize_session=False)
                )
                self.db.commit()
                if resultado.rowcount != 1:
                    continue
                self.db.refresh(seed)
                return seed

        return None

    def verify_seed_secret_matches(
        self, seed_id: int, username: str, otpauth_uri: str
    ) -> tuple[TotpSeed, bytes] | None:
        """
        Comprueba que ``otpauth_uri`` corresponde REALMENTE a la semilla ``seed_id`` de
        ``username`` -- es decir, que el ``secret`` que codifica coincide, byte a byte, con la
        semilla que el servidor tiene almacenada (cifrada) para esa fila -- y, si coincide,
        devuelve el registro junto con el secreto ya descifrado.

        Pensado exclusivamente para ``POST /api/v1/auth/totp/seeds/{seed_id}/email`` (ver
        ``app.routers.totp.email_totp_seed``): como el secreto en claro ya no se conserva en el
        servidor tras la creacion de la semilla (ver el docstring del modulo), esta es la unica
        forma de comprobar que quien pide el envio por correo realmente lo vio en su momento
        (por ejemplo, lo sigue teniendo en el cuadro de revelado de su navegador), en lugar de
        aceptar sin mas prueba cualquier ``seed_id`` propio -- lo que convertiria el endpoint en
        un "enviame lo que sea a mi correo" arbitrario. La comparacion del secreto usa
        ``hmac.compare_digest`` (tiempo constante), igual que el resto de comparaciones de
        secretos de este proyecto (ver ``app.services.security``).

        Se devuelve tambien el secreto ya descifrado (en lugar de que el llamador tenga que
        volver a descifrarlo) porque el router lo necesita de todos modos para reconstruir la
        URI ``otpauth://`` canonica del correo (ver ``app.services.security.
        build_totp_otpauth_uri``): el correo NUNCA se construye a partir del ``otpauth_uri`` que
        envia el cliente, solo se usa para esta comprobacion.

        Args:
            seed_id: Identificador de la semilla.
            username: Propietario esperado; misma proteccion IDOR que el resto de metodos de
                este servicio.
            otpauth_uri: URI ``otpauth://totp/...`` tal como la envia el cliente (la misma que
                le devolvio en su momento ``create_seed``).

        Returns:
            Tupla ``(registro_orm, secreto_en_claro)`` si la semilla existe, pertenece a
            ``username`` y el secreto de ``otpauth_uri`` coincide con el almacenado; ``None`` si
            la semilla no existe o no pertenece a ``username``.

        Raises:
            TotpSeedSecretMismatchError: si la semilla existe y es de ``username``, pero
                ``otpauth_uri`` esta mal formado o su secreto no coincide con el almacenado.
        """
        record = (
            self.db.query(TotpSeed)
            .filter(TotpSeed.id == seed_id, TotpSeed.username == username)
            .first()
        )
        if record is None:
            return None

        secret_de_la_uri = parse_totp_secret_from_otpauth_uri(otpauth_uri)
        if secret_de_la_uri is None:
            raise TotpSeedSecretMismatchError(
                "El 'otpauth_uri' proporcionado no tiene un formato 'otpauth://totp/...' "
                "valido, o no incluye un parametro 'secret' decodificable en Base32."
            )

        try:
            secret_almacenado = decrypt_totp_secret(
                record.secret_encrypted, pepper=self.config.security.secret_key
            )
        except ValueError as exc:
            raise TotpSeedSecretMismatchError(
                "No se ha podido verificar la semilla almacenada para esta fila."
            ) from exc

        if not hmac.compare_digest(secret_de_la_uri, secret_almacenado):
            raise TotpSeedSecretMismatchError(
                "El secreto codificado en 'otpauth_uri' no corresponde a la semilla indicada."
            )

        return record, secret_almacenado
