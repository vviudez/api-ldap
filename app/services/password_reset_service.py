"""
Servicio de gestion de los tokens de un solo uso del flujo de restablecimiento de contrasena
por email (``POST /api/v1/auth/password-reset/request`` + ``POST .../confirm``, ver
``app.routers.password_reset``).

Este servicio se ocupa UNICAMENTE del ciclo de vida del token en base de datos (generar,
contar solicitudes recientes para limitacion de tasa, validar y consumir); NO decide si un email
existe en LDAP ni envia ningun correo -- esas dos cosas las orquesta el propio router
(``app.routers.password_reset``), instanciando tambien ``LdapService`` y
``app.services.email_service.EmailService`` por separado, siguiendo el mismo patron de capas que
``app.routers.auth``/``app.routers.profile``: el router orquesta, cada servicio hace una sola
cosa.

Igual que con los tokens de sesion (``app.services.session_service``) y los secretos de API key
(``app.services.apikey_service``), en base de datos NUNCA se guarda el token en claro: se guarda
unicamente su HMAC-SHA256 (``token_hash``, calculado con el mismo "pepper" -- ``security.
secret_key`` -- que protege esos otros dos tipos de credencial).
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.core.time import utcnow
from app.db.models import PasswordResetToken
from app.services.security import generate_session_token, hash_secret


class PasswordResetTokenInvalidError(Exception):
    """
    El token de restablecimiento proporcionado no existe, ya ha sido usado, o ha caducado.

    Deliberadamente UNICA excepcion para los tres casos (a diferencia de, por ejemplo,
    ``LdapAuthenticationError``/``LdapConnectionError`` en ``LdapService``, que si distinguen
    motivos): distinguir "token inexistente" de "token caducado" de "token ya usado" de cara al
    cliente daria pistas innecesarias a quien intentara adivinar o reutilizar tokens ajenos. Quien
    capture esta excepcion en la capa de router deberia traducirla siempre en un 400 generico
    ("El enlace de restablecimiento no es valido o ha caducado."), nunca en un 404/410.
    """


class PasswordResetService:
    """
    Encapsula la logica de creacion, conteo (para limitacion de tasa) y validacion/consumo de
    tokens de restablecimiento de contrasena, respaldados por la tabla ``password_reset_tokens``.
    """

    def __init__(self, db: Session, config: AppConfig) -> None:
        """
        Args:
            db: Sesion de SQLAlchemy activa (inyectada por quien instancia el servicio,
                normalmente via ``Depends(get_db)`` en un router).
            config: Configuracion de la aplicacion ya cargada y validada (inyectada, normalmente
                via ``Depends(get_settings)``).
        """
        self.db = db
        self.config = config

    def count_recent_tokens_for_username(self, username: str) -> int:
        """
        Cuenta cuantos tokens se han generado para ``username`` dentro de la ventana configurada
        en ``security.password_reset.rate_limit_window_minutes``.

        Se cuentan TODOS los tokens del usuario en esa ventana, usados o no, caducados o no: lo
        que importa para limitar el abuso es cuantas veces se ha *solicitado* un restablecimiento
        recientemente, no si esos tokens siguen vigentes.

        Args:
            username: Nombre de usuario a comprobar.

        Returns:
            Numero de tokens creados para ese usuario dentro de la ventana.
        """
        desde = utcnow() - timedelta(
            minutes=self.config.security.password_reset.rate_limit_window_minutes
        )
        return (
            self.db.query(func.count(PasswordResetToken.id))
            .filter(
                PasswordResetToken.username == username,
                PasswordResetToken.created_at >= desde,
            )
            .scalar()
            or 0
        )

    def create_token(self, username: str, requested_ip: str | None) -> str:
        """
        Genera un nuevo token de un solo uso para ``username`` y persiste su hash.

        El token en claro (de alta entropia, ``secrets.token_urlsafe`` via
        :func:`app.services.security.generate_session_token`, reutilizada aqui porque genera
        exactamente lo que se necesita: una cadena aleatoria de 48 bytes -- 384 bits, por encima
        del minimo de 256 bits exigido -- con un CSPRNG) es la UNICA vez que existe en claro:
        el llamador (el router) debe incluirlo de inmediato en el enlace del correo y no puede
        recuperarse mas adelante a partir de lo almacenado en base de datos.

        Args:
            username: Nombre de usuario LDAP para el que se genera el token.
            requested_ip: IP de origen de la solicitud, con fines de auditoria/deteccion de
                abuso unicamente; nunca se expone en ninguna respuesta de la API.

        Returns:
            El token en claro.
        """
        token = generate_session_token()
        token_hash = hash_secret(token, pepper=self.config.security.secret_key)

        ahora = utcnow()
        expira = ahora + timedelta(
            minutes=self.config.security.password_reset.token_ttl_minutes
        )

        registro = PasswordResetToken(
            token_hash=token_hash,
            username=username,
            created_at=ahora,
            expires_at=expira,
            used=False,
            requested_ip=requested_ip,
        )
        self.db.add(registro)
        self.db.commit()

        return token

    def validate_and_consume_token(self, token: str) -> str:
        """
        Valida un token recibido en claro y, si es valido, lo marca como usado INMEDIATAMENTE
        (antes de que el llamador intente el cambio de contrasena en LDAP), de forma que un
        token nunca pueda reutilizarse aunque el cambio posterior en LDAP fallara: en ese caso,
        el usuario debe solicitar un enlace nuevo en lugar de poder reintentar con el mismo.

        Args:
            token: Token recibido en claro (tal como llega en el campo ``token`` de
                ``PasswordResetConfirmRequest``).

        Returns:
            El nombre de usuario asociado al token.

        Raises:
            PasswordResetTokenInvalidError: si el token no existe, ya se ha usado, o ha
                caducado.
        """
        token_hash = hash_secret(token, pepper=self.config.security.secret_key)

        registro = (
            self.db.query(PasswordResetToken)
            .filter(PasswordResetToken.token_hash == token_hash)
            .first()
        )

        if registro is None:
            raise PasswordResetTokenInvalidError(
                "No existe ningun token de restablecimiento con ese valor."
            )

        if registro.used:
            raise PasswordResetTokenInvalidError("El token de restablecimiento ya se ha usado.")

        if registro.expires_at <= utcnow():
            raise PasswordResetTokenInvalidError("El token de restablecimiento ha caducado.")

        # Consumo ATOMICO: UPDATE condicionado a que el token siga sin usar. Si dos peticiones
        # llegan a la vez con el mismo token, ambas superan las comprobaciones de arriba, pero
        # solo una consigue marcarlo como usado; la otra obtiene rowcount 0 y se rechaza.
        username = registro.username
        resultado = self.db.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.id == registro.id, PasswordResetToken.used.is_(False))
            .values(used=True, used_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        self.db.commit()
        if resultado.rowcount != 1:
            raise PasswordResetTokenInvalidError("El token de restablecimiento ya se ha usado.")

        return username
