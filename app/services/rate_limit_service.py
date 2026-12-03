"""
Limite de intentos de autenticacion (``security.auth_rate_limit``).

Protege frente a la fuerza bruta sobre:
  - la contrasena LDAP: ``POST /login`` y la ``current_password`` de ``PATCH /me``,
    ``POST /me/photo`` y ``POST /password`` (todas comparten el contador del usuario, porque
    adivinan el mismo secreto);
  - ``POST /login`` en conjunto, por IP de origen (frena tambien el "password spraying" contra
    muchos usuarios, y el login con API key);
  - ``POST /totp/verify``, por usuario: un codigo de 6 digitos con ventana de +-1 paso y hasta
    10 semillas acierta ~30 de 10^6 combinaciones por intento; sin limite, unas decenas de miles
    de peticiones bastaban para superar el segundo factor.

Funcionamiento (``max_attempts`` = 3 y ``lockout_seconds`` = 60 por defecto):
  - Cada intento se RESERVA antes de comprobar la credencial, con un UPDATE atomico
    (``attempts = attempts + 1 ... WHERE attempts < max_attempts``). Asi, aunque lleguen 100
    peticiones simultaneas, solo ``max_attempts`` llegan a probar la contrasena: si se contasen
    solo los fallos ya ocurridos, todas pasarian la comprobacion antes de registrarse el primero.
  - Fallo: el intento queda contado. Al llegar a ``max_attempts`` fallos dentro de la ventana de
    ``lockout_seconds`` segundos, la clave se bloquea ``lockout_seconds`` segundos (429 con
    ``Retry-After``). Pasado el bloqueo, se vuelve a disponer de ``max_attempts`` intentos.
  - Exito: se reinicia el contador del usuario. En el contador por IP solo se devuelve el
    intento reservado: los logins correctos no consumen intentos de la IP, pero un atacante
    tampoco puede "limpiar" su IP intercalando un login propio valido.
  - El contador por IP tiene su propio limite (``ip_max_attempts``, 30 por defecto), mas alto
    que el de usuario: una IP puede agrupar a muchos usuarios legitimos (NAT, proxy), y con el
    mismo limite de 3, tres errores de tecleo de personas distintas dejarian sin login a todos.
  - Error ajeno a la credencial (LDAP caido, 503...): se devuelve el intento reservado.

Bloqueo progresivo (``progressive_lockout``, desactivado por defecto): cada bloqueo seguido de una
misma clave dura el doble que el anterior (60 s, 120 s, 240 s...) hasta ``max_lockout_seconds``.
Sin el, con los valores por defecto se pueden probar unos 3 intentos por minuto indefinidamente
(unos 4.300 al dia por usuario). La serie se reinicia con una autenticacion correcta del usuario
o tras 24 horas sin bloqueos.

El estado vive en las tablas ``auth_rate_limits`` y ``auth_rate_limit_lockouts`` (comunes a
todos los workers/replicas).

Nota: el bloqueo por usuario permite que un tercero bloquee temporalmente a otro usuario
fallando a proposito su contrasena; es el precio habitual de este tipo de limite, y por eso el
bloqueo es corto y configurable.
"""

from __future__ import annotations

import ipaddress
import logging
import random
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta

from sqlalchemy import and_, case, delete, func, or_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.core.exceptions import TooManyAttemptsError
from app.core.time import utcnow
from app.db.models import AuthRateLimit, AuthRateLimitLockout
from app.services.audit_service import log_action

logger = logging.getLogger(__name__)

# Probabilidad de purgar, en cada intento, las filas ya inactivas (sin bloqueo vigente y con la
# ventana caducada). Evita que la tabla crezca sin limite (una fila por IP/usuario probado) sin
# necesidad de una tarea programada.
_PROBABILIDAD_PURGA = 0.01

# Bloqueo progresivo: la serie de bloqueos seguidos se reinicia si el ultimo fue hace mas de esto.
_REINICIO_SERIE_PROGRESIVA = timedelta(hours=24)


def clave_password(username: str) -> str:
    """Contador de intentos sobre la contrasena LDAP de ``username``."""
    # casefold(): LDAP suele tratar el uid sin distinguir mayusculas; sin normalizar, variar
    # las mayusculas ("JDoe", "jdoe"...) daria contadores distintos para el mismo usuario.
    return f"pwd:{username.strip().casefold()}"


def clave_ip(ip_address: str) -> str:
    """
    Contador de intentos de login desde ``ip_address``.

    Las direcciones IPv6 se agrupan por su red /64: un mismo cliente (un hogar, un servidor)
    suele disponer de un /64 completo, y contarlas una a una permitiria eludir el limite por IP
    cambiando de direccion en cada intento. Las IPv4 (y las IPv4 mapeadas en IPv6) se cuentan
    por direccion.
    """
    try:
        direccion = ipaddress.ip_address(ip_address)
    except ValueError:
        return f"ip:{ip_address}"
    if isinstance(direccion, ipaddress.IPv6Address):
        if direccion.ipv4_mapped is not None:
            return f"ip:{direccion.ipv4_mapped}"
        return f"ip:{ipaddress.ip_network(f'{direccion}/64', strict=False)}"
    return f"ip:{direccion}"


def clave_totp(username: str) -> str:
    """Contador de intentos de verificacion TOTP de ``username``."""
    return f"totp:{username.strip().casefold()}"


def clave_webauthn(username: str) -> str:
    """Contador de verificaciones fallidas de llave de seguridad (WebAuthn) de ``username``."""
    return f"webauthn:{username.strip().casefold()}"


class Intento:
    """
    Un intento de autenticacion ya reservado (ver :meth:`AuthRateLimiter.intento`). El codigo
    que comprueba la credencial debe llamar a :meth:`exito` o :meth:`fallo`; si no llama a
    ninguno (por ejemplo, porque LDAP no esta disponible), el intento se devuelve al salir.
    """

    def __init__(self, limiter: AuthRateLimiter, claves: tuple[str, ...]) -> None:
        self._limiter = limiter
        self._claves = claves
        self.resuelto = False

    def exito(self) -> None:
        if not self.resuelto:
            self.resuelto = True
            self._limiter._registrar_exito(self._claves)

    def fallo(self) -> None:
        if not self.resuelto:
            self.resuelto = True
            self._limiter._registrar_fallo(self._claves)


class AuthRateLimiter:
    """Limite de intentos de autenticacion, respaldado por la tabla ``auth_rate_limits``."""

    def __init__(self, db: Session, config: AppConfig) -> None:
        self.db = db
        self.config = config.security.auth_rate_limit

    @contextmanager
    def intento(
        self,
        *claves: str | None,
        username: str | None,
        ip_address: str | None,
        accion: str,
    ) -> Iterator[Intento]:
        """
        Reserva un intento en cada una de ``claves`` (las ``None`` se ignoran, p. ej. una IP
        desconocida) y entrega un :class:`Intento` para registrar su resultado.

        Raises:
            TooManyAttemptsError: si alguna de las claves esta bloqueada o sin intentos libres;
                se registra en la auditoria (``AUTH_RATE_LIMITED``) y no se reserva nada.
        """
        claves_validas = tuple(clave for clave in claves if clave)
        if not self.config.enabled or not claves_validas:
            yield Intento(_LimiterInactivo(), ())
            return

        ahora = utcnow()
        if random.random() < _PROBABILIDAD_PURGA:
            self._purgar_inactivas(ahora)

        reservadas: list[str] = []
        for clave in claves_validas:
            espera = self._reservar(clave, ahora)
            if espera is not None:
                self._devolver(tuple(reservadas))
                log_action(
                    self.db,
                    username,
                    "AUTH_RATE_LIMITED",
                    False,
                    ip_address,
                    f"accion={accion} clave={clave.split(':', 1)[0]} reintentar_en={espera}s",
                )
                raise TooManyAttemptsError(espera)
            reservadas.append(clave)

        intento = Intento(self, tuple(reservadas))
        try:
            yield intento
        finally:
            if not intento.resuelto:
                self._devolver(tuple(reservadas))

    # ------------------------------------------------------------------
    # Operaciones atomicas sobre auth_rate_limits
    # ------------------------------------------------------------------

    def _reservar(self, clave: str, ahora: datetime, reintento: bool = False) -> int | None:
        """Reserva un intento; devuelve ``None`` si se ha podido, o los segundos de espera."""
        max_intentos = self._max_intentos(clave)
        ventana = timedelta(seconds=self.config.lockout_seconds)

        self._crear_si_no_existe(clave)

        # Bloqueo caducado o ventana caducada: se vuelve a disponer de todos los intentos.
        self.db.execute(
            update(AuthRateLimit)
            .where(
                AuthRateLimit.bucket == clave,
                or_(
                    and_(
                        AuthRateLimit.locked_until.is_not(None),
                        AuthRateLimit.locked_until <= ahora,
                    ),
                    and_(
                        AuthRateLimit.locked_until.is_(None),
                        AuthRateLimit.window_started_at.is_not(None),
                        AuthRateLimit.window_started_at <= ahora - ventana,
                    ),
                ),
            )
            .values(attempts=0, window_started_at=None, locked_until=None)
            .execution_options(synchronize_session=False)
        )

        resultado = self.db.execute(
            update(AuthRateLimit)
            .where(
                AuthRateLimit.bucket == clave,
                AuthRateLimit.locked_until.is_(None),
                AuthRateLimit.attempts < max_intentos,
            )
            .values(
                attempts=AuthRateLimit.attempts + 1,
                window_started_at=func.coalesce(AuthRateLimit.window_started_at, ahora),
            )
            .execution_options(synchronize_session=False)
        )
        self.db.commit()
        if resultado.rowcount == 1:
            return None

        fila = self.db.get(AuthRateLimit, clave, populate_existing=True)
        if fila is None and not reintento:
            # La fila ha desaparecido entre medias (purga simultanea): se vuelve a intentar.
            return self._reservar(clave, ahora, reintento=True)
        if fila is not None and fila.locked_until is not None:
            hasta = fila.locked_until
        elif fila is not None and fila.window_started_at is not None:
            # Sin bloqueo pero sin intentos libres: hay intentos en curso que agotan el cupo.
            hasta = fila.window_started_at + ventana
        else:
            hasta = ahora + ventana
        return max(1, int((hasta - ahora).total_seconds()) + 1)

    def _crear_si_no_existe(self, clave: str) -> None:
        if self.db.get(AuthRateLimit, clave) is not None:
            return
        self.db.add(AuthRateLimit(bucket=clave, attempts=0))
        try:
            self.db.commit()
        except IntegrityError:
            # Otra peticion simultanea la ha creado antes: no pasa nada.
            self.db.rollback()

    def _max_intentos(self, clave: str) -> int:
        """
        Intentos permitidos para ``clave``: ``ip_max_attempts`` para las de IP (una IP puede
        agrupar a muchos usuarios legitimos tras un NAT o un proxy, que no deben bloquearse
        entre si por unos pocos errores de tecleo), ``max_attempts`` para el resto.
        """
        if clave.startswith("ip:"):
            return self.config.ip_max_attempts
        return self.config.max_attempts

    # Nota sobre el orden: los metodos que actualizan varias claves en una misma transaccion
    # (_registrar_fallo, _registrar_exito, _devolver) las recorren SIEMPRE ordenadas. Asi dos
    # peticiones simultaneas bloquean las filas en el mismo orden y no pueden provocar un
    # deadlock en MariaDB/PostgreSQL (p. ej. un exito y un fallo del mismo usuario desde la
    # misma IP).

    def _registrar_fallo(self, claves: tuple[str, ...]) -> None:
        """El intento cuenta como fallido; si se alcanza el maximo, se bloquea la clave."""
        ahora = utcnow()
        if self.config.progressive_lockout:
            # Se crean antes (cada una con su propio commit) para que un IntegrityError por una
            # creacion simultanea no deshaga el bloqueo que se aplica a continuacion.
            for clave in sorted(claves):
                self._crear_registro_de_bloqueos(clave)
        for clave in sorted(claves):
            resultado = self.db.execute(
                update(AuthRateLimit)
                .where(
                    AuthRateLimit.bucket == clave,
                    AuthRateLimit.locked_until.is_(None),
                    AuthRateLimit.attempts >= self._max_intentos(clave),
                )
                .values(
                    locked_until=ahora + timedelta(seconds=self.config.lockout_seconds),
                    attempts=0,
                    window_started_at=None,
                )
                .execution_options(synchronize_session=False)
            )
            if resultado.rowcount == 1 and self.config.progressive_lockout:
                duracion = self._duracion_progresiva(clave, ahora)
                self.db.execute(
                    update(AuthRateLimit)
                    .where(AuthRateLimit.bucket == clave)
                    .values(locked_until=ahora + duracion)
                    .execution_options(synchronize_session=False)
                )
        self.db.commit()

    def _crear_registro_de_bloqueos(self, clave: str) -> None:
        if self.db.get(AuthRateLimitLockout, clave) is not None:
            return
        self.db.add(AuthRateLimitLockout(bucket=clave, consecutive_lockouts=0))
        try:
            self.db.commit()
        except IntegrityError:
            self.db.rollback()

    def _duracion_progresiva(self, clave: str, ahora: datetime) -> timedelta:
        """
        Registra un bloqueo mas en la serie de ``clave`` y devuelve su duracion:
        ``lockout_seconds * 2^(n-1)`` para el n-esimo bloqueo seguido, sin pasar de
        ``max_lockout_seconds`` (ni bajar de ``lockout_seconds``). La serie empieza de nuevo si el
        ultimo bloqueo fue hace mas de 24 horas.
        """
        self.db.execute(
            update(AuthRateLimitLockout)
            .where(AuthRateLimitLockout.bucket == clave)
            .values(
                consecutive_lockouts=case(
                    (
                        or_(
                            AuthRateLimitLockout.last_lockout_at.is_(None),
                            AuthRateLimitLockout.last_lockout_at
                            <= ahora - _REINICIO_SERIE_PROGRESIVA,
                        ),
                        1,
                    ),
                    else_=AuthRateLimitLockout.consecutive_lockouts + 1,
                ),
                last_lockout_at=ahora,
            )
            .execution_options(synchronize_session=False)
        )
        fila = self.db.get(AuthRateLimitLockout, clave, populate_existing=True)
        seguidos = fila.consecutive_lockouts if fila is not None else 1
        base = self.config.lockout_seconds
        segundos = base * 2 ** min(max(seguidos - 1, 0), 30)
        return timedelta(seconds=max(base, min(segundos, self.config.max_lockout_seconds)))

    def _registrar_exito(self, claves: tuple[str, ...]) -> None:
        """Exito: se reinicia el contador del usuario; en el de IP solo se devuelve el intento."""
        for clave in sorted(claves):
            if clave.startswith("ip:"):
                self._devolver((clave,), commit=False)
                continue
            self.db.execute(
                update(AuthRateLimit)
                .where(AuthRateLimit.bucket == clave, AuthRateLimit.locked_until.is_(None))
                .values(attempts=0, window_started_at=None)
                .execution_options(synchronize_session=False)
            )
            # Una autenticacion correcta cierra la serie del bloqueo progresivo del usuario (en
            # la IP no: un atacante no debe poder reiniciarla intercalando un login propio).
            self.db.execute(
                delete(AuthRateLimitLockout).where(AuthRateLimitLockout.bucket == clave)
            )
        self.db.commit()

    def _devolver(self, claves: tuple[str, ...], commit: bool = True) -> None:
        """Devuelve un intento reservado que no debe contar (exito por IP, o error ajeno)."""
        for clave in sorted(claves):
            self.db.execute(
                update(AuthRateLimit)
                .where(
                    AuthRateLimit.bucket == clave,
                    AuthRateLimit.locked_until.is_(None),
                    AuthRateLimit.attempts > 0,
                )
                .values(attempts=AuthRateLimit.attempts - 1)
                .execution_options(synchronize_session=False)
            )
        if commit:
            self.db.commit()

    def _purgar_inactivas(self, ahora: datetime) -> None:
        ventana = timedelta(seconds=self.config.lockout_seconds)
        try:
            self.db.query(AuthRateLimit).filter(
                or_(AuthRateLimit.locked_until.is_(None), AuthRateLimit.locked_until <= ahora),
                or_(
                    AuthRateLimit.window_started_at.is_(None),
                    AuthRateLimit.window_started_at <= ahora - ventana,
                ),
            ).delete(synchronize_session=False)
            self.db.query(AuthRateLimitLockout).filter(
                or_(
                    AuthRateLimitLockout.last_lockout_at.is_(None),
                    AuthRateLimitLockout.last_lockout_at <= ahora - _REINICIO_SERIE_PROGRESIVA,
                )
            ).delete(synchronize_session=False)
            self.db.commit()
        except Exception:  # noqa: BLE001 - la purga es oportunista, nunca debe romper un login
            self.db.rollback()
            logger.warning("No se han podido purgar los contadores de intentos inactivos.")


class _LimiterInactivo:
    """Sustituto sin efecto cuando el limite esta desactivado."""

    def _registrar_exito(self, claves: tuple[str, ...]) -> None:
        pass

    def _registrar_fallo(self, claves: tuple[str, ...]) -> None:
        pass
