"""
Servicio de auditoria de eventos relevantes de seguridad de la API.

Toda accion sensible (inicio de sesion correcto o fallido, cierre de sesion,
creacion o borrado de una API key, consulta de grupos LDAP, etc.) debe
quedar registrada en la tabla ``audit_log`` para poder responder preguntas
como "quien hizo que, desde donde y cuando" durante una investigacion de
incidente o una auditoria de seguridad periodica.

Este modulo expone una unica funcion de conveniencia, ``log_action``, en
lugar de una clase de servicio con estado, porque registrar un evento de
auditoria no requiere ninguna dependencia mas alla de la sesion de base de
datos en la que persistir el registro: no necesita configuracion ni
mantiene estado entre llamadas. Se mantiene como funcion (y no como metodo
de otro servicio) para que pueda invocarse de forma independiente desde
cualquier router o servicio sin tener que instanciar nada adicional.

Valores esperados (no exhaustivos ni forzados por una restriccion de base
de datos, pero si el contrato de uso) para el campo ``action``:
``LOGIN_SUCCESS``, ``LOGIN_FAILURE``, ``LOGOFF``, ``APIKEY_CREATED``,
``APIKEY_DELETED``, ``GROUPS_QUERY``, ``PROFILE_QUERY``, ``PROFILE_UPDATED``,
``PROFILE_PHOTO_UPDATED``, ``PASSWORD_CHANGED``, ``PASSWORD_RESET_REQUESTED``,
``PASSWORD_RESET_CONFIRMED``, ``TOTP_SEED_CREATED``, ``TOTP_SEED_DELETED`` (revocacion
logica), ``TOTP_SEED_PERMANENTLY_DELETED`` (borrado fisico), ``TOTP_VERIFY_SUCCESS``,
``TOTP_VERIFY_FAILURE``, ``TOTP_SEED_EMAILED``, ``TOTP_SEED_EMAIL_FAILED``, ``AUTH_RATE_LIMITED``,
``WEBAUTHN_CREDENTIAL_REGISTERED``, ``WEBAUTHN_CREDENTIAL_REVOKED``, ``WEBAUTHN_CREDENTIAL_DELETED``,
``WEBAUTHN_VERIFY_SUCCESS``, ``WEBAUTHN_VERIFY_FAILURE``. Un acceso sin contrasena con llave se
registra como ``LOGIN_SUCCESS``/``LOGIN_FAILURE`` con ``method=webauthn`` en el detalle.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.db.models import AuditLog


def log_action(
    db: Session,
    username: str | None,
    action: str,
    success: bool,
    ip_address: str | None = None,
    details: str | None = None,
) -> None:
    """
    Crea y persiste de forma inmediata (con commit) un nuevo registro en la
    tabla ``audit_log``.

    Se hace commit dentro de esta misma funcion, en lugar de dejar el
    registro pendiente en la sesion para que lo confirme otro codigo mas
    adelante, precisamente porque un registro de auditoria debe sobrevivir
    incluso si la operacion de negocio que lo origino termina fallando o
    haciendo rollback mas tarde en la misma peticion: por ejemplo, un intento
    de login fallido (``LOGIN_FAILURE``) debe quedar registrado aunque, por
    definicion, no se cree ninguna sesion ni ningun otro efecto secundario
    en esa peticion.

    ``username`` acepta ``None`` porque hay eventos (por ejemplo, un intento
    de login con un nombre de usuario que ni siquiera existe en LDAP) en los
    que puede no ser posible, o no ser prudente, confirmar la identidad de
    quien realizo la accion; aun asi el evento debe quedar registrado con la
    IP de origen para permitir su analisis.

    Args:
        db: Sesion de SQLAlchemy activa en la que persistir el registro.
        username: Nombre de usuario afectado por la accion, o ``None`` si no
            se puede determinar (por ejemplo, usuario inexistente en LDAP).
        action: Tipo de accion auditada (ver constantes de referencia en el
            docstring de este modulo).
        success: Si la accion se completo correctamente o no.
        ip_address: Direccion IP del cliente que origino la accion, si se
            conoce.
        details: Informacion adicional en texto libre (por ejemplo, el
            motivo concreto de un fallo), si procede.
    """
    record = AuditLog(
        username=username,
        action=action,
        success=success,
        ip_address=ip_address,
        details=details,
        created_at=utcnow(),
    )

    db.add(record)
    db.commit()


def count_recent_actions_by_ip(db: Session, action: str, ip_address: str, since: datetime) -> int:
    """
    Cuenta cuantos registros de ``audit_log`` existen para una ``action`` e ``ip_address``
    concretas desde el instante ``since``.

    Pensado para limitacion de tasa (*rate limiting*) por IP de origen, en particular en
    ``POST /api/v1/auth/password-reset/request`` (ver ``app.routers.password_reset``): a
    diferencia de un contador por ``username`` (que solo tiene sentido cuando la solicitud
    coincide con un usuario real en LDAP), este conteo por IP funciona igual de bien tanto si la
    solicitud coincidio con un email existente como si no -- de ahi que ese endpoint registre
    siempre una entrada de auditoria con la accion ``PASSWORD_RESET_REQUESTED``, exista o no el
    email, para poder aplicar este limite tambien contra intentos de enumeracion de cuentas con
    emails inventados.

    Args:
        db: Sesion de SQLAlchemy activa.
        action: Tipo de accion auditada a contar (ver constantes de referencia en el docstring
            del modulo).
        ip_address: Direccion IP de origen a filtrar.
        since: Instante (UTC) a partir del cual contar registros (inclusive).

    Returns:
        Numero de registros que cumplen los tres filtros.
    """
    return (
        db.query(func.count(AuditLog.id))
        .filter(
            AuditLog.action == action,
            AuditLog.ip_address == ip_address,
            AuditLog.created_at >= since,
        )
        .scalar()
        or 0
    )
