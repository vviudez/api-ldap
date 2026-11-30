"""
Tests unitarios de ``app.services.totp_service.TotpService``: creacion, listado, revocacion y
verificacion de semillas TOTP.

Cada test usa un nombre de usuario DISTINTO (``totp_xxx``) en lugar de reutilizar siempre
"jdoe": la base de datos de pruebas (``db_session``) persiste durante toda la sesion de tests
sin hacer rollback entre tests (ver ``tests/conftest.py``), asi que reutilizar el mismo usuario
en varios tests de este fichero haria que las semillas creadas por un test contaminaran (por
ejemplo, al contar cuantas semillas tiene ya el usuario, o al listar su historico completo) las
aserciones de los tests que se ejecuten despues.
"""

from __future__ import annotations

import base64

import pytest
from sqlalchemy.orm import Session

from app.config import AppConfig
from app.services.security import build_totp_otpauth_uri, generate_totp
from app.services.totp_service import (
    TotpSeedLimitExceededError,
    TotpSeedSecretMismatchError,
    TotpService,
)


def _secret_en_claro_desde_base32(secret_base32: str) -> bytes:
    """Reconstruye la semilla en claro a partir del Base32 (sin relleno) devuelto por
    ``create_seed``, para poder generar un codigo TOTP "correcto" en los tests sin depender del
    reloj real ni mockear nada."""
    relleno = "=" * (-len(secret_base32) % 8)
    return base64.b32decode(secret_base32 + relleno)


def test_create_seed_persiste_el_registro_y_devuelve_la_semilla_en_claro_una_sola_vez(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)

    record, secret_base32, otpauth_uri = service.create_seed(
        "totp_create", "Google Authenticator - movil personal"
    )

    assert record.id is not None
    assert record.username == "totp_create"
    assert record.description == "Google Authenticator - movil personal"
    assert record.algorithm == "SHA1"
    assert record.digits == 6
    assert record.period_seconds == 30
    assert record.revoked is False

    # La semilla en claro (en sus dos formatos) nunca se persiste tal cual: solo se cifra.
    assert secret_base32 not in record.secret_encrypted
    assert secret_base32 in otpauth_uri
    assert otpauth_uri.startswith("otpauth://totp/")


def test_create_seed_con_algoritmo_explicito_se_respeta(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret_base32, _otpauth_uri = service.create_seed(
        "totp_create_algo", "Otra semilla", algorithm="SHA256"
    )
    assert record.algorithm == "SHA256"


def test_create_seed_respeta_el_limite_maximo_de_semillas_por_usuario(
    db_session: Session, test_settings: AppConfig
) -> None:
    # Se trabaja sobre una COPIA (model_copy) de la configuracion de pruebas, en lugar de mutar
    # "test_settings" directamente: esta ultima es la MISMA instancia cacheada (via lru_cache en
    # app.config.get_settings) que usan el resto de tests de la suite, y mutarla se filtrada al
    # resto de tests que se ejecuten despues de este.
    settings_con_limite_bajo = test_settings.model_copy(deep=True)
    settings_con_limite_bajo.security.totp.max_seeds_per_user = 2
    service = TotpService(db_session, settings_con_limite_bajo)

    service.create_seed("totp_limite", "Semilla 1")
    service.create_seed("totp_limite", "Semilla 2")

    with pytest.raises(TotpSeedLimitExceededError):
        service.create_seed("totp_limite", "Semilla 3")


def test_list_seeds_devuelve_solo_las_del_usuario_indicado_ordenadas_por_creacion_descendente(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)

    service.create_seed("totp_list", "Primera")
    service.create_seed("totp_list", "Segunda")
    service.create_seed("totp_list_otro_usuario", "No deberia aparecer")

    seeds = service.list_seeds("totp_list")

    assert [s.description for s in seeds] == ["Segunda", "Primera"]
    assert all(s.username == "totp_list" for s in seeds)


def test_revoke_seed_marca_la_semilla_como_revocada(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret, _uri = service.create_seed("totp_revoke", "Semilla a revocar")

    resultado = service.revoke_seed(record.id, "totp_revoke")

    assert resultado is True
    seeds = service.list_seeds("totp_revoke")
    assert seeds[0].revoked is True
    assert seeds[0].revoked_at is not None


def test_revoke_seed_de_otro_usuario_no_revoca_nada_proteccion_idor(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret, _uri = service.create_seed("totp_revoke_idor", "Semilla de su propietario")

    resultado = service.revoke_seed(record.id, "totp_revoke_idor_atacante")

    assert resultado is False
    seeds = service.list_seeds("totp_revoke_idor")
    assert seeds[0].revoked is False


def test_revoke_seed_inexistente_devuelve_false(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    assert service.revoke_seed(999999, "totp_revoke_inexistente") is False


def test_delete_seed_permanently_borra_la_fila_por_completo(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret, _uri = service.create_seed("totp_delete", "Semilla a eliminar")

    resultado = service.delete_seed_permanently(record.id, "totp_delete")

    assert resultado is True
    # A diferencia de revoke_seed, la fila desaparece POR COMPLETO del historico.
    assert service.list_seeds("totp_delete") == []


def test_delete_seed_permanently_funciona_tambien_sobre_una_semilla_ya_revocada(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret, _uri = service.create_seed(
        "totp_delete_revocada", "Semilla revocada y luego eliminada"
    )
    service.revoke_seed(record.id, "totp_delete_revocada")

    resultado = service.delete_seed_permanently(record.id, "totp_delete_revocada")

    assert resultado is True
    assert service.list_seeds("totp_delete_revocada") == []


def test_delete_seed_permanently_de_otro_usuario_no_borra_nada_proteccion_idor(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret, _uri = service.create_seed(
        "totp_delete_idor", "Semilla de su propietario"
    )

    resultado = service.delete_seed_permanently(record.id, "totp_delete_idor_atacante")

    assert resultado is False
    seeds = service.list_seeds("totp_delete_idor")
    assert len(seeds) == 1
    assert seeds[0].id == record.id


def test_delete_seed_permanently_inexistente_devuelve_false(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    assert service.delete_seed_permanently(999999, "totp_delete_inexistente") is False


def test_verify_token_acepta_un_codigo_generado_a_partir_de_una_semilla_activa(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, secret_base32, _uri = service.create_seed("totp_verify_ok", "Semilla valida")

    secret = _secret_en_claro_desde_base32(secret_base32)
    codigo = generate_totp(secret, algorithm=record.algorithm, digits=record.digits)

    seed_encontrada = service.verify_token("totp_verify_ok", codigo)

    assert seed_encontrada is not None
    assert seed_encontrada.id == record.id
    assert seed_encontrada.last_used_at is not None
    assert seed_encontrada.last_used_counter is not None


def test_verify_token_rechaza_un_codigo_incorrecto(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    service.create_seed("totp_verify_bad", "Semilla valida")

    assert service.verify_token("totp_verify_bad", "000000") is None


def test_verify_token_no_acepta_el_mismo_codigo_dos_veces_anti_reuso(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, secret_base32, _uri = service.create_seed("totp_verify_replay", "Semilla valida")
    secret = _secret_en_claro_desde_base32(secret_base32)
    codigo = generate_totp(secret, algorithm=record.algorithm, digits=record.digits)

    primera_verificacion = service.verify_token("totp_verify_replay", codigo)
    segunda_verificacion = service.verify_token("totp_verify_replay", codigo)

    assert primera_verificacion is not None
    assert segunda_verificacion is None


def test_verify_token_ignora_semillas_revocadas(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, secret_base32, _uri = service.create_seed(
        "totp_verify_revoked", "Semilla que se revocara"
    )
    secret = _secret_en_claro_desde_base32(secret_base32)
    codigo = generate_totp(secret, algorithm=record.algorithm, digits=record.digits)

    service.revoke_seed(record.id, "totp_verify_revoked")

    assert service.verify_token("totp_verify_revoked", codigo) is None


def test_verify_token_comprueba_entre_todas_las_semillas_del_usuario(
    db_session: Session, test_settings: AppConfig
) -> None:
    """
    Si el usuario tiene varias semillas activas, un codigo valido para CUALQUIERA de ellas debe
    aceptarse, identificando la semilla concreta que lo acepto.
    """
    service = TotpService(db_session, test_settings)
    service.create_seed("totp_verify_multi", "Semilla 1")
    record_2, secret_base32_2, _uri = service.create_seed("totp_verify_multi", "Semilla 2")
    service.create_seed("totp_verify_multi", "Semilla 3")

    secret_2 = _secret_en_claro_desde_base32(secret_base32_2)
    codigo_de_la_semilla_2 = generate_totp(
        secret_2, algorithm=record_2.algorithm, digits=record_2.digits
    )

    seed_encontrada = service.verify_token("totp_verify_multi", codigo_de_la_semilla_2)

    assert seed_encontrada is not None
    assert seed_encontrada.id == record_2.id
    assert seed_encontrada.description == "Semilla 2"


def test_verify_seed_secret_matches_acepta_el_otpauth_uri_correcto(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret_base32, otpauth_uri = service.create_seed("totp_email_ok", "Semilla a enviar")

    resultado = service.verify_seed_secret_matches(record.id, "totp_email_ok", otpauth_uri)

    assert resultado is not None
    seed_devuelta, _secret = resultado
    assert seed_devuelta.id == record.id


def test_verify_seed_secret_matches_seed_inexistente_devuelve_none(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    resultado = service.verify_seed_secret_matches(999999, "totp_email_inexistente", "otpauth://totp/x?secret=AAAA")
    assert resultado is None


def test_verify_seed_secret_matches_de_otro_usuario_devuelve_none_proteccion_idor(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret_base32, otpauth_uri = service.create_seed(
        "totp_email_idor", "Semilla de su propietario"
    )

    resultado = service.verify_seed_secret_matches(
        record.id, "totp_email_idor_atacante", otpauth_uri
    )

    assert resultado is None


def test_verify_seed_secret_matches_uri_mal_formada_lanza_mismatch(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, _secret_base32, _uri = service.create_seed("totp_email_malformada", "Semilla")

    with pytest.raises(TotpSeedSecretMismatchError):
        service.verify_seed_secret_matches(record.id, "totp_email_malformada", "esto no es una uri")


def test_verify_seed_secret_matches_secreto_de_otra_semilla_lanza_mismatch(
    db_session: Session, test_settings: AppConfig
) -> None:
    """
    Un 'otpauth_uri' sintacticamente valido pero con el secreto de OTRA semilla (incluso del
    mismo usuario) debe rechazarse: es exactamente el escenario que esta comprobacion existe
    para evitar (que el endpoint de envio por correo se use como un "enviame lo que sea a mi
    correo" arbitrario).
    """
    service = TotpService(db_session, test_settings)
    record_1, _secret_1, otpauth_uri_1 = service.create_seed("totp_email_cruzada", "Semilla 1")
    record_2, _secret_2, _otpauth_uri_2 = service.create_seed("totp_email_cruzada", "Semilla 2")

    with pytest.raises(TotpSeedSecretMismatchError):
        service.verify_seed_secret_matches(record_2.id, "totp_email_cruzada", otpauth_uri_1)


def test_verify_seed_secret_matches_devuelve_el_secreto_ya_descifrado(
    db_session: Session, test_settings: AppConfig
) -> None:
    service = TotpService(db_session, test_settings)
    record, secret_base32, otpauth_uri = service.create_seed("totp_email_secreto", "Semilla")

    resultado = service.verify_seed_secret_matches(record.id, "totp_email_secreto", otpauth_uri)

    assert resultado is not None
    seed_devuelta, secret_devuelto = resultado
    assert seed_devuelta.id == record.id
    assert secret_devuelto == _secret_en_claro_desde_base32(secret_base32)
    # El secreto devuelto, reconstruido en una URI canonica, debe ser funcionalmente equivalente
    # (mismo algoritmo/digitos/periodo) al que se uso para crear la semilla.
    otpauth_reconstruida = build_totp_otpauth_uri(
        secret_devuelto,
        username="totp_email_secreto",
        issuer=test_settings.security.totp.issuer,
        algorithm=seed_devuelta.algorithm,
        digits=seed_devuelta.digits,
        period_seconds=seed_devuelta.period_seconds,
    )
    assert f"secret={secret_base32}" in otpauth_reconstruida
