"""
Tests unitarios de las primitivas TOTP/HOTP y de cifrado de semillas de
``app.services.security`` (``generate_totp_secret``, ``base32_encode_totp_secret``,
``build_totp_otpauth_uri``, ``encrypt_totp_secret``/``decrypt_totp_secret``, ``generate_totp`` y
``verify_totp``).

La correccion del algoritmo HOTP/TOTP en si (``_hotp``, usado por ``generate_totp`` y
``verify_totp``) se comprueba contra los vectores de prueba OFICIALES de RFC 6238 (Apendice B),
no solo por autoconsistencia (generar y despues verificar el mismo codigo): as[i] se detectaria
un error de implementacion que "generar" y "verificar" compartieran por sintoma (por ejemplo, un
byte-order o truncamiento incorrecto que ambas funciones repitieran igual).
"""

from __future__ import annotations

import pytest

from app.services.security import (
    base32_encode_totp_secret,
    build_totp_otpauth_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp,
    generate_totp_secret,
    verify_totp,
)

# -----------------------------------------------------------------------------
# Vectores de prueba oficiales de RFC 6238 (Apendice B: "Test Vectors").
# -----------------------------------------------------------------------------
# Las semillas de prueba de RFC 6238 son, para cada algoritmo, la cadena ASCII "1234567890"
# repetida y truncada a la longitud nativa del algoritmo (20/32/64 bytes): se construyen aqui
# programaticamente en lugar de transcribirlas a mano, para no arriesgar un error de copia.
_RFC6238_SEED_SHA1 = ("1234567890" * 2)[:20].encode("ascii")
_RFC6238_SEED_SHA256 = ("1234567890" * 4)[:32].encode("ascii")
_RFC6238_SEED_SHA512 = ("1234567890" * 7)[:64].encode("ascii")

# (algoritmo, timestamp en segundos, codigo TOTP esperado de 8 digitos) para T=59s (T=1 paso de
# tiempo de 30s), tal como los publica la tabla de RFC 6238 Apendice B.
_RFC6238_VECTORS = [
    ("SHA1", _RFC6238_SEED_SHA1, 59, "94287082"),
    ("SHA256", _RFC6238_SEED_SHA256, 59, "46119246"),
    ("SHA512", _RFC6238_SEED_SHA512, 59, "90693936"),
]


@pytest.mark.parametrize("algorithm, seed, timestamp, expected_code", _RFC6238_VECTORS)
def test_generate_totp_coincide_con_los_vectores_oficiales_de_rfc_6238(
    algorithm: str, seed: bytes, timestamp: int, expected_code: str
) -> None:
    """``generate_totp`` debe reproducir EXACTAMENTE los codigos de la tabla de RFC 6238."""
    codigo = generate_totp(seed, algorithm=algorithm, digits=8, period_seconds=30, timestamp=timestamp)
    assert codigo == expected_code


@pytest.mark.parametrize("algorithm, seed, timestamp, expected_code", _RFC6238_VECTORS)
def test_verify_totp_acepta_los_vectores_oficiales_de_rfc_6238(
    algorithm: str, seed: bytes, timestamp: int, expected_code: str
) -> None:
    """``verify_totp`` debe aceptar esos mismos codigos oficiales como validos."""
    contador = verify_totp(
        seed, expected_code, algorithm=algorithm, digits=8, period_seconds=30, timestamp=timestamp
    )
    assert contador == timestamp // 30


# -----------------------------------------------------------------------------
# generate_totp_secret / base32_encode_totp_secret / build_totp_otpauth_uri
# -----------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm, expected_bytes", [("SHA1", 20), ("SHA256", 32), ("SHA512", 64)])
def test_generate_totp_secret_devuelve_el_tamano_correcto_por_algoritmo(
    algorithm: str, expected_bytes: int
) -> None:
    secret = generate_totp_secret(algorithm)
    assert isinstance(secret, bytes)
    assert len(secret) == expected_bytes


def test_generate_totp_secret_algoritmo_no_soportado_lanza_value_error() -> None:
    with pytest.raises(ValueError):
        generate_totp_secret("MD5")


def test_generate_totp_secret_dos_llamadas_devuelven_valores_distintos() -> None:
    """Comprobacion basica de entropia: dos semillas generadas no deben coincidir."""
    assert generate_totp_secret("SHA1") != generate_totp_secret("SHA1")


def test_base32_encode_totp_secret_no_incluye_relleno() -> None:
    codificado = base32_encode_totp_secret(b"12345678901234567890")
    assert "=" not in codificado
    assert codificado == codificado.upper()


def test_build_totp_otpauth_uri_incluye_todos_los_parametros() -> None:
    secret = _RFC6238_SEED_SHA1
    uri = build_totp_otpauth_uri(
        secret,
        username="jperez",
        issuer="API LDAP",
        algorithm="SHA1",
        digits=6,
        period_seconds=30,
    )
    assert uri.startswith("otpauth://totp/")
    assert f"secret={base32_encode_totp_secret(secret)}" in uri
    assert "algorithm=SHA1" in uri
    assert "digits=6" in uri
    assert "period=30" in uri
    assert "jperez" in uri


# -----------------------------------------------------------------------------
# encrypt_totp_secret / decrypt_totp_secret
# -----------------------------------------------------------------------------


def test_encrypt_y_decrypt_totp_secret_son_operaciones_inversas() -> None:
    secret = generate_totp_secret("SHA1")
    cifrado = encrypt_totp_secret(secret, pepper="pepper-de-pruebas")
    assert secret not in cifrado.encode("ascii", errors="ignore")
    descifrado = decrypt_totp_secret(cifrado, pepper="pepper-de-pruebas")
    assert descifrado == secret


def test_decrypt_totp_secret_con_pepper_incorrecto_lanza_value_error() -> None:
    secret = generate_totp_secret("SHA1")
    cifrado = encrypt_totp_secret(secret, pepper="pepper-correcto")
    with pytest.raises(ValueError):
        decrypt_totp_secret(cifrado, pepper="pepper-incorrecto")


def test_decrypt_totp_secret_token_corrupto_lanza_value_error() -> None:
    with pytest.raises(ValueError):
        decrypt_totp_secret("esto-no-es-un-token-fernet-valido", pepper="cualquier-pepper")


# -----------------------------------------------------------------------------
# verify_totp: ventana de validez, anti-reuso y validacion de formato
# -----------------------------------------------------------------------------


def test_verify_totp_rechaza_un_codigo_incorrecto() -> None:
    secret = generate_totp_secret("SHA1")
    assert verify_totp(secret, "000000", digits=6, period_seconds=30, timestamp=1000) is None


@pytest.mark.parametrize("token", ["12345", "1234567", "12a456", "", "  1234"])
def test_verify_totp_rechaza_tokens_con_formato_invalido(token: str) -> None:
    secret = generate_totp_secret("SHA1")
    assert verify_totp(secret, token, digits=6, period_seconds=30, timestamp=1000) is None


def test_verify_totp_acepta_el_codigo_del_paso_anterior_dentro_de_la_ventana() -> None:
    secret = generate_totp_secret("SHA1")
    codigo_paso_anterior = generate_totp(secret, digits=6, period_seconds=30, timestamp=1000 - 30)
    contador = verify_totp(
        secret, codigo_paso_anterior, digits=6, period_seconds=30, valid_window=1, timestamp=1000
    )
    assert contador == (1000 - 30) // 30


def test_verify_totp_rechaza_un_codigo_fuera_de_la_ventana_de_validez() -> None:
    secret = generate_totp_secret("SHA1")
    codigo_lejano = generate_totp(secret, digits=6, period_seconds=30, timestamp=1000 - 300)
    contador = verify_totp(
        secret, codigo_lejano, digits=6, period_seconds=30, valid_window=1, timestamp=1000
    )
    assert contador is None


def test_verify_totp_rechaza_un_contador_ya_usado_anteriormente_anti_reuso() -> None:
    """
    Un codigo cuyo contador coincide con ``min_counter`` (el ultimo ya aceptado para esa
    semilla) debe rechazarse, aunque siga siendo temporalmente valido: es la proteccion frente
    a reuso que aplica ``TotpService.verify_token`` a traves de ``TotpSeed.last_used_counter``.
    """
    secret = generate_totp_secret("SHA1")
    codigo = generate_totp(secret, digits=6, period_seconds=30, timestamp=1000)
    contador_del_codigo = 1000 // 30

    # Se acepta la primera vez (sin historico previo).
    assert (
        verify_totp(secret, codigo, digits=6, period_seconds=30, timestamp=1000, min_counter=0)
        == contador_del_codigo
    )

    # Ya no se acepta una segunda vez, pasando como min_counter el contador recien aceptado.
    assert (
        verify_totp(
            secret,
            codigo,
            digits=6,
            period_seconds=30,
            timestamp=1000,
            min_counter=contador_del_codigo,
        )
        is None
    )


def test_verify_totp_algoritmo_no_soportado_lanza_value_error() -> None:
    secret = generate_totp_secret("SHA1")
    with pytest.raises(ValueError):
        verify_totp(secret, "123456", algorithm="MD5", digits=6, period_seconds=30, timestamp=1000)
