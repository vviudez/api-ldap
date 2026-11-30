"""
Primitivas criptograficas y de generacion de secretos usadas por el resto de servicios.

Este modulo NO conoce la base de datos ni la configuracion de la aplicacion: es
deliberadamente una capa de utilidades puras (funciones sin estado) para que
``app.services.apikey_service`` y ``app.services.session_service`` puedan
apoyarse en ella sin acoplarse a detalles de persistencia.

Dos ideas de diseno recorren todo el modulo:

1. **Nunca se almacena un secreto en claro.** Tanto las API keys como los
   tokens de sesion se generan con alta entropia (``secrets``, el modulo
   recomendado por la libreria estandar de Python para fines criptograficos,
   a diferencia de ``random``) y solo se persiste su HASH. El valor en claro
   se muestra al usuario una unica vez (en el momento de creacion) y despues
   se pierde para siempre; si se pierde, hay que revocar y crear uno nuevo.

2. **El hash se calcula con HMAC-SHA256 usando un "pepper" secreto de la
   aplicacion** (``security.secret_key`` de la configuracion), en lugar de un
   simple SHA256 sin clave. Un hash SHA256 corriente de un secreto de alta
   entropia ya seria dificil de romper por fuerza bruta, pero usar HMAC con
   una clave que solo conoce el servidor (el "pepper") anade una capa extra:
   aunque un atacante consiguiera una copia completa de la base de datos
   (con todos los ``key_hash``/``token_hash``), no podria validar ni forzar
   esos hashes sin conocer ademas el "pepper", que nunca se guarda en la
   base de datos. Ademas, HMAC evita ciertas debilidades teoricas de
   construir hashes concatenando manualmente clave+mensaje.

   La comparacion de un secreto recibido contra el hash almacenado se hace
   siempre con ``hmac.compare_digest`` en lugar de ``==``. La razon es que
   ``==`` en Python compara cadenas byte a byte y se detiene en la primera
   diferencia, por lo que el tiempo de ejecucion de la comparacion "filtra"
   informacion sobre cuantos caracteres iniciales coinciden (ataque de
   temporizacion o "timing attack"). ``hmac.compare_digest`` esta
   implementada para tardar un tiempo constante independientemente de en que
   posicion difieran las cadenas, eliminando ese canal de fuga de
   informacion.

Ademas de lo anterior, este modulo tambien implementa TOTP (RFC 6238, contrasenas de un solo uso
basadas en tiempo) para el dominio de semillas de autoservicio (ver
``app.services.totp_service``). TOTP es un caso distinto de los dos anteriores: la semilla NO
puede guardarse como un simple hash, porque verificar un codigo exige poder recalcular
HMAC(semilla, contador_de_tiempo) en cada intento -- hace falta recuperar la semilla en claro,
no solo compararla. Por eso se cifra (no se hashea) con :func:`encrypt_totp_secret`, usando
"Fernet" (de la libreria ``cryptography``: AES-128-CBC + HMAC-SHA256 autenticado) con una clave
derivada del mismo "pepper" (``security.secret_key``) que protege el resto de secretos de este
modulo.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import parse_qs, quote, urlparse

from cryptography.fernet import Fernet, InvalidToken

# Numero de bytes de entropia aleatoria usados para generar el secreto de una
# API key. 32 bytes (256 bits) es un margen muy amplio de seguridad: con
# codificacion urlsafe-base64 se traduce en unos 43 caracteres imprimibles.
_API_KEY_SECRET_BYTES = 32

# Numero de bytes aleatorios que forman la parte "id" (publica y corta) de
# una API key. 4 bytes = 8 caracteres hexadecimales, con el formato de
# ejemplo del contrato del proyecto (p. ej. "9f3a2b1c").
_API_KEY_SHORT_ID_BYTES = 4

# Numero de bytes de entropia aleatoria usados para el token de sesion. 48
# bytes (384 bits) es deliberadamente mas generoso que el minimo necesario,
# ya que el token de sesion viaja en una cookie y conviene que sea imposible
# de adivinar durante toda la vida (potencialmente larga) de la sesion.
_SESSION_TOKEN_BYTES = 48


def generate_api_key_secret() -> str:
    """
    Genera la parte "secreta" de una API key: una cadena aleatoria de alta
    entropia, apta para ser usada como credencial de larga duracion.

    Se usa ``secrets.token_urlsafe``, que internamente utiliza
    ``os.urandom`` (una fuente de aleatoriedad criptograficamente segura del
    sistema operativo), en lugar del modulo ``random`` de proposito general,
    que NO es seguro para fines criptograficos.

    Returns:
        Cadena aleatoria codificada en base64 URL-safe (sin caracteres que
        requieran escape en una URL), de longitud aproximada 43 caracteres.
    """
    return secrets.token_urlsafe(_API_KEY_SECRET_BYTES)


def build_api_key(prefix: str) -> tuple[str, str, str]:
    """
    Construye una nueva API key completa junto con sus dos componentes.

    Formato elegido (reconocible y facilmente parseable por
    :func:`parse_api_key`)::

        <prefix><id_corto>.<secreto>

    Por ejemplo, con ``prefix="apk_"``: ``apk_9f3a2b1c.k3f9A-9dqP...``

    Nota de diseno: el identificador publico corto (``key_id``) ya incluye el
    prefijo (asi es como se almacena en la columna ``api_keys.key_id``, ver
    el comentario de ejemplo "apk_9f3a2b1c" en el esquema de base de datos).
    El separador ``"."`` entre el ``key_id`` y el secreto no puede aparecer
    dentro de ninguno de los dos componentes (el id corto es hexadecimal y el
    secreto es base64 URL-safe, que no usa el punto), por lo que
    ``full_key.partition(".")`` siempre permite recuperar ambas partes sin
    ambiguedad.

    Args:
        prefix: Prefijo configurado para las API keys de la aplicacion
            (``security.api_key.prefix``, tipicamente ``"apk_"``).

    Returns:
        Tupla ``(full_key, key_id, secret_part)`` donde:
          - ``full_key`` es el valor completo que se entrega al usuario y que
            este debera usar como credencial (cabecera ``X-API-Key``). Solo
            se puede ver en el momento de la creacion.
          - ``key_id`` es el identificador publico y corto, el que se
            almacena en claro en base de datos (columna ``key_id``).
          - ``secret_part`` es el secreto en claro; nunca se almacena, solo
            se usa para calcular su hash con :func:`hash_secret` antes de
            persistirlo.
    """
    short_id = secrets.token_hex(_API_KEY_SHORT_ID_BYTES)
    key_id = f"{prefix}{short_id}"
    secret_part = generate_api_key_secret()
    full_key = f"{key_id}.{secret_part}"
    return full_key, key_id, secret_part


def parse_api_key(full_key: str, prefix: str) -> tuple[str, str] | None:
    """
    Descompone una API key completa (tal y como la envia el cliente) en sus
    dos componentes: ``key_id`` y ``secret_part``.

    Es la operacion inversa de :func:`build_api_key`. Se usa desde
    ``ApiKeyService.validate_api_key`` para localizar el registro en base de
    datos por ``key_id`` (busqueda barata, indexada) antes de verificar el
    secreto con :func:`verify_secret` (operacion criptografica).

    Args:
        full_key: Valor completo recibido del cliente, tipicamente desde la
            cabecera ``X-API-Key``.
        prefix: Prefijo configurado para las API keys de la aplicacion, usado
            para validar que el ``key_id`` tiene la forma esperada.

    Returns:
        Tupla ``(key_id, secret_part)`` si ``full_key`` tiene el formato
        esperado (``<prefix><id_corto>.<secreto>``, ambas partes no vacias y
        el ``key_id`` empieza por ``prefix``), o ``None`` si el valor
        recibido esta vacio, mal formado o no corresponde a este prefijo (por
        ejemplo, porque el cliente ha enviado basura o una credencial de otro
        tipo).
    """
    if not full_key or "." not in full_key:
        return None

    key_id, _separator, secret_part = full_key.partition(".")

    if not key_id or not secret_part:
        return None

    if not key_id.startswith(prefix):
        return None

    return key_id, secret_part


def hash_secret(secret: str, pepper: str) -> str:
    """
    Calcula el HMAC-SHA256 (en hexadecimal) de un secreto usando ``pepper``
    como clave.

    Este es el valor que se persiste en base de datos (columnas
    ``api_keys.key_hash`` y ``user_sessions.token_hash``); el ``secret``
    en claro nunca se guarda. Ver el docstring del modulo para la
    justificacion de usar HMAC con pepper en lugar de un hash sin clave.

    Args:
        secret: Valor en claro a proteger (el ``secret_part`` de una API key,
            o el token de sesion completo).
        pepper: Clave secreta compartida por toda la aplicacion
            (``security.secret_key`` de la configuracion). Debe mantenerse
            fuera del control de versiones y fuera de la base de datos.

    Returns:
        Digest HMAC-SHA256 codificado en hexadecimal (64 caracteres).
    """
    return hmac.new(
        key=pepper.encode("utf-8"),
        msg=secret.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


def verify_secret(secret: str, hashed: str, pepper: str) -> bool:
    """
    Comprueba si ``secret`` corresponde al hash almacenado ``hashed``.

    Recalcula el HMAC-SHA256 de ``secret`` con el mismo ``pepper`` y compara
    el resultado contra ``hashed`` usando ``hmac.compare_digest``, que realiza
    la comparacion en tiempo constante para evitar ataques de temporizacion
    (ver docstring del modulo).

    Args:
        secret: Valor en claro recibido del cliente, a verificar.
        hashed: Hash almacenado en base de datos contra el que se compara.
        pepper: Misma clave secreta (``security.secret_key``) usada al
            calcular ``hashed`` originalmente con :func:`hash_secret`.

    Returns:
        ``True`` si el secreto es correcto, ``False`` en caso contrario.
    """
    computed = hash_secret(secret, pepper)
    return hmac.compare_digest(computed, hashed)


def generate_session_token() -> str:
    """
    Genera un token de sesion aleatorio de alta entropia, para ser entregado
    al navegador dentro de una cookie (ver ``api.session`` en la
    configuracion) y cuyo hash se persiste en ``user_sessions.token_hash``.

    Igual que con las API keys, se usa ``secrets.token_urlsafe`` (fuente de
    aleatoriedad criptograficamente segura) y nunca se guarda el valor en
    claro en base de datos, solo su HMAC-SHA256 (ver :func:`hash_secret`).

    Returns:
        Cadena aleatoria codificada en base64 URL-safe, apta para viajar
        directamente como valor de una cookie.
    """
    return secrets.token_urlsafe(_SESSION_TOKEN_BYTES)


# =============================================================================
# TOTP (RFC 6238) / HOTP (RFC 4226)
# =============================================================================
#
# Ver el docstring del modulo para la diferencia clave frente a las dos secciones anteriores
# (API keys/tokens de sesion): aqui el secreto se CIFRA (reversible), no se hashea, porque la
# verificacion necesita recuperarlo en claro.

# Tamano en bytes de una semilla TOTP nueva, por algoritmo HMAC. Se usa el tamano de bloque
# nativo de cada funcion hash subyacente (20 bytes = 160 bits para SHA1, 32 bytes = 256 bits
# para SHA256, 64 bytes = 512 bits para SHA512): es el tamano de semilla recomendado por RFC
# 4226 (seccion 4, R6) para cada algoritmo, ya que una semilla mas corta que el propio digest no
# aporta seguridad adicional al HMAC.
_TOTP_SECRET_BYTES: dict[str, int] = {
    "SHA1": 20,
    "SHA256": 32,
    "SHA512": 64,
}

# Funcion hash subyacente de cada algoritmo HMAC soportado. Las claves deben coincidir
# exactamente con los valores admitidos por ``TotpSeed.algorithm`` (ver app.db.models) y con
# ``SecurityTotpConfig.default_algorithm`` (ver app.config).
_TOTP_HASH_ALGORITHMS: dict[str, "hashlib._Hash"] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def generate_totp_secret(algorithm: str = "SHA1") -> bytes:
    """
    Genera una semilla TOTP aleatoria de alta entropia, del tamano recomendado para el
    algoritmo HMAC indicado (ver :data:`_TOTP_SECRET_BYTES`).

    Igual que el resto de generadores de este modulo, usa ``secrets.token_bytes`` (fuente de
    aleatoriedad criptograficamente segura del sistema operativo), nunca el modulo ``random``.

    Args:
        algorithm: Algoritmo HMAC para el que se dimensiona la semilla: ``"SHA1"`` (por
            defecto), ``"SHA256"`` o ``"SHA512"``.

    Returns:
        Semilla aleatoria en bytes, lista para cifrarse con :func:`encrypt_totp_secret` antes de
        persistirla.

    Raises:
        ValueError: si ``algorithm`` no es uno de los soportados.
    """
    try:
        size = _TOTP_SECRET_BYTES[algorithm]
    except KeyError:
        raise ValueError(f"Algoritmo TOTP no soportado: {algorithm!r}") from None
    return secrets.token_bytes(size)


def base32_encode_totp_secret(secret: bytes) -> str:
    """
    Codifica una semilla TOTP en Base32 sin relleno ('='), la representacion estandar que
    esperan las aplicaciones autenticadoras (tanto para introducirla manualmente como dentro de
    una URI ``otpauth://``, ver :func:`build_totp_otpauth_uri`).

    Args:
        secret: Semilla en claro, tal como la devuelve :func:`generate_totp_secret` o
            :func:`decrypt_totp_secret`.

    Returns:
        Cadena Base32 en mayusculas, sin caracteres de relleno ``'='``.
    """
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def build_totp_otpauth_uri(
    secret: bytes,
    username: str,
    issuer: str,
    algorithm: str = "SHA1",
    digits: int = 6,
    period_seconds: int = 30,
) -> str:
    """
    Construye la URI ``otpauth://totp/...`` estandar (sin RFC formal propio, pero de facto
    universalmente soportada por Google Authenticator, Microsoft Authenticator, Authy, etc.)
    para dar de alta una semilla TOTP nueva, tipicamente codificada como codigo QR por el
    cliente que consuma esta API.

    IMPORTANTE: esta URI contiene la semilla en claro (Base32, via
    :func:`base32_encode_totp_secret`): es tan sensible como la propia semilla y, exactamente
    igual que ``full_key`` en :func:`build_api_key`, solo debe mostrarse al usuario en el
    momento de la creacion (ver ``TotpService.create_seed``); nunca debe registrarse en el log
    de la aplicacion ni almacenarse en ningun sitio.

    Args:
        secret: Semilla en claro.
        username: Nombre de usuario LDAP propietario de la semilla; se incluye en la "etiqueta"
            (label) de la URI para que la aplicacion autenticadora lo muestre.
        issuer: Nombre del servicio emisor (``security.totp.issuer`` de la configuracion),
            mostrado por la aplicacion autenticadora junto al usuario.
        algorithm: Algoritmo HMAC de la semilla.
        digits: Numero de digitos del codigo generado.
        period_seconds: Duracion en segundos de cada "paso" de tiempo.

    Returns:
        URI completa ``otpauth://totp/<issuer>:<username>?secret=...&issuer=...&algorithm=...
        &digits=...&period=...``.
    """
    secret_base32 = base32_encode_totp_secret(secret)
    label = quote(f"{issuer}:{username}")
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_base32}"
        f"&issuer={quote(issuer)}"
        f"&algorithm={algorithm}"
        f"&digits={digits}"
        f"&period={period_seconds}"
    )


def parse_totp_secret_from_otpauth_uri(otpauth_uri: str) -> bytes | None:
    """
    Extrae y decodifica (Base32) el parametro ``secret`` de una URI ``otpauth://totp/...``, tal
    como la construye :func:`build_totp_otpauth_uri`.

    Pensada UNICAMENTE para volver a comprobar, en
    ``POST /api/v1/auth/totp/seeds/{seed_id}/email`` (ver ``TotpService.
    verify_seed_secret_matches``), que quien solicita el envio por correo de una semilla conoce
    realmente su secreto en claro -- comparandolo contra el que el servidor tiene almacenado
    (cifrado) para esa fila -- y NUNCA para construir el correo a partir de esta URI: el correo
    siempre se reconstruye desde los datos canonicos ya almacenados en base de datos (algoritmo,
    digitos, periodo) y el secreto recien descifrado, nunca a partir de lo que envie el cliente.

    Args:
        otpauth_uri: Cadena recibida del cliente, en teoria una URI ``otpauth://totp/...``.

    Returns:
        La semilla en claro decodificada, o ``None`` si ``otpauth_uri`` no tiene forma de URI
        ``otpauth://`` valida, o no incluye un parametro ``secret`` decodificable en Base32.
    """
    try:
        analizada = urlparse(otpauth_uri)
        if analizada.scheme != "otpauth":
            return None

        valores_secret = parse_qs(analizada.query).get("secret")
        if not valores_secret or not valores_secret[0]:
            return None

        secret_base32 = valores_secret[0].upper()
        relleno = "=" * (-len(secret_base32) % 8)
        return base64.b32decode(secret_base32 + relleno)
    except (ValueError, binascii.Error):
        return None


def _derive_fernet_key(pepper: str) -> bytes:
    """
    Deriva una clave Fernet valida (32 bytes, codificados en Base64 URL-safe, tal como exige
    ``cryptography.fernet.Fernet``) a partir del "pepper" de la aplicacion
    (``security.secret_key``).

    ``secret_key`` es una cadena de longitud arbitraria elegida libremente por quien despliega
    la aplicacion (ver ``app.config.SecurityConfig``), asi que no puede usarse directamente como
    clave Fernet; se deriva mediante SHA-256 (que produce exactamente 32 bytes) y despues se
    codifica en Base64 URL-safe, el formato que ``Fernet.__init__`` exige.

    Args:
        pepper: ``security.secret_key`` de la configuracion ya cargada.

    Returns:
        Clave Fernet derivada, valida para pasarse a ``Fernet(...)``.
    """
    digest = hashlib.sha256(pepper.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_totp_secret(secret: bytes, pepper: str) -> str:
    """
    Cifra una semilla TOTP en claro para poder persistirla en la columna
    ``totp_seeds.secret_encrypted``.

    Usa Fernet (AES-128-CBC + HMAC-SHA256 autenticado, de la libreria ``cryptography``) con una
    clave derivada de ``pepper`` (ver :func:`_derive_fernet_key`). A diferencia de
    :func:`hash_secret`, esta operacion es reversible por diseño: la contrapartida
    :func:`decrypt_totp_secret` recupera la semilla original, algo imprescindible para poder
    verificar codigos TOTP mas adelante.

    Args:
        secret: Semilla TOTP en claro.
        pepper: Mismo "pepper" (``security.secret_key``) usado en el resto de la aplicacion.

    Returns:
        Token Fernet (cadena de texto ASCII, autocontenida: incluye IV y HMAC de autenticacion)
        listo para almacenarse tal cual en base de datos.
    """
    fernet = Fernet(_derive_fernet_key(pepper))
    return fernet.encrypt(secret).decode("ascii")


def decrypt_totp_secret(token: str, pepper: str) -> bytes:
    """
    Descifra una semilla TOTP previamente cifrada con :func:`encrypt_totp_secret`.

    Args:
        token: Valor de ``totp_seeds.secret_encrypted`` tal como esta almacenado.
        pepper: Mismo "pepper" (``security.secret_key``) usado al cifrar originalmente. Si no
            coincide (por ejemplo, tras rotar ``API_SECRET_KEY`` sin volver a cifrar las
            semillas existentes), la operacion falla: ver ``ValueError`` mas abajo.

    Returns:
        Semilla TOTP en claro.

    Raises:
        ValueError: si el token esta corrupto, ha sido manipulado, o fue cifrado con un
            "pepper" distinto del indicado (Fernet detecta cualquiera de estos casos mediante su
            HMAC de autenticacion interno y los reporta todos como ``InvalidToken``, sin
            distinguir el motivo exacto).
    """
    fernet = Fernet(_derive_fernet_key(pepper))
    try:
        return fernet.decrypt(token.encode("ascii"))
    except InvalidToken as exc:
        raise ValueError(
            "No se ha podido descifrar la semilla TOTP almacenada (token corrupto, manipulado "
            "o cifrado con un 'secret_key' distinto del actual)."
        ) from exc


def _hotp(secret: bytes, counter: int, algorithm: str, digits: int) -> str:
    """
    Calcula un codigo HOTP (RFC 4226) para un ``counter`` (contador) concreto.

    Es el bloque de construccion compartido por :func:`generate_totp` y :func:`verify_totp`:
    TOTP (RFC 6238) no es mas que HOTP donde el contador es ``tiempo_actual // periodo`` en
    lugar de un contador incremental persistido.

    Args:
        secret: Semilla en claro.
        counter: Contador de 64 bits (en TOTP, el numero de "pasos" de tiempo transcurridos
            desde el epoch Unix).
        algorithm: Algoritmo HMAC: ``"SHA1"``, ``"SHA256"`` o ``"SHA512"``.
        digits: Numero de digitos del codigo resultante.

    Returns:
        Codigo de ``digits`` cifras (con ceros a la izquierda si hiciera falta).

    Raises:
        ValueError: si ``algorithm`` no es uno de los soportados.
    """
    try:
        digestmod = _TOTP_HASH_ALGORITHMS[algorithm]
    except KeyError:
        raise ValueError(f"Algoritmo TOTP no soportado: {algorithm!r}") from None

    # El contador se codifica como un entero de 8 bytes (64 bits) en "big-endian", tal como
    # exige RFC 4226 (seccion 5.2).
    counter_bytes = struct.pack(">Q", counter)
    hmac_digest = hmac.new(secret, counter_bytes, digestmod).digest()

    # Truncamiento dinamico (RFC 4226, seccion 5.3): los ultimos 4 bits del digest indican, como
    # offset, en que posicion empiezan los 4 bytes que se convierten en el codigo numerico. El
    # bit mas significativo de esos 4 bytes se descarta (mascara 0x7FFFFFFF) para evitar
    # problemas de signo entre implementaciones.
    offset = hmac_digest[-1] & 0x0F
    truncated = hmac_digest[offset : offset + 4]
    code_int = struct.unpack(">I", truncated)[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def generate_totp(
    secret: bytes,
    algorithm: str = "SHA1",
    digits: int = 6,
    period_seconds: int = 30,
    timestamp: float | None = None,
) -> str:
    """
    Genera el codigo TOTP (RFC 6238) vigente para ``secret`` en el instante indicado.

    Pensado principalmente para los tests de este proyecto (generar el codigo "correcto" del
    instante actual para comprobar que :func:`verify_totp` lo acepta); la aplicacion en si nunca
    necesita generar un codigo, solo verificar los que introduce el usuario.

    Args:
        secret: Semilla en claro.
        algorithm: Algoritmo HMAC.
        digits: Numero de digitos del codigo.
        period_seconds: Duracion en segundos de cada "paso" de tiempo.
        timestamp: Instante Unix (segundos) para el que generar el codigo. Si es ``None``
            (el caso normal), se usa el instante actual (``time.time()``).

    Returns:
        Codigo TOTP vigente, como cadena de ``digits`` cifras.
    """
    if timestamp is None:
        timestamp = time.time()
    counter = int(timestamp // period_seconds)
    return _hotp(secret, counter, algorithm, digits)


def verify_totp(
    secret: bytes,
    token: str,
    algorithm: str = "SHA1",
    digits: int = 6,
    period_seconds: int = 30,
    valid_window: int = 1,
    timestamp: float | None = None,
    min_counter: int = 0,
) -> int | None:
    """
    Comprueba si ``token`` es un codigo TOTP valido para ``secret``, dentro de una ventana de
    ``valid_window`` "pasos" de tiempo a cada lado del instante actual (para tolerar un pequeno
    desajuste de reloj entre la aplicacion autenticadora del usuario y este servidor).

    Devuelve el CONTADOR (el "paso" de tiempo RFC 6238) que ha coincidido, en lugar de un simple
    booleano, para que el llamador (``TotpService.verify_token``) pueda aplicar proteccion
    frente a reuso ("replay"): un codigo, una vez aceptado, no debe poder volver a aceptarse
    -- ni siquiera dentro de su propia ventana de validez, mientras esta siga vigente -- para
    esa misma semilla. Por eso se rechaza directamente cualquier contador menor o igual que
    ``min_counter`` (el ultimo contador ya aceptado anteriormente para esa semilla, ver
    ``TotpSeed.last_used_counter``), antes incluso de calcular el HMAC correspondiente.

    La comparacion de cada candidato contra ``token`` usa ``hmac.compare_digest`` (tiempo
    constante), igual que :func:`verify_secret`, para no filtrar por temporizacion cuantas
    cifras iniciales del codigo recibido son correctas.

    Args:
        secret: Semilla en claro (ya descifrada con :func:`decrypt_totp_secret`).
        token: Codigo recibido del usuario, tal cual (se valida que sean solo digitos y que
            tenga la longitud ``digits`` antes de comparar nada).
        algorithm: Algoritmo HMAC de la semilla.
        digits: Numero de digitos esperado.
        period_seconds: Duracion en segundos de cada "paso" de tiempo.
        valid_window: Numero de "pasos" adicionales, a cada lado del actual, que se aceptan.
        timestamp: Instante Unix (segundos) contra el que verificar. Si es ``None`` (el caso
            normal), se usa el instante actual.
        min_counter: Contador minimo (exclusivo) admitido; cualquier candidato menor o igual se
            descarta sin comprobar. Vale ``0`` por defecto (sin historico previo).

    Returns:
        El contador de tiempo que ha coincidido (para que el llamador lo persista como nuevo
        ``last_used_counter``), o ``None`` si ``token`` no es valido para ninguno de los pasos
        de la ventana.
    """
    # isascii(): str.isdigit() acepta tambien digitos Unicode ("١٢٣٤٥٦"), con los que
    # hmac.compare_digest lanzaria TypeError (solo admite str ASCII).
    if not token or not token.isascii() or not token.isdigit() or len(token) != digits:
        return None

    if timestamp is None:
        timestamp = time.time()
    counter = int(timestamp // period_seconds)

    for offset in range(-valid_window, valid_window + 1):
        candidate_counter = counter + offset
        if candidate_counter <= min_counter:
            continue
        candidate = _hotp(secret, candidate_counter, algorithm, digits)
        if hmac.compare_digest(candidate, token):
            return candidate_counter

    return None
