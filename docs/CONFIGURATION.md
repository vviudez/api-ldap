# Configuracion

La configuracion de la aplicacion vive **fuera del codigo**, en un fichero YAML
(`config/config.yaml`), que se carga en tiempo de ejecucion mediante `app.config.load_config()`
y se valida contra un conjunto de modelos Pydantic v2 (ver `app/config.py`). El repositorio
incluye una plantilla, `config/config.example.yaml`, orientada a produccion, que sirve como
punto de partida para crear `config/config.yaml` (fichero real, excluido de control de versiones
mediante `.gitignore`).

La configuracion se accede desde el resto de la aplicacion exclusivamente a traves de
`app.config.get_settings()`, funcion cacheada en memoria (`functools.lru_cache`) durante toda la
vida del proceso, y pensada para usarse como dependencia de FastAPI
(`Depends(get_settings)`).

## Interpolacion de variables de entorno (`${VAR}`)

Cualquier valor de tipo cadena dentro del YAML puede contener una referencia con la sintaxis
`${NOMBRE_VAR}`. En el momento de cargar la configuracion (`load_config`), cada una de estas
referencias se sustituye por el valor de la variable de entorno correspondiente
(`os.environ`). Este mecanismo es la unica forma admitida de introducir secretos
(contrasenas, claves) en la configuracion: **nunca deben escribirse en claro** dentro de
`config/config.yaml`.

Detalles relevantes de la implementacion (`app/config.py`):

- La resolucion es **recursiva**: recorre todo el arbol del YAML (diccionarios, listas y
  cadenas), no solo el nivel raiz.
- Antes de resolver las variables, se ejecuta `python-dotenv` (`load_dotenv()`) al importar el
  modulo, de forma que un fichero `.env` presente en el directorio de trabajo del proceso
  quede tambien disponible en `os.environ`. En produccion, normalmente las variables ya vienen
  inyectadas por el entorno de ejecucion (systemd, contenedor, orquestador) y no existe fichero
  `.env`, lo cual no supone ningun problema.
- Si una referencia `${VAR}` no tiene una variable de entorno definida, la carga de la
  configuracion falla con un `ConfigError` explicito, indicando el nombre de la variable que
  falta. La aplicacion no arranca con una configuracion a medio resolver.
- `${VAR:-valor}` (misma sintaxis que el shell y docker compose) usa `valor` si la variable no
  esta definida o esta vacia, en lugar de fallar. Asi un ajuste puede cambiarse desde el
  `docker-compose.yml`/`.env` sin que la variable sea obligatoria, por ejemplo
  `max_attempts: "${AUTH_RATE_LIMIT_MAX_ATTEMPTS:-3}"`. El resultado es siempre texto; Pydantic lo
  convierte al tipo del campo (`"3"` -> `3`, `"true"` -> `true`).

Las variables de entorno usadas por la plantilla de configuracion son:

| Variable             | Referenciada en                         | Descripcion                                                  |
|-----------------------|------------------------------------------|----------------------------------------------------------------|
| `API_SECRET_KEY`      | `security.secret_key`                   | Pepper para los HMAC-SHA256 de API keys, tokens de sesion y tokens de restablecimiento de contrasena. |
| `LDAP_BIND_PASSWORD`  | `ldap.bind_password`                    | Contrasena de la cuenta de servicio LDAP.                     |
| `DB_PASSWORD`         | `database.mariadb.password` / `database.postgresql.password` | Contrasena del usuario de aplicacion de base de datos. |
| `SMTP_PASSWORD`       | `smtp.password`                         | Contrasena de la cuenta del servidor SMTP, usada solo para el correo de restablecimiento de contrasena. Puede dejarse vacia si el servidor SMTP no exige autenticacion. |
| `LDAP_PASSWORD_RESET_BIND_PASSWORD` | `ldap.password_reset_bind_password` (opcional) | Contrasena de una cuenta de servicio LDAP DEDICADA para forzar restablecimientos de contrasena de terceros. Si no se define, se reutiliza `LDAP_BIND_PASSWORD`. |

Y, opcionales (con valor por defecto, via `${VAR:-defecto}` en `config.example.yaml`):

| Variable                          | Referenciada en                            | Por defecto |
|-----------------------------------|---------------------------------------------|-------------|
| `AUTH_RATE_LIMIT_ENABLED`         | `security.auth_rate_limit.enabled`         | `true`      |
| `AUTH_RATE_LIMIT_MAX_ATTEMPTS`    | `security.auth_rate_limit.max_attempts`    | `3`         |
| `AUTH_RATE_LIMIT_IP_MAX_ATTEMPTS` | `security.auth_rate_limit.ip_max_attempts` | `30`        |
| `AUTH_RATE_LIMIT_LOCKOUT_SECONDS` | `security.auth_rate_limit.lockout_seconds` | `60`        |
| `AUTH_RATE_LIMIT_PROGRESSIVE`     | `security.auth_rate_limit.progressive_lockout` | `false` |
| `AUTH_RATE_LIMIT_MAX_LOCKOUT_SECONDS` | `security.auth_rate_limit.max_lockout_seconds` | `3600` |
| `API_TRUSTED_PROXIES`             | `api.trusted_proxies`                      | `*`         |
| `LDAP_VERIFY_CERTIFICATE`         | `ldap.verify_certificate`                  | `false`     |
| `LDAP_CA_CERTS_FILE`              | `ldap.ca_certs_file`                       | *(vacia)*   |
| `SMTP_VERIFY_CERTIFICATE`         | `smtp.verify_certificate`                  | `false`     |
| `SMTP_CA_CERTS_FILE`              | `smtp.ca_certs_file`                       | *(vacia)*   |

Ver `.env.example` para la plantilla de estas variables.

## Ruta del fichero de configuracion

`app.config.get_settings()` lee la ruta del fichero de configuracion desde la variable de
entorno **`API_CONFIG_PATH`**. Si no esta definida, usa por defecto `config/config.yaml`,
relativa al directorio de trabajo (cwd) del proceso. Esto permite, por ejemplo, apuntar a un
fichero de configuracion distinto en tests o en despliegues con varias instancias.

## Seccion `api`

Configuracion general del servidor HTTP, filtrado de IPs, CORS, documentacion interactiva,
sesiones y logging.

| Clave                        | Tipo             | Descripcion                                                                          | Valor por defecto |
|-------------------------------|------------------|-----------------------------------------------------------------------------------------|--------------------|
| `host`                        | `str`            | Direccion IP en la que escucha el servidor HTTP (uvicorn).                             | `"0.0.0.0"`        |
| `port`                        | `int`            | Puerto TCP en el que escucha el servidor.                                              | `8000`             |
| `debug`                       | `bool`           | Activa mensajes de error mas detallados. Debe ser `false` en produccion.               | `false`            |
| `default_language`            | `str`            | Idioma por defecto de los mensajes de la API.                                          | `"es"`             |
| `allowed_ips`                 | `list[str]`      | Lista blanca de IPs o redes CIDR autorizadas. Vacia o ausente = permitir todas.         | `[]`                |
| `trusted_proxies`             | `list[str]` o cadena separada por comas | Proxies inversos (IPs o redes CIDR) de los que se aceptan `X-Forwarded-For`/`X-Real-IP` para conocer la IP real del cliente (auditoria, log y limite de intentos por IP). `"*"`: de cualquier origen (comportamiento anterior; cualquiera que llegue a la API sin pasar por el proxy, o a traves de un proxy que anade a `X-Forwarded-For` en lugar de sobrescribirla, puede falsear su IP). `[]` o `"none"`: nunca. Recomendado: la IP del proxy inverso. Ver [SECURITY.md](SECURITY.md#proxies-de-confianza-apitrusted_proxies). | `["*"]`             |
| `cors.enabled`                | `bool`           | Habilita el middleware de CORS.                                                        | `true`              |
| `cors.allowed_origins`        | `list[str]`      | Origenes permitidos por CORS.                                                          | `["https://localhost"]` |
| `swagger.enabled`             | `bool`           | Habilita la documentacion interactiva (Swagger UI / ReDoc / esquema OpenAPI).           | `true`              |
| `swagger.docs_url`            | `str`            | Ruta de Swagger UI.                                                                    | `"/docs"`           |
| `swagger.redoc_url`           | `str`            | Ruta de ReDoc.                                                                          | `"/redoc"`          |
| `swagger.openapi_url`         | `str`            | Ruta del esquema OpenAPI en JSON.                                                       | `"/openapi.json"`   |
| `session.cookie_name`         | `str`            | Nombre de la cookie de sesion.                                                          | `"api_session"`     |
| `session.cookie_secure`       | `bool`           | Marca la cookie como `Secure` (solo se envia por HTTPS).                               | `true`              |
| `session.cookie_httponly`     | `bool`           | Marca la cookie como `HttpOnly` (no accesible desde JavaScript).                       | `true`              |
| `session.cookie_samesite`     | `"lax"\|"strict"\|"none"` | Politica `SameSite` de la cookie de sesion.                                  | `"lax"`             |
| `session.timeout_minutes`     | `int`            | Minutos tras los cuales caduca una sesion desde su creacion.                            | `60`                |
| `logging.level`               | `str`            | Nivel de log (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). Con `DEBUG` se registra ademas el eco de las consultas SQL (instruccion y parametros) y la negociacion SMTP del envio del correo de restablecimiento de contrasena; ver la nota mas abajo. | `"INFO"`            |
| `logging.file`                | `str`            | Ruta del fichero de log (el directorio contenedor se crea automaticamente si falta).    | `"logs/api.log"`    |

> **Nota sobre `logging.level: DEBUG`**: en este nivel, `app.core.logging_config.setup_logging`
> activa el eco de SQL de SQLAlchemy (`sqlalchemy.engine`, instruccion + parametros bind) y
> `EmailService` registra paso a paso la negociacion SMTP (conexion, EHLO, STARTTLS, respuestas
> del servidor). Ambos flujos pasan por `app.core.log_redaction.SensitiveDataFilter`, que sustituye
> por `***` cualquier secreto conocido de la configuracion (contrasenas de LDAP, base de datos y
> SMTP, y `security.secret_key`) y, como red de seguridad adicional, cualquier patron
> `password=valor` o `"password": "valor"` (y equivalentes: `passwd`, `pwd`, `contrasena`,
> `secret`) que aparezca en un mensaje. El intercambio de credenciales SMTP (comando `AUTH`) y el
> cuerpo del correo (que contiene el token de restablecimiento en claro) se ocultan siempre,
> independientemente de este filtro, porque viajan en base64 y no coinciden con ningun patron de
> texto plano. Ver [SECURITY.md](SECURITY.md#logging-en-modo-debug-redaccion-de-secretos) para el
> detalle completo. Por este volumen adicional de informacion, `DEBUG` esta pensado para
> diagnostico puntual, no para uso continuado en produccion. Con independencia del nivel
> configurado, todas las lineas del log siguen siempre el mismo formato de columnas (incluida
> una columna "ip" con la IP de origen de la peticion, vacia cuando no aplica) -- ver
> [SECURITY.md](SECURITY.md#formato-uniforme-del-log-de-texto-columnas-incluidos-ip-y-puertos).

## Seccion `security`

Configuracion de seguridad general de la aplicacion.

| Clave                                  | Tipo   | Descripcion                                                                                          | Valor por defecto |
|------------------------------------------|--------|---------------------------------------------------------------------------------------------------------|--------------------|
| `secret_key`                             | `str`  | Clave secreta ("pepper") usada en los HMAC-SHA256 de API keys y tokens de sesion. **Obligatoria**, sin valor por defecto; siempre debe inyectarse via `${API_SECRET_KEY}`. | *(sin valor por defecto)* |
| `api_key.default_expiration_months`      | `int`  | Meses de vigencia por defecto de una API key nueva, si el cliente no especifica otro valor.             | `3`                 |
| `api_key.prefix`                         | `str`  | Prefijo que identifica visualmente una API key emitida por esta API (por ejemplo `"apk_9f3a2b1c..."`).  | `"apk_"`            |
| `password_policy.min_length`             | `int`  | Longitud minima exigida, a nivel de esquema (Pydantic), a la nueva contrasena en `POST /api/v1/auth/password`. Es solo una barrera minima defendible en el propio servicio: la politica real (complejidad, historico, caducidad...) la aplica siempre el directorio LDAP, que puede rechazarla igualmente aunque supere este minimo. | `8`                 |
| `password_reset.token_ttl_minutes`       | `int`  | Vigencia (minutos) del token de un solo uso emitido por `POST /api/v1/auth/password-reset/request`. | `30`                |
| `password_reset.email_attribute`         | `str`  | Atributo LDAP donde se busca el email indicado en `POST /api/v1/auth/password-reset/request`. | `"mail"`            |
| `password_reset.rate_limit_per_email`    | `int`  | Numero maximo de solicitudes de restablecimiento por email dentro de `rate_limit_window_minutes`, antes de dejar de enviar el correo (la respuesta HTTP sigue siendo 202 con el mismo mensaje generico). | `3`                 |
| `password_reset.rate_limit_per_ip`       | `int`  | Igual que el anterior, pero contado por IP de origen (cubre tambien intentos contra emails inexistentes). | `10`                |
| `password_reset.rate_limit_window_minutes` | `int` | Ventana temporal (minutos) sobre la que se aplican los dos limites anteriores.               | `15`                |
| `totp.default_algorithm`                 | `"SHA1"\|"SHA256"\|"SHA512"` | Algoritmo HMAC usado al generar una semilla nueva si la peticion no especifica uno explicitamente. `SHA1` es el mas soportado por las aplicaciones autenticadoras habituales. | `"SHA1"`            |
| `totp.digits`                             | `int`  | Numero de digitos del codigo TOTP generado/verificado.                                                  | `6`                 |
| `totp.period_seconds`                     | `int`  | Duracion, en segundos, de cada paso de tiempo TOTP.                                                      | `30`                |
| `totp.valid_window`                       | `int`  | Numero de pasos de tiempo, a cada lado del actual, aceptados ademas del exacto (tolerancia de reloj).    | `1`                 |
| `totp.max_seeds_per_user`                 | `int`  | Numero maximo de semillas (activas o revocadas) que puede acumular un mismo usuario.                     | `10`                |
| `totp.issuer`                             | `str`  | Nombre del emisor incluido en la URI `otpauth://` devuelta al crear una semilla, mostrado por la aplicacion autenticadora. | `"API LDAP"`        |
| `webauthn.enabled`                        | `bool` | Activa las llaves de seguridad FIDO2/WebAuthn (segundo factor alternativo al TOTP y acceso sin contrasena). Ver [SECURITY.md](SECURITY.md#llaves-de-seguridad-fido2webauthn). Variable `WEBAUTHN_ENABLED`. | `false`             |
| `webauthn.rp_id`                          | `str`  | Dominio al que quedan ligadas las llaves: el comun a todas las instancias de authservice y selfservice (p. ej. `midominio.com`). Obligatorio si `enabled`. Cambiarlo obliga a registrar de nuevo todas las llaves. `WEBAUTHN_RP_ID`. | `""`                |
| `webauthn.rp_name`                        | `str`  | Nombre que muestran el navegador y algunas llaves al registrar. `WEBAUTHN_RP_NAME`.                       | `"API LDAP"`        |
| `webauthn.origins`                        | `list[str]` | URLs exactas (`https://host[:puerto]`) de todas las instancias que usan las llaves, incluidas las replicas. Lista YAML o cadena separada por comas (`WEBAUTHN_ORIGINS`). Cada host debe ser `rp_id` o un subdominio suyo; solo HTTPS (http solo con `localhost`). | `[]`                |
| `webauthn.passwordless_enabled`           | `bool` | Permite entrar solo con la llave (con PIN o biometria). Con `false`, la llave solo sirve como segundo factor. `WEBAUTHN_PASSWORDLESS`. | `true`              |
| `webauthn.allowed_aaguids`                | `list[str]` | Modelos de llave (AAGUID) admitidos al registrar. Vacio = cualquiera. Con lista, se pide la attestation y se rechazan las llaves que no presentan certificado de attestation (U2F antiguas, autoatestacion...). Sin `mds_enabled` ni `attestation_root_certs_file` es una politica, no una garantia. `WEBAUTHN_ALLOWED_AAGUIDS`. | `[]`                |
| `webauthn.attestation_root_certs_file`    | `str`  | PEM con certificados raiz de attestation propios (se suman a los del MDS), para comprobar el modelo con `allowed_aaguids`. `WEBAUTHN_ATTESTATION_ROOT_CERTS_FILE`. | `null`              |
| `webauthn.mds_enabled`                    | `bool` | Usa el FIDO Metadata Service (MDS3): certificados raiz y estado de seguridad de cada modelo, firmado por la FIDO Alliance. Con `allowed_aaguids`, cada llave se valida contra las raices de su modelo; sin lista, muestra el modelo y rechaza los comprometidos. Activa tambien la peticion de attestation al registrar (si no, el navegador oculta el modelo). Necesita salida a `mds3.fidoalliance.org` y `crl.globalsign.com`. Ver [SECURITY.md](SECURITY.md#fido-metadata-service-mds3). `WEBAUTHN_MDS_ENABLED`. | `false`             |
| `webauthn.mds_url`                        | `str`  | URL del MDS (solo `https://`).                                                                           | `"https://mds3.fidoalliance.org/"` |
| `webauthn.mds_cache_file`                 | `str`  | Copia local del ultimo fichero valido, para arrancar sin red. En un volumen persistente (`/data/webauthn-mds3.jwt`). Vacio = solo en memoria. `WEBAUTHN_MDS_CACHE_FILE`. | `null`              |
| `webauthn.mds_refresh_hours`              | `int`  | Cada cuantas horas se descarga de nuevo (1-168). La FIDO Alliance lo publica ~1 vez al mes y limita las descargas repetidas. | `24`                |
| `webauthn.mds_root_cert_file`             | `str`  | PEM con la raiz que firma el MDS. Vacio = la incluida en la imagen (GlobalSign Root CA - R3). Solo hace falta si la FIDO Alliance cambia de raiz. | `null`              |
| `webauthn.mds_signer_hostname`            | `str`  | Nombre que debe figurar en el certificado firmante del MDS. Obligatorio con `mds_enabled`: sin el, cualquier certificado emitido bajo la misma raiz podria firmar un fichero falso. | `"mds.fidoalliance.org"` |
| `webauthn.mds_check_crl`                  | `bool` | Comprueba las listas de revocacion (CRL) de la cadena firmante al descargar.                             | `true`              |
| `webauthn.mds_reject_compromised`         | `bool` | Rechaza el registro de modelos que el MDS marca como comprometidos (revocados, clave de attestation filtrada, salto del PIN...). `WEBAUTHN_MDS_REJECT_COMPROMISED`. | `true`              |
| `webauthn.max_credentials_per_user`       | `int`  | Maximo de llaves (activas o revocadas) por usuario.                                                      | `10`                |
| `webauthn.challenge_ttl_seconds`          | `int`  | Vigencia de cada reto y tiempo que el navegador espera a la llave (30-900).                              | `180`               |
| `auth_rate_limit.enabled`                 | `bool` | Activa el limite de intentos de autenticacion: login (por usuario y por IP), contrasena actual de `PATCH /me`, `POST /me/photo` y `POST /password` (mismo contador que el login del usuario) y `POST /totp/verify` (por usuario). Ver [SECURITY.md](SECURITY.md#limite-de-intentos-de-autenticacion). | `true`              |
| `auth_rate_limit.max_attempts`            | `int`  | Intentos fallidos permitidos a un usuario (y en TOTP) dentro de `lockout_seconds` antes del bloqueo.    | `3`                 |
| `auth_rate_limit.ip_max_attempts`         | `int`  | Intentos de login fallidos permitidos desde una misma IP dentro de `lockout_seconds`. Mas alto que `max_attempts` porque una IP puede agrupar a muchos usuarios (NAT, proxy). | `30`                |
| `auth_rate_limit.lockout_seconds`         | `int`  | Ventana en la que se cuentan los fallos y duracion del bloqueo (respuesta 429 con `Retry-After`). Pasado el bloqueo se vuelve a disponer de `max_attempts` intentos. | `60`                |
| `auth_rate_limit.progressive_lockout`     | `bool` | Bloqueo progresivo: cada bloqueo seguido de un mismo usuario/IP dura el doble que el anterior (`lockout_seconds`, x2, x4...) hasta `max_lockout_seconds`. La serie se reinicia con una autenticacion correcta del usuario o tras 24 horas sin bloqueos. | `false`             |
| `auth_rate_limit.max_lockout_seconds`     | `int`  | Duracion maxima de un bloqueo con `progressive_lockout`.                                                 | `3600`              |

## Seccion `ldap`

Configuracion de conexion y busqueda contra el/los servidor(es) LDAP. Ver
[LDAP.md](LDAP.md) para la explicacion detallada del pool de servidores y el patron de doble
bind.

| Clave                        | Tipo                                    | Descripcion                                                                                    | Valor por defecto |
|-------------------------------|-------------------------------------------|----------------------------------------------------------------------------------------------------|--------------------|
| `connection_strategy`         | `"ACTIVE_PASSIVE"\|"ROUND_ROBIN"`         | Estrategia del pool de servidores: failover ordenado por prioridad, o reparto de carga.            | `"ROUND_ROBIN"`     |
| `use_ssl`                     | `bool`                                     | Usa LDAPS (TLS implicito en el socket).                                                            | `true`              |
| `use_tls`                     | `bool`                                     | Usa STARTTLS sobre una conexion en claro. No debe combinarse con `use_ssl`.                        | `false`             |
| `verify_certificate`          | `bool`                                     | Valida el certificado del servidor (cadena y nombre de host) con LDAPS/STARTTLS. Con `false` la conexion va cifrada pero se acepta cualquier certificado (la aplicacion lo avisa en el log al arrancar). Recomendado `true`. Ver [LDAP.md](LDAP.md#validacion-del-certificado-del-servidor). | `false`             |
| `ca_certs_file`               | `str \| None`                              | Con `verify_certificate: true`, fichero PEM con la(s) CA(s) que firman el certificado del LDAP (PKI interna). Si se indica, se confia solo en ellas; si no, en las CAs publicas del sistema. | `null`              |
| `timeout_seconds`             | `int`                                      | Tiempo maximo de espera (segundos) para las operaciones LDAP.                                      | `5`                 |
| `pool_lifetime_seconds`       | `int`                                      | Segundos que se reutiliza internamente la conexion de servicio antes de renovarla.                  | `3600`              |
| `servers`                     | `list[{host, port, priority}]`             | Lista de servidores LDAP del pool. Debe tener al menos un elemento.                                 | *(obligatoria)*     |
| `servers[].host`              | `str`                                       | Nombre de host o IP del servidor LDAP.                                                             | *(obligatorio)*     |
| `servers[].port`              | `int`                                       | Puerto del servidor LDAP.                                                                          | `636`               |
| `servers[].priority`          | `int`                                       | Prioridad del servidor (menor numero = mayor prioridad); relevante en `ACTIVE_PASSIVE`.            | `1`                 |
| `bind_dn`                     | `str`                                       | DN de la cuenta de servicio usada para el bind inicial y la busqueda de usuarios.                  | *(obligatorio)*     |
| `bind_password`               | `str`                                       | Contrasena de la cuenta de servicio. Debe inyectarse via `${LDAP_BIND_PASSWORD}`.                  | *(obligatorio)*     |
| `base_dn`                     | `str`                                       | DN base del directorio.                                                                             | *(obligatorio)*     |
| `user_search_base`            | `str`                                       | DN base bajo el que se buscan las entradas de usuario.                                             | *(obligatorio)*     |
| `user_search_filter`          | `str`                                       | Filtro de busqueda LDAP; `{username}` se sustituye por el usuario a autenticar.                     | *(obligatorio)*     |
| `attributes.username`         | `str`                                       | Atributo LDAP que contiene el nombre de usuario.                                                   | `"uid"`             |
| `attributes.display_name`     | `str`                                       | Atributo LDAP que contiene el nombre para mostrar.                                                 | `"cn"`              |
| `attributes.email`            | `str`                                       | Atributo LDAP que contiene el correo electronico.                                                  | `"mail"`            |
| `attributes.member_of`        | `str`                                       | Atributo LDAP que contiene los grupos del usuario (DNs completos).                                  | `"memberOf"`        |
| `self_service_editable_attributes` | `list[str]`                            | Atributos LDAP DE TEXTO que un usuario autenticado puede modificar sobre si mismo mediante `PATCH /api/v1/auth/me`. Independientemente de esta lista, `userPassword`, `memberOf`, `uid`, `objectClass`, `dn`, `modifyTimestamp` y `jpegPhoto` (`app.config.PROHIBITED_SELF_SERVICE_ATTRIBUTES`) estan siempre bloqueados, tanto en el propio router como en un validador de esta lista que se ejecuta ya al cargar la configuracion (un `ConfigError` claro al arrancar en lugar de un fallo en la primera peticion afectada). **Atencion con `"cn"`**: si en su esquema el atributo `cn` forma parte del RDN del usuario (no es el caso habitual en este proyecto, que asume `uid` como RDN), permitir su modificacion aqui puede fallar con el error LDAP `notAllowedOnRDN`; en ese caso, retire `"cn"` de esta lista. | `["cn", "mail", "telephoneNumber", "description"]` |
| `self_service_photo_max_size_kb` | `int`                                  | Tamano maximo, en KB, admitido para la foto de perfil subida mediante `POST /api/v1/auth/me/photo` (atributo LDAP binario `jpegPhoto`, no configurable como nombre de atributo: ver [LDAP.md](LDAP.md)). | `200`               |
| `password_reset_bind_dn`      | `str \| None`                              | DN de una cuenta de servicio OPCIONAL y DISTINTA de `bind_dn`, usada UNICAMENTE por `POST /api/v1/auth/password-reset/confirm` para forzar el cambio de `userPassword` de OTRO usuario. Necesita permiso de escritura sobre `userPassword` de terceros, un privilegio muy superior al de `bind_dn`. Si no se define, se reutiliza `bind_dn`. Ver [LDAP.md](LDAP.md). | `null`              |
| `password_reset_bind_password`| `str \| None`                              | Contrasena de la cuenta anterior. Debe inyectarse via `${LDAP_PASSWORD_RESET_BIND_PASSWORD}` si se define `password_reset_bind_dn`.  | `null`              |

## Seccion `database`

Configuracion de acceso a la base de datos. Ver [DATABASE.md](DATABASE.md) para el modelo de
datos completo.

| Clave                        | Tipo                                  | Descripcion                                                                | Valor por defecto |
|-------------------------------|-------------------------------------------|--------------------------------------------------------------------------------|--------------------|
| `engine`                      | `"sqlite"\|"mariadb"\|"postgresql"`       | Motor de base de datos activo.                                                | `"sqlite"`          |
| `sqlite.path`                 | `str`                                      | Ruta del fichero de base de datos SQLite.                                     | `"data/api.db"`     |
| `mariadb.host`                | `str`                                      | Host del servidor MariaDB.                                                    | `"localhost"`       |
| `mariadb.port`                | `int`                                      | Puerto del servidor MariaDB.                                                  | `3306`              |
| `mariadb.database`            | `str`                                      | Nombre de la base de datos.                                                   | `"api_ldap"`        |
| `mariadb.username`            | `str`                                      | Usuario de aplicacion.                                                        | `"api_ldap_user"`   |
| `mariadb.password`            | `str`                                      | Contrasena del usuario de aplicacion. Debe inyectarse via `${DB_PASSWORD}`.   | `""`                |
| `postgresql.host`             | `str`                                      | Host del servidor PostgreSQL.                                                 | `"localhost"`       |
| `postgresql.port`             | `int`                                      | Puerto del servidor PostgreSQL.                                               | `5432`              |
| `postgresql.database`         | `str`                                      | Nombre de la base de datos.                                                   | `"api_ldap"`        |
| `postgresql.username`         | `str`                                      | Usuario de aplicacion.                                                        | `"api_ldap_user"`   |
| `postgresql.password`         | `str`                                      | Contrasena del usuario de aplicacion. Debe inyectarse via `${DB_PASSWORD}`.   | `""`                |
| `postgresql.sslmode`          | `str`                                      | Modo SSL de la conexion (`disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`). | `"prefer"`          |
| `auto_create_missing_schema`  | `bool`                                     | Si al arrancar se debe intentar crear automaticamente las tablas/indices que falten (ver [DATABASE.md](DATABASE.md#verificacion-y-actualizacion-automatica-del-esquema-al-arrancar)). Si es `false` y falta algo, la aplicacion se niega a arrancar sin intentar ninguna sentencia DDL. | `true`              |

Los tres bloques (`sqlite`, `mariadb`, `postgresql`) coexisten siempre en el fichero de
configuracion; solo se usan los valores del bloque indicado por `engine`, pero los demas pueden
dejarse presentes (o con sus valores por defecto) sin que afecten al comportamiento de la
aplicacion.

## Cambiar de motor de base de datos

Para pasar de SQLite (desarrollo) a MariaDB o PostgreSQL (produccion), no es necesario tocar
codigo: basta con modificar `config/config.yaml`:

1. Cambiar `database.engine` de `"sqlite"` a `"mariadb"` o `"postgresql"`, segun corresponda.
2. Completar los valores del bloque correspondiente (`database.mariadb.*` o
   `database.postgresql.*`): host, puerto, nombre de base de datos y usuario. La contrasena debe
   seguir inyectandose via `${DB_PASSWORD}`, nunca en claro.
3. Instalar las dependencias del driver correspondiente:
   `pip install -r requirements-mariadb.txt` o `pip install -r requirements-postgresql.txt`
   (ver [INSTALL.md](INSTALL.md)).
4. Crear el esquema en el motor destino ejecutando los scripts SQL de `sql/mariadb/` o
   `sql/postgresql/` (ver [DATABASE.md](DATABASE.md)); a diferencia de SQLite, estos motores
   requieren tambien crear previamente la base de datos y el usuario de aplicacion con el script
   `00_create_db_and_user_*.sql` correspondiente.
5. Reiniciar la aplicacion. `app.db.session` construye la URL de conexion de SQLAlchemy en
   funcion de `database.engine` en el momento de arrancar el proceso (no es un cambio en
   caliente).

No es necesario modificar `app.db.models` ni los servicios: el esquema de tablas es idéntico en
los tres motores.

## Seccion `smtp`

Configuracion del servidor SMTP, usada UNICAMENTE por `POST /api/v1/auth/password-reset/request`
para enviar el correo de restablecimiento de contrasena (ver `app.services.email_service`).
Todos los campos tienen un valor por defecto (vacio/deshabilitado): si `host` se deja vacio, ese
endpoint sigue respondiendo 202 con normalidad (proteccion contra enumeracion de usuarios) pero
nunca llega a enviar ningun correo; el fallo queda registrado en la auditoria y en el log.

| Clave              | Tipo     | Descripcion                                                                      | Valor por defecto |
|---------------------|----------|----------------------------------------------------------------------------------|--------------------|
| `host`              | `str`    | Host del servidor SMTP. Vacio deshabilita el envio de correo.                    | `""`                |
| `port`              | `int`    | Puerto del servidor SMTP.                                                        | `587`               |
| `use_tls`           | `bool`   | Usa STARTTLS (conexion inicialmente en claro, luego cifrada).                    | `true`              |
| `verify_certificate` | `bool`  | Valida el certificado del servidor SMTP (cadena y nombre de host). Igual que `ldap.verify_certificate`. Recomendado `true`. | `false`             |
| `ca_certs_file`     | `str \| None` | Con `verify_certificate: true`, fichero PEM con la(s) CA(s) que firman el certificado del servidor SMTP (PKI interna). Si se indica, se confia solo en ellas; si no, en las CAs publicas del sistema. | `null`              |
| `username`          | `str \| None` | Usuario para autenticarse contra el servidor SMTP, si lo exige.             | `null`              |
| `password`          | `str \| None` | Contrasena de esa cuenta. Debe inyectarse via `${SMTP_PASSWORD}`.           | `null`              |
| `from_address`      | `str`    | Cabecera `From` del correo (por ejemplo `"No Responder <notificaciones@empresa.com>"`), usada tal cual. | `""`  |
| `timeout_seconds`   | `int`    | Timeout (segundos) de la conexion SMTP saliente.                                | `10`                |

## Seccion `frontend`

| Clave         | Tipo   | Descripcion                                                                                    | Valor por defecto |
|----------------|--------|-----------------------------------------------------------------------------------------------------|--------------------|
| `public_url`   | `str`  | URL publica del frontend que consume esta API, usada para construir el enlace de restablecimiento de contrasena del correo (`"{public_url}/reset-password?token=<token>"`). | `""`                |
