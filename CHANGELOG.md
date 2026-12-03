# Changelog

Cambios relevantes de la API de autenticacion LDAP. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el numero de version es el que
publica la propia API (`version` en `app/main.py`, visible en `/docs` y `/openapi.json`).

Las entradas anteriores a la 1.8.0 se han reconstruido a partir del historial de git al crear
este fichero.

## 1.10.0 - 2026-12-03

### Anadido

- Con `mds_enabled` y sin `allowed_aaguids`, el registro comprueba tambien la cadena de
  attestation contra las raices del fabricante del modelo, solo para informar.
  `GET /webauthn/credentials` y el alta devuelven `model_verified`: `true` si el modelo se ha
  comprobado con el certificado del fabricante y `false` si es el que la llave dice ser. Si no se
  puede comprobar, la llave se registra igual.
- Tabla nueva `webauthn_model_verifications`, que se crea sola al arrancar. Con
  `auto_create_missing_schema: false`, aplique antes el `CREATE TABLE` de `sql/<motor>/`. Las
  llaves registradas antes de esta version aparecen como no verificadas.

## 1.9.1 - 2026-12-03

### Corregido

- Con `mds_enabled` y sin `allowed_aaguids`, el modelo de las llaves nuevas no aparecia: el
  registro pedia la attestation `none`, y con ella Chrome y Firefox ponen el AAGUID a ceros.
  Ahora se pide `direct` tambien cuando el MDS esta activo. Algunos navegadores preguntan al
  usuario si quiere indicar el modelo; si dice que no, la llave se registra igual, sin modelo.
  Las llaves ya registradas siguen sin modelo: para verlo hay que registrarlas de nuevo.

## 1.9.0 - 2026-12-03

Llaves de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkeys...), opcionales y desactivadas por
defecto, con validacion opcional del modelo de llave mediante el FIDO Metadata Service (MDS3).
Las cuatro tablas nuevas se crean solas al arrancar. Para activar las llaves, anada a
`config.yaml` el bloque `webauthn` de `config/config.example.yaml` y fije las variables
`WEBAUTHN_*` (ver `docs/SECURITY.md`).

**Un cambio afecta a todos, se usen o no las llaves:** `POST /password-reset/confirm` ya no
revoca las API keys del usuario (sigue cerrando todas sus sesiones). Ver "Cambiado".

### Anadido

- Llaves de seguridad como **segundo factor** alternativo al TOTP
  (`POST /webauthn/assertion/options` y `/assertion/verify`, que usa authservice) y como
  **acceso sin contrasena** con PIN o biometria (`POST /webauthn/login/options` y
  `/login/verify`, que abre una sesion igual que `POST /login`). Ninguna es exclusiva: quien no
  tenga llave sigue entrando como siempre.
- Gestion de llaves del usuario: registrar (exige siempre la contrasena actual), listar,
  revocar y eliminar (`/webauthn/credentials`). Aviso por correo al registrar una llave.
- `GET /webauthn/config` (publico): si las llaves y el acceso sin contrasena estan activos.
- Configuracion `security.webauthn`: `rp_id` (dominio comun de todas las instancias de
  authservice y selfservice), `origins` (sus URLs exactas, incluidas las replicas),
  `passwordless_enabled`, `allowed_aaguids` y `attestation_root_certs_file` (restringir modelos
  de llave), `max_credentials_per_user` y `challenge_ttl_seconds`. Variables de entorno
  `WEBAUTHN_*` en `docker-compose.yml` y `.env.example`; para fijarlas desde el compose, anada a
  `config.yaml` el bloque `webauthn` de `config/config.example.yaml`.
- Tablas `webauthn_credentials`, `webauthn_user_handles`, `webauthn_challenges` y
  `webauthn_sessions` (scripts SQL de los tres motores actualizados).
- Dependencia `webauthn` (py_webauthn) para la verificacion criptografica.
- **FIDO Metadata Service (MDS3)** opcional (`security.webauthn.mds_enabled`): la API descarga
  cada dia la lista firmada por la FIDO Alliance (verificando cadena hasta GlobalSign Root CA -
  R3, incluida en la imagen, CRL, firma y numero de secuencia) y la guarda en
  `mds_cache_file` para arrancar sin red. Con `allowed_aaguids`, la comprobacion del modelo
  pasa a ser una garantia: cada llave se valida contra las raices de su propio modelo. Ademas
  rechaza el registro de modelos revocados o comprometidos y muestra el nombre del modelo
  (`model`, `model_warning` en `GET /webauthn/credentials`). Sin dependencias nuevas.
- Auditoria: `WEBAUTHN_CREDENTIAL_REGISTERED`, `WEBAUTHN_CREDENTIAL_REVOKED`,
  `WEBAUTHN_CREDENTIAL_DELETED`, `WEBAUTHN_VERIFY_SUCCESS`/`FAILURE`, y `method=webauthn` en
  `LOGIN_SUCCESS`/`LOGIN_FAILURE`.

### Cambiado

- **`POST /password-reset/confirm` ya no revoca las API keys** (lo hacia desde la 1.8.0). Sigue
  cerrando todas las sesiones, incluidas las abiertas con una API key o una llave. Un
  restablecimiento, como un cambio rutinario, no debe dejar sin servicio las integraciones del
  usuario; si sospecha de un robo, las revoca el (selfservice se lo recomienda). El mensaje de
  la respuesta lo indica.
- `POST /apikeys` acepta `current_password` (opcional). Es obligatorio con una sesion abierta
  con llave sin contrasena: generar una API key exige siempre haber demostrado la contrasena.
  Con una sesion abierta con contrasena, todo sigue igual.

### Seguridad

- El acceso sin contrasena no pasa por el bind LDAP, asi que el directorio no comprueba el
  bloqueo ni la caducidad de la cuenta: solo que el usuario siga existiendo con
  `ldap.user_search_filter`. Si bloquea cuentas en LDAP, excluyalas en ese filtro (ver
  `docs/SECURITY.md`).
- Ni el cambio ni el restablecimiento de contrasena revocan las llaves: son la via para
  recuperar la cuenta si alguien cambia la contrasena.
- Una API key no puede registrar, revocar ni eliminar llaves (`403`).
- Revocar o eliminar una llave desactiva las sesiones abiertas con ella; ademas cada peticion
  comprueba que la llave siga activa y sea del mismo usuario de la sesion.
- Con `allowed_aaguids`, solo se aceptan llaves con certificado de attestation (`x5c`); sin
  `attestation_root_certs_file` ese certificado no se valida (ver `docs/SECURITY.md`).
- Tope de 5000 retos de acceso sin contrasena pendientes a la vez (`429`), porque
  `POST /webauthn/login/options` es publico.
- El contador de firmas se actualiza de forma condicional, para que dos usos simultaneos de
  la misma llave no lo hagan retroceder.

## 1.8.1 - 2026-11-30

Mejoras menores de la revision de seguridad de la 1.8.0. No requiere cambios de configuracion:
la tabla nueva `auth_rate_limit_lockouts` se crea sola al arrancar y las opciones nuevas tienen
valor por defecto. Para poder fijarlas desde el compose, anada a `config.yaml` las lineas
`progressive_lockout` y `max_lockout_seconds` de `config/config.example.yaml`.

### Seguridad

- `POST /password-reset/request` envia el correo despues de responder (en segundo plano). Antes,
  con un email existente la respuesta tardaba cientos de milisegundos mas y, si el SMTP fallaba,
  respondia `503`: por tiempo o por codigo se podia saber si un email estaba registrado.
- El contador de intentos por IP agrupa las direcciones IPv6 por su red /64: contarlas una a una
  permitia eludir el limite cambiando de direccion dentro del mismo /64.

### Anadido

- Bloqueo progresivo opcional (`security.auth_rate_limit.progressive_lockout`, desactivado por
  defecto; `AUTH_RATE_LIMIT_PROGRESSIVE`): cada bloqueo seguido dura el doble que el anterior,
  hasta `max_lockout_seconds` (`AUTH_RATE_LIMIT_MAX_LOCKOUT_SECONDS`, 3600 por defecto). La serie
  se reinicia con una autenticacion correcta del usuario o tras 24 horas sin bloqueos. Tabla
  `auth_rate_limit_lockouts`.

### Cambiado

- `POST /password-reset/request` ya no responde `503` si el servidor SMTP falla: responde siempre
  `202` y el fallo queda en la auditoria (`PASSWORD_RESET_REQUESTED`) y en el log. Un `503` sigue
  indicando que el directorio LDAP no esta disponible.

### Documentacion

- Codigo y documentacion publicados en <https://github.com/vviudez/api-ldap>, bajo licencia MIT
  (fichero `LICENSE`).

### Corregido

- La conexion de servicio LDAP se cierra (`unbind`) al terminar cada peticion. Antes quedaba
  abierta hasta que el recolector de Python la liberaba.
- El log de texto ya no muestra la cadena `None (IP real segun ...)` cuando no hay IP directa.

## 1.8.0 - 2026-11-30

Revision mensual de seguridad: dependencias, imagen Docker y codigo.

### Antes de actualizar

- **Limite de intentos, activo por defecto.** Tras 3 intentos fallidos de un usuario en 60
  segundos (login, contrasena actual en `PATCH /me`, `POST /me/photo` y `POST /password`, y
  `POST /totp/verify`), o 30 intentos de login fallidos desde una misma IP, se responde `429`
  durante 60 segundos. Los logins correctos no consumen intentos. Ajustable con
  `AUTH_RATE_LIMIT_MAX_ATTEMPTS`, `AUTH_RATE_LIMIT_IP_MAX_ATTEMPTS` y
  `AUTH_RATE_LIMIT_LOCKOUT_SECONDS` (o desactivable con `AUTH_RATE_LIMIT_ENABLED=false`).
- **Validacion de certificados LDAP/SMTP (`verify_certificate`), desactivada por defecto.** Se
  recomienda activarla (`LDAP_VERIFY_CERTIFICATE=true`, `SMTP_VERIFY_CERTIFICATE=true`). Antes,
  compruebe desde el host donde corre la API que los certificados validan:

  ```bash
  openssl s_client -connect <ldap>:389 -starttls ldap -verify_hostname <ldap> </dev/null | grep "Verify return code"
  openssl s_client -connect <smtp>:587 -starttls smtp -verify_hostname <smtp> </dev/null | grep "Verify return code"
  ```

  Si no devuelve `0 (ok)` porque el certificado es de una CA interna, copie el PEM de la CA al
  directorio `config/` (volumen `/config`) e indiquelo en `LDAP_CA_CERTS_FILE` /
  `SMTP_CA_CERTS_FILE`. Ademas, `ldap.servers[].host` y `smtp.host` deben ser un nombre que
  figure en el certificado (no una IP). Ver
  [docs/LDAP.md](docs/LDAP.md#validacion-del-certificado-del-servidor). Mientras este
  desactivada, la aplicacion lo avisa en el log al arrancar.
- **Proxies de confianza.** `api.trusted_proxies` vale `"*"` por defecto (comportamiento
  anterior). Se recomienda fijar la IP del proxy inverso (`API_TRUSTED_PROXIES=10.0.0.5`): con
  `"*"`, cualquiera que llegue a la API sin pasar por el proxy, o a traves de un proxy que
  anade a `X-Forwarded-For` en lugar de sobrescribirla (el habitual
  `$proxy_add_x_forwarded_for` de nginx), puede falsear su IP: eludir el limite por IP o
  provocar el bloqueo de la IP de otro.
- **`config.yaml`.** Una configuracion existente sigue funcionando sin cambios (todas las
  opciones nuevas tienen valor por defecto). Para poder cambiarlas desde el `docker-compose.yml`
  o el `.env`, anada a su `config.yaml` las referencias `${VAR:-defecto}` de
  `config/config.example.yaml` (`api.trusted_proxies`, `security.auth_rate_limit`,
  `ldap.verify_certificate`, `ldap.ca_certs_file`, `smtp.verify_certificate`,
  `smtp.ca_certs_file`): un valor escrito literalmente en `config.yaml` prevalece sobre la
  variable.
- **Base de datos.** Las tablas nuevas `api_key_sessions` y `auth_rate_limits` se crean solas al
  arrancar (no hace falta aplicar SQL a mano), salvo que `database.auto_create_missing_schema`
  sea `false` o el usuario de BD no tenga permiso `CREATE`: en ese caso aplique sus bloques de
  `sql/<motor>/01_schema_<motor>.sql`.
- **Sesiones abiertas antes del despliegue.** Las sesiones creadas con una API key antes de esta
  version no estan marcadas como tales y siguen pudiendo generar API keys hasta que caducan
  (`api.session.timeout_minutes`). Para cerrarlas todas al desplegar (los usuarios tendran que
  volver a iniciar sesion):

  ```sql
  UPDATE user_sessions SET active = FALSE WHERE active = TRUE;   -- SQLite: active = 0 ... active = 1
  ```

### Seguridad

- Limite de intentos de autenticacion (`security.auth_rate_limit`): 3 intentos fallidos por
  usuario (30 por IP en el login) y bloqueo de 60 segundos por defecto, con respuesta `429` y
  cabecera `Retry-After` (expuesta tambien por CORS). Cada intento se
  reserva de forma atomica en la base de datos antes de comprobar la credencial, de modo que
  peticiones simultaneas no pueden superar el limite, y es comun a todos los workers/replicas.
  Antes no habia limite: la contrasena LDAP podia probarse sin fin y un codigo TOTP se acertaba
  por fuerza bruta en unos minutos. Cada bloqueo se registra en la auditoria
  (`AUTH_RATE_LIMITED`).
- Una sesion obtenida haciendo `POST /login` con una API key ya no puede generar API keys nuevas,
  y deja de ser valida en cuanto su API key se revoca o caduca. Antes, una API key filtrada podia
  canjearse por una sesion, crear claves nuevas con ella y conservar el acceso aunque se revocase
  la original.
- `POST /password-reset/confirm` revoca todas las API keys del usuario, ademas de cerrar sus
  sesiones: una clave creada con la contrasena comprometida seguia dando acceso tras el
  restablecimiento. (`POST /password`, el cambio con la contrasena actual, no cambia: cierra las
  sesiones y mantiene las API keys.)
- Validacion opcional del certificado de los servidores LDAP (LDAPS y STARTTLS) y SMTP
  (STARTTLS), con soporte de CA interna. Hasta ahora se cifraban pero se aceptaba cualquier
  certificado, por lo que alguien con acceso a la red entre la API y esos servidores podia
  capturar la contrasena de la cuenta de servicio LDAP, las de los usuarios, la contrasena SMTP,
  los enlaces de restablecimiento y las semillas TOTP enviadas por correo. SMTP exige ademas como
  minimo TLS 1.2 (en LDAP, el contexto TLS de Python de la imagen ya lo exige).
- Las *referrals* LDAP ya no se siguen automaticamente: `ldap3` las seguia hacia cualquier host,
  con las mismas credenciales y sin validar el certificado.
- `X-Forwarded-For` / `X-Real-IP` solo se aceptan de los proxies de `api.trusted_proxies`; con
  una lista de proxies, `X-Forwarded-For` se recorre de derecha a izquierda e ignora lo que el
  cliente anteponga. Los valores que no son una IP valida se descartan.
- Proteccion anti-reuso de codigos TOTP atomica: dos peticiones simultaneas con el mismo codigo
  ya no pueden ser aceptadas las dos.
- Token de restablecimiento de contrasena consumido de forma atomica: dos confirmaciones
  simultaneas con el mismo token ya no pueden prosperar las dos.
- Imagen Docker reconstruida sobre la ultima `python:3.12-slim` (Python 3.12.16, OpenSSL 3.5.9):
  corrige las 33 vulnerabilidades con parche disponible que tenia la imagen anterior (glibc,
  zlib, zstd, shadow). Sin vulnerabilidades CRITICAL ni con parche pendiente (Trivy); las HIGH
  restantes no tienen correccion en Debian y no afectan a componentes que use la aplicacion.
  `pip-audit` sin vulnerabilidades en las dependencias Python.
- Endurecimiento de la imagen Docker publicado el 2026-08-19 sin cambiar el numero de version
  (seguia indicando 1.7.1): se elimina `perl-base` (CVE criticas sin parche en Debian), se aplica
  `apt-get upgrade` en el build y se desinstala `pip` tras instalar las dependencias
  (CVE-2026-57585 en su `msgpack` vendorizado y falsos positivos de `setuptools`).

### Anadido

- `security.auth_rate_limit` (`AUTH_RATE_LIMIT_ENABLED`, `AUTH_RATE_LIMIT_MAX_ATTEMPTS`,
  `AUTH_RATE_LIMIT_IP_MAX_ATTEMPTS`, `AUTH_RATE_LIMIT_LOCKOUT_SECONDS`).
- `api.trusted_proxies` (`API_TRUSTED_PROXIES`).
- `ldap.verify_certificate` / `smtp.verify_certificate` (`LDAP_VERIFY_CERTIFICATE`,
  `SMTP_VERIFY_CERTIFICATE`) y `ldap.ca_certs_file` / `smtp.ca_certs_file`
  (`LDAP_CA_CERTS_FILE`, `SMTP_CA_CERTS_FILE`): fichero PEM con las CAs en las que confiar para
  una PKI interna (si se indica, solo esas; si no, las CAs publicas del sistema). Se valida al
  arrancar (existe, se puede leer y contiene PEM valido).
- Sintaxis `${VAR:-defecto}` en `config.yaml`, para que un ajuste pueda fijarse por variable de
  entorno sin que esta sea obligatoria. Las variables nuevas aparecen, con su valor por defecto,
  en `docker-compose.yml` y `.env.example`.
- Tablas `api_key_sessions` (enlaza cada sesion creada con API key con su clave) y
  `auth_rate_limits` (contadores del limite de intentos), en los tres motores.
- `CurrentUser.credential` (`"password"` o `"api_key"`): credencial con la que se autentico
  originalmente el usuario, independiente del transporte (`auth_method`).

### Cambiado

- `POST /api/v1/auth/apikeys` exige una sesion iniciada con usuario y contrasena (403 con una
  API key o con una sesion iniciada con API key).
- El mensaje de respuesta de `POST /password-reset/confirm` indica que se han revocado las API
  keys.
- Dependencias verificadas con sus ultimas versiones, que son las que instala la imagen:
  FastAPI 0.165, Starlette 1.10, SQLAlchemy 2.1.9, Pydantic 2.14, python-dateutil 4.0,
  Pillow 13, cryptography 50.0.2, uvicorn 0.55.
- Versiones minimas de `requirements.txt` elevadas a las mas antiguas con las que se ha ejecutado
  la suite de tests (con las anteriores, la aplicacion podia no arrancar). Solo afecta a
  instalaciones fuera de Docker; la imagen instala siempre las ultimas.
- `datetime.utcnow()` (obsoleta en Python 3.12) sustituida en todo el codigo, y el arranque usa
  `lifespan` en lugar de `@app.on_event("startup")` (obsoleto en FastAPI). Sin cambios de
  comportamiento.

### Corregido

- `POST /totp/verify` con digitos no ASCII (por ejemplo arabigos, `"١٢٣٤٥٦"`) respondia `500`;
  ahora responde `422`.
- `POST /login` con un `username` de mas de 150 caracteres podia provocar un error de base de
  datos (`500`) en MariaDB/PostgreSQL al registrarlo en la auditoria; ahora responde `422`.
- `POST /me/photo` leia el fichero completo en memoria antes de comprobar su tamano; ahora lee
  como maximo el limite configurado.

## 1.7.1 - 2026-08-11

Entrada reconstruida del historial de git. El numero de version paso de 1.1.2 a 1.7.1 en un solo
commit (`f9a9986`); el historial no registra versiones intermedias.

Las imagenes publicadas en Docker Hub como `vviudez/api-ldap:1.7.5`, `1.7.6` y `1.7.7` contienen
esta misma version 1.7.1 de la API: son reconstrucciones de la imagen (parches del sistema base y
de dependencias), no versiones distintas de la aplicacion. A partir de la 1.8 la etiqueta de la
imagen coincide con la version de la API.

### Anadido

- Envio por correo de los datos de una semilla TOTP (`POST /totp/seeds/{seed_id}/email`), con el
  codigo QR incrustado.
- Borrado definitivo de semillas TOTP (`DELETE /totp/seeds/{seed_id}/permanent`).
- Aviso sobre el algoritmo TOTP en el registro manual de una semilla.
- Permisos DDL minimos por defecto (`CREATE`/`INDEX`) para el usuario de BD, de modo que la
  verificacion automatica del esquema pueda crear tablas nuevas.

## 1.1.2 - 2026-08-11

Entrada reconstruida del historial de git.

### Anadido

- Semillas TOTP (RFC 6238) de autoservicio: `POST`/`GET /totp/seeds`,
  `DELETE /totp/seeds/{seed_id}` y `POST /totp/verify`. Las semillas se guardan cifradas
  (Fernet).
- Verificacion y creacion automatica al arrancar de las tablas e indices que falten, con
  cualquier motor de base de datos (`database.auto_create_missing_schema`).
- Foto de perfil (`jpegPhoto`): `POST`/`GET /me/photo`.
- Restablecimiento de contrasena por email (`/password-reset/request` y `/password-reset/confirm`).
- `GET /me` y los atributos `displayName`, `st`, `o`, `l` y `modifyTimestamp`.
- Mas detalle en los logs en modo DEBUG (SQL y negociacion SMTP), con los secretos ocultos.
- Columnas de puerto de origen y destino en el log.
- Docker: creacion automatica de `/config` y `/data`, y arranque con `config.example.yaml` si
  falta `config.yaml`.

### Corregido

- `uvicorn` se arranca con `--forwarded-allow-ips=` para que no reescriba la IP del cliente.
- Indices de las tablas en el script SQL de MariaDB.

## 1.0.0 - 2026-08-05

Version inicial: autenticacion contra LDAP con doble *bind*, sesiones respaldadas por cookie (y
`access_token` Bearer), API keys de larga duracion, auditoria, filtrado de IPs y soporte de
SQLite, MariaDB y PostgreSQL.

