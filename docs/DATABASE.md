# Base de datos

El servicio soporta tres motores de base de datos, seleccionables mediante la clave
`database.engine` de la configuracion (ver [CONFIGURATION.md](CONFIGURATION.md)): **SQLite**
(pensado para desarrollo), **MariaDB** y **PostgreSQL** (pensados para produccion). El esquema
de datos (tablas, columnas, indices y vistas) es **idéntico** en los tres motores; solo cambia la
sintaxis SQL concreta de cada script.

Los modelos ORM de SQLAlchemy (`app/db/models.py`) reflejan exactamente este mismo esquema.

## Modelo de datos

### Tabla `api_keys`

Almacena las API keys de larga duracion emitidas para cada usuario.

| Columna         | Tipo            | Restricciones                     | Descripcion                                                          |
|------------------|------------------|-------------------------------------|--------------------------------------------------------------------------|
| `id`             | `INTEGER`        | PK, autoincremental                 | Identificador interno de la fila.                                        |
| `key_id`         | `VARCHAR(40)`    | `UNIQUE NOT NULL`                   | Identificador publico y corto de la clave, ej. `"apk_9f3a2b1c"`.         |
| `key_hash`       | `VARCHAR(255)`   | `NOT NULL`                          | HMAC-SHA256 (hex) del secreto completo. **Nunca** el valor en claro.     |
| `username`       | `VARCHAR(150)`   | `NOT NULL`                          | Usuario LDAP propietario de la clave.                                    |
| `description`    | `VARCHAR(255)`   | `NULL`                              | Descripcion libre y opcional.                                            |
| `created_at`     | `DATETIME`       | `NOT NULL`                          | Fecha/hora de creacion (UTC).                                            |
| `expires_at`     | `DATETIME`       | `NOT NULL`                          | Fecha/hora de caducidad (UTC).                                           |
| `revoked`        | `BOOLEAN`        | `NOT NULL DEFAULT FALSE`            | Si la clave ha sido revocada manualmente.                                |
| `revoked_at`     | `DATETIME`       | `NULL`                              | Fecha/hora de revocacion, si aplica.                                     |
| `last_used_at`   | `DATETIME`       | `NULL`                              | Fecha/hora del ultimo uso valido de la clave.                            |

Indices: `idx_api_keys_username` (`username`), `idx_api_keys_expires_at` (`expires_at`). La
restriccion `UNIQUE` de `key_id` genera ademas un indice implicito.

### Tabla `user_sessions`

Almacena las sesiones de usuario respaldadas por cookie.

| Columna              | Tipo            | Restricciones               | Descripcion                                                       |
|------------------------|------------------|--------------------------------|-----------------------------------------------------------------------|
| `id`                   | `INTEGER`        | PK, autoincremental             | Identificador interno de la fila.                                     |
| `token_hash`           | `VARCHAR(255)`   | `UNIQUE NOT NULL`               | HMAC-SHA256 (hex) del token de sesion. **Nunca** el valor en claro.    |
| `username`             | `VARCHAR(150)`   | `NOT NULL`                      | Usuario LDAP propietario de la sesion.                                 |
| `created_at`           | `DATETIME`       | `NOT NULL`                      | Fecha/hora de creacion (UTC).                                         |
| `expires_at`           | `DATETIME`       | `NOT NULL`                      | Fecha/hora de caducidad (UTC). Fija desde la creacion, no se renueva.  |
| `last_activity_at`     | `DATETIME`       | `NOT NULL`                      | Fecha/hora de la ultima actividad validada de la sesion.              |
| `ip_address`           | `VARCHAR(45)`    | `NULL`                          | IP del cliente en el momento del login (informativa).                  |
| `user_agent`           | `VARCHAR(255)`   | `NULL`                          | Cabecera `User-Agent` del cliente en el momento del login (informativa). |
| `active`               | `BOOLEAN`        | `NOT NULL DEFAULT TRUE`         | Si la sesion sigue activa (`false` tras logoff/invalidacion).          |

Indices: `idx_user_sessions_username` (`username`), `idx_user_sessions_expires_at` (`expires_at`).
La restriccion `UNIQUE` de `token_hash` genera ademas un indice implicito.

### Tabla `api_key_sessions`

Marca las sesiones creadas con `POST /api/v1/auth/login` usando una **API key** (en lugar de
usuario + contrasena) y las enlaza con la clave que las origino. Una sesion sin fila aqui se creo
con contrasena. Esas sesiones no pueden generar API keys y dejan de ser validas en cuanto su clave
se revoca o caduca (ver [SECURITY.md](SECURITY.md#revocacion-de-api-keys-y-de-sesiones)).

| Columna        | Tipo      | Restricciones | Descripcion                                                     |
|-----------------|-----------|----------------|-------------------------------------------------------------------|
| `session_id`    | `INTEGER` | PK             | `user_sessions.id` de la sesion (relacion 1:1 opcional).          |
| `api_key_id`    | `INTEGER` | `NOT NULL`     | `api_keys.id` (clave interna, no el `key_id` publico) usada en el login. |

Indice: `idx_api_key_sessions_api_key_id` (`api_key_id`). Es una tabla aparte, y no una columna de
`user_sessions`, porque la verificacion automatica del esquema crea tablas nuevas pero nunca anade
columnas a una tabla existente: asi una instalacion existente se actualiza sola al arrancar la
nueva version. Las sesiones creadas con API key **antes** de esta version no tienen fila y se
tratan como sesiones de contrasena hasta que caducan (`api.session.timeout_minutes`).

### Tabla `auth_rate_limits`

Contadores del limite de intentos de autenticacion (`security.auth_rate_limit`, ver
[SECURITY.md](SECURITY.md#limite-de-intentos-de-autenticacion)). Se actualizan con `UPDATE`
atomicos para que peticiones simultaneas no puedan superar el limite, y las filas inactivas se
purgan solas. Se crea automaticamente al arrancar, como `api_key_sessions`.

| Columna             | Tipo           | Restricciones         | Descripcion                                                              |
|----------------------|----------------|------------------------|---------------------------------------------------------------------------|
| `bucket`             | `VARCHAR(200)` | PK                     | Contador: `pwd:<usuario>`, `ip:<ip>` o `totp:<usuario>` (usuario en minusculas). |
| `attempts`           | `INTEGER`      | `NOT NULL DEFAULT 0`   | Intentos fallidos o en curso dentro de la ventana actual.                 |
| `window_started_at`  | `DATETIME`     | `NULL`                 | Inicio de la ventana de `lockout_seconds` en la que se cuentan los fallos. |
| `locked_until`       | `DATETIME`     | `NULL`                 | Si es posterior al instante actual, el contador esta bloqueado hasta entonces. |

### Tabla `auth_rate_limit_lockouts`

Bloqueos seguidos de cada contador de `auth_rate_limits`, para el bloqueo progresivo opcional
(`security.auth_rate_limit.progressive_lockout`). Se crea automaticamente al arrancar.

| Columna                | Tipo           | Restricciones        | Descripcion                                                        |
|-------------------------|----------------|-----------------------|---------------------------------------------------------------------|
| `bucket`                | `VARCHAR(200)` | PK                    | Mismo valor que `auth_rate_limits.bucket`.                          |
| `consecutive_lockouts`  | `INTEGER`      | `NOT NULL DEFAULT 0`  | Bloqueos seguidos (se reinicia con una autenticacion correcta o tras 24 h sin bloqueos). |
| `last_lockout_at`       | `DATETIME`     | `NULL`                | Fecha/hora (UTC) del ultimo bloqueo.                                |

### Tabla `audit_log`

Registro de auditoria de eventos de seguridad relevantes.

| Columna       | Tipo            | Restricciones      | Descripcion                                                                                 |
|----------------|------------------|-----------------------|--------------------------------------------------------------------------------------------------|
| `id`           | `INTEGER`        | PK, autoincremental    | Identificador interno de la fila.                                                                 |
| `username`     | `VARCHAR(150)`   | `NULL`                 | Usuario afectado por la accion (puede ser `NULL` si no se pudo determinar, ej. login con usuario inexistente). |
| `action`       | `VARCHAR(50)`    | `NOT NULL`             | Tipo de evento: `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOFF`, `APIKEY_CREATED`, `APIKEY_DELETED`, `GROUPS_QUERY`, `PROFILE_QUERY`, `PROFILE_UPDATED`, `PROFILE_PHOTO_UPDATED`, `PASSWORD_CHANGED`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET_CONFIRMED`. |
| `success`      | `BOOLEAN`        | `NOT NULL`             | Si la accion se completo correctamente.                                                           |
| `ip_address`   | `VARCHAR(45)`    | `NULL`                 | IP del cliente que origino la accion, si se conoce.                                                |
| `details`      | `TEXT`           | `NULL`                 | Informacion adicional en texto libre (por ejemplo, motivo de un fallo).                           |
| `created_at`   | `DATETIME`       | `NOT NULL`             | Fecha/hora del evento (UTC).                                                                       |

Indices: `idx_audit_log_username` (`username`), `idx_audit_log_created_at` (`created_at`),
`idx_audit_log_action` (`action`).

### Tabla `password_reset_tokens`

Tokens de un solo uso para el flujo de restablecimiento de contrasena por email (ver
[API.md](API.md#post-apiv1authpassword-resetrequest) y [LDAP.md](LDAP.md)).

| Columna         | Tipo            | Restricciones                     | Descripcion                                                          |
|------------------|------------------|-------------------------------------|--------------------------------------------------------------------------|
| `id`             | `INTEGER`        | PK, autoincremental                 | Identificador interno de la fila.                                        |
| `token_hash`     | `VARCHAR(64)`    | `UNIQUE NOT NULL`                   | HMAC-SHA256 (hex) del token en claro. **Nunca** el valor en claro.           |
| `username`       | `VARCHAR(150)`   | `NOT NULL`                          | Usuario LDAP al que se aplicara el cambio de contrasena si se confirma.  |
| `created_at`     | `DATETIME`       | `NOT NULL`                          | Fecha/hora de creacion (UTC).                                            |
| `expires_at`     | `DATETIME`       | `NOT NULL`                          | Fecha/hora de caducidad (UTC); por defecto 30 minutos tras la creacion.  |
| `used`           | `BOOLEAN`        | `NOT NULL DEFAULT FALSE`            | Si el token ya se ha usado (uso unico).                                  |
| `used_at`        | `DATETIME`       | `NULL`                              | Fecha/hora en que se uso, si aplica.                                     |
| `requested_ip`   | `VARCHAR(45)`    | `NULL`                              | IP de origen de la solicitud, solo con fines de auditoria/anti-abuso.    |

Indices: `idx_password_reset_tokens_username` (`username`),
`idx_password_reset_tokens_expires_at` (`expires_at`). La restriccion `UNIQUE` de `token_hash`
genera ademas un indice implicito.

### Tabla `totp_seeds`

Semillas TOTP (contrasenas de un solo uso basadas en tiempo, RFC 6238) de autoservicio, con
descripcion propia elegida por el usuario. Un mismo usuario puede tener varias filas
simultaneamente; `POST /api/v1/auth/totp/verify` comprueba un codigo recibido contra TODAS las
semillas activas del usuario, no contra una unica fila "la" del usuario (ver
[API.md](API.md#post-apiv1authtotpverify)).

| Columna              | Tipo            | Restricciones               | Descripcion                                                       |
|------------------------|------------------|--------------------------------|-----------------------------------------------------------------------|
| `id`                   | `INTEGER`        | PK, autoincremental             | Identificador interno de la fila.                                     |
| `username`             | `VARCHAR(150)`   | `NOT NULL`                      | Usuario LDAP propietario de la semilla.                               |
| `description`          | `VARCHAR(255)`   | `NOT NULL`                      | Descripcion libre, elegida por el usuario.                            |
| `secret_encrypted`     | `TEXT`           | `NOT NULL`                      | Semilla TOTP **cifrada** (token Fernet). A diferencia del resto de columnas `*_hash` de este esquema, aqui hace falta poder RECUPERAR la semilla en claro (ver [SECURITY.md](SECURITY.md)), por lo que se cifra en lugar de hashearse. |
| `algorithm`            | `VARCHAR(10)`    | `NOT NULL DEFAULT 'SHA1'`       | Algoritmo HMAC de esta semilla: `SHA1`, `SHA256` o `SHA512`.           |
| `digits`               | `INTEGER`        | `NOT NULL DEFAULT 6`            | Numero de digitos del codigo TOTP.                                    |
| `period_seconds`       | `INTEGER`        | `NOT NULL DEFAULT 30`           | Duracion, en segundos, de cada paso de tiempo.                        |
| `created_at`           | `DATETIME`       | `NOT NULL`                      | Fecha/hora de creacion (UTC).                                         |
| `last_used_counter`    | `BIGINT`         | `NULL`                          | Ultimo contador de tiempo (RFC 6238) aceptado; proteccion frente a reuso. |
| `last_used_at`         | `DATETIME`       | `NULL`                          | Fecha/hora del ultimo codigo aceptado para esta semilla.               |
| `revoked`              | `BOOLEAN`        | `NOT NULL DEFAULT FALSE`        | Si la semilla ha sido revocada manualmente.                           |
| `revoked_at`           | `DATETIME`       | `NULL`                          | Fecha/hora de revocacion, si aplica.                                   |

Indices: `idx_totp_seeds_username` (`username`).

### Tablas de llaves de seguridad (WebAuthn)

Cuatro tablas para las llaves FIDO2/WebAuthn (ver [SECURITY.md](SECURITY.md#llaves-de-seguridad-fido2webauthn)).
Se crean solas al arrancar, como cualquier tabla nueva.

**`webauthn_credentials`**: una fila por llave registrada. Solo la clave **publica**.

| Columna              | Tipo            | Restricciones               | Descripcion |
|----------------------|-----------------|-----------------------------|-------------|
| `id`                 | `INTEGER`       | PK, autoincremental         | Identificador interno (el que usan los endpoints). |
| `username`           | `VARCHAR(150)`  | `NOT NULL`                  | Propietario. |
| `description`        | `VARCHAR(255)`  | `NOT NULL`                  | Nombre elegido por el usuario. |
| `credential_id`      | `TEXT`          | `NOT NULL`                  | Id de la credencial en base64url (hasta ~1366 caracteres). |
| `credential_id_hash` | `VARCHAR(64)`   | `NOT NULL UNIQUE`           | SHA-256 de `credential_id`, para buscar por un indice (MariaDB no indexa un `TEXT` tan largo). |
| `public_key`         | `TEXT`          | `NOT NULL`                  | Clave publica COSE en base64url. |
| `sign_count`         | `BIGINT`        | `NOT NULL DEFAULT 0`        | Contador de firmas de la llave; si retrocede, se rechaza (posible clon). |
| `rp_id`              | `VARCHAR(253)`  | `NOT NULL`                  | Dominio para el que se registro. |
| `aaguid`             | `VARCHAR(36)`   | `NULL`                      | Modelo de autenticador (todo ceros si no lo revela). |
| `attestation_format` | `VARCHAR(32)`   | `NULL`                      | `none`, `packed`, `fido-u2f`... |
| `transports`         | `VARCHAR(255)`  | `NULL`                      | `usb,nfc,ble,internal,hybrid`... |
| `discoverable`       | `BOOLEAN`       | `NULL`                      | La llave guarda la credencial: sirve para entrar sin contrasena. |
| `created_at`, `last_used_at`, `revoked`, `revoked_at` | | | Como en `totp_seeds`. |

Indices: `idx_webauthn_credentials_username` (`username`).

**`webauthn_user_handles`**: `username` (PK) -> `user_handle` (`VARCHAR(64)`, `UNIQUE`), un
identificador aleatorio por usuario que la llave guarda en lugar del nombre de usuario.

**`webauthn_challenges`**: retos de un solo uso (`id` PK, `challenge`, `purpose`
`register`/`second_factor`/`passwordless`, `username` o `NULL`, `origin`, `created_at`,
`expires_at`). Se borran al usarse y, los caducados, al crear uno nuevo. Indice
`idx_webauthn_challenges_expires_at`.

**`webauthn_sessions`**: `session_id` (PK, `user_sessions.id`) -> `credential_id`
(`webauthn_credentials.id`). Marca las sesiones abiertas con una llave sin contrasena, igual
que `api_key_sessions` con las API keys. Indice `idx_webauthn_sessions_credential_id`.

**`webauthn_model_verifications`** (desde la 1.10.0): `credential_id` (PK,
`webauthn_credentials.id`), `aaguid`, `verified_at`. Una fila por llave cuyo modelo se comprobo
al registrarla (cadena de attestation hasta una raiz del fabricante de ese modelo). Es una tabla
aparte, y no una columna de `webauthn_credentials`, porque la aplicacion solo crea las tablas que
faltan: la actualizacion desde la 1.9.x no necesita `ALTER`. Se borra al eliminar la llave.

## Vistas

Presentes en los tres motores (adaptando la sintaxis de fecha propia de cada uno):

| Vista                              | Definicion                                                                            |
|--------------------------------------|-------------------------------------------------------------------------------------------|
| `v_active_api_keys`                  | Filas de `api_keys` donde `revoked = FALSE` y `expires_at` es posterior al instante actual. |
| `v_active_sessions`                  | Filas de `user_sessions` donde `active = TRUE` y `expires_at` es posterior al instante actual. |
| `v_audit_log_last_30_days`           | Filas de `audit_log` cuyo `created_at` cae dentro de los ultimos 30 dias.                  |
| `v_active_password_reset_tokens`     | Filas de `password_reset_tokens` donde `used = FALSE` y `expires_at` es posterior al instante actual. |
| `v_active_totp_seeds`                | Filas de `totp_seeds` donde `revoked = FALSE`.                                              |

Estas vistas son de solo lectura y estan pensadas para consultas de monitorizacion/auditoria
(paneles, informes periodicos, comprobaciones manuales), no para que la aplicacion escriba en
ellas.

## Scripts SQL por motor

El directorio `sql/` contiene tres juegos de scripts equivalentes, uno por motor soportado:

```
sql/
  sqlite/
    01_schema_sqlite.sql
  mariadb/
    00_create_db_and_user_mariadb.sql
    01_schema_mariadb.sql
  postgresql/
    00_create_db_and_user_postgresql.sql
    01_schema_postgresql.sql
```

### SQLite (`sql/sqlite/`)

SQLite no tiene concepto de usuarios ni permisos a nivel de motor (es un unico fichero en disco),
por lo que solo existe el script de esquema, sin script `00_create_db_and_user_*`. El control de
acceso al fichero `.db` debe hacerse a nivel de permisos del sistema de ficheros (por ejemplo,
permisos `600` y un propietario dedicado al proceso de la API).

```bash
mkdir -p data
sqlite3 data/api.db < sql/sqlite/01_schema_sqlite.sql
```

En la practica, tampoco es necesario ejecutar este script manualmente: la propia aplicacion
comprueba al arrancar (con cualquier motor, no solo sqlite) que existen todas las tablas e
indices necesarios y crea automaticamente los que falten (ver
`app.db.session.ensure_schema_up_to_date` y la seccion
["Verificacion y actualizacion automatica del esquema al arrancar"](#verificacion-y-actualizacion-automatica-del-esquema-al-arrancar)
mas abajo).

### MariaDB (`sql/mariadb/`)

1. **Creacion de base de datos y usuario de aplicacion** (una sola vez, con un usuario
   administrador):

   ```bash
   mysql -u root -p < sql/mariadb/00_create_db_and_user_mariadb.sql
   ```

   Este script crea la base de datos `api_ldap` (con juego de caracteres `utf8mb4`) y el usuario
   `api_ldap_user`, al que concede `SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX` sobre
   `api_ldap.*` -- los DML habituales MAS los dos privilegios DDL minimos que necesita
   `app.db.session.ensure_schema_up_to_date` para poder crear por si misma las tablas/indices
   que falten en cada actualizacion futura de la aplicacion (nunca `ALTER` ni `DROP`: no puede
   modificar ni eliminar nada que ya exista, ver ["Verificacion y actualizacion automatica del
   esquema al
   arrancar"](#verificacion-y-actualizacion-automatica-del-esquema-al-arrancar)). La contrasena
   de ejemplo del script es el placeholder `CHANGE_ME_STRONG_PASSWORD`; **debe sustituirse
   obligatoriamente** por una contrasena fuerte antes de usar el usuario en un entorno real, y
   copiarse despues en la variable de entorno `DB_PASSWORD`.

2. **Creacion del esquema** (tablas, indices y vistas), tambien con un usuario con permisos de
   DDL:

   ```bash
   mysql -u root -p < sql/mariadb/01_schema_mariadb.sql
   ```

### PostgreSQL (`sql/postgresql/`)

1. **Creacion del rol y de la base de datos** (una sola vez, con un rol superusuario):

   ```bash
   psql -U postgres -f sql/postgresql/00_create_db_and_user_postgresql.sql
   ```

   Este script crea el rol `api_ldap_user` (con la misma contrasena de ejemplo
   `CHANGE_ME_STRONG_PASSWORD`, que tambien debe sustituirse obligatoriamente) y la base de
   datos `api_ldap`, con dicho rol como propietario.

2. **Creacion del esquema**, ya conectado a la base de datos `api_ldap` recien creada:

   ```bash
   psql -U postgres -d api_ldap -f sql/postgresql/01_schema_postgresql.sql
   ```

   Este segundo script, ademas de crear tablas/indices/vistas, concede explicitamente a
   `api_ldap_user` los permisos `SELECT, INSERT, UPDATE, DELETE` sobre todas las tablas del
   esquema `public`, MAS el privilegio `CREATE` sobre ese mismo esquema (en PostgreSQL no existe
   un privilegio `INDEX` independiente: `CREATE` sobre el esquema ya cubre tanto `CREATE TABLE`
   como `CREATE INDEX`), y configura `ALTER DEFAULT PRIVILEGES` para que cualquier tabla creada
   en el futuro en ese esquema herede automaticamente los permisos DML.

## Usuario de aplicacion en MariaDB/PostgreSQL

En ambos motores de produccion, el usuario que usa la aplicacion en su operativa normal
(`api_ldap_user`, configurado en `database.mariadb.username` / `database.postgresql.username`)
tiene, por defecto en los scripts `00_create_db_and_user_*`/`01_schema_*`, los permisos DML
habituales (`SELECT, INSERT, UPDATE, DELETE`) MAS los dos privilegios DDL minimos que necesita
`app.db.session.ensure_schema_up_to_date` (ver la seccion siguiente) para poder crear por si
misma las tablas/indices que falten en cada actualizacion futura de la aplicacion -- sin tener
que recordar aplicar a mano el script `01_schema_*.sql` cada vez que una version nueva incorpora
una tabla (por ejemplo, `totp_seeds`): `CREATE` (tablas nuevas) e `INDEX` (indices nuevos en
tablas ya existentes; en MariaDB) / solo `CREATE` sobre el esquema (en PostgreSQL, que ya cubre
ambos casos).

Deliberadamente **nunca** se concede `ALTER` ni `DROP`: ni un fallo de la propia aplicacion ni
una API key/sesion comprometida pueden modificar ni eliminar nada que ya exista, solo faltaria
por crear. La gestion de cambios de columna en tablas existentes sigue reservada por completo a
los scripts SQL versionados en este repositorio y a quien los ejecute con un usuario
administrador. Esto limita el impacto de una eventual vulnerabilidad de inyeccion SQL o de una
API key/sesion comprometida: en el peor de los casos, un atacante podria leer o manipular filas,
o crear una tabla/indice nuevo, pero nunca alterar ni eliminar la estructura ya existente.

Quien prefiera revocar tambien `CREATE`/`INDEX` (cero DDL en absoluto para `api_ldap_user`)
puede hacerlo (`REVOKE CREATE, INDEX ON api_ldap.* FROM 'api_ldap_user'@'%';` en MariaDB, o el
`REVOKE` equivalente sobre el esquema en PostgreSQL): la aplicacion sigue arrancando con
normalidad mientras el esquema ya este completo, y si detecta algo desactualizado se niega a
arrancar con un mensaje claro en lugar de fallar a medias (ver la seccion siguiente); tambien
puede desactivarse la propia comprobacion con `database.auto_create_missing_schema: false` (ver
[CONFIGURATION.md](CONFIGURATION.md)).

## Verificacion y actualizacion automatica del esquema al arrancar

Al arrancar, la aplicacion (`app.main.on_startup`, mediante `app.db.session.
ensure_schema_up_to_date`) comprueba, con **cualquier** motor, que existen todas las tablas y
todos los indices declarados en `app.db.models`, comparando el esquema real (introspeccionado
con `sqlalchemy.inspect`) contra el esperado. El objetivo es que una actualizacion de la imagen
Docker que incorpore una tabla nueva (por ejemplo, `totp_seeds` en una version anterior de este
proyecto) quede reflejada automaticamente en la base de datos ya existente, sin depender de que
quien despliegue recuerde aplicar a mano el script SQL correspondiente.

Puntos importantes de esta comprobacion:

- **Solo gestiona tablas e indices completos, nunca columnas.** No anade columnas nuevas a una
  tabla ya existente, no modifica su tipo y nunca elimina ni altera nada que ya exista. Un
  cambio de columna en una tabla existente sigue exigiendo aplicar manualmente el script SQL
  versionado correspondiente (este proyecto no usa una herramienta de migraciones como Alembic).
- **Nunca se ejecuta en cada peticion**, solo una vez al arrancar el proceso.
- **Respeta el modelo de permisos** descrito en la seccion anterior: si detecta algo
  desactualizado, primero intenta crearlo (mismo mecanismo que usaria el script SQL versionado),
  lo que funciona por defecto gracias a los privilegios `CREATE`/`INDEX` que ya conceden
  `00_create_db_and_user_mariadb.sql`/`01_schema_postgresql.sql`. Si el usuario de aplicacion NO
  tiene esos privilegios (por ejemplo, porque se revocaron deliberadamente para un aislamiento
  mas estricto), ese intento falla con un error de permisos que la aplicacion **no oculta ni
  ignora**: registra un mensaje claro indicando exactamente que tabla/indice falta y que script
  aplicar, y **se niega a arrancar** (lanza `RuntimeError`) en lugar de continuar en un estado a
  medias que fallaria de forma confusa en la primera peticion que tocara lo ausente.
- **Puede desactivarse** con `database.auto_create_missing_schema: false` (ver
  [CONFIGURATION.md](CONFIGURATION.md)) en despliegues donde se prefiera que la aplicacion NUNCA
  intente emitir una sentencia DDL, ni siquiera un intento que vaya a fallar por permisos: en
  ese caso, si el esquema esta desactualizado, la aplicacion se niega a arrancar directamente,
  sin intentar corregirlo.
- Si el esquema ya esta completo (el caso normal tras aplicar el script SQL versionado, o en
  sqlite tras un arranque anterior), la comprobacion es de solo lectura y no emite ninguna
  sentencia DDL.
