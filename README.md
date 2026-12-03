# API de autenticacion LDAP, API keys y sesiones

Servicio API construido con **Python 3.11+** y **FastAPI** que actua como capa de autenticacion
y gestion de sesiones para otras aplicaciones internas. Sus responsabilidades principales son:

- **Autenticar usuarios** contra un servidor **OpenLDAP** (o cualquier directorio compatible con
  LDAP v3), validando usuario y contrasena mediante un patron de doble *bind*.
- **Emitir y gestionar API keys de larga duracion**, pensadas como sustituto de las credenciales
  LDAP para integraciones automatizadas (scripts, tareas programadas, otros servicios) que no
  pueden o no deben mantener una sesion basada en cookie.
- **Gestionar sesiones de usuario respaldadas por cookie**, con su estado persistido en una base
  de datos relacional (SQLite, MariaDB o PostgreSQL, segun configuracion), lo que permite
  invalidarlas de forma inmediata y centralizada.
- **Generar y verificar semillas TOTP** (contrasenas de un solo uso basadas en tiempo, RFC 6238)
  de autoservicio, cada una con su propia descripcion y algoritmo HMAC (SHA1 por defecto, o
  SHA256/SHA512 si se solicita), comprobando un codigo recibido contra todas las semillas activas
  del usuario.
- **Verificar llaves de seguridad FIDO2/WebAuthn** (YubiKey, Thetis, passkeys...), opcionales:
  como segundo factor alternativo al TOTP y para entrar sin contrasena (llave con PIN o
  biometria). Opcionalmente, con el FIDO Metadata Service (MDS3), comprueba que cada llave es
  del modelo que dice ser y rechaza los modelos comprometidos. Desactivadas por defecto; ver
  [SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md#llaves-de-seguridad-fido2webauthn).
- **Registrar en una tabla de auditoria** los eventos de seguridad relevantes (inicios de sesion,
  cierres de sesion, creacion/revocacion de API keys, consultas de grupos).
- **Limitar los intentos de autenticacion** (login, contrasena actual y verificacion TOTP): por
  defecto, 3 intentos fallidos por usuario (30 por IP) y bloqueo de 1 minuto, configurable desde
  `config.yaml` o el `docker-compose.yml`.

Version actual: **1.9.0**. Los cambios de cada version, y lo que hay que revisar antes de
actualizar, estan en [CHANGELOG.md](https://github.com/vviudez/api-ldap/blob/main/CHANGELOG.md).

Codigo fuente y documentacion: <https://github.com/vviudez/api-ldap>. Imagen Docker
(amd64 y arm64): [`vviudez/api-ldap`](https://hub.docker.com/r/vviudez/api-ldap).

> **Actualizando desde 1.8.x:** revise las notas de la [1.9.0](https://github.com/vviudez/api-ldap/blob/main/CHANGELOG.md#190---2026-12-03).
> El restablecimiento de contrasena por email ya no revoca las API keys (solo cierra las
> sesiones), y para usar las llaves de seguridad hay que anadir a `config.yaml` el bloque
> `webauthn` de `config/config.example.yaml`.
>
> **Actualizando desde 1.7.x:** revise las notas de la [1.8.0](https://github.com/vviudez/api-ldap/blob/main/CHANGELOG.md#180---2026-11-30).
> En particular, el nuevo limite de intentos esta activo por defecto, y la validacion del
> certificado de LDAP/SMTP es configurable (`verify_certificate`, desactivada por defecto; se
> recomienda activarla).

## Arquitectura en alto nivel

```
                        +---------------------------+
                        |  Cliente (navegador,      |
                        |  script, integracion)     |
                        +-------------+-------------+
                                      | HTTPS
                                      v
                        +----------------------------+
                        |  Proxy reverso             |
                        |  (nginx / traefik)         |
                        |  Termina TLS aqui          |
                        +-------------+--------------+
                                      | HTTP (red interna/privada)
                                      v
                        +----------------------------+
                        |   API FastAPI              |
                        |   (uvicorn, Python 3.11+)  |
                        +---------+---------+--------+
                                  |         |
                   Autenticacion  |         |  Persistencia
                   de usuarios    |         |  (api_keys, user_sessions,
                   (doble bind,   |         |   api_key_sessions,
                    LDAPS/        |         |   totp_seeds, webauthn_*,
                    STARTTLS)     |         |   audit_log)
                                  v         v
                     +------------------+  +----------------------------+
                     |  Servidor(es)    |  |  Base de datos             |
                     |  OpenLDAP /      |  |  SQLite / MariaDB /        |
                     |  compatible      |  |  PostgreSQL (segun config) |
                     +------------------+  +----------------------------+
```

Si se activa el FIDO Metadata Service (`security.webauthn.mds_enabled`), la API se conecta
ademas a `https://mds3.fidoalliance.org/` y a `http://crl.globalsign.com/` una vez al dia (ver
[docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md#fido-metadata-service-mds3)).

La API nunca guarda contrasenas de usuario ni valores en claro de API keys o tokens de sesion:
solo un hash HMAC-SHA256 de estos ultimos (ver [docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md)).

## Endpoints principales

Todos ellos viven bajo el prefijo `/api/v1/auth`:

| Metodo | Ruta                    | Descripcion                                                              |
|--------|--------------------------|---------------------------------------------------------------------------|
| POST   | `/login`                 | Autentica a un usuario contra LDAP (o valida una API key) y abre sesion. Limitado a 3 intentos fallidos por minuto (configurable). |
| GET    | `/groups`                | Devuelve los grupos LDAP (memberOf) del usuario autenticado.              |
| GET    | `/me`                     | Devuelve los atributos editables del usuario (mas uid/cn) con su valor actual. |
| PATCH  | `/me`                     | Modifica atributos propios del usuario en LDAP (requiere su contrasena actual). |
| POST   | `/me/photo`               | Sube o reemplaza la foto de perfil (`jpegPhoto`), como `multipart/form-data` (requiere su contrasena actual). |
| GET    | `/me/photo`               | Devuelve la foto de perfil actual (`Content-Type: image/jpeg`), lista para usar como `src` de un `<img>`. |
| POST   | `/password`               | Cambia la propia contrasena LDAP (requiere la contrasena actual; invalida todas las sesiones). |
| POST   | `/password-reset/request` | **Publico** (sin autenticacion). Solicita un restablecimiento de contrasena por email; siempre responde igual, exista o no el email. |
| POST   | `/password-reset/confirm` | **Publico** (sin autenticacion). Confirma el restablecimiento con el token recibido por email; cierra las sesiones del usuario; no revoca sus API keys ni sus llaves. |
| POST   | `/apikeys`                | Genera una nueva API key de larga duracion. No admite sesiones abiertas con una API key; con una sesion abierta con llave de seguridad exige ademas `current_password`. |
| GET    | `/apikeys`                | Lista las API keys (activas, caducadas o revocadas) del usuario.          |
| DELETE | `/apikeys/{key_id}`       | Revoca una API key propiedad del usuario autenticado.                    |
| POST   | `/totp/seeds`             | Genera una nueva semilla TOTP (RFC 6238) para el usuario autenticado.     |
| POST   | `/totp/seeds/{seed_id}/email` | Envia por correo (a la direccion LDAP del usuario) los datos de una semilla. |
| GET    | `/totp/seeds`             | Lista las semillas TOTP (activas o revocadas) del usuario.                |
| DELETE | `/totp/seeds/{seed_id}`   | Revoca (logicamente) una semilla TOTP propiedad del usuario autenticado.   |
| DELETE | `/totp/seeds/{seed_id}/permanent` | Elimina definitivamente una semilla TOTP (sin posibilidad de recuperacion). |
| POST   | `/totp/verify`            | Verifica un codigo TOTP contra todas las semillas activas del usuario.    |
| POST   | `/logoff`                 | Cierra sesion: invalida todas las sesiones activas del usuario.          |
| GET    | `/webauthn/config`        | **Publico**. Si las llaves de seguridad y el acceso sin contrasena estan activos. |
| POST   | `/webauthn/credentials/options` + `/webauthn/credentials` | Registra una llave de seguridad (exige la contrasena actual; no con una API key). |
| GET    | `/webauthn/credentials`   | Lista las llaves del usuario (con el modelo y avisos de seguridad si se usa el FIDO MDS). |
| DELETE | `/webauthn/credentials/{id}` (`/permanent`) | Revoca (o elimina) una llave y cierra las sesiones abiertas con ella. |
| POST   | `/webauthn/assertion/options` + `/verify` | Llave de seguridad como segundo factor, alternativa al TOTP. |
| POST   | `/webauthn/login/options` + `/verify` | **Publico**. Acceso sin contrasena con una llave con PIN o biometria; misma respuesta que `/login`. |

Ademas, la API expone `GET /api/v1/health` como comprobacion de vida del servicio (sin
autenticacion). El detalle completo de peticiones/respuestas esta en
[docs/API.md](https://github.com/vviudez/api-ldap/blob/main/docs/API.md) y, de forma interactiva, en Swagger UI (`/docs`).

## Puesta en marcha rapida (quick start)

```bash
# 1. Clonar el repositorio
git clone <url-del-repositorio> api
cd api

# 2. Copiar y ajustar la configuracion
cp config/config.example.yaml config/config.yaml
# Editar config/config.yaml: servidores LDAP, motor de base de datos, IPs permitidas, etc.

# 3. Copiar y completar las variables de entorno (secretos)
cp .env.example .env
# Editar .env: API_SECRET_KEY, LDAP_BIND_PASSWORD y, si aplica, DB_PASSWORD.

# 4. Arrancar el servicio en modo desarrollo
#    (crea automaticamente un entorno virtual en ./venv, instala requirements.txt
#    y lanza uvicorn con recarga automatica)
scripts/run_dev.sh

# Si se usa MariaDB o PostgreSQL en lugar de SQLite, instalar ademas, dentro de
# ese mismo entorno virtual, el driver correspondiente antes de arrancar:
#   source venv/bin/activate
#   pip install -r requirements-mariadb.txt      # o requirements-postgresql.txt

# 5. Abrir la documentacion interactiva
#    http://localhost:8000/docs   (Swagger UI)
#    http://localhost:8000/redoc  (ReDoc)
```

Ademas de fijar la cookie de sesion habitual, `POST /login` devuelve tambien un `access_token` de
tipo `bearer` en el cuerpo de la respuesta, pensado para pegarlo directamente en el boton
"Authorize" de Swagger UI y probar asi los endpoints protegidos desde `/docs` (ver
[docs/API.md](https://github.com/vviudez/api-ldap/blob/main/docs/API.md)).

Para una instalacion detallada (incluyendo la creacion del esquema de base de datos con los
scripts SQL de `sql/`), ver [docs/INSTALL.md](https://github.com/vviudez/api-ldap/blob/main/docs/INSTALL.md).

## Docker

El servicio tambien puede empaquetarse como imagen Docker, pensada para montarse con dos
volumenes externos (`/config` para el `config.yaml` real y `/data` para persistir la base de
datos SQLite y los logs) e instala de fabrica los drivers de los tres motores de base de datos
soportados. Arranque minimo:

```bash
docker build -t api-ldap:latest .
docker run -d -p 8000:8000 -v $(pwd)/config:/config:ro -v $(pwd)/data:/data --env-file .env api-ldap:latest
```

Ver [docs/DOCKER.md](https://github.com/vviudez/api-ldap/blob/main/docs/DOCKER.md) para el detalle completo (incluye tambien el
`docker-compose.yml` incluido en el repositorio).

## Documentacion

- [docs/INSTALL.md](https://github.com/vviudez/api-ldap/blob/main/docs/INSTALL.md) &mdash; instalacion paso a paso.
- [docs/DOCKER.md](https://github.com/vviudez/api-ldap/blob/main/docs/DOCKER.md) &mdash; empaquetado y ejecucion como imagen Docker.
- [docs/CONFIGURATION.md](https://github.com/vviudez/api-ldap/blob/main/docs/CONFIGURATION.md) &mdash; referencia completa de `config/config.yaml`.
- [docs/API.md](https://github.com/vviudez/api-ldap/blob/main/docs/API.md) &mdash; documentacion de los endpoints (request/response, codigos de estado, autenticacion).
- [docs/DATABASE.md](https://github.com/vviudez/api-ldap/blob/main/docs/DATABASE.md) &mdash; modelo de datos, indices, vistas y scripts SQL por motor.
- [docs/LDAP.md](https://github.com/vviudez/api-ldap/blob/main/docs/LDAP.md) &mdash; configuracion LDAP, pool de servidores y patron de doble bind.
- [docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md) &mdash; decisiones de seguridad del proyecto.
- [CHANGELOG.md](https://github.com/vviudez/api-ldap/blob/main/CHANGELOG.md) &mdash; cambios de cada version y notas de actualizacion.

## Nota sobre despliegue en produccion

Este servicio esta diseñado para ejecutarse **detras de un proxy reverso** (nginx, traefik o
equivalente) en cualquier entorno de produccion. El proxy reverso es quien debe **terminar TLS**
(certificado HTTPS) y reenviar el trafico a la API por HTTP en una red interna/privada; la propia
API no implementa terminacion TLS. Ver tambien la recomendacion de filtrado de IPs de origen y
demas medidas de seguridad en [docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md).

Las conexiones **salientes** de la API hacia LDAP y SMTP si van cifradas. Se recomienda activar
la validacion de su certificado (`ldap.verify_certificate` / `smtp.verify_certificate`, o
`LDAP_VERIFY_CERTIFICATE` / `SMTP_VERIFY_CERTIFICATE` en el compose), con las CAs publicas del
sistema o la CA indicada en `ca_certs_file` si se usa una PKI interna (ver
[docs/LDAP.md](https://github.com/vviudez/api-ldap/blob/main/docs/LDAP.md#validacion-del-certificado-del-servidor)).

Indique tambien en `api.trusted_proxies` (`API_TRUSTED_PROXIES`) la IP del proxy reverso: con el
valor por defecto (`"*"`), cualquiera que llegue a la API sin pasar por el proxy (o a traves de
un proxy que anade a `X-Forwarded-For` en lugar de sobrescribirla) puede falsear su IP en la
auditoria y en el limite de intentos por IP (ver
[docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md#proxies-de-confianza-apitrusted_proxies)). Si la usa
authservice (que reenvia la IP del navegador en `X-Forwarded-For` desde su 1.6.0), incluya
tambien la IP de authservice: si no, la auditoria y los limites por IP veran a todos sus usuarios
con la misma IP.

Con las llaves de seguridad, `WEBAUTHN_RP_ID` es el dominio comun de todas las instancias de
authservice y selfservice y `WEBAUTHN_ORIGINS` la lista de sus URLs exactas, replicas incluidas
(ver [docs/SECURITY.md](https://github.com/vviudez/api-ldap/blob/main/docs/SECURITY.md#llaves-de-seguridad-fido2webauthn)).

## Licencia

Distribuido bajo la licencia MIT. Ver [LICENSE](https://github.com/vviudez/api-ldap/blob/main/LICENSE).
