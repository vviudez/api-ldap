# Docker

Esta guia describe como empaquetar y ejecutar el servicio como imagen Docker. Para la
instalacion "tradicional" (sin contenedores) ver [INSTALL.md](INSTALL.md); para el detalle de
cada clave de `config/config.yaml` ver [CONFIGURATION.md](CONFIGURATION.md); para el modelo de
base de datos y los scripts SQL por motor, ver [DATABASE.md](DATABASE.md).

## 1. Que hace la imagen y por que existen dos volumenes

La imagen (`Dockerfile`, en la raiz del repositorio) empaqueta unicamente el codigo de la
aplicacion (`app/`) y sus dependencias; **no incluye ningun secreto ni configuracion real**. En
tiempo de ejecucion espera que se monten dos volumenes externos:

- **`/config`**: debe contener el fichero `config.yaml` real del despliegue. La aplicacion lo lee
  por defecto desde `/config/config.yaml` (variable de entorno `API_CONFIG_PATH`, fijada con ese
  valor dentro de la imagen; ver [CONFIGURATION.md](CONFIGURATION.md) y `app/config.py`).
- **`/data`**: pensado para persistir la base de datos SQLite (si se usa ese motor) y los logs de
  la aplicacion, de forma que sobrevivan a la destruccion y recreacion del contenedor (por
  ejemplo, al actualizar a una version nueva de la imagen).

Separar la **configuracion** (volumen de solo lectura, distinto por entorno) de los **datos
persistentes** (volumen de lectura/escritura, que debe sobrevivir al ciclo de vida del
contenedor) es una practica habitual en imagenes Docker de este tipo de servicios: la imagen en
si misma es inmutable y desechable, mientras que ambos volumenes viven fuera de ella, en el host
(o en el almacenamiento persistente que gestione el orquestador usado).

## 2. Construir la imagen

```bash
docker build -t api-ldap:latest .
```

El contexto de build excluye automaticamente (ver `.dockerignore`) los entornos virtuales, la
cache de Python, los tests, la documentacion, los scripts SQL, y en particular cualquier secreto
real: `.env`, `.env.*` (salvo `.env.example`) y `config/config.yaml` (salvo
`config/config.example.yaml`) nunca llegan al contexto de build ni, por tanto, a la imagen
resultante.

## 3. Ejecutar con `docker run`

Antes de arrancar el contenedor, prepare en el host los dos volumenes y el fichero de variables
de entorno, tal y como se haria para una instalacion sin Docker (ver
[INSTALL.md](INSTALL.md)):

```bash
mkdir -p config data
cp config/config.example.yaml config/config.yaml   # y editelo (ver seccion 5)
cp .env.example .env                                # y complete los secretos reales
```

Ejecucion completa, con mapeo de puerto y los dos volumenes montados:

```bash
docker run -d \
  --name api-ldap \
  -p 8000:8000 \
  -v $(pwd)/config:/config:ro \
  -v $(pwd)/data:/data \
  --env-file .env \
  api-ldap:latest
```

Notas sobre este comando:

- `-v $(pwd)/config:/config:ro`: el volumen de configuracion se monta **de solo lectura**
  (`:ro`); la aplicacion nunca necesita escribir en su propio `config.yaml`.
- `-v $(pwd)/data:/data`: el volumen de datos se monta en lectura/escritura, para que la base de
  datos SQLite (si aplica) y los logs persistan entre reinicios y recreaciones del contenedor.
- `--env-file .env`: inyecta las variables de entorno descritas en la seccion 6. Tambien puede
  pasarse cada variable por separado con `-e API_SECRET_KEY=... -e LDAP_BIND_PASSWORD=...`, etc.
- Si el volumen `/data` en el host pertenece a un usuario distinto del usuario sin privilegios de
  la imagen (`apiuser`), el contenedor fallara al arrancar con un mensaje explicito (ver la
  seccion 8) sugiriendo ajustar los permisos o anadir `--user $(id -u):$(id -g)` a este comando.
- **Auto-arranque si `./config` o `./data` estan vacios o no existen**: `docker-entrypoint.sh`
  crea automaticamente los directorios de ambos volumenes si no existen, y si `/config` no
  contiene todavia un `config.yaml` real, copia ahi la plantilla `config.example.yaml`
  empaquetada en la propia imagen para que el contenedor pueda arrancar de inmediato (util para
  probar la imagen rapidamente, por ejemplo con Swagger, sin preparar nada de antemano). Esto se
  registra con un aviso bien visible en `docker logs`: esa plantilla usa valores de EJEMPLO
  (servidor LDAP ficticio, credenciales de prueba) y **no es valida para produccion**. Para un
  despliegue real, siga preparando `config/config.yaml` de antemano (los dos comandos de arriba)
  en lugar de depender de este auto-arranque.

## 4. Ejecutar con `docker compose`

El repositorio incluye un `docker-compose.yml` ya preparado con el mismo servicio `api`,
construyendo la imagen desde el `Dockerfile` local:

```bash
docker compose up -d --build
```

Este fichero ya asume los mismos volumenes (`./config:/config:ro`, `./data:/data`) y el mismo
`.env` que el ejemplo de `docker run` de la seccion anterior, ademas de declarar el mismo
`HEALTHCHECK` (ver seccion 8). Para detener y eliminar el contenedor (los volumenes, al ser
carpetas del host, no se eliminan):

```bash
docker compose down
```

## 5. Rutas de datos persistentes dentro de `config.yaml`

Para que la base de datos SQLite y los logs de la aplicacion **persistan realmente** entre
reinicios o recreaciones del contenedor, el `config.yaml` que se monte en `/config` debe apuntar
esas rutas **dentro de `/data`**, por ejemplo:

```yaml
database:
  engine: "sqlite"
  sqlite:
    path: "/data/api.db"

api:
  logging:
    level: "INFO"
    file: "/data/logs/api.log"
```

Lo mismo con la copia local del FIDO Metadata Service, si se activa
(`security.webauthn.mds_cache_file`, por defecto `/data/webauthn-mds3.jwt` en
`config/config.example.yaml`): fuera de `/data` se perderia en cada recreacion y el contenedor
tendria que descargarla de nuevo al arrancar (la FIDO Alliance limita las descargas repetidas).

Si en cambio se dejan las rutas relativas que trae `config/config.example.yaml` por defecto
(`"data/api.db"`, `"logs/api.log"`), esas rutas se resuelven relativas al directorio de trabajo
del proceso dentro del contenedor (`/app`, el `WORKDIR` fijado en el `Dockerfile`), que **no**
esta en ningun volumen: son parte del sistema de ficheros efimero del contenedor y su contenido
se perderia al destruirlo o recrearlo (por ejemplo, al desplegar una imagen nueva).

## 6. Cambiar de motor de base de datos sin reconstruir la imagen

La imagen instala los drivers de los **tres** motores soportados (SQLite, que ya viene en la
libreria estandar de Python; `PyMySQL` para MariaDB; `psycopg2-binary` para PostgreSQL), asi que
pasar de un motor a otro es unicamente un cambio de configuracion:

1. Cree la base de datos y el usuario de aplicacion con los scripts de `sql/` correspondientes al
   motor elegido (ver [DATABASE.md](DATABASE.md); esto se hace **fuera** del contenedor, contra
   un servidor MariaDB/PostgreSQL ya existente).
2. Edite `config.yaml` (el fichero montado en `/config`, en el host): cambie `database.engine` a
   `"mariadb"` o `"postgresql"` y complete el bloque correspondiente (`host`, `port`, `database`,
   `username`; la `password` se referencia con `${DB_PASSWORD}`, ver siguiente seccion).
3. Reinicie el contenedor (`docker restart api-ldap`, o `docker compose restart`). **No** es
   necesario volver a ejecutar `docker build`: el cambio de motor no afecta al contenido de la
   imagen, solo a la configuracion que se le monta.

## 7. Variables de entorno

La imagen acepta exactamente las mismas variables descritas en `.env.example`, ya que
`app/config.py` sigue cargando `.env` con `python-dotenv` (y no sobreescribe variables ya
presentes en el entorno del proceso, ni falla si no encuentra ningun fichero `.env`; este
mecanismo no ha requerido ningun cambio para funcionar dentro de un contenedor):

| Variable             | Obligatoria                                            | Descripcion                                                               |
|----------------------|---------------------------------------------------------|----------------------------------------------------------------------------|
| `API_SECRET_KEY`     | Si (siempre)                                            | Clave secreta ("pepper") usada para proteger API keys y tokens de sesion.  |
| `LDAP_BIND_PASSWORD` | Si (siempre)                                            | Contrasena de la cuenta de servicio LDAP (`ldap.bind_dn`).                 |
| `DB_PASSWORD`        | Solo si `database.engine` es `mariadb` o `postgresql`   | Contrasena del usuario de aplicacion de base de datos (`api_ldap_user`).   |
| `API_CONFIG_PATH`    | No (la imagen ya fija `/config/config.yaml` por defecto)| Ruta al fichero YAML de configuracion dentro del contenedor.               |

Ademas, estos ajustes de seguridad pueden fijarse por variable de entorno (el `docker-compose.yml`
incluido los declara con su valor por defecto). Solo tienen efecto si `config.yaml` los referencia
con `${VAR:-defecto}`, como hace `config/config.example.yaml`; un valor literal en `config.yaml`
prevalece:

| Variable                          | Por defecto | Clave de `config.yaml`                       |
|-----------------------------------|-------------|-----------------------------------------------|
| `AUTH_RATE_LIMIT_ENABLED`         | `true`      | `security.auth_rate_limit.enabled`            |
| `AUTH_RATE_LIMIT_MAX_ATTEMPTS`    | `3`         | `security.auth_rate_limit.max_attempts`       |
| `AUTH_RATE_LIMIT_IP_MAX_ATTEMPTS` | `30`        | `security.auth_rate_limit.ip_max_attempts`    |
| `AUTH_RATE_LIMIT_LOCKOUT_SECONDS` | `60`        | `security.auth_rate_limit.lockout_seconds`    |
| `AUTH_RATE_LIMIT_PROGRESSIVE`     | `false`     | `security.auth_rate_limit.progressive_lockout` |
| `AUTH_RATE_LIMIT_MAX_LOCKOUT_SECONDS` | `3600`  | `security.auth_rate_limit.max_lockout_seconds` |
| `API_TRUSTED_PROXIES`             | `*`         | `api.trusted_proxies`                         |
| `LDAP_VERIFY_CERTIFICATE`         | `false`     | `ldap.verify_certificate`                     |
| `LDAP_CA_CERTS_FILE`              | *(vacia)*   | `ldap.ca_certs_file`                          |
| `SMTP_VERIFY_CERTIFICATE`         | `false`     | `smtp.verify_certificate`                     |
| `SMTP_CA_CERTS_FILE`              | *(vacia)*   | `smtp.ca_certs_file`                          |
| `WEBAUTHN_ENABLED`                | `false`     | `security.webauthn.enabled`                   |
| `WEBAUTHN_RP_ID`                  | *(vacia)*   | `security.webauthn.rp_id`                     |
| `WEBAUTHN_RP_NAME`                | `API LDAP`  | `security.webauthn.rp_name`                   |
| `WEBAUTHN_ORIGINS`                | *(vacia)*   | `security.webauthn.origins` (separadas por comas) |
| `WEBAUTHN_PASSWORDLESS`           | `true`      | `security.webauthn.passwordless_enabled`      |
| `WEBAUTHN_ALLOWED_AAGUIDS`        | *(vacia)*   | `security.webauthn.allowed_aaguids`           |
| `WEBAUTHN_ATTESTATION_ROOT_CERTS_FILE` | *(vacia)* | `security.webauthn.attestation_root_certs_file` |
| `WEBAUTHN_MDS_ENABLED`            | `false`     | `security.webauthn.mds_enabled`               |
| `WEBAUTHN_MDS_CACHE_FILE`         | `/data/webauthn-mds3.jwt` | `security.webauthn.mds_cache_file` |
| `WEBAUTHN_MDS_REJECT_COMPROMISED` | `true`      | `security.webauthn.mds_reject_compromised`    |

Ver [CONFIGURATION.md](CONFIGURATION.md) para el significado de cada una.

Pueden pasarse de tres formas equivalentes:

- `docker run -e API_SECRET_KEY=... -e LDAP_BIND_PASSWORD=... ...`
- `docker run --env-file .env ...`
- `env_file:` / `environment:` en `docker-compose.yml` (ver el fichero incluido en el repositorio)

**Estas variables nunca deben copiarse dentro de la imagen ni del contexto de build**: de ahi que
`.env` (y cualquier `.env.*` salvo `.env.example`) este excluido en `.dockerignore`. Se inyectan
siempre en tiempo de ejecucion, igual que en un despliegue sin Docker.

## 8. Comprobacion de salud (`HEALTHCHECK`)

La imagen declara un `HEALTHCHECK` que, cada **30 segundos** (con un margen inicial de
**10 segundos** tras el arranque, `start_period`, para dar tiempo a que la aplicacion inicialice
antes de que un primer fallo cuente en su contra), hace una peticion HTTP al endpoint publico y
sin autenticacion `GET /api/v1/health` (ver `app/main.py`), con un timeout de **5 segundos** y
hasta **3 reintentos** antes de marcar el contenedor como `unhealthy`. Al ser la imagen base
`python:3.12-slim` (sin `curl` ni `wget` instalados), la comprobacion esta implementada como un
one-liner de Python con `urllib.request` de la libreria estandar, tanto en el `Dockerfile` como
en el `docker-compose.yml` incluido.

Para consultar el estado de salud de un contenedor en marcha:

```bash
docker inspect --format='{{json .State.Health}}' api-ldap
```

O, de forma mas resumida, en la columna `STATUS` de:

```bash
docker ps
```

## 9. Nota de seguridad: TLS

La imagen expone el puerto **8000 sin TLS** (HTTP en claro). Igual que se indica en el
[README](../README.md) del proyecto y en [SECURITY.md](SECURITY.md), en produccion el contenedor
debe ejecutarse **detras de un proxy reverso** (nginx, traefik o equivalente) que termine TLS
(certificado HTTPS) y reenvie el trafico a la API por HTTP en una red interna/privada; la propia
aplicacion no implementa terminacion TLS, con o sin Docker.

En sentido contrario, las conexiones **salientes** de la API hacia el servidor LDAP y el servidor
SMTP si van cifradas. Con `LDAP_VERIFY_CERTIFICATE` / `SMTP_VERIFY_CERTIFICATE` a `true`
(recomendado; por defecto `false`) se valida ademas el certificado del servidor contra el almacen
de CAs publicas de la imagen. Si alguno usa un certificado de una CA interna, copie el PEM de esa
CA al directorio montado en `/config` e indiquelo en `LDAP_CA_CERTS_FILE` / `SMTP_CA_CERTS_FILE`
(p.ej. `/config/ca-interna.pem`); ver [LDAP.md](LDAP.md#validacion-del-certificado-del-servidor).

## 10. Lo que esta imagen NO incluye

Ni la imagen ni el `docker-compose.yml` incluidos levantan un servidor LDAP ni un servidor de
base de datos: si se usa MariaDB o PostgreSQL como motor, esos servidores son infraestructura
**externa** a este cambio, exactamente igual que el propio servidor LDAP contra el que autentica
el servicio (ver [LDAP.md](LDAP.md) y [DATABASE.md](DATABASE.md)). Si en el futuro se quisiera un
entorno de desarrollo "todo en uno" (por ejemplo, con un contenedor de OpenLDAP y otro de MariaDB
de prueba), podrian anadirse como servicios adicionales al `docker-compose.yml`, pero eso queda
fuera del alcance de este cambio.

## 11. Publicar una version

`scripts/publicar.sh` publica la version de `app/main.py` desde el HEAD del repositorio de
desarrollo. Antes de ejecutarlo, la version debe tener su entrada en `CHANGELOG.md` y estar
commiteada y subida.

```bash
DOCKERHUB_TOKEN=... ./scripts/publicar.sh
```

1. Comprueba que no hay cambios sin commit, que HEAD esta subido y que el CHANGELOG tiene la
   version, y ejecuta los tests.
2. Vuelca el codigo al repositorio publico <https://github.com/vviudez/api-ldap> (un commit por
   version) y hace push.
3. Construye la imagen para `linux/amd64` y `linux/arm64` y la sube a Docker Hub como
   `vviudez/api-ldap:<version>` y `latest`.
4. Analiza la imagen publicada con Trivy (vulnerabilidades HIGH y CRITICAL; solo informa).
5. Actualiza el texto de Docker Hub con `README.md`. Por eso el README solo usa enlaces
   absolutos (a GitHub): los relativos no funcionan en Docker Hub, y el script se detiene si
   encuentra alguno. Sin `DOCKERHUB_TOKEN` (token de acceso de Docker Hub con permiso
   *Read & Write*), indica que se copie a mano.

Cada paso se puede omitir con `--sin-tests`, `--sin-github`, `--sin-imagen`, `--sin-trivy` o
`--sin-readme`.
