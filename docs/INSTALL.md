# Instalacion

Esta guia describe, paso a paso, como instalar y arrancar el servicio en un entorno de
desarrollo local. Para el detalle completo de cada clave de configuracion ver
[CONFIGURATION.md](CONFIGURATION.md); para el modelo de base de datos y los scripts SQL, ver
[DATABASE.md](DATABASE.md).

## 1. Requisitos previos

- **Python 3.11 o superior**, con `venv` disponible (viene incluido en la instalacion estandar de
  Python).
- Acceso de red a un **servidor OpenLDAP** (o cualquier directorio compatible con LDAP v3), con
  una cuenta de servicio de solo lectura para realizar busquedas de usuarios.
- Un motor de base de datos, a elegir entre:
  - **SQLite** (recomendado solo para desarrollo/pruebas; no requiere instalar nada adicional,
    el propio driver viene incluido en la libreria estandar de Python).
  - **MariaDB** (10.x o superior), con acceso administrativo para crear la base de datos y el
    usuario de aplicacion.
  - **PostgreSQL** (13 o superior), con acceso administrativo (rol `postgres` o equivalente).
- Herramientas de cliente del motor elegido si se va a ejecutar los scripts SQL manualmente:
  `sqlite3`, `mysql` (cliente de MariaDB/MySQL) o `psql` (cliente de PostgreSQL).

## 2. Obtener el codigo

```bash
git clone <url-del-repositorio> api
cd api
```

Todas las rutas de esta guia son relativas a la raiz del proyecto.

## 3. Crear el entorno virtual e instalar dependencias

Puede crear el entorno virtual manualmente:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

El fichero `requirements.txt` contiene las dependencias comunes (FastAPI, SQLAlchemy, ldap3,
etc.), validas para cualquier motor, incluido SQLite:

```bash
pip install -r requirements.txt
```

Si se va a usar **MariaDB**, instalar ademas el driver correspondiente (el fichero incluye a su
vez `requirements.txt`, no es necesario ejecutar ambos comandos):

```bash
pip install -r requirements-mariadb.txt
```

Si se va a usar **PostgreSQL**:

```bash
pip install -r requirements-postgresql.txt
```

Alternativamente, `scripts/run_dev.sh` (ver el paso 7) crea por si mismo un entorno virtual en
`./venv` e instala `requirements.txt` automaticamente la primera vez que se ejecuta, por lo que
este paso manual puede omitirse en desarrollo con SQLite. Si se usa MariaDB o PostgreSQL, sera
necesario de todas formas instalar el driver correspondiente dentro de ese mismo entorno virtual
(`source venv/bin/activate && pip install -r requirements-mariadb.txt`, o
`requirements-postgresql.txt`), ya que el script solo instala las dependencias base.

## 4. Preparar el esquema de base de datos

### Opcion A: SQLite (desarrollo)

No es necesario ejecutar ningun script manualmente: al arrancar, la aplicacion comprueba que
existen todas las tablas e indices necesarios y crea automaticamente los que falten (ver
`app.db.session.ensure_schema_up_to_date` y [DATABASE.md](DATABASE.md#verificacion-y-actualizacion-automatica-del-esquema-al-arrancar)).
Si se prefiere crear el esquema explicitamente (por ejemplo, para inspeccionarlo antes de
arrancar la API), se puede usar directamente el script SQL equivalente:

```bash
mkdir -p data
sqlite3 data/api.db < sql/sqlite/01_schema_sqlite.sql
```

### Opcion B: MariaDB

1. Ejecutar el script de creacion de base de datos y usuario de aplicacion, conectado como un
   usuario administrador (por ejemplo `root`):

   ```bash
   mysql -u root -p < sql/mariadb/00_create_db_and_user_mariadb.sql
   ```

   Este script crea la base de datos `api_ldap` y el usuario `api_ldap_user` con la contrasena
   de ejemplo `CHANGE_ME_STRONG_PASSWORD`. **Es obligatorio sustituir esa contrasena** por una
   fuerte y unica antes de usarla en cualquier entorno real (editar el script antes de
   ejecutarlo, o cambiarla despues con `ALTER USER`), y copiar el valor elegido en la variable de
   entorno `DB_PASSWORD` del fichero `.env` (ver el paso 5).

2. Ejecutar el script de esquema (tablas, indices y vistas), tambien con un usuario con permisos
   de DDL:

   ```bash
   mysql -u root -p < sql/mariadb/01_schema_mariadb.sql
   ```

### Opcion C: PostgreSQL

1. Ejecutar el script de creacion del rol y de la base de datos, conectado como un rol con
   privilegios de superusuario (por ejemplo `postgres`):

   ```bash
   psql -U postgres -f sql/postgresql/00_create_db_and_user_postgresql.sql
   ```

   Igual que en MariaDB, este script deja la contrasena de ejemplo
   `CHANGE_ME_STRONG_PASSWORD` para el rol `api_ldap_user`; **sustituyala** por una contrasena
   fuerte antes de usarla en un entorno real y copie el valor en `DB_PASSWORD` (ver el paso 5).

2. Ejecutar el script de esquema, esta vez conectado ya a la base de datos `api_ldap` recien
   creada:

   ```bash
   psql -U postgres -d api_ldap -f sql/postgresql/01_schema_postgresql.sql
   ```

En ambos motores, ejecutar el script de esquema sigue siendo el paso **recomendado**: es el que
concede al usuario de aplicacion tanto los permisos DML como los dos privilegios DDL minimos
(`CREATE`/`INDEX`) que necesita para autorepararse en actualizaciones futuras (ver
[DATABASE.md](DATABASE.md#usuario-de-aplicacion-en-mariadbpostgresql)). La aplicacion, ademas,
comprueba por su cuenta al arrancar que el esquema esta completo y lo corrige si no lo esta; si
esos privilegios se revocaran deliberadamente para un aislamiento mas estricto y algo faltara, la
aplicacion se niega a arrancar con un mensaje claro en vez de hacerlo a medias (ver
[DATABASE.md](DATABASE.md#verificacion-y-actualizacion-automatica-del-esquema-al-arrancar)).

Ver [DATABASE.md](DATABASE.md) para el detalle completo de tablas, indices, vistas y permisos
otorgados en cada motor.

## 5. Configurar variables de entorno

Copiar la plantilla de variables de entorno y completarla con valores propios:

```bash
cp .env.example .env
```

Editar `.env` y definir, como minimo:

| Variable             | Obligatoria                          | Descripcion                                                                |
|----------------------|---------------------------------------|-----------------------------------------------------------------------------|
| `API_SECRET_KEY`     | Si (siempre)                          | Clave secreta ("pepper") usada para proteger API keys, tokens de sesion y tokens de restablecimiento de contrasena. |
| `LDAP_BIND_PASSWORD` | Si (siempre)                          | Contrasena de la cuenta de servicio LDAP (`ldap.bind_dn`).                 |
| `DB_PASSWORD`        | Solo si `database.engine` es `mariadb` o `postgresql` | Contrasena del usuario de aplicacion de base de datos (`api_ldap_user`).   |
| `SMTP_PASSWORD`      | Solo si se habilita el restablecimiento de contrasena por email | Contrasena de la cuenta del servidor SMTP (`smtp.password`); puede dejarse vacia si el servidor no exige autenticacion. |
| `LDAP_PASSWORD_RESET_BIND_PASSWORD` | No (opcional)          | Contrasena de una cuenta de servicio LDAP dedicada para restablecimientos de terceros; si no se define, se reutiliza `LDAP_BIND_PASSWORD`. |
| `API_CONFIG_PATH`    | No (tiene valor por defecto)          | Ruta al fichero YAML de configuracion; por defecto `config/config.yaml`.  |

Genere un valor aleatorio de alta entropia para `API_SECRET_KEY`, por ejemplo:

```bash
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

**Nunca** reutilice los valores de ejemplo de `.env.example` fuera de este proceso de referencia,
y nunca suba el fichero `.env` a control de versiones (ya esta excluido en `.gitignore`).

## 6. Configurar la aplicacion (`config/config.yaml`)

```bash
cp config/config.example.yaml config/config.yaml
```

Edite `config/config.yaml` para ajustar, como minimo:

- `ldap.servers`, `ldap.bind_dn`, `ldap.base_dn`, `ldap.user_search_base` y
  `ldap.user_search_filter` a su directorio real.
- `database.engine` y el bloque correspondiente (`sqlite`, `mariadb` o `postgresql`).
- `api.allowed_ips` con las IPs o redes CIDR autorizadas a consumir la API.
- Opcional: `security.webauthn` para las llaves de seguridad FIDO2 (`rp_id`, `origins` y, si se
  quiere comprobar el modelo de cada llave, `mds_enabled`); ver
  [SECURITY.md](SECURITY.md#llaves-de-seguridad-fido2webauthn).

El detalle completo de cada clave esta en [CONFIGURATION.md](CONFIGURATION.md).

## 7. Primer arranque

En modo desarrollo, use el script incluido:

```bash
scripts/run_dev.sh
```

Este script, la primera vez que se ejecuta, crea un entorno virtual en `./venv` (si todavia no
existe) e instala en el las dependencias de `requirements.txt`; en ejecuciones posteriores
reutiliza ese mismo entorno virtual, actualizando las dependencias si el fichero ha cambiado.
Despues arranca la aplicacion con
`uvicorn app.main:app --reload --host 0.0.0.0 --port 8000 --no-access-log
--forwarded-allow-ips=` (recarga automatica activada, escuchando en todas las interfaces por el
puerto 8000). Si se esta usando MariaDB o PostgreSQL, recuerde instalar antes el driver
correspondiente dentro de ese mismo entorno virtual (ver el paso 3), ya que el script solo
instala las dependencias base.

> **`--no-access-log`**: desactiva el access log propio de `uvicorn`, que tiene un formato
> completamente distinto al del resto de la aplicacion (sin fecha en columna propia, sin IP en
> columna propia...). `app.middleware.request_context.RequestContextMiddleware` genera un
> access log propio, con el mismo formato que el resto del log (ver
> [SECURITY.md](SECURITY.md#formato-uniforme-del-log-de-texto-columnas-incluidos-ip-y-puertos)), que lo
> sustituye.
>
> **`--forwarded-allow-ips=`** (vacio): por defecto, `uvicorn` confia en `X-Forwarded-For`
> proveniente de `127.0.0.1` y reescribe el `client` de la peticion con ese valor (con el
> puerto a 0, al no venir en la cabecera) ANTES de que la aplicacion la vea -- interfiriendo con
> la resolucion propia de IP/puertos de `app.core.client_ip`, pensada para aplicarse en la
> propia aplicacion, no en el servidor ASGI. Con este flag, `app.core.client_ip` es la UNICA
> capa que interpreta `X-Forwarded-For`/`X-Real-IP`.

Alternativamente, puede arrancarse manualmente (por ejemplo, para usar un host/puerto distinto
de los que hay codificados en el script, ajustandolos entonces tambien en `api.host`/`api.port`
de `config/config.yaml`):

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000 --no-access-log --forwarded-allow-ips=
```

## 8. Comprobar que el servicio esta operativo

```bash
curl http://localhost:8000/api/v1/health
```

Debe responder con estado HTTP 200.

## 9. Acceder a la documentacion interactiva

Si `api.swagger.enabled` esta activo (por defecto lo esta en desarrollo), la documentacion
interactiva de la API queda disponible en:

- **Swagger UI**: <http://localhost:8000/docs>
- **ReDoc**: <http://localhost:8000/redoc>
- **Esquema OpenAPI en bruto**: <http://localhost:8000/openapi.json>

Ver [API.md](API.md) para el detalle de cada endpoint y [SECURITY.md](SECURITY.md) para las
recomendaciones de seguridad antes de exponer el servicio fuera de un entorno de desarrollo.
