# =============================================================================
# Imagen Docker de produccion para la API de autenticacion LDAP
# =============================================================================
# Esta imagen empaqueta el servicio para ejecutarse con "uvicorn" (sin
# recarga automatica: es la variante de produccion, a diferencia de
# scripts/run_dev.sh) detras de un usuario sin privilegios, esperando que se
# monten dos volumenes externos:
#   - /config : debe contener el config.yaml real del despliegue.
#   - /data   : persiste aqui la base de datos SQLite (si se usa ese motor)
#               y los logs de la aplicacion entre recreaciones del contenedor.
# Ver docs/DOCKER.md para el detalle completo de uso (docker run / compose).

FROM python:3.12-slim

# -----------------------------------------------------------------------------
# Actualizacion de paquetes del sistema base y eliminacion de "perl-base"
# -----------------------------------------------------------------------------
# "apt-get upgrade" aplica, en tiempo de build, cualquier parche de seguridad
# de Debian que ya exista para los paquetes del sistema base pero que
# todavia no se haya incorporado a la imagen oficial "python:3.12-slim" (que
# no se reconstruye a diario): es una defensa barata frente a CVEs del
# sistema operativo, no solo de las dependencias Python. Por ejemplo,
# CVE-2026-13595 (util-linux/libblkid) ya tiene version corregida en
# "trixie-security" en el momento de escribir esto, pero la imagen base
# oficial aun no la incluye: este paso la aplica igualmente.
#
# "tar" tambien aparece en algunos analisis de vulnerabilidades (por ejemplo
# CVE-2025-45582, sobre sobrescritura de ficheros al extraer DOS archivos tar
# no confiables sucesivamente sin limpiar el directorio entre medias -- de
# hecho ni Debian ni el propio proyecto GNU tar la consideran un fallo real,
# sino un comportamiento documentado). No se elimina "tar": a diferencia de
# "perl-base", es Essential Y ADEMAS dependencia directa de "dpkg" (romperia
# la gestion de paquetes de la propia imagen). En cualquier caso esta
# aplicacion nunca invoca "tar" ni extrae archivos de este tipo, confiables o
# no, por lo que la vulnerabilidad no es explotable aqui.
#
# "perl-base" (el interprete minimo de Perl) viene instalado en la imagen
# base como dependencia transitiva de herramientas de Debian, pero esta
# aplicacion no invoca "perl" en ningun punto (ni en tiempo de build ni de
# ejecucion): se elimina por completo para no cargar con sus CVEs cuando
# Debian tarda en publicar una version corregida (situacion habitual: varias
# vulnerabilidades de "perl" quedan "vulnerable, sin fix" en Debian trixie
# durante meses). Al ser un paquete "Essential" de dpkg, hace falta
# "--allow-remove-essential" para poder desinstalarlo; se ha comprobado
# manualmente (build completo + arranque + healthcheck) que su ausencia no
# afecta en nada al funcionamiento de la aplicacion.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get purge -y --allow-remove-essential perl-base \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# -----------------------------------------------------------------------------
# Por que NO se usa un build multi-stage
# -----------------------------------------------------------------------------
# Ninguna dependencia de este proyecto necesita compilarse en tiempo de build:
# "psycopg2-binary" (driver de PostgreSQL) distribuye wheels precompiladas
# para las plataformas habituales (no requiere libpq-dev ni un compilador de
# C), y el resto de dependencias (FastAPI, SQLAlchemy, ldap3, PyMySQL, etc.)
# son paquetes Python puro. Por tanto, una etapa "builder" separada de la
# etapa final no reduciria el tamano de la imagen ni el tiempo de build en
# este caso concreto, y se ha optado deliberadamente por una imagen de una
# sola etapa para mantener el Dockerfile simple. Esto no es un descuido: si
# en el futuro se anadiera una dependencia que si compile extensiones
# nativas, reconsiderar este punto.

# -----------------------------------------------------------------------------
# Variables de entorno del propio interprete/pip (no confundir con la
# configuracion de la aplicacion, que llega via API_CONFIG_PATH mas abajo)
# -----------------------------------------------------------------------------
# PYTHONDONTWRITEBYTECODE: evita que Python escriba ficheros .pyc dentro de
#   la imagen (no aportan nada en un contenedor de corta vida y solo ocupan
#   espacio).
# PYTHONUNBUFFERED: fuerza a que stdout/stderr no se almacenen en buffer, de
#   forma que los logs de la aplicacion (y de uvicorn) aparezcan de inmediato
#   en "docker logs" en lugar de quedar retenidos hasta que el buffer se
#   llene.
# PIP_NO_CACHE_DIR / PIP_DISABLE_PIP_VERSION_CHECK: evitan que pip guarde
#   cache de paquetes descargados (innecesaria una vez instalados, solo
#   engordaria la capa) y su aviso de nueva version disponible.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# -----------------------------------------------------------------------------
# Actualizacion de "pip"
# -----------------------------------------------------------------------------
# La version de "pip" que trae "python:3.12-slim" queda fija en la imagen
# base (25.0.1 al escribir esto) y no la actualiza el "apt-get upgrade"
# anterior (pip no se instala via "apt", sino embebido por la propia imagen
# oficial de Python). Se sube aqui explicitamente a la ultima version
# estable disponible en el momento del build, entre otras cosas porque
# corrige dos CVEs conocidas de "pip" (CVE-2025-8869, sobre enlaces
# simbolicos al extraer un sdist en tar; CVE-2026-6357, sobre la
# comprobacion de auto-actualizacion importando modulos justo instalados por
# un wheel). Ninguna de las dos requiere en la practica instalar paquetes de
# origen no confiable (aqui solo se instalan los "requirements*.txt" propios
# del proyecto), pero no cuesta nada evitarlas de raiz.
RUN pip install --upgrade pip

# -----------------------------------------------------------------------------
# Instalacion de dependencias (capa cacheable)
# -----------------------------------------------------------------------------
# Se copian PRIMERO, y UNICAMENTE, los ficheros de requirements, y se
# instalan antes de copiar el codigo de la aplicacion (mas abajo). Docker
# invalida la cache de una capa "COPY"/"RUN" cuando cambia el contenido que
# copia; como los requirements cambian con mucha menos frecuencia que el
# codigo de app/, este orden evita reinstalar todas las dependencias en cada
# build tras el simple cambio de un fichero .py.
#
# Se instalan los TRES ficheros de requirements (base + mariadb +
# postgresql), no solo el que corresponderia al motor "por defecto", para
# que esta MISMA imagen sirva para cualquiera de los tres motores de base de
# datos soportados (sqlite, mariadb, postgresql): cambiar de motor es
# unicamente un cambio de "database.engine" en el config.yaml montado en
# /config, sin necesidad de reconstruir la imagen (ver docs/DOCKER.md).
COPY requirements.txt requirements-mariadb.txt requirements-postgresql.txt ./
RUN pip install -r requirements.txt \
    -r requirements-mariadb.txt \
    -r requirements-postgresql.txt

# -----------------------------------------------------------------------------
# Eliminacion de "pip" tras usarlo
# -----------------------------------------------------------------------------
# "pip" es una herramienta de build (instala los "requirements*.txt" de
# arriba): la aplicacion, ya en ejecucion con "uvicorn", no lo necesita para
# nada. Se desinstala aqui, una vez completadas todas las instalaciones,
# para no cargar en la imagen final con sus propias dependencias vendorizadas
# (empaquetadas dentro del propio paquete "pip", en "pip/_vendor/", con
# copias independientes de sus propias versiones fijas -- no relacionadas
# con lo que instale este mismo "pip" para el proyecto). En particular,
# "pip" vendoriza una copia de "msgpack" que en la version aqui usada
# corresponde a una version con una vulnerabilidad conocida (CVE-2026-57585 /
# GHSA-6v7p-g79w-8964, uso de un "Unpacker" tras un error ya capturado); y su
# "vendor.txt" menciona (aunque sin llegar a incluir el codigo real, solo el
# numero de version que usaria para una instalacion aislada de un sdist
# antiguo) "setuptools", lo que basta para que algunos escaneres de
# vulnerabilidades (p.ej. Docker Scout) reporten falsamente dicho
# "setuptools" como presente (CVE-2025-47273, CVE-2026-59890) cuando en
# realidad el paquete no esta instalado en ningun punto de esta imagen.
# Eliminar "pip" evita ambos problemas de raiz en vez de esperar a que el
# propio proyecto "pip" actualice sus dependencias vendorizadas. Se elimina
# tambien el wheel de pip que empaqueta "ensurepip" (usado solo para crear
# entornos virtuales nuevos, algo que este contenedor nunca hace) porque
# contiene su propia copia vendorizada independiente de las mismas
# dependencias.
RUN python3 -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.12/ensurepip/_bundled \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12

# -----------------------------------------------------------------------------
# Codigo de la aplicacion
# -----------------------------------------------------------------------------
# Se copia UNICAMENTE el directorio "app/": tests/, docs/, sql/, scripts/,
# entornos virtuales (.venv/, venv/), config/, data/, logs/ y .env no son
# necesarios en tiempo de ejecucion dentro del contenedor y quedan excluidos
# del contexto de build via .dockerignore (que ademas es la barrera que
# impide que un .env con secretos reales llegue nunca a la imagen).
COPY app/ ./app/

# -----------------------------------------------------------------------------
# Plantilla de configuracion de ejemplo (para autoarranque en /config)
# -----------------------------------------------------------------------------
# Se empaqueta una copia de "config/config.example.yaml" en una ruta AJENA a
# "/config" (para no confundirla nunca con la configuracion real montada por
# el usuario), pensada UNICAMENTE para que "docker-entrypoint.sh" pueda
# copiarla a "/config/config.yaml" si el volumen montado ahi esta vacio (por
# ejemplo, la primera vez que se arranca el contenedor). No contiene ningun
# secreto real: los valores sensibles se referencian con "${VAR}", resueltos
# en tiempo de ejecucion, nunca escritos en el propio fichero (y, en
# cualquier caso, ".dockerignore" ya impide que "config/config.yaml" -- la
# configuracion real -- llegue jamas al contexto de build).
COPY config/config.example.yaml /usr/local/share/api-ldap/config.example.yaml

# -----------------------------------------------------------------------------
# Script de entrada
# -----------------------------------------------------------------------------
# Se instala en /usr/local/bin (ya presente en el PATH de la imagen base)
# para poder invocarlo por nombre desde ENTRYPOINT sin ruta absoluta.
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# -----------------------------------------------------------------------------
# Usuario y grupo de sistema sin privilegios
# -----------------------------------------------------------------------------
# El proceso de la aplicacion NUNCA debe ejecutarse como root dentro del
# contenedor: se crea un usuario y grupo de sistema dedicados ("apiuser",
# sin directorio home, sin shell de login utilizable) y se le concede la
# propiedad de "/app" (codigo, no necesita escribir en el pero se deja
# consistente) y de los futuros puntos de montaje "/config" y "/data", que
# la aplicacion necesita poder leer (config.yaml) y leer/escribir
# (base de datos sqlite, ficheros de log) respectivamente en tiempo de
# ejecucion.
RUN groupadd --system apiuser \
    && useradd --system --gid apiuser --no-create-home --shell /usr/sbin/nologin apiuser \
    && mkdir -p /data /config \
    && chown -R apiuser:apiuser /app /data /config

# -----------------------------------------------------------------------------
# Volumenes externos
# -----------------------------------------------------------------------------
# "/config" debe montarse con el config.yaml real del despliegue (ver
# API_CONFIG_PATH justo debajo); "/data" esta pensado para persistir la base
# de datos SQLite y los logs de la aplicacion, de forma que sobrevivan a la
# destruccion/recreacion del contenedor. Separar configuracion de datos
# persistentes en volumenes independientes es una practica habitual en
# imagenes Docker de este tipo de servicios.
VOLUME ["/config", "/data"]

# Ruta por defecto del fichero de configuracion dentro del contenedor: debe
# coincidir con el punto de montaje del volumen "/config" declarado arriba.
# Esta variable ya existe en el proyecto (ver app/config.py, get_settings) y
# no requiere ningun cambio de codigo: simplemente se le da aqui un valor por
# defecto adecuado al entorno de contenedor en lugar del "config/config.yaml"
# relativo que se usa en desarrollo local.
ENV API_CONFIG_PATH=/config/config.yaml

# Puerto en el que escucha uvicorn (ver CMD mas abajo y api.port en la
# configuracion, que debe coincidir si se cambia).
EXPOSE 8000

# A partir de aqui, todo se ejecuta como el usuario sin privilegios creado
# mas arriba (incluyendo el ENTRYPOINT y el CMD).
USER apiuser

# -----------------------------------------------------------------------------
# Comprobacion de salud (HEALTHCHECK)
# -----------------------------------------------------------------------------
# La imagen base "python:3.12-slim" no incluye curl ni wget instalados por
# defecto (y anadirlos solo para esto supondria una capa adicional
# innecesaria), asi que la comprobacion se implementa con un one-liner de
# Python usando exclusivamente "urllib.request" (libreria estandar, siempre
# disponible) contra el endpoint publico y sin autenticacion
# GET /api/v1/health (ver app/main.py). Una excepcion no capturada (fallo de
# conexion, timeout, codigo de estado de error) produce una salida distinta
# de 0, que Docker interpreta como "unhealthy".
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4)"]

# El ENTRYPOINT realiza las comprobaciones previas al arranque (ver
# docker-entrypoint.sh: volumen /config montado, /data escribible) y despues
# cede el control, via "exec", al CMD por defecto -- o al comando que se le
# indique a "docker run ... <comando>", si se sobreescribe. Sin "--reload":
# esta es la imagen de produccion (para desarrollo con recarga automatica se
# sigue usando scripts/run_dev.sh fuera de Docker).
#
# --no-access-log: el access log propio de uvicorn tiene un formato completamente distinto al
# del resto de la aplicacion (sin fecha en columna propia, sin IP en columna propia...);
# RequestContextMiddleware (app.middleware.request_context) genera uno propio, con el mismo
# formato que el resto del log, que lo sustituye (ver app.core.logging_config).
#
# --forwarded-allow-ips="": por defecto, uvicorn confia en la cabecera X-Forwarded-For
# proveniente de "127.0.0.1" y REESCRIBE el "client" de la peticion con ese valor (con el
# puerto a 0, al no venir en la cabecera) ANTES de que la aplicacion vea la peticion --
# interfiriendo con la resolucion propia de IP/puertos de app.core.client_ip (pensada para
# aplicarse en la propia aplicacion, no en el servidor ASGI) y dejando el puerto de origen del
# log siempre a "0" en cuanto el proxy reverso conecte desde localhost. Con este flag, uvicorn
# no reescribe nunca el "client": app.core.client_ip es la UNICA capa que interpreta
# X-Forwarded-For/X-Real-IP.
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--forwarded-allow-ips="]
