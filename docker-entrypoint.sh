#!/bin/sh
# =============================================================================
# Punto de entrada del contenedor Docker de la API de autenticacion LDAP.
# =============================================================================
# Antes de arrancar la aplicacion: 1) asegura que los directorios de los dos
# volumenes externos ("/config" y "/data") existen, creandolos si no; 2) si
# no hay todavia un "config.yaml" real en "/config", arranca de todos modos
# creando uno a partir de la plantilla de ejemplo empaquetada en la propia
# imagen (avisando bien visible de que esa plantilla no es valida para
# produccion); y 3) comprueba que "/data" es escribible para el usuario
# actual. Si el paso 3 falla, corta la ejecucion con un mensaje claro en
# español -- en lugar de dejar que la aplicacion arranque y falle mas
# adelante con un traceback de Python confuso.
#
# Se escribe en "sh" puro (no bash): la imagen "python:3.12-slim" solo
# garantiza disponible la shell minima ("dash" en Debian), y "set -eu" hace
# que el script termine inmediatamente ante el primer error (-e) o el uso de
# una variable no definida (-u).
set -eu

# Se respeta la variable de entorno API_CONFIG_PATH si esta definida (es la
# misma que usa app/config.py, ver app.config.get_settings), con
# "/config/config.yaml" como valor por defecto -- el mismo que fija la
# imagen via ENV en el Dockerfile -- por si alguien la desactivara al
# arrancar el contenedor (por ejemplo, con "docker run -e API_CONFIG_PATH=").
CONFIG_PATH="${API_CONFIG_PATH:-/config/config.yaml}"
CONFIG_DIR=$(dirname "$CONFIG_PATH")
DATA_DIR="/data"

# Plantilla de ejemplo empaquetada en la imagen (ver Dockerfile, COPY
# "config/config.example.yaml"), usada UNICAMENTE para el bootstrap del
# paso 2 si "$CONFIG_PATH" todavia no existe.
EXAMPLE_CONFIG="/usr/local/share/api-ldap/config.example.yaml"

# -----------------------------------------------------------------------------
# Paso 1: los directorios de "/config" y "/data" existen (se crean si no)
# -----------------------------------------------------------------------------
# Cubre el caso de un volumen recien creado (por ejemplo, la primera vez que
# se arranca el contenedor con un bind mount hacia un directorio del host que
# todavia no existia, o un volumen nombrado vacio): en vez de fallar aqui, se
# crean los directorios y se sigue adelante; los pasos siguientes (bootstrap
# del fichero de configuracion, comprobacion de permisos de escritura)
# seguiran detectando y avisando de cualquier problema real.
if [ ! -d "$CONFIG_DIR" ]; then
    echo "AVISO: el directorio '$CONFIG_DIR' no existia; se crea ahora." >&2
    mkdir -p "$CONFIG_DIR"
fi

if [ ! -d "$DATA_DIR" ]; then
    echo "AVISO: el directorio '$DATA_DIR' no existia; se crea ahora." >&2
    mkdir -p "$DATA_DIR"
fi

# -----------------------------------------------------------------------------
# Paso 2: fichero de configuracion presente (bootstrap desde el ejemplo
# empaquetado si todavia no existe)
# -----------------------------------------------------------------------------
# Si el volumen "/config" no contiene aun un "config.yaml" real -- el caso
# tipico de la primera ejecucion con un volumen vacio --, en lugar de negarse
# a arrancar se copia ahi la plantilla de ejemplo empaquetada en la imagen,
# para que el servicio pueda levantarse de inmediato con un fichero
# sintacticamente valido y explorable (Swagger, /api/v1/health, etc.).
#
# IMPORTANTE: esa plantilla usa valores DE EJEMPLO (servidores LDAP
# ficticios, credenciales de prueba, motor de base de datos por defecto,
# etc.) y NO es valida para produccion; de ahi el aviso bien visible. Un
# despliegue real debe montar su propio "config.yaml" ya completado en
# "/config" desde el principio (ver docs/DOCKER.md), en cuyo caso este paso
# no hace nada (el fichero ya existe).
if [ ! -f "$CONFIG_PATH" ]; then
    if [ -f "$EXAMPLE_CONFIG" ]; then
        cp "$EXAMPLE_CONFIG" "$CONFIG_PATH"
        echo "===========================================================================" >&2
        echo "AVISO: no existia '$CONFIG_PATH'." >&2
        echo "Se ha creado una copia de la plantilla de ejemplo (config.example.yaml)." >&2
        echo "Esa plantilla usa valores DE EJEMPLO (servidores LDAP ficticios," >&2
        echo "credenciales de prueba, etc.) y NO es valida para produccion." >&2
        echo "Edite '$CONFIG_PATH' (en el volumen montado en '$CONFIG_DIR') con los" >&2
        echo "valores reales de su despliegue y reinicie el contenedor." >&2
        echo "Ver docs/DOCKER.md y docs/CONFIGURATION.md para el detalle completo." >&2
        echo "===========================================================================" >&2
    else
        echo "ERROR: no se encuentra '$CONFIG_PATH' y tampoco la plantilla de ejemplo" >&2
        echo "empaquetada en la imagen ('$EXAMPLE_CONFIG'); no se puede continuar." >&2
        exit 1
    fi
fi

# -----------------------------------------------------------------------------
# Paso 3: el volumen /data tiene permiso de escritura
# -----------------------------------------------------------------------------
# "/data" esta pensado para persistir la base de datos SQLite (si se usa ese
# motor) y los logs de la aplicacion. Si el directorio existe (ya sea porque
# se ha creado en el paso 1, o porque ya existia) pero el usuario con el que
# corre el proceso (por defecto "apiuser", ver Dockerfile) no puede escribir
# en el -- tipicamente porque el volumen del host pertenece a otro UID/GID --,
# se avisa ahora con un mensaje claro en lugar de que la aplicacion falle mas
# adelante al intentar abrir el fichero sqlite o el fichero de log.
if [ -d "$DATA_DIR" ] && [ ! -w "$DATA_DIR" ]; then
    echo "ERROR: el directorio '$DATA_DIR' no tiene permiso de escritura para el usuario actual (uid=$(id -u), gid=$(id -g))." >&2
    echo "" >&2
    echo "Revise los permisos del volumen montado en el host (por ejemplo," >&2
    echo "'chown -R <uid>:<gid> ./data'), o arranque el contenedor indicando" >&2
    echo "explicitamente el UID/GID propietario de esos ficheros, por ejemplo:" >&2
    echo "" >&2
    echo "  docker run --user \$(id -u):\$(id -g) ... api-ldap:latest" >&2
    echo "" >&2
    echo "Ver docs/DOCKER.md para el detalle completo." >&2
    exit 1
fi

# -----------------------------------------------------------------------------
# Todo correcto: cesion del control al proceso real
# -----------------------------------------------------------------------------
# Se usa "exec" (en lugar de invocar "$@" como un subproceso normal) para que
# el comando indicado (CMD del Dockerfile, o el que se haya pasado a
# "docker run ... <comando>") sustituya a este script como PID 1 del
# contenedor. Esto es importante para que reciba directamente las senales de
# terminacion (SIGTERM de "docker stop", etc.) y pueda cerrarse limpiamente,
# en lugar de que dichas senales queden atrapadas en este script intermedio.
exec "$@"
