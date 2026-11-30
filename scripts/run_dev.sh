#!/usr/bin/env bash
#
# Script de arranque para entorno de desarrollo.
#
# Crea (si no existe) un entorno virtual de Python en ./venv, instala las
# dependencias de requirements.txt y lanza el servidor de desarrollo de
# uvicorn con recarga automatica activada.
#
# Uso:
#   ./scripts/run_dev.sh
#
set -euo pipefail

# Nos situamos en la raiz del proyecto (un nivel por encima de scripts/),
# independientemente del directorio desde el que se invoque el script.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "${SCRIPT_DIR}")"
cd "${PROJECT_ROOT}"

VENV_DIR="venv"

# Crea el entorno virtual si todavia no existe.
if [ ! -d "${VENV_DIR}" ]; then
  echo "Creando entorno virtual en ./${VENV_DIR}..."
  python3 -m venv "${VENV_DIR}"
fi

# Activa el entorno virtual para el resto del script.
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

echo "Instalando/actualizando dependencias de requirements.txt..."
pip install --upgrade pip
pip install -r requirements.txt

echo "Arrancando servidor de desarrollo (uvicorn) con recarga automatica..."
# --no-access-log: el access log propio de uvicorn tiene un formato completamente distinto al
# del resto de la aplicacion (sin fecha en columna propia, sin IP en columna propia...);
# RequestContextMiddleware (app.middleware.request_context) genera uno propio, con el mismo
# formato que el resto del log, que lo sustituye (ver app.core.logging_config).
#
# --forwarded-allow-ips="": por defecto, uvicorn confia en X-Forwarded-For proveniente de
# "127.0.0.1" y reescribe el "client" de la peticion con ese valor (con el puerto a 0) antes de
# que la aplicacion la vea, interfiriendo con la resolucion propia de IP/puertos de
# app.core.client_ip. Con este flag, app.core.client_ip es la UNICA capa que interpreta esas
# cabeceras.
exec uvicorn app.main:app --reload --host 0.0.0.0 --port 8000 --no-access-log --forwarded-allow-ips=
