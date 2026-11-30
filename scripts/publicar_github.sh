#!/usr/bin/env bash
#
# Vuelca la version actual (HEAD) al clon publico de GitHub y crea un commit con ella.
#
# El repositorio publico no comparte historial con el interno: cada publicacion es un commit
# con el estado completo de HEAD, sin los ficheros del entorno de desarrollo (EXCLUIR).
#
# Uso:
#   ./scripts/publicar_github.sh <directorio-del-clon-publico> "<mensaje del commit>"
#   (despues, revisar y hacer "git push" desde el clon publico)
#
set -euo pipefail

DESTINO="${1:?Indique el directorio del clon publico}"
MENSAJE="${2:?Indique el mensaje del commit}"
EXCLUIR=(.claude api.code-workspace)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$(dirname "${SCRIPT_DIR}")"

if [[ -n "$(git status --porcelain)" ]]; then
    echo "Hay cambios sin commit en el repositorio interno: se publica solo HEAD." >&2
    exit 1
fi
if [[ ! -d "${DESTINO}/.git" ]]; then
    echo "${DESTINO} no es un repositorio git." >&2
    exit 1
fi

# Se vacia el clon (salvo .git) y se extrae HEAD, para que tambien se borren los ficheros
# eliminados en el repositorio interno.
find "${DESTINO}" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git archive HEAD | tar -x -C "${DESTINO}"
for ruta in "${EXCLUIR[@]}"; do
    rm -rf "${DESTINO:?}/${ruta}"
done

cd "${DESTINO}"
git add -A
if git diff --cached --quiet; then
    echo "Sin cambios respecto a la ultima publicacion."
    exit 0
fi
git commit -q -m "${MENSAJE}"
git log --oneline -1
