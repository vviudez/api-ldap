#!/usr/bin/env bash
#
# Publica la version actual (HEAD del repositorio interno):
#
#   1. Comprobaciones: arbol limpio, HEAD subido al remoto interno, version de app/main.py
#      presente en el CHANGELOG y tests en verde.
#   2. GitHub: vuelca HEAD al clon publico (un commit por version, sin historial interno ni los
#      ficheros de EXCLUIR) y hace push.
#   3. Docker Hub: construye la imagen para amd64 y arm64 y la sube con las etiquetas
#      <version> y latest.
#   4. Analiza la imagen publicada con Trivy (solo informa, no bloquea).
#   5. Actualiza el texto de Docker Hub (Repository overview) con el README, cambiando los
#      enlaces relativos por enlaces a GitHub. Necesita DOCKERHUB_TOKEN (token de acceso de
#      Docker Hub con permiso Read & Write); sin el, deja el fichero generado y lo indica.
#
# Uso:
#   ./scripts/publicar.sh [--sin-tests] [--sin-github] [--sin-imagen] [--sin-trivy] [--sin-readme]
#
# Variables opcionales:
#   PUBLICO_DIR      clon publico de GitHub (por defecto ../api-ldap-github; se clona si no existe)
#   DOCKERHUB_TOKEN  token de Docker Hub para actualizar el texto del repositorio
#
set -euo pipefail

GITHUB_REPO="vviudez/api-ldap"
IMAGEN="vviudez/api-ldap"
BUILDER="multiarch-builder"
PLATAFORMAS="linux/amd64,linux/arm64"
TRIVY="aquasec/trivy:0.76.2"
EXCLUIR=(.claude api.code-workspace)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RAIZ="$(dirname "${SCRIPT_DIR}")"
cd "${RAIZ}"
PUBLICO_DIR="${PUBLICO_DIR:-$(dirname "${RAIZ}")/api-ldap-github}"

TESTS=1; GITHUB=1; IMAGEN_DOCKER=1; ESCANEO=1; README_HUB=1
for opcion in "$@"; do
    case "${opcion}" in
        --sin-tests) TESTS=0 ;;
        --sin-github) GITHUB=0 ;;
        --sin-imagen) IMAGEN_DOCKER=0 ;;
        --sin-trivy) ESCANEO=0 ;;
        --sin-readme) README_HUB=0 ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Opcion desconocida: ${opcion}" >&2; exit 2 ;;
    esac
done

paso() { printf '\n==> %s\n' "$*"; }
error() { echo "ERROR: $*" >&2; exit 1; }

# -----------------------------------------------------------------------------
# 1. Comprobaciones
# -----------------------------------------------------------------------------
paso "Comprobaciones"
VERSION="$(sed -nE 's/^[[:space:]]*version="([0-9]+\.[0-9]+\.[0-9]+)",?$/\1/p' app/main.py | head -1)"
[[ -n "${VERSION}" ]] || error "no se encuentra la version en app/main.py"
echo "Version: ${VERSION}"
[[ -z "$(git status --porcelain)" ]] || error "hay cambios sin commit en el repositorio interno"
git fetch -q origin
[[ "$(git rev-parse HEAD)" == "$(git rev-parse '@{u}')" ]] \
    || error "HEAD no coincide con el remoto interno: haga push (o pull) antes de publicar"
grep -q "^## ${VERSION} " CHANGELOG.md || error "CHANGELOG.md no tiene la entrada '## ${VERSION}'"
REVISION="$(git rev-parse --short HEAD)"

if (( TESTS )); then
    paso "Tests"
    PYTEST="pytest"
    for entorno in .venv venv; do
        if [[ -x "${RAIZ}/${entorno}/bin/pytest" ]]; then
            PYTEST="${RAIZ}/${entorno}/bin/pytest"
            break
        fi
    done
    "${PYTEST}" -q
fi

# -----------------------------------------------------------------------------
# 2. GitHub
# -----------------------------------------------------------------------------
if (( GITHUB )); then
    paso "GitHub (${GITHUB_REPO})"
    if [[ ! -d "${PUBLICO_DIR}/.git" ]]; then
        git clone -q "git@github.com:${GITHUB_REPO}.git" "${PUBLICO_DIR}"
    fi
    git -C "${PUBLICO_DIR}" pull -q --ff-only
    # Se vacia el clon (salvo .git) y se extrae HEAD, para que tambien desaparezcan los
    # ficheros borrados en el repositorio interno.
    find "${PUBLICO_DIR}" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
    git archive HEAD | tar -x -C "${PUBLICO_DIR}"
    for ruta in "${EXCLUIR[@]}"; do
        rm -rf "${PUBLICO_DIR:?}/${ruta}"
    done
    git -C "${PUBLICO_DIR}" add -A
    if git -C "${PUBLICO_DIR}" diff --cached --quiet; then
        echo "Sin cambios respecto a la ultima publicacion."
    else
        git -C "${PUBLICO_DIR}" commit -q -m "Version ${VERSION}"
        git -C "${PUBLICO_DIR}" log --oneline -1
    fi
    git -C "${PUBLICO_DIR}" push -q origin main
    echo "https://github.com/${GITHUB_REPO}"
fi

# -----------------------------------------------------------------------------
# 3. Imagen Docker
# -----------------------------------------------------------------------------
if (( IMAGEN_DOCKER )); then
    paso "Imagen ${IMAGEN}:${VERSION} y latest (${PLATAFORMAS})"
    docker buildx build --builder "${BUILDER}" --platform "${PLATAFORMAS}" --pull \
        --label org.opencontainers.image.title=api-ldap \
        --label org.opencontainers.image.version="${VERSION}" \
        --label org.opencontainers.image.revision="${REVISION}" \
        --label org.opencontainers.image.created="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --label org.opencontainers.image.source="https://github.com/${GITHUB_REPO}" \
        --label org.opencontainers.image.licenses=MIT \
        -t "${IMAGEN}:${VERSION}" -t "${IMAGEN}:latest" --push .
    docker buildx imagetools inspect "${IMAGEN}:${VERSION}" | grep -E 'Name:|Platform:' || true
fi

# -----------------------------------------------------------------------------
# 4. Analisis de vulnerabilidades
# -----------------------------------------------------------------------------
if (( ESCANEO )); then
    paso "Trivy (${IMAGEN}:${VERSION}, HIGH y CRITICAL)"
    docker run --rm -v trivy-cache:/root/.cache "${TRIVY}" image --quiet --scanners vuln \
        --severity HIGH,CRITICAL "${IMAGEN}:${VERSION}" \
        || echo "AVISO: Trivy no ha podido completar el analisis." >&2
fi

# -----------------------------------------------------------------------------
# 5. Texto de Docker Hub
# -----------------------------------------------------------------------------
if (( README_HUB )); then
    paso "Texto de Docker Hub"
    README_HUB_FICHERO="$(mktemp --suffix=-README-dockerhub.md)"
    sed -E "s#\]\((docs/[^)]*|CHANGELOG\.md[^)]*|LICENSE|docker-compose\.yml|config/[^)]*)\)#](https://github.com/${GITHUB_REPO}/blob/main/\1)#g" \
        README.md > "${README_HUB_FICHERO}"
    (( $(wc -c < "${README_HUB_FICHERO}") <= 25000 )) \
        || error "el README supera los 25000 caracteres que admite Docker Hub"
    if [[ -n "${DOCKERHUB_TOKEN:-}" ]]; then
        USUARIO="${IMAGEN%%/*}"
        JWT="$(USUARIO="${USUARIO}" python3 -I -c 'import json,os; print(json.dumps({"username": os.environ["USUARIO"], "password": os.environ["DOCKERHUB_TOKEN"]}))' \
            | curl -fsS -H 'Content-Type: application/json' -d @- https://hub.docker.com/v2/users/login/ \
            | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
        python3 -I -c 'import json,sys; print(json.dumps({"full_description": open(sys.argv[1], encoding="utf-8").read()}))' "${README_HUB_FICHERO}" \
            | curl -fsS -o /dev/null -X PATCH -H "Authorization: JWT ${JWT}" \
                -H 'Content-Type: application/json' -d @- \
                "https://hub.docker.com/v2/repositories/${IMAGEN}/"
        rm -f "${README_HUB_FICHERO}"
        echo "Actualizado: https://hub.docker.com/r/${IMAGEN}"
    else
        echo "DOCKERHUB_TOKEN no definido: copie ${README_HUB_FICHERO}"
        echo "en https://hub.docker.com/r/${IMAGEN} (Repository overview)."
    fi
fi

paso "Publicada la version ${VERSION}"
