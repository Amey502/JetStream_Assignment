#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="${AGENTBOX_IMAGE:-agentbox-sandbox:latest}"

export DEBIAN_FRONTEND=noninteractive

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required; installing python3..."
  if command -v sudo >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq python3 python3-venv python3-pip
  else
    echo "ERROR: python3 is missing and sudo is unavailable." >&2
    exit 1
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required but not installed." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is not reachable. Ensure Docker is running and your user is in the docker group." >&2
  exit 1
fi

# Use a venv to avoid PEP 668 errors on Ubuntu 24.04.
if [[ ! -d "${SCRIPT_DIR}/.venv" ]]; then
  if ! python3 -m venv "${SCRIPT_DIR}/.venv" >/dev/null 2>&1; then
    if command -v sudo >/dev/null 2>&1; then
      sudo apt-get update -qq
      sudo apt-get install -y -qq python3-venv
      python3 -m venv "${SCRIPT_DIR}/.venv"
    else
      echo "ERROR: python3-venv is unavailable and sudo could not install it." >&2
      exit 1
    fi
  fi
fi

# Fall back to system python3-yaml if offline.
if ! "${SCRIPT_DIR}/.venv/bin/python3" -m pip install --quiet --disable-pip-version-check -r "${SCRIPT_DIR}/requirements.txt"; then
  if python3 -c "import yaml" >/dev/null 2>&1; then
    echo "Warning: pip install failed; recreating venv with --system-site-packages for offline python3-yaml."
    rm -rf "${SCRIPT_DIR}/.venv"
    python3 -m venv --system-site-packages "${SCRIPT_DIR}/.venv"
  elif command -v sudo >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq python3-yaml
    rm -rf "${SCRIPT_DIR}/.venv"
    python3 -m venv --system-site-packages "${SCRIPT_DIR}/.venv"
  else
    echo "ERROR: Could not install PyYAML dependency." >&2
    exit 1
  fi
fi

# Pre-build image for offline runs.
echo "Building sandbox image '${IMAGE_NAME}'..."
docker build --tag "${IMAGE_NAME}" "${SCRIPT_DIR}"

chmod +x "${SCRIPT_DIR}/agentbox" "${SCRIPT_DIR}/setup.sh"
echo "AgentBox setup complete. Image ready: ${IMAGE_NAME}"
