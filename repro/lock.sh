#!/usr/bin/env bash
# Regenerate repro/requirements.lock with hashes, resolved inside the same pinned Python image the container uses.
set -euo pipefail
cd "$(dirname "$0")"
RUNTIME=${CONTAINER_RUNTIME:-$(command -v podman || command -v docker)}
BASE=$(sed -n 's/^ARG PYTHON_IMAGE=//p' Containerfile)
"$RUNTIME" run --rm -v "$PWD":/r:Z -w /r "$BASE" sh -c \
  "pip install -q --disable-pip-version-check pip-tools==7.7.0 && pip-compile -q --generate-hashes --allow-unsafe --strip-extras --no-header -o requirements.lock requirements.in"
