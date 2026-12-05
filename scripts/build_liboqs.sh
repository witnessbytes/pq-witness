#!/bin/sh
# Build the liboqs tag pinned in sources/registry.json (0.16.0).
# Installs into .deps/liboqs inside the repo. The benchmark looks there
# and at LIBOQS_PREFIX.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
PREFIX="${LIBOQS_PREFIX:-$ROOT/.deps/liboqs}"
SRC="${LIBOQS_SRC:-$ROOT/.deps/liboqs-src}"
TAG="${LIBOQS_TAG:-0.16.0}"

if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$TAG" https://github.com/open-quantum-safe/liboqs.git "$SRC"
fi

cmake -S "$SRC" -B "$SRC/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=OFF \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_ENABLE_KEM_BIKE=OFF \
  -DOQS_ENABLE_KEM_FRODOKEM=OFF \
  -DOQS_ENABLE_KEM_NTRUPRIME=OFF \
  -DOQS_ENABLE_KEM_NTRU=OFF \
  -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=OFF \
  -DOQS_ENABLE_KEM_HQC=OFF \
  -DOQS_ENABLE_KEM_KYBER=OFF \
  -DOQS_ENABLE_KEM_ML_KEM=OFF \
  -DOQS_ENABLE_SIG_ML_DSA=ON \
  -DOQS_ENABLE_SIG_FALCON=ON \
  -DOQS_ENABLE_SIG_SLH_DSA="${OQS_ENABLE_SIG_SLH_DSA:-ON}" \
  -DOQS_ENABLE_SIG_MAYO=OFF \
  -DOQS_ENABLE_SIG_CROSS=OFF \
  -DOQS_ENABLE_SIG_UOV=OFF \
  -DOQS_ENABLE_SIG_SNOVA=OFF \
  -DOQS_ENABLE_SIG_MQOM=OFF \
  -DOQS_ENABLE_SIG_STFL_XMSS=OFF \
  -DOQS_ENABLE_SIG_STFL_LMS=OFF

cmake --build "$SRC/build" -j"$(nproc)"
cmake --install "$SRC/build"
echo "liboqs installed to $PREFIX"
