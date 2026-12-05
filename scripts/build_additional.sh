#!/bin/sh
# Build what auditor/bench/additional.py measures:
#  - liboqs 0.16.0 (commit 5a1a854b0dc9f2141bdc771c555ee60c37950183) with MAYO and CROSS enabled, into .deps/liboqs-ext
#  - the official SQIsign reference implementation, tag nist-v2 (commit 91e9e464fe5400192d13e1f9240cbf180200a103),
#    SQISIGN_BUILD_TYPE=ref, bundled mini-gmp, into .deps/sqisign-bld
#  - liboqs main (unreleased, commit c6afe364978323eedd045038c94035ecb00cec38) with the round-3 SQIsign sets, into .deps/liboqs-main
# Needs a C compiler, cmake and ninja (pip install cmake ninja is enough).
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
D="$ROOT/.deps"
mkdir -p "$D"
OQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183
SQI_COMMIT=91e9e464fe5400192d13e1f9240cbf180200a103
OQS_MAIN_COMMIT=c6afe364978323eedd045038c94035ecb00cec38

if [ ! -d "$D/liboqs-ext-src/.git" ]; then
  git clone -q --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git "$D/liboqs-ext-src"
fi
test "$(git -C "$D/liboqs-ext-src" rev-parse HEAD)" = "$OQS_COMMIT"
cmake -G Ninja -S "$D/liboqs-ext-src" -B "$D/liboqs-ext-bld" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_INSTALL_PREFIX="$D/liboqs-ext" -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF -DOQS_USE_OPENSSL=OFF \
  -DOQS_MINIMAL_BUILD="SIG_mayo_1;SIG_mayo_2;SIG_mayo_3;SIG_mayo_5;SIG_cross_rsdp_128_small;SIG_cross_rsdp_128_balanced;SIG_cross_rsdp_128_fast;SIG_cross_rsdpg_128_small;SIG_cross_rsdpg_128_balanced;SIG_cross_rsdpg_128_fast;SIG_ml_dsa_44;SIG_falcon_padded_512"
cmake --build "$D/liboqs-ext-bld"
cmake --install "$D/liboqs-ext-bld" >/dev/null

if [ ! -d "$D/sqisign-src/.git" ]; then
  git clone -q https://github.com/SQISign/the-sqisign.git "$D/sqisign-src"
fi
git -C "$D/sqisign-src" checkout -q "$SQI_COMMIT"
cmake -G Ninja -S "$D/sqisign-src" -B "$D/sqisign-bld" -DSQISIGN_BUILD_TYPE=ref -DCMAKE_BUILD_TYPE=Release -DGMP_LIBRARY=MINI -DENABLE_TESTS=OFF
cmake --build "$D/sqisign-bld"

if [ ! -d "$D/liboqs-main-src/.git" ]; then
  git init -q "$D/liboqs-main-src"
  git -C "$D/liboqs-main-src" remote add origin https://github.com/open-quantum-safe/liboqs.git
  git -C "$D/liboqs-main-src" fetch -q --depth 1 origin "$OQS_MAIN_COMMIT"
  git -C "$D/liboqs-main-src" checkout -q --detach FETCH_HEAD
fi
test "$(git -C "$D/liboqs-main-src" rev-parse HEAD)" = "$OQS_MAIN_COMMIT"
cmake -G Ninja -S "$D/liboqs-main-src" -B "$D/liboqs-main-bld" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_INSTALL_PREFIX="$D/liboqs-main" -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF -DOQS_USE_OPENSSL=OFF \
  -DOQS_MINIMAL_BUILD="SIG_sqisign_p324_3;SIG_sqisign_p500_27;SIG_sqisign_p664_17;SIG_ml_dsa_44"
cmake --build "$D/liboqs-main-bld"
cmake --install "$D/liboqs-main-bld" >/dev/null
