#!/bin/sh
# Two small liboqs 0.16.0 builds (the same commit as scripts/build_additional.sh) for auditor/rebuild/falcon_rounding.py:
#  - .deps/liboqs-falcon-native: Falcon-512 and Falcon-padded-512 with AVX2 on, so the native-double AVX2 code is used when the CPU has it;
#  - .deps/liboqs-falcon-emu:    the same with AVX2 off, so only the PQClean "clean" code runs (integer-emulated floating point).
# Needs a C compiler, cmake and ninja. Reuses .deps/liboqs-ext-src from build_additional.sh when it exists.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
D="$ROOT/.deps"
mkdir -p "$D"
OQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183
if [ ! -d "$D/liboqs-ext-src/.git" ]; then
  git clone -q --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git "$D/liboqs-ext-src"
fi
test "$(git -C "$D/liboqs-ext-src" rev-parse HEAD)" = "$OQS_COMMIT"
for v in native emu; do
  if [ "$v" = native ]; then AVX=ON; else AVX=OFF; fi
  cmake -G Ninja -S "$D/liboqs-ext-src" -B "$D/liboqs-falcon-$v-bld" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DCMAKE_INSTALL_PREFIX="$D/liboqs-falcon-$v" -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF -DOQS_USE_OPENSSL=OFF \
    -DOQS_USE_AVX2_INSTRUCTIONS=$AVX -DOQS_USE_AVX512_INSTRUCTIONS=OFF \
    -DOQS_MINIMAL_BUILD="SIG_falcon_512;SIG_falcon_padded_512"
  cmake --build "$D/liboqs-falcon-$v-bld"
  cmake --install "$D/liboqs-falcon-$v-bld" >/dev/null
done
