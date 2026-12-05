#!/bin/sh
# Install the RISC Zero toolchain for the optional zkVM step: rzup by SHA-256, then the components at fixed versions.
# rzup fetches the components itself; their files are hashed into ~/.risc0/MANIFEST.sha256 so a run records exactly
# what it used.
set -eu
: "${RZUP_VERSION:?}" "${RZUP_SHA256:?}" "${RISC0_VERSION:?}" "${RISC0_RUST:?}"
mkdir -p "$HOME/.risc0/bin"
curl -fsSL -o "$HOME/.risc0/bin/rzup" https://artifacts.risczero.net/rzup/prod/Linux-X64/rzup
echo "$RZUP_SHA256  $HOME/.risc0/bin/rzup" | sha256sum -c -
chmod +x "$HOME/.risc0/bin/rzup"
"$HOME/.risc0/bin/rzup" --version | grep -qx "rzup $RZUP_VERSION"
"$HOME/.risc0/bin/rzup" install rust "$RISC0_RUST"
"$HOME/.risc0/bin/rzup" install cargo-risczero "$RISC0_VERSION"
"$HOME/.risc0/bin/rzup" install r0vm "$RISC0_VERSION"
"$HOME/.risc0/bin/rzup" install cpp 2024.1.5
cd "$HOME/.risc0" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256
sha256sum MANIFEST.sha256
