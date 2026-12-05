#!/usr/bin/env bash
# Fetch Bitcoin Core, check SHA256SUMS against the copy vendored in this repository, verify the detached
# signatures in SHA256SUMS.asc against the builder keys of bitcoin-core/guix.sigs at a pinned commit (the key
# directory's git tree id is pinned too), require at least MIN_GOOD_SIGS valid signatures from distinct keys, then
# check the tarball's SHA-256 and unpack it. Writes /opt/bitcoin/VERIFICATION.json.
set -euo pipefail
: "${BITCOIN_VERSION:?}" "${BITCOIN_TARBALL_SHA256:?}" "${GUIX_SIGS_COMMIT:?}" "${BUILDER_KEYS_TREE:?}" "${MIN_GOOD_SIGS:?}"
PINNED_SUMS=${PINNED_SUMS:-/pins/SHA256SUMS}
BASE=https://bitcoincore.org/bin/bitcoin-core-$BITCOIN_VERSION
TAR=bitcoin-$BITCOIN_VERSION-x86_64-linux-gnu.tar.gz
W=$(mktemp -d); cd "$W"

curl -fsSL -o "$TAR" "$BASE/$TAR"
curl -fsSL -o SHA256SUMS "$BASE/SHA256SUMS"
curl -fsSL -o SHA256SUMS.asc "$BASE/SHA256SUMS.asc"
cmp SHA256SUMS "$PINNED_SUMS" || { echo "SHA256SUMS differs from the vendored copy" >&2; exit 1; }

git init -q keys
git -C keys remote add origin https://github.com/bitcoin-core/guix.sigs
git -C keys fetch -q --depth 1 --filter=blob:none origin "$GUIX_SIGS_COMMIT"
tree=$(git -C keys rev-parse "FETCH_HEAD:builder-keys")
[[ $tree == "$BUILDER_KEYS_TREE" ]] || { echo "builder-keys tree $tree != pinned $BUILDER_KEYS_TREE" >&2; exit 1; }
git -C keys -c advice.detachedHead=false checkout -q FETCH_HEAD -- builder-keys
nkeys=$(ls keys/builder-keys/*.gpg | wc -l)

export GNUPGHOME=$W/gnupg; mkdir -m 700 "$GNUPGHOME"
gpg --batch -q --import keys/builder-keys/*.gpg 2>/dev/null || true
# gpg exits non-zero when any signature is from a key not in the set; count the valid ones instead.
gpg --batch --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS 2>/dev/null > status.txt || true
awk '$2=="VALIDSIG"{print $NF}' status.txt | sort -u > valid.txt
awk '$2=="BADSIG"' status.txt > bad.txt
nvalid=$(wc -l < valid.txt); nerr=$(grep -c ' ERRSIG ' status.txt || true)
[[ ! -s bad.txt ]] || { echo "a BAD signature is present" >&2; exit 1; }
(( nvalid >= MIN_GOOD_SIGS )) || { echo "only $nvalid valid signatures (need $MIN_GOOD_SIGS)" >&2; exit 1; }

line=$(grep " $TAR\$" SHA256SUMS)
[[ ${line%% *} == "$BITCOIN_TARBALL_SHA256" ]] || { echo "tarball hash in SHA256SUMS differs from the pin" >&2; exit 1; }
echo "$line" | sha256sum -c -

mkdir -p /opt/bitcoin
tar -xzf "$TAR" -C /opt/bitcoin --strip-components=1
python3 - "$nvalid" "$nerr" "$nkeys" <<PY
import json, sys, hashlib
valid = open("valid.txt").read().split()
doc = {
  "bitcoin_core": "$BITCOIN_VERSION", "tarball": "$TAR", "tarball_sha256": "$BITCOIN_TARBALL_SHA256",
  "sha256sums_sha256": hashlib.sha256(open("SHA256SUMS", "rb").read()).hexdigest(),
  "sha256sums_matches_vendored_copy": True,
  "sha256sums_asc_sha256": hashlib.sha256(open("SHA256SUMS.asc", "rb").read()).hexdigest(),
  "guix_sigs_commit": "$GUIX_SIGS_COMMIT", "builder_keys_tree": "$BUILDER_KEYS_TREE", "builder_keys_imported": int(sys.argv[3]),
  "valid_signatures": int(sys.argv[1]), "signatures_from_keys_not_in_set": int(sys.argv[2]), "min_required": $MIN_GOOD_SIGS,
  "valid_signer_fingerprints": valid,
}
json.dump(doc, open("/opt/bitcoin/VERIFICATION.json", "w"), indent=1)
print(json.dumps({k: v for k, v in doc.items() if k != "valid_signer_fingerprints"}))
PY
rm -rf "$W"
