#!/usr/bin/env bash
# Regenerates the app's golden vectors (app/src/test/resources/golden/golden.json)
# against a throwaway geopki server (lab/golden/stack.sh), never the demo map.
# Run inside WSL, from the repository root:
#
#   GEOPKI_DIR=~/Thesis/geopki-typed bash lab/golden/regen.sh
#
# GEOPKI_DIR is the geopki checkout to build the server and golden-dump from.
# The certificates are the six of geopki's former regen-golden.sh (overlap,
# altitude stack, two areas), now with types (map version 2), plus one already
# expired certificate that the release must remove again. The named tree (map
# version 3) gets realm records for three Swiss realms from a scratch "switch"
# authority, and ethz.ch also one in govroam from a second authority, from
# geopki's ETH testdata; golden-dump answers realm/ethz.ch (two records,
# siblings in the proof) and realm/absent.example (proof of absence).
set -euo pipefail
export PATH="$PATH:/usr/local/go/bin"
export GEOPKI_DIR=${GEOPKI_DIR:-$HOME/Thesis/geopki-typed}
REPO=$(pwd)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

python3 "$REPO/lab/golden/golden_fixtures.py" "$OUT"

# Scratch authorities for the realm records; their keys only live in $OUT.
(cd "$GEOPKI_DIR" && go build -o "$OUT/named-record" ./cmd/named-record)
PUB_SWITCH=$("$OUT/named-record" keygen -out "$OUT/switch.key")
PUB_GOV=$("$OUT/named-record" keygen -out "$OUT/govroam.key")
cat > "$OUT/authorities.json" <<EOF
[{"id": "switch", "public_key": "$PUB_SWITCH",
  "scopes": {"realm": {"federation": "eduroam", "realm_suffixes": ["ch"]}}},
 {"id": "lab-govroam", "public_key": "$PUB_GOV",
  "scopes": {"realm": {"federation": "govroam", "realm_suffixes": ["ch"]}}}]
EOF
ETH="$GEOPKI_DIR/pkg/extension/wifi/testdata/realm-ethz.json"
for realm in ethz.ch uzh.ch epfl.ch; do
    sed "s/\"ethz.ch\"/\"$realm\"/" "$ETH" > "$OUT/$realm.payload"
    "$OUT/named-record" sign -key "$OUT/switch.key" -authority switch -type realm -name $realm \
        -payload "$OUT/$realm.payload" > "$OUT/$realm.record"
done
sed 's/"federation": "eduroam"/"federation": "govroam"/' "$ETH" > "$OUT/ethz-gov.payload"
"$OUT/named-record" sign -key "$OUT/govroam.key" -authority lab-govroam -type realm -name ethz.ch \
    -payload "$OUT/ethz-gov.payload" > "$OUT/ethz-gov.record"

NAMED_AUTHORITIES="$OUT/authorities.json" bash lab/golden/stack.sh up
(set -a; . "$HOME/Thesis/geopki-scratch/env"; set +a
 "$OUT/named-record" submit -address http://127.0.0.1:1236 "$OUT"/*.record)
bash lab/golden/stack.sh load "$OUT/certs.json"  # releases the records too

(cd "$GEOPKI_DIR" && go run ./cmd/golden-dump -address http://127.0.0.1:1236 \
    -points "$OUT/points.json" -named realm/ethz.ch,realm/absent.example \
    -out "$REPO/app/src/test/resources/golden/golden.json")
python3 "$REPO/lab/golden/capture_fixtures.py" http://127.0.0.1:1236 \
    "$REPO/app/src/test/resources/golden/golden.json" "$REPO/app/src/test/resources/geopki-fixtures"
bash lab/golden/stack.sh down
echo "done: app/src/test/resources/golden/golden.json and geopki-fixtures/"
