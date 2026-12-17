#!/usr/bin/env sh
# Issues a client certificate for one store agent, signed by the AEGIS CA in certs/.
#
#   ./scripts/issue-agent-cert.sh STORE-001
#
# Writes certs/agents/STORE-001/{ca.crt,agent.crt,agent.key}. Copy that folder to the
# store's Docker host as ./certs next to docker-compose.agent.yml. The CN is the site ID,
# and the hub refuses reports whose site_id doesn't match it.
# To cut a store off, revoke its token: python -m app.manage revoke-agent-tokens STORE-001
set -eu
# Git Bash on Windows rewrites arguments that start with "/" into Windows paths, which turns
# the certificate subject "/CN=..." into "C:/Program Files/Git/CN=...". Switch that off.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"
SITE="${1:?Usage: $0 <SITE_ID>}"
case "$SITE" in *[!A-Za-z0-9._-]*) echo "SITE_ID may only contain letters, digits, . _ -" >&2; exit 1;; esac
cd "$(dirname "$0")/.."
# Older installs kept the CA key in certs/, which nginx and the hub mount; move it out of reach
if [ -f certs/ca.key ] && [ ! -f ca/ca.key ]; then
  mkdir -p ca && chmod 700 ca && mv certs/ca.key ca/ca.key
  [ -f certs/ca.srl ] && mv certs/ca.srl ca/ca.srl
  echo "Moved the CA key from certs/ to ca/ (no container mounts ca/)."
fi
[ -f ca/ca.key ] || { echo "No ca/ca.key. Run scripts/gen-dev-certs.sh (or setup.sh) first." >&2; exit 1; }
OUT="certs/agents/$SITE"
mkdir -p "$OUT"
openssl req -newkey rsa:3072 -nodes -keyout "$OUT/agent.key" -out "$OUT/agent.csr" -subj "/CN=$SITE" 2>/dev/null
cat > "$OUT/agent.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
openssl x509 -req -in "$OUT/agent.csr" -CA certs/ca.crt -CAkey ca/ca.key -CAserial ca/ca.srl -CAcreateserial \
  -days 397 -out "$OUT/agent.crt" -extfile "$OUT/agent.ext" 2>/dev/null
rm -f "$OUT/agent.csr" "$OUT/agent.ext"
cp certs/ca.crt "$OUT/ca.crt"
# The agent container runs as root; keep the key readable only by the owner
chmod 600 "$OUT/agent.key" && chmod 644 "$OUT/agent.crt" "$OUT/ca.crt"
echo "Wrote $OUT (valid 397 days). Copy it to the store as ./certs"
