#!/usr/bin/env sh
# Creates a private CA and a hub certificate in ./certs for testing and pilots.
# For production, issue hub.crt from your organisation's internal CA instead and
# copy that CA's certificate to certs/ca.crt on the hub and on every store agent.
set -eu
# Git Bash on Windows rewrites arguments that start with "/" into Windows paths, which turns
# the certificate subject "/CN=..." into "C:/Program Files/Git/CN=...". Switch that off.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"
HUB_DNS="${1:-hub.internal.retail.local}"
mkdir -p certs && cd certs
[ -f ca.key ] || openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
  -keyout ca.key -out ca.crt -subj "/CN=AEGIS Internal CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
openssl req -newkey rsa:3072 -nodes -keyout hub.key -out hub.csr -subj "/CN=${HUB_DNS}"
# Python 3.13+ and OpenSSL strict mode reject certs without key usage and key identifiers
cat > hub.ext <<EXT
subjectAltName=DNS:${HUB_DNS},DNS:hub-api,DNS:localhost,IP:127.0.0.1
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
openssl x509 -req -in hub.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -out hub.crt -extfile hub.ext
rm -f hub.csr hub.ext
# Containers run as non-root, so the hub key must be readable; keep the folder itself locked down
chmod 644 hub.key hub.crt ca.crt && chmod 600 ca.key
echo "Wrote certs/ca.crt, certs/hub.crt, certs/hub.key (CA key stays in certs/ca.key: keep it off store devices)"
