#!/usr/bin/env bash
# Generates the private CA and the server certificates of the Identra instances for the Caddy
# test topology: Caddy verifies each backend against backend-ca.pem (tls_trust_pool), using the
# upstream host name (identra-1, identra-2) as SNI and verified name. Test material only.
set -euo pipefail
out="${1:-$(dirname "$0")/certs}"
mkdir -p "$out"
cd "$out"

openssl ecparam -name prime256v1 -genkey -noout -out backend-ca.key
openssl req -x509 -new -key backend-ca.key -sha256 -days 30 -subj "/CN=Identra topology backend CA" \
	-addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
	-out backend-ca.pem

for name in identra-1 identra-2; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
	openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
	openssl x509 -req -in "$name.csr" -CA backend-ca.pem -CAkey backend-ca.key -CAcreateserial -sha256 -days 30 \
		-extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$name") \
		-out "$name.pem"
	rm -f "$name.csr"
done
rm -f backend-ca.srl
# The Identra image runs as nonroot (65532): the throwaway keys must be readable by it.
chmod 0644 identra-1.key identra-2.key
chmod 0600 backend-ca.key
echo "backend certificates written to $out"
