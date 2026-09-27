#!/usr/bin/env bash
# Generate development TLS material and credentials for docker-compose.tls.yml.
#
# Creates, in ./certs (ignored by git):
#   ca.pem / ca.key       a private certificate authority
#   broker.p12            the broker key and certificate (SAN kafka, localhost, 127.0.0.1)
#   tls.env               generated passwords, passed to compose with --env-file
#
# For development and testing only: production brokers should use
# certificates from your organisation's PKI and secrets from a secrets store.
set -euo pipefail

DIR="${1:-certs}"
DAYS="${DAYS:-365}"

if [[ -e "$DIR/broker.p12" ]]; then
  echo "$DIR/broker.p12 already exists; remove $DIR to regenerate." >&2
  exit 1
fi
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

mkdir -p "$DIR"
umask 077

random() { openssl rand -hex 24; }
KEYSTORE_PASSWORD="$(random)"
SASL_PASSWORD="$(random)"

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days "$DAYS" \
  -keyout "$DIR/ca.key" -out "$DIR/ca.pem" -subj "/CN=protego-cps development CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  2>/dev/null

openssl req -newkey rsa:3072 -sha256 -nodes \
  -keyout "$DIR/broker.key" -out "$DIR/broker.csr" -subj "/CN=kafka" 2>/dev/null

cat > "$DIR/broker.ext" <<'EXT'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:kafka,DNS:localhost,IP:127.0.0.1
EXT

openssl x509 -req -sha256 -days "$DAYS" -in "$DIR/broker.csr" \
  -CA "$DIR/ca.pem" -CAkey "$DIR/ca.key" -CAcreateserial \
  -extfile "$DIR/broker.ext" -out "$DIR/broker.pem" 2>/dev/null

openssl pkcs12 -export -name kafka -in "$DIR/broker.pem" -inkey "$DIR/broker.key" \
  -certfile "$DIR/ca.pem" -out "$DIR/broker.p12" -passout "pass:$KEYSTORE_PASSWORD"

cat > "$DIR/tls.env" <<ENV
KAFKA_KEYSTORE_PASSWORD=$KEYSTORE_PASSWORD
KAFKA_SASL_PASSWORD=$SASL_PASSWORD
ENV

rm -f "$DIR/broker.csr" "$DIR/broker.ext" "$DIR/broker.key" "$DIR/ca.srl"
# The broker (uid 1000) and application (uid 10001) containers read these
# files; the keystore itself is password protected. The CA key stays private.
chmod 755 "$DIR"
chmod 644 "$DIR/ca.pem" "$DIR/broker.p12" "$DIR/broker.pem"
chmod 600 "$DIR/ca.key" "$DIR/tls.env"

echo "Wrote $DIR/ca.pem, $DIR/broker.p12 and $DIR/tls.env"
echo "Start the stack with:"
echo "  docker compose --env-file .env --env-file $DIR/tls.env -f docker-compose.yml -f docker-compose.tls.yml up -d"
