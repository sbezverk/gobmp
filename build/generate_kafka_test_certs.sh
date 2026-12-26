#!/usr/bin/env bash
set -euo pipefail

cert_dir=./cmd/validator_v2/testbed/frr/kafka/mtls/certs
mkdir -p "$cert_dir"
chmod 0755 "$cert_dir"

if [[ -s "$cert_dir/ca.crt" && -s "$cert_dir/broker.crt" && -s "$cert_dir/broker.key" &&
    -s "$cert_dir/client.crt" && -s "$cert_dir/client.key" ]]; then
    if openssl x509 -in "$cert_dir/ca.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl x509 -in "$cert_dir/broker.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl x509 -in "$cert_dir/client.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl verify -purpose sslserver -CAfile "$cert_dir/ca.crt" "$cert_dir/broker.crt" >/dev/null 2>&1 &&
        openssl verify -purpose sslclient -CAfile "$cert_dir/ca.crt" "$cert_dir/broker.crt" >/dev/null 2>&1 &&
        openssl verify -purpose sslclient -CAfile "$cert_dir/ca.crt" "$cert_dir/client.crt" >/dev/null 2>&1; then
        exit 0
    fi
fi

tmp_dir=$(mktemp -d "$cert_dir/.tmp.XXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT
chmod 0700 "$tmp_dir"

cat > "$tmp_dir/ca.cnf" <<'EOF'
[req]
prompt = no
distinguished_name = ca_dn
x509_extensions = ca_ext

[ca_dn]
CN = GoBMP Local Kafka Test CA

[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$tmp_dir/broker-req.cnf" <<'EOF'
[req]
prompt = no
distinguished_name = broker_dn

[broker_dn]
CN = kafka
EOF

cat > "$tmp_dir/broker-ext.cnf" <<'EOF'
[broker_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:kafka,DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF

cat > "$tmp_dir/client-req.cnf" <<'EOF'
[req]
prompt = no
distinguished_name = client_dn

[client_dn]
CN = gobmp-validator-v2
EOF

cat > "$tmp_dir/client-ext.cnf" <<'EOF'
[client_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF

openssl req -x509 -newkey rsa:2048 \
    -sha256 -days 30 -nodes \
    -config "$tmp_dir/ca.cnf" \
    -keyout "$tmp_dir/ca.key" \
    -out "$tmp_dir/ca.crt"

openssl req -new -newkey rsa:2048 \
    -nodes -sha256 \
    -config "$tmp_dir/broker-req.cnf" \
    -keyout "$tmp_dir/broker.key" \
    -out "$tmp_dir/broker.csr"

openssl x509 -req \
    -in "$tmp_dir/broker.csr" \
    -CA "$tmp_dir/ca.crt" \
    -CAkey "$tmp_dir/ca.key" \
    -set_serial 1 \
    -out "$tmp_dir/broker.crt" \
    -days 30 -sha256 \
    -extfile "$tmp_dir/broker-ext.cnf" \
    -extensions broker_ext

openssl req -new -newkey rsa:2048 \
    -nodes -sha256 \
    -config "$tmp_dir/client-req.cnf" \
    -keyout "$tmp_dir/client.key" \
    -out "$tmp_dir/client.csr"

openssl x509 -req \
    -in "$tmp_dir/client.csr" \
    -CA "$tmp_dir/ca.crt" \
    -CAkey "$tmp_dir/ca.key" \
    -set_serial 2 \
    -out "$tmp_dir/client.crt" \
    -days 30 -sha256 \
    -extfile "$tmp_dir/client-ext.cnf" \
    -extensions client_ext

install -m 0644 "$tmp_dir/ca.crt" "$cert_dir/ca.crt"
install -m 0644 "$tmp_dir/broker.crt" "$cert_dir/broker.crt"
openssl pkcs8 -topk8 -nocrypt -in "$tmp_dir/broker.key" -out "$tmp_dir/broker.key.pk8"
install -m 0600 "$tmp_dir/broker.key.pk8" "$cert_dir/broker.key"
install -m 0644 "$tmp_dir/client.crt" "$cert_dir/client.crt"
openssl pkcs8 -topk8 -nocrypt -in "$tmp_dir/client.key" -out "$tmp_dir/client.key.pk8"
install -m 0600 "$tmp_dir/client.key.pk8" "$cert_dir/client.key"

openssl verify -CAfile "$cert_dir/ca.crt" "$tmp_dir/broker.crt"
openssl verify -purpose sslclient -CAfile "$cert_dir/ca.crt" "$tmp_dir/client.crt"
openssl x509 -in "$tmp_dir/broker.crt" -noout -text | grep -q 'DNS:kafka'

echo "Generated local Kafka TLS test certificates in $cert_dir"
