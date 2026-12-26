#!/usr/bin/env bash
set -euo pipefail

cert_dir=./cmd/validator_v2/testbed/frr/nats/mtls/certs
mkdir -p "$cert_dir"
chmod 0755 "$cert_dir"

if [[ -s "$cert_dir/ca.crt" && -s "$cert_dir/server.crt" && -s "$cert_dir/server.key" &&
    -s "$cert_dir/client.crt" && -s "$cert_dir/client.key" ]]; then
    if openssl x509 -in "$cert_dir/ca.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl x509 -in "$cert_dir/server.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl x509 -in "$cert_dir/client.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        openssl verify -purpose sslserver -CAfile "$cert_dir/ca.crt" "$cert_dir/server.crt" >/dev/null 2>&1 &&
        openssl verify -purpose sslclient -CAfile "$cert_dir/ca.crt" "$cert_dir/server.crt" >/dev/null 2>&1 &&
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
CN = GoBMP Local NATS Test CA

[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$tmp_dir/server-req.cnf" <<'EOF'
[req]
prompt = no
distinguished_name = server_dn

[server_dn]
CN = nats
EOF

cat > "$tmp_dir/server-ext.cnf" <<'EOF'
[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:nats,DNS:localhost,IP:127.0.0.1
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
    -config "$tmp_dir/server-req.cnf" \
    -keyout "$tmp_dir/server.key" \
    -out "$tmp_dir/server.csr"

openssl x509 -req \
    -in "$tmp_dir/server.csr" \
    -CA "$tmp_dir/ca.crt" \
    -CAkey "$tmp_dir/ca.key" \
    -set_serial 1 \
    -out "$tmp_dir/server.crt" \
    -days 30 -sha256 \
    -extfile "$tmp_dir/server-ext.cnf" \
    -extensions server_ext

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
install -m 0644 "$tmp_dir/server.crt" "$cert_dir/server.crt"
openssl pkcs8 -topk8 -nocrypt -in "$tmp_dir/server.key" -out "$tmp_dir/server.key.pk8"
install -m 0600 "$tmp_dir/server.key.pk8" "$cert_dir/server.key"
install -m 0644 "$tmp_dir/client.crt" "$cert_dir/client.crt"
openssl pkcs8 -topk8 -nocrypt -in "$tmp_dir/client.key" -out "$tmp_dir/client.key.pk8"
install -m 0600 "$tmp_dir/client.key.pk8" "$cert_dir/client.key"

openssl verify -CAfile "$cert_dir/ca.crt" "$tmp_dir/server.crt"
openssl verify -purpose sslclient -CAfile "$cert_dir/ca.crt" "$tmp_dir/client.crt"
openssl x509 -in "$tmp_dir/server.crt" -noout -text | grep -q 'DNS:nats'

echo "Generated local NATS TLS test certificates in $cert_dir"
