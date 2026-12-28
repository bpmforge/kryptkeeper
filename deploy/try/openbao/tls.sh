#!/bin/sh
# Makes a throwaway CA and a certificate for the demo OpenBao server, so the hub
# reaches it over verified TLS the way it would reach a real one. DEMO ONLY:
# the CA lives in a compose volume and is trusted by the trial hub alone.
set -eu
[ -s /demo-trust/openbao-ca.pem ] && [ -s /openbao-tls/tls.pem ] && exit 0
command -v openssl >/dev/null || apk add -q --no-cache openssl >/dev/null
cd /tmp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=Kryptkeeper trial OpenBao CA" -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=openbao \
  -keyout tls.key -out tls.csr 2>/dev/null
printf 'subjectAltName=DNS:openbao\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf -out tls.pem 2>/dev/null
cp tls.pem tls.key /openbao-tls/
# The OpenBao image runs as its own user; the key is a demo key in a demo volume.
chmod 0644 /openbao-tls/tls.pem /openbao-tls/tls.key
cp ca.pem /demo-trust/openbao-ca.pem
rm -f ca.key
echo "demo OpenBao certificate written"
