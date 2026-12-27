#!/usr/bin/env bash
# Company roots as reported for Zscaler and Netskope, installed on this computer, in Python 3.13+.
# On Windows and macOS truststore lets the system verify, without the strict rules. On Linux
# OpenSSL still verifies, so truststore does not help there.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(mktemp -d)"
for style in zscaler netskope; do
  case $style in
    zscaler) extensions='basicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign' ;;
    netskope) extensions='basicConstraints=critical,CA:TRUE' ;;
  esac
  printf "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Example $style Root\n[ext]\nsubjectKeyIdentifier=hash\n$extensions\n" > ca.cnf
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -config ca.cnf -extensions ext -keyout ca.key -out ca.pem
  printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n' > leaf.cnf
  openssl req -newkey rsa:2048 -nodes -config leaf.cnf -keyout leaf.key -out leaf.csr
  printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' > leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 20 -extfile leaf.ext -out leaf.pem
  case $RUNNER_OS in
    Windows) certutil -addstore Root ca.pem ;;
    macOS) sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem ;;
    Linux) sudo cp ca.pem "/usr/local/share/ca-certificates/$style.crt" && sudo update-ca-certificates ;;
  esac
  echo "== $style"
  python "$here/truststore_check.py"
done
