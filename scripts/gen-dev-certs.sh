#!/usr/bin/env bash
# 개발용 인증서 생성 (Git Bash 또는 WSL). 결과는 certs/ (커밋 금지)
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash가 "/CN=..."를 윈도우 경로로 바꾸지 않게 한다
cd "$(dirname "$0")/.."
mkdir -p certs && cd certs
rm -f *.pem *.csr *.srl *.ext
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=mydata-relay-dev-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca-key.pem -out ca.pem 2>/dev/null
make() { # name, CN
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1-key.pem" 2>/dev/null
  openssl req -new -key "$1-key.pem" -subj "/CN=$2" -out "$1.csr"
  printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 30 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
make relay relay
make provider provider
make agent agent-mock
make admin admin
rm -f ca.srl
echo "certs/ 생성 완료: ca, relay, provider, agent, admin"
