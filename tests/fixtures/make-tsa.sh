#!/bin/bash
# RFC 3161 timestamps for tests/test_tsp.py (2026-12-11), made by OpenSSL's own timestamp authority (`openssl ts`), an
# implementation other than cdexp's: a test CA; two TSA certificates (RSA and ECDSA P-384, extendedKeyUsage critical
# timeStamping); a request for a fixed SHA-384 digest with a nonce; each TSA's reply to it. The keys are the
# fixture's own, made here and thrown away. Writes tests/fixtures/tsa/.
#   bash tests/fixtures/make-tsa.sh /opt/homebrew/opt/openssl@3/bin/openssl
set -eu
O=${1:-openssl}
OUT=$(cd "$(dirname "$0")" && pwd)/tsa
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
cd "$W"
cat > ext.cnf <<'CNF'
[ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
[tsa]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
[other]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
CNF
"$O" req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -subj "/CN=cdexp test TSA root" -days 36500 \
  -config /dev/null -extensions ca -extfile ext.cnf 2>/dev/null || \
  "$O" req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -subj "/CN=cdexp test TSA root" -days 36500 \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign"
make_tsa() {   # name, key options, extension section
  "$O" req -new $2 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=cdexp test TSA $1" 2>/dev/null
  "$O" x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 36500 \
    -extfile ext.cnf -extensions "$3" 2>/dev/null
}
make_tsa rsa "-newkey rsa:2048" tsa
make_tsa ec "-newkey ec -pkeyopt ec_paramgen_curve:P-384" tsa
make_tsa notsa "-newkey ec -pkeyopt ec_paramgen_curve:P-256" other
DIGEST=$(printf 'cdexp seal fixture' | "$O" dgst -sha384 -r | cut -d' ' -f1)
"$O" ts -query -digest "$DIGEST" -sha384 -cert -out request.tsq
for t in rsa ec; do   # OpenSSL refuses a TSA certificate without timeStamping: notsa is kept for that check
  cat > "tsa-$t.cnf" <<CNF
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = $W/serial-$t
crypto_device = builtin
signer_cert = $W/$t.pem
certs = $W/ca.pem
signer_key = $W/$t.key
signer_digest = sha384
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
CNF
  echo 01 > "serial-$t"
  "$O" ts -reply -queryfile request.tsq -config "tsa-$t.cnf" -out "reply-$t.tsr" 2>/dev/null
done
cp request.tsq reply-rsa.tsr reply-ec.tsr ca.pem notsa.pem "$OUT/"
"$O" ts -verify -queryfile request.tsq -in reply-rsa.tsr -CAfile ca.pem > "$OUT/openssl-verify-rsa.txt" 2>&1 || true
"$O" ts -verify -queryfile request.tsq -in reply-ec.tsr -CAfile ca.pem > "$OUT/openssl-verify-ec.txt" 2>&1 || true
"$O" ts -reply -in reply-rsa.tsr -text > "$OUT/reply-rsa.txt"
"$O" ts -query -in request.tsq -text > "$OUT/request.txt"
"$O" version > "$OUT/openssl-version.txt"
echo "$DIGEST" > "$OUT/digest.txt"
