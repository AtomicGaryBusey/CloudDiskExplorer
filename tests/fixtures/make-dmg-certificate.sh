#!/bin/bash
# Build tests/fixtures/dmg-certificate.tar.xz and dmg-certificate.json (tests/test_dmg_certificate.py): encrypted
# disk images whose key hdiutil also wraps to a certificate (hdiutil create -encryption -certificate). macOS only;
# from the repo root:  bash tests/fixtures/make-dmg-certificate.sh
#   both-udzo.dmg   AES-256, a compressed (UDZO) HFS+ image of the tree, opened by the test-only password
#                   "cdexp-test-only" or by the certificate's private key
#   cert-udzo.dmg   the same, with no password: the certificate's private key alone opens it
# The certificate and its RSA-2048 private key are made here, for these images and nothing else, by openssl; the key
# is kept in dmg-certificate.json as base64 DER (not PEM), so the tests can open the images with it. The json also
# has the tree's SHA-256s and both-udzo.dmg's whole disk as macOS reads it, attached with the password (macOS opens a
# certificate's image only with the private key in a keychain, which this does not touch).
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
P=cdexp-test-only
W=$(mktemp -d); mkdir -p "$W/src/sub" "$W/img"
printf 'hello, certificate\n' > "$W/src/hello.txt"
python3 -c "import random; random.seed(44); open('$W/src/random.bin','wb').write(random.randbytes(64*1024+7))"
printf 'nested\n' > "$W/src/sub/nested.txt"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/key.pem" -out "$W/cert.pem" -days 2 \
  -subj "/CN=cdexp test disk image certificate" 2>/dev/null
openssl x509 -in "$W/cert.pem" -outform DER -out "$W/cert.cer"
openssl pkcs8 -topk8 -nocrypt -in "$W/key.pem" -outform DER -out "$W/key.der"
cd "$W/img"
printf '%s\0' "$P" | hdiutil create -quiet -encryption AES-256 -stdinpass -certificate "$W/cert.cer" \
  -srcfolder "$W/src" -fs HFS+ -format UDZO -volname BOTH both-udzo.dmg
hdiutil create -quiet -encryption AES-256 -certificate "$W/cert.cer" -srcfolder "$W/src" -fs HFS+ -format UDZO \
  -volname CERTONLY cert-udzo.dmg </dev/null
python3 - "$W" "$P" > "$out/dmg-certificate.json" <<'EOF'
import base64, hashlib, json, os, subprocess, sys
w, password = sys.argv[1:]
def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()
out = subprocess.run(["hdiutil", "attach", "-stdinpass", "-nomount", "-readonly", "-noverify",
                      os.path.join(w, "img", "both-udzo.dmg")], check=True, input=password.encode() + b"\0",
                     capture_output=True).stdout.decode()
device = out.split()[0]
try:
    digest, size = hashlib.sha256(), 0
    with open(device.replace("/dev/disk", "/dev/rdisk"), "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
            size += len(block)
finally:
    subprocess.run(["hdiutil", "detach", "-quiet", device], check=True)
tree = {rel: sha(os.path.join(w, "src", rel)) for rel in ("hello.txt", "random.bin", "sub/nested.txt")}
print(json.dumps({"password": password, "tree": tree, "both-udzo.dmg": {"sha256": digest.hexdigest(), "size": size},
                  "test_private_key_der_base64": base64.b64encode(open(os.path.join(w, "key.der"), "rb").read())
                  .decode()}, indent=1, sort_keys=True))
EOF
tar -C "$W/img" -cJf "$out/dmg-certificate.tar.xz" both-udzo.dmg cert-udzo.dmg
echo "made; the working copies are in $W (not deleted by this script)"
