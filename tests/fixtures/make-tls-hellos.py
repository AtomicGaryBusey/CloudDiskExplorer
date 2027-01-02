"""Real TLS hellos for tests/test_pcap.py (2026-12-11): openssl s_client talks to openssl s_server through a relay that
keeps each side's first flight, for each case below; the bytes are OpenSSL's own. Writes tls-hellos.json beside this
file: per case the client's and server's first bytes (hex), the OpenSSL version and the groups asked for.

    python3 tests/fixtures/make-tls-hellos.py /opt/homebrew/opt/openssl@3/bin/openssl
"""
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

OPENSSL = sys.argv[1]
CASES = {"default": None, "classical": "X25519:secp256r1", "mlkem-p384": "SecP384r1MLKEM1024",
         "pure-mlkem": "MLKEM768"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(case: str, groups: str | None, folder: Path) -> dict:
    server_port, relay_port = free_port(), free_port()
    key, cert = folder / "key.pem", folder / "cert.pem"
    server = subprocess.Popen([OPENSSL, "s_server", "-accept", str(server_port), "-key", key, "-cert", cert,
                               "-tls1_3", "-naccept", "1", "-quiet"] + (["-groups", groups] if groups else []),
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    seen = {"client": b"", "server": b""}
    listener = socket.socket()
    listener.bind(("127.0.0.1", relay_port))
    listener.listen(1)

    def relay():
        inbound, _ = listener.accept()
        outbound = socket.create_connection(("127.0.0.1", server_port))
        inbound.settimeout(2)
        outbound.settimeout(2)
        seen["client"] = inbound.recv(65536)
        outbound.sendall(seen["client"])
        data = b""
        try:
            while len(data) < 64 * 1024:
                part = outbound.recv(65536)
                if not part:
                    break
                data += part
        except socket.timeout:
            pass
        seen["server"] = data
        inbound.sendall(data)
        inbound.close()
        outbound.close()

    thread = threading.Thread(target=relay)
    thread.start()
    client = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{relay_port}", "-servername",
                             f"{case}.example", "-tls1_3"] + (["-groups", groups] if groups else []),
                            input=b"", capture_output=True, timeout=20)
    thread.join(10)
    listener.close()
    server.kill()
    said = client.stdout.decode(errors="replace")
    negotiated = next((line.split(":", 1)[1].strip() for line in said.splitlines()
                       if line.startswith(("Negotiated TLS1.3 group", "Server Temp Key", "Peer Temp Key"))), None)
    return {"client_hello": seen["client"].hex(), "server_flight": seen["server"][:4096].hex(),
            "groups_asked": groups, "server_name": f"{case}.example", "openssl_said": negotiated}


with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=localhost", "-keyout", folder / "key.pem", "-out", folder / "cert.pem", "-days", "1"],
                   check=True, capture_output=True)
    version = subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.strip()
    out = {"openssl": version, "cases": {case: run(case, groups, folder) for case, groups in CASES.items()}}
(Path(__file__).parent / "tls-hellos.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({k: (len(v["client_hello"]) // 2, len(v["server_flight"]) // 2, v["openssl_said"])
                  for k, v in out["cases"].items()}))
