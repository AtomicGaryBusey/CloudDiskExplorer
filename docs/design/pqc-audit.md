# pqc-audit: the cryptography an examined system uses, and what a quantum computer would break

Status: decided by the owner (2026-12-11): the command is `crypto-inventory`; v1 reads all five sources; every row,
`quantum-vulnerable` ones included, is shown by default. Built 2026-12-11: all five sources (`cdexp crypto-inventory`, captured TLS in `pcap`). From the post-quantum evidence
review: the owner OK'd its reader parts (TLS hellos in pcap, SSH certificates and key types, ZFS checksums), all
done; this analysis needs a design first.

## The question it answers

An examiner asks: what keys and protocols did this machine hold or use, and which of them would a large quantum
computer break? This matters for an incident ("were these keys exposed?") and for evidence kept for years ("was
this traffic recorded and decryptable later?"). It is an inventory, not a judgement: each row says what was found,
where, and what it is. A row never says a system "is vulnerable".

## What it reads (v1), each from a reader cdexp has or a file it already finds

| Source | What is read | Where |
|---|---|---|
| X.509 certificates and their keys | key type and size, signature algorithm, validity, subject, issuer | Windows certificate stores (the registry's `SystemCertificates` blobs, per machine and per user); `/etc/ssl`, `/etc/pki`, `/usr/local/share/ca-certificates`; macOS keychain certificate items (public part only) |
| SSH | host keys (`/etc/ssh/ssh_host_*_key.pub`), users' keys and `authorized_keys` (persistence already reads these), `sshd_config` and `ssh_config` key-exchange and host-key algorithm lines | Linux, macOS |
| TLS server configuration | protocols, cipher suites, groups (`ssl_ecdh_curve`, `SSLOpenSSLConfCmd Groups`) | nginx, Apache |
| Disk encryption | the cipher and key size a BitLocker, LUKS, FileVault or ZFS volume uses | the readers cdexp has |
| Captured traffic | the TLS key exchange offered and chosen (pcap, done 2026-12-11) | `.pcap`, `.pcapng` |

**Never read:** private key material. A private key file is reported by its type and public half only. Its
contents are not printed or exported by this analysis (`cp` remains the way to export a file).

## Each row's classification

A fixed table, cited in the docs, not a score:

| Class | What it means here | Examples |
|---|---|---|
| `broken now` | broken by known classical attacks | MD5 or SHA-1 signatures, RSA under 2048 bits, DES and 3DES, RC4 |
| `quantum-vulnerable` | sound today; a large quantum computer would break it (Shor) | RSA, ECDSA, Ed25519, ECDH and X25519 key exchange, classical Diffie-Hellman |
| `post-quantum hybrid` | a classical and a post-quantum algorithm together | X25519MLKEM768, SecP384r1MLKEM1024 |
| `post-quantum` | a NIST post-quantum algorithm alone | ML-KEM, ML-DSA, SLH-DSA |
| `symmetric` | quantum computers halve its strength at most (Grover) | AES-128 (noted), AES-256 |

The reference for each class is a dated table in the docs: NIST IR 8547 for transition dates, and FIPS 203, 204 and
205 for the algorithms. A row carries the class and the table's date, so a later reader sees which table judged it.

## Output

One row per item: `source` (file or registry path), `kind` (certificate, ssh-host-key, sshd-config, tls-config,
volume, capture), `algorithm`, `size`, `class`, `detail` (subject, validity, the config line), `note`. The summary
counts rows by class.

## Decisions for the owner

1. The scope of v1: the five sources above, or fewer to start (for example certificates and SSH only).
2. Whether `quantum-vulnerable` rows are shown by default. Nearly every key on a 2026 system is one, so the list is
   long. Options: show all; or show only `broken now`, post-quantum and hybrid rows unless `--all` is given.
3. The name: `pqc-audit`, or plainer, `crypto-inventory`.
