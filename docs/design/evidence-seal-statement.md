# Evidence seal: the sealed statement and its verifier

Status: decided by the owner (2026-12-11): plain canonical JSON; seals made only when asked (`cdexp seal FILE`,
`--seal` on export, preserve and `case close`); a trusted timestamp (RFC 3161) built now, as an option of the first
version, with the seal saying plainly that today's authorities sign with classical keys. Built since: `cdexp seal`
([the command line guide](../user-guide/cli.md#seal)). The text below is the design as it was decided.
Decided already
(docs/design/evidence-seal-keys.md): ML-DSA-87 with Ed25519, both or neither; the keys in a passphrase file, the
passphrase asked for by every sealing command.

## What a seal says

A seal is a signed statement about one file cdexp wrote: an export manifest, a custody record, or the case record at
a checkpoint. It says what was observed, never a conclusion ("these bytes were read and hashed", never "the disk is
authentic"). It covers the file and, through the file, what the file names:

- **An export manifest:** each copy's SHA-256 and SHA-384 are in the manifest, so sealing the manifest seals them.
  Its notes already say what was not read, and the seal carries the counts (rows, rows NOT EXPORTED, copies that are not
  whole files). `seal verify` counts the last from the manifest itself, so it says it of older seals too.
- **A custody record:** the sampled or whole-disk hashes, the seed and frame, the cloud copy's identity.
- **The case record at a checkpoint:** its line count, the last line's SHA-256 and the whole file's SHA-384, so
  every command recorded up to there is sealed. `case close` makes one.

## The statement

One JSON object, written canonically: UTF-8, keys sorted, no whitespace, strings and integers only (no floats). Its
fields:

| Field | What |
|---|---|
| `format` | `cdexp-seal/1` |
| `kind` | `export-manifest`, `custody` or `case-checkpoint` |
| `subject` | the file's name (no folder: a path of the examiner's machine stays out), size, SHA-256, SHA-384 |
| `counts` | per kind: `rows`, `not_exported` and `not_whole`; or lines and the last line's hash |
| `case` | the case's name and its record's first line's hash, so a seal cannot be moved to another case |
| `build` | the exact cdexp build that sealed it (`cdexp --version`) |
| `sealed_at` | this computer's clock, UTC, said to be unattested |
| `signers` | each key's algorithm and fingerprint (SHA-256 of the public key) |

**The file:** the statement is saved beside its subject as `NAME.seal.json`, with the two signatures and the two
public keys in base64. The public keys are there for convenience only; trust comes from the fingerprints the
verifier is given separately.

**What is signed:** the canonical statement's bytes. ML-DSA-87 signs them with the context string `cdexp-seal-v1`
(FIPS 204's domain separation, which the `cryptography` library takes: checked, 2026-12-11). Ed25519 has no context,
so it signs `cdexp-seal-v1\0` and then the bytes. Measured: an ML-DSA-87 signature is 4,627 bytes and its public key
2,592.

## Verifying

`cdexp seal verify FILE --trust FINGERPRINT[,FINGERPRINT]` works offline, with no keys and no network. It checks:

1. The seal parses and is canonical (re-encoded, the same bytes), and its format is known.
2. Both signatures verify, by keys whose fingerprints are among those trusted. A missing or failing one fails the
   seal: never a silent fall back to one algorithm.
3. The subject file beside it has the size, SHA-256 and SHA-384 sealed.
4. For an export manifest, and with `--copies`, each copy against its row (as `case report` does).

The output says which of these held, one line each, with the exit status non-zero if any failed. An older manifest
or record with no seal is reported as unsealed, not as failing.

## Options to choose between

| | Plain canonical JSON + two signatures (recommended) | COSE (RFC 9052) |
|---|---|---|
| A second implementer needs | JSON, SHA-2, ML-DSA, Ed25519 | a CBOR and COSE library, and COSE's ML-DSA registration |
| Readable by a person | yes | no (binary) |
| Standard | a small format of our own, fully specified here | an IETF standard |
| Risk | ours to get right | ML-DSA in COSE is recent; not checked whether its registration is final |

I recommend the plain JSON. A court or a second lab can check it with common tools and this page. COSE can be
added later as a second encoding of the same statement, if a consumer needs one.

**Time:** the seal's time is this computer's clock and says so. A trusted timestamp (RFC 3161, from a timestamping
authority) would prove the seal existed by then. It needs a network service, and today's authorities sign with
classical keys. Recommended: later, as an option.

## Decisions for the owner

1. The encoding: plain canonical JSON (recommended), or COSE.
2. When cdexp seals: at each export, preserve and `case close`, automatically when a seal key exists; or only when
   asked (`cdexp seal FILE`, and `--seal` on those commands).
3. A trusted timestamp: later as an option (recommended), now, or never.
