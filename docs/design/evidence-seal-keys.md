# Evidence seal: where the examiner's signing keys live

Status: decided by the owner (2026-12-11): the passphrase key file is the one store (no 1Password option, no OS
keystore), and every sealing command asks for the passphrase (none is cached). Built since: `cdexp seal key` and `cdexp seal`
([the command line guide](../user-guide/cli.md#seal)). The text below is the design as it was decided.

The seal signs what cdexp records (case checkpoints, export manifests, custody records) with two signatures over the
same statement: ML-DSA-87 (the owner's choice, 2026-12-11; FIPS 204, CNSA 2.0's algorithm) and Ed25519, both or
neither. A verifier needs only the public keys, so where the private keys live decides who can sign as the examiner.
That is the question here.

## What is fixed whatever the choice

- **The key pair:** an ML-DSA-87 key and an Ed25519 key, made by cdexp with the `cryptography` library (51.0.0 here;
  an ML-DSA-87 signature measured at 4,627 bytes). The version floor in `pyproject.toml` (`>=42`) is raised to a
  release that has ML-DSA, and `cdexp doctor` says whether the running build can sign.
- **Never in the case folder:** a case folder is copied, shared and archived, so a key there travels with the
  evidence.
- **Public keys in the record:** each sealed statement names its signers' public keys and fingerprints. The examiner
  gives the fingerprints to whoever must verify, by a route other than the case folder: the trust lives outside the
  bundle.
- **Roles kept apart:** the examiner's seal key is not the release key, and not an archive key.
- **A lost key:** what it sealed still verifies; it can seal nothing new. A stolen key can seal anything, so the
  record says when each key was made and from which build, and a key can be retired (later seals name its successor).

## The options

| | Passphrase key file | OS keystore | 1Password | Hardware token |
|---|---|---|---|---|
| Where | A file in cdexp's configuration folder, encrypted under a passphrase (scrypt, in Python's standard library, then AES-256-GCM) | macOS Keychain, Windows Credential Manager (DPAPI), Linux Secret Service | An item in a vault, read by `op` when sealing; the examiner approves each use | YubiKey, TPM, Secure Enclave |
| New dependency | None | `keyring` (and on Linux a running Secret Service) | The `op` CLI, as cdexp already uses for disk keys | A vendor library each |
| Works on all four platforms, offline | Yes | Mostly; headless Linux often has no Secret Service | Needs the 1Password app and an account | Not for ML-DSA (below) |
| Another account on the same computer | Cannot sign without the passphrase | Cannot read it | Cannot read it | Cannot |
| Malware running as the examiner | Can sign only while the passphrase is typed or cached | Can usually read it silently (macOS may prompt) | Each use prompts the examiner | Can sign only with the token present |
| Backup and moving to a new computer | Copy the file; the passphrase protects it | Per keystore; awkward across platforms | The vault already syncs | The key cannot leave the token |
| Lab use (shared workstation, many examiners) | One file per examiner, each with a passphrase | Per OS account | Per examiner account | Best, where supported |

**Hardware tokens and ML-DSA.** I know of no YubiKey, TPM or smart card in general use today that holds an ML-DSA
key. (Not checked: whether Apple's Secure Enclave now offers ML-DSA through CryptoKit.) A token could hold a
classical key at most, not the post-quantum half, so it cannot be the whole answer now. It is worth revisiting when
tokens add ML-DSA.

## Recommendation

**The passphrase key file as the default, with 1Password as an option for examiners who use it.**

- **The file:** works the same on all four platforms, offline, with no new dependency. It moves to a new computer by
  copying. Another account cannot sign with it, and malware must catch the passphrase.
- **The passphrase:** asked for once per command that seals, never on the command line, never stored by cdexp.
  scrypt costs about a second to derive the key, so guessing a stolen file's passphrase is slow.
- **1Password:** gives prompted use and the owner's existing approval flow (`op://` references, as cdexp already
  takes for disk keys). It is an option, not the default, because many examiners will not have it.
- **The OS keystore:** left out at first. It adds a dependency, behaves differently on each platform, and on macOS
  and Windows a process running as the examiner can often read it without a prompt. That is weaker against the
  threat that matters most here (malware on the examiner's machine) than a passphrase.

## Decisions for the owner

1. The default store: passphrase file (recommended), OS keystore, or 1Password.
2. Whether 1Password is offered beside the default.
3. Whether a command may cache the passphrase for a session (for example while a case is open), or must ask each
   time it seals.
