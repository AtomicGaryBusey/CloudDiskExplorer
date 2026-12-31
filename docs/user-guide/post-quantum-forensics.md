# Post-quantum forensics

A large quantum computer is not known to exist at this time. If there is one, it can break the public-key cryptography that most
systems use today, such as RSA and elliptic curves. This is important for an examiner in two ways:

- **Your own records.** Evidence can be important for many years. A signature that is correct today must be worth
  something then.
- **The system that you examine.** An attacker can record encrypted traffic today and decrypt it later. You can need to
  know which keys and protocols the system used.

The functions on this page are in version 0.1.1 and newer. Version 0.1.0 does not have them.

## Protect your own records

| Function | What it does |
|---|---|
| Hashes | Manifests, custody records, the case record and `check-image` record SHA-384 together with SHA-256. A hash set can also contain SHA-384, in a column with that name |
| Seals | `cdexp seal` signs a manifest or a record with ML-DSA-87 (FIPS 204) and with Ed25519 |
| Releases | From 0.1.1, ML-DSA-87 signs each release, together with the usual release key |

A seal has two signatures, and the two must be correct. The ML-DSA-87 signature is the one that is made to stay safe
against a quantum computer. The Ed25519 signature is there in case a person finds a weakness in ML-DSA, which is newer.
To forge a seal without the key, a person must break the two signatures.

To use seals:

1. Make your seal key one time, with `cdexp seal key`. cdexp asks for a passphrase of 12 characters or more.
2. Add `--seal` to `cp`, `collect`, a `preserve` command or `case close`. cdexp asks for the passphrase.
3. To examine a seal, use `cdexp seal verify` with the fingerprints of the person who made it. No key and no network are
   necessary. Get the fingerprints from the person who made the seal by a different route, not with the seal.
   `cdexp seal fingerprints` shows them.

For more data, read [Hashes and seals](hashes-and-seals.md), [the `seal` command](cli.md#seal),
[Seals in Evidence handling](../forensics/evidence-handling.md#seals) and
[the post-quantum release key](../releasing.md#the-post-quantum-key).

## Examine the cryptography of a system

| Function | What it shows |
|---|---|
| `cdexp crypto-inventory` | The certificates, keys, SSH settings, TLS server settings and disk encryption of a volume, each with its class |
| `cdexp pcap` | In a network capture, whether a TLS client offered a post-quantum key exchange, and whether the server selected one. A recorded session with a classical key exchange could be decrypted later |
| `cdexp persistence` | In `authorized_keys`: SSH certificates, and keys of a type that cdexp does not know, which can be a new or post-quantum type |

```sh
cdexp crypto-inventory web01
```

The classes are: broken now, vulnerable to a quantum computer, post-quantum hybrid, post-quantum, symmetric and unknown.
For the meaning of each class, read [the `crypto-inventory` command](cli.md#crypto-inventory). For captures, read
[the `pcap` command](cli.md#pcap).

In the graphical interface, open the **Analyze** menu and select **Cryptography inventory…**. Read
[Analyzing a volume](gui.md#analyzing-a-volume).

## Limits

- **The inventory is not a judgment.** A row shows what Cloud Disk Explorer found, and where. It does not show that a
  system is not safe. It reads only the places that the
  [command description](cli.md#crypto-inventory) lists, and many vulnerable items are usual today.
- **Cloud Disk Explorer does not break cryptography.** It does not use a quantum computer, and it does not decrypt
  recorded traffic.
- **Timestamps are not post-quantum at this time.** A trusted timestamp has the signature of the timestamp service, which
  today uses RSA or ECDSA. The two signatures of the seal stay as they are.
- **A seal does not show that the evidence is true, or who made it.** It shows that the file did not change after a
  holder of the key sealed it. The time in it is the time of that computer, unless it has a timestamp.
- **Cloud Disk Explorer is not certified for FIPS.** It uses the algorithm of FIPS 204.
