# Hashes and seals

A hash shows that a file did not change. A seal also shows who signed the record of the hashes. For the reasons to use
post-quantum signatures, read [Post-quantum forensics](post-quantum-forensics.md).
To find known files by their hashes, read [Known-file hash sets](hash-sets.md).

## Hashes

Each command that copies files (`cp`, `collect` and the cloud `preserve` commands) writes these hashes in its manifest:

- **SHA-256 and SHA-384**
- MD5 and SHA-1, because some hash sets and tools use only them.

`check-image`, the custody records and the case record also have SHA-384 together with SHA-256. A hash set can also
contain SHA-384.

## Seals

`cdexp seal` signs a file that cdexp wrote: a manifest, a custody record or the case record. The seal has two signatures,
and the two must be correct:

- ML-DSA-87 (FIPS 204), which is a post-quantum signature
- Ed25519.

To make a seal when a command writes its record, add `--seal`. You can use it with `cp`, `collect`, the `preserve`
commands and `case close`. To examine a seal, use `seal verify`. No key and no network are necessary for this.

cdexp adds a trusted timestamp (RFC 3161) only if you name a service. There is no default service.

For the options, read [seal](cli.md#seal).

## Find weak cryptography on a volume

[`cdexp crypto-inventory`](cli.md#crypto-inventory) lists the cryptography that a volume contains or uses:

- certificates, the types of private keys, and the Windows certificate stores
- SSH, and the TLS settings of nginx and Apache
- disk encryption.

It puts each item in one of these classes:

- broken now
- vulnerable to a quantum computer
- post-quantum hybrid
- post-quantum
- symmetric
- unknown.

For a network capture, [`pcap`](cli.md#pcap) names the post-quantum key-exchange groups in the TLS messages.

In the graphical interface, open the **Analyze** menu and select **Cryptography inventory…**. Read
[Analyzing a volume](gui.md#analyzing-a-volume).

## The signatures of a release

From 0.1.1, ML-DSA-87 and Ed25519 sign each release. [Releases](../releasing.md) tells you how to check them.
