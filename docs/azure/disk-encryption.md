# Azure Disk Encryption (ADE) with Cloud Disk Explorer

ADE encrypts disks *inside* the guest: BitLocker on Windows, dm-crypt (LUKS) on Linux. The keys are
kept in Azure Key Vault. Server-side encryption doesn't affect what Cloud Disk Explorer sees, but ADE does: the
blob holds ciphertext. Cloud Disk Explorer unlocks ADE volumes locally. Only ciphertext crosses the network.

> Microsoft has scheduled ADE for retirement on 15 September 2028 (migration to encryption at
> host). Many existing VMs and backups still use it, so investigators will encounter ADE disks for
> years.

## Where the key is

The snapshot's `encryptionSettingsCollection.encryptionSettings[].diskEncryptionKey.secretUrl`
points to a Key Vault secret. The secret value is base64:

| Guest | Secret content | Secret tags (examples) |
|---|---|---|
| Windows | The BitLocker external key file (`.BEK`, about 218 bytes) | `DiskEncryptionKeyFileName=<GUID>.BEK`, `MachineName`, `VolumeLabel`, `VolumeLetter=C:\` |
| Linux | The LUKS passphrase | `DiskEncryptionKeyFileName`, `MachineName` |

If `keyEncryptionKey` is set (a KEK wraps the secret), Cloud Disk Explorer doesn't unwrap it yet.

Reading the secret needs Key Vault permission to get secrets: an access policy, or the Key Vault
Secrets User role.

## Unlocking

```sh
cdexp info web01                                  # [3] 126.4G bitlocker (locked) ...
cdexp unlock web01 -v 3 --keyvault                # snapshot known from `cdexp azure open`
cdexp unlock web01 -v 3 --keyvault --snapshot case42-web01
cdexp unlock web01 -v 3 --bek 8BC86FB9-....BEK    # or a key file you already have
cdexp unlock web01 -v 3 --recovery-password 123456-...
cdexp unlock db01  -v 1 --passphrase "..."        # LUKS
```

`unlock` checks that the key opens the volume, reports the filesystem inside, and saves the key
under `~/.config/clouddiskexplorer/keys/` with mode 0600. Later commands, and the GUI, unlock the volume
automatically. In the GUI, **Unlock…** on a locked volume does the same, with Key Vault, a BEK or
key file, or a recovery password or passphrase. Treat that directory as sensitive: anyone who can read it can decrypt the volume.

## What we measured (Windows Server 2022, ADE)

- Unlock: 5.7 s, 8.2 MiB downloaded from a 127 GiB disk.
- Full index of the encrypted C: drive: 24 s (`$MFT` prefetched as ciphertext, decrypted locally).
- Six seeded files extracted and checked against SHA-256 values computed on the VM: all matched.

## Encrypt-On-Write and a dissect.fve bug

ADE on Windows uses BitLocker's **Encrypt-On-Write** (used-space-only) mode. dissect.fve 4.6
misreads parts of such volumes and returns corrupt data without an error. Cloud Disk Explorer patches this
automatically. Details: [../findings/dissect-fve-eow.md](../findings/dissect-fve-eow.md).

## Linux ADE

Linux ADE uses dm-crypt with LUKS, but **the OS volume has no LUKS header of its own.** ADE adds a
small **ext2 boot partition** (256 MiB on Ubuntu 22.04) and keeps a **detached LUKS2 header** in
`/luks/osluksheader` (32 MiB) there. The root partition holds only ciphertext. Data disks keep a
normal in-place LUKS header.

```sh
cdexp info db01
#   [0]  29.6G luks, header 1:/luks/osluksheader (locked)   <- root, header found automatically
#   [1] 256.0M ext                                          <- ADE's boot partition
cdexp unlock db01 -v 0 --keyvault                    # passphrase from Key Vault, header from [1]
cdexp unlock db01 -v 0 --passphrase "..." --header 1:/luks/osluksheader
```

The Key Vault secret for Linux holds the passphrase (base64). Its tags are
`DiskEncryptionKeyFileName=LinuxPassPhraseFileName`, `MachineName` and
`DiskEncryptionKeyEncryptionAlgorithm`. Saved keys store only a reference to the detached header;
Cloud Disk Explorer reads the header from the disk each time it unlocks the volume.

Measured on Ubuntu 22.04: the unlock took 0.6 s, and all seeded files on the OS and data volumes
matched the VM's SHA-256 values. Indexing the encrypted root is CPU-bound at the moment (see the
[research log](../research-log.md) §15).

## Preparing a test VM

`tests/azure/seed-windows.ps1`, `seed-linux.sh` and `seed-linux-ade.sh` plant known files and
record their SHA-256 values before encryption. The steps:

1. Create a Key Vault with `--enabled-for-disk-encryption true`.
2. Create the VM. For Linux OS-disk encryption: a supported image and at least 8 GB of RAM.
   Mount data disks by UUID.
3. Run the seed script with `az vm run-command invoke`.
4. Run `az vm encryption enable --disk-encryption-keyvault KV --volume-type All`.
5. Wait for encryption to finish. Linux OS encryption runs in place and reports
   `EncryptionInProgress` for some time.
6. Deallocate the VM, take a snapshot, and grant access.
