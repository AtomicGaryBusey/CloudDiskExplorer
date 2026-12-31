# Encrypted volumes

To read an encrypted volume, give Cloud Disk Explorer its key or its password one time:

```sh
# Azure Disk Encryption: get the key of the snapshot from Key Vault
cdexp unlock web01 -v 3 --keyvault
# a BEK file; or --recovery-password, --passphrase, --keyfile
cdexp unlock web01 -v 3 --bek KEY.BEK
```

In the graphical interface, use **Unlock…**.

1. cdexp makes sure that the key is correct.
2. It saves the key on your computer, in a file that only you can read (mode 0600).
3. The command line and the graphical interface can then read the volume.

The decryption occurs on your computer. cdexp gets only encrypted data from the network.

| Encryption | What you must have | More information |
|---|---|---|
| BitLocker | The recovery password, the password, or the BEK file | [unlock](cli.md#unlock) |
| Azure Disk Encryption | Access to the key in Key Vault, or the BEK file | [Azure Disk Encryption](../azure/disk-encryption.md) |
| LUKS (Linux) | The passphrase or the key file | [unlock](cli.md#unlock) |
| FileVault (APFS) | The password or the recovery key. This is not possible for a Mac with Apple silicon or a T2 chip | [Apple disks and images](apple-disks.md#filevault) |
| ZFS native encryption | The passphrase or the key file | [ZFS pools](multi-disk-volumes.md#zfs-pools) |
| An encrypted image | The password, or for some images a private key | [Forensic images](forensic-images.md#encrypted-images), [Virtual machine disks](virtual-disks.md#qcow2-and-qcow), [Apple disks and images](apple-disks.md#disk-images) |
| An encrypted archive | The password | [Archives](archives.md#encrypted-archives) |

## Azure Disk Encryption on Linux

On these disks, the LUKS header of the volume with the operating system is not on that volume. It is in the file
`/luks/osluksheader` on the boot partition. cdexp finds it automatically.

## Encrypt-On-Write volumes

Azure Disk Encryption uses Encrypt-On-Write. A library that cdexp uses (dissect.fve) had two faults with these volumes, and
gave incorrect data for a part of the volume, with no error. cdexp contains corrections for the two faults.
[Azure Disk Encryption](../azure/disk-encryption.md) gives the details.
