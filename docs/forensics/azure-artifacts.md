# Azure guest artifacts

Azure VMs carry evidence that on-premises machines don't: traces of the control plane acting on
the guest. An attacker with Azure permissions (`Microsoft.Compute/virtualMachines/runCommand/action`,
or extension write) can run code on a VM without network access to it. The guest records this.
`cdexp collect` gathers these files with the `azure-windows` and `azure-linux` targets. For EC2 and Compute
Engine, see [AWS and Google Cloud guest artifacts](aws-gcp-artifacts.md).

## Windows

| Path | What it shows |
|---|---|
| `/Packages/Plugins/<extension>/<version>/Downloads/` | Scripts that extensions downloaded and ran. **Run Command** stores each script as `script0.ps1`, `script1.ps1`, … |
| `/Packages/Plugins/<extension>/<version>/RuntimeSettings/` | Extension settings (public, and protected settings in encrypted form) |
| `/Packages/Plugins/<extension>/<version>/Status/` | The result each extension reported back |
| `/WindowsAzure/Logs/` | Guest agent logs: `WaAppAgent.log`, `TransparentInstaller.log`, plugin logs under `Logs/Plugins/`, `AggregateStatus` |
| `/WindowsAzure/Config/` | Goal state and extension configuration (`*.xml`, `*.json`) |
| `/AzureData/CustomData.bin` | Custom data passed at deployment. It often contains bootstrap scripts or secrets |
| `/Windows/Panther/unattend.xml`, `/unattend.xml` | Provisioning answer files, which can hold credentials |

The extension handler binaries are skipped on purpose; the scripts, settings, status and logs are
the evidence.

Example: on a test VM, `collect` recovered
`/Packages/Plugins/Microsoft.CPlat.Core.RunCommandWindows/1.1.9/Downloads/script0.ps1`, which held
`Whoami`, the exact command run through the portal.

## Linux

| Path | What it shows |
|---|---|
| `/var/lib/waagent/*.xml` | Goal state, `ExtensionsConfig.*.xml`, and `ovf-env.xml` (provisioning data, which can contain secrets) |
| `/var/lib/waagent/<extension>/download/` | Scripts fetched by Run Command for Linux and the Custom Script extension |
| `/var/lib/waagent/<extension>/config/`, `status/` | Extension settings and results |
| `/var/log/waagent.log*`, `/var/log/azure/` | Agent and extension logs |
| `/var/lib/cloud/`, `/var/log/cloud-init*.log` | cloud-init state and logs (custom data, user creation) |

## Correlating with the control plane

Guest artifacts show *what ran* in the VM. The Azure Activity Log shows *who* asked for it (for
example, `Microsoft.Compute/virtualMachines/runCommand/action` with the caller's identity). Match
them by time and extension name. Activity Log retention is limited (90 days by default), but the
guest files persist until something overwrites them.

## Collection

```sh
cdexp collect web01 -o ./case42                       # defaults on NTFS: windows + every cloud's Windows set
cdexp collect db01 -o ./case42 -t azure-linux --dry-run
cdexp collect --list --verbose                        # every pattern
```
