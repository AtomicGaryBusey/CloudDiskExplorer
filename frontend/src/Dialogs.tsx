import { useEffect, useRef, useState } from "react";
import {
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Input,
  MessageBar,
  MessageBarBody,
  Radio,
  RadioGroup,
  Spinner,
} from "@fluentui/react-components";
import { DocumentRegular, Eye16Regular, EyeOff16Regular, LockOpen20Regular } from "@fluentui/react-icons";
import {
  ApiError,
  api,
  type DiskSummary,
  type Entry,
  type Job,
  type UnlockRequestBody,
  type UnlockResult,
  type VolumeInfo,
} from "./api";
import { formatBytes, printable, stampedFolder } from "./format";

/** Says to the browser's and the common password managers' form detection (1Password, LastPass, Bitwarden,
 *  Dashlane) that a field is not part of a login: nothing here is a credential of a site to save or fill. */
export const NOT_A_LOGIN = {
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
  "data-form-type": "other",
} as const;

export function AddDiskDialog({
  open,
  onClose,
  onAdded,
}: {
  open: boolean;
  onClose: () => void;
  onAdded: (disk: DiskSummary) => void;
}) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [showUrl, setShowUrl] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setName("");
      setUrl("");
      setShowUrl(false);   // masked again each time the dialog opens
      setError(null);
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const disk = await api.addDisk(name.trim(), url.trim());
      setUrl(""); // don't keep the SAS URL in memory longer than needed
      onAdded(disk);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(_, data) => !data.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Add disk</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <span>
                Connect to a disk snapshot through a read-only SAS URL, or open a local image. Cloud Disk Explorer reads only
                the parts it needs, using HTTP range requests for a URL, and never writes to the disk.
              </span>
              <Field label="Display name" required hint="A short name, e.g. web01-os">
                <Input value={name} onChange={(_, d) => setName(d.value)} autoFocus maxLength={100} autoComplete="off" {...NOT_A_LOGIN} />
              </Field>
              <Field
                label="SAS URL or path"
                required
                hint="Paste the URL, or enter @/path/to/file.sas (on Windows @C:\path\to\file.sas) to read it from a file (so a renewed SAS is picked up), or the path of a local image or archive (raw, VHD, VHDX, ISO, DMG, a floppy image or ImageDisk/Teledisk file, zip, tar.gz, 7z, cab, rar, ...). A differencing VHD or VHDX finds its parent beside it; otherwise enter chain:CHILD+PARENT. For a disk image inside an archive or another disk, enter inner:SOURCE#/path/to/image. A split archive or image (X.001, X.z01 and X.zip, X.part1.rar) is found from its first part, or enter parts:FIRST+SECOND+.... For disks that together hold one volume, name each (saved names, URLs or paths): md:A+B for Linux RAID or a hardware RAID's DDF disks, ldm:A+B[#VOLUME] for Windows dynamic disks, vg:A+B for an LVM volume group, spaces:A+B[#SPACE] for Storage Spaces. The URL is stored readable only by you (mode 0600; on Windows an access list for you, SYSTEM and Administrators) and is never shown again."
              >
                <Input
                  // Never type="password": after a text field it makes the box a login form to the browser and to
                  // password managers, which then offer to save "credentials" on every disk added. Masked in CSS.
                  type="text"
                  className={showUrl ? undefined : "masked"}
                  {...NOT_A_LOGIN}
                  contentAfter={
                    // Masked by default (a SAS URL is a secret); shown on request, e.g. to check a typed path.
                    <Button
                      appearance="transparent"
                      size="small"
                      icon={showUrl ? <EyeOff16Regular /> : <Eye16Regular />}
                      aria-label={showUrl ? "Hide the URL or path" : "Show the URL or path"}
                      title={showUrl ? "Hide" : "Show"}
                      onClick={() => setShowUrl((s) => !s)}
                    />
                  }
                  value={url}
                  onChange={(_, d) => setUrl(d.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="https://….blob.core.windows.net/…?sv=…&sig=…"
                />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose}>Cancel</Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || !name.trim() || !url.trim()}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                Add
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

export interface ExportRequest {
  disk: string;
  volume: string;
  entries: Entry[]; // empty: export the folder itself
  folder: Entry | null;
}

export function ExportDialog({
  request,
  home,
  onClose,
  onStarted,
}: {
  request: ExportRequest | null;
  home: string;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [output, setOutput] = useState("");
  const [deleted, setDeleted] = useState(false);
  const [streams, setStreams] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (request) {
      setStreams(true);
      setOutput(stampedFolder(home, request.disk));
      setDeleted(request.entries.some((e) => e.deleted));
      setError(null);
    }
  }, [request, home]);

  if (!request) return null;
  const items = request.entries.length ? request.entries : request.folder ? [request.folder] : [];
  const folders = items.filter((e) => e.kind === "dir" && !e.stream).length;
  // Only a path is shown in the monospace font; counts and notes are ordinary text.
  const what =
    items.length === 1 ? (
      <>
        <b className="mono">
          {printable(items[0].path)}
          {items[0].stream ? `:${printable(items[0].stream)}` : ""}
        </b>
        {!items[0].stream && items[0].kind === "dir" ? " (with everything under it)" : ""}
      </>
    ) : (
      <>
        <b>{items.length} items</b>
        {folders ? ` (${folders} ${folders === 1 ? "folder" : "folders"}, recursively)` : ""}
      </>
    );

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const { job } = await api.exportFiles(request.disk, request.volume, items, output.trim(), deleted, streams);
      onStarted(job);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, data) => !data.open && onClose()}>
      <DialogSurface style={{ maxWidth: 600 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Export</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <span>
                Export {what} from {request.disk} / volume {request.volume}. Each file gets MD5,
                SHA-1 and SHA-256 hashes in <span className="mono">cdexp-manifest.csv</span> (the same format as{" "}
                <span className="mono">cdexp cp</span>). Existing files are never overwritten.
              </span>
              <Field label="Output folder on this computer" required hint="An absolute path; created if needed.">
                <Input value={output} onChange={(_, d) => setOutput(d.value)} className="mono" />
              </Field>
              <Checkbox
                checked={deleted}
                onChange={(_, d) => setDeleted(!!d.checked)}
                label="Include deleted files (best effort: their clusters may have been reused)"
              />
              <Checkbox
                checked={streams}
                onChange={(_, data) => setStreams(!!data.checked)}
                label="Include alternate data streams and extended attributes, as NAME[STREAM] (clear for cp --no-streams)"
              />
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose}>Cancel</Button>
              <Button appearance="primary" type="submit" disabled={busy || !output.trim() || !items.length}>
                Export
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

export interface UnlockRequest {
  disk: string;
  volume: VolumeInfo;
  /** The disk is in Azure: Key Vault (Azure Disk Encryption) is the likely key source, so it is offered first. */
  azure?: boolean;
}

type UnlockMethod = "keyvault" | "file" | "secret";

export const MAX_KEY_FILE = 64 * 1024; // the server's limit, decoded

export async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

/** Verify and save a key for a BitLocker, LUKS or ZFS-encrypted volume, like `cdexp unlock`. */
export function UnlockDialog({
  request,
  onClose,
  onUnlocked,
}: {
  request: UnlockRequest | null;
  onClose: () => void;
  onUnlocked: (request: UnlockRequest, result: UnlockResult) => void;
}) {
  const [method, setMethod] = useState<UnlockMethod>("keyvault");
  const [secret, setSecret] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [snapshot, setSnapshot] = useState("");
  const [vault, setVault] = useState("");
  const [header, setHeader] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (request) {
      // Key Vault first only for a disk in Azure; a local or other cloud's image starts at its password.
      setMethod(["archive", "apfs", "zfs"].includes(request.volume.encryption ?? "") || !request.azure ? "secret" : "keyvault");
      setSecret("");
      setFile(null);
      setSnapshot("");
      setVault("");
      setHeader("");
      setError(null);
      setBusy(false);
    }
  }, [request]);

  if (!request) return null;
  const bitlocker = request.volume.encryption === "bitlocker";
  const archive = request.volume.encryption === "archive";
  const apfs = request.volume.encryption === "apfs";   // FileVault: a password or the recovery key, nothing else
  const zfs = request.volume.encryption === "zfs";     // ZFS native encryption: a passphrase or a raw/hex key file
  const passwordOnly = archive || apfs;
  const what = bitlocker ? "BitLocker" : zfs ? "ZFS" : "LUKS";
  const fileLabel = bitlocker ? "BEK file" : "Key file";
  const secretLabel = bitlocker ? "Recovery password" : archive ? "Password" : apfs ? "Password or recovery key" : "Passphrase";
  const fileTooBig = !!file && file.size > MAX_KEY_FILE;
  const ready =
    method === "keyvault" ? true : method === "file" ? !!file && file.size > 0 && !fileTooBig : secret.length > 0;

  const close = () => {
    setSecret(""); // don't keep key material around after the dialog closes
    setFile(null);
    onClose();
  };

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      let body: UnlockRequestBody;
      if (method === "keyvault") {
        body = {
          keyvault: true,
          ...(snapshot.trim() ? { snapshot: snapshot.trim() } : {}),
          ...(vault.trim() ? { vault: vault.trim() } : {}),
        };
      } else if (method === "file") {
        const data = await fileToBase64(file!);
        body = bitlocker ? { bek_base64: data } : { keyfile_base64: data };
      } else {
        body = bitlocker ? { recovery_password: secret.trim() } : passwordOnly ? { password: secret } : { passphrase: secret };
      }
      if (!bitlocker && !passwordOnly && header.trim()) body = { ...body, header: header.trim() };
      const result = await api.unlock(request.disk, request.volume.label, body);
      setSecret("");
      setFile(null);
      onUnlocked(request, result);
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      const hint =
        method === "file" ? fileLabel.toLowerCase() : method === "keyvault" ? "snapshot or vault" : secretLabel.toLowerCase();
      setError(e instanceof ApiError && e.code === "bad_key" ? `${message}. Check the ${hint} and try again.` : message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, data) => !data.open && !busy && close()} modalType="modal">
      <DialogSurface style={{ maxWidth: 580 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (ready && !busy) submit();
          }}
        >
          <DialogBody>
            <DialogTitle>{archive ? "Archive password" : apfs ? "Unlock APFS volume" : `Unlock ${what} volume`}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              {archive ? (
                <span>
                  Volume <b className="mono">{request.volume.label}</b> on {request.disk} is a password-protected archive
                  (zip ZipCrypto or AES, 7z AES, RAR 3/4 or 5 AES). Cloud Disk Explorer checks the password on an encrypted member (or the
                  encrypted file list), then saves it readable only by you, as{" "}
                  <span className="mono">cdexp unlock --password-file</span> does. Decryption happens on this computer.
                </span>
              ) : apfs ? (
                <span>
                  Volume <b className="mono">{request.volume.label}</b> on {request.disk} is an encrypted APFS volume
                  (FileVault): {printable(request.volume.description)}. Enter its password, or the recovery key. Cloud Disk
                  Explorer checks it against the volume&apos;s keybag, then saves it readable only by you, as{" "}
                  <span className="mono">cdexp unlock</span> does. Decryption happens on this computer.
                </span>
              ) : (
              <span>
                Volume <b className="mono">{request.volume.label}</b> on {request.disk} (
                {formatBytes(request.volume.size)}) is {what}-encrypted. Cloud Disk Explorer checks that the key opens it, then saves
                the key readable only by you, as <span className="mono">cdexp unlock</span> does. Decryption happens on
                this computer; only ciphertext is downloaded.
              </span>
              )}
              {!passwordOnly && (
              <Field label="Key source">
                <RadioGroup value={method} onChange={(_, d) => setMethod(d.value as UnlockMethod)} disabled={busy}>
                  {!zfs && <Radio value="keyvault" label="Azure Key Vault (Azure Disk Encryption)" />}
                  <Radio value="file" label={bitlocker ? "BEK file (.BEK)" : "Key file"} />
                  <Radio value="secret" label={secretLabel} />
                </RadioGroup>
              </Field>
              )}
              {method === "keyvault" && (
                <Field
                  label="Snapshot"
                  hint="Leave empty to use the snapshot recorded by cdexp azure open, or enter its name or resource ID. Uses your az login; this can take a few seconds."
                >
                  <Input
                    value={snapshot}
                    onChange={(_, d) => setSnapshot(d.value)}
                    className="mono"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={busy}
                  />
                </Field>
              )}
              {method === "keyvault" && (
                <Field
                  label="Key Vault name (optional)"
                  hint="For data disks added after encryption was enabled, whose snapshot has no encryption settings. Cloud Disk Explorer normally finds the vault through the VM; if it can't, enter the vault name and every disk encryption key in it is tried. Only the key that unlocks the volume is saved."
                >
                  <Input
                    value={vault}
                    onChange={(_, d) => setVault(d.value)}
                    className="mono"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={busy}
                  />
                </Field>
              )}
              {method === "file" && (
                <Field
                  label={fileLabel}
                  hint={`At most ${MAX_KEY_FILE / 1024} KiB. The file is read in the browser and sent only to the local Cloud Disk Explorer server.`}
                  validationState={fileTooBig ? "error" : "none"}
                  validationMessage={fileTooBig ? "This file is too large to be a key file." : undefined}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Button icon={<DocumentRegular />} onClick={() => fileInput.current?.click()} disabled={busy}>
                      Choose file…
                    </Button>
                    <span className="mono">{file ? `${file.name} (${formatBytes(file.size)})` : "No file chosen"}</span>
                    <input
                      ref={fileInput}
                      type="file"
                      hidden
                      accept={bitlocker ? ".bek,.BEK" : undefined}
                      onChange={(e) => {
                        setFile(e.target.files?.[0] ?? null);
                        e.target.value = "";
                      }}
                    />
                  </div>
                </Field>
              )}
              {method === "secret" && (
                <Field label={secretLabel} hint={bitlocker ? "48 digits in 8 groups of 6, separated by hyphens." : undefined}>
                  <Input
                    type="password"
                    value={secret}
                    onChange={(_, d) => setSecret(d.value)}
                    autoComplete="off"
                    spellCheck={false}
                    autoFocus
                    disabled={busy}
                  />
                </Field>
              )}
              {!bitlocker && !passwordOnly && !zfs && (
                <Field
                  label="Detached header (optional, --header)"
                  hint="LABEL:PATH of a LUKS header kept in a file on another volume of this disk, e.g. 1:/luks/osluksheader. Usually found automatically."
                >
                  <Input
                    value={header}
                    onChange={(_, d) => setHeader(d.value)}
                    className="mono"
                    spellCheck={false}
                    autoComplete="off"
                    disabled={busy}
                  />
                </Field>
              )}
              {busy && <Spinner size="tiny" label="Checking the key…" labelPosition="after" />}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={close} disabled={busy}>
                Cancel
              </Button>
              <Button appearance="primary" type="submit" disabled={busy || !ready} icon={<LockOpen20Regular />}>
                Unlock
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
