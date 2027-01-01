// The GUI's settings (kept by the server in its configuration folder, so they stay set across runs), and the
// question asked before downloading a file a hash-set job matched to a known-bad set.
import { useEffect, useState } from "react";
import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  SpinButton,
  Switch,
} from "@fluentui/react-components";
import { settingsApi, type KnownBadFile, type Settings } from "./api";
import { printable } from "./format";

export function KnownBadDialog({ entry, message, onAnswer }: { entry: KnownBadFile; message: string; onAnswer: (yes: boolean) => void }) {
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onAnswer(false)} modalType="alert">
      <DialogSurface style={{ maxWidth: 560 }}>
        <DialogBody>
          <DialogTitle>{entry.toView ? "Show" : "Download"} a file matched to a known-bad hash set?</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <span>
              <b>{printable(entry.name)}</b> has the hash of a file in a known-bad hash set: {printable(message)}.
            </span>
            <span>
              Its contents may be contraband or malicious.{" "}
              {entry.toView
                ? "With a case open, that you looked at it is recorded."
                : "Downloading saves a copy on this computer, and with a case open the download is recorded."}
            </span>
          </DialogContent>
          <DialogActions>
            <Button appearance="secondary" onClick={() => onAnswer(false)}>
              Cancel
            </Button>
            <Button appearance="primary" onClick={() => onAnswer(true)}>
              {entry.toView ? "Show" : "Download"}
            </Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

export function SettingsDialog({ onClose, notify }: { onClose: () => void; notify: (text: string, kind: "error" | "info") => void }) {
  const [settings, setSettings] = useState<Settings | null>(null);
  useEffect(() => {
    settingsApi.get().then(setSettings, (e) => notify(`Settings not read: ${e instanceof Error ? e.message : e}`, "error"));
  }, [notify]);
  const change = async (changes: Partial<Settings>) => {
    try {
      setSettings(await settingsApi.save(changes));
    } catch (e) {
      notify(`Setting not saved: ${e instanceof Error ? e.message : e}`, "error");
    }
  };
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <DialogBody>
          <DialogTitle>Settings</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <Switch
              checked={settings?.confirm_known_bad ?? true}
              disabled={!settings}
              onChange={(_, d) => change({ confirm_known_bad: d.checked })}
              label="Ask before downloading a file a hash-set job matched to a known-bad set"
            />
            <span style={{ color: "var(--colorNeutralForeground3)" }}>
              On in a fresh install. Such files are marked known-bad in the folder view either way. Kept in Cloud
              Disk Explorer&apos;s configuration folder (gui/settings.json); with a case open, a change is recorded.
            </span>
            <Field label="The file viewer shows at most (MiB)">
              <SpinButton
                value={settings ? Math.round(settings.viewer_max_bytes / (1 << 20)) : 8}
                min={1}
                max={100}
                disabled={!settings}
                onChange={(_, d) => {
                  const mib = d.value ?? (d.displayValue ? Number(d.displayValue) : NaN);
                  if (Number.isInteger(mib) && mib >= 1 && mib <= 100) change({ viewer_max_bytes: mib * (1 << 20) });
                }}
              />
            </Field>
            <span style={{ color: "var(--colorNeutralForeground3)" }}>
              8 MiB in a fresh install, from 1 to 100. A longer text or hex view shows the file&apos;s first part and
              says so; an image larger than this is not drawn. A file over 100 MiB is downloaded, not viewed.
            </span>
            <Switch
              checked={settings?.reuse_unversioned_reads ?? false}
              disabled={!settings}
              onChange={(_, d) => change({ reuse_unversioned_reads: d.checked })}
              label="Reuse bytes already read from a web source that has no strong version marker"
            />
            <span style={{ color: "var(--colorNeutralForeground3)" }}>
              Off in a fresh install. This is for a disk opened from a web address whose server gives no strong ETag,
              so nothing proves the source stayed the same between reads. Off, every read asks the source again:
              slow, but never bytes from before a change. On, bytes read earlier in the session are shown again
              without asking: fast, but a change to the source after the first read is not seen.{" "}
              <strong>
                Warning: on or off, such a source cannot be tied to one version, and its disk details, exports and
                provenance records say so.
              </strong>{" "}
              Applies to disks opened after the change, and to the cdexp commands. Azure, AWS and Google Cloud
              sources, and web servers that give a strong ETag, are not affected.
            </span>
          </DialogContent>
          <DialogActions>
            <Button appearance="primary" onClick={onClose}>
              Close
            </Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
