// Dialogs started from the Explorer tree's Azure branch: open a snapshot, disk or blob found by
// browsing (`cdexp azure open`), say which snapshot an unplaced SAS URL is (`cdexp place`), and give a
// storage account's secondary access key (`--secondary-key`, `--secondary-key-file`).
import { useEffect, useState } from "react";
import {
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Dropdown,
  Field,
  Input,
  MessageBar,
  MessageBarBody,
  Option,
  Radio,
  RadioGroup,
  Spinner,
} from "@fluentui/react-components";
import { api, type AzureResource, type AzureTenant, type Job } from "./api";

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** What can be opened from the tree: a snapshot or disk (by resource ID) or a blob (ACCOUNT/CONTAINER/BLOB). */
export interface OpenTarget {
  kind: "snapshot" | "disk" | "blob";
  /** Resource ID, or ACCOUNT/CONTAINER/BLOB for a blob. */
  target: string;
  /** Shown in the title and used for the default name. */
  label: string;
  subscription: string;
}

const MAX_BLOB_SECONDS = 7 * 86400;

function durationSeconds(text: string): number | null {
  const m = text.trim().match(/^(\d+(?:\.\d+)?)([smhd]?)$/i);
  if (!m) return null;
  const units: Record<string, number> = { "": 1, s: 1, m: 60, h: 3600, d: 86400 };
  return Number(m[1]) * units[m[2].toLowerCase()];
}

export function OpenTargetDialog({
  target,
  onClose,
  onStarted,
}: {
  target: OpenTarget;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const base = target.label.replace(/\.(vhdx?|img|raw|dd|bin|iso|udf|dmg|mdf|cue|mds)$/i, "");
  const [name, setName] = useState(base.replace(/[^\w.-]+/g, "-").slice(0, 60));
  const [duration, setDuration] = useState("4h");
  const [snapshot, setSnapshot] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isDisk = target.kind === "disk";
  const isBlob = target.kind === "blob";
  const seconds = durationSeconds(duration);
  const durationProblem =
    seconds === null || seconds <= 0
      ? "Like 30m, 4h or 1d."
      : isBlob && seconds > MAX_BLOB_SECONDS
        ? "A user-delegation SAS lasts at most 7 days."
        : null;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onStarted(
        await api.azureOpen({
          target: target.target,
          name: name.trim(),
          snapshot: isDisk && snapshot,
          duration: duration.trim(),
          subscription: target.subscription,
        }),
      );
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const verb = isDisk ? "Snapshot and open" : "Open";
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 560 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>
              {verb} {target.label}
            </DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                {isBlob
                  ? "Grants a read-only user-delegation SAS on the blob (it needs Storage Blob Delegator or a Storage Blob Data role)"
                  : `Grants a read-only SAS on the ${isDisk ? "disk's new snapshot" : "snapshot"}`}{" "}
                and saves it under a short name, as <span className="mono">cdexp azure open</span> does. It then appears here in the
                tree.
              </span>
              <Field label="Name" required hint="The name the disk gets in the Explorer and in cdexp commands.">
                <Input value={name} onChange={(_, d) => setName(d.value)} maxLength={100} />
              </Field>
              <Field
                label="SAS lifetime (--duration)"
                validationState={durationProblem ? "error" : "none"}
                validationMessage={durationProblem ?? undefined}
                hint={durationProblem ? undefined : isBlob ? "For example 4h or 1d; at most 7d." : "For example 30m, 4h, 1d."}
              >
                <Input className="mono" value={duration} onChange={(_, d) => setDuration(d.value)} />
              </Field>
              {isDisk && (
                <>
                  <MessageBar intent="warning">
                    <MessageBarBody>
                      This is a disk. Cloud Disk Explorer reads snapshots only, so the disk itself is never touched: it must create
                      an incremental snapshot of it first. That writes to your subscription (and costs storage).
                    </MessageBarBody>
                  </MessageBar>
                  <Checkbox
                    checked={snapshot}
                    onChange={(_, d) => setSnapshot(!!d.checked)}
                    label="Create an incremental snapshot first (writes to your subscription) (--snapshot)"
                  />
                </>
              )}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || !name.trim() || !!durationProblem || (isDisk && !snapshot)}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                {verb}
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

/** Say which snapshot or disk an unplaced SAS URL is: paste its resource ID, or pick it from a subscription. */
export function PlaceDialog({
  disk,
  tenants,
  onClose,
  onPlaced,
}: {
  disk: string;
  tenants: AzureTenant[] | null;
  onClose: () => void;
  onPlaced: () => void;
}) {
  const subs = (tenants ?? []).flatMap((t) => t.subscriptions.map((s) => ({ ...s, tenant: t.name ?? t.id })));
  const [resourceId, setResourceId] = useState("");
  const [sub, setSub] = useState(subs.find((s) => s.isDefault)?.id ?? subs[0]?.id ?? "");
  const [resources, setResources] = useState<AzureResource[] | "loading" | { error: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!sub) return;
    let cancelled = false;
    setResources("loading");
    api.azureResources(sub).then(
      (r) => !cancelled && setResources(r),
      (e) => !cancelled && setResources({ error: errorText(e) }),
    );
    return () => {
      cancelled = true;
    };
  }, [sub]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.placeDisk(disk, resourceId.trim());
      onPlaced();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const list = Array.isArray(resources) ? [...resources].sort((a, b) => a.name.localeCompare(b.name)) : [];
  const picked = list.find((r) => r.id.toLowerCase() === resourceId.trim().toLowerCase());
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 620 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Place {disk}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                A managed snapshot&apos;s SAS URL does not say which snapshot it is. Say which one, and the disk moves to its place
                under tenant, subscription and resource group (<span className="mono">cdexp place {disk} RESOURCE_ID</span>). Only
                the label changes; nothing is read or written in Azure.
              </span>
              {subs.length > 0 && (
                <div style={{ display: "flex", gap: 8 }}>
                  <Field label="Subscription" style={{ flex: 1 }}>
                    <Dropdown
                      value={subs.find((s) => s.id === sub)?.name ?? ""}
                      selectedOptions={sub ? [sub] : []}
                      onOptionSelect={(_, d) => d.optionValue && setSub(d.optionValue)}
                    >
                      {subs.map((s) => (
                        <Option key={s.id} value={s.id} text={s.name}>
                          {s.name}
                        </Option>
                      ))}
                    </Dropdown>
                  </Field>
                  <Field
                    label="Snapshot or disk"
                    style={{ flex: 2 }}
                    validationMessage={resources && !Array.isArray(resources) && resources !== "loading" ? resources.error : undefined}
                  >
                    <Dropdown
                      placeholder={resources === "loading" ? "Loading…" : "Choose…"}
                      disabled={!Array.isArray(resources)}
                      value={picked ? `${picked.name} (${picked.kind}, ${picked.resourceGroup})` : ""}
                      selectedOptions={picked ? [picked.id] : []}
                      onOptionSelect={(_, d) => d.optionValue && setResourceId(d.optionValue)}
                    >
                      {list.map((r) => (
                        <Option key={r.id} value={r.id} text={`${r.name} (${r.kind}, ${r.resourceGroup})`}>
                          {`${r.name} (${r.kind}, ${r.resourceGroup})`}
                        </Option>
                      ))}
                    </Dropdown>
                  </Field>
                </div>
              )}
              <Field label="Resource ID" required hint="/subscriptions/…/resourceGroups/…/providers/Microsoft.Compute/snapshots/NAME">
                <Input className="mono" value={resourceId} onChange={(_, d) => setResourceId(d.value)} />
              </Field>
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || !resourceId.trim().toLowerCase().startsWith("/subscriptions/")}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                Place
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}

/** Use a storage account's secondary access key where the sign-in has no blob data role. Only the secondary
 * key (key2) is used: fetched alone, or typed in and accepted only once the server confirms it is key2. */
export function StorageKeyDialog({
  account,
  subscription,
  onClose,
  onTaken,
}: {
  account: string;
  subscription: string;
  onClose: () => void;
  onTaken: () => void;
}) {
  const [how, setHow] = useState<"fetch" | "enter">("fetch");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.takeStorageKey(subscription, account, how === "fetch" ? { fetch: true } : { key: key.trim() });
      setKey("");
      onTaken();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 600 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <DialogBody>
            <DialogTitle>Secondary access key of {account}</DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <span>
                Lists blobs and signs read-only SAS URLs (at most 7 days) where your sign-in has no blob data role. Only the{" "}
                <b>secondary</b> key (key2) is used, never the primary. It is kept in memory for this session only: not saved,
                logged or shown again. Rotating the secondary key revokes every SAS signed with it.
              </span>
              <RadioGroup value={how} onChange={(_, d) => setHow(d.value as "fetch" | "enter")}>
                <Radio value="fetch" label="Fetch the secondary key with my sign-in (--secondary-key; needs permission to list keys)" />
                <Radio value="enter" label="Enter the secondary key (--secondary-key-file)" />
              </RadioGroup>
              {how === "enter" && (
                <Field
                  label="Secondary key (key2)"
                  hint="Checked against the account's key2 with your sign-in; any other key, the primary included, is refused."
                >
                  <Input type="password" autoComplete="off" value={key} onChange={(_, d) => setKey(d.value)} />
                </Field>
              )}
              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || (how === "enter" && key.trim().length < 20)}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                Use the secondary key
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
