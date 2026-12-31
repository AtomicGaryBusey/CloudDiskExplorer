// The fields of the Carve dialog: what PhotoRec looks for, where the pictures go, and what the carve costs, said before it starts.
import { Checkbox, Field, Input, Spinner } from "@fluentui/react-components";
import type { CarvePlan } from "./api";
import { formatBytes } from "./format";

export const CARVE_TYPES = [
  ["jpg", "JPEG"], ["png", "PNG"], ["gif", "GIF"], ["bmp", "BMP"], ["tif", "TIFF"],
] as const;

/** Why the carve cannot start, or null. The server refuses the same: this only says it before the wait. */
export function carveProblem(plan: CarvePlan | null): string | null {
  if (!plan) return null;
  if (plan.problem) return plan.problem;
  if (plan.free === null) return "The free space on this computer cannot be read, so no carve is started.";
  if (plan.free < plan.needed)
    return `There is not enough room on this computer: ${formatBytes(plan.free)} are free, and ${formatBytes(plan.needed)} are needed.`;
  return null;
}

export function CarveFields({ plan, volume, types, onTypes, freeOnly, onFreeOnly, freeSpaceRead, folder, onFolder }: {
  plan: CarvePlan | null;
  volume: string | null;
  types: string[];
  onTypes: (types: string[]) => void;
  freeOnly: boolean;
  onFreeOnly: (on: boolean) => void;
  /** The volume's file system is one whose free space cdexp reads. */
  freeSpaceRead: boolean;
  folder: string;
  onFolder: (folder: string) => void;
}) {
  const problem = carveProblem(plan);
  return (
    <>
      <span>
        Looks for pictures by their contents, also where no file is left that names them. PhotoRec does it, a separate program. A
        picture found so has no name, folder or times of its own.
      </span>
      {!plan && <Spinner size="tiny" label="Looking for PhotoRec and for free space…" labelPosition="after" />}
      {plan && !problem && (
        <span>
          PhotoRec {plan.photorec} is installed.{" "}
          {plan.copied
            ? `${freeOnly ? "The free space of the volume (at most" : `The whole ${volume === null ? "disk" : "volume"} (`}`
              + `${freeOnly ? " " : ""}${formatBytes(plan.copied)}) is first copied to this computer, and `
              + `the copy is deleted at the end. If the disk is in a cloud, this downloads it. ${formatBytes(plan.needed)} must be `
              + `free; ${formatBytes(plan.free ?? 0)} are.`
            : "It reads the image file itself: no copy is made."}
        </span>
      )}
      {problem && <div role="alert" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}><b>{problem}</b></div>}
      <Field label="Pictures to look for (--types)">
        <div style={{ display: "flex", flexWrap: "wrap" }}>
          {CARVE_TYPES.map(([type, label]) => (
            <Checkbox key={type} label={label} checked={types.includes(type)}
                      onChange={(_, d) => onTypes(CARVE_TYPES.map(([t]) => t).filter((t) => (t === type ? !!d.checked : types.includes(t))))} />
          ))}
        </div>
      </Field>
      {volume !== null && freeSpaceRead && (
        <Checkbox checked={freeOnly} onChange={(_, d) => onFreeOnly(!!d.checked)}
                  label="Only the space that the file system marks free (--free-only): leaves out the pictures of files that are still there" />
      )}
      <Field label="Folder on this computer" required hint="An absolute path; created if needed. The pictures and cdexp-manifest.csv go in it.">
        <Input className="mono" value={folder} onChange={(_, d) => onFolder(d.value)} />
      </Field>
    </>
  );
}
