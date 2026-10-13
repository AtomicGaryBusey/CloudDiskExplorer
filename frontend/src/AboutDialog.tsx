// About Cloud Disk Explorer: version, license, and its independence from Microsoft, Amazon and Google. The text
// comes from the server (cdexp/about.py), so `cdexp about` and this box always say the same thing.
import { Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle } from "@fluentui/react-components";
import type { ServerInfo } from "./api";

export function AboutDialog({ info, onClose }: { info: ServerInfo | null; onClose: () => void }) {
  const about = info?.about;
  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 620 }}>
        <DialogBody>
          <DialogTitle>About Cloud Disk Explorer</DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {about ? (
              <>
                <span>
                  <b>
                    {about.name} {about.version}
                  </b>{" "}
                  · read-only disk image browser for cloud VM disks · license {about.license}
                </span>
                <p style={{ margin: 0 }}>
                  <b>{about.independence}</b>
                </p>
                <p style={{ margin: 0 }}>{about.also_independent}</p>
                <p style={{ margin: 0, color: "var(--colorNeutralForeground3)" }}>{about.trademarks}</p>
                <p style={{ margin: 0 }}>
                  Credits for the code, formats and research it builds on are in the README. The GUI&apos;s bundled
                  components and their licenses:{" "}
                  <a href="/THIRD_PARTY_NOTICES.txt" target="_blank" rel="noreferrer">
                    third-party notices
                  </a>
                  . The same text: <span className="mono">cdexp about</span>.
                </p>
              </>
            ) : (
              <span>Cloud Disk Explorer (the server did not send its details).</span>
            )}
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
