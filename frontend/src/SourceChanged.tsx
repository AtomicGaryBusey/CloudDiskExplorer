import { useEffect, useState } from "react";
import { MessageBar, MessageBarBody } from "@fluentui/react-components";
import { api } from "./api";

/**
 * Says that the source of the disk on the page was seen to change since the server opened it. A listing or a file on
 * the page can then be of two versions of it, which nothing else on the page tells. Asked for when `asked` changes (another
 * folder or file was read), when the window gets the focus, and now and then: the answer reads nothing of the disk.
 */
export function SourceChanged({ disk, asked }: { disk: string; asked: string }) {
  const [changed, setChanged] = useState(false);
  useEffect(() => {
    let current = true;
    const ask = () => {
      api.sourceChanged(disk).then((said) => current && setChanged(said === true), () => undefined);
    };
    ask();
    // the read that `asked` stands for can still be running: what it finds is known a moment later
    const soon = window.setTimeout(ask, 1500);
    const timer = window.setInterval(ask, 15_000);
    window.addEventListener("focus", ask);
    return () => {
      current = false;
      window.clearTimeout(soon);
      window.clearInterval(timer);
      window.removeEventListener("focus", ask);
    };
  }, [disk, asked]);
  // the live region is there before its text, so that a screen reader says the text when it comes
  return (
    <div role="status" className="source-changed">
      {changed && (
        <MessageBar intent="warning" layout="multiline">
          <MessageBarBody>
            The source of this disk changed after it was opened (the disk of a running virtual machine does, for example). What
            is shown here can be of two versions of it, and may not fit together. For one version, make a copy that does not
            change, and add that.
          </MessageBarBody>
        </MessageBar>
      )}
    </div>
  );
}
