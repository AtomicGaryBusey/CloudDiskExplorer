import React, { useEffect, useRef, useState } from "react";

// `read` gives the text, or a promise of it. A screen reader says the result (WCAG 2.2, 4.1.3).
export default function CopyButton({ what, read, children = "Copy" }) {
  const [said, setSaid] = useState("");
  const wait = useRef();
  useEffect(() => () => clearTimeout(wait.current), []);
  const copy = async () => {
    let result = "Copied";
    try {
      await navigator.clipboard.writeText(await read());
    } catch {
      result = "Not copied";
    }
    setSaid(result);
    clearTimeout(wait.current);
    wait.current = setTimeout(() => setSaid(""), 2000);
  };
  return (
    <>
      <button type="button" className="copy-button" onClick={copy}>
        {said || children}{what && <span className="only-for-screen-readers"> ({what})</span>}
      </button>
      <span role="status" className="only-for-screen-readers">{said}</span>
    </>
  );
}
