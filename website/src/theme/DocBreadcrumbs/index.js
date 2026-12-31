// The line above a page's title: where the page is, and a button that copies its text for an AI agent or an editor.
import React from "react";
import BrowserOnly from "@docusaurus/BrowserOnly";
import useBaseUrl from "@docusaurus/useBaseUrl";
import { useDoc } from "@docusaurus/plugin-content-docs/client";
import DocBreadcrumbs from "@theme-original/DocBreadcrumbs";
import CopyButton from "@site/src/components/CopyButton";

export default function PageLine(props) {
  const source = useBaseUrl(`/md/${useDoc().metadata.id}.md`);
  const read = async () => {
    const answer = await fetch(source);
    if (!answer.ok) throw new Error(`${answer.status}`);
    return answer.text();
  };
  return (
    <div className="page-line">
      <DocBreadcrumbs {...props} />
      <BrowserOnly>{() => <CopyButton read={read}>Copy as Markdown</CopyButton>}</BrowserOnly>
    </div>
  );
}
