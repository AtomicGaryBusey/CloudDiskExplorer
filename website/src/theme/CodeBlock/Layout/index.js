// A box of code: a bar with its title, or the name of its language, and the Copy button; then the code.
import React from "react";
import clsx from "clsx";
import BrowserOnly from "@docusaurus/BrowserOnly";
import { useCodeBlockContext } from "@docusaurus/theme-common/internal";
import Container from "@theme/CodeBlock/Container";
import Content from "@theme/CodeBlock/Content";
import CopyButton from "@site/src/components/CopyButton";

const NAMES = { sh: "Terminal", bash: "Terminal", powershell: "PowerShell", json: "JSON", http: "HTTP", sql: "SQL",
  kusto: "KQL", yaml: "YAML", yara: "YARA" };

export default function CodeBlockLayout({ className }) {
  const { metadata } = useCodeBlockContext();
  const title = metadata.title || NAMES[metadata.language] || (/^\$? ?cdexp /.test(metadata.code) ? "Command" : "Text");
  return (
    <Container as="div" className={clsx(className, metadata.className, "code-box")}>
      <div className="code-bar">
        <span>{title}</span>
        <BrowserOnly>{() => <CopyButton what={title} read={() => metadata.code} />}</BrowserOnly>
      </div>
      <Content />
    </Container>
  );
}
