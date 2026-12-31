import React from "react";
import TOC from "@theme-original/TOC";

export default function TitledTOC(props) {
  return (
    <nav className="page-contents" aria-labelledby="page-contents">
      <p id="page-contents">In this article</p>
      <TOC {...props} />
    </nav>
  );
}
