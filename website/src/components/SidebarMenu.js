// The menu of pages, under a list of versions and a box that finds a page by its title.
import React, { useState } from "react";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";
import DocSidebarItems from "@theme/DocSidebarItems";

const links = (items) => items.flatMap((i) => (i.type === "category" ? [...(i.href ? [{ type: "link", label: i.label, href: i.href }] : []), ...links(i.items)] : i.type === "link" ? [i] : []));

export default function SidebarMenu({ sidebar, path, onItemClick, id }) {
  const { version } = useDocusaurusContext().siteConfig.customFields;
  const [wanted, setWanted] = useState("");
  const words = wanted.toLowerCase().split(/\s+/).filter(Boolean);
  const found = links(sidebar).filter((i) => words.every((w) => i.label.toLowerCase().includes(w)));
  const count = found.length === 1 ? "1 page" : `${found.length || "No"} pages`;
  return (
    <>
      <div className="menu-tools">
        <label htmlFor={`${id}-version`}>Version</label>
        <select id={`${id}-version`}><option>{version}</option></select>
        <input type="search" aria-label="Find a page by title" placeholder="Find by title" value={wanted}
          onChange={(e) => setWanted(e.target.value)} />
        <div role="status" className={words.length ? "menu-count" : "only-for-screen-readers"}>{words.length ? count : ""}</div>
      </div>
      <ul className="theme-doc-sidebar-menu menu__list">
        <DocSidebarItems items={words.length ? found : sidebar} activePath={path} level={1} onItemClick={onItemClick} />
      </ul>
    </>
  );
}
