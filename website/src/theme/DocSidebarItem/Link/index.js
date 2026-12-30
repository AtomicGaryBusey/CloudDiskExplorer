// A page in the menu; an endpoint's page has its HTTP methods after its title (customProps, tools/docs_site.py).
import React from "react";
import clsx from "clsx";
import { ThemeClassNames } from "@docusaurus/theme-common";
import { isActiveSidebarItem } from "@docusaurus/plugin-content-docs/client";
import Link from "@docusaurus/Link";

export default function DocSidebarItemLink({ item, onItemClick, activePath, level, index, ...props }) {
  const { href, label, className, autoAddBaseUrl, customProps } = item;
  const active = isActiveSidebarItem(item, activePath);
  return (
    <li className={clsx(ThemeClassNames.docs.docSidebarItemLink, ThemeClassNames.docs.docSidebarItemLinkLevel(level), "menu__list-item", className)}>
      <Link className={clsx("menu__link", active && "menu__link--active")} autoAddBaseUrl={autoAddBaseUrl}
        aria-current={active ? "page" : undefined} to={href} onClick={onItemClick ? () => onItemClick(item) : undefined} {...props}>
        <span>{label}</span>
        {customProps?.methods && (
          <span className="menu-methods">
            {customProps.methods.map((m) => <span key={m} className={`method method--${m.toLowerCase()}`}> {m}</span>)}
          </span>
        )}
      </Link>
    </li>
  );
}
