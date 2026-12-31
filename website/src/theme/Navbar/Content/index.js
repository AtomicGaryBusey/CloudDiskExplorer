// The bar at the top, in two rows: the product, search and colours; then the tabs (the navbar's items on the left).
import React from "react";
import { useThemeConfig } from "@docusaurus/theme-common";
import { splitNavbarItems, useNavbarMobileSidebar } from "@docusaurus/theme-common/internal";
import NavbarItem from "@theme/NavbarItem";
import NavbarColorModeToggle from "@theme/Navbar/ColorModeToggle";
import SearchBar from "@theme/SearchBar";
import NavbarMobileSidebarToggle from "@theme/Navbar/MobileSidebar/Toggle";
import NavbarLogo from "@theme/Navbar/Logo";
import NavbarSearch from "@theme/Navbar/Search";

export default function NavbarContent() {
  const phone = useNavbarMobileSidebar();
  const [tabs, links] = splitNavbarItems(useThemeConfig().navbar.items);
  return (
    <div className="navbar__inner">
      <div className="bar">
        {!phone.disabled && <NavbarMobileSidebarToggle />}
        <NavbarLogo />
        <div className="bar__end">
          {links.map((item, i) => <NavbarItem key={i} {...item} />)}
          <NavbarColorModeToggle />
          <NavbarSearch><SearchBar /></NavbarSearch>
        </div>
      </div>
      <div className="bar bar--tabs">
        <span className="bar__name">Docs</span>
        {tabs.map((item, i) => <NavbarItem key={i} {...item} />)}
      </div>
    </div>
  );
}
