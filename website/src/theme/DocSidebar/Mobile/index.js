import React from "react";
import { NavbarSecondaryMenuFiller } from "@docusaurus/theme-common";
import { useNavbarMobileSidebar } from "@docusaurus/theme-common/internal";
import SidebarMenu from "@site/src/components/SidebarMenu";

function PhoneMenu({ sidebar, path }) {
  const phone = useNavbarMobileSidebar();
  const close = (item) => { if (item.type === "link" || item.href) phone.toggle(); };
  return <SidebarMenu id="phone-menu" sidebar={sidebar} path={path} onItemClick={close} />;
}

export default React.memo(function DocSidebarMobile(props) {
  return <NavbarSecondaryMenuFiller component={PhoneMenu} props={props} />;
});
