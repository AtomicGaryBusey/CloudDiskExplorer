// The menu of a narrow window covers the page: while it is open, the keyboard and a screen reader stay in it, Escape
// closes it, and the focus goes back to the button that opened it (WCAG 2.2, 2.4.3 and 2.4.11).
if (typeof window !== "undefined") {
  let open = false;
  const behind = () => document.querySelectorAll(".navbar__inner, #__docusaurus_skipToContent_fallback, .footer");
  const look = () => {
    const now = document.querySelector(".navbar-sidebar--show") !== null;
    if (now === open) return;
    open = now;
    behind().forEach((part) => { part.inert = open; });
    document.querySelector(open ? ".navbar-sidebar__close" : ".navbar__toggle")?.focus();
  };
  new MutationObserver(look).observe(document.documentElement, { subtree: true, attributes: true, attributeFilter: ["class"] });
  document.addEventListener("keydown", (event) => {
    if (open && event.key === "Escape") document.querySelector(".navbar-sidebar__close")?.click();
  });
}
