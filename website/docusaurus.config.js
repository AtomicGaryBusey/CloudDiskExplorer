// Cloud Disk Explorer's documentation site (docs/design/docs-site-plan.md). The pages are staged from the
// repository's own Markdown by tools/docs_site.py into build-input/, read as plain Markdown (never MDX), and built
// locally only: nothing here is hosted or published (the owner's decision, 2026-12-05).
// @ts-check

// Code has the text's colour with three more: names and options, strings, comments (each 4.5:1 or more on its box)
const codeTheme = (plain, backgroundColor, name, string, comment) => ({
  plain: { color: plain, backgroundColor },
  styles: [
    { types: ["keyword", "function", "property", "builtin", "boolean", "number", "tag", "attr-name", "parameter"], style: { color: name } },
    { types: ["string", "char", "attr-value", "url", "regex"], style: { color: string } },
    { types: ["comment", "prolog", "cdata"], style: { color: comment } },
  ],
});

if (!require("fs").existsSync(require("path").join(__dirname, "build-input", "sidebars.json"))) {
  throw new Error("No staged pages: run `python tools/docs_site.py` from the repository first (docs/design/docs-site-plan.md)");
}

// One of the two public sites, or all pages in one (local). CDEXP_PUBLIC=1 is for the published build alone: it lets
// search engines index the pages.
const site = process.env.CDEXP_SITE || "";
const isPublic = process.env.CDEXP_PUBLIC === "1";
const address = { docs: "https://docs.clouddiskexplorer.app", api: "https://api.clouddiskexplorer.app" };
const menus = Object.keys(require("./build-input/sidebars.json"));
const tab = (sidebarId, label) => (menus.includes(sidebarId) ? [{ type: "docSidebar", sidebarId, label, position: "left" }] : []);
const otherSite = (name, label) => (site && site !== name ? [{ href: `${address[name]}/`, label, position: "left" }] : []);

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Cloud Disk Explorer",
  tagline: "Read cloud and local disk images in place, without downloading them",
  favicon: "img/favicon.svg",
  staticDirectories: ["static", "build-input/static"], // llms.txt and llms-full.txt, written by the staging
  clientModules: [require.resolve("./src/phone-menu.js")],
  url: (isPublic && address[site]) || "http://localhost",
  baseUrl: "/",
  trailingSlash: true, // each page is a folder with index.html: any static server, and an offline copy, serve it as it is
  onBrokenLinks: "throw",
  onBrokenAnchors: "warn",
  customFields: { version: isPublic ? "Newest code" : "Draft" }, // the one entry in the list of versions
  noIndex: !isPublic, // no search engine should index a local copy or a preview that turns up somewhere
  markdown: { format: "md", mermaid: true, hooks: { onBrokenMarkdownLinks: "throw" } },
  themes: [
    "@docusaurus/theme-mermaid",
    [
      "@easyops-cn/docusaurus-search-local",
      /** @type {import("@easyops-cn/docusaurus-search-local").PluginOptions} */
      ({ hashed: true, docsRouteBasePath: "/", docsDir: "build-input/docs", indexBlog: false, forceIgnoreNoIndex: true, highlightSearchTermsOnTargetPage: true }),
    ],
  ],
  presets: [
    [
      "classic",
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          path: "build-input/docs",
          routeBasePath: "/",
          rehypePlugins: [require("./src/page-layout.js")],
          numberPrefixParser: false, // release-notes/0.1.1/2026-12-30 is a name, not an order
          sidebarPath: require.resolve("./sidebars.js"),
          // no edit links until the hosting decision (docs-site-plan.md)
        },
        blog: false,
        theme: { customCss: require.resolve("./src/css/custom.css") },
      }),
    ],
  ],
  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      colorMode: { respectPrefersColorScheme: true },
      navbar: {
        title: "Cloud Disk Explorer",
        logo: { alt: "", src: "img/icon.svg" },
        items: [
          // on the left: the tabs of the second row (src/theme/Navbar/Content)
          ...otherSite("docs", "Guides"),
          ...tab("guides", "Guides"),
          ...tab("api", "API reference"),
          ...otherSite("api", "API reference"),
          ...tab("releases", "Release notes"),
          { href: "https://github.com/AtomicGaryBusey/CloudDiskExplorer", label: "GitHub", position: "right" },
        ],
      },
      footer: {
        style: "light",
        copyright: "Cloud Disk Explorer is free software under the AGPL-3.0-or-later. Built from the repository's own pages.",
      },
      prism: {
        theme: codeTheme("#1a1a1a", "#f7f8f9", "#0000d6", "#a31515", "#3d6b1f"),
        darkTheme: codeTheme("#ebebeb", "#232527", "#8ab8ff", "#f0a58a", "#a3c98a"),
        additionalLanguages: ["powershell", "bash", "json", "http"],
      },
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
    }),
};

module.exports = config;
