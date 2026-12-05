// Cloud Disk Explorer's documentation site (docs/design/docs-site-plan.md). The pages are staged from the
// repository's own Markdown by tools/docs_site.py into build-input/, read as plain Markdown (never MDX), and built
// locally only: nothing here is hosted or published (the owner's decision, 2026-12-05).
// @ts-check

if (!require("fs").existsSync(require("path").join(__dirname, "build-input", "sidebars.json"))) {
  throw new Error("No staged pages: run `python tools/docs_site.py` from the repository first (docs/design/docs-site-plan.md)");
}

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Cloud Disk Explorer",
  tagline: "Read cloud and local disk images in place, without downloading them",
  favicon: "img/favicon.svg",
  staticDirectories: ["static", "build-input/static"], // llms.txt and llms-full.txt, written by the staging
  url: "http://localhost",
  baseUrl: "/",
  trailingSlash: true, // each page is a folder with index.html: any static server, and an offline copy, serve it as it is
  onBrokenLinks: "throw",
  onBrokenAnchors: "warn",
  noIndex: true, // not published: no search engine should index a copy that turns up somewhere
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
          sidebarPath: require.resolve("./sidebars.js"),
          // no edit links and no source links: the repository is private (docs-site-plan.md)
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
        logo: { alt: "", src: "img/favicon.svg" },
        items: [
          { to: "/cli", label: "Command line", position: "left" },
          { to: "/gui", label: "Graphical interface", position: "left" },
          { to: "/reference/platforms", label: "Platforms", position: "left" },
          { to: "/release-notes", label: "Release notes", position: "right" },
        ],
      },
      footer: {
        style: "dark",
        copyright: "Cloud Disk Explorer is free software under the AGPL-3.0-or-later. Built from the repository's own pages.",
      },
      prism: { additionalLanguages: ["powershell", "bash", "json"] },
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
    }),
};

module.exports = config;
