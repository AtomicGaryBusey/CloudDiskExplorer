# The documentation site: plan

The owner's specification is [docs-site-spec.md](docs-site-spec.md) (drafted with ChatGPT, given 2026-12-05). This
page is its phase 0: what the repository already has, where the specification meets it, the owner's decisions, and
the smallest build that meets the objectives. It changes as the work does.

## The owner's decisions (2026-12-05, by pop-up)

| Question | Decision |
|---|---|
| Who the site is for | **Built locally only, for now.** No Azure, nothing published, nothing billable. Hosting is decided after the owner has seen it |
| What goes on it | **User-facing pages only.** Internal records stay in the repository |
| How the build runs | **In the local test runs, plus a hand-started GitHub workflow**, as `ci.yml` is now. No per-push runs |
| Python API and REST references | **Left out.** cdexp offers no Python library interface, and its GUI's API has no OpenAPI description to generate from |

## The owner's decisions (2026-12-30)

The sites are docs.clouddiskexplorer.app (the GUI, the command line and the MCP server, for users) and api.clouddiskexplorer.app (the GUI's
API). A session of its own runs them, from a repository of their own ([TEAM.md](../../TEAM.md)). Where these differ from the table above,
these hold:

| Question | Decision |
|---|---|
| Where the text lives | In the product repositories, as now. Pages that belong to neither product, such as landing pages, are in the sites' repository, which builds and publishes all of it from pinned commits |
| Pushing | Finished work goes to `main` of the sites' repository, each commit checked first for personal details, credentials and internal material. Unfinished work stays on the laptop where it is made |
| The GUI's API | Described as it is, and free to change between versions: no promise of stability |
| Hosting | Azure Static Web Apps, Free tier, with Bicep, one app for each site. Prepared only: the resources, DNS, tokens, going live, and making the sites' repository public each need the owner's separate yes |

## What the repository has

- The repository is on GitHub, private when this was planned and public since 2026-12-21 (and mirrored to the
  owner's Forgejo). Work goes straight to `main`; there
  are no pull requests. GitHub Actions has one workflow, `ci.yml`, started by hand.
- About 30,000 lines of Markdown in `docs/`, `README.md` and `CHANGELOG.md`. The user-facing part:
  - the README (what cdexp is, installing, credits);
  - `docs/user-guide/cli.md` (6,952 lines: every command), `gui.md`, `live-response.md`;
  - `docs/reference/gui-api.md`, the GUI's local JSON API, written by hand;
  - `docs/platforms.md` (each platform difference and how it is handled), `docs/architecture.md`;
  - `docs/azure/` (access and snapshots, disk encryption), `docs/forensics/evidence-handling.md` and the artifact
    guides in `docs/forensics/` that an examiner reads;
  - `CHANGELOG.md`.
- The rest is internal and stays off the site: the research log, `docs/findings/`, `docs/upstream/` (report drafts),
  `docs/design/` and `docs/strategy/`, the test, release and stable-build procedures, the coverage reviews and
  audits in `docs/forensics/`, and `docs/benchmarks.md` (one day's measurements, kept as a record).
- The CLI is one argparse parser in `cdexp/cli.py`. `tests/test_docs_audit.py` already checks the user guide
  against it. The GUI's front end already uses Node (Vite) in `frontend/`, so the build tools are on every
  development machine.

## Where the specification meets the repository

| Specification | Here | Resolution |
|---|---|---|
| Edit-this-page and GitHub links | the repository was private; public since 2026-12-21 | links to files not on the site open on GitHub; edit links left off until the hosting decision |
| Pull-request validation, preview environments | no pull requests; CI by hand | the docs build joins `tools/ci.py` and the lanes; a hand-started `docs.yml` workflow |
| Python API reference (Sphinx, Griffe, pdoc) | no supported library interface | none (the owner's decision); documenting internal modules would read as a promise |
| REST reference (Scalar, OpenAPI) | the GUI's API is local, token-bound, and described by hand | the hand-written reference stays; no OpenAPI is made up |
| Diátaxis restructuring | the guides are reference-shaped and long; moving them would fork the text | the site is **built from the files where they are**: no page is copied by hand or moved |
| Generated CLI reference | the user guide is the authority, far richer than `--help` | each command's syntax is generated from the parser beside the guide's section, and a check fails when a command has no section |
| Capability matrices | the supported formats are in the code's own tables | generated from those tables where one exists; nothing claimed that the code does not do |
| Azure Static Web Apps, Bicep, domain, deployment | not decided | phase 3, after the owner's hosting decision; nothing provisioned until then |
| Release integration, signed manifest | releases are signed tags (`tools/release.py`) | phase 4: a docs archive per named stable build, its SHA-256 in that build's record |

## The build

- `website/`: Docusaurus 3 (3.10.2 is current; it needs Node 20.19 or later), its own `package.json` and committed
  lockfile, installed with `npm ci`. The pages are read as plain Markdown, not MDX (`format: md`), so nothing in
  them is run as code.
- `tools/docs_site.py` stages the pages into `website/build-input/` (not committed): the files listed in one
  table, the long ones cut (the CLI guide into a page per command at its `###` headings, the GUI guide into a page per
  section, the API reference into a page per endpoint, the release notes by release and day), links between them rewritten, and
  the generated pages added. The sources stay the one copy; the stage is thrown away and made again each build.
- Search: a local index built with the site (a maintained plugin, or Pagefind), no outside service. Whether it
  works from a folder opened with no server is tested, not assumed.
- `llms.txt` and `llms-full.txt` written from the same stage.
- No analytics, no outside fonts or scripts.

## Building it

```
python tools/docs_site.py                  # stage the pages into website/build-input/ (--out DIR: another folder)
cd website && npm ci && npm run build      # build website/build/
npx docusaurus serve                       # look at it on http://localhost:3000
```

`tools/ci.py run` does the same as its `docs` step (with npm run through node, so it works on Windows), and the
hand-started `docs` workflow (`.github/workflows/docs.yml`, actions pinned to commits) builds it on GitHub and
keeps the result as an artifact for 14 days. Neither deploys anything.

**Packages.** Installed only from the committed lockfile (`npm ci`). No package's install script runs: the two
that have one, `core-js` (a funding message) and `fsevents` (macOS file watching for the dev server), are denied in
`package.json`'s `allowScripts`, so npm 11 says nothing is unreviewed. On Windows `node_modules` is about 950 MB,
its longest path 184 characters (Windows ARM64, 2026-12-05). The stage is written with LF line ends on every
platform, so the site is the same bytes whatever git's line-ending setting: at 63a9524b, `llms.txt` and
`llms-full.txt` built on Windows ARM64 from a CRLF checkout and on macOS have the same SHA-256.

**Offline.** Each page is a folder with an `index.html` (`trailingSlash: true`), so the built folder works from any
static file server. Checked 2026-12-05: `website/build` packed (10 MB), unpacked elsewhere and served with
`python -m http.server`; pages, search and the Mermaid diagrams worked, and a browser reading six pages and
searching made **no request outside the site** (no fonts, scripts or analytics from elsewhere). Opening the files
directly (`file://`) is not supported: the pages are an application that needs a server, if only a local one.

`tests/test_docs_site.py` checks the staging without Node: every command has a page, only the listed pages are
staged, and no link leads into the repository.

## Phases

1. **Local site.** Done 2026-12-05: Docusaurus 3.10.2, the staging script, 141 pages (115 commands), local search,
   light and dark themes, Mermaid; no broken links or anchors; looked at on desktop and phone sizes. The search
   plugin also honours the pages' no-index marker (kept so a copy found elsewhere is not indexed), so it is told
   to index them anyway (`forceIgnoreNoIndex`).
2. **Generated pages and checks.** Done 2026-12-05: the command-syntax page from the parser (`cli/syntax`, marked
   generated), `llms.txt` / `llms-full.txt` from the same stage, the `docs` step in `tools/ci.py`, the `docs`
   workflow, and the offline check (above). The capability table: generated where the code keeps one structured
   table, the optional readers (`reference/optional-readers`, from `cdexp/optional.py`). The file systems, archive
   and image formats are not generated: the code has no single table of them (detection is a chain of checks in
   `cdexp/disk.py` and the readers' modules), and a table parsed out of that code, or kept by hand and called
   generated, would be the fabrication the specification warns against. The user guide's own lists stay the account
   of them. And offline, checked the way a page sees it: in a browser
   that aborts every request not to the local server (python -m http.server over the built folder), the pages,
   navigation, search (three terms, nine results each, as with access open) and the Mermaid diagrams all worked,
   no outside request was attempted, and the server logged no 404. The Mac's Wi-Fi was not switched off; that
   would test the same thing from outside the browser. **Phase 2 is done.**
3. **Hosting.** Only once the owner decides: Bicep for a Static Web App on the Free tier, the domain, headers,
   the deployment workflow and its token.
4. **Releases.** A versioned copy of the docs per named stable build, bound to its commit, and its archive's
   SHA-256 in `docs/stable-builds.md`'s record.

Nothing in phases 3 and 4 is started without the owner's word.
