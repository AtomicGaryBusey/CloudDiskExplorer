# Cloud Disk Explorer GUI frontend

The browser UI for `cdexp gui`: React + TypeScript, built with Vite, using
[Fluent UI React v9](https://react.fluentui.dev/) and
[Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) (both MIT).

The production build is written to `../cdexp/gui/static/` and **committed**, so people who
`pip install` Cloud Disk Explorer don't need Node. Rebuild and commit it whenever you change anything here.

## Build

Needs Node 20.19 or later, or 22.12 or later (Vite 8's own requirement, its `engines`). The committed build is made
with Node 26 on the Mac; no other Node version is checked.

```sh
cd frontend
npm ci            # or: npm install
npm run build     # type-checks, then writes ../cdexp/gui/static/
```

## Develop

Run the backend on a fixed port, then the Vite dev server, which proxies `/api` to it:

```sh
cdexp gui --no-browser --port 8799        # prints http://127.0.0.1:8799/#token=...
cd frontend && npm run dev                # http://localhost:5173
```

Open `http://localhost:5173/#token=TOKEN`, using the token printed by `cdexp gui`. To use
another backend port, set `CDEXP_GUI_URL=http://127.0.0.1:PORT` before `npm run dev`.

## How it talks to the server

- Every API call sends the per-process token in the `X-Cdexp-Token` header. The page reads it
  from the URL fragment once, keeps it in `sessionStorage`, and removes it from the address bar.
- Downloads ask for a single-use ticket (`POST .../download-ticket`) and put only that in the
  link. The token is never placed in a URL.
- Unlock sends the key once, in a `POST .../unlock` body (key files base64-encoded after being read
  in the browser), and clears it from component state afterwards. Locked volumes (`encryption`
  set and `locked` true) get a lock icon and **Unlock…** instead of Open and Build index.
- Entries are addressed by path **and** ref (MFT segment or inode), because a deleted entry and
  its live replacement can share a path.

## Layout

| File | What it is |
|---|---|
| `src/App.tsx` | Shell: title bar, activity bar, explorer, tabs, Properties and Activities panes, theme |
| `src/ExplorerTree.tsx` | Disks, then volumes, then folders (lazy-loaded) |
| `src/FolderView.tsx` | One tab: command bar, breadcrumb, search, "Build index" state |
| `src/FileGrid.tsx` | Virtualized, sortable, multi-select data grid |
| `src/PropertiesPane.tsx` | All index fields, $FILE_NAME times, alternate data streams |
| `src/ActivitiesPane.tsx` | Index and export jobs with progress |
| `src/Dialogs.tsx` | Add disk, Export, Unlock (encrypted volumes) |
| `src/api.ts` | Typed API client |

The look follows the general layout of desktop storage-browser tools. No third-party product
assets, icons or branding are used.
