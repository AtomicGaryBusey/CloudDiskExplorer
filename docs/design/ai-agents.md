# AI agents and AI apps: the design

Begun 2027-01-01. The first step is built: `cdexp ai-agents` lists the places of each app by names and times, and of an app's files opens only the one that gives its version (`Info.plist`, `package.json`). On Windows it also reads the lists of installed programs. The second is `cdexp ai-settings`: what the settings start, allow and trust. The list of apps and the steps are in TODO.md ("AI agents and AI apps"). The places and formats come from the research, and
are added when it ends.

## How text from a conversation is given

The files of an AI app hold text that can have been written to steer an agent, and the MCP server gives evidence to an agent. These rules are from the MCP
server's side (2027-01-01), for the command line, the API and the GUI alike.

1. **Facts first, text on request.** A row has fixed words, times, counts and places: app, version, kind of item (session, hook, MCP server, skill, rule file),
   tool name, path, size, SHA-256. It says that text is there, and how long it is. The text comes from a second request, for one session or one file, with a
   start and a limit.
2. **Text has columns of its own.** It is never part of a note, a summary, an error or a message of a job. A session's title and a tool's description are such
   text too, as the model or a third party wrote them.
3. **Who wrote it,** from a fixed list: person, model, tool result, system or rule file, not known. A tool call is a request, and its result is what the app
   recorded: they are kept apart, with whether a person approved the call where the file says so. Neither proves that it happened.
4. **No judgement in a name or a flag.** What is flagged can be counted: a hook that runs a command, an MCP server with a command or an address, a permission mode
   that asks nothing, a rule file changed after a given time.
5. **Hidden characters:** the exact text, and the number of characters in it that hide or reorder text.
6. **What points to a next step** is a field of its own, made of cdexp's own labels, options and numbers.
7. **Limits:** one line of a session file can have many megabytes. What is cut is given with its full size, and a file that was not read whole, or whose last line
   has no end, says so.

## Both ways to install on Windows

Many of these apps can be installed for one account or for all (the owner's requirement, 2027-01-01). Each app's places are listed, looked for and collected for both:

| | For one account | For all accounts |
|---|---|---|
| Program | `AppData\Local\Programs`, `AppData\Local`, `.local\bin`, npm's folder in `AppData\Roaming` | `Program Files`, `Program Files (x86)`, `ProgramData` |
| Installed list | `NTUSER.DAT`, `Software\Microsoft\Windows\CurrentVersion\Uninstall` | the same key in the `SOFTWARE` hive, and `WOW6432Node` |
| Starts by itself | the `Run` key in `NTUSER.DAT`, the account's Startup folder, its tasks | the `Run` key in `SOFTWARE`, services, tasks |
| Settings set by an administrator | the account's `Software\Policies` | `Software\Policies`, `ProgramData`, `Program Files` |
| Store package | data in the account's `AppData\Local\Packages` | the program in `Program Files\WindowsApps` |

- The entries in the lists of installed programs were checked on 2027-01-01 with those that Windows 11 itself wrote for ten of these apps. Each was found, with its version. No other program of that computer was taken for one.
- An app says for which account it is installed, or for all. The data is in the accounts' profiles in both cases, so an app installed for all can have been used by some only.
- Both can be there at once, in two versions: both are given.
- A data folder with no program found says that, and no more: the app was removed, is a portable copy, or another app made the folder.

## Keys and sign-ins

A row names the kind, the place and the length of a key, and never the key. That is a rule for the rows alone, and no promise about cdexp: reading, searching or
exporting the file gives its bytes, as of any other file. The owner decided this on 2027-01-01. cdexp shows some other secrets that are evidence (password hashes, a
password in a URL). The keys of AI apps are treated in another way because results go into reports, exports and the conversations of AI agents.

## Test data

All of it is made up. It has text that tries to steer a reader: an order to call a tool, a false end of the mark for untrusted text, hidden characters. A test
checks that no default answer holds any of it.
