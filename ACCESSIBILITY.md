# Accessibility

Cloud Disk Explorer should be usable by every examiner, including people who use a screen reader, a keyboard alone,
magnification or a contrast theme. This page says what we aim for, what we have checked, what does not work yet, and how
to tell us about a barrier.

- [What we aim for](#what-we-aim-for)
- [What has been checked](#what-has-been-checked)
- [Choosing the command line or the GUI](#choosing-the-command-line-or-the-gui)
- [Known limitations](#known-limitations)
- [Reporting a barrier](#reporting-a-barrier)
- [For contributors](#for-contributors)

## What we aim for

Our target for the GUI is [WCAG 2.2](https://www.w3.org/TR/WCAG22/) Level AA. **It does not conform today:** the
limitations below include failures of that level. The command line has no such standard; there we aim for plain text that
reads in order and never depends on colour.

## What has been checked

The GUI was first audited on 22 December 2026, in Chromium on macOS:

- axe-core 4.13.0 on 188 screens of the GUI, each in its light and dark theme;
- a walk through the main window with the keyboard alone;
- a window at half its size, as at 200% zoom, a window 320 pixels wide, wider text spacing, and a contrast theme
  (forced colours).

On 23 December 2026 the narrow layout (one pane at a time) was checked in Chromium at 320 and 640 pixels wide, in
both themes, with the keyboard and by looking at the screens. The file list's date, size and kind columns were made
wide enough to show their values whole under the wider text spacing of WCAG 1.4.12; a long name or path is still cut
short, with the whole of it in the Properties pane.

On 23 December 2026 the GUI was also looked at in Microsoft Edge on Windows 11, in a dark and a light contrast theme as
the browser imitates them. We fixed what did not show there: the icons of pressed buttons, the keyboard focus on what is
already open, the open disk or folder in the tree, how far a job is, the current row inside a selection, and the row
under the pointer. Warnings in the Properties pane were told by their colour alone, in every theme; they now have an
icon.

The audit was done by an AI coding agent with these tools. **Nobody has tested the GUI with a screen reader yet**, and no
person who relies on assistive technology has reviewed it. Firefox, Safari and Windows' own contrast themes have not been
checked for accessibility either. The documentation website has not been audited.

The audit found, and we fixed: deleted entries in a grey too faint to read, a file list that never told a screen reader
which row was current, a file list that vanished at 200% zoom, no sign of the selected row in a contrast theme, results
that could not be scrolled with the keyboard, and pane dividers that needed a mouse. The GUI's own tests now check most
of these on every full run.

## Choosing the command line or the GUI

Nearly everything the GUI does, the `cdexp` command does too, as plain text in a terminal, without colour. Many commands
also write CSV or JSON, which you can open in the program that suits you: see the
[command-line guide](docs/user-guide/cli.md). If the GUI is a barrier, this is the best way around it today.

In the GUI, the main window works with the keyboard, but for the limitations below: see
[its keys](docs/user-guide/gui.md#file-grid). It follows your system's light or dark setting.

## Known limitations

- **Screen readers:** not tested, as said above. Expect rough edges, and please report them.
- **Zoom and narrow windows:** under 1000 CSS pixels wide the GUI shows one pane at a time, with buttons to move
  between them, so that at 400% zoom of a 1280-pixel window only the file list and tables scroll sideways. In a short
  window the page scrolls down, and only a few rows of the file list show at a time.
- **Dragging:** widening a column by pointer needs a drag. The keyboard can do it instead.
- **The page's title** stays "Cloud Disk Explorer" whatever is open. This is on purpose: browsers keep titles in their
  history, and the names of disks and folders can be evidence.
- **Results** often have wide tables. Saving them as CSV is easier to read with some tools.

## Reporting a barrier

If something stops you or slows you down,
[open an accessibility report](https://github.com/AtomicGaryBusey/CloudDiskExplorer/issues/new?template=accessibility.yml).
What helps us most:

- what you were trying to do, and what happened;
- your operating system, browser or terminal, and assistive technology, with versions if you know them.

You do not have to say anything about yourself or a disability. The report is public, so leave out case names, evidence
and secrets.

We treat a barrier as a bug. One that stops a task comes before one with a way around it. We will say in the issue what
we found and any way around it, and ask you, if you are willing, whether the fix works for you. This is a small project,
so we do not promise a date.

## For contributors

If you change the GUI:

- Do the task without a mouse. Everything must be reachable, show where the focus is, and work with Enter, Space or the
  arrow keys.
- Give every control a name a screen reader can speak, and prefer Fluent UI's or HTML's own controls to a `div` with a
  click handler.
- Use the theme's text colours. "Disabled" colours are too faint for anything a person has to read.
- Never let colour alone carry a meaning. A deleted entry is also struck through and labelled.
- Run an accessibility checker, such as [axe DevTools](https://www.deque.com/axe/devtools/), on the screens you changed,
  and the GUI's own check: `python tests/gui/sweep.py --steps accessibility`.
- Look at it at 200% zoom, in the dark theme and in a contrast theme.
