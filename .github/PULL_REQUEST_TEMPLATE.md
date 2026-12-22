<!-- This pull request is public: no evidence, case names, SAS URLs, tokens or keys, in the text or the files.
     A fix for a security vulnerability that is not public yet: report it privately first, see SECURITY.md. -->

## What changes, and why

<!-- What an examiner sees differently. Link the issue, if there is one: Fixes #123 -->

## How you know it is right

<!-- The tests you added. For a parser: the specification you followed, and another tool or known data you compared
     with. -->

- System and Python version the tests ran on:

## Checklist

<!-- Delete the lines that do not apply. -->

- [ ] `pytest` passes, and a bug fix has a test that fails without it
- [ ] New parsing code has tests with malformed input, and its reads and loops are bounded
- [ ] What could not be read, or was left out, is said in the output
- [ ] Nothing writes to the evidence, and no secret can reach output, logs or errors
- [ ] Test data is synthetic, or public with its source and license named
- [ ] The documentation is updated (not CHANGELOG.md: it is written from the commit messages)
- [ ] A change in `frontend/` includes the rebuilt `cdexp/gui/static/`, and works without a mouse and at 200% zoom
- [ ] A new dependency, or work whose code or format description this follows, is in the README's credits

I have read [CONTRIBUTING.md](https://github.com/AtomicGaryBusey/CloudDiskExplorer/blob/main/CONTRIBUTING.md), and I
agree that my contribution is licensed under AGPL-3.0-or-later.
