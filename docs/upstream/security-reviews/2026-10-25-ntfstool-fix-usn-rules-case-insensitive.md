# Security review: ntfstool, `fix/usn-rules-case-insensitive` (for issue #37)

| | |
|---|---|
| Date | 2026-10-25 |
| Target | [thewhiteninja/ntfstool](https://github.com/thewhiteninja/ntfstool), fixing [#37](https://github.com/thewhiteninja/ntfstool/issues/37) |
| Branch | `fix/usn-rules-case-insensitive` (staged locally, not pushed) |
| Commit reviewed | `7af7e03` "Match usn.analyze filename rules ignoring case", on `master` `998964d`; README wording amended after the review |
| Changed files | `Sources/Utils/usn_rules.cpp` (the `filename` rule's `RE2` constructor), `README.md` (the rules section) |
| Method | `/security-review` (Claude Code), its vulnerability pass run by a sub-agent reading the diff and the call paths (CodeGraph index of the clone); findings below confidence 8 of 10 dropped |
| Threat model | Rule files are the user's; the names matched come from the examined, untrusted disk |
| Result | **No vulnerabilities found**; the README's wording narrowed after the review |

## The change

`filename` rules are compiled with `RE2::Options` and `set_case_sensitive(false)`; `(?-i)` turns case back on. RE2's
behaviour was checked by the author with Homebrew's RE2 on the 15 default patterns, both ways (the default
mimikatz, procdump, lsass and ccleaner rules miss the upper-case names Windows writes, and match them once case is
ignored). ntfstool itself was not built here (Windows only); its CI builds pull requests.

## Examined

- The `USNRule` constructor, `USNRule::match` (`RE2::FullMatch`), `USNRules` (exceptions per rule and per file);
  `command_usn.analyze.cpp` (names from `FileName`, `FileNameLength / 2`, converted to UTF-8 by
  `WideCharToMultiByte`); `Rules/default.json` (no negated character class).

## Candidates rejected

1. **Unicode case folding matching more than NTFS treats as equal** (the Kelvin sign for `k`, the long s for `s`):
   an extra alert only, nothing hidden. 2 of 10.
2. **A rule now matching less** (a negated class excludes both cases under `(?i)`): no default rule has one;
   `(?-i)` restores it, and the README says so. 2 of 10.
3. **A rule meant to be case-sensitive** (POSIX-namespace names differing in case): over-reporting, documented. 1 of 10.
4. **The stack `RE2::Options`'s lifetime:** RE2 copies it. 1 of 10.
5. **A larger automaton:** within RE2's memory limit, linear time, no crash; DoS excluded. 1 of 10.

## Changed after the review

- The README said rules ignore case "as NTFS does"; NTFS compares through its `$UpCase` table, RE2 through Unicode
  simple folding (they agree for ASCII and nearly all names). Reworded to say Unicode case folding.

## Noted (pre-existing)

- A non-string `filename` throws `json::type_error`, which stops the remaining rules from loading; a non-const
  reference bound to a temporary (`std::string& r = reason.get<std::string>()`) relies on an MSVC extension.
- The commit carries the Claude co-author lines (ntfstool has no CLA); the owner decides before it is pushed.
