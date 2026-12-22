#!/bin/bash
# Installs a macOS package on THIS computer as an administrator, over an older version of itself, checks the result and
# removes it again by the steps docs/strategy/packaged-builds.md gives. For a clean, throwaway Mac
# (.github/workflows/packages.yml); it refuses one that already has the package.
#
#     tools/package_install_check.sh FILE.pkg
set -euo pipefail

package=$1
id=com.clouddiskexplorer.cdexp
home=/opt/clouddiskexplorer
fail() { echo "FAIL: $*" >&2; exit 1; }

[[ -e $home ]] && fail "$home is here already: not a clean Mac"
pkgutil --pkg-info "$id" >/dev/null 2>&1 && fail "$id is installed already"
sw_vers
folders() { stat -f '%Su:%Sg %Sp %N' / /opt /etc /etc/paths.d /usr/local /usr/local/bin 2>/dev/null || true; }
work=$(mktemp -d)
[[ -d /opt ]] || echo "(no /opt before the install)"
folders > "$work/before"

echo "== an older version, with a file the new one does not have"
mkdir -p "$work/old$home/bin" "$work/old/private/etc/paths.d"
echo old > "$work/old$home/only-in-the-old-version"
printf '#!/bin/sh\necho old\n' > "$work/old$home/bin/cdexp"
chmod 755 "$work/old$home/bin/cdexp"
echo "$home/bin" > "$work/old/private/etc/paths.d/clouddiskexplorer"
pkgbuild --quiet --root "$work/old" --identifier "$id" --version 0.0.1 "$work/old.pkg"
sudo installer -pkg "$work/old.pkg" -target / >/dev/null
[[ $("$home/bin/cdexp") == old ]] || fail "the older version is not there"

echo "== the package, over it"
sudo installer -pkg "$package" -target /
pkgutil --pkg-info "$id"
[[ -e $home/only-in-the-old-version ]] && fail "a file of the older version was left behind"

echo "== a new terminal finds and runs it"
found=$(env -i HOME="$HOME" USER="$USER" TERM=xterm /bin/zsh -lc 'command -v cdexp')
[[ $found == "$home/bin/cdexp" ]] || fail "a new terminal finds cdexp at '$found'"
cd /
"$found" --version
"$found" doctor

echo "== its files are root's, whole, and no one else can change them"
[[ -z $(sudo find "$home" /etc/paths.d/clouddiskexplorer \( ! -user root -o -perm -002 \) ! -type l -print | head -5) ]] || fail "a file is not root's, or open to all"
[[ -z $(find "$home" /etc/paths.d -name '._*' -print | head -5) ]] || fail "attribute files were left beside the real ones"
[[ $(cat /etc/paths.d/clouddiskexplorer) == "$home/bin" ]] || fail "the PATH line is not whole"
folders > "$work/after"
if [[ -s $work/before ]]; then
    grep -v ' /opt$' "$work/before" > "$work/b" || true
    grep -v ' /opt$' "$work/after" > "$work/a" || true
    diff "$work/b" "$work/a" || fail "the install changed a system folder's owner or mode"
fi
grep ' /opt$' "$work/before" > "$work/b" && { grep ' /opt$' "$work/after" | diff "$work/b" - || fail "the install changed /opt"; }

echo "== removed by the documented steps"
sudo rm -r "$home" /etc/paths.d/clouddiskexplorer
sudo pkgutil --forget "$id"
found=$(env -i HOME="$HOME" USER="$USER" TERM=xterm /bin/zsh -lc 'command -v cdexp' || true)
[[ -z $found ]] || fail "cdexp is still found at $found"
rm -r "$work"
echo "PASS"
