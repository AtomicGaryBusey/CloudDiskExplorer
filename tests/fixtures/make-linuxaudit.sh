#!/usr/bin/env bash
# linuxaudit.img.xz: an ext4 volume with a made-up audit log and two old files of it (tests/test_linuxaudit.py). Needs e2fsprogs 1.43+.
set -euo pipefail
out=$(cd "$(dirname "$0")" && pwd)/linuxaudit.img.xz
work=$(mktemp -d); trap 'rm -r "$work"' EXIT
log=$work/root/var/log/audit; mkdir -p "$log"
R=$'\x1d'
cat > "$log/audit.log.2" <<END
type=DAEMON_START msg=audit(1790000000.100:4821): op=start ver=4.0.2 format=enriched kernel=6.8.0 auid=4294967295 pid=400 uid=0 ses=4294967295 res=success${R}AUID="unset" UID="root"
type=SYSTEM_BOOT msg=audit(1790000001.000:5): pid=410 uid=0 auid=4294967295 ses=4294967295 msg=' comm="systemd-update-utmp" exe="/usr/lib/systemd/systemd-update-utmp" hostname=? addr=? terminal=? res=success'${R}UID="root" AUID="unset"
type=USER_LOGIN msg=audit(1790000060.250:6): pid=700 uid=0 auid=1000 ses=1 msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=192.0.2.7 addr=192.0.2.7 terminal=ssh res=success'${R}UID="root" AUID="kim" ID="kim"
END
gzip -n "$log/audit.log.2"
cat > "$log/audit.log.1" <<END
type=USER_CMD msg=audit(1790000090.000:7): pid=720 uid=1000 auid=1000 ses=1 msg='cwd="/home/kim" cmd=636174202F6574632F736861646F77 exe="/usr/bin/sudo" terminal=pts/0 res=success'${R}UID="kim" AUID="kim"
type=SYSCALL msg=audit(1790000090.500:8): arch=c00000b7 syscall=221 success=yes exit=0 a0=ffff a1=0 a2=0 a3=0 items=2 ppid=720 pid=721 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="cat" exe="/usr/bin/cat" key="commands"${R}ARCH=aarch64 SYSCALL=execve AUID="kim" UID="root"
END
cat > "$log/audit.log" <<END
type=EXECVE msg=audit(1790000090.500:8): argc=2 a0="cat" a1="/etc/shadow"
type=CWD msg=audit(1790000090.500:8): cwd="/home/kim"
type=PATH msg=audit(1790000090.500:8): item=0 name="/usr/bin/cat" inode=100 nametype=NORMAL
type=PROCTITLE msg=audit(1790000090.500:8): proctitle=636174002F6574632F736861646F77
type=TTY msg=audit(1790000095.000:9): tty pid=710 uid=0 auid=1000 ses=1 major=136 minor=0 comm="bash" data=6E6F742D612D7265616C2D6F6E650D
type=AVC msg=audit(1790000120.000:13): apparmor="DENIED" operation="open" class="file" profile="example" name="/etc/shadow" pid=800 comm="example" requested_mask="r" denied_mask="r" fsuid=33 ouid=0
type=CWD msg=audit(1790000121.000:14): cwd="/"
END
find "$work/root" -exec touch -h -d @1790000200 {} +
truncate -s 1M "$work/a.img"
E2FSPROGS_FAKE_TIME=1790000200 mke2fs -q -t ext4 -O ^has_journal -b 1024 -N 32 -U 00000000-0000-4000-8000-000000000001 -E root_owner=0:0,hash_seed=00000000-0000-4000-8000-000000000002 -d "$work/root" "$work/a.img"
xz -9e -c "$work/a.img" > "$out"
