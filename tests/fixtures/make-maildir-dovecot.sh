#!/usr/bin/env bash
# maildir-dovecot.img.xz (packed with xz -9e afterwards) and maildir-dovecot.json: a Maildir that Dovecot itself wrote, on ext4, and what doveadm says of each
# message in it. As root on Ubuntu 24.04 with dovecot-core and dovecot-imapd (2.3.21); the service is not used:
#   sudo ./make-maildir-dovecot.sh OUTPUT-FOLDER
# People, addresses and text are made up. The host is called mail.example.org, in a namespace of its own (Dovecot puts the
# host's name in each file's name).
set -euo pipefail
if [ -z "${NAMED:-}" ]; then NAMED=1 exec unshare --uts --mount "$0" "$(realpath "$1")"; fi
hostname mail.example.org
out=$1; work=$(mktemp -d); chmod 755 "$work"; mnt=$work/mnt; mkdir "$mnt"
trap 'umount "$mnt" 2>/dev/null || true; rm -r "$work"' EXIT
uid=5000
truncate -s 4M "$work/i.img"
mkfs.ext4 -q -b 1024 -I 256 -O ^has_journal,^metadata_csum_seed -m 0 -L mailspool "$work/i.img"
mount -o loop "$work/i.img" "$mnt"; mkdir -p "$mnt/vmail/ada"; chown -R $uid:$uid "$mnt/vmail"
cat > "$work/dovecot.conf" <<C
mail_location = maildir:$mnt/vmail/ada/Maildir
mail_plugins = zlib
log_path = /dev/stderr
ssl = no
stats_writer_socket_path =
namespace inbox {
  inbox = yes
  separator = /
}
C
as() { setpriv --reuid=$uid --regid=$uid --clear-groups env -i PATH="$PATH" USER=ada HOME="$mnt/vmail/ada" "$@"; }
dm() { as doveadm -c "$work/dovecot.conf" "$@"; }
letter() {      # NUMBER SUBJECT LINES; from Ada where BY_ADA is set
  local from='Grace Example <grace@example.org>' to='Ada Example <ada@example.org>'
  if [ -n "${BY_ADA:-}" ]; then local swap=$from; from=$to; to=$swap; fi
  printf 'From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@example.org>\r\nDate: Mon, %02d Sep 2026 09:%02d:00 +0200\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' "$from" "$to" "$2" "$1" 7 "$1"
  for n in $(seq "$3"); do printf 'Line %d of letter %s: the made-up minutes of a made-up meeting.\r\n' "$n" "$1"; done
}
for box in Sent Work Work/2024 Packed-gzip Packed-zstd; do dm mailbox create "$box"; done
save() {        # NUMBER SUBJECT LINES FOLDER RECEIVED [SETTING]: as a mail program does, by IMAP's APPEND
  letter "$1" "$2" "$3" > "$work/m"
  { printf 'a APPEND "%s" "%s +0000" {%d+}\r\n' "$4" "$(date -ud "$5" '+%d-%b-%Y %H:%M:%S')" "$(stat -c %s "$work/m")"
    cat "$work/m"; printf '\r\nb LOGOUT\r\n'; } | as /usr/lib/dovecot/imap -c "$work/dovecot.conf" ${6:+-o "$6"} > "$work/said"
  grep -q '^a OK' "$work/said" || { cat "$work/said" >&2; exit 1; }
}
save 1 'Read' 3                  INBOX '2026-09-07 08:00:01'
save 2 'Answered' 4              INBOX '2026-09-07 08:00:02'
save 3 'Marked deleted' 5        INBOX '2026-09-07 08:00:03'
save 4 'Flagged, with a keyword' 6 INBOX '2026-09-07 08:00:04'
save 5 'Saved, not opened' 2    INBOX '2026-09-07 08:00:05'
BY_ADA=1 save 6 'Sent by Ada' 3           Sent  '2026-09-08 10:00:00'
save 7 'Plans of 2024' 30        Work/2024 '2026-09-09 11:00:00'
BY_ADA=1 save 8 'A draft' 2               Work/2024 '2026-09-09 11:00:01'
save 9 'Packed with gzip' 60     Packed-gzip '2026-09-10 12:00:00' plugin/zlib_save=gz
save 10 'Packed with zstd' 60    Packed-zstd '2026-09-10 12:00:01' plugin/zlib_save=zstd
BY_ADA=1 save 11 'Moved to Sent' 3        INBOX '2026-09-11 12:00:00'
# a mail program opens the inbox and Sent, which moves their messages from new to cur; the other folders nobody opens
for box in INBOX Sent; do printf 'a SELECT %s\r\nb LOGOUT\r\n' "$box" | as /usr/lib/dovecot/imap -c "$work/dovecot.conf" > /dev/null; done
flag() { dm flags add "$1" mailbox "$2" header Subject "$3"; }
flag '\Seen' INBOX Read
flag '\Seen \Answered' INBOX Answered
flag '\Seen \Deleted' INBOX 'Marked deleted'
flag '\Flagged $Forwarded Invoice' INBOX 'Flagged, with'
flag '\Seen' Sent 'Sent by Ada'
flag '\Seen \Draft' Work/2024 'A draft'
# (Work/2024 was never opened: its draft stays in new, with its flags in its name)
dm move Sent mailbox INBOX header Subject 'Moved to Sent'
# delivered as a mail server does it: into new, and nobody has opened the folder since (the list below is made of a copy)
for n in 12 13; do letter $n "Delivered $n" 3 > "$work/m"; as /usr/lib/dovecot/dovecot-lda -c "$work/dovecot.conf" -f grace@example.org < "$work/m"; done
# a file of another program's, with a # in its name
letter 14 'A name with a #' 3 > "$work/m"
odd="$mnt/vmail/ada/Maildir/cur/1789000014.M5P77.old#host.example.org,S=$(stat -c %s "$work/m"):2,S"
install -o $uid -g $uid -m 600 "$work/m" "$odd"; touch -d '2026-09-12 07:00:00Z' "$odd"
find "$mnt/vmail/ada/Maildir" -type f -path '*/???/*' -printf '%P\n' | sort > "$work/before"
sync; umount "$mnt"; cp "$work/i.img" "$out/maildir-dovecot.img"
# what doveadm says, of a second copy: it moves what is in new to cur, and may rename
cp "$work/i.img" "$work/copy.img"; mount -o loop "$work/copy.img" "$mnt"
dm -f json fetch 'mailbox uid guid flags size.physical date.received date.received.unixtime date.saved date.saved.unixtime hdr.subject' ALL > "$work/said.json"
find "$mnt/vmail/ada/Maildir" -type f -path '*/???/*' -printf '%P\n' | sort > "$work/after"
python3 - "$work" "$(dovecot --version)" > "$out/maildir-dovecot.json" <<'P'
import json, sys
work = sys.argv[1]
read = lambda name: open(f"{work}/{name}", encoding="utf-8").read()
json.dump({"dovecot": sys.argv[2], "messages": json.loads(read("said.json")), "files": read("before").splitlines(),
           "files after doveadm": read("after").splitlines()}, sys.stdout, indent=1, sort_keys=True)
print()
P
