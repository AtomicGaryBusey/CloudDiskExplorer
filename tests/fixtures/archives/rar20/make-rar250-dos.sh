#!/bin/sh
# rar250-dos.rar: RAR 2.50 for DOS's own archive (RAR 1.5 to 2.6 compression, version 20), made 2026-12-06 under
# DOSBox-X 2026.12.01 (Homebrew). RAR 2.50 is https://www.rarlab.com/rar/rar250.exe (sha256 3862e775...ad24d3), a
# self-extracting archive unpacked with unrar; its RAR.EXE is a 16-bit DOS program. The owner chose this work and
# the download (2026-12-06) and owns a RAR licence. Checked with RARLAB's unrar 7.23: both members test OK.
#   in/NOTES.TXT  3480 bytes, sha256 f6f556ca345606e74b13d29dfd1f54f248a63e2507997a32a5ffa27f5a700fd1
#   in/TONE.WAV   4000 bytes, sha256 6fd70667d29666b803ea37c0b1c211c03af928ac55d59100edebdde6e99984eb
set -eu
W=${1:?a work folder holding RAR.EXE}
mkdir -p "$W/in"
python3 -c "
import math
open('$W/in/NOTES.TXT','w').write('RAR 2.0 fixture: made by RAR 2.50 for DOS under DOSBox-X.\n' * 60)
open('$W/in/TONE.WAV','wb').write(bytes((128+int(90*math.sin(i/5)))&255 for i in range(4000)))
"
SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy dosbox-x -silent -nogui -nomenu -c "MOUNT C $W" -c "C:" \
    -c "RAR A -M5 -MM RAR20.RAR IN\\*.*" -c "EXIT"
