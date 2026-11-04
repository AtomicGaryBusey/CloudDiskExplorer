#!/bin/bash
# Build tests/fixtures/mp4meta-*: one-second 64x48 test-pattern videos (FFmpeg's testsrc, nothing personal) carrying
# a camera's metadata in each of the three layouts cdexp/mp4meta.py reads, written by FFmpeg (7.x, the
# homebrew ffmpeg-full build used on 2026-11-04):
#   mp4meta-loci.mp4   the MP4 muxer: the location in a 3GPP loci box, creation time in mvhd
#   mp4meta-udta.mov   the QuickTime muxer: ©xyz, ©mak, ©mod and ©swr in the user data, as Android cameras write them
#   mp4meta-apple.mov  the QuickTime muxer with use_metadata_tags: Apple's keys and ilst (com.apple.quicktime.*)
# ffprobe's reading of each is the reference: tests/test_exif.py checks cdexp's against the values given here.
set -euo pipefail
cd "$(dirname "$0")"
src=(-v error -y -f lavfi -i testsrc=duration=1:size=64x48:rate=2 -c:v mpeg4 -q:v 31 -metadata creation_time=2024-03-01T12:00:00Z)
ffmpeg "${src[@]}" -metadata location="+48.8577+002.2950+035.000/" mp4meta-loci.mp4
ffmpeg "${src[@]}" -metadata location="+48.8577+002.2950+035.000/" -metadata make=TestMake \
    -metadata model="TestModel 1" mp4meta-udta.mov
ffmpeg "${src[@]}" -movflags use_metadata_tags -metadata com.apple.quicktime.location.ISO6709="-33.8568+151.2153+005.000/" \
    -metadata com.apple.quicktime.make=Apple -metadata com.apple.quicktime.model="iPhone 15" \
    -metadata com.apple.quicktime.software=17.4 -metadata com.apple.quicktime.creationdate=2024-03-01T23:00:00+1100 \
    mp4meta-apple.mov
for f in mp4meta-*.mp4 mp4meta-*.mov; do ffprobe -v error -show_entries format_tags:stream=width,height:format=duration -of compact "$f"; done
