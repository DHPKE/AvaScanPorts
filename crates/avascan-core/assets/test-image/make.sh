#!/bin/sh
# Makes the test images AvaScan sends: a loop of 50 H.264 frames per protocol,
# named after it, with a marker that shows whether the picture moves.
# Needs FFmpeg with libx264 and the DejaVu Sans font.
set -eu
cd "$(dirname "$0")"

make() {
  text="fontfile=${FONT:-/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf}:x=(w-tw)/2"
  card="drawbox=390:250:500:170:black:fill"
  title="drawtext=$text:y=278:fontsize=64:fontcolor=white:text='$2'"
  subtitle="drawtext=$text:y=362:fontsize=24:fontcolor=0xbbbbbb:text='AvaScan Test Image  1280x720  25p'"
  track="drawbox=390:410:500:10:0x333333:fill"
  ffmpeg -loglevel error -y \
    -f lavfi -i smptehdbars=s=1280x720:r=25:d=2 -f lavfi -i color=0x0a84ff:s=40x10:r=25:d=2 \
    -filter_complex "[0]$card,$title,$subtitle,$track[card];[card][1]overlay=x='390+460*n/50':y=410,format=yuv420p" \
    -frames:v 50 -c:v libx264 -profile:v baseline -level 3.1 -preset veryslow -crf 20 -g 50 -bf 0 \
    -x264-params repeat-headers=1:slices=1:scenecut=0:colorprim=bt709:transfer=bt709:colormatrix=bt709 \
    -bsf:v filter_units=remove_types=6 -f h264 "$1.h264"
}

make rtsp RTSP
make rtmp RTMP
make hls HLS
make srt SRT
make webrtc WebRTC
make mpeg-ts MPEG-TS
