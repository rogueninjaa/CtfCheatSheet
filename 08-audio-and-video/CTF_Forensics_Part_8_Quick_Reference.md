# CTF Part 8 — Audio/Video Quick Reference (Offline)

## Identify the file
```bash
file evidence.*
exiftool -a -u -g1 evidence.mp4
ffprobe -v error -show_format -show_streams evidence.mp4
ffprobe -v error -of json -show_format -show_streams evidence.mp4
strings -a evidence.wav | grep -iE 'ctf|flag|secret|key'
xxd -l 96 evidence.wav
binwalk evidence.wav
sha256sum evidence.wav
```

## Audio characteristics
```bash
soxi audio.wav                  # info
soxi -r audio.wav               # sample rate
soxi -c audio.wav               # channels
soxi -D audio.wav               # duration seconds
sox audio.wav -n stats          # sample stats
sox audio.wav -n stat -freq 2> frequencies.txt
```

## Spectrogram & filters
```bash
sox audio.wav -n spectrogram -o spectrogram.png
sox audio.wav -n spectrogram -o detailed.png -x 1300 -y 700 -z 95
ffmpeg -i audio.wav -lavfi showspectrumpic=s=1280x720:legend=1 -frames:v 1 spec.png
sox audio.wav clip.wav trim 10 5
sox audio.wav band.wav sinc 1000-1500
ffmpeg -i audio.wav -af 'highpass=f=400,lowpass=f=3500' filtered.wav
ffmpeg -i audio.wav -af 'silencedetect=noise=-35dB:d=0.25' -f null - 2> silence.txt
```

## Stereo, reversal, speed
```bash
sox stereo.wav left.wav remix 1
sox stereo.wav right.wav remix 2
ffmpeg -i stereo.wav -af 'pan=mono|c0=c0-c1' difference.wav
sox audio.wav reversed.wav reverse
sox audio.wav slower.wav speed 0.75     # pitch + time
sox audio.wav slow_tempo.wav tempo 0.75 # preserve pitch approximately
ffmpeg -i audio.wav -af areverse reversed.wav
```

## Morse timing
```text
Dot = 1 unit; Dash = 3; within-letter gap = 1; letter gap = 3; word gap = 7
SOS = ... --- ...
A .-   B -... C -.-. D -..  E .    F ..-. G --.  H ....
I ..   J .--- K -.-  L .-.. M --   N -.   O ---  P .--.
Q --.- R .-.  S ...  T -   U ..-  V ...- W .--  X -..-
Y -.-- Z --..
0 ----- 1 .---- 2 ..--- 3 ...-- 4 ....- 5 ..... 6 -....
7 --... 8 ---.. 9 ----.
```

## DTMF row/column frequencies

| Row/Col | 1209 | 1336 | 1477 | 1633 |
|---|---|---|---|---|
| 697 | 1 | 2 | 3 | A |
| 770 | 4 | 5 | 6 | B |
| 852 | 7 | 8 | 9 | C |
| 941 | * | 0 | # | D |

```bash
multimon-ng -t wav -a DTMF audio.wav
python3 decode_dtmf.py audio.wav           # bundled helper, NumPy required
```

## Other audio-carried data
```bash
minimodem --rx 1200 -f audio.wav
multimon-ng -h                         # see available detectors
# SSTV: open decoded audio in QSSTV; FSK/RTTY: check minimodem/fldigi
```

## Audio/video extraction
```bash
ffmpeg -i song.mp3 -c:a pcm_s16le decoded.wav
ffmpeg -i movie.mp4 -map 0:a:0 -vn -c:a pcm_s16le audio.wav
ffprobe -v error -show_entries stream=index,codec_type,codec_name -of table movie.mkv
ffmpeg -i movie.mkv -map 0:s:0 subtitles.srt  # if compatible
```

## Video frames — don't miss 1-frame clues
```bash
mkdir -p frames
ffmpeg -i clip.mp4 -fps_mode passthrough frames/%06d.png
# Fallback for old ffmpeg: -vsync 0
ffmpeg -i clip.mp4 -vf "select='eq(n,31)'" -frames:v 1 frame31.png
ffmpeg -i clip.mp4 -vf fps=1 sample/%06d.png  # may miss flash
ffmpeg -ss 2.5 -i clip.mp4 -frames:v 1 at_2_5.png
ffmpeg -i clip.mp4 -vf showinfo -f null - 2> frames.log
magick montage frames/*.png -thumbnail 190x107 -tile 6x -geometry +3+3 sheet.png
# Older ImageMagick: montage ... (without magick prefix)
```

## Appended archives / RIFF
```bash
LC_ALL=C grep -aob $'PK\x03\x04' suspicious.wav
unzip -l suspicious.wav
# If ZIP marker at byte 42000:
dd if=suspicious.wav of=payload.zip bs=1 skip=42000 status=none
unzip -t payload.zip
```

## Key interpretation warnings

- **Waveform** = amplitude over time; **spectrum** = strength per frequency; **spectrogram** = frequency/time image.
- WAV `data` is **not necessarily at byte 44**; parse RIFF chunks, not a guessed fixed offset.
- MP3/AAC are lossy: LSB stego may be destroyed by transcoding.
- Extract **every frame** if looking for single-frame flashes; `fps=1` can miss them.
- `ffprobe` tags may be at format or stream level; inspect both.
- Change spectrogram min/max Hz, FFT size, gain, frequency scale when results look empty.
- Explicit `-map` preserves access to hidden/secondary streams.
- Consult full guide for exercises, detailed explanations, and troubleshooting.
