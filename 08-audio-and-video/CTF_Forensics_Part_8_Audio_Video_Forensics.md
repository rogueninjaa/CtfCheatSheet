# CTF Forensics — Part 8: Audio & Video Forensics

**Offline reference · Prepared 2026-11-20 · Ubuntu/Linux terminal + GUI workflows**

> Scope: WAV/MP3/FLAC/OGG/MP4/MKV, spectrograms, Morse, DTMF, stereo tricks, video frames, metadata, subtitles, attached files, steganography and frequency analysis. All flags in the practice set are synthetic CTF flags. The commands assume you are authorized to analyze the provided CTF artifacts.

## Contents

1. Rapid triage decision tree
2. Understand digital audio and video
3. Inspect file formats, metadata and codecs
4. WAV/RIFF forensic structure
5. MP3/FLAC/OGG and lossy compression
6. Waveforms, spectra, FFT and spectrograms
7. Audacity walkthrough
8. Sonic Visualiser walkthrough
9. SoX command recipes
10. FFmpeg and ffprobe command recipes
11. Morse code investigation
12. DTMF keypad tone investigation
13. Other data-over-audio: SSTV, FSK, RTTY, modem
14. Stereo channels, phase, amplitude and reversal
15. Audio LSB, data chunks and appended archives
16. Video inspection and frame extraction
17. Video subtitles, attachments and hidden streams
18. Media metadata and timestamps
19. Worked investigation: spectrogram WAV
20. Worked investigation: DTMF WAV
21. Worked investigation: suspicious video
22. Worked investigation: appended ZIP after WAV
23. Python helpers and signal analysis
24. Common false leads and failure modes
25. Installation, offline preparation and competition checklist
26. Practice challenges and separate answer key
27. Documentation links

---

## 1. Rapid triage decision tree

**Always begin with non-destructive inspection. Work on a copy, retain the original, and calculate a hash if evidence integrity matters.**

```bash
mkdir -p case08
cp -- mystery.wav case08/
sha256sum mystery.wav
file mystery.wav
stat mystery.wav
exiftool mystery.wav                         # if installed
ffprobe -hide_banner -v error -show_format -show_streams mystery.wav
strings -a mystery.wav | grep -iE 'flag|pass|secret|ctf|key'
xxd -l 128 mystery.wav
binwalk mystery.wav                           # if installed
```

Then ask:

| Observation | Next action |
|---|---|
| Rapid short/long beeps | Morse: inspect time-domain pulses and pauses |
| Two simultaneous phone tones per symbol | DTMF: decode rows (697/770/852/941 Hz), columns (1209/1336/1477/1633 Hz) |
| Buzzing/noise/tones, no speech | View spectrogram; isolate frequency bands |
| Stereo channels seem different | Separate left/right with SoX or FFmpeg |
| Reversed/slowed/distorted voice | Try `reverse`, `speed`, `tempo`, filtering |
| Media size unexpectedly large | Look for trailing data, embedded ZIP, extra RIFF chunks |
| Strange metadata, artwork, tags | `exiftool`, `ffprobe -show_entries format_tags` |
| Video briefly flashes something | Export all frames or seek frame by timestamp |
| Video contains subtitle/data/attachment streams | `ffprobe -show_streams`, `ffmpeg -map` or `mkvextract` |
| Looks encrypted/compressed | Identify format; lossless conversions first; examine exact bytes |

**Do not re-encode your only copy before investigating possible LSB steganography. Lossy codecs destroy many sample-level patterns.**

---

## 2. Understand digital audio and video

### Audio concepts

- **Sample**: one numerical amplitude measurement.
- **Sample rate**: samples per second, such as 8,000, 16,000 or 44,100 Hz.
- **Bit depth**: number of bits per PCM sample, such as 16 bits. It is not the same thing as MP3 bitrate.
- **Channels**: mono = 1, stereo = 2; each channel is a separate audio waveform.
- **Frequency**: cycles per second (Hz). A 1,000 Hz sine makes 1,000 cycles each second.
- **Amplitude**: magnitude of a sample; clipping occurs when signal exceeds representable range.
- **PCM WAV**: usually uncompressed samples in a RIFF container; technically WAV can contain other codecs too.
- **FLAC**: lossless compressed audio; decoded samples can be identical to source PCM.
- **MP3 / AAC**: lossy compression; do not assume byte-level or sample-level preservation.
- **Nyquist limit**: highest representable frequency is below half the sample rate. At 16 kHz, frequencies above 8 kHz cannot be represented without aliasing.

### Video concepts

- **Container**: MP4, MOV, MKV, AVI; may hold multiple audio/video/subtitle/data streams.
- **Codec**: H.264, H.265/HEVC, VP9, AV1, PCM, AAC, etc.
- **Frame rate**: average or nominal frames per second. Video can be variable-frame-rate (VFR).
- **PTS/DTS**: timestamps; packet/frame index and elapsed time may not match simple `n/fps` for VFR or unusual edits.
- **I/P/B frames**: compression pictures; extracting decoded frames is safer for visual clues than trying to reason from encoded bytes alone.

---

## 3. Inspect formats, metadata and codecs

```bash
file sample.wav sample.mp3 video.mp4
exiftool -a -u -g1 sample.wav
exiftool -ee video.mp4                     # extended/extracted embedded metadata where supported
ffprobe -v error -show_format -show_streams video.mp4
ffprobe -v error -of json -show_format -show_streams video.mp4
ffprobe -v error -show_entries format=duration,size,bit_rate:format_tags \
  -of default=noprint_wrappers=1 audio.flac
ffprobe -v error -select_streams v:0 \
  -show_entries stream=codec_name,width,height,avg_frame_rate,nb_frames \
  -of default=noprint_wrappers=1 video.mp4
ffprobe -v error -select_streams a \
  -show_entries stream=index,codec_name,sample_rate,channels,channel_layout \
  -of table video.mp4
```

`ffprobe -show_streams` lists streams and codecs. `ffprobe -show_format` describes the container and container metadata. Some tags attach to streams rather than the overall format: inspect both.

```bash
# Inspect tag strings in FLAC / MP3, but do not treat strings as proof of a clean parse
strings -a sample.flac | grep -iE 'comment|title|artist|ctf'
# List every stream's index, codec type, and language
ffprobe -v error -show_entries stream=index,codec_type,codec_name:stream_tags=language,title \
  -of json video.mkv
```

If `exiftool` is not installed, use `ffprobe`; if `ffprobe` is missing, use `file`, `strings`, `xxd`, and any GUI available. Do not assume a `.mp3` extension guarantees MP3 content.

---

## 4. WAV/RIFF forensic structure

A common uncompressed WAV starts with these FourCC fields:

```text
Offset   Bytes              Meaning
0        52 49 46 46        "RIFF"
4        4 little-endian     RIFF size = total file size minus 8 (often)
8        57 41 56 45        "WAVE"
12+      66 6d 74 20        "fmt " chunk (format info)
...      64 61 74 61        "data" chunk (audio sample bytes)
```

A WAV may contain additional RIFF chunks (`LIST`, `INFO`, `id3 `, `JUNK`, others). RIFF chunks consist of 4-byte name, 4-byte little-endian payload length, and data with a padding byte if payload length is odd. The `data` chunk is *not always* at a fixed offset, so do not assume raw audio begins at byte 44.

```bash
xxd -l 96 audio.wav
file audio.wav
ffprobe -v error -show_format -show_streams audio.wav
# Search for ZIP local file header PK\x03\x04 in raw WAV bytes
LC_ALL=C grep -aob $'PK\x03\x04' audio.wav
# Look for readable strings at the tail
strings -a audio.wav | tail -30
```

**Compare RIFF size to actual file size**, but remember RF64, nonstandard WAV variants and legitimate chunks can complicate the calculation:

```bash
python3 - <<'PY'
from pathlib import Path
p=Path('audio.wav'); b=p.read_bytes()
if b[:4]==b'RIFF' and b[8:12]==b'WAVE':
    declared=int.from_bytes(b[4:8],'little')+8
    print('Actual:',len(b),'RIFF declared:',declared,'Extra:',len(b)-declared)
else: print('Not a standard RIFF/WAVE header')
PY
```

A positive difference can indicate appended content (or padding/nonstandard processing); it is a clue, not by itself proof of hidden data.

---

## 5. MP3 / FLAC / OGG and lossy compression

- **MP3**: often starts with `ID3` (ID3v2 tag) or an MPEG frame sync byte sequence. Audio metadata can include comments, album art or other frames.
- **FLAC**: begins `fLaC`. Native FLAC metadata blocks can store Vorbis comments, pictures, cuesheets and other information.
- **Ogg**: begins `OggS`; holds codecs such as Vorbis or Opus. OGG is a container, not a single audio codec.
- **M4A/MP4**: often includes `ftyp` in its header area; look for multiple streams and `moov` metadata boxes.

```bash
xxd -l 64 song.mp3
xxd -l 64 audio.flac
ffprobe -v error -show_format -show_streams song.mp3
ffmpeg -hide_banner -i song.mp3 -c:a pcm_s16le unpacked.wav
ffmpeg -hide_banner -i audio.flac -c:a pcm_s16le unpacked.wav
```

Decoding to WAV is useful for spectrograms or sample analysis, but this does not recreate any original LSB data lost when a track was encoded as MP3.

**A common trap**: A file with a familiar extension is actually another file type. `file`, hex headers and `binwalk` can reveal mismatches.

---

## 6. Waveform, spectrum, FFT and spectrogram

### Three displays, different questions

1. **Waveform**: amplitude vs time. Good for Morse timing, silence, cut marks, loudness and pulses.
2. **Spectrum / FFT**: amplitude vs frequency for a selected time window. Good for identifying DTMF peaks and tone frequencies.
3. **Spectrogram / STFT**: frequency vs time, with color/brightness indicating power. Good for text drawn in frequency space, whistles, multi-tone messages and modem patterns.

The Short-Time Fourier Transform applies an FFT to successive windowed time slices. A **larger FFT window** gives finer frequency resolution but generally poorer time resolution; a **smaller window** offers finer timing but coarser frequency separation. Adjust both rather than assuming a blank/default spectrogram contains no clue.

### CLI spectrogram

```bash
sox mystery.wav -n spectrogram -o spec.png
sox mystery.wav -n spectrogram -o spec_detail.png -x 1300 -y 700 -z 95
ffmpeg -i mystery.wav -lavfi showspectrumpic=s=1280x720:legend=1 -frames:v 1 spec_ffmpeg.png
```

For broad ultrasonic or high-frequency clues, make sure your display includes the relevant frequencies. For text in the 500–4,000 Hz band, reduce the display range in the GUI for readability.

**Optional numerical spectrum:**

```bash
sox mystery.wav -n stat -freq 2> frequency_report.txt
sox mystery.wav -n stats
```

`stat -freq` is a rough frequency table over the input; it loses the time dimension, so it will not directly reveal text drawn across a spectrogram.

---

## 7. Audacity: step-by-step

1. Open `File > Open` and select the given audio file.
2. Inspect the **waveform** first. Zoom in on suspicious tones or small bursts.
3. In the track dropdown, change **Waveform** to **Spectrogram**. You can use **Multi-view** to see both.
4. Open **Spectrogram Settings** for the track. Start with a **linear** frequency scale, and narrow the min/max frequency range if the clue is compressed into a small band.
5. Change the FFT/window size (try 512, 1024, 2048, 4096, or 8192); each trades time detail against frequency detail.
6. Use **Analyze > Plot Spectrum** on a selected interval when you need exact tone peaks (such as DTMF).
7. If stereo is suspicious, use the track dropdown's **Split Stereo to Mono** and inspect each channel independently.
8. Use playback speed changes, reverse effects, and listening to each channel when appropriate.

**Crucial**: 'Plot Spectrum' collapses the selected interval into a frequency distribution; it is not a full spectrogram. Spectrogram view provides a time-varying pattern.

Official Audacity guides:
- https://manual.audacityteam.org/man/spectrogram_view.html
- https://manual.audacityteam.org/man/spectrogram_settings.html
- https://manual.audacityteam.org/man/plot_spectrum.html
- https://manual.audacityteam.org/man/audio_track_dropdown_menu.html

---

## 8. Sonic Visualiser walkthrough

1. Open the supplied audio file.
2. Add a pane/layer using **Pane > Add Spectrogram** (menu naming varies slightly by release).
3. Try **Peak Frequency Spectrogram** for resolving prominent tones.
4. In the spectrogram layer's properties, adjust frequency scale, minimum/maximum frequencies, window size, gain/threshold and color mapping.
5. Drag-select a suspicious time interval and zoom for detail.
6. Use **Add Spectrum** or another slice view for more specific frequency peaks.

Sonic Visualiser is particularly useful when the visual clue is faint or occupies a narrow frequency range. Official documentation: https://www.sonicvisualiser.org/doc/reference/5.2.1/en/

---

## 9. SoX cheat recipes

```bash
# Summarize audio info
soxi mystery.wav
soxi -r mystery.wav                   # sample rate
soxi -c mystery.wav                   # channels
soxi -D mystery.wav                   # duration
soxi -b mystery.wav                   # sample bit depth, where defined

# Create spectrogram (spectrogram is an effect; -n is null audio output)
sox mystery.wav -n spectrogram -o spectrogram.png

# Extract channels without mixing
sox stereo.wav left.wav remix 1
sox stereo.wav right.wav remix 2

# Reverse audio in time (effects operate on output)
sox mystery.wav reversed.wav reverse

# Slow down: speed changes pitch AND duration
sox mystery.wav slow_pitch.wav speed 0.75
# Tempo modification attempts to preserve pitch
sox mystery.wav slow_tempo.wav tempo 0.75

# Trim from 12s for 5s
sox mystery.wav clipped.wav trim 12 5

# Band-pass approximately 1000 to 1500 Hz
sox mystery.wav band.wav sinc 1000-1500

# Volume adjustment: use on a copy; inspect clipping
sox mystery.wav boosted.wav gain 5

# Statistical info
sox mystery.wav -n stat
sox mystery.wav -n stats
```

**Options have positions**: `sox INPUT OUTPUT EFFECT [effect-args]`. `soxi` merely inspects file properties. Check `sox --help-effect spectrogram` and `sox --help-effect sinc` on your installed build if options differ.

---

## 10. FFmpeg / ffprobe recipes

```bash
# Read container and stream information
ffprobe -v error -show_format -show_streams evidence.mp4
ffprobe -v error -of json -show_format -show_streams evidence.mp4

# Decode audio to PCM WAV
ffmpeg -i evidence.mp3 -c:a pcm_s16le decoded.wav

# Extract first audio stream from video
ffmpeg -i evidence.mp4 -map 0:a:0 -vn -c:a pcm_s16le audio.wav

# Copy an audio stream without recoding, in compatible container
ffmpeg -i evidence.mkv -map 0:a:0 -c copy output.mka

# Generate a PNG spectrogram
ffmpeg -i decoded.wav -lavfi showspectrumpic=s=1280x720:legend=1 -frames:v 1 spec.png

# Reverse audio (filter may require buffering substantial audio)
ffmpeg -i decoded.wav -af areverse reversed.wav

# Adjust tempo approximately while preserving pitch
ffmpeg -i decoded.wav -af atempo=0.8 slowed.wav

# Filter for approximately 500–3000 Hz
ffmpeg -i decoded.wav -af 'highpass=f=500,lowpass=f=3000' filtered.wav

# Find intervals below -35 dB lasting > 0.25 seconds
ffmpeg -i decoded.wav -af 'silencedetect=noise=-35dB:d=0.25' -f null - 2> silences.txt

# Extract 5 seconds starting at 10s (accurate seek by putting -ss after -i)
ffmpeg -i evidence.mp4 -ss 10 -t 5 -c:v libx264 -c:a aac clip.mp4

# Export one video image for every decoded frame
mkdir -p frames
ffmpeg -i evidence.mp4 -vsync 0 frames/%06d.png

# Export images at 1 FPS (sampling may miss a single-frame clue!)
ffmpeg -i evidence.mp4 -vf fps=1 sampled/%06d.png

# Export decoded frame with index 31 (index starts at zero)
ffmpeg -i evidence.mp4 -vf "select='eq(n,31)'" -frames:v 1 exact31.png

# Extract single image at approximate time
ffmpeg -ss 2.5 -i evidence.mp4 -frames:v 1 at_2_5s.png

# Display frame index/timestamps through log output
ffmpeg -i evidence.mp4 -vf showinfo -f null - 2> frames.log

# Export subtitle stream #0 as SRT only if compatible / decodable
ffmpeg -i evidence.mkv -map 0:s:0 subtitles.srt
```

For VFR footage, prefer exact index selection (`select='eq(n,N)'`) or per-frame PTS rather than equating frame N with N/fps. `-vsync 0` is a commonly supported pass-through option in FFmpeg versions used in CTFs, but can be deprecated in favor of `-fps_mode passthrough` in newer releases.

**`-map` matters**: with no explicit map FFmpeg may pick only selected default streams. If you suspect extra audio, subtitle, video or data tracks, inspect with `ffprobe` and map them explicitly.

---

## 11. Morse audio investigation

Morse encodes letters with a sequence of short dots and long dashes, separated by silence. Typical timing convention:

- Dot = 1 unit
- Dash = 3 units
- Silence between elements of the same letter = 1 unit
- Silence between letters = 3 units
- Silence between words = 7 units

Sample mapping:

```text
A .-       B -...    C -.-.    D -..      E .      F ..-.
G --.      H ....    I ..      J .---    K -.-    L .-..
M --       N -.      O ---     P .--.    Q --.-   R .-.
S ...      T -       U ..-     V ...-    W .--    X -..-
Y -.--     Z --..    0 -----   1 .----  2 ..---  3 ...--
4 ....-    5 .....   6 -....   7 --...  8 ---..  9 ----.
```

Steps:

1. Open waveform in Audacity or `sox case.wav -n spectrogram -o look.png`.
2. Measure short and long beep durations and gaps.
3. Map durations to dot/dash; group by longer silence gaps.
4. Translate via table. Flags often require wrapping decoded plaintext in `CTF{...}`.
5. If pattern seems backward, reverse before decoding, or inspect left/right channels separately.

```bash
ffmpeg -i morse.wav -af 'highpass=f=700,lowpass=f=1200' clean.wav
sox morse.wav -n spectrogram -o morse.png
```

Do not assume the duration ratios perfectly match Morse; CTF authors sometimes scale timing arbitrarily. Compare **relative** pulse lengths.

---

## 12. DTMF keypad tones

DTMF = Dual-Tone Multi-Frequency. Each pressed telephone key combines **one low-row tone** and **one high-column tone**.

| Row / Column | 1209 Hz | 1336 Hz | 1477 Hz | 1633 Hz |
|---|---|---|---|---|
| **697 Hz** | 1 | 2 | 3 | A |
| **770 Hz** | 4 | 5 | 6 | B |
| **852 Hz** | 7 | 8 | 9 | C |
| **941 Hz** | * | 0 | # | D |

Procedure:

1. Open the recording in Audacity and identify each tone burst.
2. Select one tone and use **Analyze > Plot Spectrum**, preferably a linear Hz axis.
3. Identify the strongest peak near one of the four row frequencies and one of the four column frequencies.
4. Look up the key in the table; repeat for each burst.

You can automate it with a decoder, e.g. `multimon-ng` if installed and it recognizes the sampling setup:

```bash
multimon-ng -t wav -a DTMF recording.wav
# Some versions accept a stream converted to 22050 Hz raw mono signed PCM:
ffmpeg -i recording.wav -f s16le -ac 1 -ar 22050 - \
    | multimon-ng -t raw -a DTMF -
```

The included `decode_dtmf.py` uses 16-bit PCM WAV + NumPy to segment bursts and classify frequency pairs. It is a **helper**, not a universal production decoder; it may fail if recordings are noisy, compressed, clipped, or have very short/overlapping tones.

```bash
python3 decode_dtmf.py case_02_dtmf.wav
```

---

## 13. Other data-over-audio encodings

These are less common than Morse or DTMF, but recognizable by their sound or spectrogram patterns.

| Technique | What it looks/sounds like | Tool / investigation |
|---|---|---|
| SSTV | Modulated, sweeping tones; radio image transmission | `qsstv`, `rx-sstv` / QSSTV GUI, often use 11025/44100 Hz input as appropriate |
| FSK/AFSK | Two alternating frequencies signaling binary 0/1 | `minimodem`, `multimon-ng`, FFT/spectrogram |
| RTTY | Older teletype tones, mark/space carriers | `fldigi`, `multimon-ng` depending on mode |
| Bell 202 / AFSK1200 | Typical 1200/2200 Hz audio shift | `multimon-ng -a AFSK1200` and signal/clock check |
| DTMF | Simultaneous row/column tone pairs | DTMF table / decoder |
| Morse | One carrier turns on/off in short/long patterns | waveform time-domain pulses |
| Modem-like data | Complex bursts/sweeps/multiple tones | inspect spectrogram; identify modulation/baud before decoding |

```bash
# See supported demodulators (varies by build)
multimon-ng -h
minimodem --help
# Example: 1200-baud decode attempt; mode must match actual signal
minimodem --rx 1200 -f audio.wav
```

Don't blindly decode every unknown signal as SSTV or DTMF. First examine sample rate, bandwidth, dominant frequencies, framing and symbol timing. If using virtual audio loopback, verify that the decoding app receives the correct input device.

---

## 14. Stereo channels, phase, reversal and speed

A stereo WAV can contain different content in each channel. A mono downmix may make a clue quiet or cancel two opposite-phase signals.

```bash
# Inspect count
soxi -c stereo.wav

# Extract independently
sox stereo.wav left.wav remix 1
sox stereo.wav right.wav remix 2

# FFmpeg equivalents (channelmap syntax may vary by layout)
ffmpeg -i stereo.wav -af 'pan=mono|c0=c0' left_ffmpeg.wav
ffmpeg -i stereo.wav -af 'pan=mono|c0=c1' right_ffmpeg.wav

# Difference channel (can reveal anti-phase content)
ffmpeg -i stereo.wav -af 'pan=mono|c0=c0-c1' difference.wav

# Reverse / speed / tempo
sox right.wav right_reverse.wav reverse
sox right.wav right_slow.wav speed 0.6
sox right.wav right_tempo.wav tempo 0.6
```

`speed 0.6` changes both duration and pitch (lower/slower). `tempo 0.6` attempts to change duration while preserving pitch. Some reversal filters buffer the whole stream and may use a lot of RAM for long files.

**Practice**: The bundled `case_04_stereo.wav` has a louder, continuous left channel and a Morse message in the right channel.

---

## 15. Audio steganography: LSB, chunks and trailing data

### Hidden data in samples (PCM LSB)

- 16-bit PCM samples store integer amplitudes; low bit(s) can carry a secret.
- You must know or infer bit order, channel, start offset, number of bits per sample, and text encoding.
- Extracting LSB after converting a lossy MP3 to WAV will not restore original bit-level messages.

A minimal example that extracts the **least significant bit of each 16-bit mono PCM sample** and groups bits MSB-first into bytes (one possible scheme):

```bash
python3 - <<'PY'
import wave
with wave.open('mono16.wav','rb') as f:
    assert f.getnchannels()==1 and f.getsampwidth()==2
    b=f.readframes(f.getnframes())
samples=[int.from_bytes(b[i:i+2], 'little', signed=True) for i in range(0,len(b),2)]
bits=[s & 1 for s in samples]
out=bytearray()
for i in range(0,len(bits)-7,8):
    n=0
    for bit in bits[i:i+8]: n=(n<<1)|bit
    out.append(n)
open('lsb_output.bin','wb').write(out)
print('Wrote',len(out),'bytes')
PY
file lsb_output.bin
strings -a lsb_output.bin | head
```

This **is not a general-purpose steganography decoder**: many challenges use different bit ordering, sample layouts, channels, or additional encryption.

### Appended archives in WAV/MP3/video

```bash
file suspect.wav
binwalk suspect.wav
LC_ALL=C grep -aob $'PK\x03\x04' suspect.wav
# Some unzip/7z builds can open a ZIP appended to a different file directly:
unzip -l suspect.wav
# Otherwise carve at a byte offset found by grep/binwalk:
dd if=suspect.wav of=extracted.zip bs=1 skip=BYTE_OFFSET status=none
unzip -t extracted.zip
```

`binwalk` can find signatures but may report false positives; validate recovered archives with `unzip -t` or `7z t`.

### Metadata + attached cover art

```bash
exiftool -a -u -g1 track.mp3
ffprobe -v error -show_streams track.mp3
# Extract attached picture stream if one is reported, adjusting stream index
ffmpeg -i track.mp3 -map 0:v:0 -frames:v 1 cover.png
```

Inspect the extracted cover art using the Part 1 image/steganography playbook.

---

## 16. Video inspection and frame extraction

### Quick profile

```bash
file clip.mp4
ffprobe -v error -show_format -show_streams clip.mp4
ffprobe -v error -select_streams v:0 \
  -show_entries stream=width,height,codec_name,avg_frame_rate,nb_frames \
  -of default=noprint_wrappers=1 clip.mp4
```

### Frame extraction options

```bash
mkdir -p frames

# Every decoded frame: best for single-frame flashes
ffmpeg -i clip.mp4 -fps_mode passthrough frames/%06d.png

# Sampling 1 per second: fast triage, may miss a one-frame clue
mkdir -p sampled
ffmpeg -i clip.mp4 -vf fps=1 sampled/%06d.png

# Extract frame index 31
ffmpeg -i clip.mp4 -vf "select='eq(n,31)'" -frames:v 1 frame31.png

# Exact 2.0–3.0 second span, every frame
ffmpeg -i clip.mp4 -ss 2 -t 1 -fps_mode passthrough segment/%06d.png

# Export only frames from 2 to 3 seconds using timestamp expression
ffmpeg -i clip.mp4 -vf "select='between(t,2,3)'" -fps_mode passthrough nearby/%06d.png
```

Create destination directories before running. Some older versions may not accept `-fps_mode`; use `-vsync 0` as an older, often-supported equivalent.

### Contact sheet from frames

Using ImageMagick (if installed):

```bash
magick montage frames/*.png -thumbnail 200x120 -tile 5x -geometry +5+5 contact.png
```

For dozens/hundreds of frames, contact sheets let you spot a flash without opening every image. If the clip uses variable frame rate, filenames are ordinal decoded frames and not timestamps.

### Search subtle frame differences

```bash
# Compare two frames (ImageMagick compare may exit nonzero on differences)
magick compare frames/000031.png frames/000032.png difference.png
```

Also inspect `ffmpeg -vf showinfo` frame logs for PTS, frame number and related metadata.

---

## 17. Video subtitles, attachments, multiple streams

A media container may hold more than one video/audio stream, subtitle tracks, or attachments.

```bash
# Enumerate all streams, not only auto-selected ones
ffprobe -v error -show_entries stream=index,codec_type,codec_name:stream_tags=language,title \
  -of table mystery.mkv

# Extract the first subtitle stream to SRT when decodable
ffmpeg -i mystery.mkv -map 0:s:0 subtitles.srt

# Extract all audio streams to separate files: inspect indices first
ffmpeg -i mystery.mkv -map 0:a:0 -c:a pcm_s16le audio0.wav
ffmpeg -i mystery.mkv -map 0:a:1 -c:a pcm_s16le audio1.wav

# Matroska utility if available; list track/attachment IDs
mkvmerge -i mystery.mkv
mkvextract attachments mystery.mkv 1:attachment.bin  # replace 1 with actual attachment ID
```

Warning: picture-based subtitles (PGS/VobSub) are not plain text and may require image extraction or OCR. Some `mkvextract` subcommands/IDs vary by version; inspect `mkvextract --help`.

---

## 18. Media metadata and timestamps

Useful fields to compare: `creation_time`, `date`, `title`, `comment`, `artist`, `encoder`, GPS, language, duration, sampling rate, bitrate, and stream-specific tags.

```bash
exiftool -time:all -a -G1 clip.mp4
exiftool -a -u -g1 clip.mp4
ffprobe -v error -show_entries format_tags -of json clip.mp4
ffprobe -v error -show_entries stream_tags -of json clip.mp4
stat clip.mp4
```

**Forensic warning**: filesystem timestamps, container creation time and encoded stream timestamps can differ. Transcoding or copying the file can alter them. A date in a media metadata field is a clue, not definitive proof of when content was recorded.

---

## 19. Worked investigation: spectrogram WAV

You receive `noise.wav` that sounds like harsh electronic noise.

```bash
file noise.wav
soxi noise.wav
ffprobe -v error -show_format -show_streams noise.wav
sox noise.wav -n spectrogram -o visual.png -x 1300 -y 700 -z 95
```

Open `visual.png`. If the image seems blank, change frequency scale/window, examine a 500–4000 Hz band and increase display dynamic range; some hidden text is faint. In the bundled `case_03_spectrogram.wav`, a flag is drawn as a high-contrast frequency-time pattern.

**Important:** Do not mistakenly interpret the text as normal printable bytes inside the WAV file; the information was encoded as spectral energy and reconstructed into PCM samples. `strings` may find nothing.

---

## 20. Worked investigation: DTMF WAV

You receive repeated telephone tones. The first step is to confirm that each burst has one row and one column frequency:

```bash
sox tones.wav -n spectrogram -o tones.png
sox tones.wav burst.wav trim 0.10 0.24
sox burst.wav -n stat -freq 2> peaks.txt
```

If peaks near ~697 and ~1477 Hz dominate, that corresponds to key `3`. Perform that process for each segment. If you have NumPy, the included helper works on the practice audio:

```bash
python3 decode_dtmf.py case_02_dtmf.wav
```

Always validate inferred digits by checking the spectrogram or Plot Spectrum. Automatic tools can produce false keys on noisy/multi-signal audio.

---

## 21. Worked investigation: suspicious one-frame video

You're handed a five-second surveillance clip. Casual playback shows almost nothing.

```bash
ffprobe -v error -select_streams v:0 -count_frames \
  -show_entries stream=nb_read_frames -of default=nw=1 clip.mp4
mkdir -p frames
ffmpeg -i clip.mp4 -fps_mode passthrough frames/%06d.png
# Build overview if ImageMagick is available
magick montage frames/*.png -thumbnail 190x107 -tile 6x -geometry +2+2 overview.png
```

If one frame shows a white overlay, identify its index and re-extract it at original resolution. Note that FFmpeg's output numbering (`000001.png` onwards) is typically one-based while the `select` filter's `n` is zero-based.

**Practice:** `case_05_one_frame.mp4` has 60 decoded frames and one frame with a visible flag.

---

## 22. Worked investigation: ZIP embedded after WAV

A WAV plays normally but has an unusually large file size.

```bash
file suspicious.wav
xxd -l 64 suspicious.wav
LC_ALL=C grep -aob $'PK\x03\x04' suspicious.wav
unzip -l suspicious.wav
# Or carve exactly from the byte offset, if direct unzip fails
# dd if=suspicious.wav of=hidden.zip bs=1 skip=OFFSET status=none
# unzip -l hidden.zip
```

Search for hidden `PK` markers **after** the RIFF-declared region. The practice WAV has a deliberately appended standard ZIP, which can be parsed by Python `zipfile` and common ZIP tools even if a warning occurs about prepended data.

---

## 23. Python signal analysis helpers

Quick sample frequency analysis using `scipy.io.wavfile` and NumPy:

```python
from scipy.io import wavfile
import numpy as np
sr, x = wavfile.read('audio.wav')
if x.ndim == 2:
    x = x[:, 0]  # first channel
x = x.astype(float)
segment = x[:int(sr * 0.25)]
window = np.hanning(len(segment))
fft = np.abs(np.fft.rfft(segment * window))
hz = np.fft.rfftfreq(len(segment), 1 / sr)
peaks = np.argsort(fft)[-10:][::-1]
print([(round(hz[i], 1), round(fft[i], 1)) for i in peaks])
```

FFT peak frequency resolution is approximately `sample_rate / segment_length`; a longer segment improves the resolution but may span multiple short tones. Analyze each stable tone interval separately.

Minimal spectrogram using Matplotlib:

```python
import matplotlib.pyplot as plt
from scipy.io import wavfile
sr, x = wavfile.read('audio.wav')
if x.ndim > 1:
    x = x[:, 0]
plt.specgram(x, Fs=sr, NFFT=1024, noverlap=768)
plt.ylim(0, 4500)
plt.xlabel('Time (s)')
plt.ylabel('Frequency (Hz)')
plt.savefig('my_spectrogram.png', dpi=160, bbox_inches='tight')
```

The latter snippet requires Matplotlib; it is optional because SoX/FFmpeg can generate spectrogram PNGs without Python libraries.

---

## 24. Common failure modes and traps

| Problem | Explanation / fix |
|---|---|
| Spectrogram looks empty | Wrong frequency range, window size, logarithmic mapping or dynamic range |
| Morse unintelligible | Pulse timing ratio wrong, silence grouping wrong, reverse/channel tricks |
| DTMF decoder yields nonsense | Mis-sampling, multiple simultaneous signals, wrong burst length, clipping/noise |
| A stereo clue disappears when merged | Phase cancellation; separate channels first |
| LSB extraction from converted MP3 fails | Lossy codec has already changed sample bits |
| `file` says WAV but `unzip` finds ZIP too | Appended ZIP/polyglot; this can be intentional |
| `ffmpeg -vf fps=1` misses the flag | One-frame flash shorter than sample interval; extract every frame |
| FFmpeg silently skips a track | Explicit stream mapping `-map` needed |
| `ffprobe` says frame rate 24/1 but time math fails | Variable frame rate, edits, timestamp discontinuity |
| You re-encoded an image/video and secret vanished | Recompression can destroy subtle pixel or audio data; preserve original |
| Reverse filter memory explosion | Filter buffers audio; trim a relevant interval first |
| Mysterious silence | Maybe a visual spectral message or silent data stream; inspect spectrogram and metadata |
| Very large extracted frame set | Use contact sheets, targeted time spans, or a script to rank changed frames |
| `exiftool` unavailable | `ffprobe -show_format -show_streams`, `strings`, `xxd`, `file` as fallback |

---

## 25. Installation and offline preparation (Ubuntu)

```bash
# Install broad basic toolkit; some tools/packages may differ across releases
sudo apt update
sudo apt install -y ffmpeg sox libsox-fmt-all audacity sonic-visualiser \
    exiftool mediainfo imagemagick binwalk unzip p7zip-full python3-numpy \
    python3-scipy python3-matplotlib

# Extra signal demodulation tools when available in configured repositories
sudo apt install -y multimon-ng minimodem fldigi qsstv

# Confirm installed commands
for t in ffmpeg ffprobe sox soxi audacity sonic-visualiser \
  exiftool binwalk magick convert multimon-ng minimodem; do
    if command -v "$t" >/dev/null; then echo "[OK] $t";
    else echo "[MISSING] $t"; fi
done

# Verify FFmpeg filters supported by your build
ffmpeg -filters | grep -E 'showspectrumpic|showwavespic|areverse|atempo|silencedetect'
```

**Package caveat**: Some Ubuntu releases ship ImageMagick's `convert`/`montage` commands rather than the newer unified `magick` command. Replace `magick montage` with `montage` when necessary. `libsox-fmt-all` helps SoX decode more formats. `soxi` is commonly installed with `sox`.

**Before the CTF**: Test tools offline, pre-download any needed dependencies, keep source files unchanged, store commands in Markdown, and confirm the competition rules permit using locally prepared notes/scripts.

---

## 26. Practice challenges and solutions

All exercises are in `CTF_Forensics_Part_8_Practice/`. Read its `README.md` first. Do not open the solutions folder until after attempting cases. Flags are intentionally synthetic.

| Case | File | Skill | Goal |
|---|---|---|---|
| 01 | `case_01_morse.wav` | Time-domain Morse | Decode payload |
| 02 | `case_02_dtmf.wav` | Two-tone DTMF | Decode six digits |
| 03 | `case_03_spectrogram.wav` | Spectrogram | Read the plotted flag |
| 04 | `case_04_stereo.wav` | Stereo + Morse | Isolate the correct channel |
| 05 | `case_05_one_frame.mp4` | Video frame extraction | Find the only anomalous frame |
| 06 | `case_06_extra.wav` | RIFF/ZIP polyglot | Extract an appended archive |
| 07 | `case_07_tagged.flac` | Metadata | Recover comment field |
| 08 | `case_08_morse_mp3.mp3` | Lossy codec awareness | Optional comparison to Case 01 |

`decode_dtmf.py` is a general helper for 16-bit PCM WAV and uses NumPy. It does not include or require any fixed answers.

**Solutions:** `CTF_Forensics_Part_8_Practice_Solutions.md` is in the ZIP's `solutions/` folder, along with a reference spectrogram image. Do not extract the solutions when you want to practice blind.

---

## 27. Documentation and further reading (links work when online)

- FFmpeg documentation: https://ffmpeg.org/ffmpeg.html
- FFprobe documentation: https://ffmpeg.org/ffprobe.html
- FFmpeg filter reference: https://ffmpeg.org/ffmpeg-filters.html
- SoX manual: https://manpages.debian.org/trixie/sox/sox.1.en.html
- Audacity spectrogram view: https://manual.audacityteam.org/man/spectrogram_view.html
- Audacity spectrogram settings: https://manual.audacityteam.org/man/spectrogram_settings.html
- Audacity Plot Spectrum: https://manual.audacityteam.org/man/plot_spectrum.html
- Sonic Visualiser reference: https://www.sonicvisualiser.org/doc/reference/5.2.1/en/

_This document is designed to work entirely offline. It does not require ChatGPT during the CTF._
