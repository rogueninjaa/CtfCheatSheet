# CTF Forensics — Part 1: Images & Steganography

**Offline quick reference.** Use only tools permitted by your CTF rules. Work on copies of evidence. Commands assume Linux/Bash; replace `image.png`, `photo.jpg`, `OFFSET`, and `PASSWORD` with real values.

## 0. Forensics coverage map

1. Images & steganography (this file): metadata, hidden content, pixels, corruption, QR, GIF.
2. Linux shell and file identification: grep/find/sed/awk/strings/xxd/SSH/pipes.
3. Network forensics: Wireshark/TShark, TCP/IP, TCP streams, DNS/HTTP/TLS, carving.
4. Disks and filesystems: RAW/IMG/E01, partitions, ext4/NTFS, deleted files.
5. RAM forensics: Volatility 3, processes, commands, sockets, dumps.
6. Browser and database artifacts: SQLite, Firefox/Chromium, history/cookies/downloads.
7. Archives/passwords: ZIP/7z/tar, John/Hashcat, nested archives.
8. Audio/video: spectrograms, metadata, frames, Morse.
9. Logs/timelines: Linux auth/system logs, Windows EVTX, time zones.
10. Documents/email: PDF, Office, MIME, attachments, embedded objects.
11. Encoding and basic crypto: base64, hex, XOR, ROT13, hashes.
12. Mixed and advanced: firmware, unusual file formats, mobile artifacts.

---

## 1. First 60 seconds: triage every image

```bash
mkdir -p work
cp -- image.png work/
cd work

file image.png                              # actual format, regardless of extension
stat image.png                              # size and file timestamps
sha256sum image.png                         # useful if you need to compare copies
exiftool image.png                          # EXIF/XMP/PNG metadata
exiftool -a -u -g1 image.png                # duplicates, unknown tags, grouped
strings -a -n 6 image.png | less            # readable ASCII sequences
strings -a -n 6 image.png | grep -Ei 'flag|ctf|pass|key|secret|zip|base64'
strings -el image.png | less                # UTF-16LE strings (GNU strings)
xxd -l 64 image.png                         # first 64 bytes / signature
xxd image.png | tail -n 20                 # end of file (appended data?)
binwalk image.png                           # embedded signatures / offsets
```

**Interpretation**: `file` saying PNG while the extension is `.jpg` means the extension is misleading. `binwalk` reporting ZIP at offset 12345 suggests an embedded ZIP, but signatures can be false positives. Verify extracted output.

**Quick flag search** (change regex to match event's actual flag format):

```bash
strings -a image.png | grep -Ei 'flag\{|ctf\{|secret|password'
grep -aEo '[A-Za-z0-9_]+\{[^}]+\}' image.png
```

## 2. Decide by extension / real type

| Real format | Highest-value checks | Main tools |
|---|---|---|
| JPEG/JPG | EXIF, comments, appended file, steghide, JPEG stego, thumbnail | exiftool, binwalk, steghide, stegseek |
| PNG | text chunks, LSB bits, alpha/RGB planes, appended ZIP, malformed chunks | pngcheck, zsteg, exiftool, ImageMagick |
| BMP | LSB, pixel bytes, steghide | zsteg, steghide |
| GIF | frames, timings, palettes, comments, hidden content across frames | magick, identify, exiftool |
| SVG | XML source, scripts, comments, paths, encoded data | less, grep, exiftool |
| WEBP | metadata, animation frames, chunks | exiftool, magick, binwalk |
| Unknown/damaged | magic bytes, wrong extension, truncated/misleading header | file, xxd, binwalk, pngcheck |

**Important:** `steghide` supports JPEG/BMP/WAV/AU, **not ordinary PNG**. `zsteg` targets PNG/BMP, **not JPEG**. No one tool detects all stego.

## 3. Metadata, thumbnails and comments

```bash
exiftool photo.jpg
exiftool -a -u -g1 photo.jpg
exiftool -Comment -Description -Artist -Software -UserComment photo.jpg
exiftool -GPSLatitude -GPSLongitude -GPSPosition photo.jpg
exiftool -time:all photo.jpg
exiftool -b -ThumbnailImage photo.jpg > thumb.jpg
exiftool -b -PreviewImage photo.jpg > preview.jpg
file thumb.jpg preview.jpg
```

The last two extract only if a thumbnail/preview tag exists. Nonexistence is normal. Look for suspicious descriptions, usernames, coordinates, timestamps, software names, passwords and unexpected thumbnails. `exiftool` is normally **read-only** unless you give write options.

For PNG chunk structure:

```bash
pngcheck -v image.png                     # IHDR, IDAT, IEND, tEXt/iTXt/zTXt, CRC errors
```

`IHDR` has dimensions; `IDAT` carries compressed pixels; `IEND` ends PNG. `tEXt`/`iTXt`/`zTXt` can contain clues. A CRC warning may indicate corruption, not necessarily steganography.

## 4. Hidden file appended / packed inside

```bash
binwalk image.png                         # scan for nested file signatures
binwalk -e image.png                      # extract recognized content
binwalk -Me image.png                     # recursive extraction (can create many files)
unzip -l image.png                        # can sometimes read an appended ZIP
7z l image.png                            # another way to inspect embedded archive
```

If binwalk shows an archive at a **decimal** byte offset, carve from that offset:

```bash
# Example: ZIP starts at decimal offset 54321
dd if=image.png of=payload.zip bs=1 skip=54321 status=none
file payload.zip
unzip -l payload.zip
unzip payload.zip -d payload
```

`dd skip` is **zero-based** (byte 54321 means discard 54321 bytes). For large offsets, `dd bs=1` may be slow; a faster GNU alternative is:

```bash
tail -c +$((54321+1)) image.png > payload.zip
```

Other useful signatures: PNG `89 50 4E 47 0D 0A 1A 0A`, JPEG begins `FF D8 FF`, GIF begins `GIF87a` or `GIF89a`, ZIP `50 4B 03 04` (`PK..`), PDF `%PDF-`, 7z `37 7A BC AF 27 1C`.

```bash
xxd -l 32 image.png
xxd image.png | tail -n 30
```

Don't treat every `PK` occurrence as a genuine ZIP; verify it. A file *inside* compressed image pixels can coincidentally match magic bytes.

## 5. Steghide: JPEG/BMP, sometimes audio

```bash
steghide info photo.jpg                        # capacity; can prompt for passphrase
steghide extract -sf photo.jpg                 # prompts for password
steghide extract -sf photo.jpg -p ''           # try empty password
steghide extract -sf photo.jpg -p 'PASSWORD' -xf hidden.bin
file hidden.bin
```

Options: `-sf` = stego file; `-p` = passphrase; `-xf` = extracted output filename.

If a password is suspected, derive it from challenge title, filename, metadata, visible objects, and description before brute-forcing.

```bash
stegseek photo.jpg /usr/share/wordlists/rockyou.txt
stegseek --seed photo.jpg                       # steghide metadata detection; potentially slow
```

`stegseek` is **for steghide content**; a negative result does **not** prove there is no steganography. Verify location of `rockyou.txt` and decompress if it is `rockyou.txt.gz`.

## 6. zsteg: PNG/BMP bit-plane extraction

**LSB idea:** the least significant bit is the rightmost bit in each pixel channel (red/green/blue/alpha). Modifying it can encode a message with tiny visual impact.

```bash
zsteg image.png                              # common bit/channel combinations
zsteg -a image.png                           # broader search, more noise
zsteg image.png | less
# If output names a candidate such as b1,rgb,lsb,xy:
zsteg -E 'b1,rgb,lsb,xy' image.png > payload.bin
file payload.bin
strings -a payload.bin | head -n 40
xxd -l 64 payload.bin
```

The `-E` string should be copied **exactly from a promising zsteg result**; variations include channel, bit-order, reading path, etc. Beware false positives from short random-looking strings.

Visual LSB exploration tools include **StegSolve** (pixel and color planes) and **ImageMagick** for contrast/alpha manipulation. Some steganography algorithms are tool-specific (e.g. OpenStego, OutGuess); try only if the clues fit.

## 7. Image visibility, channels and frames

The binary can be normal but the clue is **visually hidden**: dark text, low contrast, transparency, one color channel, mirror image, cropped region, or multiple frames.

```bash
magick identify image.png
magick image.png -auto-level enhanced.png
magick image.png -negate inverted.png
magick image.png -alpha extract alpha.png
magick image.png -channel R -separate red.png
magick image.png -channel G -separate green.png
magick image.png -channel B -separate blue.png
magick image.png -flop mirrored.png
magick image.png -flip vertical.png
```

For GIF (or animated formats supported by your ImageMagick build):

```bash
magick identify animation.gif                # show frames and dimensions
mkdir -p frames
magick animation.gif -coalesce frames/frame-%03d.png
```

`-coalesce` composes partial GIF frames into full frames, which matters for optimized animations. Check each frame, frame ordering, timing and differences. Some Linux installs use `convert`/`identify` (ImageMagick 6) instead of `magick` (v7).

For a QR/barcode:

```bash
zbarimg --raw image.png
```

If scanning fails, crop, upscale with nearest-neighbor, boost contrast, invert colors, straighten, or split image frames. Some puzzles require assembling QR pieces.

## 8. Corrupted PNG/JPEG: first checks

```bash
file broken.png
xxd -l 64 broken.png
pngcheck -v broken.png                  # CRC, invalid dimensions, truncated chunks
magick identify broken.png              # decoder-level error info
binwalk broken.png
```

PNG header: `89 50 4E 47 0D 0A 1A 0A`; first `IHDR` contains width (4 bytes big-endian) at offsets 16–19 and height at 20–23. A wrong width/height can make a valid image appear broken; **always edit a copy**, recalculate CRCs if modifying chunk contents, and avoid assuming dimensions are the only issue. JPEG header typically begins `FF D8 FF`; dimensions are in a marker segment, not a fixed-offset PNG-like field. An invalid magic header, truncation, or bad CRC may each require different repairs.

## 9. Image triage quick reference

**Any image:** `file` -> `exiftool` -> `strings` -> `binwalk` -> open visually.

**PNG/BMP:** `pngcheck -v` (PNG) -> `zsteg` -> `zsteg -a` -> color/alpha/bit-plane inspection -> extraction/repair if needed.

**JPEG:** EXIF/embedded thumbnail -> `steghide` with empty/clue password -> `stegseek` if appropriate -> `binwalk`/appended data -> specialty JPEG tools only if indicated.

**GIF:** split/coalesce frames -> compare frames -> comments/metadata -> embedded files and palette details.

**Damaged:** `xxd` first and last bytes -> validate magic/header -> decoder errors -> repair on copy, verify the recovered image.

**When you extract something:** `file extracted.bin` -> `strings`/`xxd`/`binwalk` -> unzip or inspect depending on type. Always treat extracted files as a **new forensic challenge**.

## 10. Prepare tonight (no internet reliance tomorrow)

```bash
for tool in file stat sha256sum strings xxd exiftool binwalk pngcheck \
            steghide stegseek zsteg magick identify zbarimg unzip 7z; do
    if command -v "$tool" >/dev/null 2>&1; then
        printf 'OK      %s\n' "$tool"
    else
        printf 'MISSING %s\n' "$tool"
    fi
done

ls -lh /usr/share/wordlists/rockyou.txt* 2>/dev/null
```

Use your distribution's package manager and official project documentation for missing tools before the event. `zsteg` is a Ruby tool, `stegseek` has official release binaries/deb builds. Some tools depend on how your distro packages them.

**Important pitfalls:** Do not upload competition evidence to third-party sites unless rules permit it; offline local analysis is safer. Never execute unknown extracted binaries just to see what they do. Don't edit the original. Steg/metadata false positives happen; validate outputs.

---

**Verified tool references:**
- Steghide: https://manpages.debian.org/trixie/steghide/steghide.1.en.html
- Stegseek: https://github.com/RickdeJager/stegseek/blob/master/README.md
- zsteg: https://github.com/zed-0xff/zsteg/blob/master/README.md
- ExifTool: https://exiftool.org/exiftool_pod.html
- pngcheck: https://www.libpng.org/pub/png/apps/pngcheck.html
- Binwalk: https://github.com/ReFirmLabs/binwalk
- ImageMagick: https://usage.imagemagick.org/anim_basics/
