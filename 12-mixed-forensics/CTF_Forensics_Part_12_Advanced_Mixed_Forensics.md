# CTF Forensics — Part 12: Advanced & Mixed Forensics

**Offline capstone field guide · firmware · Android · custom formats · damaged files · timestamps · cross-artifact correlation**

This is the last of a 12-part CTF forensics series. It is meant for authorized challenge material, synthetic evidence, or devices/images you are allowed to examine. It teaches *how to choose the next tool*, not only how to run a command. All bundled evidence is synthetic and deliberately harmless. Command behavior can vary with tool version and image format. Inspect help (`--help`) when flags differ.

## Contents

1. Field workflow and evidence hygiene
2. Identifying firmware and embedded-device artifacts
3. Extracting firmware and embedded filesystems
4. Firmware data, configs and embedded software
5. Mobile/Android artifact triage
6. APKs, SQLite, and app storage
7. Android timestamps and live ADB limitations
8. Unknown/custom binary formats
9. Endianness, TLV, XOR, compression, CRC
10. Damaged, disguised and partially recovered files
11. Metadata conflicts and timestamp normalization
12. Correlating disk, RAM, network, web and mobile evidence
13. Multi-stage investigation worked example
14. Seven offline CTF practical challenges
15. Walkthrough methods and answer discipline
16. Decision tree covering all twelve parts
17. Time-budgeted competition workflow
18. Tools, setup, troubleshooting and limitations
19. Command reference by task
20. Sources and further offline preparation

---

## 1. Field workflow and evidence hygiene

When you receive `unknown.bin`, a phone extraction folder, or a mixed bag of logs and captures:

```bash
mkdir -p work output
cp -- unknown.bin work/unknown.bin
sha256sum unknown.bin work/unknown.bin
file -k work/unknown.bin
stat work/unknown.bin
od -Ax -tx1 -N 128 work/unknown.bin
strings -a -t x work/unknown.bin | head -60
```

Keep the original and investigate a copy. `sha256sum` helps verify that copies did not change. `file -k` continues searching for matches instead of stopping after its first. Signatures suggest formats; they do not prove that a complete object is present. `od` works even if `xxd` is missing.

Create an evidence notebook:

```bash
printf 'Artifact | Time UTC | Evidence | Confidence | Interpretation\n' > timeline.txt
sha256sum work/* > initial_hashes.txt
find work -type f -print0 | xargs -0 -r file > file_types.txt
```

Use confidence labels: **observed** (directly present), **derived** (e.g., decoded Base64), **hypothesized** (plausible but unproven). A matching IP or filename does *not* alone prove the same actor or device.

### Do not accidentally change evidence

- Don't execute unknown ELF, APK, macro, shell script, or firmware images as a way to identify them.
- Don't `mount` writable, `fsck` the original, rewrite an image header in place, or modify a source SQLite database.
- Do not trust archive paths. A malicious ZIP may contain `../` or absolute paths. List before extracting, and use a disposable destination.
- Work locally and offline whenever permitted by the challenge rules.
- Malware-like executables should be inspected statically or in a suitable isolated lab, not on your primary workstation.

---

## 2. Firmware and embedded-device artifacts

Firmware is not one universal file format. A vendor update may contain a header, checksums, a bootloader, a kernel, a device tree, one or more compressed root filesystems, and padding:

```text
[ vendor header ][ bootloader ][ kernel ][ DTB ][ squashfs / UBIFS ][ config ][ padding ]
       ^                 ^                     ^
   not standardized   often compressed     signatures at nonzero offsets
```

Common objects: raw `*.bin`/`*.img`, U-Boot `uImage`/FIT, SquashFS (`hsqs` when little-endian), CramFS, JFFS2, UBI/UBIFS, YAFFS, ext4, TAR/GZIP, LZMA/XZ. A `*.bin` extension conveys little. An ESP32 flash dump can contain bootloader/partition table/app/NVS partitions; the partition table and flash layout are device-specific.

### Triage

```bash
file firmware.bin
od -Ax -tx1 -N 128 firmware.bin
strings -a -t x firmware.bin | grep -iE 'linux|u-boot|squashfs|ubifs|kernel|version'
binwalk firmware.bin
binwalk -E firmware.bin    # entropy scan; rendering/output varies across Binwalk versions
```

`binwalk -e firmware.bin` attempts extraction; `binwalk -Me firmware.bin` adds recursive examination. Binwalk 2 and 3 output/extraction behavior can vary; extraction often depends on installed utilities. Check `binwalk --help` and inspect its actual output directory.

**Entropy is a clue, not proof:** high entropy might mean compressed, encrypted, or naturally noisy data. Low entropy might mean ASCII configuration or zero padding.

### Spot important signatures

| Bytes / location | Candidate | Nuance |
|---|---|---|
| `1f 8b 08` at start | gzip | Search beyond byte 0 in combined firmware |
| `fd 37 7a 58 5a 00` | xz | One of several compressed-stream formats |
| `50 4b 03 04` | ZIP local entry | May be embedded, incomplete, or false positive |
| `68 73 71 73` (`hsqs`) | SquashFS | Often little-endian signature |
| `7f 45 4c 46` | ELF | Architecture still needs checking |
| `d0 0d fe ed` | Device-tree blob (DTB) | May be embedded in firmware |
| `27 05 19 56` | Legacy U-Boot uImage | FIT images have different structure |
| `ANDROID!` | Android boot image (legacy/common) | Boot image versions vary |

Some signatures can occur accidentally in unrelated data. Validate by parsing or extracting and checking contents.

---

## 3. Carving firmware and embedded filesystems

Suppose Binwalk says a gzip member begins at **decimal byte offset 4096**. Carve only from a *copy*:

```bash
dd if=firmware.bin of=payload.gz bs=1 skip=4096 status=none
file payload.gz
gzip -t payload.gz
gzip -dc payload.gz | tar -tvf -
mkdir -p rootfs
gzip -dc payload.gz | tar -xvf - -C rootfs
```

If the image includes bytes after the gzip member, gzip or your archive parser may warn about trailing data. To identify precise stream boundaries, use a format-aware parser. A `dd` offset is measured in **bytes**; contrast with Sleuth Kit `-o` partition offsets, typically measured in image sectors (Part 4).

### Common embedded filesystem utilities

```bash
unsquashfs -s rootfs.squashfs              # inspect superblock
unsquashfs -l rootfs.squashfs              # list contents
unsquashfs -d unpacked rootfs.squashfs     # unpack

ubireader_display_info flash.ubi           # if UBI reader is installed
ubireader_extract_files flash.ubi          # if format is recognized

# U-Boot image information, when uboot-tools is installed
mkimage -l firmware.uimg

# Analyze a device tree binary when installed
dtc -I dtb -O dts -o tree.dts board.dtb
```

`unsquashfs`, `ubireader`, `mkimage`, and `dtc` are independent optional tools. Some formats need specialized extractors or proprietary knowledge; don't assume automatic extraction always works.

### Firmware configuration forensics

After extraction, look for firmware version and configuration data:

```bash
find rootfs -type f | head -100
grep -rInaE 'password|token|secret|api[_-]?key|flag\{' rootfs 2>/dev/null
find rootfs -type f \( -name '*.conf' -o -name '*.json' -o -name '*.xml' \)
find rootfs -type f -perm /111 -exec file {} +
find rootfs -type l -ls
```

On untrusted evidence, a `grep` hit is a lead; verify context before concluding it is a real credential or flag. Do not attempt to use recovered credentials on live systems you do not own.

### ESP32 / IoT-flash-specific thinking

An IoT dump might contain a partition table, bootloader, app images, NVS records, SPIFFS/LittleFS files, certificates and device logs. Identify board, flash size, SDK/IDF version and partition layout when supplied. Treat a `*.bin` as raw bytes until layout is established. Avoid flashing unknown images to real hardware. UART logs can provide firmware version, memory map, offsets or hints about obfuscation.

---

## 4. Android and mobile forensics: what the artifact actually is

A folder labeled `android_backup` may be a logical export, `adb bugreport`, APK directory, filesystem extraction, encrypted phone image, or third-party app backup. **Know the acquisition type before expecting artifacts.** An `.ab` from the old `adb backup` mechanism is not the same as a full filesystem image, and `adb backup` has been deprecated since Android 12 with highly limited coverage on modern devices.

Useful locations in extracted device data (exact paths vary by OS version, vendor, user ID and app):

```text
/data/user/0/<package>/databases/             # app-private SQLite
/data/user/0/<package>/shared_prefs/           # XML preferences
/data/user/0/<package>/files/                  # app-private files
/data/user_de/0/...                            # device-encrypted data
/data/user/0/com.android.chrome/.../History    # Chromium profile, when available
/data/user_de/0/com.android.providers.telephony/databases/mmssms.db
/data/user/0/com.android.providers.contacts/databases/contacts2.db
/sdcard/Download/                             # shared storage (not every app's private data)
```

Don't treat paths as guaranteed. `mmssms.db` reflects SMS/MMS provider data; RCS and encrypted messengers can use different app-owned databases. `contacts2.db` often includes contacts and related tables. Modern Android storage encryption and app sandboxing can prevent direct acquisition.

### Offline extraction triage

```bash
find android_extract -type f | head -100
find android_extract -iname '*.db' -o -iname '*.sqlite' -o -iname '*History'
find android_extract -path '*/shared_prefs/*'
find android_extract -name '*.xml' -o -name '*.json'
find android_extract -iname '*-wal' -o -iname '*-shm'
```

### APK analysis (read-only)

An APK is ZIP-based, but Android's `AndroidManifest.xml` is commonly binary XML, so plain `cat` may not be legible.

```bash
file suspect.apk
unzip -l suspect.apk | head -80
unzip -p suspect.apk assets/config.json 2>/dev/null
aapt dump badging suspect.apk             # if Android build-tools installed
apksigner verify --verbose suspect.apk    # signature validity, if installed
apktool d suspect.apk -o suspect_unpacked # if installed; no app execution
```

`apksigner verify` verifies signing; it doesn't prove an app is benign. Do not mistake a simple ZIP renamed `.apk` for an installable APK: it may lack a valid manifest, resources, DEX, or signature.

---

## 5. Android SQLite, XML and timeline commands

Always discover schema first; sample rows are not universal schemas:

```bash
sqlite3 -readonly mmssms.db '.tables'
sqlite3 -readonly mmssms.db '.schema sms'
sqlite3 -readonly mmssms.db 'SELECT * FROM sms LIMIT 3;'
```

A common `sms` table has `address`, `body`, `date`, and `type`:

```bash
sqlite3 -header -column -readonly mmssms.db \
  "SELECT address,body,datetime(date/1000.0,'unixepoch') AS utc,type FROM sms ORDER BY date;"
```

`date` in SMS often uses **Unix milliseconds**. MMS `pdu.date` can use **Unix seconds**. Inspect individual tables and documentation, not just one rule.

For a common Chromium `History` schema:

```bash
sqlite3 -readonly History '.schema urls'
sqlite3 -header -column -readonly History \
  "SELECT url,datetime(last_visit_time/1000000.0-11644473600,'unixepoch') AS utc FROM urls ORDER BY last_visit_time;"
```

Chromium's Windows/WebKit-style timestamp uses **microseconds since 1601-01-01 UTC**. Firefox usually uses **microseconds since 1970-01-01 UTC**, and many mobile applications use milliseconds since 1970. Some apps store text timestamps or local time instead. Check schema and sample values.

### WAL / sidecars

If `app.db-wal` or `app.db-shm` exists, keep it together with `app.db` when you copy the evidence. Uncheckpointed committed transactions may exist in the WAL. To ensure reliable reconstruction without touching the original, work with a copied directory and use SQLite there:

```bash
mkdir -p workdb
cp -- app.db app.db-wal app.db-shm workdb/  # only if these actually exist
sqlite3 -readonly workdb/app.db '.tables'
```

**Caution:** SQLite's `immutable=1` flag ignores normal change detection and may not incorporate active WAL state as expected. Use a coherent copied snapshot for WAL investigations, not a casually isolated main database.

### Shared preferences

```bash
grep -rInaE 'flag|note|token|sync|last_' android_extract/data/user/0/*/shared_prefs/
```

XML values may be strings, base64, numbers, booleans, timestamps or encoded blobs. A local preference is evidence of stored data, not proof it was submitted to a server.

---

## 6. Live ADB: what's possible and what's not

For **your own device or an authorized lab** with debugging enabled:

```bash
adb devices -l
adb shell getprop ro.build.version.release
adb shell getprop ro.product.model
adb shell pm list packages -3
adb logcat -d -v threadtime > logcat.txt
adb bugreport bugreport.zip
adb pull /sdcard/Download/ downloaded_files/
```

`adb shell run-as org.example.debuggable` normally only works for an app marked **debuggable**. On an ordinary unrooted phone, `adb pull /data/user/0/...` generally does **not** permit access to private app data. Offline challenge bundles often already contain copies of those files; their existence is not evidence that stock ADB could extract them.

`adb backup` is a historical, deprecated method with inconsistent modern coverage. Avoid promising that it will recover current private app data.

---

## 7. Custom binary formats: never guess the byte layout

Inspect the first bytes and reason about fields:

```bash
file unknown.dat
od -Ax -tx1 -N 96 unknown.dat
strings -a -t x unknown.dat | head -40
python3 tools/inspect_binary.py unknown.dat
```

Most custom formats have some combination of **magic**, version, flags, lengths, offsets, records, payload, and checksum. You must know whether values are little-endian or big-endian and which bytes are included in a checksum.

### Python `struct` in one minute

```python
from pathlib import Path
import struct
b = Path('capture.kur0').read_bytes()
magic, version, flags, header_len, size, crc = struct.unpack_from('<4sBBHII', b, 0)
print(magic, version, flags, header_len, size, hex(crc))
```

`<` means little-endian; `>` means big-endian. `B`=unsigned byte, `H`=unsigned 16-bit integer, `I`=unsigned 32-bit integer, `Q`=unsigned 64-bit integer, `4s`=four literal bytes. `struct.unpack_from()` reads without slicing an intermediate array. Check boundaries before using values from an unknown file.

### KUR0 example (the supplied exercise)

The file's note specifies:

```text
0..3    magic = KUR0
4       version, u8
5       flags, u8
6..7    header_size, u16 little-endian
8..11   payload_size, u32 little-endian
12..15  CRC32 of decoded plaintext, u32 little-endian
16..    stored data (for header_size = 16)
```

A decoder should validate lengths, remove the XOR layer **before** zlib decompression, then compare CRC32 on the decoded plaintext:

```python
import struct, zlib
from pathlib import Path
raw = Path('capture.kur0').read_bytes()
magic, version, flags, hlen, n, expected = struct.unpack_from('<4sBBHII',raw)
assert magic == b'KUR0' and 16 <= hlen <= len(raw)
assert hlen + n <= len(raw)
payload = raw[hlen:hlen+n]
if flags & 1:
    payload = bytes(c ^ 0x5A for c in payload)
if flags & 2:
    payload = zlib.decompress(payload)
actual = zlib.crc32(payload) & 0xffffffff
assert actual == expected, 'CRC mismatch'
print(payload.decode('utf-8', errors='replace'))
```

The KUR0 format is invented for this packet. Do not apply its header layout to other unrelated files.

### CRC32 and cryptographic hashes

CRC32 checks accidental corruption; it is not a cryptographic signature. A maliciously modified object can have a recomputed CRC. SHA-256 supports evidence integrity comparison but does not establish who created the artifact.

---

## 8. TLV records, embedded NVS and endian traps

A common record design is **Type–Length–Value (TLV)**. In the supplied `NV12` sample:

```text
magic: 4 bytes 'NV12'
record_count: u16 little-endian
for each record:
  type: u8
  length: u16 little-endian
  value: length bytes
  crc32: u32 little-endian over [type,length,value]
```

Use the bundled parser:

```bash
python3 tools/nvs_records.py practice/case_07_iot_nvs/nvs_partition.bin
```

It prints record offsets, lengths, hex payloads and CRC verdicts. The UART log contains the hint needed to interpret the obfuscated record. Bytes interpreted with the wrong endian order can turn `17` into `4352`; validate lengths against the file size before trusting them.

### Bitwise operations often needed in embedded forensics

```python
flags = 0x03
if flags & 0x01: print('XOR stage present')
if flags & 0x02: print('compressed stage present')
byte = 0x4F
print(byte ^ 0x33)   # reversible XOR
```

Don't blindly XOR an entire firmware file because an arbitrary substring looks encoded. First establish a plausible framing or key clue.

---

## 9. Damaged and disguised file recovery

First distinguish between a bad **filename**, a bad **header**, a truncated **footer**, and corrupted **payload**. Each calls for a different repair.

| Observation | Try first | Caveat |
|---|---|---|
| `.png` file reports ZIP | `file`, `unzip -l` | Extension can lie |
| PNG fails immediately | Inspect first 8 signature bytes | CRC/payload may still be corrupt |
| ZIP missing central directory | `zip -F`, `zip -FF`, local-header carving | Recovery not guaranteed |
| JPEG missing EOI `ff d9` | Carve valid portion, inspect marker structure | Trailing bytes are not always malicious |
| PDF won't open | `pdfinfo`, `qpdf --check`, `pdf-parser.py` | Encryption/corruption possible |
| Gzip error | `gzip -t`, inspect header/CRC/stream | Incomplete data may be unrecoverable |
| Unexpected junk prefix | Signature scan + carve at verified offset | Carved object may rely on original header |
| Sparse or zero-filled file | `stat`, hexdump, entropy, `du` | May be sparse disk evidence |

### Repair PNG header on a copy

A valid PNG signature is:

```text
89 50 4e 47 0d 0a 1a 0a
```

For the bundled challenge, the first four bytes are overwritten, so fix precisely those four bytes *on a copy*:

```bash
cp damaged_picture.dat repaired.png
printf '\211PNG' | dd of=repaired.png bs=1 count=4 conv=notrunc status=none
file repaired.png
```

`conv=notrunc` ensures the file is not truncated by `dd`. This only works because the remainder of the practice file is known to be intact. Overwriting a header at random will not repair missing or damaged compressed data.

### Embedded ZIP/PDF/file carving

```bash
# Signature scan in arbitrary bytes
python3 tools/inspect_binary.py suspect.bin
# Find ZIP local headers (GNU grep; binary-safe extraction of byte offsets)
grep -aob $'PK\003\004' suspect.bin
# Copy from known DECIMAL byte offset
OFFSET=4096
dd if=suspect.bin of=carved.bin bs=1 skip="$OFFSET" status=none
file carved.bin
```

A detected signature is not necessarily the beginning of a valid full file. Verify using the actual parser (`gzip -t`, `unzip -t`, `pdfinfo`, etc.).

---

## 10. Metadata inconsistencies: creation time isn't a single truth

You may find **EXIF capture time**, filesystem modification time, ZIP member time, camera wall clock, email Date, HTTP access time and systemd journal time. They may disagree without being fraudulent.

```bash
exiftool -time:all -a -G0:1 -s camera47.jpg
stat camera47.jpg
TZ=UTC stat -c '%y %n' camera47.jpg
sha256sum camera47.jpg
```

EXIF `DateTimeOriginal` is often a wall-clock timestamp **without timezone**. The original device's clock might be wrong; copied/exported files may have rewritten filesystem times; system logs may have explicit time zones. Never claim an EXIF date is UTC unless the data or external context supports it.

### Python UTC conversion example

```python
from datetime import datetime, timezone
# Camera was configured UTC+02, its wall-clock was 14:15:
from datetime import timedelta
cam = datetime(2026,11,19,14,15,tzinfo=timezone(timedelta(hours=2)))
print(cam.astimezone(timezone.utc).isoformat())  # 12:15Z

# Apache log with +0100:
http = datetime.strptime('19/Nov/2026:13:16:00 +0100','%d/%b/%Y:%H:%M:%S %z')
print(http.astimezone(timezone.utc).isoformat()) # 12:16Z
```

The metadata exercise has a copy-host mtime at 12:30 UTC, **after** the capture and web request. It does not prove when the photo was first created on the camera. Normalize all sources before sorting.

### Artifact consistency matrix

| Source | Timestamp examples | Typical risk |
|---|---|---|
| EXIF DateTimeOriginal | `2026:11:19 14:15:00` | Often no timezone |
| HTTP log | `19/Nov/2026:13:16:00 +0100` | Offset must be honored |
| Linux syslog | `Nov 19 10:02:00` | Usually no year or zone |
| SQLite SMS | 1795087800000 | Often Unix milliseconds |
| SQLite Chromium history | large 17-digit number | Microseconds since 1601 |
| EVTX | `SystemTime=...Z` | Usually UTC; event details can have other clocks |
| Filesystem | `stat` mtime/ctime | Copying and extraction affect values |
| PCAP | Packet capture epoch time | Capture machine clock can drift |

For Linux, `ctime` is inode **status-change time**, not creation time. `Birth`/`btime`, where available, is a separate property.

---

## 11. Cross-source investigation: build a timeline of *evidence*, not assumptions

Mixed forensics becomes much easier when you use one sheet with columns:

```text
UTC timestamp           host/source      actor / identifier     observed fact         confidence
2026-11-19T10:02:00Z    auth.log         198.51.100.23          Accepted SSH           observed
2026-11-19T10:03:00Z    traffic.pcap    192.0.2.10            DNS query              observed
2026-11-19T10:04:00Z    Chrome History  local profile         URL visited            observed
```

The DNS source here is an internal host, not the SSH remote IP. Correlation by proximity alone doesn't prove that the SSH user generated DNS traffic. In a CTF the file bundle and question may establish the intended relationship; in real investigations, seek process/PID, username, hostname, session, network flow, or other linkage.

### Cross-artifact pivots

- **File hash** across browser download, filesystem, email attachment and archive member.
- **Exact hostname/domain** across DNS, browser history and application logs.
- **Process ID and parent** from Windows logs/memory; command line may identify the file or URL.
- **Username/session** linking SSH authentication, `sudo`, shell history and created files.
- **Inode/path** linking disk artifacts and deleted files.
- **Timestamp plus stable identifier** linking multiple sources; timestamp alone is weak.

### Filter to your timeframe

```bash
# Linux logs, only a crude example; normalize locale and missing year separately
grep 'Nov 19 10:' auth.log
# Network PCAP
(tshark -r traffic.pcap -Y 'dns' -T fields -e frame.time_epoch -e ip.src -e dns.qry.name) 2>/dev/null
# Browser history
sqlite3 -readonly History 'SELECT url,last_visit_time FROM urls;'
```

If `tshark` isn't installed, the pack includes a minimal classic-PCAP DNS parser for the synthetic exercise:

```bash
python3 tools/pcap_dns.py practice/case_06_cross_source/traffic.pcap
```

This helper intentionally supports **Ethernet + IPv4 + UDP DNS in classic PCAP** only, not pcapng, IPv6, VLANs, TCP-reassembled DNS, or arbitrary compression/pointers beyond what it can parse. Use Wireshark/TShark for real-world captures.

---

## 12. Worked multi-stage example: correlate three hidden fragments

Open `practice/case_06_cross_source/`. The data is split across four objects:

```bash
cat practice/case_06_cross_source/auth.log
python3 tools/pcap_dns.py practice/case_06_cross_source/traffic.pcap
sqlite3 -readonly practice/case_06_cross_source/History '.tables'
tar -tzf practice/case_06_cross_source/downloaded_package.tar.gz
```

The first step is **timeline**, not flag guessing. Identify the SSH event, DNS query, browser visit, and archive contents in UTC order. Then identify three labeled fragments:

1. DNS leftmost label is Base32; decode it after restoring required `=` padding.
2. Chromium URL has a `part2=` parameter with Base64; decode it.
3. The TAR contains a `part3=` text record.

Only after establishing the sequence, concatenate `part1` + `part2` + `part3`. The solution file gives the exact commands and expected result. The flag is deliberately split so no single file contains the complete answer.

```python
# Useful reusable Base32 and Base64 helper
import base64
s = 'BASE32_WITHOUT_PADDING'
s += '=' * (-len(s) % 8)
# print(base64.b32decode(s.upper()))
```

---

## 13. The seven synthetic practice challenges

All problems live under `practice/`. Solutions live separately under `solutions/`; don't open them until you try the exercises.

| Case | Evidence | Goal | Parts combined |
|---|---|---|---|
| 01 | `router_update.bin` | Carve a gzip-TAR from synthetic firmware; decode a config note | firmware + carving + Base64 |
| 02 | Android directory tree | Join SMS, Chromium history and app preferences into a UTC sequence | Android + SQLite + XML |
| 03 | `capture.kur0` | Parse little-endian header; XOR, zlib, CRC32 | binary + XOR + compression |
| 04 | Damaged PNG bytes | Restore magic on a copy; view embedded text | hex + image repair |
| 05 | JPEG, clock notes, access log | Normalize EXIF/HTTP/mtime; decode URL-safe Base64 | metadata + logs + encoding |
| 06 | Auth log + PCAP + History + TAR | Recover three-part flag and timeline | logs + network + browser + archive |
| 07 | UART log + NVS binary | Validate TLV/CRC; decode one obfuscated value | embedded logs + binary records |

### Case 01 — firmware image

`binwalk` may locate a gzip stream; if not installed, inspect magic offsets with `tools/inspect_binary.py` or a short Python byte search. Extract from the offset; decompress into TAR. Then inspect `etc/device.conf`.

### Case 02 — Android app data

Do *not* attempt to run `adb` against these files; they are an already-extracted synthetic directory tree. Open `mmssms.db` and `History` as SQLite, parse `settings.xml`, convert stored timestamps to UTC and reconstruct the two-part flag.

### Case 03 — bespoke file format

Read `format_card.txt`; `KUR0` is not a recognized public standard. The required structure is intentionally documented. Decode, validate size and CRC, and recover the flag.

### Case 04 — damaged PNG

`file` may not recognize the corrupted signature. The challenge note says the first **four** bytes were replaced. Inspect bytes 4–7 and restore precisely the first four bytes to a copy.

### Case 05 — timestamp confusion

The camera wall clock is UTC+02 and the web log is +01. Determine three times in UTC and decode the URL-safe note; explain the difference between capture and filesystem mtime.

### Case 06 — source correlation

Use the PCAP DNS parser if TShark isn't installed. The DNS label, browser URL and TAR each hold one fragment. Reconstruct timing but avoid asserting unsupported attacker attribution.

### Case 07 — embedded NVS records

The UART log documents the synthetic TLV layout. The bundled parser verifies the records' CRC32; use the hint to reverse the obfuscation on type 2.

---

## 14. Offline investigation tools bundled with this pack

| File | Purpose | Dependencies |
|---|---|---|
| `tools/inspect_binary.py` | Read-only magic scanning, entropy estimate, printable strings | Python standard library |
| `tools/pcap_dns.py` | Inspect simple classic-PCAP DNS packet questions | Python standard library |
| `tools/nvs_records.py` | Parse and CRC-check synthetic NV12 records | Python standard library |
| `tools/verify_pack.py` | Check SHA-256 list after ZIP extraction | Python standard library |

All Python scripts provided in this pack are designed for offline analysis, do not contact external services, and do not modify the evidence files. The parsers are educational and deliberately minimal, not general-purpose forensic suite replacements.

---

## 15. The all-twelve-parts decision tree

The standalone `CTF_Forensics_All_12_Parts_Decision_Tree.md` file contains a printable version. Core logic:

```text
UNKNOWN EVIDENCE
  |
  +-- Single file? --> file + signatures + metadata + strings + magic offsets
  |     |-- PNG/JPEG/GIF ----------> Part 1: image stego/metadata
  |     |-- Unknown binary --------> Part 2: Linux file-analysis commands
  |     |-- PCAP/PCAPNG -----------> Part 3: network/streams/protocols
  |     |-- Disk image ------------> Part 4: partitions/filesystem/deleted files
  |     |-- RAM image -------------> Part 5: Volatility/symbols/processes
  |     |-- SQLite/browser --------> Part 6: DB/profile/WAL
  |     |-- Archive/compression ---> Part 7: nested/encrypted/carved
  |     |-- WAV/MP3/FLAC/video ----> Part 8: spectrum/channels/frames
  |     |-- EVTX/syslog/access ----> Part 9: logs and chronology
  |     |-- PDF/Office/EML/Git ----> Part 10: document/mail/version history
  |     |-- Obfuscated text -------> Part 11: decode/XOR/hash/magic bytes
  |     `-- Firmware/APK/custom ---> Part 12: multi-source and custom parsing
  |
  `-- Multiple artifacts? --> inventory, hash, timeline, pivot identifiers,
                              use relevant parts, corroborate before concluding.
```

Repeat the **identify → isolate → decode/extract → identify again** loop after every successful extraction. A firmware image may contain a TAR, containing a database, containing Base64, with a flag inside.

---

## 16. Competition time allocation

If time is tight, a practical rhythm is:

| Time | Action |
|---|---|
| First 2 min | Read question and inspect extensions, file sizes, `file` and metadata |
| Next 3 min | Identify structure, locate signatures and important timestamps |
| Next 5–10 min | Choose one hypothesis, extract/decode, inspect resulting artifacts |
| Next 5 min | Correlate findings and verify flag formatting |
| If stuck | Reassess assumptions: format? byte offset? endianness? timezone? WAL? |

Don't spend 30 minutes brute-forcing a `.bin` if the first 16 bytes are a custom header telling you how to parse it. Don't assume data is encrypted when it may be compressed. Don't assume text is meaningful because it is printable.

For late-CTF partial progress: record *exact command*, file hash, offset, decoded transformation and the reason you believe the output. Your own logs are an offline memory aid.

---

## 17. Tools to verify before the competition

```bash
for tool in file strings od sha256sum grep find awk sed tar gzip unzip \
  python3 sqlite3 exiftool binwalk unsquashfs ubireader_extract_files \
  tshark ffprobe qpdf; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[OK] $tool"
  else
    echo "[missing] $tool"
  fi
done
```

Not all tools are required for every challenge. The pack's **synthetic exercise parsers** require only Python's standard library. Image viewing can be done with your ordinary local image viewer; the damaged PNG repair itself uses `cp`, `printf` and `dd`.

### Common errors and exact fixes

- **`binwalk -e` finds nothing:** check magic manually, install external extractors, inspect raw bytes, verify the data isn't encrypted or truncated. Binwalk version changes can alter flags/output.
- **`unsquashfs` cannot unpack:** perhaps this is not SquashFS, the compression variant is unsupported, or the image begins at a nonzero offset. Validate signature and carve carefully.
- **`sqlite3` database locked / missing rows:** duplicate the complete database with any `-wal`/`-shm` sidecars, then inspect the copy read-only.
- **`adb pull` returns permission denied:** app-private data is protected on normal unrooted Android; use a legitimately supplied forensic acquisition instead.
- **`struct.error` or giant parsed length:** confirm header position, endian, signedness and file length. Validate bounds before processing.
- **`zlib.error`:** ensure the correct stage order; zlib has wrappers unlike raw DEFLATE, gzip, and xz.
- **PNG repaired but still corrupt:** header wasn't the only damage; chunk CRC or compressed data may also be wrong.
- **Timeline out of order:** convert local wall clocks and service timestamps to UTC; note clock drift and missing time zones.
- **PCAP parser rejects file:** provided helper is *only* for classic Ethernet/IPv4/UDP DNS; switch to Wireshark/TShark for general captures.

---

## 18. Important command families (fast lookup)

```bash
# Identify and hash
file -k unknown.bin
sha256sum unknown.bin
od -Ax -tx1 -N64 unknown.bin
strings -a -t x unknown.bin | head

# Firmware and nested data
binwalk unknown.bin
binwalk -Me unknown.bin
unsquashfs -l rootfs.sqsh

# Archive and carving
dd if=unknown.bin of=carved.gz bs=1 skip=4096 status=none
gzip -t carved.gz
tar -tzf bundle.tar.gz

# Android SQLite
sqlite3 -readonly mmssms.db '.tables'
sqlite3 -readonly History '.schema urls'

# App preferences
grep -rInaE 'flag|token|sync' extracted/data/user/0/

# Metadata and timestamps
exiftool -time:all -a -G0:1 -s photo.jpg
TZ=UTC stat -c '%y %n' photo.jpg

# Multi-source network clue
tshark -r traffic.pcap -Y 'dns' -T fields -e dns.qry.name

# Offline supplied helpers
python3 tools/inspect_binary.py unknown.bin
python3 tools/pcap_dns.py traffic.pcap
python3 tools/nvs_records.py nvs_partition.bin
```

---

## 19. Technical notes and trusted references

Check offline help/man pages for the installed versions of Binwalk, unsquashfs, SQLite, ExifTool and TShark. For installation-time research (not required to run this pack), reference material includes:

- Binwalk source and usage: https://github.com/ReFirmLabs/binwalk ; https://github.com/binwalk-ng/binwalk-ng
- SquashFS tools: https://kernel.googlesource.com/pub/scm/fs/squashfs/squashfs-tools/
- Android Debug Bridge and storage restrictions: https://developer.android.com/tools/adb ; https://developer.android.com/training/data-storage/app-specific
- Official Android APK signature checker: https://developer.android.com/tools/apksigner
- Python `struct`: https://docs.python.org/3/library/struct.html
- SQLite URI and WAL behaviors: https://www.sqlite.org/uri.html ; https://www.sqlite.org/wal.html
- ExifTool timestamps: https://exiftool.org/faq.html

The exact paths and sample schemas shown in the exercises are **synthetic**, although inspired by real categories of artifact. Real devices and firmware are not standardized enough for any one cheat sheet to serve as a universal parser.

---

## Final checklist before submitting a flag

- [ ] The output was derived from the provided evidence rather than a guess.
- [ ] I used the correct byte offset and endian convention.
- [ ] I validated file structure, decompression or checksums where possible.
- [ ] I normalized timestamps and distinguished wall-clock from UTC.
- [ ] I did not treat correlation as proof of causation.
- [ ] I inspected the next layer instead of assuming the first extracted data was the answer.
- [ ] The flag matches the competition's requested format exactly.

**End of Part 12.** You now have an investigative decision method covering the full 12-part forensics roadmap. Use the standalone decision-tree file and quick reference first during a timed challenge; return to the full guides only for unfamiliar formats or failures.
