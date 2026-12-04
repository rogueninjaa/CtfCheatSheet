# CTF Forensics — Part 12 Quick Reference

**Offline pocket guide: firmware, Android, custom binaries, corruption, timestamps, and cross-source correlation.** Work on copies of untrusted evidence. All sample offsets, filenames and IPs are illustrative.

## First-pass triage

```bash
mkdir -p work; cp -- artifact.bin work/
sha256sum artifact.bin work/artifact.bin
file -k artifact.bin
stat artifact.bin
od -Ax -tx1 -N 128 artifact.bin
strings -a -t x artifact.bin | head
python3 tools/inspect_binary.py artifact.bin
```

## Recognition

| Magic / clue | Investigate |
|---|---|
| `1f 8b 08` | gzip; `gzip -t`, `gzip -dc` |
| `50 4b 03 04` | ZIP local file; `unzip -l`, `unzip -t` |
| `89 50 4e 47 0d 0a 1a 0a` | PNG; validate signature/chunks |
| `68 73 71 73` | SquashFS; `unsquashfs -s/-l` |
| `7f 45 4c 46` | ELF; `readelf -h`, `strings` |
| `d0 0d fe ed` | Device tree blob; `dtc -I dtb -O dts` |
| `27 05 19 56` | Legacy U-Boot image; `mkimage -l` |
| `SQLite format 3` | SQLite database; inspect schema |
| `KUR0`, `NV12` | Custom synthetic practice formats |

## Firmware

```bash
binwalk firmware.bin
binwalk -Me firmware.bin          # extraction and recursive scanning; installed version matters
binwalk -E firmware.bin           # high/low entropy heuristic
# Decimal byte offset from signature scan
OFFSET=4096
dd if=firmware.bin of=carved.gz bs=1 skip="$OFFSET" status=none
gzip -t carved.gz
gzip -dc carved.gz | tar -tvf -
unsquashfs -l rootfs.sqsh
unsquashfs -d rootfs rootfs.sqsh
ubireader_extract_files flash.ubi # optional tool for appropriate UBI/UBIFS image
```

## Android acquisition limitations

- App-private paths are usually not readable using ordinary `adb pull` on unrooted production phones.
- `adb backup` is deprecated and not a substitute for a full filesystem image.
- Android file trees and schemas vary by version/vendor/app. Supplied CTF dumps may already contain private data.

```bash
# When permitted on an authorized device:
adb devices -l
adb shell getprop ro.build.version.release
adb shell pm list packages -3
adb bugreport report.zip
adb logcat -d -v threadtime > logcat.txt

# On already-acquired data:
find evidence -iname '*.db' -o -iname '*History' -o -iname '*-wal'
sqlite3 -readonly mmssms.db '.schema sms'
sqlite3 -readonly mmssms.db 'SELECT address,body,datetime(date/1000.0,"unixepoch") FROM sms;'
sqlite3 -readonly History 'SELECT url,datetime(last_visit_time/1000000.0-11644473600,"unixepoch") FROM urls;'
grep -rIna 'token\|flag\|secret' evidence/data/user/0/*/shared_prefs/
```

SMS often Unix **milliseconds**, Chromium History **microseconds since 1601**. Keep SQLite DB with matching WAL/SHM sidecars before analysis.

## Custom binary formats

```python
from pathlib import Path
import struct,zlib
b=Path('file.bin').read_bytes()
print(b[:32].hex(' '))
# '<' little endian; '>' big endian
magic,version,flags,hlen,n,crc=struct.unpack_from('<4sBBHII',b)
assert 16 <= hlen <= len(b) and hlen+n <= len(b)
payload=b[hlen:hlen+n]
if flags & 1:payload=bytes(x^0x5A for x in payload)
if flags & 2:payload=zlib.decompress(payload)
assert zlib.crc32(payload)&0xffffffff==crc
print(payload)
```

Do not use the KUR0 struct on arbitrary files; consult actual format documentation. For NVS synthetic records: `python3 tools/nvs_records.py nvs_partition.bin`.

## Header repair on *copy*

```bash
cp damaged_picture.dat repaired.png
printf '\211PNG' | dd of=repaired.png bs=1 count=4 conv=notrunc status=none
file repaired.png
```

This only repairs the **specific** practice file where the first four bytes were overwritten. General corruption can include missing data or broken CRCs. Never alter the only copy.

## Timestamp normalization

```bash
exiftool -time:all -a -G0:1 -s camera47.jpg
TZ=UTC stat -c '%y %n' camera47.jpg
# HTTP e.g. [19/Nov/2026:13:16:00 +0100]
python3 - <<'PY'
from datetime import datetime,timezone
x=datetime.strptime('19/Nov/2026:13:16:00 +0100','%d/%b/%Y:%H:%M:%S %z')
print(x.astimezone(timezone.utc))
PY
```

EXIF DateTimeOriginal often lacks a zone. Linux `ctime` is status change, **not creation**. PCAP capture clocks can drift.

## Multi-artifact workflow

```text
1. Inventory / hash every source
2. Detect formats and determine timestamp units
3. Convert to UTC; keep original source time too
4. List exact indicators: hashes, domains, paths, PID, user, session
5. Trace one artifact or process through related sources
6. Extract/decode each layer; re-run file/magic checks
7. Confirm with independent evidence; note uncertainty
8. Format the requested flag exactly
```

```bash
# Real PCAP when tshark is available
tshark -r traffic.pcap -Y dns -T fields -e frame.time_epoch -e ip.src -e dns.qry.name
# Limited offline helper for classic Ethernet/IP/UDP DNS only
python3 tools/pcap_dns.py traffic.pcap
# Inspect downloaded archive
tar -tzf downloaded_package.tar.gz
# Inspect Chrome history
sqlite3 -readonly History '.schema urls'
```

## Useful embedded tools in Part 12 ZIP

```bash
python3 tools/inspect_binary.py practice/case_01_firmware/router_update.bin
python3 tools/pcap_dns.py practice/case_06_cross_source/traffic.pcap
python3 tools/nvs_records.py practice/case_07_iot_nvs/nvs_partition.bin
python3 tools/verify_pack.py .
```

## Seven practice themes

1. Firmware → gzip TAR → Base64 configuration note
2. Android SMS + Chromium History + XML preferences
3. KUR0 binary: little-endian + XOR + zlib + CRC32
4. Broken PNG signature repair
5. EXIF vs web time zone vs filesystem mtime
6. Auth log + DNS PCAP + browser History + TAR
7. UART logs + NVS TLV + XOR

Use `CTF_Forensics_All_12_Parts_Decision_Tree.md` for the top-level category routing.
