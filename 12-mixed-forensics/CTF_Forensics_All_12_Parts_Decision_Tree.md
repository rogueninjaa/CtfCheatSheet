# CTF Forensics — Master Decision Tree (Parts 1–12)

**Offline one-stop triage sheet.** Choose the first plausible path, but rerun the tree after every extraction. Don't assume that file extensions, timestamps or filenames are trustworthy. Work on copies and record hashes.

```text
                                  UNKNOWN EVIDENCE
                                         |
                  +----------------------+---------------------+
                  |                                            |
              ONE FILE                                  MULTIPLE ARTIFACTS
                  |                                            |
    file -k / od -tx1 / strings / stat                inventory + sha256sum
                  |                                  determine time units
    +-------------+-------------+                       normalize to UTC
    |             |             |                        pivot on hash,
  recognized   binary blob    text-looking               domain, PID, path,
    format        unknown      or encoded                 user/session ID
    |             |             |                                |
    v             v             v                               v
    choose        inspect      Part 11                      apply relevant
    row           magic,       Base64/hex,                  parts and join
    below         offset,      ROT, XOR,                  verified timeline
                  layout       compression
                  |                                           |
             Part 12 custom                           flag or next artifact
             header / record
```

## File-type routing

| Evidence or symptom | Part | Best first checks | Next actions |
|---|---:|---|---|
| PNG, JPG, BMP, GIF | **1: Image/Stego** | `file`, `exiftool`, `zsteg`, `steghide`, `binwalk` | metadata, channels, signatures, appended archive |
| Unknown file, directory tree, Linux shell task | **2: Linux analysis** | `file`, `strings`, `xxd`/`od`, `find`, `grep` | identify type, search patterns, offsets, permissions |
| `.pcap`, `.pcapng`, network traffic | **3: Network** | Wireshark, `tshark -r`, protocol hierarchy | conversations, DNS, HTTP, streams, objects |
| `.dd`, `.img`, `.E01`, raw partitions | **4: Disk** | `mmls`, `fsstat`, `fls`, `mount` on copy | partition offsets, deleted inodes, carving |
| RAM memory dump | **5: Memory** | `vol -f FILE windows.info`, `windows.pslist` | pstree, netscan, cmdline, dumped objects |
| `.sqlite`, `History`, `places.sqlite`, browser profile | **6: Database** | `sqlite3 -readonly DB '.tables'` | schema, SQL, timestamps, WAL recovery |
| ZIP, RAR, 7z, TAR, gzip, nested container | **7: Archives** | `file`, `unzip -l`, `7z l`, `tar -tf` | extract, password candidates, nested layers |
| WAV/FLAC/MP3/MP4 | **8: Audio/video** | `ffprobe`, `soxi`, `exiftool`, spectrogram | Morse, DTMF, channels, embedded bytes, frames |
| auth.log, journal, EVTX, Sysmon, web logs | **9: Logs** | `grep`, `awk`, `journalctl`, EVTX parser | logon, process, IP, timestamp reconstruction |
| PDF, DOCX, XLSX, EML, `.git` | **10: Documents** | `pdfinfo`, `unzip -l`, `git log`, MIME parser | embedded files, macros, history, deleted objects |
| Base64, Base32, hex, ROT, XOR, hashes | **11: Encoding** | pattern recognition + `base64 -d`, `xxd -r -p` | reverse stages; distinguish hash vs encoding |
| Firmware, Android extraction, unusual magic, damaged data | **12: Advanced/mixed** | `binwalk`, `file`, `od`, SQLite, `struct` | parse custom fields, reconstruct multi-source incident |

## Binary recognition landmarks

```text
PNG      89 50 4E 47 0D 0A 1A 0A
JPEG     FF D8 FF
ZIP      50 4B 03 04 (local file header)
GZIP     1F 8B 08
PDF      25 50 44 46 2D (%PDF-)
ELF      7F 45 4C 46
SQLite   SQLite format 3\0
SquashFS 68 73 71 73 (little-endian hsqs)
DTB      D0 0D FE ED
PCAP     D4 C3 B2 A1 or A1 B2 C3 D4 (classic microsecond variants)
PCAPNG   0A 0D 0D 0A
```

These are candidate signatures, not proof of full healthy content. Search beyond offset zero for embedded formats.

## Decision points when stuck

**Does `file` recognize the format?** If no, inspect first 64 bytes, run signature scans and search for nonzero-offset archive/compression headers. Treat a random high-entropy block as unknown until you test a specific format.

**Did extraction reveal another object?** Apply `file`, `strings` and appropriate parser again; repeat until plain data, answer or a genuine dead end.

**Is the data encrypted or just encoded/compressed?** Look for clear framing, magic bytes, known compression signatures, reversible encodings, or a supplied key clue before brute-force attempts.

**Do time values disagree?** Determine epoch, unit, timezone, clock reliability, and whether the time marks capture, access, modification or copy. Convert to UTC with original preserved.

**Do two logs mention the same IP?** That is a lead, not guaranteed identity. Seek a stable join key (process/user/session/domain/hash) and corroboration.

**Why is SQLite missing data?** Look for the original `-wal` and `-shm` files, inspect schema and remember main DB copies can omit uncheckpointed changes.

**Why can't the firmware filesystem be mounted?** Confirm image type and offset; use a suitable extractor for SquashFS/UBIFS instead of assuming the bytes form ext4.

**Why can't Android private data be pulled?** Normal stock ADB cannot access arbitrary `/data/user/0/` app directories. Do not interpret this as evidence absence.

**Why did header repair fail?** Corruption may extend beyond magic bytes. Check length, structure, CRC and file trailer on a copy.

## The 90-second triage loop

```bash
file -k evidence
sha256sum evidence
stat evidence
od -Ax -tx1 -N 64 evidence
strings -a evidence | head -40
```

Then pick a **specific hypothesis**, not every tool in the arsenal. Record command and result. For an unknown binary, `binwalk` or a signature scanner can suggest offsets; for a folder, `find` and targeted `grep` are faster. Once you have evidence, validate the claimed flag rather than trusting one decoded string.

## Cross-source correlation template

| UTC | Source | Identifier | Observed fact | Confidence | Next pivot |
|---|---|---|---|---|---|
| 10:02:00 | SSH auth log | user, source IP | login accepted | observed | sudo/activity |
| 10:03:00 | DNS PCAP | hostname/domain | query observed | observed | DNS label decode |
| 10:04:00 | Browser History | URL/profile | URL visited | observed | download/archive |

**Interpretation warning:** Time proximity alone does not prove causation or attacker attribution.

## Final answer checklist

- [ ] Original evidence preserved and working copy verified
- [ ] Format, offset and structure confirmed
- [ ] Flag extraction can be reproduced with commands
- [ ] Data transformations performed in the correct order
- [ ] Timestamps converted carefully, without inventing a timezone
- [ ] Unsupported assumptions are labeled rather than asserted
- [ ] Exact flag prefix, suffix and case are correct

**Congratulations on completing all twelve forensics categories.** The Part 12 full guide covers firmware/mobile/custom binary methods, and the accompanying Part 12 offline pack provides seven multi-stage exercises to apply the decision tree.
