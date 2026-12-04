# CTF Forensics — Part 4: Disk & Filesystem Forensics

**Offline field guide | Ubuntu/Linux | Updated 20 November 2026**  
**Goal:** From an unfamiliar `.img`, `.dd`, `.raw`, or `.E01`, locate its filesystems, find suspicious and deleted files, extract their contents, and carve data that no longer has a filename.  
**Scope:** CTF/lab images you are authorized to analyze. Commands are written to avoid altering source evidence.

---

## 0. Emergency decision tree (start here)

```
GIVEN: unknown file
  |
  +-- file IMAGE; ls -lh IMAGE; sha256sum IMAGE
  |
  +-- E01 / EWF? -- ewfinfo IMAGE; ewfverify IMAGE
  |                   ewfmount IMAGE /mnt/ewf -> /mnt/ewf/ewf1
  |
  +-- RAW disk? ---- mmls IMAGE
  |                    |
  |                    +-- PARTITIONS: choose Start sector S
  |                    |      fls -r -p -o S IMAGE
  |                    |      fls -r -d -p -o S IMAGE   [deleted names]
  |                    |      icat -o S IMAGE INODE > recovered.bin
  |                    |      tsk_recover -o S IMAGE OUTDIR
  |                    |
  |                    +-- NO PARTITION TABLE? check if filesystem image
  |                           fsstat IMAGE; fls -r -p IMAGE
  |
  +-- File recovery fails? -- istat -o S IMAGE INODE
  |                            blkls -o S IMAGE > unallocated.bin
  |                            foremost -i unallocated.bin -o carved/
  |                            or photorec / carving by signature
  |
  +-- Extracted artifact? -- file; strings; exiftool; binwalk; xxd
  |
  +-- Flag hunt ------ grep -RnaE 'flag\{|CTF\{|secret|password' recovered/
```

**Three crucial facts:**
1. `mmls` reports partition offsets in **sectors**; Sleuth Kit `-o` is also in **sectors**.
2. `mount -o offset=...` expects **bytes**, not sectors.
3. Deleted filename ≠ recoverable file contents. File data may have been overwritten or its metadata pointers erased.

## 1. Know the image type

| Extension | Usually means | Start with | Caveat |
|---|---|---|---|
| `.dd`, `.raw`, `.img`, `.bin` | Raw byte-for-byte image, potentially full disk OR single partition | `file`, `mmls`, `fsstat` | Extension proves nothing |
| `.E01`, `.E02`... | Expert Witness / EWF compressed forensic image segments | `ewfinfo`, `ewfverify`, `ewfmount` | Use the first segment; preserve all segments |
| `.001`, `.002`... | Could be split raw image or a segmented evidence set | `file`, `ls -lh`, check naming | Not every `.001` is raw; don't blindly concatenate |
| `.vmdk`, `.vdi`, `.qcow2`, `.vhd(x)` | VM virtual disk format | `qemu-img info` | May rely on snapshot/backing files |
| `.iso` | Often optical media filesystem | `file`, `7z l`, `isoinfo` | ISO-9660/UDF rather than ext4/NTFS |
| `.ext4`, `.ntfs` | Commonly standalone filesystem image | `fsstat`, `fls` | Usually **no** partition offset |

```bash
file evidence.img
ls -lh evidence.img
stat evidence.img
sha256sum evidence.img | tee evidence.sha256
xxd -l 512 evidence.img | less
```

Use a **working copy** if you plan modifications, repairs, `fsck`, or write-mounts. Do not run `fsck -y` on your source image. Hashing is particularly important in real forensics, though in a timed CTF you may prioritize triage for large images.

### Is this a whole disk or a filesystem only?

```bash
mmls evidence.img                 # See partition layout, if present
fsstat evidence.img               # Try opening filesystem at byte 0
fls -r -p evidence.img            # Standalone filesystem: no -o offset
```

If `mmls` reports "Cannot determine partition type" but `fsstat` succeeds, this is probably a **partition/filesystem image**, not a whole disk. If both fail, consider incorrect image type, compression/encryption, nonstandard sector size, corruption, or missing segments.

### Virtual disk formats

```bash
qemu-img info disk.qcow2
qemu-img convert -p -O raw disk.qcow2 working-disk.raw
mmls working-disk.raw
```

Convert **into a new output file**; inspect backing-file/snapshot dependencies before conversion. Some formats can also be handled directly by tools that support them.

## 2. Disk layout & partition tables

- **MBR:** legacy partitioning scheme; partition table located in the first disk sector (typically 512 bytes); boot signature `55 aa` at its end.
- **GPT:** modern partitioning scheme; typically a protective MBR, GPT header, partition entries, and backup GPT. GPT headers often contain `EFI PART`.
- **Partition:** a bounded region of the disk, typically containing a filesystem such as FAT32, NTFS, ext4, or swap.
- **Unallocated disk gaps:** areas outside recognized partitions; potentially relevant for hidden data.
- **Unallocated filesystem blocks:** blocks inside a filesystem not currently assigned to files; used by `blkls` / carving.

```bash
mmls evidence.dd
mmls -a evidence.dd           # allocated entries
mmls -A evidence.dd           # unallocated entries
fdisk -l evidence.dd          # alternate view on raw disk image
```

**Example output (illustrative, not from a real file):**

```
DOS Partition Table
Units are in 512-byte sectors
      Slot      Start        End         Length       Description
000:  Meta      0000000000   0000000000  0000000001   Primary Table (#0)
001:  00:00     0000002048   0000206847  0000204800   Linux (0x83)
002:  00:01     0000206848   0000411647  0000204800   NTFS (0x07)
```

**Use the `Start` column**, not the row number, slot number, or partition length. For the Linux partition above, `S=2048`.

```bash
# Sleuth Kit expects sector offset
fsstat -o 2048 evidence.dd
fls    -o 2048 evidence.dd

# Linux mount uses byte offset: sector * bytes/sector
printf '%s\n' "$(( 2048 * 512 ))"         # 1048576
```

If sector size is **4096 bytes** instead, use `mmls -b 4096 evidence.dd`, `fls -b 4096 -o START evidence.dd`, and byte offset `START*4096`. Do not assume 512 if the image metadata or tool output contradicts it.

### Extract the complete partition to its own file

```bash
# Example uses Start=2048, Length=204800, sector size 512
# dd uses block sizes; status=progress is optional
# output will be precisely 204800 * 512 bytes

dd if=evidence.dd of=partition1.img bs=512 skip=2048 count=204800 status=progress
file partition1.img
fsstat partition1.img
```

For a faster byte-offset skip on GNU `dd` (not portable to all dd implementations):

```bash
dd if=evidence.dd of=partition1.img bs=4M \
  iflag=skip_bytes,count_bytes skip=$((2048*512)) count=$((204800*512)) status=progress
```

For a **standalone** `partition1.img`, do not carry over the original `-o 2048`; the filesystem now starts at byte zero.

## 3. Sleuth Kit at a glance

| Tool | Function | Most important syntax |
|---|---|---|
| `mmls` | Locate partitions + gaps | `mmls image.dd` |
| `fsstat` | Read filesystem type, size, metadata layout | `fsstat -o S image.dd` |
| `fls` | List filenames, directories, deleted entries | `fls -r -p -o S image.dd` |
| `istat` | Inspect inode/MFT record (sizes, timestamps, blocks) | `istat -o S image.dd INODE` |
| `icat` | Extract bytes for a file metadata record | `icat -o S image.dd INODE > out` |
| `tsk_recover` | Bulk export files to a directory | `tsk_recover -e -o S image.dd recovered/` |
| `blkls` | Export free/unallocated filesystem blocks | `blkls -o S image.dd > unallocated.bin` |
| `blkcat` | Display content of a specific filesystem block | `blkcat -o S image.dd BLOCK` |
| `fls -m` + `mactime` | Build a metadata activity timeline | see section 10 |

The `S` offset is **omitted** when the image starts directly with a filesystem.

## 4. Browse files with `fls`

```bash
# Root directory
fls -o 2048 disk.dd

# Recursive names, include paths
fls -r -p -o 2048 disk.dd

# Only deleted entries, recursive with paths
fls -r -d -p -o 2048 disk.dd

# Only allocated entries
fls -r -a -p -o 2048 disk.dd

# Restrict to a directory inode (example inode 128)
fls -o 2048 disk.dd 128

# Search file names in listings
fls -r -p -o 2048 disk.dd | grep -Ei 'flag|secret|notes|backup|key'
```

Possible display:

```
r/r 42:    notes.txt
r/r * 75:  deleted.txt
 d/d 95:   home
```

- `r/r` means regular file (name/metadata entry type).
- `d/d` means directory.
- `*` indicates a deleted/unallocated entry in this type of output.
- `75` is the file's metadata address (ext inode example).

**Important:** NTFS may show a longer metadata identifier like `75-128-1` (MFT entry–attribute type–attribute ID). When extracting NTFS alternate streams, keep the complete identifier returned by `fls` if necessary.

## 5. Extract one file with `icat`

```bash
# Recover a file by inode (example 42)
icat -o 2048 disk.dd 42 > notes.txt
file notes.txt
cat notes.txt

# Try deleted-file recovery handling (example inode 75)
icat -r -o 2048 disk.dd 75 > recovered_deleted.bin
file recovered_deleted.bin
ls -lh recovered_deleted.bin

# More metadata before extracting
istat -o 2048 disk.dd 75
```

`icat` writes **raw bytes to stdout**. Redirect them to a file; do not let binary data spill across your terminal.

`icat -r` attempts recovery-related behavior when the file is deleted. It **cannot recreate overwritten bytes** or pointers that the filesystem has discarded.

### Worked example: recover a deleted note

You receive `challenge.img`. This is a **standalone ext4 filesystem** (not a partitioned disk).

```bash
file challenge.img
fsstat challenge.img
fls -r -d -p challenge.img
```

Suppose the last command shows:

```
r/r * 317:  home/player/flag.txt
```

Then:

```bash
istat challenge.img 317
icat -r challenge.img 317 > flag.txt
file flag.txt
cat flag.txt
```

If output is empty or malformed, inspect inode details, try `tsk_recover`, and then carve unallocated data (sections 6–7). Do **not** assume the file is irretrievable just because `icat` failed, but do not assume it is recoverable either.

## 6. Bulk file recovery with `tsk_recover`

```bash
mkdir -p recovered_deleted recovered_all recovered_allocated

# Default: unallocated/deleted files only
tsk_recover -o 2048 disk.dd recovered_deleted/

# -e: all files (both allocated and unallocated)
tsk_recover -e -o 2048 disk.dd recovered_all/

# -a: allocated (currently live) files only
tsk_recover -a -o 2048 disk.dd recovered_allocated/

# Standalone filesystem has no partition offset
tsk_recover -e filesystem.img recovered_all/
```

Inspect bulk output:

```bash
find recovered_all -type f | head -100
find recovered_all -type f -size +1M
file recovered_all/path/to/file
find recovered_all -type f -print0 | xargs -0 -r grep -naE 'flag\{|CTF\{|secret'
```

**Save output to a different directory or disk**, never inside a mounted evidence filesystem. `tsk_recover` may emit partial or empty files for damaged/unrecoverable records.

## 7. File carving: when metadata is gone

**Filesystem recovery** uses filenames and inode/MFT metadata. **Carving** searches raw bytes for file signatures/structures without requiring filesystem metadata; it often loses names and directory structure and may fail on fragmented files.

### Export unallocated filesystem blocks with `blkls`

```bash
blkls -o 2048 disk.dd > unallocated.bin
file unallocated.bin
strings -a unallocated.bin | grep -Ei 'flag|secret|password'
```

`blkls` defaults to exporting unallocated data units; verify your installed tool's manual if customizing flags. The output is a **concatenation of free blocks**, not a disk image with original filesystem offsets.

### Foremost: file-signature carving

```bash
foremost -i unallocated.bin -o carved_foremost
# Limit types when you know what you want
foremost -t jpg,png,pdf,zip -i unallocated.bin -o carved_types
find carved_foremost -type f | head
```

`foremost` output folder should not already contain previous results. It uses signatures and length rules, so review recovered files for validity and false positives.

### PhotoRec: interactive recovery

```bash
photorec unallocated.bin
# Or run photorec disk.dd and choose the relevant partition
```

Choose a **different destination** for recovered files; for raw images, inspect the partition selection carefully. PhotoRec may find data that no longer has a directory entry but generally cannot restore original filenames.

### Scalpel: customizable signatures

```bash
# Check available signature config; some entries are disabled by default
less /etc/scalpel/scalpel.conf
scalpel -c /etc/scalpel/scalpel.conf -o carved_scalpel unallocated.bin
```

### Manual carving by signature

Common examples:

| File type | Header / magic in hex | Caution |
|---|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | Has `IEND` chunk at end |
| JPEG | `FF D8 FF` | Often ends in `FF D9`, but false matches possible |
| ZIP / DOCX / XLSX / PPTX | `50 4B 03 04` | Central directory needed for robust reconstruction |
| PDF | ASCII `%PDF-` | Look for matching trailer / `%%EOF` |
| SQLite | ASCII `SQLite format 3` | Database occupies multiple pages |
| GIF | ASCII `GIF87a` / `GIF89a` | Often multiple frames |

```bash
# Inspect raw bytes
xxd -g 1 -l 128 disk.dd

# Look for signatures, prints byte offsets
# binwalk handles multi-byte signatures (including newline-containing PNG magic)
binwalk disk.dd
# Grep is convenient for signatures without embedded newlines
LC_ALL=C grep -aob 'SQLite format 3' disk.dd

# Carve from a known BYTE offset; output length depends on file format
# This example is a 4096-byte fragment, NOT guaranteed to be a complete file.
dd if=disk.dd of=fragment.bin bs=1 skip=123456 count=4096 status=none
```

A raw search through a **whole-disk** image may find signatures in allocated and unallocated regions; combine with `blkls` or metadata analysis if you specifically need deleted content. `binwalk disk.dd` is also a useful indicator, not definitive proof of a recoverable embedded file.

## 8. Read-only mounting without changing evidence

**Prefer Sleuth Kit** when possible. A read-only mount makes normal `find`, `grep`, and `ls` convenient, but it typically does **not** show deleted files.

### A. Direct byte-offset mount (ext4 inside a whole disk)

```bash
sudo mkdir -p /mnt/evidence
# Start sector = 2048, sector size = 512
sudo mount -t ext4 -o ro,noload,loop,offset=$((2048*512)) disk.dd /mnt/evidence
ls -la /mnt/evidence
sudo umount /mnt/evidence
```

Linux ext4 can replay its journal even during a nominally read-only mount. `ro,noload` is important to avoid that behavior; if the image's state makes mounting impossible, prefer Sleuth Kit or analysis of a copy over forcing a repair.

### B. Read-only loop device and partition scanning

```bash
# Attach a whole-disk RAW image without writes; -P scans partitions
LOOP=$(sudo losetup --find --show --read-only --partscan disk.dd)
echo "$LOOP"             # e.g. /dev/loop7
lsblk -f "$LOOP"

# Example partition /dev/loop7p2 is ext4
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload "${LOOP}p2" /mnt/evidence
ls /mnt/evidence

# Cleanup, in this order
sudo umount /mnt/evidence
sudo losetup -d "$LOOP"
```

If partition device nodes do not appear, check `lsblk`, run `sudo partprobe "$LOOP"` where available, or use direct offset mount / Sleuth Kit. The `LOOP` variable lives only in the current shell. **Before disconnecting, make sure you are not detaching a loop device used by another application.**

### C. Standalone ext4 filesystem image

```bash
sudo mount -t ext4 -o ro,noload,loop filesystem.img /mnt/evidence
sudo umount /mnt/evidence
```

### D. NTFS image

```bash
# On a modern Linux kernel with ntfs3 support:
sudo mount -t ntfs3 -o ro,loop,offset=$((2048*512)) disk.dd /mnt/evidence
sudo umount /mnt/evidence
```

NTFS support/options depend on the Linux distribution and driver. Keep the source image read-only and prefer `fls`/`icat` if mount operations fail or the NTFS journal is inconsistent. Do not attempt an automatic repair on the original evidence.

## 9. E01 / EWF images

E01 is **not** just a renamed raw image: it can contain compression, segmentation and acquisition metadata. Treat split segments as a set.

```bash
ewfinfo evidence.E01
# Check integrity of the EWF evidence container
ewfverify evidence.E01

sudo mkdir -p /mnt/ewf
sudo ewfmount evidence.E01 /mnt/ewf
ls -lh /mnt/ewf
# Normally exposes /mnt/ewf/ewf1, a raw read-only view
mmls /mnt/ewf/ewf1
fls -r -p -o 2048 /mnt/ewf/ewf1

# Unmount FUSE view
sudo umount /mnt/ewf
```

Some Sleuth Kit installations can read E01 directly if built with the necessary image libraries; `ewfmount` + `ewf1` is a broadly useful fallback. If `ewfmount` fails, inspect installed packages, permissions, FUSE availability, and whether all segments are present.

## 10. Metadata, timestamps, and timelines

**ext4 concepts:**
- Inode: metadata record storing ownership, permissions, size, timestamp pointers, location information; names reside in directories.
- `atime`: content access time (may be disabled or coalesced).
- `mtime`: file content modification time.
- `ctime`: inode metadata/status change time (**not** creation time).
- `crtime`/birth: creation time when present and supported.

**NTFS concepts:**
- `$MFT`: Master File Table; metadata records, file attributes, and alternate data streams.
- `$STANDARD_INFORMATION` and `$FILE_NAME`: two important timestamp-bearing attribute sets; discrepancies can be clues but aren't conclusive proof of tampering.
- `$LogFile` and `$UsnJrnl`: journal artifacts (when present) useful for reconstructing activity.
- Alternate Data Streams (ADS): multiple named streams associated with one file; may hide CTF content.

```bash
istat -o 2048 disk.dd 75
# Linux host file timestamps; these refer to EXTRACTED output, not original evidence
stat recovered.bin

# Sleuth Kit bodyfile and chronological timeline
fls -r -m / -o 2048 disk.dd > bodyfile.txt
mactime -b bodyfile.txt -d > timeline.csv
head timeline.csv
```

Use timezone handling (`mactime -z`) when the scenario specifies one. Beware that copying/extracting a file changes its host filesystem timestamps: use `istat` or forensic metadata for original times.

## 11. NTFS-specific hunting and hidden content

```bash
fsstat -o 206848 disk.dd
fls -r -p -o 206848 disk.dd | grep -Ei '\$MFT|\$Recycle|Users|AppData|flag|secret'
fls -r -d -p -o 206848 disk.dd
```

Potential artifacts: `Users/<name>/AppData/`, browser profile SQLite databases, `Downloads`, `Desktop`, `$Recycle.Bin`, alternate streams, and Windows registry hive files (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`). You can extract these as ordinary files with `icat` when the filesystem supports the record.

**Example NTFS ADS identifier:**

```bash
# Example only: use the exact number/attribute token from YOUR fls output
icat -o 206848 disk.dd 412-128-2 > extracted_stream.bin
file extracted_stream.bin
```

Do not assume every NTFS entry has an ADS or that every unusual stream is malicious.

## 12. ext4-specific traps

- Removing an ext4 file can erase or clear pointers to its data blocks. `fls` may still show a directory-entry remnant but `icat` may yield nothing.
- Journal contents and slack/unallocated space sometimes retain fragments, but recovery is not guaranteed.
- `debugfs` can inspect ext filesystems, but don't use commands that write to the evidence. Avoid `e2fsck -y` on the source.
- An **ext4 superblock** typically begins at byte 1024 from the start of the filesystem, with ext magic `53 EF` at superblock-relative byte 56 (i.e. filesystem offset 1080). This can help with broken/unclear layouts.

```bash
# read-only debugfs inspection on standalone ext4 image
debugfs -R 'stats' filesystem.img
debugfs -R 'ls -l /' filesystem.img
# For a whole-disk image, extract the ext4 partition first
```

Potentially tricky question: "I see a deleted file with inode 317 but `icat` returns zero bytes." Next steps: `istat`, `tsk_recover`, `blkls`, `strings`, and content signature carving; the lost block mappings might be the reason.

## 13. Worked case: a partitioned disk with two flags

Given `case.dd`, challenge statement: "A user hid a note and deleted another. Recover both."

```bash
# Step 1: triage
file case.dd
mmls case.dd
```

Suppose `mmls` says `Linux partition starts at sector 2048` (512-byte sectors).

```bash
# Step 2: identify filesystem and enumerate paths
fsstat -o 2048 case.dd
fls -r -p -o 2048 case.dd | tee filenames.txt
fls -r -d -p -o 2048 case.dd | tee deleted.txt
```

Suppose `filenames.txt` includes `r/r 41: home/ctf/notes.txt` and `deleted.txt` includes `r/r * 77: home/ctf/old_flag.txt` (illustrative output).

```bash
# Step 3: normal file
icat -o 2048 case.dd 41 > notes.txt
cat notes.txt

# Step 4: deleted file
istat -o 2048 case.dd 77
icat -r -o 2048 case.dd 77 > old_flag.txt
file old_flag.txt
cat old_flag.txt

# Step 5: if recovery fails
mkdir -p deleted_bulk
tsk_recover -o 2048 case.dd deleted_bulk/
blkls -o 2048 case.dd > free_space.bin
strings -a free_space.bin | grep -Ei 'flag\{|CTF\{'
```

Always check `file` before assuming the recovered data is text. It might be another ZIP, SQLite DB, image, or encrypted object.

## 14. Worked case: Windows/NTFS image with browser evidence

A challenge says: "Someone downloaded a secret before wiping it. Identify the file."

```bash
mmls win.dd
# Example NTFS partition Start sector: 206848
fsstat -o 206848 win.dd
fls -r -p -o 206848 win.dd | grep -Ei 'History|places.sqlite|Downloads|AppData'
fls -r -d -p -o 206848 win.dd | grep -Ei 'zip|pdf|secret|Downloads'
```

Then:

```bash
# Get the metadata address from fls (placeholder INODE)
icat -o 206848 win.dd INODE > history.db
file history.db
sqlite3 history.db '.tables'
```

A browser-history database is a **separate SQLite challenge** and may need write-ahead log files (`-wal`, `-shm`) for the complete newest state; extract related files and analyze copies. Part 6 will go deeper into Chrome/Firefox schemas.

## 15. Command syntax & pitfalls

| Symptom | Likely reason | What to try |
|---|---|---|
| `mmls` cannot determine partition type | Filesystem-only image | `fsstat image.img`, `fls image.img` |
| `fls` cannot determine filesystem | Wrong sector offset, encrypted FS, wrong sector size | Recheck `mmls`, `-o`, `-b`; check `fsstat` |
| `fls` lists files but `mount` fails | Dirty journal / unsupported driver | Keep using TSK; ext4 `ro,noload` |
| `icat` output is empty | Freed pointers, file overwritten, wrong record | `istat`, `blkls`, carving |
| `icat` output is garbled | Binary or compressed file | `file`, `xxd`, `binwalk`, `7z l` |
| E01 not recognized | Compressed EWF container or missing segments | `ewfinfo`, `ewfverify`, `ewfmount` |
| `losetup` says busy | Loop device already in use | `losetup -a`, choose different loop |
| NTFS mount fails | Driver or filesystem inconsistent | Use Sleuth Kit, avoid automatic repairs |
| Carved ZIP doesn't open | Fragmentation, truncated content, false signature | Validate with `7z t`; examine offsets |
| Output path inaccessible | `sudo` or permissions issue | Write recovered files in your user-owned folder |

### The 7 syntax traps to memorize

1. `mmls` gives **sector number**, not bytes.
2. `fls -o 2048 disk.dd` uses **sectors** (the partition Start).
3. `mount -o offset=$((2048*512))` uses **bytes**.
4. `icat` expects **inode/MFT metadata identifier**, not the filename.
5. `tsk_recover` defaults to **unallocated**; `-a` allocated; `-e` both.
6. No partition table → **try `fsstat image` without `-o`**.
7. `ro` alone isn't sufficient to prevent ext4 journal replay: `ro,noload`.

## 16. Before the CTF: install and test tools (Ubuntu)

```bash
sudo apt update
sudo apt install sleuthkit ewf-tools foremost scalpel testdisk \
  e2fsprogs util-linux fdisk sqlite3 p7zip-full
```

Some package names vary by Ubuntu release; `apt search NAME` if installation fails. `photorec` is usually included in `testdisk`.

```bash
for tool in mmls mmstat fls fsstat istat icat tsk_recover \
  blkls blkcat mactime ewfinfo ewfverify ewfmount \
  losetup mount fdisk dd file strings xxd \
  foremost scalpel photorec debugfs sqlite3; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '[OK]      %s\n' "$tool"
  else
    printf '[MISSING] %s\n' "$tool"
  fi
done
```

If the event prohibits internet, prepare all dependencies, wordlists, docs, and tools **before** the start. Verify the event permits prewritten notes.

## 17. Short self-test (answer without looking above)

1. `mmls` shows `Start=8192` and logical sectors of 512 bytes. What is the Sleuth Kit `-o` argument? What is the byte offset for `mount`?
2. Which command recursively lists only deleted filenames from a partition at sector `2048`?
3. What does the number `1024` represent in `icat disk.dd 1024`?
4. Why is `icat -r` not guaranteed to recover ext4 deleted-file content?
5. What's the difference between `tsk_recover -a` and `tsk_recover -e`?
6. Why might `mmls` fail on a valid `filesystem.img`?
7. Which tool can expose a compressed E01 as a raw file, and what is that file usually named?

**Answers:** 1) `-o 8192`, byte offset `4194304`; 2) `fls -r -d -p -o 2048 disk.dd`; 3) inode/metadata record number; 4) block pointers or data may be gone; 5) allocated only vs allocated+unallocated; 6) standalone filesystem without partition table; 7) `ewfmount`, commonly `ewf1`.

---

## Offline official reference URLs (keep with the file)

- TSK commands: https://wiki.sleuthkit.org/The-Sleuth-Kit-commands/
- TSK `fls`: https://www.sleuthkit.org/sleuthkit/man/fls.html
- TSK `icat`: https://www.sleuthkit.org/sleuthkit/man/icat.html
- TSK `tsk_recover`: https://manpages.debian.org/testing/sleuthkit/tsk_recover.1.en.html
- EWF tooling: https://www.kali.org/tools/libewf/
- Linux ext4 journaling note: https://docs.kernel.org/admin-guide/ext4.html

**Next section:** Part 5 — Memory Forensics (RAM dumps and Volatility 3): identify OS, enumerate processes, command lines and network connections, search memory for strings and indicators, and recover suspicious process artifacts.
