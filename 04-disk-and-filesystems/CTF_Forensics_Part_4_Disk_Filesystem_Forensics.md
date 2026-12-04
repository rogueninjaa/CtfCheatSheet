# CTF FORENSICS — PART 4: DISK & FILESYSTEM FORENSICS

**Offline competition reference | Linux / Ubuntu | Disk images, ext4, NTFS, deleted files and carving**

> **Mission:** Determine what sort of image you have, locate its filesystem(s), list ordinary and deleted files, reconstruct useful evidence, and recover flags without altering the original image.
>
> **Safety/accuracy:** These exercises assume a CTF image you are permitted to investigate. Treat the original as read-only; put recovered output in a separate directory. Examples use made-up filenames and inode numbers. Replace offsets/inodes with values from *your* image.

---

## 0. Ultra-fast investigation workflow

```bash
mkdir -p work/recovered work/carved
file evidence.dd
sha256sum evidence.dd | tee work/evidence.sha256
mmls evidence.dd                         # partitioned *disk* image?
fsstat evidence.dd                       # standalone filesystem? (no partition offset)

# IF mmls reports a filesystem partition beginning at sector 2048:
fsstat -o 2048 evidence.dd               # inspect filesystem
fls -r -p -o 2048 evidence.dd            # recursively list paths
fls -r -d -p -o 2048 evidence.dd         # look for deleted entries
icat -r -o 2048 evidence.dd 12345 > work/recovered/interesting.bin
file work/recovered/interesting.bin
strings -a work/recovered/interesting.bin | grep -iE 'flag|secret|pass'

# Bulk recovery (choose a fresh output folder):
tsk_recover -e -o 2048 evidence.dd work/recovered-all
```

**IMPORTANT:** `2048` and `12345` are *examples*, not defaults. A standalone filesystem image does **not** need `-o`. `fls` output usually supplies the inode or NTFS metadata address for `icat`.

---

## 1. What kinds of images exist?

| Artifact | Meaning | Typical starting tool |
|---|---|---|
| `disk.dd`, `disk.raw`, `disk.img` | Usually byte-for-byte raw disk or filesystem images. Extension alone proves nothing. | `file`, `mmls`, `fsstat` |
| `.001`, `.002`, ... | Could be split RAW or part of another format; inspect before concatenating. | `file`, `img_stat`, `mmls` |
| `.E01`, `.E02` | EWF / EnCase forensic container, often segmented, checksummed, compressed. | `ewfinfo`, `ewfverify`, `ewfmount` |
| `.vmdk`, `.vhd`, `.vhdx`, `.qcow2` | Virtual-machine disk formats; may be sparse/snapshot-based. | `qemu-img info` |
| `.iso` | Usually optical-disc filesystem (ISO9660/UDF), not a normal hard-disk image. | `file`, `isoinfo`, `7z l` |
| `partition.img`, `ext4.img` | Sometimes already just one filesystem; no partition table. | `fsstat image.img` |
| `.tar`, `.zip`, `.gz`, `.xz` | Archive/compressed container, **not** automatically a disk. | `file`, `7z l`, `tar -tf`, `gzip -l` |
| `.mem`, `.dmp`, `.lime` | Might be a RAM capture rather than a disk; use memory-forensics tools. | `file`, `strings`, later Volatility |

**Raw disk vs standalone filesystem:** A *disk* often begins with MBR/GPT structures and contains partitions; a *filesystem image* begins directly with filesystem structures. `mmls` is for volume/partition layouts; `fsstat` is for filesystems. Failure of one tool does not imply that an image is broken.

### Initial triage

```bash
ls -lh evidence*
file evidence.dd
stat evidence.dd
xxd -l 512 evidence.dd
sha256sum evidence.dd
img_stat evidence.dd                     # image format/size as Sleuth Kit sees it
mmls evidence.dd
fsstat evidence.dd                       # try if mmls finds no partition system
```

If `file` says compressed data, extract/decompress it **to a new file** before mounting or passing to tools that expect RAW bytes. If `mmls` reports nothing and `fsstat` fails, inspect with `xxd`, `binwalk`, `7z l`, and `qemu-img info` as appropriate. Encrypted LUKS/BitLocker volumes need a key and a supported reader; don't assume garbled bytes indicate hidden text.

---

## 2. Partition tables: MBR, GPT, start sectors, gaps

### Structure

```text
Disk image (all sectors)
  ├─ MBR or GPT partition metadata
  ├─ unallocated gaps (possible hidden data)
  ├─ Partition #1, e.g. FAT32 EFI System Partition
  ├─ Partition #2, e.g. NTFS / ext4 user data
  └─ trailing unallocated sectors
```

- **MBR:** legacy partition table; commonly 512-byte sectors, entries at the beginning of the disk.
- **GPT:** modern partition table with protective MBR and primary/backup GPT structures.
- **LBA / sector:** numbered block in the disk. Sector size is commonly 512 bytes, but can be 4096; **check**.
- **Partition offset:** start sector of the filesystem within the entire disk.
- **Filesystem block / ext4 cluster / NTFS cluster:** NOT the same as a disk sector.

### `mmls` example

```bash
mmls evidence.dd
```

Illustrative output:

```text
DOS Partition Table
Units are in 512-byte sectors
      Slot      Start       End         Length       Description
000:  Meta      0000000000  0000000000  0000000001   Primary Table (#0)
001:  000:000   0000002048  0000206847  0000204800   Linux (0x83)
002:  000:001   0000206848  0000411647  0000204800   NTFS (0x07)
```

In this example, ext4/Linux starts at `2048`, NTFS starts at `206848`; determine actual filesystem types with `fsstat` rather than trusting the partition type label.

### THE OFFSET RULE

| Tool | Offset units |
|---|---|
| `mmls` Start column | sectors |
| `fls -o`, `icat -o`, `fsstat -o`, `istat -o`, `tsk_recover -o` | **sectors** |
| `losetup -o`, `mount -o offset=`, `dd bs=1 skip=` | **bytes** |
| `dd bs=512 skip=2048` | skips 2048 **512-byte blocks** (i.e. 2048 sectors only if sector size is 512) |

```bash
# Example: start sector = 2048, sector size = 512 bytes
START=2048
SECTOR=512
BYTE_OFFSET=$((START * SECTOR))
printf 'Byte offset = %s\n' "$BYTE_OFFSET"    # 1048576

# Sleuth Kit always takes sector offset (not the computed bytes):
fls -o "$START" evidence.dd

# Mount/losetup expect bytes:
sudo mount -t ext4 -o ro,noload,loop,offset="$BYTE_OFFSET" evidence.dd /mnt/evidence
```

For a 4096-byte *device-sector* image, pass `-b 4096` to TSK when necessary and multiply start sector by 4096 for byte offsets. Do **not** substitute filesystem block size for logical sector size.

### Show disk partition table with another tool

```bash
fdisk -l evidence.dd                      # may infer a partition map
parted -s evidence.dd unit s print        # print in sector units
mmls -B evidence.dd                       # show rounded sizes in bytes
```

### Extract a specific partition (RAW)

```bash
# Start=2048, length=204800 sectors, each 512 bytes (EXAMPLE ONLY)
dd if=evidence.dd of=partition1.img bs=512 skip=2048 count=204800 status=progress
file partition1.img
fsstat partition1.img                     # NOW standalone => no -o
```

If source and destination are reversed, you can overwrite valuable data: carefully check `if=` **input file** and `of=` **output file**.

---

## 3. Filesystems: the mental model

| Filesystem | Important structures | CTF artifacts |
|---|---|---|
| **ext2/ext3/ext4** | inodes, directory entries, extents/blocks, allocation bitmaps, ext3/ext4 journal | `/home`, dotfiles, shell history, lost files, timestamps, deleted inode records |
| **NTFS** | Master File Table (`$MFT`), attributes, data runs, alternate data streams, `$LogFile`, `$UsnJrnl` | Windows accounts, downloads, Recycle Bin, ADS, browser data, Windows event logs |
| FAT12/FAT16/FAT32 | FAT allocation chain, directory entries; often minimal timestamps | USB drives, embedded/EFI files, deleted entries |
| exFAT | allocation bitmap and directory entries | USB / SD storage, deleted photos |
| ISO9660/UDF | optical-disc directory tree | ISO/virtual CD content |

**Allocated file:** filesystem currently regards its records as active. **Unallocated/deleted:** record or data may no longer be active; content might be partially overwritten, fragmented, trimmed, journaled, or not recoverable. **Slack space:** unused bytes within the last allocated data unit of a file. **Unallocated space:** data units not currently allocated to active file content.

### ext4 details to recognize

- A directory maps human-readable names to inode numbers.
- An inode records metadata and references to data extents/blocks (not the filename itself).
- Removing a file can remove its directory entry and free its inode/blocks; recovery depends on what metadata remains.
- Journal activity may preserve some metadata or data, but never assume a complete deleted file is recoverable.
- `lost+found` contains results of filesystem recovery/checking; it is not a universal deleted-file archive.

### NTFS details to recognize

- Each file has at least one MFT record; normal data may live *resident* in MFT or in separate clusters.
- NTFS attributes include `$STANDARD_INFORMATION`, `$FILE_NAME`, `$DATA`; alternative data streams can be stored as additional named `$DATA` attributes.
- `$Recycle.Bin` can contain recycled file metadata/data, and `$UsnJrnl` can describe file change events.
- NTFS *MFT entry numbers* are conceptually comparable to inode numbers for TSK commands, but structures differ.

---

## 4. Essential Sleuth Kit commands

### Tool overview

| Tool | Use |
|---|---|
| `mmls` | Discover partitions, sector starts, gaps |
| `fsstat` | Inspect filesystem type, geometry, metadata |
| `fls` | List filesystem file/directory names, including deleted entries |
| `istat` | Show metadata about one inode/MFT address |
| `icat` | Output content of a file by inode/MFT address |
| `tsk_recover` | Export groups of allocated and/or deleted files |
| `ffind` | Find filename(s) corresponding to a metadata address |
| `ifind` | Find a metadata address from a filename or data unit |
| `blkls` | Extract blocks, often unallocated space |
| `blkcat` | Inspect a particular filesystem data block |
| `fls -m` / `mactime` | Create readable file-activity timelines |
| `mmcat` | Output a whole partition using its `mmls` slot number |

### `mmls`: find partitions

```bash
mmls disk.dd
mmls -B disk.dd                         # rounded partition lengths in bytes
mmls -A disk.dd                         # unallocated volume regions only
mmls -b 4096 disk.dd                    # if device-sector size is 4096
```

### `fsstat`: identify filesystem internals

```bash
fsstat disk.dd                          # filesystem at byte 0?
fsstat -o 2048 disk.dd                  # partition starts at sector 2048
fsstat -t -o 2048 disk.dd               # just filesystem type
fsstat -b 4096 -o 2048 disk.dd          # custom device-sector size
```

### `fls`: filenames (THE most-used search tool)

```bash
fls disk.dd                             # root of standalone filesystem
fls -r -p disk.dd                       # recurse and print paths
fls -r -p -o 2048 disk.dd               # partitioned disk
fls -r -d -p -o 2048 disk.dd            # deleted entries only
fls -r -u -p -o 2048 disk.dd            # undeleted entries only
fls -l -o 2048 disk.dd                  # long listing / timestamps
fls -o 2048 disk.dd 500                # list directory with inode 500
fls -r -p -o 2048 disk.dd | grep -iE 'flag|secret|backup|hidden'
```

Illustrative `fls` lines:

```text
r/r 128:   notes.txt
r/r * 145: old_secret.txt
r/d 500:   Documents
```

- `r/r` roughly means regular-file entry and regular-file metadata; `r/d` is a directory.
- An asterisk (`*`) generally marks a deleted/unallocated name entry; it does **not** guarantee content still exists.
- `128`, `145`, `500` are example metadata addresses. Use them with `icat`/`istat`.
- On NTFS, the metadata address may include `-TYPE-ID` to select a particular attribute/stream.

### `istat`: inspect a discovered inode

```bash
istat -o 2048 disk.dd 145
```

Look at allocation state, sizes, inode references/data blocks, and created/modified/accessed/changed times. Understand timestamp meaning: ext4 `ctime` is **inode metadata change**, *not* creation time; `crtime`/birth time may be available. NTFS timestamps have their own semantics and can differ across attributes.

### `icat`: extract exactly one file

```bash
icat -o 2048 disk.dd 128 > work/notes.txt
icat -r -o 2048 disk.dd 145 > work/recovered_secret.bin
file work/recovered_secret.bin
xxd -l 64 work/recovered_secret.bin
strings -a work/recovered_secret.bin | head -50
```

- `-r` asks for deleted-file recovery; sometimes it improves recovery for deleted metadata.
- `-R` tries recovery while suppressing recovery errors (inspect results carefully).
- `-s` includes slack space at the end of a file (when supported).
- Output is **raw bytes to stdout**: `>` saves them to a new file, which may be binary rather than text.
- If recovered size is zero or content is garbled, the relevant metadata/data may no longer exist; try another method.

```bash
# NTFS: an alternate data stream can require a metadata address + type + id
# TYPE/ID are discovered from istat, not guessed:
icat -o 206848 disk.dd '42-128-1' > work/stream.bin
```

### `tsk_recover`: extract many files

```bash
mkdir -p work/deleted-only work/allocated-only work/everything

# DEFAULT: unallocated/deleted entries only
tsk_recover -o 2048 disk.dd work/deleted-only

# -a: allocated entries only
tsk_recover -a -o 2048 disk.dd work/allocated-only

# -e: all (allocated + unallocated)
tsk_recover -e -o 2048 disk.dd work/everything

# Standalone filesystem: no -o
tsk_recover -e partition1.img work/everything-partition

# Specific directory inode (only when using one specified volume / standalone FS)
tsk_recover -e -o 2048 -d 500 disk.dd work/from-dir-500
```

**Remember:** `tsk_recover -e` is **everything**, *not* “only deleted”. This is a frequent cheatsheet mistake.

### Reverse lookup: file names ↔ inodes

```bash
ffind -o 2048 disk.dd 145                # possible paths for inode 145
ifind -o 2048 -n 'Documents/notes.txt' disk.dd
```

Exact `ifind -n` path handling varies by filesystem; `fls` is typically easier for CTF discovery.

---

## 5. Safe mounting, `losetup`, and cleanup

**For forensics, prefer TSK to mounting when possible.** It inspects filesystem metadata without asking the OS to mount it. If mounting is useful, do so read-only. An ext3/ext4 journal may be replayed even during certain read-only mount operations; `noload` tells ext4 not to load/replay the journal.

### A. Mount a standalone ext4 filesystem image

```bash
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload,loop partition1.img /mnt/evidence
find /mnt/evidence -maxdepth 3 -type f | head
sudo umount /mnt/evidence
```

### B. Mount an ext4 partition *inside a complete RAW disk image*

```bash
# Example mmls start sector 2048; 512-byte sectors
START=2048
SECTOR=512
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload,loop,offset=$((START*SECTOR)) \
  disk.dd /mnt/evidence
ls -la /mnt/evidence
sudo umount /mnt/evidence
```

### C. Loop devices + partition scan (read-only)

```bash
LOOP=$(sudo losetup --find --show --read-only --partscan disk.dd)
echo "$LOOP"                             # e.g. /dev/loop7
lsblk -f "$LOOP"                         # partitions may show as /dev/loop7p1

# For ext4 partition 1, if actually present:
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload "${LOOP}p1" /mnt/evidence

# Release in safe order:
sudo umount /mnt/evidence
sudo losetup -d "$LOOP"
```

The `losetup` device name is **dynamic**. Do not blindly type `/dev/loop0` or assume partition 1 is ext4. For devices with 4096-byte logical sectors, consider `--sector-size 4096 --partscan`; loop partition scanning otherwise assumes 512 by default.

### D. NTFS read-only

```bash
# After read-only losetup shows an NTFS partition, e.g. /dev/loop7p2:
sudo mkdir -p /mnt/evidence
sudo mount -t ntfs3 -o ro /dev/loop7p2 /mnt/evidence
# Or, when ntfs-3g is installed:
sudo ntfs-3g -o ro /dev/loop7p2 /mnt/evidence
sudo umount /mnt/evidence
```

Read-only methods are preferred, but drivers vary in how they handle dirty NTFS volumes. If unsure about journal/recovery semantics or an image won't mount, use **Sleuth Kit**, do not force a repair (`ntfsfix`, `fsck`) on the original.

### E. Commands to inspect mounts

```bash
findmnt /mnt/evidence
mount | grep /mnt/evidence
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS
sudo losetup -l
```

Avoid `losetup -D` to clean up one image: it attempts to detach **all** loop devices, including those you may not own.

---

## 6. E01 / EWF forensic image handling

```bash
ewfinfo evidence.E01                 # image/container metadata
ewfverify evidence.E01               # verify EWF acquisition integrity, if supported
sudo mkdir -p /mnt/ewf
sudo ewfmount evidence.E01 /mnt/ewf
ls -lah /mnt/ewf                      # normally exposes 'ewf1' RAW view
mmls /mnt/ewf/ewf1
fsstat -o 2048 /mnt/ewf/ewf1
fls -r -p -o 2048 /mnt/ewf/ewf1 | head -100

# Cleanup the FUSE mount:
sudo fusermount3 -u /mnt/ewf || sudo umount /mnt/ewf
```

**Important:** `ewfmount` exposes a *virtual raw-disk file*, not an ext4/NTFS directory tree. Analyze `/mnt/ewf/ewf1` like a raw disk, including sector offsets. Some TSK builds can read E01 natively if built with EWF support; `ewfmount` is the portable fallback.

For segmented evidence (`E01`, `E02`...), keep all segments alongside each other. Do not simply `cat` the E01 pieces into a raw disk; the EWF format contains its own structure/compression.

---

## 7. Deleted files: an end-to-end CTF example

**Challenge:** `forensic_disk.dd` contains a deleted `secret.txt` inside ext4.

### Step 1. Triage

```bash
file forensic_disk.dd
mmls forensic_disk.dd
```

Assume its ext4 partition begins at sector `2048` (example only).

### Step 2. Confirm filesystem type

```bash
fsstat -o 2048 forensic_disk.dd | head -60
```

### Step 3. List deleted entries

```bash
fls -r -d -p -o 2048 forensic_disk.dd | tee deleted_listing.txt
fls -r -d -p -o 2048 forensic_disk.dd | grep -i 'secret'
```

Illustrative output:

```text
r/r * 417: users/alice/secret.txt
```

### Step 4. Inspect file metadata

```bash
istat -o 2048 forensic_disk.dd 417
```

### Step 5. Recover data

```bash
mkdir -p recovered
icat -r -o 2048 forensic_disk.dd 417 > recovered/secret.txt
file recovered/secret.txt
cat recovered/secret.txt
```

### Step 6. If it fails, try bulk recovery

```bash
tsk_recover -o 2048 forensic_disk.dd deleted_bulk
find deleted_bulk -type f -print | head -50
grep -rInaE 'flag\{|ctf\{|secret' deleted_bulk 2>/dev/null
```

### Step 7. If still missing, consider carving

```bash
foremost -i forensic_disk.dd -o carved_foremost
find carved_foremost -type f | head
```

**Don't expect miracles:** ext4 deletion can erase inode block pointers, and SSD TRIM can wipe or zero previously freed blocks. File carving may recover recognizable file bodies but not filenames/directories.

---

## 8. What if you have only a standalone ext4 filesystem?

This is a **different workflow** from a full disk image. For example, a file named `partition4.img` could contain ext4 directly.

```bash
file partition4.img
mmls partition4.img                    # may say no partition table: NORMAL
fsstat partition4.img                  # use no -o
fls -r -p partition4.img
fls -r -d -p partition4.img
istat partition4.img 42
icat -r partition4.img 42 > recovered42.bin

# Optional read-only mount:
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload,loop partition4.img /mnt/evidence
ls -la /mnt/evidence
sudo umount /mnt/evidence
```

If it opens as an ext4 image directly, adding `-o 2048` usually points *past* its actual filesystem and causes errors.

---

## 9. NTFS forensics: Windows disks, ADS, Recycle Bin

### Find the NTFS partition

```bash
mmls windows.dd
fsstat -o 206848 windows.dd            # sample start sector
fls -r -p -o 206848 windows.dd | head -100
```

### Search for useful Windows paths

```bash
fls -r -p -o 206848 windows.dd | grep -iE \
  'Users/|Downloads|Desktop|AppData|Recycle|Windows/System32|history|secret|flag'
```

Relevant artifacts to recognize:

```text
Users/<name>/Desktop/                   user files
Users/<name>/Downloads/                 downloaded files
Users/<name>/AppData/Local/Google/Chrome/User Data/Default/
Users/<name>/AppData/Roaming/Mozilla/Firefox/Profiles/
$Recycle.Bin/                           recycled files
$MFT                                    filesystem metadata
$LogFile                                NTFS transaction log
$Extend/$UsnJrnl                        NTFS change journal
Windows/System32/winevt/Logs/           Windows EVTX logs
```

### Inspect a suspicious NTFS record

```bash
istat -o 206848 windows.dd 12345
icat -o 206848 windows.dd 12345 > recovered_document.bin
```

For *named alternate data streams*, examine `istat` for the `$DATA` attribute type and ID. A selected stream may require a form such as `12345-128-2`; the actual attribute ID comes from evidence, **not from this example**.

### NTFS USN journal (advanced)

```bash
usnjls -o 206848 windows.dd | head -100
```

Results vary by image/filesystem support. Browser histories, SQLite, registry hives and EVTX contents are treated more fully in later parts.

---

## 10. File carving (when filesystem metadata is absent or deleted)

**Carving** scans raw bytes, often for known signatures (magic bytes). It can recover file fragments without directory records or file names. Good for ZIP, JPEG, PNG, PDF, etc.; difficult for fragmented, compressed, encrypted or signature-less content.

### A. Signature reconnaissance

```bash
file strange.bin
xxd -l 64 strange.bin
strings -a -t x strange.bin | grep -iE 'PK|%PDF|JFIF|flag|secret'
binwalk strange.bin
```

Example magic bytes:

| Format | Leading hex bytes | Human-readable |
|---|---|---|
| ZIP / common DOCX/XLSX/PPTX container | `50 4B 03 04` | `PK..` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `.PNG....` |
| JPEG | `FF D8 FF` | — |
| PDF | `25 50 44 46 2D` | `%PDF-` |
| GIF87a/89a | `47 49 46 38 37/39 61` | `GIF87a` / `GIF89a` |
| SQLite | `53 51 4C 69 74 65 20 66` | `SQLite f` |
| ELF | `7F 45 4C 46` | `.ELF` |

**Warning:** text searched with `strings` isn't a reliable binary-signature scanner. Use `xxd`, `binwalk`, or `grep -aob` for known literal byte sequences. Header detection alone can produce false positives.

### B. Binwalk (embedded formats)

```bash
binwalk strange.bin
binwalk -e strange.bin
binwalk -Me strange.bin
```

`-e` attempts extraction of recognizable embedded formats; `-Me` recursively scans extracted contents. Depending on tool version, extraction utilities may need external dependencies. Use a working directory, and inspect extracted artifacts before executing any scripts/binaries.

### C. Foremost

```bash
foremost -i disk.dd -o carved_foremost
find carved_foremost -type f | head -50
```

Foremost uses signature definitions/configuration. Output directory should be new/empty, usually including an audit log.

### D. PhotoRec

```bash
photorec disk.dd
```

PhotoRec opens an interactive carving interface. Select source, filesystem type/partition or whole disk as appropriate, output destination **outside the evidence**, and file types. PhotoRec also works when directory metadata is badly damaged. `testdisk disk.dd` is a related interactive partition/recovery tool; it is not the same as PhotoRec.

### E. Sleuth Kit unallocated data

```bash
blkls -A -o 2048 disk.dd > unallocated.bin
file unallocated.bin
binwalk unallocated.bin
foremost -i unallocated.bin -o carved_unallocated
```

`blkls -A` exports *unallocated filesystem data units*. Carving a continuous file composed of non-contiguous unallocated units can affect reconstruction/offset interpretation. The original disk image may be a better source for some carving attempts.

### F. Manual carving using byte offsets

Suppose `binwalk evidence.dd` shows a ZIP signature at **decimal byte offset 123456**:

```bash
dd if=evidence.dd of=maybe_zip.bin bs=1 skip=123456 status=none
file maybe_zip.bin
7z l maybe_zip.bin
```

This copies from the offset to the *end of the disk* unless you also supply a length/count. It's just a first triage technique. To carve precisely, determine the file size or end structure; `count` in `dd` is measured in blocks of `bs`:

```bash
# Example: recover exactly 4096 bytes starting at byte 123456
dd if=evidence.dd of=exact_fragment.bin bs=1 skip=123456 count=4096 status=none
```

**Alternative high-performance GNU dd form (byte-based skip/count):** `dd if=evidence.dd of=fragment.bin iflag=skip_bytes,count_bytes skip=123456 count=4096 bs=1M status=none` (GNU coreutils).

---

## 11. Filesystem timeline analysis

If a challenge asks *when* a file appeared, was accessed, or disappeared:

```bash
# Generate bodyfile from a partition (sample 2048 sector offset)
fls -r -m / -o 2048 disk.dd > bodyfile.txt

# Render as CSV timeline
mactime -b bodyfile.txt -d > timeline.csv

# Simple filtering
grep -iE 'secret|flag|Downloads|Desktop' timeline.csv | head -50
```

Look for sequence and context, not just timestamps. Systems have varying timezone settings, clock skew, and timestamp semantics; `atime` may be disabled/delayed, and file timestamps can be forged. `mactime` supports timezone/date filtering—see `mactime` usage on your installed version.

---

## 12. Linux artifacts inside a mounted image

```bash
find /mnt/evidence/home -maxdepth 5 -type f 2>/dev/null | head -100
ls -la /mnt/evidence/home/* 2>/dev/null
find /mnt/evidence -type f \( -iname '*flag*' -o -iname '*secret*' -o -iname '*.db' \) 2>/dev/null

grep -rInaE 'flag\{|password|token|private key' /mnt/evidence/home 2>/dev/null | head

# Investigate user/admin history, if present:
find /mnt/evidence/home /mnt/evidence/root -name '.bash_history' -o -name '.zsh_history' 2>/dev/null

# Potential service/log artifacts:
ls -la /mnt/evidence/var/log 2>/dev/null
ls -la /mnt/evidence/etc/ssh 2>/dev/null
ls -la /mnt/evidence/home/*/.ssh 2>/dev/null
```

Be careful with `find` operator precedence; for exact selection group predicates with `\( ... \)` and `-type f` as appropriate. Do not execute scripts or binaries from an untrusted image; inspect them as data.

---

## 13. Exercises / problem patterns

### Pattern A: “Find the flag on a USB drive”

1. `file usb.img`, `mmls usb.img`.
2. If partitioned, obtain correct start sector; inspect FAT32/exFAT via `fsstat -o START`.
3. `fls -r -p -o START usb.img | grep -i 'flag'`.
4. `icat -o START usb.img INODE > found.bin`.
5. If nothing, `fls -r -d -p -o START usb.img` then try `icat -r`.

### Pattern B: “Recover a deleted photograph”

1. `fls -r -d -p` to find a name/inode.
2. `icat -r ... > recovered.jpg`; validate with `file`, image viewer, `exiftool`.
3. If metadata destroyed, try `photorec` or `foremost`.
4. If photo hides an archive/message, return to **Part 1** (`binwalk`, stego, metadata).

### Pattern C: “An attacker hid a file inside an NTFS stream”

1. Determine NTFS partition offset with `mmls`.
2. `fls` suspicious folders.
3. `istat -o START IMAGE INODE` to examine `$DATA` attributes.
4. Use `icat` with the actual `INODE-TYPE-ID` address to extract named stream.

### Pattern D: “There are no normal files, but an image contains a ZIP”

1. `file`, `xxd`, `binwalk`.
2. Check if image is an archive/compressed container rather than filesystem.
3. Carve using reported offsets, `binwalk -e`, Foremost or PhotoRec.
4. Validate recovered archive before opening; inspect with `7z l`.

### Pattern E: “Find hidden data in the gap between partitions”

1. `mmls -A disk.dd` to locate unallocated **volume** regions.
2. Determine start/end sectors from `mmls`.
3. `dd bs=512 skip=START count=LENGTH` to extract the gap, when 512-byte sectors.
4. `file`, `xxd`, `strings`, `binwalk` on extracted bytes.
5. Distinguish **unallocated regions between partitions** from **unallocated clusters inside a filesystem** (`blkls`).

---

## 14. Troubleshooting table

| Symptom | Most likely reason | Response |
|---|---|---|
| `mmls` reports no partition table | Standalone filesystem, archive, or unsupported structure | Try `fsstat image.img`, `file`, `xxd`, `qemu-img info` |
| `fsstat -o` fails | Wrong start sector, wrong sector size, unsupported/encrypted filesystem | Re-check `mmls`, `-b`, `file` and filesystem type |
| `mount: wrong fs type` | Wrong offset/type, journal, driver, encryption | Avoid force/repair; inspect with `fsstat` and `fls` |
| `fls` lists empty root | Wrong partition, lost metadata or unsupported FS | Confirm `fsstat`; examine other partitions |
| `icat` gives zero bytes | File was empty, inode recycled, or blocks lost | `istat`, `tsk_recover`, carving; acknowledge limits |
| `Permission denied` reading mounted files | Host UID/GID protections | `sudo` for reads as needed; don't chmod/chown evidence |
| `losetup --partscan` no `p1` | Scan failure, unsupported table, non-512 sectors | Check `lsblk`, `dmesg`, use `--sector-size 4096` if correct, or direct byte offset |
| E01 can't be read as raw | EWF container not RAW disk | `ewfmount` then inspect `ewf1` |
| Deleted file absent after recovery | Metadata overwritten, ext4 deletion, SSD TRIM | Try carving or journal artifacts; may be unrecoverable |
| File names found but content corrupt | Fragmentation, overwritten sectors, wrong carving range | Try alternative method, verify headers/structure |

---

## 15. Pre-competition tool checks / Ubuntu installation

```bash
for c in file xxd sha256sum mmls fsstat fls istat icat tsk_recover \
  ffind ifind blkls mactime losetup fdisk parted ewfinfo ewfmount \
  photorec testdisk foremost binwalk; do
    if command -v "$c" >/dev/null 2>&1; then
      printf '[OK]      %s\n' "$c"
    else
      printf '[MISSING] %s\n' "$c"
    fi
done
```

Ubuntu/Debian package names (availability varies with distribution/repositories):

```bash
sudo apt update
sudo apt install sleuthkit ewf-tools testdisk foremost binwalk \
  e2fsprogs fdisk parted xxd p7zip-full
```

`photorec` is included in the `testdisk` package on common Debian/Ubuntu builds. `ewfmount` is part of `ewf-tools` on Debian/Ubuntu. Optional `scalpel`, `exiftool`, and `libguestfs-tools` may be useful, but are not mandatory for the basic CTF workflow.

Verify installed syntax offline with `man mmls`, `man fls`, `man icat`, `man tsk_recover`, `man losetup`.

---

## 16. First-five-minutes decision tree

```text
Given evidence.img
  |
  +-- file/xxd says E01? ----> ewfinfo -> ewfmount -> /mnt/ewf/ewf1
  |
  +-- file says VMDK/qcow2? -> qemu-img info -> inspect/convert scratch copy
  |
  +-- mmls shows partitions? YES
  |      |
  |      +-> Write down START and SECTOR SIZE
  |      +-> fsstat -o START
  |      +-> fls -r -p -o START
  |      +-> fls -r -d -p -o START
  |      +-> icat -r -o START IMAGE INODE > extracted
  |      +-> tsk_recover -e -o START IMAGE OUTDIR
  |
  +-- No partitions? ----> fsstat IMAGE (no -o)
  |      |
  |      +-> fls -r -p IMAGE
  |      +-> fls -r -d -p IMAGE
  |      +-> icat -r IMAGE INODE > extracted
  |
  +-- No recognized filesystem? -> file, 7z, qemu-img, binwalk, xxd,
                                   encrypted? raw carving as last resort
```

**Final reminders:**
1. Do not confuse sector offsets with byte offsets.
2. No `-o` for a filesystem image starting at byte zero.
3. Use `icat` for a specific inode; `tsk_recover` for bulk extraction.
4. `tsk_recover` default = unallocated; `-a` = allocated; `-e` = everything.
5. Read-only mount does not itself make every driver completely inert; prefer `ro,noload` for ext4 and avoid journal replay/repair.
6. Preserve original evidence, hashes, and recover into a different folder.
7. Search partition gaps and filesystem unallocated space separately.
8. Deleted does not equal recoverable.

---

## 17. Offline references and further reading (links need internet)

- Sleuth Kit tools/options: https://www.kali.org/tools/sleuthkit/
- Sleuth Kit official wiki: https://wiki.sleuthkit.org/TSK-Tool-Overview/
- `fls` manual: https://man.archlinux.org/man/extra/sleuthkit/fls.1.en
- `tsk_recover` manual: https://man.archlinux.org/man/extra/sleuthkit/tsk_recover.1.en
- `losetup` manual: https://manpages.debian.org/trixie/mount/losetup.8.en.html
- EWF tools: https://www.kali.org/tools/libewf/

## Coming next: Part 5 — Memory forensics

RAM captures, Volatility 3, OS detection, process trees, suspicious command lines, network connections, handles, dumped processes, and strings/YARA triage. The next part should include a full Markdown guide and an abbreviated command reference.
