# CTF PART 4 — DISK & FILESYSTEM FORENSICS: POCKET REFERENCE

**Keep alongside the full guide. Replace example offsets and inodes. Investigate CTF evidence read-only.**

## First five commands

```bash
file disk.dd
sha256sum disk.dd
mmls disk.dd
fsstat disk.dd                       # filesystem at byte 0? no -o
fsstat -o 2048 disk.dd               # IF mmls says start sector 2048
```

## Critical offsets

**Sleuth Kit `-o` = sectors. Linux mount/losetup `offset` = bytes.**

```bash
START=2048; SECTOR=512
BYTE_OFFSET=$((START * SECTOR))     # 1048576
fls -o "$START" disk.dd             # TSK uses sectors
sudo mount -t ext4 -o ro,noload,loop,offset="$BYTE_OFFSET" disk.dd /mnt/evidence
```

Standalone filesystem (`partition.img`): `fsstat partition.img`; `fls partition.img`; **no `-o`**. On 4096-byte logical sectors, adjust calculation and TSK `-b 4096` if necessary.

## TSK one-liners

| Goal | Command |
|---|---|
| Find partitions | `mmls disk.dd` |
| Identify filesystem | `fsstat -o 2048 disk.dd` |
| List root | `fls -o 2048 disk.dd` |
| Recurse with paths | `fls -r -p -o 2048 disk.dd` |
| Deleted names only | `fls -r -d -p -o 2048 disk.dd` |
| Search names | `fls -r -p -o 2048 disk.dd \| grep -i flag` |
| Inspect inode | `istat -o 2048 disk.dd 417` |
| Export file by inode | `icat -o 2048 disk.dd 417 > found.bin` |
| Recover deleted inode | `icat -r -o 2048 disk.dd 417 > recovered.bin` |
| Default: unallocated | `tsk_recover -o 2048 disk.dd deleted_dir` |
| Allocated only | `tsk_recover -a -o 2048 disk.dd allocated_dir` |
| **Everything** | `tsk_recover -e -o 2048 disk.dd all_dir` |
| Find name from inode | `ffind -o 2048 disk.dd 417` |
| Extract unallocated blocks | `blkls -A -o 2048 disk.dd > unallocated.bin` |
| Timeline | `fls -r -m / -o 2048 disk.dd > body.txt; mactime -b body.txt -d > timeline.csv` |

**No partition table?** Try `fsstat disk.img` and omit `-o` from `fls`, `istat`, `icat`, `tsk_recover`.

## Safely mount ext4

```bash
sudo mkdir -p /mnt/evidence
sudo mount -t ext4 -o ro,noload,loop partition.img /mnt/evidence
# Or for whole-disk image at 512-byte sector 2048:
sudo mount -t ext4 -o ro,noload,loop,offset=$((2048*512)) disk.dd /mnt/evidence
sudo umount /mnt/evidence
```

`noload` avoids ext4 journal replay. Prefer TSK if mounting fails; **never run repair on original evidence**.

## Read-only losetup with partitions

```bash
LOOP=$(sudo losetup --find --show --read-only --partscan disk.dd)
lsblk -f "$LOOP"                         # e.g. /dev/loop7p1
sudo mount -t ext4 -o ro,noload "${LOOP}p1" /mnt/evidence
sudo umount /mnt/evidence
sudo losetup -d "$LOOP"                # not losetup -D
```

## E01 images

```bash
ewfinfo image.E01
ewfverify image.E01
sudo mkdir -p /mnt/ewf
sudo ewfmount image.E01 /mnt/ewf
mmls /mnt/ewf/ewf1                    # ewf1 = virtual RAW disk
sudo fusermount3 -u /mnt/ewf || sudo umount /mnt/ewf
```

## Carve when names/inodes are gone

```bash
binwalk disk.dd
foremost -i disk.dd -o carved_dir
photorec disk.dd                       # interactive
# Extract partition: starts at sector 2048, length 204800 sectors (example)
dd if=disk.dd of=partition.img bs=512 skip=2048 count=204800 status=progress
# Extract exactly 4096 bytes starting from byte 123456:
dd if=disk.dd of=piece.bin bs=1 skip=123456 count=4096 status=none
```

## Filesystem clues

- **ext4:** inode, extents, deleted/unallocated entries, journal; `ctime` = inode status change, **not** creation.
- **NTFS:** `$MFT`, `$LogFile`, `$UsnJrnl`, `$Recycle.Bin`, `$DATA` alternate streams; use `istat` for actual stream IDs.
- **FAT32/exFAT:** removable drives/SD cards; deletion/recovery varies by fragmentation and overwriting.
- **Partition gaps** (`mmls -A`) are different from **unallocated FS blocks** (`blkls -A`).

## CTF investigation recipe

```bash
mmls disk.dd                            # note real start sector
fls -r -d -p -o 2048 disk.dd            # deleted entry names
istat -o 2048 disk.dd 417               # inode details
icat -r -o 2048 disk.dd 417 > flag.bin  # recover chosen inode
file flag.bin; strings -a flag.bin | head
```

**Common mistakes:** wrong start sector, sector vs byte offset, using `-o` on standalone FS, mistaking `tsk_recover -e` for deleted-only, accidentally writing to evidence, expecting all deleted files to be recoverable.

**Next:** Part 5 — RAM/memory forensics with Volatility 3.
