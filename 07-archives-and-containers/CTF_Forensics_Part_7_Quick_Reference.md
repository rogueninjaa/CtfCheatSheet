# CTF Forensics — Part 7 Pocket Reference

**Offline quick commands | Replace file names. Prefer extracting in an empty directory.**

## Detect / inspect

```bash
file suspect.dat
xxd -l 64 suspect.dat
strings -a suspect.dat | head -40
binwalk suspect.dat
sha256sum suspect.dat
grep -aob $'PK\003\004' suspect.dat  # ZIP local header byte offsets
```

| Format | Magic |
|---|---|
| ZIP | `50 4b 03 04` |
| 7z | `37 7a bc af 27 1c` |
| RAR4 | `52 61 72 21 1a 07 00` |
| RAR5 | `52 61 72 21 1a 07 01 00` |
| gzip | `1f 8b` |
| bzip2 | `42 5a 68` |
| xz | `fd 37 7a 58 5a 00` |
| TAR | `ustar` at offset 257 |

## ZIP

```bash
unzip -l a.zip                   # list
unzip -Z -1 a.zip                # member names
zipinfo -v a.zip                 # metadata, encryption
unzip -z a.zip                   # archive comment
unzip -t a.zip                   # integrity test
mkdir -p out
unzip a.zip -d out/              # extract
unzip -p a.zip path/file > file  # one file to stdout; lowercase p
7z x a.zip -oout/               # alternative, WinZip AES support
```

**Password leak:** `unzip -P 'pass'` exposes password in CLI/history; prefer interactive prompt.

## TAR / compression

```bash
tar -tf a.tar
tar -xf a.tar -C out/
tar -tzf a.tar.gz;  tar -xzf a.tar.gz -C out/
tar -tjf a.tar.bz2; tar -xjf a.tar.bz2 -C out/
tar -tJf a.tar.xz;  tar -xJf a.tar.xz -C out/
tar --zstd -tf a.tar.zst; tar --zstd -xf a.tar.zst -C out/
gzip -dc a.gz > layer1
bzip2 -dc a.bz2 > layer1
xz -dc a.xz > layer1
zstd -dc a.zst > layer1
file layer1
```

## 7z / RAR

```bash
7z l a.7z; 7z l -slt a.7z; 7z t a.7z
7z x a.7z -oout/                # x = preserve directories
7z e a.7z -oout_flat/           # e = flatten
unrar l a.rar; unrar t a.rar
unrar x a.rar out/
7z x a.rar -oout/                # if RAR plugin supported
```

`7zz` is often the binary name for modern 7-Zip. `-oout/` has no space after `-o`.

## John the Ripper (Jumbo): password workflow

```bash
zip2john a.zip > a.hash
rar2john a.rar > a.hash
perl /path/to/7z2john.pl a.7z > a.hash
john --wordlist=words.txt a.hash
john --wordlist=words.txt --rules a.hash
john --show a.hash
john --list=formats | grep -iE 'zip|rar|7z'
```

## Hashcat: syntax / archive modes

```bash
hashcat -I
hashcat -m 13000 -a 0 rar5_hash.txt words.txt
hashcat -m 11600 -a 0 7z_hash.txt words.txt
hashcat -m 13600 -a 0 winzip_aes_hash.txt words.txt
hashcat -m 17200 -a 0 pkzip_hash.txt words.txt
hashcat -m 13000 -a 3 rar5_hash.txt '?d?d?d?d'
hashcat -m 13000 --show rar5_hash.txt
```

| Mode | Archive hash |
|---:|---|
| 11600 | 7z |
| 12500 | RAR3-hp |
| 13000 | RAR5 |
| 13600 | WinZip AES |
| 17200 | PKZIP compressed |
| 17210 | PKZIP uncompressed |
| 17220 | PKZIP compressed multi |
| 17225 | PKZIP mixed multi |
| 23700 | RAR3-p uncompressed |
| 23800 | RAR3-p compressed |

**Choose matching mode based on the hash STRUCTURE**. A raw `zip2john` line may need conversion for Hashcat; John normally handles its own output directly.

## Corruption / carving / split parts

```bash
cp broken.zip working.zip
zip -F working.zip --out fixed.zip
zip -FF working.zip --out rescued.zip
unzip -t rescued.zip
7z x working.zip -oout/

grep -aob $'PK\003\004' poster.png
# replace OFFSET after validating it; units=bytes
dd if=poster.png of=carved.zip bs=1 skip=OFFSET status=none
unzip -t carved.zip

# structured split ZIP parts must all exist
zip -s 0 archive.zip --out combined.zip
# 7z volumes: extract using first part
7z x file.7z.001 -oout/
```

## Nested layers checklist

1. `file` actual format.
2. `unzip -l` / `tar -tf` / `7z l` before extracting.
3. Extract into fresh folder; `find . -type f -print0 | xargs -0 -r file`.
4. Try clues/notes before large wordlists.
5. `base64 -d`, `xxd -r -p` if layer is encoded.
6. Check filenames, comments, dotfiles, huge decompressed size, and path traversal.
7. Never run extracted executables blindly; don't extract as root.

**Next:** Part 8 — Audio & Video Forensics.
