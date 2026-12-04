# CTF Forensics — Linux Terminal QUICK CARD

**Offline syntax card · Bash/GNU/Linux**  
Read the [full Part 2](CTF_Forensics_Part_2_Linux_Commands.md) for examples and explanations. Challenge systems must be explicitly authorized.

## First 60 seconds

```bash
file artifact && stat artifact && sha256sum artifact
xxd -l 64 artifact
strings -a -n 5 artifact | head
strings -a -e l artifact | head    # Windows/UTF-16LE
```

## Find and search

```bash
pwd; ls -lah; tree -a -L 2
find . -type f -iname '*.txt'
find . -type f -size +10M
find . -type f -mmin -60
find . -type f -print0 | xargs -0 -r file
grep -rInI 'flag' .
grep -rInI -E 'flag|password|secret|token' .
grep -Eo '[A-Za-z0-9_]+\{[^}]+\}' dump.txt
grep -aEo 'CTF\{[^}]+\}' binary.bin
grep -inC 3 'error' log.txt
rg --hidden -n 'secret' .        # optional ripgrep
```

## Transform and count

```bash
sed -n '10,25p' log.txt
sed -nE 's/.*token=([^& ]+).*/\1/p' log.txt
awk -F: '{print $1,$7}' /etc/passwd
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head
cut -d: -f1 /etc/passwd
tr -d '\r' < windows.txt
sort -u names.txt
wc -l log.txt
tail -n 50 log.txt
```

## Hex, decoding, extracting

```bash
xxd -s 0x100 -l 128 artifact
xxd -r -p hex.txt > restored.bin
printf '%s' 'ZmxhZw==' | base64 -d
printf '%s' '666c6167' | xxd -r -p
printf '%s' 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
dd if=dump.bin of=carved.zip bs=1 skip=54321 status=none
unzip -l archive.zip
unzip archive.zip -d out/
7z l archive.7z
7z x archive.7z -oout/
tar -tf archive.tar
tar -xf archive.tar -C out/
```

## SSH / network

```bash
ssh user@host
ssh -p 2222 user@host           # lowercase p
ssh -i key -p 2222 user@host
ssh user@host 'ls -lah'
scp -P 2222 user@host:/tmp/file .   # UPPERCASE P
scp file user@host:/tmp/
curl -i https://example.org
curl -L -o file.bin https://example.org/file
nc -nv host 31337
```

## Pipes and output

```bash
cmd | grep 'match'
cmd > new.txt                   # OVERWRITE
cmd >> results.txt              # append
cmd 2> errors.txt               # stderr
cmd > all.txt 2>&1              # stdout + stderr
cmd | tee results.txt           # display + save
cmd1 && cmd2                    # only if success
cmd1 || cmd2                    # only if failure
```

## Shell/regex gotchas

- `grep -E`: regex; `grep -F`: literal; `grep -i`: case insensitive; `grep -I`: ignore binary; `grep -l`: print matching filenames.
- `find -name '*.png'`: **quote** wildcards; `find ... \( -name '*.png' -o -name '*.jpg' \)` groups alternatives.
- `uniq -c` counts neighboring lines: sort first.
- `strings -e l`: Windows-style UTF-16LE.
- `xxd -r -p`: plain hex text to bytes; `xxd -r` for regular xxd dumps.
- `dd ... bs=1 skip=N`: N is a *decimal byte offset* unless explicitly converted.
- `ssh -p` vs `scp -P`: port flag differs in case.
- `--` before a filename protects names beginning with `-`.
- Preserve original evidence, extract into a scratch directory, avoid root where not needed.

## Flag hunting template

```bash
# Replace PREFIX with the contest's flag prefix
find . -type f -print0 | xargs -0 -r file | less -S
grep -rInI -E 'PREFIX\{[^}]+\}|password|secret|key' . | head -100
```
