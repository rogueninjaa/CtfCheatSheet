# CTF Forensics — Part 2: Linux Commands & File Analysis

**Offline reference · Bash/GNU/Linux · Prepared 19 November 2026**

**Purpose:** A practical syntax-first reference for authorized CTF challenges. Replace example paths, flag prefixes and hosts with those supplied by the challenge. Commands assume a GNU/Linux environment; some flags differ on macOS/BSD. The `#` comments are explanations, not part of the command.

## 0. The 60-second investigation workflow

```bash
mkdir -p ~/ctf/challenge/{original,work,output}
cp -- suspicious_file ~/ctf/challenge/original/
cd ~/ctf/challenge/work
cp ../original/suspicious_file .

file suspicious_file                      # true type (don't trust extension)
stat suspicious_file                      # size, timestamps, metadata
sha256sum suspicious_file                 # record evidence checksum
xxd -l 64 suspicious_file                 # inspect first 64 bytes (if xxd installed)
strings -a -n 5 suspicious_file | head -50 # extract printable clues
```

If you don't have `xxd`: `od -Ax -tx1z -N 64 suspicious_file` or `hexdump -C -n 64 suspicious_file`. Keep an untouched original; write extracted/carved files to `output/`.

## 1. Shell survival: paths, quoting, navigation

| Syntax | Purpose |
|---|---|
| `pwd` | Print current directory |
| `ls -lah` | All entries, long listing, human-readable sizes |
| `ls -lat` | Sort by modification time, newest first |
| `ls -la --time=atime` | Access-time listing (GNU `ls`) |
| `tree -a -L 2` | Directory tree including hidden files; max depth 2 |
| `cd /path/to/dir` / `cd ..` / `cd -` | Go to directory / parent / previous directory |
| `mkdir -p output/extracted` | Create directory tree |
| `cp -a source output/` | Preserve mode, timestamps, symlinks when copying |
| `readlink -f suspicious-link` | Resolve symbolic link's absolute target |
| `realpath ./filename` | Absolute canonical path |
| `history | tail -30` | Show recent shell commands |
| `man grep` / `grep --help` | Built-in documentation (offline) |

**Quote filenames!** Use `cat -- 'file name.txt'`, `grep -n 'flag' -- '-odd-name.txt'`, `find . -name '*.log'`. `--` ends option parsing. `*.txt` (unquoted) expands in the shell; `'*.txt'` (quoted) is passed literally to `find -name`.

```bash
printf '%s\n' *.txt                    # print matching file names, one per line
printf '%s\n' 'flag{literal_text}'      # output without echo escaping surprises
command -v toolname                     # check whether tool is installed
which toolname                          # less reliable than command -v
```

**Wildcards:** `*` = any sequence; `?` = one character; `[0-9]` = a digit; `.[!.]*` or `ls -a` for hidden files (plain `*` skips dotfiles by default). An unmatched wildcard may remain unexpanded in Bash.

## 2. Pipes, redirects, and shell operators

| Syntax | Meaning |
|---|---|
| `cmd1 | cmd2` | Feed stdout from cmd1 into stdin of cmd2 |
| `cmd > out.txt` | Overwrite stdout file |
| `cmd >> out.txt` | Append stdout |
| `cmd 2> errors.txt` | Redirect stderr only |
| `cmd > all.txt 2>&1` | Both stdout and stderr to one file |
| `cmd 2>&1 | tee log.txt` | Display and save both output streams |
| `cmd < input.txt` | Use file as stdin |
| `cmd1 && cmd2` | Run cmd2 only if cmd1 succeeds |
| `cmd1 || cmd2` | Run cmd2 only if cmd1 fails |
| `cmd1 ; cmd2` | Always run both sequentially |
| `cmd &` | Run in background |
| `cmd | tee findings.txt` | Show results and save them |
| `$(command)` | Substitute command's stdout |

**Beware:** `>` truncates output immediately. `2>&1 >out` and `>out 2>&1` do **not** behave identically. A pipeline's status usually reflects the final command only; use `set -o pipefail` in Bash if failure detection matters.

```bash
strings -a suspicious.bin | grep -i 'password' | tee clues.txt
find . -type f 2>/dev/null | wc -l
sha256sum artifact.bin >> hashes.txt
```

**Here document** (paste multi-line input to a tool):

```bash
cat > notes.txt <<'END'
first clue
second clue
END
```

## 3. Identify files, metadata, differences, timestamps

```bash
file artifact                        # identify from magic bytes
file -b artifact                     # just the type, no filename
file --mime-type artifact            # MIME type
stat artifact                        # size, permissions, atime/mtime/ctime
stat -c '%n %s bytes %y' artifact    # name, bytes, modification date
ls -lah --full-time artifact         # full timestamp (GNU ls)
du -ah . | sort -h | tail -20         # largest items (includes dirs)
df -hT                               # free space and filesystem type
sha256sum artifact                   # SHA-256 evidence fingerprint
md5sum artifact                      # MD5 when a challenge expects it
cmp -l file1 file2 | head            # byte-by-byte differences (1-based positions)
diff -u old.txt new.txt              # text comparison
```

- **mtime**: file contents last modified; **ctime**: inode metadata last changed (not creation time); **atime**: last access (may be disabled or deferred by filesystem). `stat` may show **Birth** if supported. Opening a file can affect atime; preserve originals.
- A filename or extension is **not** proof of type. `file` uses signatures and heuristics; verify suspicious cases with hex.

## 4. GREP: search inside files (high priority)

```bash
grep 'secret' notes.txt                        # matching lines (case sensitive)
grep -i 'secret' notes.txt                     # ignore case
grep -n 'secret' notes.txt                     # show line numbers
grep -inC 3 'secret' notes.txt                 # 3 context lines each side
grep -v '^#' config.txt                       # exclude comment lines
grep -E 'flag|password|token' notes.txt        # extended regex alternation
grep -F 'CTF{a+b?}' notes.txt                  # literal string, no regex interpretation
grep -Eo '[A-Za-z0-9_]+\{[^}]+\}' dump.txt    # only print flag-shaped matches
grep -ioE 'password|passwd|secret|token' x     # case-insensitive, only matches
grep -l 'secret' *.txt                        # print filenames only
grep -L 'secret' *.txt                        # filenames with NO match
grep -c 'ERROR' service.log                   # count matching lines
grep -m 1 'needle' giant.log                  # stop after first match
grep -RIn 'needle' ./evidence/                # recurse, line numbers, ignore binary
# Better with explicit binary filtering:
grep -rInI --include='*.log' 'failed' .       # recurse, only .log, skip binary
grep -rInI --exclude-dir='.git' 'flag' .      # ignore directory
grep -aEo 'CTF\{[^}]+\}' artifact.bin         # treat binary as text (possible huge output)
```

**Important option meanings:** `-r` recurse, `-R` recurse and follow symlinks; `-i` ignore case; `-n` line number; `-o` matching portion only; `-E` extended regular expressions; `-F` literal; `-a` treat binary as text; `-I` skip binary; `-A 5` after, `-B 5` before, `-C 5` both. `grep -I` is uppercase i; `-l` is lowercase L.

**Regex essentials (with `grep -E`):**

| Pattern | Meaning |
|---|---|
| `^user` | starts with `user` |
| `done$` | ends with `done` |
| `.` | any single character |
| `.*` | zero or more characters |
| `[0-9]+` | one or more digits |
| `[[:xdigit:]]+` | one or more hexadecimal characters |
| `foo|bar` | either alternative |
| `pass(word)?` | optional `word` |
| `CTF\{[^}]*\}` | `CTF{...}` until next `}` |

`grep -P` enables Perl-style regex where supported (e.g. `grep -Po '(?<=token=)[^& ]+' file`); not available on every system. `\d` is **not** portable with `grep -E`; use `[0-9]`.

### Ripgrep (`rg`) — if installed

```bash
rg -n -i 'flag|secret' .                    # fast recursive search
rg --hidden 'token' .                      # include hidden files
rg -uuu 'password' .                       # include hidden + ignored files; binary still generally filtered
rg -l 'CTF\{' .                            # matching file paths only
rg -n -g '*.json' 'token' .                 # search only JSON
```

Ripgrep honors `.gitignore` by default; use `--hidden`, `--no-ignore`, or `-uuu` when forensic clues may be in hidden/ignored files. **Binary content:** use `strings` or `grep -a` as needed.

## 5. FIND: locate by name, type, size, date, permissions

```bash
find . -type f                              # files under current directory
find . -type d                              # directories
find . -type l                              # symbolic links
find . -type f -iname '*.txt'              # case-insensitive extension
find . -type f -name '.*'                  # hidden dotfiles
find . -type f -size +10M                 # larger than 10 MiB (rounded-size test)
find . -type f -size -100k                # smaller than 100 KiB (rounded-size test)
find . -type f -empty                     # zero-byte files
find . -type f -mmin -30                  # modified <30 minutes ago
find . -type f -mtime -1                  # modified <24 hours ago
find . -type f -newermt '2026-11-19'      # modified after start of date
find . -type f -perm /111                 # any executable bit set
find . -type f -user www-data             # owned by www-data
find . -type f -name '*.conf' -exec file {} \;     # run per match
find . -type f -name '*.jpg' -exec file {} +      # batch where possible
find . -maxdepth 2 -type f -printf '%p %s bytes\n'
```

**Group `-o` conditions or the defaults can surprise you:**

```bash
find . -type f \( -iname '*.jpg' -o -iname '*.png' \)
find . -path './.git' -prune -o -type f -print   # exclude .git subtree
```

**Safe filename handling** (handles spaces, tabs and newlines):

```bash
find . -type f -print0 | xargs -0 -r file
find . -type f -print0 | while IFS= read -r -d '' f; do
    printf 'FILE: %s\n' "$f"
done
```

`xargs -0` pairs with `find -print0`. Without both, filenames containing spaces/newlines can break your commands. `-r` = do not run if no input (GNU xargs).

## 6. STRINGS, HEX, BINARY: hidden-text triage

```bash
strings artifact.bin                      # printable ASCII-ish sequences (min 4)
strings -a -n 6 artifact.bin             # scan whole file; min length 6
strings -a -t x artifact.bin             # display hex offsets
strings -a -t d artifact.bin             # display decimal offsets
strings -a -e l artifact.bin             # 16-bit little-endian strings (UTF-16LE-ish)
strings -a -e b artifact.bin             # 16-bit big-endian strings
strings -a artifact.bin | grep -iE 'flag|pass|key|token'
```

`strings -e l` is important for Windows artifacts (UTF-16LE). Not every Unicode or compressed/encrypted string will be visible.

```bash
xxd artifact.bin | head -30               # hex + ASCII preview
xxd -l 64 artifact.bin                   # first 64 bytes
xxd -s 256 -l 128 artifact.bin           # 128 bytes starting at byte 256
xxd -s 0x100 -l 64 artifact.bin          # hexadecimal seek offset
xxd -p artifact.bin | head               # continuous 'plain' hexadecimal
xxd -r -p hex.txt > recovered.bin        # plain hex -> binary bytes
od -Ax -tx1z -N 64 artifact.bin           # fallback if xxd missing
hexdump -C artifact.bin | head            # canonical hex dump
```

**Manual carving** after finding an offset, e.g. ZIP starts at decimal byte 54321:

```bash
dd if=container.bin of=recovered.zip bs=1 skip=54321 status=none
file recovered.zip
unzip -l recovered.zip
```

Limit the extraction when you know a length: add `count=12345`. `bs=1` is convenient but slow on massive files; GNU `dd` supports `iflag=skip_bytes,count_bytes skip=54321 count=12345` for byte-precise offsets with larger block sizes. `dd` input/output names are `if=` and `of=`; **double-check them before execution**.

**Magic numbers (starts of files):**

| Type | Leading bytes / signature |
|---|---|
| PNG | `89 50 4e 47 0d 0a 1a 0a` |
| JPEG | `ff d8 ff` |
| GIF | ASCII `GIF87a` or `GIF89a` |
| ZIP / DOCX / XLSX | `50 4b 03 04` (common; other ZIP signatures exist) |
| PDF | ASCII `%PDF-` |
| ELF executable | `7f 45 4c 46` |
| gzip | `1f 8b` |
| SQLite | ASCII `SQLite format 3` followed by NUL |
| Windows PE executable | ASCII `MZ` (at offset 0) |

Signatures can also occur *inside* containers. Presence alone doesn't guarantee a valid extracted file.

## 7. SED, AWK, CUT, TR, SORT, UNIQ, WC

### sed — print ranges or transform lines

```bash
sed -n '10,25p' file.txt                 # display lines 10 through 25
sed -n '/BEGIN/,/END/p' file.txt        # display matching region
sed -n '/password/p' file.txt          # grep-like matching lines
sed 's/old/new/' file.txt              # replace first occurrence on each line
sed 's/old/new/g' file.txt             # replace all on each line
sed -nE 's/.*token=([^ &]+).*/\1/p' file.txt  # extract token value, print matches
sed '/^$/d' file.txt                   # remove blank lines (stdout only)
sed 's/\r$//' windows.txt              # remove CR from CRLF lines
```

`sed` ordinarily prints every input line. For an **extract-only** substitution, combine `-n` with the trailing `p` substitution flag. Editing in place (`sed -i`) changes the file: avoid on original evidence.

### awk — columns, conditions, counts, calculations

```bash
awk '{print $1}' file.txt                 # whitespace-separated first field
awk '{print $NF}' file.txt                # last field
awk 'NR>=10 && NR<=20 {print}' file.txt  # lines 10–20
awk -F: '{print $1,$7}' /etc/passwd       # colon delimiter: username & shell
awk -F, 'NR>1 {print $2}' table.csv       # second field, skip header; NOT robust for quoted CSV
awk '$3 > 100 {print $1,$3}' data.txt     # numeric filter
awk '/ERROR/ {count++} END {print count+0}' server.log
awk '{count[$1]++} END {for (x in count) print count[x], x}' ips.txt | sort -nr
awk '{printf "%06d %s\n", NR, $0}' file.txt # numbered lines
```

`$0` = full line, `$1` = first field, `$NF` = last field, `NR` = line number, `NF` = number of fields, `FS` = field separator. `-F` sets the field separator. `awk -F,` is suitable for **simple unquoted** CSV only.

### One-liners used constantly

```bash
cut -d: -f1 /etc/passwd            # first colon-separated field
cut -c1-8 hashes.txt              # first 8 characters (character positions)
tr 'A-Z' 'a-z' < text.txt          # lowercase ASCII
tr -d '\r' < file.txt             # remove carriage returns
tr -s ' ' < file.txt               # squeeze repeated spaces
sort names.txt                     # alphabetical order
sort -u names.txt                  # sort and deduplicate
sort -n numbers.txt                # numeric
sort -nr counts.txt                # numeric descending
sort -h sizes.txt                  # human-readable sizes
uniq -c sorted.txt                 # count consecutive identical lines
sort entries.txt | uniq -c | sort -nr | head -10
wc -l access.log                   # line count
wc -c artifact.bin                 # byte count
head -n 30 log.txt                 # first 30 lines
tail -n 50 log.txt                 # last 50 lines
tail -f log.txt                    # continuously follow appended log
less -S giant.log                  # sideways scroll long lines; /pattern searches; q quits
nl -ba file.txt                    # number all lines (including blanks)
```

`uniq` **doesn't deduplicate nonadjacent lines** until you sort (unless you specifically want runs). For JSON use `jq` instead of fragile delimiter parsing.

## 8. Logs, filtering, counting, and structured data

```bash
# Investigate top source IPs in a simple first-column log:
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head -20

# Find nearby context around suspicious log line:
grep -inC 5 'authentication failure' auth.log

# Count error lines by source using grep:
grep -Ei 'error|failed|denied' service.log | wc -l

# JSON (if jq installed):
jq '.' data.json                              # pretty print
jq -r '.user.name' data.json                  # raw output
jq -r '.events[] | select(.type=="login") | .ip' data.json
python3 -m json.tool data.json                # format/validate JSON fallback

# CSV/Tables:
column -s, -t simple.csv | less -S            # visually align simple CSV
```

Quoted CSV fields and multiline values require a real CSV parser (e.g. Python `csv`). Many logs are not whitespace-delimited in the way you expect; inspect sample lines before using awk column positions.

## 9. Encoding/decoding (often mistaken for encryption)

```bash
printf '%s' 'ZmxhZw==' | base64 -d          # base64 -> text
base64 -d < encoded.txt > decoded.bin       # base64 -> binary
printf '%s' 'MFRGG===' | base32 -d          # base32 -> bytes
printf '%s' '666c6167' | xxd -r -p          # hex -> text: flag
printf '%s' 'hello' | xxd -p                 # text -> hex
printf '%s' 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'  # ROT13
iconv -f UTF-16LE -t UTF-8 input.txt > utf8.txt
# URL-decode percent-encoded text using Python standard library:
python3 -c 'import urllib.parse; print(urllib.parse.unquote("flag%7Btest%7D"))'
```

- **Base64** often ends in `=` or `==` (not always); **hex** uses digits 0–9 and A–F; **ROT13** rotates letters; **XOR** may need a key. Decoding can produce another binary file, so always run `file` on output.
- Beware accidental newline changes: `printf '%s' 'text'` vs `echo 'text'` (which usually appends newline). This matters for hashes and exact bytes.

## 10. Archives and compression (inspect before extracting)

```bash
unzip -l archive.zip                       # list ZIP contents
unzip archive.zip -d extracted/           # extract ZIP to directory
unzip -p archive.zip inner.txt            # print one contained file to stdout
7z l archive.7z                           # list 7z content
7z x archive.7z -oextracted/              # extract with full paths; NO space after -o
7z t archive.7z                           # test archive integrity
tar -tf archive.tar                        # list TAR contents
tar -xf archive.tar -C extracted/          # extract TAR (target directory must exist)
tar -tzf archive.tar.gz                   # list gzipped TAR
tar -xzf archive.tar.gz -C extracted/      # extract gzipped TAR
gzip -dc data.gz > data                   # decompress gzip stream
xz -dc data.xz > data                     # decompress xz stream
zstd -dc data.zst > data                  # decompress zstd stream
```

**WARNING:** Don't blindly extract untrusted archives as root. Archives may contain dangerous paths, symlinks, or giant decompression bombs. Preview listings and use a dedicated scratch directory.

**CTF password-recovery reference (authorized challenge files only):**

```bash
zip2john locked.zip > zip.hash
john --wordlist=/usr/share/wordlists/rockyou.txt zip.hash
john --show zip.hash
# Some environments provide 7z2john or 7z2john.pl for 7z.
```

If the ZIP password isn't in the wordlist, look for contextual hints elsewhere in the challenge. Password tools and package paths differ across distributions.

## 11. Permissions, symlinks, hidden attributes

```bash
id                              # current uid, gid, groups
id username                     # inspect account
ls -l file                      # -rwxr-xr-x, owner, group
stat -c '%a %U:%G %n' file       # octal permissions and ownership
getfacl file                    # ACL entries (if installed)
getfattr -d file                # extended attributes (if installed)
lsattr file                     # ext filesystem attributes (if supported)
find . -type l -ls              # symbolic links
readlink link                   # immediate target
readlink -f link                # resolved path
getcap -r /path 2>/dev/null     # Linux capabilities (if installed)
```

`chmod 600 private_key` fixes overly open *local SSH key permissions*, but changing permissions/timestamps on forensic originals may damage evidence. Avoid it on source evidence.

## 12. Disk/filesystem reconnaissance (deeper in Part 4)

```bash
lsblk -f                          # block devices, filesystems, mountpoints
sudo fdisk -l evidence.img        # partition table of raw disk image
file -s evidence.img             # identify raw artifact
blkid evidence.img               # superblock/partition hints (may not recognize disk image)
df -hT                           # filesystem capacity and type
findmnt                          # currently mounted filesystems
sudo mount -o ro,loop filesystem.img /mnt/ctf      # only for a standalone filesystem image
# For ext3/ext4 filesystem images, avoid journal replay:
sudo mount -t ext4 -o ro,noload,loop filesystem.ext4 /mnt/ctf
sudo umount /mnt/ctf
```

A **full-disk image containing a partition table is not the same as a filesystem image**. You may need the correct partition byte offset or loop partition mappings (`losetup -Pf --read-only`); don't simply mount the full disk at offset zero. Use write protection/read-only mounts. Detailed partition offsets, TSK and carving come later.

## 13. Processes, sockets, and logs (live systems)

```bash
ps aux                                  # running processes
ps -eo pid,ppid,user,cmd --sort=pid     # selected process fields
pstree -ap                              # process tree (if installed)
lsof -p 1234                            # open files of PID 1234
lsof -i -nP                             # network sockets (if installed)
ss -tulpen                              # listening TCP/UDP sockets + process info
ss -tnp                                 # TCP sockets + processes
journalctl -n 100 --no-pager            # last 100 journal lines
journalctl -u ssh --no-pager            # SSH unit logs (unit name varies)
journalctl --since '2026-11-19 14:00' --until '2026-11-19 15:00'
last -F | head                          # recent logins (if supported)
who                                     # current sessions
```

Run only if the challenge grants shell access to that machine. Some commands need `sudo` for complete information. Avoid assuming a lack of output means no activity (permissions and logging configuration matter).

## 14. SSH, SCP, SFTP, remote challenges

```bash
ssh user@challenge.host                         # SSH on port 22
ssh -p 2222 user@challenge.host                 # custom port (lowercase -p)
ssh -i ~/.ssh/ctf_key user@challenge.host        # private key authentication
ssh -i ~/.ssh/ctf_key -p 2222 user@challenge.host
ssh -v user@challenge.host                      # verbose connection debugging
ssh user@challenge.host 'pwd; ls -la'           # execute remote commands
ssh -J jumpuser@jump.host user@internal.host    # SSH jump host (if permitted)
ssh -L 8080:127.0.0.1:80 user@challenge.host    # access remote port 80 via localhost:8080
```

```bash
scp sample.txt user@challenge.host:/tmp/          # upload to challenge host
scp -P 2222 user@challenge.host:/tmp/result ./    # download, custom port (CAPITAL -P)
scp -i ~/.ssh/ctf_key sample.txt user@challenge.host:/tmp/
sftp -P 2222 user@challenge.host                 # SFTP, custom port (CAPITAL -P)
```

**Ports:** SSH `ssh -p` vs SCP/SFTP `-P`. SSH requires an authorized host and credentials; a host-key mismatch might indicate a changed machine or attack—verify before changing your `known_hosts`. Avoid disabling host-key verification casually. Set local private keys to `chmod 600 keyfile` if SSH rejects permissive mode.

A remote CTF shell may be restricted: don't assume full utilities, outbound network access, or `sudo` privileges. `Ctrl+C` interrupts, `Ctrl+D` sends EOF/logs out, `Ctrl+R` searches your shell history.

## 15. Network/file transfers from the command line

```bash
curl -I https://example.org/file         # HTTP response headers only
curl -i https://example.org/file         # headers AND body
curl -L -o artifact.bin 'https://example.org/file'  # follow redirects, download
curl -sS https://example.org/file        # quiet progress but show errors
wget -O artifact.bin 'https://example.org/file'
python3 -m http.server 8000             # local read-only-style file-server use; serves current directory
nc -nv challenge.host 31337             # connect to CTF TCP service (netcat variant dependent)
```

`python3 -m http.server` **exposes files to reachable clients** and is not hardened; do not run in a directory containing private evidence/secrets on a public network. For CTF uploads/downloads always use endpoints supplied or authorized by organizers.

## 16. Small Bash scripts to automate repetitive analysis

```bash
# Iterate through files safely (simple glob; does not recurse):
for f in *.bin; do
    [ -e "$f" ] || continue
    printf '== %s ==\n' "$f"
    file -- "$f"
    strings -a -- "$f" | grep -iE 'flag|password' | head -10
done
```

```bash
# Recursive search for names with correct special-character handling:
find evidence -type f -print0 | while IFS= read -r -d '' f; do
    if file -b -- "$f" | grep -qi 'zip archive'; then
        printf 'Potential ZIP: %s\n' "$f"
    fi
done
```

```bash
# Keep a command transcript (Bash/Linux)
script -q -f commands.log       # start shell logging
# ... work here ...
exit                           # end transcript
```

`script` records terminal output (and may capture sensitive secrets/password-related output); treat logs as sensitive, not shareable by default. Recording a session is useful for a CTF team's write-up if competition rules permit it.

## 17. Practical CTF recipes

### Recipe A — A flag hidden in one of 20,000 files

```bash
find evidence -type f | wc -l
find evidence -type f \( -iname '*.txt' -o -iname '*.log' -o -iname '*.conf' \)
grep -rInI -E 'CTF\{[^}]+\}|flag|secret' evidence/ | head -100
find evidence -type f -size +1M -printf '%s %p\n' | sort -nr | head
```

### Recipe B — The image extension lies

```bash
file mystery.jpg
xxd -l 32 mystery.jpg
binwalk mystery.jpg     # if installed
```

If it is actually a ZIP, use `unzip -l mystery.jpg`; don't modify the original just to rename it.

### Recipe C — Binary file with clues

```bash
strings -a -t x -n 5 memory.bin | grep -iE 'pass|flag|key|http'
strings -a -e l memory.bin | grep -i 'flag'
xxd -s 0x200 -l 128 memory.bin
```

The `-t x` offsets are hexadecimal. `dd skip=` values are decimal by default (shell arithmetic like `$((0x200))` can convert).

### Recipe D — Extract tokens from URL-like logs

```bash
grep -Eo 'token=[^&[:space:]]+' requests.log | cut -d= -f2- | sort -u
sed -nE 's/.*session=([^&[:space:]]+).*/\1/p' requests.log | sort -u
```

### Recipe E — Find recent, suspicious files

```bash
find evidence -type f -newermt '2026-11-19 00:00' -printf '%TY-%Tm-%Td %TH:%TM %s %p\n' | sort
find evidence -type f -size +100M -printf '%s %p\n' | sort -nr | head -20
find evidence -type f -perm /111 -print
```

Remember timestamps can be forged or affected by extraction/copying. If files came from an archive, extraction time may not tell the full story.

### Recipe F — You see a hex dump in a text file

```bash
# For a file containing plain hex bytes: 89504e47...
xxd -r -p hexdump.txt > rebuilt.bin
file rebuilt.bin
```

For a standard `xxd` formatted dump with offsets and ASCII columns, use `xxd -r hexdump.txt > rebuilt.bin` instead.

### Recipe G — You see a suspicious encoded string

```bash
printf '%s' 'ZmxhZ3t0ZXN0fQ==' | base64 -d; printf '\n'
printf '%s' '666c61677b746573747d' | xxd -r -p; printf '\n'
```

### Recipe H — Is the flag in the last few kilobytes?

```bash
tail -c 4096 suspect.jpg | strings -a
# For a useful hexadecimal tail, calculate file size, then seek:
size=$(stat -c %s suspect.jpg)
start=$(( size > 4096 ? size - 4096 : 0 ))
xxd -s "$start" suspect.jpg | head -100
```

## 18. Common pitfalls (read before the contest)

1. **`ssh -p` vs `scp -P`:** different case.
2. **`find -name '*.txt'`:** quote the wildcard; otherwise the shell expands it first.
3. **`grep -E` vs `grep -F`:** regex vs literal pattern.
4. **`grep -I` vs `grep -i` vs `grep -l`:** skip binary vs ignore case vs filename-only.
5. **`strings -a` and `strings -e l`:** default may miss UTF-16LE text.
6. **`uniq -c` counts adjacent repeats:** `sort | uniq -c` for global counts.
7. **`head`, `tail`, `grep` on binary:** may skip data or mangle output; use `file`, `strings`, `xxd` and save binary with redirects.
8. **`sed -n ... p`:** `-n` prevents printing every line as well as matches.
9. **`awk -F,` isn't a full CSV parser:** quoted commas break simple field handling.
10. **Offset confusion:** binwalk displays both decimal and hex; `dd skip=` defaults to decimal bytes when `bs=1`.
11. **Never run extraction as root by default** on untrusted material.
12. **Don't edit original artifacts:** hashes and metadata matter.
13. **Read the flag format** from challenge instructions; `flag{...}` is not universal.
14. **Tool availability varies:** check `command -v` or `--help` before assuming syntax.

## 19. 20-command emergency checklist

```bash
pwd
ls -lah
file suspect
stat suspect
sha256sum suspect
xxd -l 64 suspect
strings -a -n 5 suspect | head
strings -a -e l suspect | head
grep -rInI 'flag' .
grep -rInI -E 'password|secret|token' .
find . -type f -size +1M
find . -type f -iname '*.txt'
find . -type f -print0 | xargs -0 -r file
sed -n '1,30p' notes.txt
awk -F: '{print $1}' /etc/passwd
sort candidates.txt | uniq -c | sort -nr
xxd -r -p hex.txt > decoded.bin
base64 -d < encoded.txt > decoded.bin
unzip -l archive.zip
ssh -p 2222 user@challenge.host
```

---

**Next topic:** Part 3 — Wireshark/TShark and PCAP forensics, taught as a full investigation from capture overview → conversations → protocol filters → stream reconstruction → exporting objects → finding exfiltration and credentials.
