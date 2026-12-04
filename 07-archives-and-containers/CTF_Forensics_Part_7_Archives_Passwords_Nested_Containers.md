# CTF Forensics — Part 7: Archives, Passwords & Nested Containers

**Offline field guide | ZIP · TAR · gzip · bzip2 · xz · zstd · 7z · RAR · John · Hashcat · repairs · carving**

> Scope: practice/competition files you are authorized to analyze. Prefer a **copy** of the evidence, extract into a **fresh directory**, and inspect filenames before extraction. The `zip -P` option is useful for local labs only: it exposes the password on command lines and ZIP's traditional encryption is weak.
>
> **Conventions:** `archive.zip`, `sample.7z`, `backup.rar`, `words.txt`, `hash.txt` are placeholders. Replace with actual filenames. Paths with spaces must be quoted. Commands assume Linux Bash, GNU utilities, and where appropriate John the Ripper Jumbo / Hashcat / 7-Zip.

---

## 0. Fast triage decision tree

Given one unknown file:

```bash
mkdir -p case/output
cp -- mystery.bin case/
cd case
file mystery.bin
ls -lah mystery.bin
sha256sum mystery.bin
xxd -l 64 mystery.bin          # if xxd missing: od -Ax -tx1 -N64 mystery.bin
strings -a mystery.bin | head -30
7z l mystery.bin              # if installed; can identify many formats
binwalk mystery.bin           # if installed; look for embedded signatures
```

1. **Format recognized?** List members before extraction. Use `unzip -l`, `tar -tf`, `7z l`, `unrar l`, or `file`.
2. **File encrypted?** Try clues / password candidates; only then extract a hash and use John/Hashcat.
3. **Nested layers?** Identify each newly extracted file with `file`, then repeat; do not assume extensions.
4. **Corrupted?** Make a copy, test with a second tool; ZIP may be salvageable from local headers.
5. **Appended data?** Inspect `binwalk`, locate `PK\x03\x04` or `7z` signatures and carve a copy.
6. **Flag not visible?** Search hidden files, metadata, extra comments, archive names, encoding layers.

**Quick commands:**

```bash
file *
find . -type f -print0 | xargs -0 -r file
grep -rInaE 'flag\{|ctf\{|secret|pass(word)?' .
find . -type f -name '.*' -print
find . -type f -size +10M -print
```

---

## 1. What is an archive vs. compression vs. encryption?

- **Archive / container**: combines files and paths in one structure (TAR, ZIP, 7z, RAR).
- **Compression**: reduces data size (DEFLATE, gzip, bzip2, xz, zstd). `file.gz` usually compresses *one file*; `file.tar.gz` first archives, then compresses.
- **Encryption**: protects contents with a key/password. A compressed archive is not necessarily encrypted.
- **Encoding**: changes representation (Base64, hex) without secrecy; it can surround an archive.
- **Nested container**: an archive inside an archive, e.g. `outer.zip -> inner.tar.gz -> secret.txt`.
- **Polyglot/appended**: another format appears at an offset in a legitimate-looking file.

### Magic bytes / signatures (most useful)

| Format | Hex signature | ASCII / note |
|---|---|---|
| ZIP local file header | `50 4b 03 04` | `PK..`; may begin after a prefix |
| ZIP central directory | `50 4b 01 02` | `PK..` |
| ZIP end of central directory | `50 4b 05 06` | `PK..`; often near end |
| 7z | `37 7a bc af 27 1c` | `7z` magic |
| RAR4 | `52 61 72 21 1a 07 00` | `Rar!...` |
| RAR5 | `52 61 72 21 1a 07 01 00` | newer RAR |
| gzip | `1f 8b` | often `.gz` |
| bzip2 | `42 5a 68` | `BZh` |
| xz | `fd 37 7a 58 5a 00` | `.7zXZ.` |
| zstd frame | `28 b5 2f fd` | `.zst` |
| TAR | `ustar` around offset **257** | plain TAR often has no prefix magic |
| PNG | `89 50 4e 47 0d 0a 1a 0a` | can hide an appended ZIP |
| PDF | `25 50 44 46 2d` | `%PDF-` |

```bash
file unknown.dat
xxd -l 32 unknown.dat
od -An -tx1 -N16 unknown.dat
# Find textual ZIP local headers' byte offsets (NOT every match is a valid ZIP)
grep -aob $'PK\003\004' unknown.dat
# Look for archive headers anywhere in file
binwalk unknown.dat
```

**Important:** ZIP offsets from `grep -abo`/`binwalk` are in **bytes**. `dd skip` below uses bytes if `bs=1`.

---

## 2. Reconnaissance: inspect before extracting

```bash
file archive.zip
stat archive.zip
sha256sum archive.zip
unzip -l archive.zip             # members, sizes
unzip -Z -1 archive.zip          # names only (Info-ZIP)
zipinfo -v archive.zip           # extended metadata, method, encryption
unzip -t archive.zip             # integrity test; encrypted members need password
7z l archive.zip                 # alternative, supports many formats
7z l -slt archive.zip            # technical listing
strings -a archive.zip | head
```

Things to notice: odd member names, zero-byte files, comments, `..` or absolute paths, unexpected uncompressed totals, huge compression ratios, hidden dotfiles, symlinks, multiple same-named entries, flags in archive comments, conspicuous timestamps, filenames ending in `.zip`, `.enc`, `.dat`.

### Look for archive comments

```bash
unzip -z archive.zip             # ZIP archive comment if any
zipinfo -z archive.zip           # comments (Info-ZIP)
7z l -slt archive.7z | less
```

**`unzip -l` output may not tell you whether the archive is safe to unpack.** Inspect suspicious paths before extraction.

---

## 3. ZIP and ZIP-based formats

### List, test, extract

```bash
unzip -l archive.zip
unzip -t archive.zip
mkdir -p out
unzip -q archive.zip -d out/      # quiet extraction to a new directory
unzip -p archive.zip path/in/archive.txt > recovered.txt
unzip -Z -1 archive.zip
zipinfo -v archive.zip | less
```

`-p` sends the **uncompressed member content to stdout**; it does not mean password. `-P` (capital) supplies a password on the CLI and can leak it via shell history / process listings; prefer interactive prompts.

```bash
unzip archive.zip -d out/        # prompted if needed
unzip -P 'known-pass' archive.zip -d out/  # only if appropriate; beware leakage
7z x archive.zip -oout7z        # alternative if unzip lacks AES support
```

### Create ZIP (for personal exercises only)

```bash
zip -r output.zip directory/
zip -j files.zip dir/a.txt dir/b.txt  # junk paths; do not preserve directories
zip -e secret.zip secret.txt         # prompt for legacy ZIP encryption
zip -P pass123 secret.zip secret.txt # demonstration only; leaks password
```

### ZIP encryption differences

- **Traditional PKZIP/ZipCrypto**: weak legacy encryption; commonly supported by `unzip`, `zip2john`, John, and some Hashcat modes.
- **WinZip AES**: stronger, different cryptographic/hash format; Info-ZIP `unzip` may report unsupported compression method even with the correct password. Try `7z x`.
- **A password prompt does not prove every member is encrypted**: archives can mix encrypted/unencrypted files.
- ZIP filenames and central directory entries can be visible without the password (for most conventional ZIP archives).

### OOXML/Java archives also use ZIP structures

`.docx`, `.xlsx`, `.pptx`, `.jar`, `.apk`, `.epub`, some `.odt` files are often ZIP containers; list them as such to search for hidden XML or embedded files:

```bash
unzip -l report.docx
unzip -p report.docx word/document.xml | head -c 500
unzip -l app.apk | head
```

---

## 4. TAR: an archive, not compression

```bash
tar -tf archive.tar                  # list members
tar -tvf archive.tar                 # verbose listing with metadata
tar -xf archive.tar -C out/         # extract; make out/ first
tar -xvf archive.tar -C out/        # verbose extraction
tar -xOf archive.tar path/to/x.txt > recovered.txt  # one member stdout
```

### Common compressed TAR combinations

| Format | List | Extract into existing `out/` |
|---|---|---|
| `.tar.gz`, `.tgz` | `tar -tzf a.tar.gz` | `tar -xzf a.tar.gz -C out/` |
| `.tar.bz2` | `tar -tjf a.tar.bz2` | `tar -xjf a.tar.bz2 -C out/` |
| `.tar.xz` | `tar -tJf a.tar.xz` | `tar -xJf a.tar.xz -C out/` |
| `.tar.zst` | `tar --zstd -tf a.tar.zst` | `tar --zstd -xf a.tar.zst -C out/` |

```bash
mkdir -p out
tar -tzf a.tar.gz | head
tar -xzf a.tar.gz -C out
```

`-t` list, `-x` extract, `-f` archive file, `-v` verbose, `-z` gzip, `-j` bzip2, `-J` xz, `-C` target directory. Use `-O` to write selected extracted members to stdout. GNU tar often auto-detects compression on input, but explicit switches are easier to memorize.

### TAR dangerous entries

TAR preserves things such as symlinks and permission bits. Before extracting, check `tar -tvf` for symlinks, files starting with `/`, `../`, suspicious device entries, or very large members. Avoid running extracted executable files. TAR extraction isn't a sandbox.

---

## 5. Single-file compression: gzip, bzip2, xz, zstd

For CTFs you often encounter **compression layers without an archive**.

```bash
file mystery.gz
# Test compressed streams without changing originals
gzip -t mystery.gz
bzip2 -t mystery.bz2
xz -t mystery.xz
zstd -t mystery.zst

# Decompress to a specific output (leave original in place)
gzip -dc mystery.gz > layer1
bzip2 -dc mystery.bz2 > layer1
xz -dc mystery.xz > layer1
zstd -dc mystery.zst > layer1
file layer1
```

`-d` decode; `-c` stdout. For zstd `-dc` may work; `zstd -d -c` is clearer.

```bash
# You can pipe instead of writing an intermediate compressed TAR
zstd -dc archive.tar.zst | tar -tf -
gzip -dc archive.tar.gz | tar -xf - -C out/
```

**Common trap:** `gunzip file.tar.gz` produces `file.tar`, not the extracted files. You still need `tar -xf file.tar`.

---

## 6. 7-Zip: format and CLI syntax

Depending on Linux installation, binary is named `7z` (p7zip) or `7zz` (modern 7-Zip). All commands below use `7z` as an example.

```bash
7z l archive.7z                 # list
7z l -slt archive.7z            # technical details
7z t archive.7z                 # test archive
7z x archive.7z -oout/         # extract preserving paths (NO SPACE after -o)
7z e archive.7z -oout_flat/     # extract without paths
7z x archive.7z -p             # interactively prompt for password (version dependent)
7z x archive.7z -p'knownpass'  # password in command line: not recommended
```

**`x` versus `e`:** `x` preserves folder paths; `e` flattens them and may cause collisions. Prefer `x` for forensics.

7z can offer AES-256 encryption and encrypted headers; if headers are encrypted, you may not even list member names without the password. `7z` / `7zz` tools can often extract ZIP and RAR archives as well; RAR support can vary with installation/build.

```bash
# Create encrypted 7z in your own lab (CLI password exposure concern)
7z a -t7z secret.7z secret.txt -mhe=on -p'pass123'
# Header encryption switch -mhe=on applies to 7z; do not assume same behavior for ZIP.
```

---

## 7. RAR: listing/extraction and versions

```bash
unrar l archive.rar               # list (if unrar installed)
unrar v archive.rar               # verbose listing
unrar t archive.rar               # test
unrar x archive.rar out/          # preserve paths
unrar e archive.rar out_flat/     # flatten paths
7z l archive.rar                  # fallback listing
7z x archive.rar -oout/          # fallback extraction; support varies
```

RAR3 and RAR5 use different password hash formats and cracking modes. `rar2john` prints a derived hash; it does **not** decrypt the archive itself.

---

## 8. Password discovery: clues BEFORE cracking

Look for evidence around the archive:

```bash
ls -la
find . -maxdepth 3 -type f -printf '%p\n'
grep -rInaE 'password|passphrase|hint|key|year|date|name' .
strings -a suspicious.jpg | grep -iE 'password|pass'
exiftool suspicious.jpg  # if the archive was found inside an image
unzip -z locked.zip
```

Common CTF hints: team name, pet name, timestamp, date of event, a year appended to a word, ZIP filename, title of an image, EXIF comment, text in another archive layer, base64-decoded password, repeated patterns in earlier layers.

### Try one known password manually

```bash
unzip locked.zip -d attempt/
# prompt appears if encrypted; avoid putting valuable passwords on command line
7z t locked.7z
# may prompt if archive encrypted
```

A quick wordlist attack for an **authorized challenge archive** is faster than random brute force if the clue suggests a short dictionary.

---

## 9. John the Ripper Jumbo + archive helpers

**The usual pipeline is:**

`encrypted archive -> *2john converter -> hash file -> john + wordlist -> password -> extraction tool`

### Which converter?

| Archive | Helper | Example |
|---|---|---|
| ZIP / PKZIP / WinZip AES (supported types) | `zip2john` | `zip2john file.zip > zip.hash` |
| RAR3 / RAR5 | `rar2john` | `rar2john file.rar > rar.hash` |
| 7z | `7z2john.pl` or variant | `perl /path/to/7z2john.pl file.7z > 7z.hash` |

The helpers are distributed with **John Jumbo**, not necessarily with the plain `john` package. On some Linux distributions, they live in `/usr/share/john/` or in a source tree's `run/` folder; names/locations vary. Always check your installation:

```bash
command -v john zip2john rar2john
find /usr/share/john /opt -maxdepth 3 \( -iname '*7z*john*' -o -name 'rar2john' -o -name 'zip2john' \) 2>/dev/null
john --list=formats | grep -iE 'zip|rar|7z'  # Jumbo; not available in all builds
```

### ZIP example: extract and crack

```bash
zip2john locked.zip > zip.hash
head -c 100 zip.hash; echo
john --wordlist=/usr/share/wordlists/rockyou.txt zip.hash
john --show zip.hash
unzip locked.zip -d recovered/
```

### RAR example

```bash
rar2john locked.rar > rar.hash
john --wordlist=words.txt rar.hash
john --show rar.hash
unrar x locked.rar recovered/
```

### 7z example (helper name can differ)

```bash
perl /path/to/john/run/7z2john.pl locked.7z > 7z.hash
john --wordlist=words.txt 7z.hash
john --show 7z.hash
7z x locked.7z -orecovered/
```

### Useful John flags

```bash
john --help
john --wordlist=words.txt hash.txt
john --wordlist=words.txt --rules hash.txt   # apply word mangling rules
john --show hash.txt                         # show recovered plaintext
john --status                                # status for default session
john --session=ctf7 --wordlist=words.txt hash.txt
john --restore=ctf7
john --list=formats | grep -i 'zip'          # Jumbo
```

**Avoid wrong assumptions:** some `zip2john` output lines start with `filename:` and contain metadata. John can generally handle that output directly; feeding the exact same line into Hashcat may not work. `No password hashes loaded` can mean wrong John build, unsupported type, malformed input, or a previously solved hash—not necessarily “password impossible”.

---

## 10. Hashcat: modes, attacks, and practical pitfalls

Hashcat requires the **correct hash text** and matching `-m` mode. Do not send an arbitrary `.zip` or `zip2john` output with the wrong prefix and assume Hashcat will parse it. For some PKZIP formats, the hash text needs conversion/cleanup tailored to your Hashcat version; check examples.

### Useful modes for archives (verify with your `hashcat --help`)

| Mode | Algorithm / archive |
|---:|---|
| `11600` | 7-Zip |
| `12500` | RAR3-hp |
| `13000` | RAR5 |
| `13600` | WinZip AES |
| `17200` | PKZIP compressed single-file |
| `17210` | PKZIP uncompressed single-file |
| `17220` | PKZIP compressed multi-file |
| `17225` | PKZIP mixed multi-file |
| `23700` | RAR3-p uncompressed |
| `23800` | RAR3-p compressed |

Some hashcat versions support additional modes. **Modes describe hash structures, not just filename extensions.** Consult `hashcat --help` and example hashes.

### Hashcat syntax

```bash
hashcat --help | grep -Ei 'Zip|RAR|PKZIP'
hashcat -I                                    # show available CPU/GPU backends
hashcat -m 13000 -a 0 rar5_hash.txt words.txt
hashcat -m 11600 -a 0 sevenzip_hash.txt words.txt
hashcat -m 13600 -a 0 winzip_aes_hash.txt words.txt
hashcat -m 17200 -a 0 pkzip_hash.txt words.txt  # only compatible PKZIP compressed format
hashcat -m 13000 --show rar5_hash.txt
```

### Attack mode patterns

```bash
# -a 0 = wordlist/straight attack
hashcat -m 13000 -a 0 hash.txt words.txt

# -a 3 = mask attack, e.g. four digits (0000..9999)
hashcat -m 13000 -a 3 hash.txt '?d?d?d?d'

# 5 lowercase letters + 2 digits; mask length matters
hashcat -m 13000 -a 3 hash.txt '?l?l?l?l?l?d?d'

# Wordlist with rules file IF one exists
hashcat -m 13000 -a 0 hash.txt words.txt -r /path/to/best64.rule

# Display cracked; optionally save outputs
hashcat -m 13000 --show hash.txt
```

Characters: `?l` lowercase, `?u` uppercase, `?d` digits, `?s` specials, `?a` combined printable ASCII (verify specific charsets in your version). **Quote masks** so the shell doesn't interpret `?` as glob wildcards.

**GPU considerations:** a notebook GPU may help, but slow schemes like 7z/RAR5 still have expensive password checks. Focused clues and candidate lists can outperform enormous brute-force ranges.

### Common Hashcat errors

- `Token length exception` / `Separator unmatched`: hash doesn't match selected mode, wrong formatting, or extra `zip2john` labels.
- `No devices found`: GPU/OpenCL/CUDA backend missing; try `hashcat -I`, use John CPU if needed.
- `Exhausted`: none of the tested candidates worked; doesn't prove archive is unrecoverable.
- `Cracked` but extraction fails: check which archive/file that hash corresponds to and confirm correct password encoding.

---

## 11. Wordlists and candidate generation

```bash
ls -lh /usr/share/wordlists/rockyou.txt*
# If .gz exists but .txt doesn't:
gzip -dc /usr/share/wordlists/rockyou.txt.gz > /tmp/rockyou.txt

# Create a tiny contextual wordlist
cat > candidates.txt <<'EOF'
challenge
secret
winter2026
flag2026
kurobytes
moonlight42
EOF

# Normalize duplicates, preserve all candidates (case may be meaningful)
sort -u candidates.txt > unique.txt
```

Be careful with `sort -u`: it changes candidate order, and some CTFs benefit from trying clues first. If you want to preserve order, use an `awk '!seen[$0]++'` deduplication.

```bash
awk '!seen[$0]++' candidates.txt > ordered_unique.txt
john --wordlist=ordered_unique.txt locked.hash
```

### Rules and smart candidates

- Try `hint`, `Hint`, `HINT`, `hint123`, `hint2026`, `hint!` based on challenge description.
- Try names/dates from filenames or metadata.
- Use `john --wordlist=words.txt --rules hash.txt` if the rules are supported by installed John.
- With Hashcat, use a rules file only if you know it exists; do **not** assume `/usr/share/hashcat/rules/best64.rule` exists on every distribution.

---

## 12. Nested layers: systematic extraction

Consider this CTF structure:

```text
challenge.zip
└── stage.tar.gz
    └── next_layer.txt     (base64 holding another artifact)
```

Start with a scratch directory, preserve evidence, and label stages:

```bash
mkdir -p stages/stage1 stages/stage2
file challenge.zip
unzip -l challenge.zip
unzip -q challenge.zip -d stages/stage1/
find stages/stage1 -type f -print0 | xargs -0 -r file

tar -tzf stages/stage1/stage.tar.gz
tar -xzf stages/stage1/stage.tar.gz -C stages/stage2/
file stages/stage2/*
```

If a text file contains Base64:

```bash
base64 -d stages/stage2/payload.b64 > stages/stage2/payload.bin
file stages/stage2/payload.bin
```

If the new layer is an archive, apply the relevant tool. Always ask: “What is the **current layer's actual format**?”

### Avoid the trap of blind recursive extraction

A recursive extractor may exhaust disk space, follow malicious symlinks, create excessive levels, or encounter decompression bombs. Limit depth and inspect total decompressed size before extracting many levels. A tiny input can expand into many GB.

---

## 13. Damaged ZIP and partial-recovery workflow

ZIP normally has local file headers near the beginning of each member and a **central directory and end record near the end**. Some damaged ZIPs are still partially recoverable because the local file data survived.

```bash
cp broken.zip broken_working.zip
unzip -t broken_working.zip
file broken_working.zip
xxd -l 64 broken_working.zip
zipinfo -v broken_working.zip | head -50
# Look for local file header and end-of-central-directory strings
grep -aob $'PK\003\004' broken_working.zip
grep -aob $'PK\005\006' broken_working.zip
```

### Try Info-ZIP repair **on a copy**

```bash
zip -F broken_working.zip --out fixed.zip   # minor damage first
unzip -t fixed.zip
zip -FF broken_working.zip --out fixed_deep.zip  # salvage scan; may ask questions
unzip -t fixed_deep.zip
```

`-F` attempts to repair a mostly intact archive; `-FF` scans more aggressively. Neither guarantees success, and repair may omit files or produce incorrect results. **If `zip -FF` repeatedly asks for missing `.z01` parts even though this is not a split archive, choose `q` to abort rather than repeatedly pressing Enter.** The exercise pack includes a tested minimal local-header recovery fallback for its single stored member. Always test recovered output and inspect file hashes where possible.

### When `zip -FF` doesn't work

1. Determine whether local file headers exist.
2. Check the offsets with `grep -aob` or a hex editor.
3. Try an alternate parser like `7z x broken.zip -orecovered/`.
4. If compressed data is present and metadata is damaged, manual recovery may require a format parser; simplistic `dd` carving can leave the central directory missing.
5. A CRC error can mean the *payload* is corrupted, not just directory metadata.

Don't “fix” bytes in the evidence file itself. Work on copies.

---

## 14. Embedded, appended and misleading-extension archives

A file named `image.jpg` may be a ZIP with a renamed extension, or a valid PNG with a ZIP appended after its proper end. These are different scenarios.

### Fake extension

```bash
file picture.jpg
xxd -l 16 picture.jpg
unzip -l picture.jpg    # fine if file identifies as ZIP
```

### Appended archive at a byte offset

```bash
binwalk poster.png
# Suppose offset is 180 bytes; verify your OWN result
# dd uses a byte offset here because bs=1
# Syntax example only — replace 180:
dd if=poster.png of=carved.zip bs=1 skip=180 status=none
file carved.zip
unzip -t carved.zip
unzip -l carved.zip
```

You can also search for ZIP local headers in the file:

```bash
grep -aob $'PK\003\004' poster.png
```

A `PK` sequence could occur by coincidence inside compressed bytes—**don't blindly carve the first hit**. Verify that the result contains a valid ZIP directory.

### ZIP in PNG, GIF, PDF, audio

- Use `binwalk` to locate recognized file signatures.
- Use `xxd` near reported offsets to verify the bytes.
- Use `dd` with a carefully chosen byte start to save the embedded data.
- Use `file` / `7z l` / `unzip -t` on carved output.

---

## 15. Split and multivolume archives

Typical ZIP pieces: `archive.z01`, `archive.z02`, ... and `archive.zip`; common 7z pieces: `file.7z.001`, `file.7z.002`.

```bash
ls -lh archive.z* archive.zip
7z l file.7z.001
7z x file.7z.001 -oout/
```

For a properly split ZIP, if necessary use Info-ZIP in a workspace:

```bash
zip -s 0 archive.zip --out combined.zip
unzip -t combined.zip
```

This operation needs *all* split pieces. **Do not** blindly `cat archive.z01 archive.zip > all.zip` and assume it is canonical ZIP; split archives may contain special offset conventions. If your challenge uses raw byte chunks (not structured volumes), joining with `cat part1 part2 > combined` may be correct, but prove it via headers and tests.

---

## 16. Archive metadata and forensic clues

```bash
zipinfo -l archive.zip
zipinfo -v archive.zip
unzip -Z -v archive.zip
unzip -z archive.zip
7z l -slt archive.7z
tar -tvf archive.tar
```

Look for:
- UTC/local timezone ambiguity for stored timestamps.
- UNIX file mode and executable flags.
- Hidden dotfiles (`.hint`, `.key`).
- Nested archive member names.
- ZIP comments and member comments.
- Large differences between compressed and uncompressed sizes.
- Extra fields, duplicate entries, path traversal.

A SHA-256 checksum is about evidence **integrity**, not password security:

```bash
sha256sum archive.zip > evidence.sha256
sha256sum -c evidence.sha256
```

---

## 17. Security of extraction (important even for CTFs)

**Treat provided archives as untrusted.** Extracting can create unexpected files, and running extracted scripts can execute arbitrary commands.

- Use a dedicated working directory; do not extract into `$HOME`, `/`, `/etc`, or a shared project directory.
- Check for `../`, absolute paths, and symlinks before extraction.
- Test decompressed size before unpacking a suspiciously tiny archive.
- Beware zip bombs, huge nested TARs, or members with enormous declared sizes.
- Don't automatically execute extracted `.sh`, `.exe`, `.py`, `.desktop`, `Makefile`, or `postinstall` scripts.
- Don't use `sudo` for normal extraction.
- Prefer isolated VMs/containers for unknown active binaries; `file` and static analysis are usually enough.
- Be careful with **password exposure** via `-P`, `-pPASSWORD`, or shell history. For challenge-only passwords, that risk is mostly operational but still good practice.

---

## 18. Practical CTF walkthroughs

### Walkthrough A — password-protected ZIP with a clue

Scenario: You get `backup.zip` and a note "the night sky after forty-two".

```bash
file backup.zip
unzip -l backup.zip
zipinfo -v backup.zip | less
cat > guesses.txt <<'EOF'
night42
moonlight42
sky42
night-sky
EOF
zip2john backup.zip > backup.hash
john --wordlist=guesses.txt backup.hash
john --show backup.hash
unzip backup.zip -d out/
```

If `zip2john` is absent, a small candidate list can be tried manually with interactive `unzip`. **Do not** assume `zip2john` extracts the flag; it produces a *hash representation*.

### Walkthrough B — TAR inside ZIP inside gzip

```bash
file payload.gz
gzip -dc payload.gz > first
file first
unzip -l first
mkdir -p stage1 stage2
unzip first -d stage1
file stage1/*
tar -tf stage1/next.tar
tar -xf stage1/next.tar -C stage2
find stage2 -type f -print
```

### Walkthrough C — corrupted ZIP missing end record

```bash
file partial.zip
unzip -t partial.zip  # expected failure
zip -FF partial.zip --out repaired.zip
unzip -t repaired.zip
unzip repaired.zip -d recovered/
```

The repair is conditional: a missing central directory can sometimes be regenerated from intact local file headers, but a truncated compressed payload cannot be restored magically. **If `zip -FF` keeps prompting for a nonexistent `.z01` segment, abort (`q`), and use a manual or purpose-built local-header recovery approach instead.**

### Walkthrough D — image contains an appended ZIP

```bash
file banner.png
binwalk banner.png
grep -aob $'PK\003\004' banner.png
# Use real offset, not an invented one:
dd if=banner.png of=embedded.zip bs=1 skip=OFFSET status=none
unzip -t embedded.zip
unzip embedded.zip -d files/
```

---

## 19. Practice files in the offline pack

The ZIP pack contains `CTF_Forensics_Part_7_Practice/` with the following puzzles. **Don't open solutions until you try them.**

1. **`case_01_layers.zip`** — Identify nested archive and encoded payload. Objective: recover a flag.
2. **`case_02_locked.zip` + `case_02_candidates.txt` + `case_02_hint.txt`** — Recover a ZIP password using clues or John; extract flag.
3. **`case_03_photo.jpg`** — A misleading extension. Identify its real format and retrieve flag.
4. **`case_04_poster.png`** — Valid PNG followed by an embedded archive. Find byte offset, carve, retrieve flag.
5. **`case_05_broken.zip` + `case_05_recovery.py`** — Missing ZIP end-of-central-directory record. Try `zip -FF` once, but abort if it loops searching for nonexistent split parts; the included script is a verified fallback for this exercise only.

Typical sequence:

```bash
mkdir -p exercise
cp case_01_layers.zip exercise/
cd exercise
file *
unzip -l *.zip
# Keep extracting layers one by one; search for encoded content
```

The **practice solutions** document identifies all expected flags and provides command-by-command recovery. You can also use the extracted practice files independently without internet or AI.

---

## 20. Common errors and what they mean

| Error | Likely cause / next step |
|---|---|
| `End-of-central-directory signature not found` | Not a ZIP, false extension, or missing/truncated ZIP directory; check `file`, `xxd`, `zip -FF` |
| `unsupported compression method` | Tool doesn't support method/AES; try `7z` / `7zz` |
| `wrong password` | Guess incorrect, wrong encoding, or damaged ciphertext; test known clues |
| `No password hashes loaded` | Wrong John build/helper, unsupported type, corrupted hash, or already cracked; `john --list=formats` |
| Hashcat `Token length exception` | Hash text doesn't match `-m` mode; compare example hash prefix/structure |
| `CRC error` | Payload corrupted or incorrect password; don't assume CRC repair always possible |
| `cannot open` (7z) | Bad header, wrong file order/split part, truncation, or damaged data |
| `Cannot find volume` | Missing split archive segment |
| No `rockyou.txt` | Check for `.gz`; bring an offline wordlist before the CTF |
| No `7z2john.pl` | Locate Jumbo source `run/` folder or install matching tool in advance |
| Archive extracts nothing visible | Hidden files, symlinks, password needed, or extraction to unexpected path |
| `zip -FF` still fails | Local records or compressed data may be unrecoverable; try alternate parser, scan headers |

---

## 21. Ten-minute competition checklist

```bash
# Verify executable availability
for tool in file xxd strings binwalk unzip zip zipinfo tar gzip bzip2 xz zstd 7z 7zz unrar john zip2john rar2john hashcat; do
  command -v "$tool" >/dev/null && echo "[OK] $tool" || echo "[MISSING] $tool"
done

ls -lh /usr/share/wordlists/rockyou.txt* 2>/dev/null

# Triage a new archive
file evidence.dat
sha256sum evidence.dat
7z l evidence.dat                  # if installed
unzip -l evidence.dat              # if ZIP
# If passworded:
zip2john evidence.dat > evidence.hash
john --wordlist=/usr/share/wordlists/rockyou.txt evidence.hash
john --show evidence.hash
```

### Under pressure: five rules

1. Identify by **bytes**, not filename.
2. **List and inspect** before extraction.
3. Attempt the **contextual password hint** before brute forcing.
4. For nested layers, repeat **file → list → extract → file**.
5. On corruption, **copy → test → repair → verify**.

---

## 22. Sources / offline technical references

Reference links are optional; this guide and its commands are designed to be used offline:

- Info-ZIP / `zip(1)` repair synopsis: https://man.archlinux.org/man/zip.1.en
- GNU tar manual: https://www.gnu.org/software/tar/manual/tar.html
- 7-Zip format documentation: https://www.7-zip.org/7z.html
- John the Ripper project / Jumbo support: https://www.openwall.com/john/
- John helper/usage FAQ: https://www.openwall.com/john/doc/FAQ.shtml
- John usage modes: https://www.openwall.com/john/doc/OPTIONS.shtml
- Hashcat example hashes and archive modes: https://hashcat.net/wiki/doku.php?id=example_hashes
- Hashcat options and attack modes: https://hashcat.net/wiki/doku.php?id=hashcat

**Next part:** Part 8 — Audio & Video Forensics: spectrograms, Morse, frequency analysis, WAV/MP3 metadata, hidden audio, video frame extraction, subtitles, and CTF workflows.
