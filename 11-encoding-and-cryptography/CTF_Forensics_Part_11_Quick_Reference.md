# CTF Part 11 — Encoding & Obfuscation: Pocket Reference

**Offline. Verify output after every decoding stage.** Examples assume Ubuntu + Python 3; scripts are bundled in `tools/`.

## First 30 seconds

```bash
file mystery.dat
od -Ax -tx1z -N 128 mystery.dat
strings -a -n 5 mystery.dat | head -n 25
sha256sum mystery.dat
binwalk mystery.dat              # if installed
```

## Recognition clues

| Clue | Candidate | First action |
|---|---|---|
| `A-Za-z0-9+/` plus `=` | Base64 | `base64 -d` |
| `-` or `_` replacing `+` or `/` | Base64URL | `decode.py --method base64url` |
| `A-Z2-7` plus `=` | Base32 | `base32 -d` |
| Even-length `0-9A-F` | hex | `xxd -r -p` |
| Zero/one groups of 8 | binary ASCII | `decode.py --method binary` |
| `<~ ... ~>` | Adobe Ascii85 | `decode.py --method ascii85` |
| Git binary patch-style Base85 | Git Base85 | `decode.py --method base85` |
| `%7B`, `%3D`, `%25` | URL encoding | `decode.py --method url` |
| `&amp;`, `&#65;`, `&#x41;` | HTML entity | `decode.py --method html` |
| null bytes between ASCII letters | UTF-16LE | `strings -e l` |
| shifted alphabetic text | ROT13 / Caesar | `tr` or `decode.py --method caesar` |
| binary gibberish with recognizable pattern | XOR / compression | inspect header, XOR sweep |
| 32/40/64/128 hex chars | possible MD5/SHA1/SHA256/SHA512 | identify context; test guesses |
| file extension conflicts with magic | fake extension | `file`, `unzip -l`, `binwalk` |

## Fast decoding

```bash
printf '%s' 'SGVsbG8=' | base64 -d
base64 -d input.b64 > output.bin
base32 -d input.b32 > output.bin
printf '%s' '48656c6c6f' | xxd -r -p
printf '%s' 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
rev input.txt > output.txt
```

`xxd` may require `vim-common`. The included Python decoder replaces it when unavailable.

```bash
python3 tools/decode.py --method hex input.txt -o output.bin
python3 tools/decode.py --method binary input.txt -o output.bin
python3 tools/decode.py --method decimal input.txt -o output.bin
python3 tools/decode.py --method base64url input.txt -o output.bin
python3 tools/decode.py --method ascii85 input.txt -o output.bin
python3 tools/decode.py --method base85 input.txt -o output.bin
python3 tools/decode.py --method url input.txt -o output.bin
python3 tools/decode.py --method formurl input.txt -o output.bin
python3 tools/decode.py --method html input.txt -o output.bin
python3 tools/decode.py --method rot13 input.txt -o output.bin
python3 tools/decode.py --method caesar --shift 7 input.txt -o output.bin
python3 tools/decode.py --method xor --key MARS input.bin -o output.bin
python3 tools/decode.py --method xor --key-hex 5a input.bin -o output.bin
python3 tools/decode.py --method reverse input.txt -o output.txt
python3 tools/decode.py --method gzip input.gz -o output.bin
python3 tools/decode.py --method zlib input.zlib -o output.bin
python3 tools/decode.py --method utf16le input.bin -o output.txt
```

**Caesar `--shift N` reverses an encryption shift of +N.** `url` keeps `+` literal; `formurl` turns `+` into space.

## XOR and hashes

```bash
python3 tools/xor_sweep.py encrypted.bin --contains 'CTF11{'
python3 tools/hash_check.py --algorithm sha256 \
  --digest-file digest.txt --wordlist candidates.txt
printf '%s' 'candidate' | sha256sum
hashcat -m 1400 -a 0 digest.txt candidates.txt  # raw unsalted SHA-256 only
```

Hash digest HEX lengths: MD5 32, SHA-1 40, SHA-256 64, SHA-512 128. **Length alone never proves type.** A hash is not a reversible encoding.

## Magic bytes

| Hex | Format |
|---|---|
| `89 50 4E 47 0D 0A 1A 0A` | PNG |
| `FF D8 FF` | JPEG |
| `25 50 44 46 2D` | PDF |
| `50 4B 03 04` | ZIP / OOXML |
| `1F 8B 08` | gzip |
| `7F 45 4C 46` | ELF |
| `37 7A BC AF 27 1C` | 7z |
| `53 51 4C 69 74 65 20 66` | SQLite |

```bash
file odd.pdf                 # don't trust the suffix
unzip -l odd.pdf             # if actually ZIP
od -An -tx1 -N 16 odd.pdf
```

## Decode chains: reverse the creation order

**Encoded as** `plain → gzip → Base64 → hex → reverse`.

**Decode as** `reverse → hex → Base64 → gunzip`:

```bash
rev layers.txt | xxd -r -p | base64 -d | gzip -dc
```

Without `xxd`:

```bash
python3 tools/decode.py -m reverse layers.txt -o /tmp/s1
python3 tools/decode.py -m hex /tmp/s1 -o /tmp/s2
python3 tools/decode.py -m base64 /tmp/s2 -o /tmp/s3.gz
python3 tools/decode.py -m gzip /tmp/s3.gz -o /tmp/answer.txt
```

## Byte-safe reminders

- `printf '%s' 'data'` avoids the trailing newline from `echo`.
- Binary output goes to files: `> stage.bin`; inspect with `file`, `od`.
- Ascii85 (`a85decode`) and Git Base85 (`b85decode`) **are different**.
- Base64URL differs from Base64; padding may be omitted.
- UTF-16LE may contain a BOM; `strings -e l` helps with Windows data.
- Do not `eval()` decoded untrusted content or execute discovered binaries.
- CyberChef can work offline using its **official standalone download** prepared ahead of time.

## Practice + solutions

Read `practice/README.md`; solve cases 01–11; then compare `solutions/Part_11_Practice_Solutions.md`. Run `python3 tools/verify_practice.py` to test the expected outputs locally.

**Next: Part 12 — Advanced / Mixed Forensics (firmware, mobile, damaged artifacts and multi-artifact cases).**
