# CTF Forensics — Part 11: Encoding, Cryptography Basics & File Obfuscation

**Offline field guide | Linux terminal + Python 3 standard library | CTF practice**

> Purpose: identify and reverse common encodings, substitution ciphers, XOR, layered transformations, fake extensions, and password-hash clues. All commands assume evidence from a CTF or another system you have permission to investigate. Keep original evidence unchanged, save intermediate bytes, and verify each stage.

## Contents

1. Triage and decision tree
2. Encoding vs encryption vs hashing vs compression
3. Essential tools and environment
4. Byte-safe investigation techniques
5. Base64 and Base64URL
6. Base32 and Base16
7. Ascii85, Git Base85, and Z85 distinctions
8. Hexadecimal and binary text
9. URL encoding and HTML entities
10. Unicode, UTF-16, escapes, ASCII decimal
11. ROT13, Caesar and substitution basics
12. XOR: one-byte and repeating-key
13. Recognizing common hashes
14. Dictionary testing and hash tools
15. File signatures and magic bytes
16. Reversed data, compression and obfuscation
17. Layered decoding workflows
18. CyberChef and offline alternatives
19. Python scripts included in this kit
20. Forensics investigation recipes
21. Worked case A: Base64 and URL encoding
22. Worked case B: reversing layered gzip data
23. Worked case C: recovering repeating-key XOR
24. Worked case D: extension deception
25. Worked case E: matching a SHA-256 candidate
26. Common mistakes and troubleshooting
27. Practice challenges overview
28. Pre-CTF checklist
29. Compact command index
30. References

---

## 1. Triage and decision tree

Given `mystery.dat`, **do not assume it's text or encrypted just because it looks strange**.

```bash
mkdir -p work
cp -- mystery.dat work/evidence.copy
sha256sum mystery.dat work/evidence.copy
file mystery.dat
stat mystery.dat
hexdump -C mystery.dat | head -n 12
strings -a -n 6 mystery.dat | head -n 30
```

If `hexdump` is missing use `od -Ax -tx1z -N 96 mystery.dat`; if `xxd` is available, `xxd -l 96 mystery.dat` is convenient. `file` uses signatures/heuristics, not the extension. `strings` finds hints but is not a proper decoder of compressed/binary files.

**Decision tree:**

- Mostly readable characters `A-Za-z0-9+/` with optional `=` at end → try Base64; with `-`/`_` → Base64URL.
- Mostly uppercase `A-Z2-7` with optional `=` → Base32 candidate.
- Even-length hex digits with spaces or delimiters → hex decoding.
- Only zeros and ones → inspect groups of eight bits, and bit order.
- Many `%2F`, `%3D`, `%7B` → percent/URL encoding; `&amp;`, `&#65;` → HTML entities.
- `<~...~>` → Adobe Ascii85; other Base85 needs variant identification.
- Suspicious readable text with alphabet shifted → ROT13/Caesar.
- Nonprintable data that still has recognizable periodicity → look for XOR, compression, file signatures.
- 32/40/64/128 hex characters → may be MD5/SHA-1/SHA-256/SHA-512, but length alone is *not proof*.
- Header begins `PK`, `%PDF`, PNG magic, ELF, gzip, etc. → inspect as that format, whatever the filename says.

**At every step:** identify *output type*. An apparently failed decode might actually be a ZIP, PNG, gzip stream, or UTF-16 text.

## 2. Encoding vs encryption vs hashing vs compression

| Operation | Reversible? | Typical CTF examples | Notes |
|---|---|---|---|
| Encoding | Yes, without a secret | hex, Base64, URL percent encoding | Designed for representing data |
| Encryption | With key/secret (usually) | XOR toy cipher, AES encrypted blob | Security varies enormously |
| Hashing | Not generally reversible | MD5, SHA-256 digest | Test guesses; do not 'Base64 decode' a hash |
| Compression | Yes, with decompressor | gzip, zlib, bz2, xz | Compressed data often appears random |
| Obfuscation | Usually reversible after identifying trick | reversed bytes, fake extension, string chunks | Not necessarily cryptography |

**Entropy caveat:** high entropy can indicate compression, encryption, or randomness. It does **not** prove encryption or a flag. A successful decode is supported by sensible content, a valid format, or a verifiable expected hash.

## 3. Essential tools and environment

Most Ubuntu installs have `python3`, `base64`, `base32`, `od`, `file`, `sha256sum`, `tr`, `sed`, `awk`, `gzip`, `unzip`, `xxd` (sometimes in `vim-common`), and `openssl`. `binwalk`, `hashid`, CyberChef and `hashcat` may need installation ahead of time.

```bash
for t in python3 file strings base64 base32 basenc xxd od tr rev \
         gzip unzip zip binwalk sha256sum md5sum openssl hashcat john; do
    command -v "$t" >/dev/null && echo "[OK] $t" || echo "[MISSING] $t"
done
python3 --version
```

All helper scripts in `tools/` use **only the Python 3 standard library**. Example usage:

```bash
python3 tools/decode.py --help
python3 tools/inspect.py practice/case_09_report.pdf
```

## 4. Byte-safe investigation

Never use `echo` without thinking about trailing newlines. Use `printf '%s'` for exact text, `> output.bin` for binary output, and `file` to inspect it.

```bash
printf '%s' 'SGVsbG8=' | base64 -d  # prints Hello
printf '%s' 'SGVsbG8=' | base64 -d > output.bin
file output.bin
od -Ax -tx1z -N 80 output.bin
```

A terminal may not render arbitrary binary bytes correctly. Never copy a binary blob into a word processor, and don't rely on a UTF-8 text editor to preserve arbitrary bytes. Record checksums before/after data handling:

```bash
sha256sum evidence.dat
cmp -s evidence.dat copy.dat && echo identical
```

When possible, feed one stage's output directly into the next stage; for tricky problems, save intermediate outputs so you can debug the order.

## 5. Base64 and Base64URL

Base64's common alphabet is `A-Z a-z 0-9 + /`, with `=` often used as padding. Every 3 raw bytes become roughly 4 printable characters. It may encode readable text **or** arbitrary binary.

```bash
printf '%s' 'ZmxhZ3t0ZXN0fQ==' | base64 -d
base64 -d payload.b64 > stage1.bin
base64 -w0 evidence.bin > payload.b64  # GNU coreutils: no line wrapping
```

If whitespace and noise are present, `base64 -di payload.b64` uses GNU `--ignore-garbage`. Treat that as a recovery tactic, not a guarantee that the input was valid Base64.

Base64URL replaces `+` → `-` and `/` → `_` and often omits padding. This matters for URL tokens/JWT segments:

```bash
python3 - <<'PY'
import base64
s = 'SGVsbG8'  # no padding
s += '=' * (-len(s) % 4)
print(base64.urlsafe_b64decode(s))
PY
```

For strict base64 in Python:

```python
import base64
raw = base64.b64decode('SGVsbG8=', validate=True)
```

`validate=True` rejects nonalphabet data rather than silently discarding it. For JWT, the first two segments are typically Base64URL-encoded header/payload JSON; decoding does **not** validate the signature.

**Wrong assumptions:** `=` alone does not prove Base64, and missing `=` does not exclude it. `base64 -d` can output binary. Inspect the bytes.

## 6. Base32 and Base16

Base32 uses uppercase letters `A-Z` and digits `2-7`, with optional padding. It may be used for DNS labels or code-like tokens.

```bash
printf '%s' 'JBSWY3DP' | base32 -d
base32 -d clue.b32 > decoded.bin
python3 - <<'PY'
import base64
print(base64.b32decode('JBSWY3DP'))
PY
```

Base16 is ordinary hexadecimal encoding; every byte is exactly two hex digits.

```bash
printf '%s' '666c61677b6865787d' | xxd -r -p
printf '%s' '666c61677b6865787d' | python3 -c 'import sys;sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))'
```

`xxd -r -p` is convenient on Ubuntu once `xxd` is installed. `bytes.fromhex()` tolerates spaces, but not colons; remove separators before decoding. This kit's `decode.py --method hex` handles common separators.

**Endian warning:** hex text describes byte values, not integers' byte order; reversed byte order matters if you're interpreting multi-byte integers.

## 7. Base85 is not a single interchangeable format

Base85 representations pack roughly 4 bytes into 5 characters. Be careful with variants:

- **Ascii85 / Adobe**: PostScript-style; sometimes delimited by `<~` and `~>`; Python `base64.a85decode`.
- **Git Base85**: used by Git's binary patch encoding; Python `base64.b85decode`.
- **Z85**: ZeroMQ's distinct alphabet; some GNU `basenc --z85` or newer Python versions support it. Z85 needs appropriate block lengths.

```python
import base64
raw = base64.a85decode(b'<~87cURD]j7BEbo80~>', adobe=True)
print(raw)
```

```python
import base64
s = base64.b85encode(b'hello')
print(s, base64.b85decode(s))
```

`base64.a85decode(...)` is **not equivalent** to `base64.b85decode(...)`. Don't replace one with the other just because both include “85.”

Try the bundled `case_03_ascii85.txt` and `case_03_git85.txt` to distinguish them.

## 8. Hex and binary text

Hex-decoding is useful for ASCII, file headers, bytecode, and binary records.

```bash
printf '%s' '43 54 46 7b 68 65 78 7d' | xxd -r -p
printf '%s' '01001000 01101001' | \
  python3 -c 'import sys; s=sys.stdin.read().split(); sys.stdout.buffer.write(bytes(int(x,2) for x in s))'
```

If bits are presented continuously, split them into groups of 8; if the length isn't a multiple of 8, ask whether this is a bit stream, padded data, or an incorrectly copied clue.

```python
bits = '0100100001101001'
assert len(bits) % 8 == 0
print(bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)))
```

For decimal ASCII values (not hexadecimal):

```python
print(bytes([72, 101, 108, 108, 111]).decode('ascii'))
```

## 9. URL encoding and HTML entities

Percent encoding uses `%HH` for a byte (e.g., `%7B` = `{`). URL form encoding may encode spaces as `+`; plain percent decoding does not turn plus into a space.

```python
from urllib.parse import unquote, unquote_plus, unquote_to_bytes
print(unquote('%66%6C%61%67%7B%75%72%6C%7D'))
print(unquote_plus('hello+world'))   # hello world
print(unquote_to_bytes('%00%FF'))   # preserve raw bytes
```

Entities appear in HTML: `&amp;`, `&#65;`, `&#x41;`. Decode with `html.unescape`:

```python
import html
print(html.unescape('&#67;&#84;&#70;&#123;ok&#125;'))
```

**Layering:** `%257B` needs two rounds: `%257B` → `%7B` → `{`. Do **not** repeatedly decode random URLs until they happen to look nice; stop when you identify meaningful content.

**Shell trap:** quote `%`, `&`, `$`, `!`, and other special characters in commands.

## 10. Unicode, UTF-16 and escapes

Windows data often stores strings as UTF-16LE, commonly with BOM `FF FE` (little-endian). `strings -a` may miss this text.

```bash
file suspicious.bin
strings -a -e l suspicious.bin | head -n 30
iconv -f UTF-16LE -t UTF-8 < suspicious.bin > decoded.txt
```

If the file has a BOM, Python's `'utf-16'` codec understands it:

```python
p = open('suspicious.bin', 'rb').read()
print(p.decode('utf-16'))
```

Escapes and literals may appear as:

- `\x43\x54\x46` → hex escapes
- `\u0043\u0054\u0046` → Unicode escapes
- `0x43 0x54 0x46` → numeric byte values
- `67 84 70` → decimal ASCII

Use safe parsers for individual formats. Never call `eval()` on untrusted strings.

## 11. ROT13, Caesar and substitution

ROT13 shifts English letters by 13 and is its own inverse.

```bash
printf '%s' 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
python3 - <<'PY'
import codecs
print(codecs.decode('uryyb', 'rot_13'))
PY
```

Caesar shifts may be other values. If encryption shifted forward by 7, reverse it by subtracting 7 from alphabetic characters (ASCII A-Z/a-z only). This doesn't change braces, numerals or punctuation.

```python
def caesar(s, shift):
    result = []
    for ch in s:
        if 'a' <= ch <= 'z':
            result.append(chr((ord(ch)-97+shift)%26 + 97))
        elif 'A' <= ch <= 'Z':
            result.append(chr((ord(ch)-65+shift)%26 + 65))
        else:
            result.append(ch)
    return ''.join(result)

print(caesar('uryyb', -13))
```

Brute-force 26 Caesar possibilities when the shift is unknown. Frequency analysis (E, T, A, O in English) helps with longer text, but short flags may not follow normal language frequencies.

**Other substitution tricks:** Atbash (`A ↔ Z`), keyboard shifts, leetspeak (`0` vs `O`, `1` vs `l`), and reordered chunks. Identify them rather than assuming encryption.

## 12. XOR — core skill

XOR outputs 1 when bits differ. The same key operation reverses itself:

```
plaintext XOR key = ciphertext
ciphertext XOR key = plaintext
```

For a *single-byte* key `0x5a`:

```python
cipher = bytes.fromhex('12 3f 36 36 35')
print(bytes(c ^ 0x5a for c in cipher))
```

For repeating-key XOR:

```python
cipher = open('data.bin','rb').read()
key = b'MARS'
plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(cipher))
open('decoded.bin','wb').write(plain)
```

The kit includes:

```bash
python3 tools/xor_sweep.py practice/case_07_single_xor.bin --contains 'CTF11{'
python3 tools/decode.py --method xor --key MARS \
  practice/case_07_repeating_xor.bin -o /tmp/repeating.txt
```

For unknown repeating-key XOR, try **known plaintext**: if you suspect the flag starts with `CTF11{`, XOR those known bytes with the ciphertext at that offset to recover candidate key bytes. The phase relative to the repeating key matters. Any candidate key must decrypt the entire payload plausibly.

**Security caveat:** repeating-key XOR is a weak CTF toy cipher, not secure modern encryption.

## 13. Hash recognition

Hashes usually produce fixed-size digests. Hex digests commonly have:

| Hex length | Common possibility | Raw digest size | Hashcat raw mode (illustrative) |
|---|---|---|---|
| 32 | MD5 | 128 bits | `0` |
| 40 | SHA-1 | 160 bits | `100` |
| 64 | SHA-256 | 256 bits | `1400` |
| 128 | SHA-512 | 512 bits | `1700` |

**Ambiguity:** a 32-character hex string could also be an ID, random data, NTLM, or part of a different hash format; a 64-character string might not be SHA-256. Length, context, prefix, and comparison are needed.

Common structured formats:

- `$1$...` often md5crypt
- `$5$...` often sha256crypt
- `$6$...` often sha512crypt
- `$2a$`, `$2b$`, `$2y$` often bcrypt variants
- Windows NTLM is a 32-hex-character digest; do not conflate with MD5

A hash is **not decryptable**. A “cracked” hash is a matching candidate found by hashing guesses with the same algorithm and parameters.

## 14. Test candidate passwords locally

```bash
printf '%s' 'hello' | md5sum
printf '%s' 'hello' | sha1sum
printf '%s' 'hello' | sha256sum
```

`printf '%s'` matters: `echo hello | sha256sum` hashes `hello\n`, which differs from hashing `hello`.

To test a local dictionary against a raw SHA-256 digest:

```bash
python3 tools/hash_check.py --algorithm sha256 \
    --digest-file practice/case_10_sha256.txt \
    --wordlist practice/case_10_candidates.txt
```

For supported Hashcat formats, a simple dictionary test for **raw SHA-256** is:

```bash
hashcat -m 1400 -a 0 hashes.txt wordlist.txt
hashcat -m 1400 --show hashes.txt
```

Hashcat modes differ for salts and specialized algorithms. Always verify the hash type before selecting `-m`. `hashid` and `hash-identifier` are educated guesses, not proof.

## 15. Magic bytes and false extensions

| Format | Common first bytes (hex) | ASCII clue |
|---|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | PNG signature |
| JPEG | `FF D8 FF` | JPEG SOI |
| GIF | `47 49 46 38 37/39 61` | GIF87a / GIF89a |
| PDF | `25 50 44 46 2D` | `%PDF-` |
| ZIP / OOXML | `50 4B 03 04` | `PK..` |
| gzip | `1F 8B 08` | gzip stream |
| ELF | `7F 45 4C 46` | ELF executable |
| SQLite | `53 51 4C 69 74 65 20 66...` | `SQLite format 3` |
| RIFF/WAV | `52 49 46 46`, plus `WAVE` offset 8 | RIFF WAVE |
| 7z | `37 7A BC AF 27 1C` | 7z magic |
| RAR5 | `52 61 72 21 1A 07 01 00` | Rar!... |

```bash
file case_09_report.pdf
od -An -tx1 -N 16 case_09_report.pdf
unzip -l case_09_report.pdf
```

A `.pdf` extension doesn't mean PDF. A true PDF can include a ZIP appended to the end, so `binwalk`, `grep -aob`, and `dd` may help. A `PK` signature found inside a file does **not** always indicate a valid, carveable complete ZIP; verify extraction.

### Manual byte carving

```bash
# Replace OFFSET with a real 0-based byte position
# dd's skip is in blocks; bs=1 makes it bytes
dd if=container.bin of=carved.zip bs=1 skip=OFFSET status=none
file carved.zip
unzip -t carved.zip
```

## 16. Reversals, compression and common obfuscation

```bash
printf '%s\n' '}olleh{' | rev
rev encoded.txt > unreversed.txt
```

`rev` reverses characters within each line (not all bytes of a binary file); use Python slicing for arbitrary binary streams:

```bash
python3 -c 'import sys;sys.stdout.buffer.write(sys.stdin.buffer.read()[::-1])' < input.bin > output.bin
```

Compression signatures include gzip (`1F 8B`), zlib (often `78 9C`, `78 01`, or `78 DA`; not a universal guarantee), bzip2 (`BZh`), and xz (`FD 37 7A 58 5A 00`).

```bash
gzip -dc mystery.gz > restored.bin
python3 - <<'PY'
import zlib
p = open('stream.zlib', 'rb').read()
open('restored.bin', 'wb').write(zlib.decompress(p))
PY
```

A gzip stream is **not** the same wrapper as a zlib stream; match the decompressor to the data. `file`, `binwalk`, and a quick header check help.

Common noncrypto obfuscations: reverse strings, stack encodings, chunk reordering, repeated Base64, concatenated ASCII codes, percent encoding, Unicode escapes, invisible whitespace, and misleading extensions. Avoid automated decoders that run arbitrary strings as commands.

## 17. Layered decoding: precise order

Suppose a challenge's encoding pipeline was:

```
plaintext -> gzip -> Base64 -> hex -> reverse characters
```

To recover plaintext, **invert the order**:

```
reverse characters -> hex decode -> Base64 decode -> gunzip
```

```bash
rev layered.txt | xxd -r -p | base64 -d | gzip -dc
```

If you lack `xxd`, use the standard-library decoder in the kit:

```bash
python3 tools/decode.py --method reverse layered.txt -o /tmp/step1.txt
python3 tools/decode.py --method hex /tmp/step1.txt -o /tmp/step2.b64
python3 tools/decode.py --method base64 /tmp/step2.b64 -o /tmp/step3.gz
python3 tools/decode.py --method gzip /tmp/step3.gz -o /tmp/step4.txt
cat /tmp/step4.txt
```

Never paste an entire unknown binary layer into your terminal; save it to a file. Check `file` after each layer.

## 18. CyberChef and offline alternatives

**CyberChef** is GCHQ's browser-based operation pipeline tool. It has a standalone downloadable distribution that can run without internet after obtaining it ahead of time. Obtain its **official standalone ZIP** while connected; do not assume that visiting the website once magically caches every file for offline use.

Official: https://gchq.github.io/CyberChef/ ; source: https://github.com/gchq/CyberChef

Offline alternatives that are dependable without a GUI:

- GNU coreutils: `base64`, `base32`, `basenc`, `od`, `tr`, `rev`, `sha256sum`, `sort`, `uniq`.
- Python 3 stdlib: `base64`, `binascii`, `urllib.parse`, `html`, `codecs`, `gzip`, `zlib`, `hashlib`, `re`.
- `xxd`, `file`, `strings`, `binwalk` (if installed).
- The included `tools/decode.py`, `tools/xor_sweep.py`, `tools/hash_check.py`, `tools/inspect.py`.

Most important CyberChef-style operations map to:

| CyberChef idea | Offline equivalent |
|---|---|
| From Base64 | `base64 -d`, `decode.py --method base64` |
| From Base32 | `base32 -d` |
| From Hex | `xxd -r -p`, `decode.py --method hex` |
| URL Decode | `urllib.parse.unquote_to_bytes` |
| HTML Decode | `html.unescape` |
| ROT13 | `tr 'A-Za-z' 'N-ZA-Mn-za-m'` |
| XOR | included `decode.py --method xor` |
| Gunzip / Zlib | `gzip -dc` / `zlib.decompress` |
| Reverse Text | `rev`, `decode.py --method reverse` |
| Magic | `file`, `od`, `inspect.py` |

## 19. Included Python utilities

```bash
python3 tools/decode.py --help
python3 tools/xor_sweep.py --help
python3 tools/hash_check.py --help
python3 tools/inspect.py --help
```

`decode.py` supports `base64`, `base64url`, `base32`, `hex`, `binary`, `decimal`, `ascii85`, `base85`, `url`, `formurl`, `html`, `rot13`, `caesar`, `xor`, `reverse`, `gzip`, `zlib`, `utf16le`. All operations read raw bytes from input and write raw bytes to output. When output is binary, choose `-o output.bin`.

Examples:

```bash
python3 tools/decode.py --method base64 practice/case_01_base64.txt
python3 tools/decode.py --method caesar --shift 7 practice/case_06_caesar.txt
python3 tools/decode.py --method xor --key-hex 5a practice/case_07_single_xor.bin
python3 tools/decode.py --method utf16le practice/case_11_utf16le.bin
```

`--shift 7` means **reverse the original forward encryption shift of 7**, not shift ciphertext forward by 7.

## 20. Reusable CTF investigation recipes

### A. Unknown text blob

```bash
wc -c suspicious.txt
head -c 160 suspicious.txt; printf '\n'
file suspicious.txt
```

Look at alphabet, padding, delimiters, and length. Try plausible decoders; classify the output. Don't assume that legible characters mean a correct decode.

### B. Unknown binary blob

```bash
file blob.bin
od -Ax -tx1z -N 128 blob.bin
strings -a -n 5 blob.bin | head -n 30
binwalk blob.bin   # if installed
```

If it looks compressed, try the correct decompressor. If a known header appears at an offset, investigate carving. If it contains periodic text bytes or known flag format, evaluate XOR.

### C. Look for embedded flags without expecting a single format

```bash
strings -a mystery.dat | grep -Ei 'ctf\{|flag\{|password|key|secret'
grep -aob 'CTF11{' mystery.dat
```

`grep -aob` prints zero-based byte offsets for matches in a binary file. This is evidence, not proof that the bytes are meaningful.

### D. Analyze a pile of suspect files

```bash
find ./evidence -type f -print0 | xargs -0 -r file
find ./evidence -type f -print0 | xargs -0 -r sha256sum
```

For enormous directories, redirect results to separate text reports.

## 21. Worked example A — Base64 + URL

You're given a query string containing `%3D` at the end of a long sequence. Percent-decode *once*, then Base64-decode:

```bash
python3 - <<'PY'
import urllib.parse, base64
url_part = 'SGVsbG8%3D'
stage1 = urllib.parse.unquote(url_part)
print('Stage 1:', stage1)
print('Stage 2:', base64.b64decode(stage1))
PY
```

Output: `SGVsbG8=` then `b'Hello'`. If percent-decoding yields another `%25` or `%7B`, consider whether another URL-encoding layer was deliberately applied.

## 22. Worked example B — gzip layered challenge

Practice case 08 supplies a text blob. Follow the inverse pipeline:

```bash
rev practice/case_08_layers.txt > /tmp/ctf11_reverse.txt
xxd -r -p /tmp/ctf11_reverse.txt > /tmp/ctf11_b64.txt
base64 -d /tmp/ctf11_b64.txt > /tmp/ctf11_payload.gz
file /tmp/ctf11_payload.gz
gzip -dc /tmp/ctf11_payload.gz
```

The first output should be plausible hex; the next should be Base64; the next should have gzip magic `1F 8B`. You are debugging a pipeline, not guessing at random.

## 23. Worked example C — recovering repeating XOR

If the ciphertext begins with a known flag prefix `CTF11{`, recover the first key bytes by XORing the corresponding ciphertext bytes with those known bytes:

```python
cipher = open('cipher.bin', 'rb').read()
known = b'CTF11{'
key_stream_prefix = bytes(c ^ p for c,p in zip(cipher, known))
print(key_stream_prefix)
```

This reveals only the corresponding portion of the keystream. For a repeating-key cipher, look for a shorter periodic key (e.g. `ABCDAB`) and verify by decrypting the **whole file**. If the secret prefix begins later in the file, account for its absolute offset.

## 24. Worked example D — fake extension

If `report.pdf` is actually a ZIP:

```bash
file report.pdf
unzip -l report.pdf
mkdir -p recovered
unzip report.pdf -d recovered/
find recovered -maxdepth 2 -type f -print
```

A file renamed to look like another format does not become that format. This works without modifying the source.

## 25. Worked example E — raw SHA-256 candidates

Given a 64-character hex digest and a small candidate list:

```bash
python3 tools/hash_check.py --algorithm sha256 \
    --digest-file practice/case_10_sha256.txt \
    --wordlist practice/case_10_candidates.txt
```

This matches `hashlib.sha256(candidate.encode()).hexdigest()` against the supplied target. It assumes unsalted raw SHA-256 of each candidate **without newline**, which is a CTF-specific hypothesis, not a general password-recovery guarantee.

## 26. Troubleshooting and mistakes

| Symptom | Likely reason | Remedy |
|---|---|---|
| Base64 `invalid input` | Truncated, wrong alphabet, bad padding, binary noise | Inspect length/alphabet; Base64URL? Recheck copy; consider `-i` judiciously |
| Base64 decodes to garbage | Next layer is binary, wrong assumption, wrong variant | Save to file and run `file`, `od`, `binwalk` |
| Base32 error | Lowercase/unexpected symbols, missing padding | Check alphabet and case; Python `casefold=True` only if justified |
| Base85 error | Wrong Ascii85/Git/Z85 variant | Identify variant and use matching decoder |
| Hex error | Odd count or `:`/`0x` separators | Normalize delimiters; confirm two digits per byte |
| `xxd` not found | Tool missing | Use `python3 tools/decode.py --method hex` |
| URL decode does not alter `+` | Percent vs form encoding difference | Use `unquote_plus` / `--method formurl` |
| Weird null bytes between letters | Likely UTF-16LE | `strings -e l` or UTF-16 decoder |
| `grep` says binary file | Raw bytes present | `grep -a`, `strings -a`, `od` |
| No flags from XOR brute force | Different key type, offset or compressed data | Try known plaintext, repeating key, other layers |
| Hash mode fails | Wrong type/salt/format | Inspect hash structure; choose exact mode |
| `gzip: not in gzip format` | Zlib/raw deflate or wrong stage | Inspect header; choose correct decompressor |
| `rev` corrupts binary | `rev` handles text lines | Use Python bytes reverse |
| Hash mismatch due to `echo` | Newline included | `printf '%s'` |
| Looks like high entropy | Could be compression, cipher, or random | Check magic bytes/structure; avoid assuming encryption |

## 27. Practice map (solutions separate)

The offline ZIP has eleven named cases, several with multiple sub-challenges:

1. `case_01_base64.txt` — padded Base64.
2. `case_02_base32.txt` — Base32.
3. `case_03_ascii85.txt`, `case_03_git85.txt` — Ascii85 vs Git Base85.
4. `case_04_hex.txt`, `case_04_binary.txt` — hex and grouped binary.
5. `case_05_web_encoding.txt` — HTML entity + double URL encoding.
6. `case_06_rot13.txt`, `case_06_caesar.txt` — alphabet shifts.
7. `case_07_single_xor.bin`, `case_07_repeating_xor.bin`, `case_07_hint.txt` — XOR.
8. `case_08_layers.txt`, `case_08_hint.txt` — inversion of multi-stage pipeline.
9. `case_09_report.pdf` — false extension and archive magic.
10. `case_10_sha256.txt`, `case_10_candidates.txt` — dictionary match.
11. `case_11_utf16le.bin`, `case_11_decimal.txt` — two representations of text.

Read `practice/README.md` before solving and keep `solutions/` closed until you're done. Flags are synthetic and unique to this practice pack.

## 28. Pre-CTF checklist

- [ ] You can decode Base64/32/hex entirely offline.
- [ ] You know Base64URL vs regular Base64, and Ascii85 vs Git Base85.
- [ ] You can reverse ROT13 and brute-force all Caesar shifts.
- [ ] You can brute-force a single-byte XOR and test a repeating key.
- [ ] You can recognize raw MD5/SHA-1/SHA-256 lengths **without claiming certainty**.
- [ ] You can distinguish `file` signature from filename extension.
- [ ] You can build a decoding pipeline in reverse order and validate intermediate bytes.
- [ ] You have `python3` installed; inspect `tools/decode.py --help`.
- [ ] You know `printf` vs `echo` newline behavior.
- [ ] You keep the original evidence unchanged and work on copies.
- [ ] If using CyberChef offline, download and test the official standalone ZIP *before* going offline.

## 29. One-screen command index

```bash
file mystery.dat
od -Ax -tx1z -N 128 mystery.dat
strings -a mystery.dat | head
printf '%s' 'SGVsbG8=' | base64 -d
printf '%s' 'JBSWY3DP' | base32 -d
printf '%s' '48656c6c6f' | xxd -r -p
printf '%s' 'uryyb' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
rev mystery.txt
sha256sum mystery.dat
printf '%s' 'candidate' | sha256sum
binwalk mystery.dat  # optional
python3 tools/decode.py --help
python3 tools/xor_sweep.py --help
python3 tools/hash_check.py --help
```

## 30. Authoritative references (save these URLs for further reading)

- GNU base64/base32: https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html
- GNU basenc: https://www.gnu.org/software/coreutils/manual/html_node/basenc-invocation.html
- Python Base64/Base85: https://docs.python.org/3/library/base64.html
- Python codecs (ROT13): https://docs.python.org/3/library/codecs.html
- Python urllib.parse: https://docs.python.org/3/library/urllib.parse.html
- CyberChef offline distribution: https://gchq.github.io/CyberChef/
- CyberChef source and standalone instructions: https://github.com/gchq/CyberChef
- Hashcat example formats: https://hashcat.net/wiki/doku.php?id=example_hashes

**Next lesson: Part 12 — Advanced / Mixed Forensics (firmware, mobile/Android, damaged files and multi-artifact evidence chains).**
