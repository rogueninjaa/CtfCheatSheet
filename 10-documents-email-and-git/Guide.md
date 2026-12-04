# CTF Forensics — Part 10: Documents, PDF, Office, Email & Git

**Offline field guide | Last checked: 2026-11-20 | Intended use: authorized CTF evidence**

> Principle: treat every document as **(1) a visible page**, **(2) a structured container**, and **(3) a source of metadata and historical artifacts**. Flags may live in any of these layers. Work on a copy, never execute suspicious macros, and avoid opening untrusted attachments with active content enabled.

## Contents

1. Zero-to-first-clue workflow
2. Recognizing file formats, magic bytes, and polyglots
3. PDF: metadata and visible text
4. PDF: objects, streams, JavaScript, annotations, attachments
5. PDF: images, fonts, signatures, encrypted and damaged files
6. Office container families: OOXML vs legacy OLE
7. DOCX forensics: hidden text, comments, tracked changes, images, relationships
8. XLSX/PPTX: very-hidden sheets, hidden rows, notes, slide masters
9. Macro triage: `oleid`, `olevba`, `oleobj`, `mraptor`
10. EML/MIME anatomy: headers, encodings, nested parts, attachments
11. Email forensics: provenance, Received, phishing clues, timezones
12. Git repository forensic mental model
13. Git: history, deleted files, branches, reflogs, lost objects
14. Git: object formats and inspection without checking out
15. Cross-artifact timeline and clue correlation
16. Worked CTF investigation A — PDF attachment → encoded clue
17. Worked CTF investigation B — OOXML hidden sheet and hidden text
18. Worked CTF investigation C — suspicious email → attachment
19. Worked CTF investigation D — dangling Git commit
20. Troubleshooting and edge cases
21. Tool availability and offline preparation
22. Seven synthetic practice challenges (answers separately)
23. One-page workflow and references

---

## 1. Zero-to-first-clue workflow

Create a **safe working directory**; leave the original untouched:

```bash
mkdir -p ~/ctf/part10/case01
cp -a suspect.pdf ~/ctf/part10/case01/
cd ~/ctf/part10/case01
sha256sum suspect.pdf | tee SHA256.txt
file suspect.pdf
ls -lah suspect.pdf
exiftool suspect.pdf
strings -a suspect.pdf | grep -iE 'flag|ctf|secret|token|pass|/EmbeddedFile|/JavaScript'
```

`strings` is a **lead finder**, not proof that a format is valid. Compressed objects, binary OLE streams and email MIME attachments may hide readable content until decoded.

**Choose the appropriate branch:**

| Given | Useful first actions | Likely hidden location |
|---|---|---|
| `.pdf` | `pdfinfo`, `pdftotext`, `pdfdetach -list`, `pdfimages -list` | `/Info`, XMP, `/EmbeddedFiles`, annotations, streams |
| `.docx` | `unzip -l`, inspect `word/document.xml` | `w:vanish`, comments, core properties, tracked revisions |
| `.xlsx` | `unzip -l`, inspect `xl/workbook.xml` | `state="veryHidden"`, worksheets, shared strings |
| `.pptx` | inspect `ppt/slides/`, notes, masters | speaker notes, hidden slides, media, embedded content |
| `.doc`, `.xls`, `.ppt` | `file`, `oleid`, `olevba` | OLE streams, VBA, embedded OLE objects |
| `.eml` | inspect headers, walk MIME parts | base64/quoted-printable bodies, attachments, nested messages |
| `.git/` or a cloned repository | `git log --all`, `git fsck` | deleted files, old branches, reflogs, unreachable objects |

**General triage loop:** identify → enumerate container contents → extract → recursively identify extracted files → decode → verify evidence.

---

## 2. Recognizing formats and signatures

```bash
file suspect.dat
xxd -l 64 suspect.dat
binwalk suspect.dat
7z l suspect.dat        # 7z may identify containers by signature
```

| Signature or format | Interpretation |
|---|---|
| `%PDF-` | PDF header (may not start at byte 0 in a malformed/polyglot file) |
| `PK\x03\x04` | ZIP local file header; often OOXML, EPUB, ordinary ZIP |
| `D0 CF 11 E0 A1 B1 1A E1` | Microsoft OLE Compound File Binary Format |
| `MIME-Version: 1.0` | Common but not mandatory MIME email header |
| `\x1f\x8b` | gzip; may compress an artifact nested inside another file |

Check **actual content**, not extension. A `.docx` can be a different ZIP-based application; a `.pdf` can have appended ZIP data. `binwalk` detects signatures but can produce false positives; validate candidates with their native parsers.

```bash
# List an OOXML/ZIP package without extracting
unzip -l suspect.docx

# Inspect ZIP members while preserving the original
mkdir -p extracted
unzip -q suspect.docx -d extracted
find extracted -type f | sort
```

Never extract unfamiliar archives directly over important files: malicious names or symlinks may cause unsafe overwrites in poorly configured extraction tools.

---

## 3. PDF: metadata and text

PDFs can encode document attributes independently of visible page content. Check both classic Info dictionary and XMP metadata.

```bash
pdfinfo suspect.pdf
pdfinfo -meta suspect.pdf          # XMP metadata XML, if present
pdfinfo -custom suspect.pdf        # Include nonstandard Info fields
exiftool -a -u -g1 suspect.pdf     # duplicate/unknown/grouped tags
```

Potential fields: Author, Creator, Producer, Title, Subject, Keywords, CreationDate, ModDate, XMP fields, custom strings. **Metadata can be forged** and is not proof of authorship.

### Text extraction

```bash
pdftotext suspect.pdf extracted.txt
pdftotext -layout suspect.pdf layout.txt
pdftotext -raw suspect.pdf raw_order.txt
pdftotext -f 2 -l 4 suspect.pdf pages_2_to_4.txt
pdftotext suspect.pdf - | grep -inE 'flag|CTF|secret|password'
```

- `-layout`: approximate original columns and spacing; helpful for tables.
- `-raw`: use content-stream ordering, which may differ from visual order.
- `-` as output: stdout.
- If the page is **a scan**, `pdftotext` may produce nothing useful. Check `pdfimages -list` and only then consider OCR or image forensics.
- A PDF can contain **invisible** or white-on-white text that text extraction sees but viewers hide. Compare `pdftotext` with a rendered image.

### Quick practical example

```bash
file report.pdf
pdfinfo report.pdf | grep -iE 'title|subject|keywords|author'
pdftotext -layout report.pdf - | head -n 70
```

Hypothetical question: “The printed report contains no flag.” Inspect `Subject` and `Keywords` before trying complicated steganography.

---

## 4. PDF structure: objects, streams and attachments

### Mental model

PDF files consist of **indirect objects**, a catalog, pages, possibly compressed content streams, and an index (cross-reference table or xref stream). An object is addressed as `N G obj` where `N` is its object number and `G` its generation. Common names:

| PDF key | Forensic meaning |
|---|---|
| `/Info` | Legacy document metadata |
| `/Metadata` | XMP metadata stream |
| `/OpenAction`, `/AA` | Automatic action hooks (suspicious, not automatically malicious) |
| `/JavaScript`, `/JS` | Potential embedded JavaScript |
| `/EmbeddedFiles`, `/Filespec`, `/EF` | Embedded-file name trees and file streams |
| `/Annots` | Annotations, including possible text/links/files |
| `/ObjStm` | Object streams that compress multiple objects |
| `/AcroForm` | Interactive form fields |
| `/RichMedia`, `/Launch` | Active/embedded media or external launch actions |

### Tools and commands

```bash
# Didier Stevens PDF keyword counts
pdfid.py suspect.pdf

# Object listing/statistics
python3 pdf-parser.py -a suspect.pdf
python3 pdf-parser.py --search /EmbeddedFiles suspect.pdf
python3 pdf-parser.py --search /JavaScript suspect.pdf
python3 pdf-parser.py --search /OpenAction suspect.pdf

# Inspect object 7; decode FlateDecode/etc when supported
python3 pdf-parser.py --object 7 --filter suspect.pdf

# Search decoded streams (different from dictionary search)
python3 pdf-parser.py --searchstream 'CTF{' --filter suspect.pdf

# qpdf structure and validation
qpdf --check suspect.pdf
qpdf --qdf --object-streams=disable suspect.pdf readable.pdf
qpdf --show-object=7 --filtered-stream-data suspect.pdf > stream7.bin
file stream7.bin
```

`pdf-parser.py --search` searches **indirect-object text outside streams**. `--searchstream` searches streams. Select an actual object ID from inspection; `7` above is illustrative. Beware binary data sent to your terminal; redirect extracted streams to files.

`qpdf --qdf` is a readable inspection representation, not guaranteed to preserve all original byte offsets or object numbers. Keep the untouched source for attribution and carving. `qpdf --check` validates some structural issues but is not a malicious-content scanner.

### Embedded attachments: `pdfdetach`

```bash
pdfdetach -list suspect.pdf
pdfdetach -save 1 -o recovered.dat suspect.pdf  # embedded file index 1
file recovered.dat

# Export all attachments into a clean directory
mkdir -p pdf_attachments
(cd pdf_attachments && pdfdetach -saveall ../suspect.pdf)
```

**Syntax trap:** In Poppler's `pdfdetach`, `-o` names the saved file for `-save`/`-savefile`; do not assume `-o` creates an output directory for `-saveall`. Run `-saveall` from a dedicated directory.

`qpdf --list-attachments suspect.pdf` is available on supported qpdf versions. `pdfdetach` is the simplest extraction route in this guide.

### Python fallback (pypdf)

```python
from pathlib import Path
from pypdf import PdfReader
r = PdfReader('suspect.pdf')
for name, blobs in r.attachments.items():
    out = Path('pdf_attachments') / Path(name).name
    out.parent.mkdir(exist_ok=True)
    for i, data in enumerate(blobs):
        dest = out if i == 0 else out.with_name(f'{out.stem}_{i}{out.suffix}')
        dest.write_bytes(data)
        print(dest, len(data))
```

Do not trust embedded filenames as paths; sanitize them before writing.

---

## 5. PDFs: images, encryption, repairs, annotations

### Images / scan-only documents

```bash
pdfimages -list suspect.pdf              # list embedded raster images
mkdir -p imgs
pdfimages -png suspect.pdf imgs/image
file imgs/*
```

Extracted image files can then be examined using Part 1 (EXIF, `zsteg`, `steghide`, `binwalk`). A PDF page can also contain vector artwork, which `pdfimages` does not extract as a standalone raster.

### Encryption and password checks

```bash
pdfinfo suspect.pdf | grep -i encrypted
qpdf --show-encryption suspect.pdf
qpdf --password='KNOWN_PASSWORD' --decrypt suspect.pdf decrypted.pdf
```

Use a password only when authorized and known. Do not assume a file is readable merely because the viewer renders a few pages. Passwords containing shell special characters must be quoted safely. For unknown passwords see Part 7's dictionary-attack workflow.

### Malformed or damaged PDFs

```bash
file damaged.pdf
qpdf --check damaged.pdf
pdfinfo damaged.pdf
xxd -l 64 damaged.pdf
# A normalization attempt; inspect warnings and retain the source
qpdf damaged.pdf normalized.pdf
```

Distinguish **repairing PDF structure** from **recovering deleted evidence**. Some applications will silently normalize, re-compress, or discard unsupported objects.

### Important security note

Office and PDF objects may include malicious actions. Inspect with static tools first; do not enable scripting, external links, or macros on your personal system to obtain a CTF flag.

---

## 6. Office: OOXML vs OLE

**OOXML (ZIP)**: `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm` are OPC packages that use XML parts, relationship (`.rels`) files, and often media/embedded binaries. Macro-enabled OOXML files can contain `vbaProject.bin`.

**OLE Compound Binary**: classic `.doc`, `.xls`, `.ppt` generally use the OLE/CFBF file system: directory entries and binary streams, **not ZIP**.

```bash
file evidence.docx evidence.doc evidence.xlsm
unzip -l evidence.docx | head -n 60
7z l evidence.doc
oleid evidence.doc
```

Typical OOXML paths:

```text
[Content_Types].xml
_rels/.rels
docProps/core.xml
docProps/app.xml
word/document.xml                # DOCX
word/comments.xml                # when present
word/_rels/document.xml.rels
word/media/
word/embeddings/
xl/workbook.xml                  # XLSX
xl/_rels/workbook.xml.rels
xl/worksheets/sheet1.xml
xl/sharedStrings.xml             # only for workbooks using shared strings
ppt/slides/slide1.xml            # PPTX
ppt/notesSlides/
```

Inspect without opening Office:

```bash
unzip -l report.docx
unzip -p report.docx docProps/core.xml | xmllint --format - 2>/dev/null
unzip -p report.docx word/document.xml | grep -o 'CTF{[^}]*}'

mkdir -p ooxml && unzip -q report.docx -d ooxml
find ooxml -type f | sort
rg -n -i 'CTF|password|flag|secret|token' ooxml/ || grep -RinE 'CTF|password|flag|secret|token' ooxml/
```

`xmllint` and `rg` are optional; use Python `xml.etree.ElementTree` or plain `grep` if missing.

---

## 7. DOCX: hiding places

### Hidden text

A Word run may use the OOXML element `<w:vanish/>` to mark text as hidden (it may be visible depending on editor display settings).

```bash
unzip -p notes.docx word/document.xml | fold -w 120 | grep -nE 'vanish|CTF'
```

Better method: use an XML parser to find `w:r` elements containing `w:rPr/w:vanish` and print their text. See `tools/inspect_ooxml.py` in the offline pack. **Don't assume all text surrounding the tag is hidden:** Word may split a sentence across many runs.

### Other DOCX clues

```bash
unzip -p notes.docx word/comments.xml 2>/dev/null
unzip -p notes.docx word/footnotes.xml 2>/dev/null
unzip -p notes.docx word/endnotes.xml 2>/dev/null
unzip -p notes.docx word/_rels/document.xml.rels
unzip -l notes.docx | grep -E 'media/|embeddings/|vbaProject.bin|comments|footnotes'
```

Interesting tags:

| Tag | Interpretation |
|---|---|
| `w:vanish` | Hidden text |
| `w:ins` | Tracked insertion |
| `w:del`, `w:delText` | Tracked deletion (may preserve removed text) |
| `w:commentReference` | Anchor for an attached comment |
| `w:hyperlink` | Hyperlink or relationship-based URL |
| `w:instrText` | Word field instructions |

### Safely inspect tracked changes

```bash
unzip -p notes.docx word/document.xml | grep -oE '<w:(ins|del)[^>]*>|<w:delText[^>]*>[^<]*' | head -n 40
```

XML may be on one line, namespaced, or structured differently. For reliable results, parse XML rather than chaining fragile regexes. Hidden comments/revisions are evidence, not a guarantee that all previous edits remain.

---

## 8. XLSX and PPTX

### Worksheets hidden in XML

Examine `xl/workbook.xml`:

```bash
unzip -p workbook.xlsx xl/workbook.xml | sed 's/></>\n</g' | grep -E '<sheet '
unzip -p workbook.xlsx xl/_rels/workbook.xml.rels | sed 's/></>\n</g'
```

Sheet states:

- `state="visible"` or omitted: visible.
- `state="hidden"`: user may unhide in the UI.
- `state="veryHidden"`: normally cannot be unhidden through the standard UI; XML still stores it.

**Critical trap:** `sheetId="2"` does **not necessarily mean** `xl/worksheets/sheet2.xml`. Resolve its `r:id` through `xl/_rels/workbook.xml.rels` to find the correct part.

```bash
unzip -l workbook.xlsx | grep -E 'xl/(worksheets|sharedStrings|comments|drawings|embeddings)'
unzip -p workbook.xlsx xl/worksheets/sheet2.xml | sed 's/></>\n</g' | head -n 100
unzip -p workbook.xlsx xl/sharedStrings.xml 2>/dev/null | sed 's/></>\n</g' | head
```

Some Excel writers use **inline strings** (`<is><t>...`) instead of `sharedStrings.xml`; missing `sharedStrings.xml` is not evidence of corruption.

Also inspect cell attributes `s`, formulas `<f>`, hidden rows/columns, comments, tables, names/defined names and external links.

### PowerPoint investigations

```bash
unzip -l deck.pptx | grep -E 'ppt/(slides|notesSlides|media|embeddings|slideMasters)'
unzip -p deck.pptx ppt/slides/slide1.xml | sed 's/></>\n</g' | grep '<a:t>'
```

Look for presenter notes, hidden slides, objects far outside the visible slide, text color matching background, off-slide shapes and embedded objects.

**Safety:** unzip XML first; avoid enabling external connections, OLE activation or VBA just to read it.

---

## 9. Office macros: detect and analyze without executing

Use `oletools` on classic OLE and macro-enabled OOXML evidence:

```bash
oleid suspicious.doc          # file structure and macro-indicator summary
olevba -a suspicious.doc       # comprehensive VBA source / indicators
olevba -a suspicious.docm
olevba suspicious.xlsm
oleobj suspicious.doc          # embedded OLE objects/files
mraptor suspicious.docm        # suspicious macro behavior heuristic, if installed
```

Common entry points in Office VBA: `AutoOpen`, `Document_Open`, `Workbook_Open`, `AutoExec`, `AutoClose`. Their presence is a **lead**, not a verdict.

CTF macro strings worth searching: `CreateObject`, `Shell`, `WScript.Shell`, `PowerShell`, `Base64`, `Chr(`, `StrReverse`, URLs, paths, unusual file extensions, `ADODB.Stream`.

### Manual string extraction from VBA

```bash
olevba -a suspicious.docm > olevba_report.txt
grep -Ei 'AutoOpen|Document_Open|Workbook_Open|Chr\(|Base64|Shell|CreateObject|http' olevba_report.txt
```

Examples:

```bash
printf '%s' 'Q1RGe2V4YW1wbGVfb25seX0=' | base64 -d
python3 - <<'PY'
s='abc123'
print(s[::-1])   # reverse a Python string
PY
```

This is **static investigation**. Never enable macros in a questionable file. If you inspect an actual `.docm`, `word/vbaProject.bin` is a binary OLE compound part; `unzip -p` alone will not turn that file into readable VBA.

`olevba`, `oleid`, and `oleobj` availability depends on how oletools is installed. `mraptor` is included in many oletools distributions, not universally on PATH.

---

## 10. EML/MIME anatomy

An EML email typically has an RFC 5322 header section, blank line, then body. MIME extends it to multiple typed/encoded body parts and attachments.

Typical fields:

```text
From: sender@example.invalid
To: recipient@example.invalid
Date: Fri, 20 Nov 2026 10:14:00 +0000
Subject: Quarterly files
Message-ID: <message-id@example.invalid>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="..."
```

`multipart/mixed` can contain `text/plain`, `text/html`, image parts, and arbitrary file attachments. `Content-Transfer-Encoding` may be `base64` or `quoted-printable`.

**Do not decode an entire MIME email as one Base64 string.** MIME headers and boundaries define which part is encoded.

### Quick header triage

```bash
file message.eml
sed -n '1,80p' message.eml
strings -a message.eml | grep -iE 'Content-Type|Content-Disposition|filename=|Received:|Message-ID:'
```

A filename may be RFC 2231 encoded, encoded across multiple header lines, or omitted entirely. Don't rely on regex as your only attachment extractor.

### Robust Python MIME parser

```python
from email import policy
from email.parser import BytesParser
from pathlib import Path
p = Path('message.eml')
mail = BytesParser(policy=policy.default).parsebytes(p.read_bytes())
for k in ['From', 'To', 'Date', 'Subject', 'Message-ID']:
    print(k, ':', mail.get(k))
for n, part in enumerate(mail.walk()):
    if part.is_multipart():
        continue
    payload = part.get_payload(decode=True)
    print(n, part.get_content_type(), part.get_filename(), len(payload or b''))
```

The pack includes a runnable helper: `python3 tools/extract_eml.py practice/case_05_email.eml output/`.

### Save attachments safely

```python
from email import policy
from email.parser import BytesParser
from pathlib import Path
msg=BytesParser(policy=policy.default).parsebytes(Path('message.eml').read_bytes())
out=Path('attachments'); out.mkdir(exist_ok=True)
for i, part in enumerate(msg.iter_attachments()):
    safe=Path(part.get_filename() or f'attachment_{i}.bin').name
    dest=out/f'{i:02d}_{safe}'
    dest.write_bytes(part.get_payload(decode=True) or b'')
    print(dest)
```

This example handles **top-level attachments**. For nested `message/rfc822` or inline attachments, walk every MIME leaf and inspect `Content-Disposition` and content type.

---

## 11. Email headers and provenance

Relevant fields:

| Field | What it indicates | Caution |
|---|---|---|
| `From` | Claimed author identity | Easily forged |
| `Reply-To` | Replies redirected here | Not necessarily the From address |
| `Return-Path` | Envelope sender recorded by delivery agent | Can be manipulated earlier in transit |
| `Received` | Relay hop recorded by mail servers | Some earlier headers can be forged; trust depends on source |
| `Date` | Sender-claimed timestamp | Not necessarily when delivered |
| `Message-ID` | Identifier of message | Not proof of authenticity |
| `Authentication-Results` | SPF/DKIM/DMARC claims by verifying server | Trust only when from a trusted validating hop |
| `Content-Disposition` | Attachment or inline role | Inline parts may still hide clues |

**Reconstructing Received chain:** each relay generally *prepends* its `Received` header. Read from bottom to top for a candidate path, but do not automatically trust every claimed hop.

### Timestamp and encoded words

Python `email.policy.default` decodes RFC 2047 encoded header words for most common cases. Compare timezone-aware timestamps rather than sorting raw strings:

```python
from email.utils import parsedate_to_datetime
print(parsedate_to_datetime('Fri, 20 Nov 2026 10:14:00 +0000'))
```

CTF clues may hide in `Subject`, `X-` headers, base64 parts, HTML comments, filenames, attachment metadata, or attached archives. Cross-check the attachment's actual format with `file` instead of trusting its filename.

---

## 12. Git forensic mental model

A Git repository consists of working tree, staging index, and object database under `.git/` (or a bare repository's own directory). Git stores content as *objects*:

| Object | Contents |
|---|---|
| **blob** | File contents (not filename) |
| **tree** | Filenames, modes and referenced blobs/trees |
| **commit** | Parent(s), author/committer, message, root tree |
| **tag** | Annotated tag metadata and target |

A commit may remain reachable through a branch, tag or reflog after files are deleted. Unreachable objects may exist temporarily until garbage collection prunes them. **Git history is not a guaranteed permanent backup.**

First look:

```bash
cd suspect_repo
git status --short
git log --all --oneline --decorate --graph
git branch -a
git tag -n
git remote -v
```

`git remote -v` shows **configured URLs**, not evidence of data exfiltration or an action you should perform. Don't fetch unknown remotes automatically during the CTF.

**Keep your investigation read-only**: prefer `git show`, `git cat-file`, `git ls-tree`, `git log`, `git fsck`, rather than `git checkout`, `git reset`, `git clean`, or commits on the supplied repo.

---

## 13. Git: history, deleted files, unreachable objects

### Find deleted tracked files

```bash
git log --all --name-status --diff-filter=D --
git log --all --summary --diff-filter=D
```

Then identify the **commit where the file still existed**. If it was deleted in commit `DELETION_COMMIT`, its first parent usually had the file:

```bash
git show 'DELETION_COMMIT^:path/to/deleted.txt'
```

Or extract from a known commit directly:

```bash
git show 'HEAD~1:secrets_removed.txt'
git show 'COMMIT_SHA:path/to/file' > recovered.txt
```

Paths in `git show SHA:path` are **relative to repository root**, even if you're currently in a subdirectory.

### Search all reachable commits

```bash
git log --all -S 'password' --oneline --patch
# -S: changes the count of occurrences of an exact string

git log --all -G 'CTF\{' --oneline --patch
# -G: changes matching a regular expression

git grep -n 'CTF{' $(git rev-list --all) 2>/dev/null
```

If repo has enormous history, `$(git rev-list --all)` can overflow OS argument limits: use a loop over commits.

### Inspect reflogs

```bash
git reflog --all --date=iso
```

Reflogs are **local optional records**. A CTF ZIP may not contain them. Never assume absence of reflogs means no branches were changed.

### Find unreachable/dangling objects

```bash
git fsck --full --no-reflogs --unreachable
# output can include 'unreachable commit SHA' or 'unreachable blob SHA'

git cat-file -t SHA
git cat-file -p SHA

git show --stat SHA
git show SHA:path/to/artifact.txt
```

`--no-reflogs` prevents reflog references from being considered roots for reachability checks; `--unreachable` prints objects not reachable from the checked roots. Do **not** rely only on a literal `dangling` line: output varies by options and object graph.

Useful object browsing:

```bash
git ls-tree -r SHA
git rev-list --objects --all
git cat-file -p SHA
```

Git's `fsck` does not require internet connectivity and operates on the local object database.

---

## 14. Git objects without checking out

### Recover bytes directly to a file

```bash
# Recover a blob by ID (works if it still exists locally)
git cat-file blob BLOB_SHA > recovered.bin

# Recover file content at a certain commit
git show COMMIT_SHA:path/to/artifact.pdf > recovered.pdf
file recovered.pdf
```

### Digging through a tree

```bash
git cat-file -t COMMIT_SHA
git cat-file -p COMMIT_SHA          # yields tree SHA and parents

git ls-tree -r COMMIT_SHA           # file paths and blob IDs
git cat-file blob BLOB_SHA | strings -a
```

On some repos the initial object ID algorithm is SHA-256 instead of SHA-1. Do not assume exactly 40 hex characters: let `git` output object IDs.

### Last resort: search object database

```bash
# 'git fsck' lists objects and is preferable to manually zlib-decompressing .git/objects
find .git/objects -type f | head
```

Packed Git objects live in `.git/objects/pack/` and cannot be analyzed by simply running `strings` on individual loose-object files. `git cat-file` works for both packed and loose objects.

---

## 15. Cross-artifact timeline

Document forensics often benefits from the broader event-forensics method in Part 9:

```bash
pdfinfo suspect.pdf | grep -E 'CreationDate|ModDate'
exiftool suspect.docx | grep -E 'Create Date|Modify Date'
git log --all --format='%aI %cI %h %s'
```

Correlate:

- document creation/modification times (often user-controlled)
- ZIP entry timestamps (may be normalized by archive tools)
- email `Date` and trusted `Received` stamps
- Git author date **versus** committer date (both can be configured)
- filesystem times when available

**Normalize to UTC**, record which source supplied each time, and distinguish observations from attribution guesses.

---

## 16. Worked CTF example A: PDF → attachment → encoded clue

*Hypothetical example, not a practice answer.*

A file `report.pdf` contains apparently ordinary paragraphs. Try:

```bash
pdfinfo report.pdf
pdftotext report.pdf - | head -n 40
pdfdetach -list report.pdf
```

If attachment #1 is `instructions.txt`:

```bash
pdfdetach -save 1 -o instructions.txt report.pdf
file instructions.txt
cat instructions.txt
```

Suppose the instructions contain `Y3Rme2RlbW9fb25seX0=`. Decode it:

```bash
printf %s 'Y3Rme2RlbW9fb25seX0=' | base64 -d
```

Expected synthetic output: `ctf{demo_only}`.

Key lesson: **viewer text → attachment enumeration → extraction → decoding**. `pdftotext` by itself would not find the attached text.

---

## 17. Worked CTF example B: OOXML hidden text / hidden sheet

*Hypothetical example, not a practice answer.*

Given `minutes.docx`, detect hidden runs:

```bash
unzip -p minutes.docx word/document.xml | grep -o 'w:vanish' | head
python3 tools/inspect_ooxml.py minutes.docx
```

Given `accounts.xlsx`, inspect sheet visibility:

```bash
unzip -p accounts.xlsx xl/workbook.xml | sed 's/></>\n</g' | grep '<sheet '
```

If `state="veryHidden"`, resolve its relationship in `xl/_rels/workbook.xml.rels`, then examine that worksheet's XML; the user interface's sheet visibility is not relevant to a file-level investigator.

---

## 18. Worked CTF example C: email attachment

*Hypothetical example, not a practice answer.*

```bash
python3 tools/extract_eml.py suspicious.eml out/
find out -type f -maxdepth 1 -exec file {} \;
```

If the extracted part is `invoice.dat` but `file` identifies a ZIP:

```bash
unzip -l out/invoice.dat
```

If attachment bytes aren't saved because a part was inline or nested, inspect MIME recursively. Separate **declared media type** from **identified file type**, and do not execute attachments.

---

## 19. Worked CTF example D: deleted file and dangling commit

*Hypothetical example, not the real practice SHA.*

```bash
cd source_repo
git log --all --oneline --name-status
# Identify a deletion commit and show the file from its parent
git show 'HEAD~1:temporary_keys.txt'
```

If the flag is still not found:

```bash
git fsck --full --no-reflogs --unreachable
# note unreachable COMMIT_SHA, then inspect:
git show --stat COMMIT_SHA
git ls-tree -r COMMIT_SHA
git show COMMIT_SHA:unpublished/notes.txt
```

This sequence preserves the supplied repository state while revealing previously committed data.

---

## 20. Troubleshooting and edge cases

| Symptom | Why | Next action |
|---|---|---|
| `pdftotext` empty | Scanned PDF / image-only | `pdfimages -list`, examine images / OCR |
| `pdfdetach -list` empty | No registered embedded attachments | Inspect `/Annots`, objects, appended data; don't invent attachments |
| `pdf-parser` misses `/JS` | Obfuscated/encoded object stream | `-O`, `-f`, qpdf QDF, check streams separately |
| `unzip` fails on `.doc` | Legacy OLE, not OOXML | `file`, `oleid`, `olevba` |
| `sharedStrings.xml` absent | Inline string cells | Parse worksheets directly |
| Sheet name not matching `sheetN.xml` | r:id → relation mapping | Resolve `workbook.xml.rels` |
| VBA source not visible in XML | Binary `vbaProject.bin` | `olevba` / `oleid` |
| EML `grep` finds Base64 only | MIME part encoding | Parse with Python email package |
| Mail `Received` dates out of order | forged headers/timezones/delayed relays | normalize zones, assess trusted hops |
| `git fsck` no dangling | objects already pruned; all reachable; repo incomplete | inspect branches/tags/reflogs then record limitations |
| `git show SHA:path` fails | wrong commit, wrong path, missing object | `git ls-tree -r SHA` |
| Empty `git reflog` | no local records shipped | use `git log --all` and `git fsck` |
| `xmllint` missing | not installed | Python XML stdlib; `sed` for quick viewing |

**Symlink/extraction safety:** when extracting unknown ZIP contents and email attachments, use a dedicated directory, inspect paths, and avoid accidental overwrites. The bundled scripts sanitize output basenames. For full evidence preservation, use checksums and keep the raw file.

---

## 21. Offline tools and setup

### Ubuntu/Debian packages (optional if network is available **before** competition)

```bash
sudo apt update
sudo apt install poppler-utils qpdf exiftool unzip p7zip-full git binwalk libxml2-utils
# oletools often installed with pip or distro package if available
python3 -m pip show oletools pypdf
```

Tools vary with distro/version; do not run package installers during an offline, timed CTF. `qpdf`, `olevba`, `pdfid.py` and `pdf-parser.py` may not be preinstalled. Ensure any downloaded scripts originate from trusted upstream projects before the event.

### Fast availability check

```bash
for cmd in file sha256sum strings xxd unzip pdfinfo pdftotext \
           pdfdetach pdfimages qpdf exiftool oleid olevba oleobj \
           mraptor git jq; do
  command -v "$cmd" >/dev/null && echo "[OK] $cmd" || echo "[MISSING] $cmd"
done
```

For scripts in the bundled pack:

```bash
python3 --version
python3 tools/inspect_ooxml.py --help
python3 tools/extract_eml.py --help
```

---

## 22. Synthetic offline practice: seven cases

All samples in `practice/` are synthetic; solutions are only under `solutions/` in the ZIP.

| Case | Evidence | Objective |
|---|---|---|
| 01 | `case_01_metadata.pdf` | Identify a non-visible PDF metadata clue |
| 02 | `case_02_attachment.pdf` | Extract and inspect an embedded file |
| 03 | `case_03_hidden_text.docx` | Recover Word hidden text using XML |
| 04 | `case_04_very_hidden.xlsx` | Locate a very-hidden worksheet and secret row |
| 05 | `case_05_email.eml` | Recover MIME attachment; interpret headers |
| 06 | `case_06_git_repo/` | Find deleted content and an unreachable commit |
| 07 | `case_07_macro_source.bas` | Identify AutoOpen and decode an encoded constant statically |

`case_07_macro_source.bas` is **standalone VBA source**, not a real macro-enabled Word file. It tests static code-reading and encoding recognition; actual macro storage is covered in the guide but not simulated as a `.docm`.

Suggested order: Cases 1–5 (5–10 minutes each), Case 6 (15 minutes), Case 7 (5 minutes). Practice with the `tools/` scripts only after attempting CLI analysis manually.

---

## 23. Last-minute decision tree

```text
UNKNOWN EVIDENCE
   |
   +--> file + xxd + metadata + strings
   |
   +--> PDF? --> pdfinfo --> pdftotext --> pdfdetach --> pdfid/pdf-parser/qpdf
   |                                           \--> pdfimages if scan/embedded raster
   |
   +--> ZIP/OOXML? --> unzip -l --> core.xml / document.xml / workbook.xml
   |                                \--> w:vanish / veryHidden / sharedStrings / revisions
   |
   +--> OLE? --> oleid / olevba / oleobj --> examine strings/macros safely
   |
   +--> EMAIL? --> inspect headers --> walk MIME --> decode attachments --> file again
   |
   +--> GIT? --> log --all --> deleted files --> reflog --> fsck unreachable --> cat-file
   |
   +--> all extracted objects: REPEAT triage
```

### Authoritative references (saved URLs for later)

- Poppler utilities: https://poppler.freedesktop.org/
- qpdf CLI: https://qpdf.readthedocs.io/en/latest/cli.html
- Didier Stevens PDF tools: https://blog.didierstevens.com/programs/pdf-tools/
- oletools/olevba: https://github.com/decalage2/oletools/blob/master/oletools/doc/olevba.md
- Python email package: https://docs.python.org/3/library/email.html
- Git fsck: https://git-scm.com/docs/git-fsck
- Git show: https://git-scm.com/docs/git-show
- Git object inspection: https://git-scm.com/docs/git-cat-file

**Next Part 11: Encoding, Cryptography Basics & File Obfuscation.** Topics: Base64/32/85, hex, binary, ROT, XOR, hash recognition, magic bytes, CyberChef equivalents offline, repeated encoding, and practical decoding workflows.
