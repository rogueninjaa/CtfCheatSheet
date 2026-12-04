# CTF Forensics Part 10 — Pocket Command Reference

**PDF · Office · EML · Git | Offline, read-only investigation**

## First 30 seconds

```bash
file sample; sha256sum sample; xxd -l 64 sample
strings -a sample | grep -iE 'CTF|flag|secret|token'
exiftool sample
```

## PDF

```bash
pdfinfo sample.pdf
pdfinfo -meta sample.pdf
pdfinfo -custom sample.pdf
pdftotext -layout sample.pdf output.txt
pdftotext sample.pdf - | grep -i 'flag'
pdfdetach -list sample.pdf
pdfdetach -save 1 -o attachment.bin sample.pdf
mkdir -p attached; (cd attached && pdfdetach -saveall ../sample.pdf)
pdfimages -list sample.pdf
pdfimages -png sample.pdf images
qpdf --check sample.pdf
qpdf --qdf --object-streams=disable sample.pdf qdf.pdf
qpdf --show-object=7 --filtered-stream-data sample.pdf > obj7.bin
pdfid.py sample.pdf
python3 pdf-parser.py -a sample.pdf
python3 pdf-parser.py --search /JavaScript sample.pdf
python3 pdf-parser.py --search /EmbeddedFiles sample.pdf
python3 pdf-parser.py --object 7 --filter sample.pdf
python3 pdf-parser.py --searchstream 'CTF{' --filter sample.pdf
```

`pdf-parser --search` is not the same as `--searchstream`. Use real object numbers.

## OOXML and classic Office

```bash
file report.docx report.doc
unzip -l report.docx
unzip -p report.docx docProps/core.xml
unzip -p report.docx word/document.xml | sed 's/></>\n</g'
unzip -p report.docx word/comments.xml 2>/dev/null
unzip -p report.xlsx xl/workbook.xml | sed 's/></>\n</g' | grep '<sheet '
unzip -p report.xlsx xl/_rels/workbook.xml.rels | sed 's/></>\n</g'
unzip -p report.xlsx xl/worksheets/sheet2.xml | sed 's/></>\n</g'
unzip -l report.docm | grep -E 'vbaProject.bin|embeddings|media|comments'
oleid legacy.doc
olevba -a suspicious.docm
oleobj suspicious.doc
mraptor suspicious.docm
```

Indicators: `w:vanish` hidden text; `w:delText` deleted revision; `state="veryHidden"` worksheet; `vbaProject.bin` embedded VBA. Relationship `r:id` maps to worksheet path; do not infer from sheetId.

## EML / MIME

```bash
sed -n '1,70p' message.eml
strings -a message.eml | grep -iE 'Received:|Subject:|Content-Type:|filename='
python3 tools/extract_eml.py message.eml attachments/
file attachments/*
```

```python
from email import policy
from email.parser import BytesParser
from pathlib import Path
m=BytesParser(policy=policy.default).parsebytes(Path('message.eml').read_bytes())
print(m['From'], m['Date'], m['Subject'])
for p in m.walk():
    if not p.is_multipart():
        print(p.get_filename(), p.get_content_type(), len(p.get_payload(decode=True) or b''))
```

Headers can be forged. Read `Received` bottom-to-top but assess trusted hops.

## Git

```bash
cd repo
git status --short
git log --all --oneline --decorate --graph
git log --all --name-status --diff-filter=D --
git log --all -S 'password' --patch
git log --all -G 'CTF\{' --patch
git show 'HEAD~1:deleted.txt'
git show 'SHA:path/to/file' > recovered.bin
git reflog --all --date=iso
git fsck --full --no-reflogs --unreachable
git cat-file -t SHA
git cat-file -p SHA
git ls-tree -r SHA
git show SHA:path/to/file
git rev-list --objects --all
```

`git fsck` finds **unreachable** objects only if their object data still exists. A missing reflog is not evidence that history never changed.

## CTF pitfalls

- `pdftotext` misses PDF attachments and many image-only pages.
- `pdfdetach -o` is a saved file path, not a `-saveall` directory flag.
- `.doc` often OLE; `.docx` ZIP/OOXML; `vbaProject.bin` is binary.
- `sharedStrings.xml` may not exist; cells can use inline strings.
- `xl/workbook.xml` `state="veryHidden"`; map `r:id` using workbook rels.
- For MIME, parse parts; don't Base64-decode the whole EML.
- `git show SHA:path` paths are relative to Git repo root.
- Treat suspicious content as evidence. Do not execute macros or open unknown attachment code.

**Next: Part 11 — Encoding & Obfuscation.**
