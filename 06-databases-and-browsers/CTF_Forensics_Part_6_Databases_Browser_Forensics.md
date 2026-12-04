# CTF Forensics — Part 6: Databases & Browser Forensics

> **Offline field guide — SQLite, Firefox, Chrome/Chromium, history, downloads, cookies, login-related artifacts, WAL/rollback journals, and deleted-data caveats.**  
> Designed for authorized CTF challenge files and isolated forensic copies. No AI or internet required to use this guide.  
> All data in the bundled practice databases is synthetic and uses example domains.

## Contents

1. Emergency 60-second workflow
2. What a SQLite database is
3. Tool installation, read-only evidence handling, CLI basics
4. SQL fundamentals and search techniques
5. How to identify an unknown DB
6. Browser profile maps and important files
7. Firefox `places.sqlite` and browser timeline
8. Firefox bookmarks, downloads, form history, cookies and logins
9. Chrome/Chromium `History`, visits, downloads and redirect chains
10. Chromium cookies, logins, extensions and session artifacts
11. Timestamp conversion, epochs, and precision
12. SQLite WAL, SHM, rollback journal, and safe inspection
13. Deleted records, freelists, corruption and recovery
14. Investigating unknown/custom application SQLite DBs
15. Full worked CTF cases and practice files
16. Automation with Python `sqlite3`
17. Troubleshooting and common traps
18. Offline command reference
19. CTF decision tree
20. Sources and further reference (links optional; commands work offline)

---

## 1. Emergency 60-second workflow

Given `mystery.db`, `places.sqlite`, `History` or a copied browser profile:

```bash
file mystery.db
xxd -l 32 mystery.db                   # "SQLite format 3" begins at byte 0
ls -lah mystery.db*                   # look for -wal / -shm / -journal
sha256sum mystery.db* > hashes.txt    # record available evidence hashes
sqlite3 -readonly mystery.db '.tables'
sqlite3 -readonly mystery.db '.schema'
sqlite3 -readonly mystery.db 'PRAGMA table_info(your_table);'
sqlite3 -readonly mystery.db 'PRAGMA integrity_check;'
strings -a mystery.db | grep -iE 'flag|token|password|secret'
```

Work from a **copy**, preserving sidecar files, not the original. On real disk images, acquire or extract the database and sidecars together. For this lab the databases are already extracted.

If browser profile: identify browser, then locate `places.sqlite` (Firefox) or `History` (Chromium), inspect tables before assuming version-specific columns, and convert timestamp units before constructing a timeline.

> **Fast rule:** `moz_places` contains URL-level information, `moz_historyvisits` individual Firefox visits; `urls` stores Chromium URL-level information, `visits` the individual Chromium visits.

## 2. SQLite from scratch

- SQLite is an **embedded database**: a single application can store structured rows in one ordinary file, without a separate MySQL/PostgreSQL server.
- A database contains **tables**, each with named **columns** and multiple **rows**.
- A **primary key** identifies a row (often `id`); a **foreign key** points to a row in another table (for example, `moz_historyvisits.place_id` points to `moz_places.id`).
- An **index** speeds searches; a **view** is a stored query.
- SQLite values commonly use `INTEGER`, `REAL`, `TEXT`, `BLOB` and `NULL`. SQL is not a guaranteed type: a BLOB might hold compressed data or encryption ciphertext.
- Most data is stored in fixed-size **pages** and B-tree structures. Deleted data may occasionally remain in free pages or page slack; it is not guaranteed to survive.
- `.db`, `.sqlite`, `.sqlite3`, `History`, `Cookies`, and even extensionless files can all be SQLite.

A simplified relationship:

```text
Firefox:  moz_historyvisits.place_id ---> moz_places.id ---> URL
Chromium: visits.url                  ---> urls.id       ---> URL
Chromium: downloads_url_chains.id     ---> downloads.id  ---> saved file path
```

## 3. Tools and safe examination

### Check installation (Ubuntu/Linux)

```bash
command -v sqlite3 || echo 'Need sqlite3 CLI'
command -v jq || echo 'Need jq to inspect JSON'
command -v xxd
python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'
# If installation is allowed before the competition:
sudo apt install sqlite3 jq
```

Optional graphical tool: `sqlitebrowser` (DB Browser for SQLite). Use the CLI when the machine is headless or time is short.

### Make a working copy with the sidecars

```bash
mkdir -p case/work
for item in places.sqlite places.sqlite-wal places.sqlite-shm places.sqlite-journal; do
  if [ -f "$item" ]; then cp -p -- "$item" case/work/; fi
done
sha256sum places.sqlite* 2>/dev/null
cd case/work
```

For a **live** browser, files may change between separate `cp` operations. Shut down the browser if authorized, or use a coordinated filesystem snapshot/acquisition method. `-wal` may contain recent committed events absent from the main DB file.

### Open without writing to the database

```bash
sqlite3 -readonly places.sqlite
# interactive SQLite prompt:
.tables
.schema
.headers on
.mode column
.nullvalue NULL
SELECT COUNT(*) FROM moz_places;
.quit
```

CLI dot commands such as `.tables`, `.schema`, `.headers`, `.mode`, `.once`, `.output`, and `.recover` are **not SQL** (no trailing semicolon required). SQL queries usually end with `;`.

```bash
sqlite3 -readonly places.sqlite '.tables'
sqlite3 -readonly places.sqlite '.schema moz_places'
sqlite3 -readonly places.sqlite 'PRAGMA table_info(moz_places);'
sqlite3 -readonly places.sqlite 'PRAGMA quick_check;'
```

For read-only SQLite URI opening (especially useful in Python): `file:/absolute/path/places.sqlite?mode=ro`. **Do not casually use `immutable=1`** on a live/WAL evidence set: it changes locking/change detection behavior and is not a replacement for careful acquisition.

### Print clean results and export

```bash
sqlite3 -readonly -header -column places.sqlite 'SELECT id,url FROM moz_places LIMIT 10;'
sqlite3 -readonly -header -csv places.sqlite 'SELECT id,url FROM moz_places;' > urls.csv
sqlite3 -readonly -json places.sqlite 'SELECT id,url FROM moz_places;' > urls.json
# Older SQLite CLI lacking -json: use .mode json if supported, otherwise CSV.
```

### Preserve your trail

```bash
mkdir -p output
sqlite3 -readonly -header -csv places.sqlite 'SELECT * FROM moz_places;' > output/places.csv
sha256sum places.sqlite places.sqlite-wal 2>/dev/null > output/hashes.txt
```

## 4. SQL essentials you will actually use

```sql
-- Basic projection and limiting output
SELECT * FROM moz_places LIMIT 10;
SELECT id, url, title FROM moz_places;

-- Search rows by case-insensitive substring (ASCII case folding for LIKE)
SELECT url, title FROM moz_places WHERE lower(url) LIKE '%flag%';
SELECT * FROM moz_places WHERE url LIKE '%search%';

-- Multiple conditions
SELECT * FROM moz_places
WHERE url LIKE '%example%' OR title LIKE '%evidence%';

-- Sorting and grouping
SELECT * FROM moz_places ORDER BY last_visit_date DESC LIMIT 20;
SELECT visit_type, COUNT(*) AS count FROM moz_historyvisits GROUP BY visit_type ORDER BY count DESC;

-- Aggregate values
SELECT COUNT(*) AS rows, MIN(visit_date), MAX(visit_date)
FROM moz_historyvisits;

-- Join a visit to its associated URL
SELECT h.id, h.visit_date, p.url
FROM moz_historyvisits h
JOIN moz_places p ON p.id = h.place_id
ORDER BY h.visit_date DESC;
```

SQL `LIKE` is not regex. `%` means 0+ characters and `_` means one character. `lower()` and `LIKE` are ordinarily ASCII-oriented without an ICU extension. Use `WHERE column IS NULL`, not `= NULL`.

**Query recipes:**

```sql
-- Filter within a time window: compare integer raw timestamps
SELECT * FROM moz_historyvisits WHERE visit_date BETWEEN 1795161600000000 AND 1795165200000000;

-- Find URL rows without matching visits (may be bookmark-only, etc.)
SELECT p.id, p.url FROM moz_places p
LEFT JOIN moz_historyvisits h ON h.place_id = p.id
WHERE h.id IS NULL;

-- Search URL plus title
SELECT url, title FROM moz_places
WHERE url LIKE '%token%' OR title LIKE '%token%';
```

The example time boundaries are illustrative; calculate them for the target timeline, and double-check the year.

## 5. Identify a mystery database

```bash
file mystery.db
xxd -l 16 mystery.db
sqlite3 -readonly mystery.db 'SELECT name,type FROM sqlite_master ORDER BY type,name;'
sqlite3 -readonly mystery.db '.schema'
sqlite3 -readonly mystery.db 'PRAGMA database_list;'
sqlite3 -readonly mystery.db 'PRAGMA page_size;'
sqlite3 -readonly mystery.db 'PRAGMA page_count;'
sqlite3 -readonly mystery.db 'PRAGMA freelist_count;'
sqlite3 -readonly mystery.db 'PRAGMA journal_mode;'
```

Run a **table-name hunt**: e.g., `messages`, `users`, `sessions`, `cache`, `events`, `notes`, `tokens`, `moz_places`, `urls`, `downloads`, `logins`. Then inspect column names and representative rows.

If `file` does not recognize SQLite, it could be encrypted, compressed, partially carved, a LevelDB store, a JSON file, an LZ4-compressed session file, or a different database format. `strings`, `xxd` and `binwalk` can help identify it; do not assume every `.db` is SQLite.

## 6. Browser profiles: what files matter?

| Browser | Linux typical profile directory | Windows typical profile directory |
|---|---|---|
| Firefox | `~/.mozilla/firefox/<profile>/` | `%APPDATA%\Mozilla\Firefox\Profiles\<profile>\` |
| Google Chrome | `~/.config/google-chrome/Default/` (or `Profile 1/`) | `%LOCALAPPDATA%\Google\Chrome\User Data\Default\` |
| Chromium | `~/.config/chromium/Default/` | `%LOCALAPPDATA%\Chromium\User Data\Default\` |
| Microsoft Edge | `~/.config/microsoft-edge/Default/` | `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\` |

`Default` is not always the active profile: enumerate `Profile *`, profile metadata, and browser configuration.

**Firefox:**

| File | Typical purpose |
|---|---|
| `places.sqlite` | URLs, visits, bookmarks, sometimes download annotations |
| `cookies.sqlite` | `moz_cookies`: domains, cookie names, values, access/expiry times |
| `formhistory.sqlite` | Form/autocomplete history (`moz_formhistory`) |
| `favicons.sqlite` | Icons; occasionally contextual clues |
| `logins.json` + `key4.db` | Saved-login metadata and encrypted credentials/key database |
| `sessionstore.jsonlz4`, `sessionstore-backups/*.jsonlz4` | Session/tab recovery (Mozilla LZ4 wrapper) |
| `extensions.json`, `prefs.js`, `permissions.sqlite` | Installed add-ons and preferences |

**Chromium:**

| File | Typical purpose |
|---|---|
| `History` | `urls`, `visits`, `downloads`, `downloads_url_chains` |
| `Network/Cookies` | Cookie database (`cookies` table, may be encrypted) |
| `Login Data` | Saved-login metadata and encrypted password fields |
| `Web Data` | Autofill and other personal data (version-specific) |
| `Bookmarks`, `Preferences`, `Local State` | JSON bookmarks/settings and encryption metadata |
| `Sessions/`, `Session Storage/` | Restored tabs and site session data |
| `Local Storage/leveldb/`, `IndexedDB/` | Web-app data (not ordinary SQLite tables) |
| `Cache/Cache_Data/` | Cached resource artifacts |

**Important:** filenames, table names and columns change with browser versions and OS. Always `.tables`, `.schema`, `PRAGMA table_info(...)` before running a canned query.

## 7. Firefox `places.sqlite`: history and timeline

### Schema model

`moz_places`: each known page (`id`, `url`, `title`, `visit_count`, `last_visit_date`).  
`moz_historyvisits`: each visit (`id`, `place_id`, `visit_date`, `visit_type`, `from_visit`).  
`moz_bookmarks`: saved bookmarks; may reference `moz_places.id` using `fk`.

```bash
sqlite3 -readonly places.sqlite '.tables'
sqlite3 -readonly places.sqlite '.schema moz_places'
sqlite3 -readonly places.sqlite '.schema moz_historyvisits'
```

### List recent URLs with readable UTC timestamps

```bash
sqlite3 -readonly -header -column places.sqlite \
"SELECT datetime(h.visit_date / 1000000.0,'unixepoch') AS utc,
        h.visit_type, p.title, p.url
 FROM moz_historyvisits h
 JOIN moz_places p ON p.id = h.place_id
 ORDER BY h.visit_date DESC LIMIT 40;"
```

Do not confuse `moz_places.visit_count` (a summary) with one row per actual visit. The `from_visit` link can help reconstruct navigation/redirect chains when populated.

### Flag hunts

```bash
sqlite3 -readonly places.sqlite \
 "SELECT url,title FROM moz_places WHERE lower(url||' '||coalesce(title,'')) LIKE '%flag%';"

sqlite3 -readonly places.sqlite \
 "SELECT url FROM moz_places WHERE url LIKE '%?q=%';"
```

The flag can be inside a URL-encoded query, Base64 string in search parameters, fragment, or a redirect destination. Beware: URL parameters may include private tokens. Treat extracted challenge data as confidential; do not paste it into public decoders.

### Bookmarks

```sql
SELECT b.title AS bookmark_title, p.url
FROM moz_bookmarks b
JOIN moz_places p ON p.id = b.fk
WHERE b.fk IS NOT NULL;
```

Some Firefox builds add fields/tables; the core join above is a common starting point.

### Visit type hints

Common `moz_historyvisits.visit_type` values: `1` link, `2` typed, `3` bookmark, `4` embed, `5` permanent redirect, `6` temporary redirect, `7` download, `8` framed link, `9` reload. These are useful clues, **not** definitive proof of user intent.

```sql
SELECT visit_type, COUNT(*) FROM moz_historyvisits GROUP BY visit_type;
```

## 8. Firefox downloads, cookies, form history, logins

### Downloads

Modern Firefox does not normally use a separate `downloads.sqlite`. Download-related information may appear in `places.sqlite` as page annotations (`moz_annos` + `moz_anno_attributes`), history visit types, or in `downloads.json`/session-related artifacts depending on version. **Check table presence before querying annotations.**

```sql
SELECT a.name, n.content, p.url
FROM moz_annos n
JOIN moz_anno_attributes a ON a.id = n.anno_attribute_id
JOIN moz_places p ON p.id = n.place_id
WHERE a.name LIKE 'downloads/%';
```

Some newer profiles do not have `moz_annos`/the requested attributes. Treat a missing table as a schema variation, not proof that no download occurred.

### Cookies: `cookies.sqlite`

```bash
sqlite3 -readonly cookies.sqlite '.schema moz_cookies'
sqlite3 -readonly -header -column cookies.sqlite \
"SELECT host,name,value,
 datetime(creationTime/1000000.0,'unixepoch') AS created_utc,
 datetime(lastAccessed/1000000.0,'unixepoch') AS accessed_utc,
 datetime(expiry,'unixepoch') AS expires_utc
 FROM moz_cookies ORDER BY lastAccessed DESC;"
```

**Common timestamp trap:** Firefox cookie `creationTime` and `lastAccessed` are **microseconds since 1970**, but cookie `expiry` is **seconds since 1970**. Cookie host, value and attribute meanings vary; values may include user/session secrets.

```sql
SELECT host, name, value FROM moz_cookies
WHERE name LIKE '%flag%' OR value LIKE '%flag%' OR host LIKE '%lab%';
```

### Form history

```bash
sqlite3 -readonly formhistory.sqlite '.tables'
sqlite3 -readonly formhistory.sqlite 'PRAGMA table_info(moz_formhistory);'
# Many versions:
sqlite3 -readonly formhistory.sqlite \
 'SELECT fieldname,value FROM moz_formhistory LIMIT 50;'
```

### Saved logins (metadata)

```bash
jq '.logins[] | {hostname,formSubmitURL,timeCreated,timesUsed}' logins.json
```

`encryptedUsername` and `encryptedPassword` are not plaintext passwords. The paired `key4.db` contains related key material and Firefox can also have a Primary Password; Linux/OS key protection differs for Chromium. In ordinary forensic triage, start with sites, usernames (if accessible), timestamps and other metadata rather than assuming you can decode encrypted secrets.

## 9. Chromium `History`: visits and downloads

### Recent visits

```bash
sqlite3 -readonly History '.tables'
sqlite3 -readonly History 'PRAGMA table_info(visits);'
sqlite3 -readonly -header -column History \
"SELECT datetime(v.visit_time/1000000.0-11644473600,'unixepoch') AS utc,
        v.transition, u.title, u.url
 FROM visits v JOIN urls u ON u.id=v.url
 ORDER BY v.visit_time DESC LIMIT 40;"
```

**Chromium timestamps:** microseconds since **1601-01-01 UTC** in many history/download fields. Subtract `11644473600` seconds after converting microseconds to seconds. Chromium transition values contain a core type plus flags: `transition & 255` isolates the core type.

```sql
SELECT (transition & 255) AS core_type, COUNT(*)
FROM visits GROUP BY core_type ORDER BY COUNT(*) DESC;
```

### URL/title searches

```sql
SELECT id,url,title,visit_count FROM urls
WHERE url LIKE '%flag%' OR title LIKE '%flag%';
```

### Downloads + redirect chain

```bash
sqlite3 -readonly History '.schema downloads'
sqlite3 -readonly History '.schema downloads_url_chains'
sqlite3 -readonly -header -column History \
"SELECT d.id, d.target_path, d.state, d.total_bytes,
 datetime(d.start_time/1000000.0-11644473600,'unixepoch') AS utc,
 c.chain_index, c.url AS source_url
 FROM downloads d
 LEFT JOIN downloads_url_chains c ON c.id=d.id
 ORDER BY d.start_time DESC,c.chain_index;"
```

In common Chromium schema variants: `state=1` is completed, `2` cancelled, `4` interrupted. Don't assume all builds use the same schema or values; inspect them. The **largest `chain_index`** usually identifies the final URL after redirects, which may differ from the page initiating the download.

**For a summarized download view:**

```sql
SELECT d.id,d.target_path,MAX(c.chain_index) AS final_hop
FROM downloads d LEFT JOIN downloads_url_chains c ON c.id=d.id
GROUP BY d.id,d.target_path;
```

The last query identifies the index but does **not** return its matching URL reliably if you add `c.url` naively under GROUP BY in portable SQL. Use the full joined query above or a correlated subquery:

```sql
SELECT d.id,d.target_path,
 (SELECT c.url FROM downloads_url_chains c
  WHERE c.id=d.id ORDER BY c.chain_index DESC LIMIT 1) AS final_source
FROM downloads d;
```

### `visits` vs `urls`

`urls` represents unique URL records, `visits` records each visit. A `visit_count` can differ from the number of visible `visits` rows due to retention/schema details. Don't equate a URL record with a visit event.

## 10. Chromium cookies, login-related data, other artifacts

### Cookie database

A typical path is `Default/Network/Cookies`, though it can vary.

```bash
sqlite3 -readonly 'Network/Cookies' '.tables'
sqlite3 -readonly 'Network/Cookies' 'PRAGMA table_info(cookies);'
sqlite3 -readonly -header -column 'Network/Cookies' \
"SELECT host_key,name,value,length(encrypted_value) AS encrypted_bytes,
 datetime(creation_utc/1000000.0-11644473600,'unixepoch') AS created_utc
 FROM cookies LIMIT 60;"
```

Fields such as `value` may be empty while `encrypted_value` holds ciphertext. This does **not** mean the cookie was blank. Cookie values are often sensitive session tokens; an encrypted value should never be presented as a decoded string.

### Saved-login metadata

```bash
sqlite3 -readonly 'Login Data' '.tables'
sqlite3 -readonly 'Login Data' 'PRAGMA table_info(logins);'
sqlite3 -readonly -header -column 'Login Data' \
"SELECT origin_url,username_value,
 datetime(date_created/1000000.0-11644473600,'unixepoch') AS created_utc
 FROM logins LIMIT 40;"
```

`password_value` is ordinarily protected by browser/OS encryption. `Local State` may contain encryption-related metadata, but that file alone does not promise plaintext recovery.

### Other useful traces

```bash
jq '.roots.bookmark_bar.children[]? | {name,url}' Bookmarks
jq '{homepage,extensions}' Preferences
find . -maxdepth 3 \( -name '*History*' -o -name '*Cookies*' -o -name '*Session*' \)
```

Local Storage / IndexedDB / LevelDB are not necessarily regular SQLite; inspect format before choosing a parser. Browser caches and restored-tab snapshots are separate artifacts and can retain context missing from history.

## 11. Timestamp conversion cheat sheet

All formulas below yield UTC by default. Use `'localtime'` in SQLite only when a challenge explicitly asks for examiner-local time; be wary of target vs examiner timezones.

| Artifact | Stored unit/epoch (common) | SQLite expression |
|---|---|---|
| Firefox `moz_historyvisits.visit_date` | Microseconds since Unix epoch (1970) | `datetime(visit_date/1000000.0,'unixepoch')` |
| Firefox `moz_places.last_visit_date` | Microseconds since 1970 | `datetime(last_visit_date/1000000.0,'unixepoch')` |
| Firefox `moz_cookies.creationTime`, `lastAccessed` | Microseconds since 1970 | `datetime(creationTime/1000000.0,'unixepoch')` |
| Firefox `moz_cookies.expiry` | Seconds since 1970 | `datetime(expiry,'unixepoch')` |
| Chromium `visits.visit_time` | Microseconds since 1601 | `datetime(visit_time/1000000.0-11644473600,'unixepoch')` |
| Chromium `downloads.start_time` | Microseconds since 1601 | `datetime(start_time/1000000.0-11644473600,'unixepoch')` |
| Chromium `cookies.creation_utc` | Often microseconds since 1601 | `datetime(creation_utc/1000000.0-11644473600,'unixepoch')` |
| Firefox `logins.json` `timeCreated` | Milliseconds since 1970 | `datetime(timeCreated/1000.0,'unixepoch')` |
| Generic Unix seconds | Seconds since 1970 | `datetime(t,'unixepoch')` |
| Generic Unix milliseconds | Milliseconds since 1970 | `datetime(t/1000.0,'unixepoch')` |

**Quick mental magnitudes:** Unix seconds ≈ 1.8 billion (10 digits in 2026); Unix milliseconds ≈ 1.8 trillion (13); Unix microseconds ≈ 1.8 quadrillion (16); Chromium microseconds since 1601 ≈ 13 quadrillion (17). Some fields use 0 to mean unset; treat special values carefully.

SQLite examples:

```sql
SELECT datetime(1795161600000000/1000000.0,'unixepoch');
SELECT datetime(13408419600000000/1000000.0-11644473600,'unixepoch');
SELECT strftime('%Y-%m-%d %H:%M:%S',1795161600,'unixepoch');
```

Python UTC conversion with integer arithmetic (avoids accidental timezone assumptions):

```python
from datetime import datetime, timezone, timedelta
ff_us = 1795161600000000
chrome_us = ff_us + 11644473600000000
print(datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=ff_us))
print(datetime(1601,1,1,tzinfo=timezone.utc) + timedelta(microseconds=chrome_us))
```

## 12. SQLite WAL, SHM and rollback journal

### Why the `-wal` matters

WAL = **write-ahead log**. Recent transactions can be stored in `database-wal` before being checkpointed into `database`. The `database-shm` file is a WAL-index / coordination file; it is generally reconstructible but preserving it as evidence is useful. The three files may be observed as a set:

```text
places.sqlite          # main database
places.sqlite-wal      # recent transaction frames
places.sqlite-shm      # shared-memory WAL index
```

The WAL is not an independent database you query separately. **Keep sidecars adjacent and with identical base filenames** when opening a forensic copy with SQLite.

```bash
ls -lah places.sqlite*
file places.sqlite*
sqlite3 -readonly places.sqlite 'PRAGMA journal_mode;'
sqlite3 -readonly places.sqlite 'SELECT COUNT(*) FROM moz_historyvisits;'
```

**Critical warning:** Simply copying the main `.sqlite` file without its `-wal` can omit the newest committed rows. Conversely, a stale/orphaned WAL from a different snapshot can produce wrong results; collect a consistent set. Opening a working copy with a normal writable SQLite connection can cause changes/checkpointing, so keep the originals untouched.

### Controlled WAL laboratory

The offline pack includes `CTF_Forensics_Part_6_Practice/wal_practice.sqlite` and matching `-wal`, `-shm` from a synthetic, consistent capture. Open it without separating files:

```bash
sqlite3 -readonly wal_practice.sqlite 'SELECT * FROM clues;'
```

Find `flag{wal_sidecar_matters}` in a recent committed row. Then copy **only the main file** to a throwaway folder and compare: the new row may be absent, demonstrating why an isolated main file is insufficient. Avoid doing this to original evidence.

### Rollback journals

`database-journal` (rollback journal) is a different SQLite transaction mechanism. A hot rollback journal may indicate an interrupted transaction. Keep the journal together with its main database and do not just delete it. Journal internals can hold older bytes or pages; interpreting orphaned data is a specialist task.

### Safer logical export on a working copy

```bash
sqlite3 -readonly places.sqlite '.dump' > logical_export.sql
# For a consistent new DB snapshot, use .backup on a disposable WORKING copy;
# verify the resulting database (do not run write operations on originals).
sqlite3 places.sqlite '.backup extracted_copy.sqlite'
sqlite3 -readonly extracted_copy.sqlite 'PRAGMA integrity_check;'
```

`.dump` is a logical export of current accessible tables, not a method for getting all deleted rows. `.backup` makes a transactionally consistent SQLite copy, **not** a byte-for-byte forensic image. Always hash / preserve original evidence.

## 13. Deleted data and damaged SQLite databases

A DELETE usually removes a row from the logical table. Depending on page reuse, `VACUUM`, secure-delete settings, WAL lifecycle and layout, some residual bytes **might** survive. There is no guarantee, and a text string in raw bytes is not proof it was a valid current row.

### Check freelist and integrity

```bash
sqlite3 -readonly mystery.db 'PRAGMA freelist_count;'
sqlite3 -readonly mystery.db 'PRAGMA integrity_check;'
xxd -l 128 mystery.db
strings -a mystery.db | grep -i 'flag'
strings -a mystery.db-wal 2>/dev/null | grep -i 'flag'
strings -a mystery.db-journal 2>/dev/null | grep -i 'flag'
```

`freelist_count` = pages that SQLite currently marks available, **not** number of deleted rows. `strings` detects plaintext snippets only; compressed/encrypted/fragmented content may not show up.

### SQLite `.recover`

```bash
# On a copy, export salvageable records from a corrupt DB:
sqlite3 broken.db '.recover' > recovered.sql
# Build a NEW database (never overwrite original evidence)
sqlite3 recovered.db < recovered.sql
sqlite3 -readonly recovered.db '.tables'

# Alternative salvage mode, if supported by your SQLite version:
sqlite3 broken.db '.recover --ignore-freelist' > recovered_no_freelist.sql
```

**Do not treat `.recover` as a magic undelete command.** It is intended for damaged databases; it can recover accessible content despite corruption. The `--ignore-freelist` option can suppress entries from freelist pages (so it can miss potentially interesting remnants!). For deleted records, a dedicated SQLite forensic carver may be needed; always distinguish an observed fragment from a validated row.

### `dbstat` and low-level inspection (optional)

```sql
SELECT name, pageno, pagetype, ncell, payload, unused
FROM dbstat ORDER BY unused DESC LIMIT 30;
```

The `dbstat` virtual table may not be compiled into all SQLite builds; it is for page analysis, not deleted-row recovery.

### Other recovery avenues

- Inspect the acquired WAL and journal (on forensic copies).
- Search older browser-profile backups/snapshots or `sessionstore-backups`.
- Carve deleted database files from a disk image with filesystem tools (Part 4).
- Inspect RAM remnants with Volatility (Part 5) where authorized.
- Correlate multiple sources and always record which artifact supports a claim.

## 14. Unknown custom app DB: practical approach

Suppose you get `notes.db` and no clue what it is:

```bash
file notes.db
sqlite3 -readonly notes.db '.tables'
sqlite3 -readonly notes.db 'SELECT name,sql FROM sqlite_master WHERE type="table";'
sqlite3 -readonly notes.db 'PRAGMA table_info(notes);'
sqlite3 -readonly notes.db 'SELECT * FROM notes LIMIT 15;'
strings -a notes.db | grep -iE 'flag|key|secret|ctf'
```

For arbitrary tables, inspect rows as blobs (hex encoding) when output looks unreadable:

```sql
SELECT id, length(payload), hex(substr(payload,1,32)) FROM artifacts LIMIT 20;
```

`hex()` outputs a hex rendering of a BLOB. Export using `writefile()` only if your shell build supports it; otherwise use Python or a GUI. Avoid loading potentially malicious databases with untrusted extensions or SQL triggers using a writable connection.

### Python export of a BLOB

```python
import sqlite3
c = sqlite3.connect('file:notes.db?mode=ro', uri=True)
row = c.execute('SELECT payload FROM artifacts WHERE id=?', (5,)).fetchone()
if row and row[0] is not None:
    with open('artifact.bin','wb') as f:
        f.write(row[0])
c.close()
```

## 15. Four CTF mini-cases using the included offline practice

> These are synthetic, minimal schemas that model common structures. They are **not** complete real Firefox or Chromium profiles.

### Case A — Firefox: encoded search URL

**Question:** A user visited a suspicious search query. Recover its flag and UTC visit time.

```bash
sqlite3 -readonly places.sqlite '.tables'
sqlite3 -readonly places.sqlite \
 "SELECT datetime(h.visit_date/1000000.0,'unixepoch'),p.url
  FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id ORDER BY h.visit_date;"
```

Find `q=ZmxhZ3tmaXJlZm94X2hpc3Rvcnl9`, then:

```bash
printf '%s' 'ZmxhZ3tmaXJlZm94X2hpc3Rvcnl9' | base64 -d
```

### Case B — Chromium: where did the downloaded ZIP come from?

**Question:** Find the target path, UTC start time, and **last redirect hop** for download ID `7`.

```bash
sqlite3 -readonly -header -column History \
"SELECT d.id,d.target_path,
 datetime(d.start_time/1000000.0-11644473600,'unixepoch') AS utc,
 c.chain_index,c.url
 FROM downloads d JOIN downloads_url_chains c ON c.id=d.id
 WHERE d.id=7 ORDER BY c.chain_index;"
```

### Case C — Firefox cookie clue

**Question:** Which cookie contains a synthetic flag, and when was it accessed?

```bash
sqlite3 -readonly -header -column cookies.sqlite \
"SELECT host,name,value,datetime(lastAccessed/1000000.0,'unixepoch') AS utc
 FROM moz_cookies WHERE value LIKE '%flag%';"
```

### Case D — WAL-only row

**Question:** Why does reading `wal_practice.sqlite` alone differ from reading it with `-wal` and `-shm`?

```bash
sqlite3 -readonly wal_practice.sqlite 'SELECT * FROM clues;'
```

The second row is present in the WAL snapshot. Do not remove the `-wal` from your real evidence just to see if records disappear; use copies for experiments.

### Extra challenge: timeline across browsers

Export visits to CSV, convert both to UTC, then sort by timestamp. Look for sequence: portal login → unusual search → download. Correlation **suggests** a story, but does not itself prove intent or compromise.

## 16. Quick scripting with Python (`sqlite3` standard library)

```python
#!/usr/bin/env python3
import sqlite3
from datetime import datetime, timezone, timedelta

# Works without the sqlite3 command-line package.
conn = sqlite3.connect('file:places.sqlite?mode=ro', uri=True)
conn.row_factory = sqlite3.Row
rows = conn.execute('''
 SELECT h.visit_date,p.url
 FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
 ORDER BY h.visit_date DESC LIMIT 30
''')
for row in rows:
    dt = datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=row['visit_date'])
    print(dt.isoformat(), row['url'])
conn.close()
```

Reusable timestamp helper:

```python
from datetime import datetime, timezone, timedelta

def firefox_us(us):
    return datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=us)

def chromium_us(us):
    return datetime(1601,1,1,tzinfo=timezone.utc) + timedelta(microseconds=us)
```

For programmatically opening external databases, keep SQL queries read-only and avoid executing arbitrary schema scripts from challenge files.

## 17. Troubleshooting and mistakes

| Symptom | Possible cause | Next step |
|---|---|---|
| `file` says `data` | Not SQLite, corrupted header, encrypted/compressed | `xxd`, `strings`, check magic and size |
| `no such table: moz_places` | Wrong file or schema change | `.tables`, `.schema` |
| `no such column` | Version-dependent schema | `PRAGMA table_info(table);` |
| `database is locked` | Live browser or contention | Stop browser if authorized; use consistent snapshot |
| Main DB misses recent activity | Unacquired WAL / inconsistent copy | Look for `-wal`, `-shm` from same snapshot |
| Dates in year 1601/1970 or far future | Wrong units/epoch or zero sentinel | Recheck field and formula |
| Cookie value blank | Encrypted Chromium value | Check `encrypted_value`; do not invent plaintext |
| No visits for a URL | Bookmark-only or cleaned history | Check other artifacts and tables |
| `.recover` doesn't recover a deleted row | Freed bytes overwritten/not salvageable | WAL/journal, disk carving, other artifacts |
| `no such function: json_*` | SQLite built without JSON functions/old version | Use `jq` / Python JSON parsing |
| `malformed database schema` / `database disk image is malformed` | Corruption or inconsistent sidecars | Read-only work copy, `PRAGMA integrity_check`, `.recover` |
| Blank or malformed CLI output for BLOB | Binary value not terminal-safe | `hex()`, Python to binary file |

**A forensic finding should state:** path of source artifact, key/table/row, raw timestamp, UTC conversion, any uncertainty, extraction command, and hash if applicable.

## 18. One-screen offline command reference

```bash
# Discovery and evidence
file target
xxd -l 32 target
ls -lah target*
sha256sum target*

# SQLite read-only triage
sqlite3 -readonly target '.tables'
sqlite3 -readonly target '.schema'
sqlite3 -readonly target 'PRAGMA integrity_check;'
sqlite3 -readonly target 'PRAGMA table_info(tablename);'
sqlite3 -readonly -header -column target 'SELECT * FROM tablename LIMIT 20;'

# Firefox URLs, visits, bookmarks
sqlite3 -readonly places.sqlite 'SELECT url,title FROM moz_places LIMIT 20;'
sqlite3 -readonly places.sqlite \
"SELECT datetime(h.visit_date/1000000.0,'unixepoch'), p.url
 FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
 ORDER BY h.visit_date DESC LIMIT 20;"

# Chromium visits and downloads
sqlite3 -readonly History \
"SELECT datetime(v.visit_time/1000000.0-11644473600,'unixepoch'),u.url
 FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time DESC LIMIT 20;"
sqlite3 -readonly History 'SELECT target_path,start_time,state FROM downloads;'

# Firefox cookies
sqlite3 -readonly cookies.sqlite 'SELECT host,name,value FROM moz_cookies;'

# Find ASCII traces in free or residual pages (not proof of a live row)
strings -a target | grep -iE 'flag|token|secret'
strings -a target-wal 2>/dev/null | grep -i 'flag'

# Salvage corrupted data (on a copy)
sqlite3 broken.db '.recover' > recovered.sql
sqlite3 recovered.db < recovered.sql
```

## 19. Fast decision tree

```text
Unknown browser artifact?
  |-- file/xxd -> SQLite format 3?
  |      |-- yes -> list .tables and .schema
  |      |             |-- moz_places -> Firefox places.sqlite
  |      |             |-- urls,visits -> Chromium History
  |      |             |-- moz_cookies -> Firefox cookies.sqlite
  |      |             |-- downloads -> reconstruct path and redirect URL
  |      |             |-- custom tables -> inspect fields, search text/BLOB
  |      |
  |      '-- no  -> JSON? LZ4? LevelDB? compressed? carved fragment?
  |
  |-- Does filename have -wal/-shm/-journal?
  |      '-- yes -> preserve entire synchronized set and query together
  |
  |-- Do timestamps look nonsensical?
  |      '-- verify Unix seconds/ms/us versus Chromium 1601 us
  |
  '-- Deleted/hidden clue?
         |-- WAL/journal and forensic copy
         |-- strings / freelist (tentative only)
         |-- .recover on damaged DB (not guaranteed undelete)
         '-- disk image carving / snapshots / RAM for correlation
```

## 20. Authoritative references (provided so you can verify later)

- SQLite CLI: https://www.sqlite.org/cli.html
- SQLite WAL: https://www.sqlite.org/wal.html
- SQLite corrupt-DB recovery: https://www.sqlite.org/recovery.html
- SQLite date/time: https://www.sqlite.org/lang_datefunc.html
- SQLite URI read-only mode: https://www.sqlite.org/uri.html
- Firefox profile artifacts: https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data
- Mozilla PRTime: https://firefox-source-docs.mozilla.org/nspr/reference/prtime.html
- Chromium download database source: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/history/core/browser/download_database.cc

**Next:** Part 7 — Archives, Passwords & Nested Containers (`zip`, `7z`, `tar`, ZIP encryption, file signatures, John the Ripper, Hashcat, `zip2john`, recursive extraction). Complete offline reference + quick Markdown + ZIP + next-part button.
