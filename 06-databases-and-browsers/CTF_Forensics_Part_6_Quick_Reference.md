# CTF Forensics — Part 6: SQLite & Browser Quick Reference

> Pocket sheet: assumes an authorized CTF or forensic working copy. Keep `-wal` and `-shm` files with SQLite databases; never write to original evidence.

## Check and open

```bash
file target
xxd -l 32 target              # SQLite format 3\0
ls -lah target*              # -wal, -shm, -journal
sha256sum target*
sqlite3 -readonly target '.tables'
sqlite3 -readonly target '.schema'
sqlite3 -readonly target 'PRAGMA table_info(tablename);'
sqlite3 -readonly target 'PRAGMA integrity_check;'
sqlite3 -readonly -header -column target 'SELECT * FROM tablename LIMIT 20;'
```

## SQL syntax

```sql
SELECT * FROM tablename LIMIT 10;
SELECT id,url FROM urls WHERE url LIKE '%flag%';
SELECT * FROM tablename WHERE col IS NULL;
SELECT col,COUNT(*) FROM tablename GROUP BY col ORDER BY COUNT(*) DESC;
SELECT * FROM tablename ORDER BY time_col DESC LIMIT 20;
```

## Firefox: `places.sqlite`

```sql
-- URL-level records
SELECT url,title,visit_count FROM moz_places ORDER BY last_visit_date DESC;
-- Visit-level records, UTC
SELECT datetime(h.visit_date/1000000.0,'unixepoch') AS utc,p.url,p.title
FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id
ORDER BY h.visit_date DESC LIMIT 50;
-- Bookmarks
SELECT b.title,p.url FROM moz_bookmarks b JOIN moz_places p ON p.id=b.fk;
-- Downloads if annotation tables exist
SELECT a.name,n.content,p.url FROM moz_annos n
JOIN moz_anno_attributes a ON a.id=n.anno_attribute_id
JOIN moz_places p ON p.id=n.place_id WHERE a.name LIKE 'downloads/%';
```

## Firefox cookies: `cookies.sqlite`

```sql
SELECT host,name,value,
 datetime(creationTime/1000000.0,'unixepoch') AS created,
 datetime(lastAccessed/1000000.0,'unixepoch') AS accessed,
 datetime(expiry,'unixepoch') AS expires
FROM moz_cookies ORDER BY lastAccessed DESC;
```

## Chromium: `History`

```sql
SELECT datetime(v.visit_time/1000000.0-11644473600,'unixepoch') AS utc,
 u.url,u.title FROM visits v JOIN urls u ON u.id=v.url
ORDER BY v.visit_time DESC LIMIT 50;

SELECT d.id,d.target_path,d.state,
 datetime(d.start_time/1000000.0-11644473600,'unixepoch') AS utc,
 c.chain_index,c.url AS source
FROM downloads d LEFT JOIN downloads_url_chains c ON c.id=d.id
ORDER BY d.start_time DESC,c.chain_index;

SELECT d.id,d.target_path,
 (SELECT c.url FROM downloads_url_chains c WHERE c.id=d.id
  ORDER BY c.chain_index DESC LIMIT 1) AS final_url
FROM downloads d;
```

## Timestamps

| Storage | Convert to UTC with SQLite |
|---|---|
| Unix seconds | `datetime(t,'unixepoch')` |
| Unix milliseconds | `datetime(t/1000.0,'unixepoch')` |
| Firefox microseconds | `datetime(t/1000000.0,'unixepoch')` |
| Firefox cookie `expiry` | `datetime(expiry,'unixepoch')` |
| Chromium 1601 microseconds | `datetime(t/1000000.0-11644473600,'unixepoch')` |

## Saved-login metadata

```bash
jq '.logins[] | {hostname,formSubmitURL,timeCreated,timesUsed}' logins.json
sqlite3 -readonly 'Login Data' 'PRAGMA table_info(logins);'
# Fields can be encrypted; never infer plaintext from `encrypted_value`/`password_value`.
```

## Deleted/corrupted DB

```bash
sqlite3 -readonly target 'PRAGMA freelist_count;'
strings -a target | grep -i 'flag'
strings -a target-wal 2>/dev/null | grep -i 'flag'
sqlite3 broken.db '.recover' > recovered.sql
sqlite3 recovered.db < recovered.sql
```

`.recover` salvages corrupted DBs; it is **not** guaranteed undelete. `freelist_count` counts pages, not deleted rows. Use working copies for recovery. Absent `-wal` may mean missing committed updates.

## Profile files to check

- Firefox: `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`, `logins.json`, `key4.db`, `sessionstore.jsonlz4`.
- Chrome/Chromium: `History`, `Network/Cookies`, `Login Data`, `Web Data`, `Bookmarks`, `Preferences`, `Local State`, `Sessions/`, LevelDB storage.

## Practice pack

- `CTF_Forensics_Part_6_Practice/places.sqlite` — Firefox query flag.
- `CTF_Forensics_Part_6_Practice/History` — Chromium query and download redirects.
- `CTF_Forensics_Part_6_Practice/cookies.sqlite` — cookie clue.
- `CTF_Forensics_Part_6_Practice/wal_practice.sqlite` + sidecars — WAL-only row.

**Next:** Part 7 — Archives, Passwords & Nested Containers.
