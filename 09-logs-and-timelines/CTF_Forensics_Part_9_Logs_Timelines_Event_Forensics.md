# CTF Forensics — Part 9: Logs, Timelines & Event Forensics

**Offline reference | Linux, Windows EVTX/Sysmon, web logs, journalctl, timestamps and reconstruction**

> **Scope:** CTF or authorized incident investigations. Preserve originals; work on copies. Commands assume GNU/Linux Bash unless identified as PowerShell or Windows CMD. Synthetic practice files accompany the ZIP.

## Contents

1. Triage workflow and evidence integrity
2. Log types and likely file locations
3. Essential shell searches (including rotated/compressed logs)
4. Linux SSH/authentication logs
5. Linux system logs and journald
6. Accounting records and auditd
7. Apache/Nginx access and error logs
8. Attacker technique recognition from web logs
9. Windows Security EVTX: structure and inspection
10. Windows Security event IDs and logon types
11. Sysmon event IDs and correlations
12. PowerShell, Task Scheduler, services, Defender
13. Extracting Windows XML safely with Python
14. Timestamps: UTC, offsets, epoch and FILETIME
15. Building an incident timeline
16. Worked CTF example: SSH compromise
17. Worked CTF example: web intrusion
18. Worked CTF example: Windows and Sysmon
19. Practical challenges in the offline pack
20. Troubleshooting and false positives
21. One-screen command sequence / exam strategy
22. Tool preparation and official references

---

## 1. Triage workflow and evidence integrity

CTF questions often ask: **Who did it? When? From which IP? Which account? What command/file/process? In what order?** Start with a hypothesis and let the log fields confirm it. Don't assume one suspicious event proves compromise.

```bash
mkdir -p work reports
cp -a evidence/* work/              # if copying is feasible; avoid glob pitfalls on dotfiles
sha256sum work/* > reports/sha256.txt
find work -maxdepth 3 -type f -print0 | xargs -0 -r file
find work -maxdepth 3 -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS %s %p\n' | sort
```

`sha256sum` documents identity; logs' filesystem modification times may be copying artifacts and are **not** necessarily event times. Investigate event timestamps inside each record.

**First five questions**

- What format? Plain text, gzip, JSONL, native `.journal`, binary EVTX, XML or CSV?
- What host, timezone, date range, and clocks?
- What normal activity is present, and what deviates?
- What identifier links records? IP, account, PID, process GUID, Logon ID, request ID, session ID?
- What is observed directly versus inferred?

## 2. Common log sources / paths

| Platform | Artifact | What it can show | Important caveat |
|---|---|---|---|
| Ubuntu/Debian | `/var/log/auth.log*` | SSH, sudo, PAM | Some installs primarily use journal; files may be absent |
| RHEL/Fedora | `/var/log/secure*` | Authentication | Distribution-specific configuration |
| Linux | `/var/log/syslog*`, `/var/log/messages*` | System messages | May be absent when only journald is configured |
| systemd | `/var/log/journal/*/*.journal` | Structured service, kernel, process logs | Binary journal; don't `cat` it |
| Linux | `/var/log/audit/audit.log*` | auditd processes, accesses, security events | Only if audit rules/daemon enabled |
| Linux | `/var/log/wtmp`, `/var/log/btmp`, `/var/log/lastlog` | Login accounting | Binary, may be disabled/rotated |
| Apache | `/var/log/apache2/access.log*`, `/var/log/httpd/access_log*` | Web requests | Depends on config and proxy setup |
| Nginx | `/var/log/nginx/access.log*`, `error.log*` | Web requests/errors | Log format is configurable |
| Windows | `C:\Windows\System32\winevt\Logs\Security.evtx` | Security auditing | Event IDs depend on enabled auditing |
| Windows | `...\Microsoft-Windows-Sysmon%4Operational.evtx` | Process/network/DNS/file events | Only if Sysmon installed and configured |
| Windows | `...\Microsoft-Windows-PowerShell%4Operational.evtx` | PowerShell script blocks | 4104 requires appropriate logging |
| Windows | `...\System.evtx` | Services, reboots | Event source/provider matters |

Log absence is **not evidence that an action never happened**. Auditing may not have been enabled, records may have rolled over, or evidence may be partial.

## 3. The universal text-log toolbox

```bash
# Initial sampling
head -n 20 auth.log
tail -n 20 auth.log
wc -l auth.log
less -S auth.log

# Highlight useful words (case-insensitive, numbers and context)
grep -nEi 'failed|accepted|invalid user|sudo|error|denied' auth.log
grep -C 3 -n 'Accepted' auth.log

# Multiple files; use careful quoting
grep -nH 'Accepted' auth.log auth.log.1
zgrep -nH 'Accepted' auth.log.2.gz
zcat auth.log.2.gz | grep 'Accepted'

# Bracket IP literal, avoid regex interpretation
grep -F '203.0.113.77' auth.log

# Fast group/count/sort: here IP is reliably field 11 of an example line,
# but field positions are NOT universal; validate with head first.
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr

# Unique lines and count
sort input.txt | uniq -c | sort -nr
```

**Why `grep -F`?** Dots in IP addresses have regex meaning; fixed strings avoid accidentally matching other values. `sort | uniq -c` is the correct order to count all identical lines. `grep -rInI` is useful for a directory of text, but native EVTX and binary journals require a parser.

### Handy pipelines

```bash
# Count occurrences (works for this known 'from IP port' SSH format)
grep 'Failed password' auth.log \
  | sed -nE 's/.* from ([0-9.]+) port .*/\1/p' \
  | sort | uniq -c | sort -nr

# Search recent and rotated logs in a mixed corpus
find logs -type f \( -name '*.log' -o -name '*.log.1' \) -print0 \
  | xargs -0 -r grep -nH 'password'
find logs -type f -name '*.gz' -print0 \
  | xargs -0 -r zgrep -nH 'password'

# Output data without losing evidence
LC_ALL=C sort suspicious.txt > sorted.txt
tee summary.txt < suspicious.txt | head
```

### `awk` refresher

```bash
awk '{print $1,$2,$3}' auth.log  # first three whitespace-separated fields
awk '$0 ~ /Accepted/ {print NR,$0}' auth.log
awk -F, 'NR>1 {print $2}' input.csv  # only simple CSV; quoted commas need a real CSV parser
```

## 4. Linux SSH and authentication investigations

Typical logs (example syntax, not universal):

```text
Nov 19 02:10:11 node sshd[2320]: Failed password for invalid user oracle from 203.0.113.77 port 55100 ssh2
Nov 19 02:16:44 node sshd[2443]: Accepted password for deploy from 203.0.113.77 port 55305 ssh2
Nov 19 02:17:05 node sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id
```

Search:

```bash
grep -E 'Failed password|Invalid user|Accepted (password|publickey)' auth.log
grep -E 'session opened|session closed|sudo:|su:' auth.log
grep 'Failed password' auth.log | sed -nE 's/.* from ([0-9.]+) port .*/\1/p' | sort | uniq -c | sort -nr
# All activity for a candidate IP
grep -F '203.0.113.77' auth.log
# Activity for account name (context matters)
grep -E 'for deploy|deploy :' auth.log
```

**CTF questions:** Which IP brute-forced? Which account succeeded? First/last failed attempt? How many attempts? Was privilege escalation via `sudo` recorded? Which user was targeted? Cross-check success after failed attempts; an `Accepted` event alone does not establish maliciousness.

**Authentication nuance:** `Failed password` isn't the only failure (publickey, PAM and keyboard-interactive exist); VPN/proxy/jump hosts may obscure the actual remote origin. SSH client may log source *port* different for each attempt.

## 5. Syslog and `journalctl`

`journalctl` reads native systemd journals. Run it on a live or mounted host with permission to access journals.

```bash
journalctl --utc --no-pager -n 100
journalctl --utc --since '2026-11-19 00:00:00' --until '2026-11-20 00:00:00'
journalctl --utc -u ssh.service --no-pager
journalctl --utc _COMM=sshd --no-pager
journalctl --utc -k -p warning --no-pager
journalctl --list-boots
journalctl -b -1 --utc --no-pager       # previous boot, if retained
journalctl --utc -o json --no-pager > journal.jsonl
journalctl --utc -o short-iso-precise --no-pager

# Offline native journal (real .journal file, not JSON export)
journalctl --file=/path/to/system.journal --utc --no-pager
journalctl --directory=/path/to/journal-dir --utc --no-pager

# Work with a previously exported JSONL (not a native journal file)
jq -r '[.__REALTIME_TIMESTAMP,._SYSTEMD_UNIT,.MESSAGE] | @tsv' journal.jsonl
jq -r 'select(._SYSTEMD_UNIT=="ssh.service") | .MESSAGE' journal.jsonl
```

`--since` and `--until` are interpreted using the local timezone unless you supply an explicit zone; `--utc` changes **output display** to UTC, not the interpretation of a timezone-free input. For unambiguous time boundaries, use RFC3339 timestamps with explicit offsets where accepted, or set `TZ=UTC` for the invocation (`TZ=UTC journalctl ...`).

**Journal timestamp:** `__REALTIME_TIMESTAMP` is normally **microseconds since Unix epoch**, encoded as a decimal string in JSON. Other fields include `_HOSTNAME`, `_PID`, `_COMM`, `_SYSTEMD_UNIT`, `SYSLOG_IDENTIFIER`, `PRIORITY`, and `MESSAGE`; fields may be absent.

```bash
# Convert journal microseconds to UTC
python3 - <<'PY'
from datetime import datetime, timezone
us = 1795075200000000
print(datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc).isoformat())
PY
```

`journalctl --verify` checks journal file integrity, but no integrity claim should be inferred from ordinary exported JSONL.

## 6. Login accounting and `auditd`

Binary accounting artifacts:

```bash
last -f /var/log/wtmp
lastb -f /var/log/btmp             # may require root
lastlog                           # when available
who -a                            # current live host, not an offline image
```

**Caution:** `last` displays sessions based on the accounting file; missing records, clock resets, log rotations and truncations complicate timelines. `lastlog` formats and commands differ across systems; use supplied challenge files and tools.

`auditd` uses typed key/value events with shared audit IDs, such as `type=SYSCALL`, `EXECVE`, `PATH`, `USER_AUTH`, etc. Correlate records by the same `msg=audit(EPOCH.MSEC:SERIAL)`.

```bash
# Live audit subsystem
sudo ausearch -m USER_LOGIN -i
sudo ausearch -m EXECVE -i
sudo aureport --summary

# Examine supplied text audit logs with standard tools
grep -n 'type=EXECVE' audit.log
grep 'msg=audit(1795080000.123:511)' audit.log
```

**Avoid running live collection commands on an evidence image**; inspect extracted files offline. Command availability depends on audit packages and access.

## 7. Apache and Nginx web logs

A standard **combined** access-log line:

```text
198.51.100.42 - - [19/Nov/2026:15:22:07 +0100] "GET /login HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
```

Fields: client address, RFC1413 identity, authenticated username, `[local timestamp ±HHMM]`, `"METHOD path protocol"`, response status, response body size (often `-`), referrer and User-Agent. Both servers can customize log format. A reverse proxy may make the first address the **proxy** rather than the true client; forwarded headers can be forged unless trusted infrastructure supplies them.

```bash
# Highest request-volume IPs (standard combined format)
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head

# Most common status codes, assuming usual combined fields
awk '{print $9}' access.log | sort | uniq -c | sort -nr

# Most requested paths in typical combined logs
awk '{print $7}' access.log | sort | uniq -c | sort -nr | head -20

# 4xx / 5xx; status numeric at field 9 in this format
awk '$9 ~ /^[45][0-9][0-9]$/ {print}' access.log

# Read suspicious request patterns
grep -niE '(%2e%2e|\.\./|union(%20|\+| )select|cmd=|/admin|wp-login|\.env)' access.log

# One source address
grep -F '198.51.100.42' access.log

# Files could have names with spaces and contain quoted strings: for robust
# parsing, use the bundled Python web parser rather than relying on $7/$9.
python3 scripts/parse_web_access.py practice/case_02_web_access.log
```

### URL encoding

| Encoding | Meaning |
|---|---|
| `%2F` | `/` |
| `%2E` | `.` |
| `%20` | space |
| `%3D` | `=` |
| `%26` | `&` |
| `%3F` | `?` |
| `+` | space **in form-encoded query parameters**, not generally in URL paths |

```bash
python3 - <<'PY'
from urllib.parse import unquote, parse_qs, urlsplit
url = '/download?file=..%2f..%2fetc%2fpasswd'
print(unquote(url))
print(parse_qs(urlsplit(url).query))
PY
```

**Important:** Web **access logs generally record a request and response code/size, not the response body**. A `200` is not proof that a flag was actually sent or that an exploit worked; corroborate with server errors, application logs, network captures, filesystem artifacts, or subsequent actions.

## 8. Recognizing suspicious web traffic

| Pattern | Example indicator in an access log | Interpretation / caution |
|---|---|---|
| Reconnaissance | `/robots.txt`, `/.git/`, `/admin`, `/.env` | Could be scanning or legitimate checks |
| Brute force | Many `POST /login`, 401/403 | Validate user agents and sessions |
| Path traversal | `..%2f..%2fetc%2fpasswd` | Encoding may be normalized differently |
| SQL injection | `UNION%20SELECT`, `' OR '1'='1` | Request alone doesn't prove DB access |
| Command injection | `cmd=id`, `;whoami`, `$(id)` | Might be attacker probing or an app pattern |
| Upload abuse | `POST /upload` then `GET /uploads/*.php` | Check whether script executed |
| Web shell | `GET /shell.php?cmd=...` | Strong indicator if unapproved |
| Exfiltration | large `POST` upload or response download | Size/context needed; logs may not contain body |
| User-Agent clue | strange bot ID or deliberate CTF token | Attacker-controlled field; do not trust blindly |

HTTP status: `200` OK, `201` Created, `301/302` redirect, `400` bad request, `401` unauthorized, `403` forbidden, `404` not found, `500` server error. Multiple attempts can yield one successful request.

## 9. Windows EVTX investigation

`.evtx` is a binary container of structured Windows event records. **Do not use `grep` directly on raw EVTX and expect reliable fields.** Parse it with Event Viewer, PowerShell, `wevtutil`, or an offline EVTX parser.

### Windows PowerShell (on Windows)

```powershell
# Display events from an existing offline EVTX file
Get-WinEvent -Path 'C:\Evidence\Security.evtx' -MaxEvents 20 |
  Select-Object TimeCreated, Id, ProviderName, Message

# Filter by event ID after reading file
Get-WinEvent -Path 'C:\Evidence\Security.evtx' |
  Where-Object { $_.Id -in @(4624,4625,4688) } |
  Select-Object TimeCreated, Id, Message

# Export each event as native XML
Get-WinEvent -Path 'C:\Evidence\Security.evtx' |
  ForEach-Object { $_.ToXml() } |
  Out-File -Encoding utf8 'C:\Evidence\security_xml_fragments.txt'
```

### Windows CMD

```bat
wevtutil qe "C:\Evidence\Security.evtx" /lf:true /f:xml /c:30
wevtutil qe "C:\Evidence\Security.evtx" /lf:true /f:text /rd:true /c:20
```

### Linux with a Python EVTX parser (if installed)

```bash
# python-evtx provides evtx_dump.py; entrypoint location differs by install.
evtx_dump.py Security.evtx > Security.xml
# If not on PATH: python3 /path/to/python-evtx/scripts/evtx_dump.py Security.evtx > Security.xml
```

`evtx_dump.py` typically produces a **sequence of XML event elements** and may not create one XML document with a single enclosing root. If using ElementTree, wrap it in `<Events>...</Events>` **only if needed**, or use the supplied XML parser on sample `<Events>` files. The ZIP practice uses **synthetic Windows Event XML**, *not* binary `.evtx`, so it runs on Linux without installing special parsing packages.

### Windows Event XML fields

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Microsoft-Windows-Security-Auditing"/>
  <EventID>4624</EventID><TimeCreated SystemTime="2026-11-19T14:05:00.000Z"/></System>
  <EventData><Data Name="TargetUserName">analyst</Data>
  <Data Name="IpAddress">192.0.2.88</Data><Data Name="LogonType">10</Data></EventData>
</Event>
```

`TimeCreated/@SystemTime` is UTC; EventData entries are named by the provider and event version. `EventID` **only makes sense with its provider and log channel**: Sysmon 1 is process creation, while Security 1 isn't the same event. Real XML may include additional fields and attributes.

## 10. Windows Security IDs and logon types

| Security Event ID | Meaning | CTF use |
|---|---|---|
| **4624** | Successful logon | Account, source, logon type, Logon ID |
| **4625** | Failed logon | Password spraying or brute force |
| **4634** | Logoff | Session end |
| **4648** | Explicit credentials used | Credential use context |
| **4672** | Special privileges assigned to new logon | Administrative-style session, **not proof of abuse** |
| **4688** | New process created | Executable, parent and optional command line |
| **4697** | Service installed (Security channel) | Persistence clue if audited |
| **4720** | User account created | Persistence/account changes |
| **4726** | Account deleted | Cover-up/account lifecycle |
| **4732** | Member added to a security-enabled local group | Local group privilege change |
| **4740** | Account locked out | Many failed attempts |
| **4768** | Kerberos TGT requested | Domain authentication |
| **4769** | Kerberos service ticket requested | Service access activity |
| **4771** | Kerberos pre-auth failed | Failed auth |
| **4776** | NTLM credential validation | NTLM authentication |
| **1102** | Security auditing log cleared | Evidence tampering/maintenance possibility |

| Logon Type | Meaning |
|---|---|
| 2 | Interactive console |
| 3 | Network (e.g. SMB) |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 8 | NetworkCleartext (Windows logon type label; does **not** mean packet capture necessarily exposes a password) |
| 9 | NewCredentials |
| 10 | RemoteInteractive (RDP) |
| 11 | CachedInteractive |

**Important:** Event 4688 command-line fields may be absent unless the relevant audit policy is configured; Security 4688 and Sysmon 1 are complementary, not identical.

## 11. Sysmon ID cheat sheet

Provider: **Microsoft-Windows-Sysmon**, usually channel `Microsoft-Windows-Sysmon/Operational`.

| Sysmon Event ID | Meaning | Useful fields |
|---|---|---|
| **1** | Process Create | Image, CommandLine, ParentImage, ProcessGuid, User |
| **2** | File creation time changed | TargetFilename |
| **3** | Network connection | SourceIp, DestinationIp, DestinationPort, Image, ProcessGuid |
| **7** | Image loaded | ImageLoaded (often noisy; must be configured) |
| **8** | CreateRemoteThread | SourceImage, TargetImage |
| **10** | Process Access | SourceImage, TargetImage |
| **11** | File Create | TargetFilename, ProcessGuid |
| **12** | Registry key/object create/delete | TargetObject |
| **13** | Registry value set | TargetObject, Details |
| **14** | Registry key/value rename | TargetObject, NewName |
| **15** | FileCreateStreamHash | Alternate data stream |
| **22** | DNS Query | QueryName, Image, ProcessGuid |
| **23/26** | File Delete | Filename and preservation differences |
| **25** | Process Tampering | Image, Type |

Events are available **only if Sysmon is installed and its configuration captures them**. Sysmon Event 3 network connection logging, for example, may be off by default depending on configuration. **Do not confuse Event ID 1 from Sysmon with Security 4688.**

Search for a process GUID across Sysmon 1 + 3 + 11 + 22 to see its command line, remote endpoints, created files and DNS queries. A PID alone is weaker because PIDs can be reused; ProcessGuid helps disambiguate.

## 12. Other Windows logs worth recognizing

| Log/provider | ID | Hint |
|---|---:|---|
| System / Service Control Manager | **7045** | New service installed |
| Microsoft-Windows-PowerShell/Operational | **4104** | Script block logging (if enabled) |
| Microsoft-Windows-TaskScheduler/Operational | **106** | Task registered (provider-specific) |
| Microsoft-Windows-Windows Defender/Operational | **1116** | Malware detection |
| Security | **1102** | Audit log cleared |

For PowerShell `-EncodedCommand`, the base64 string is UTF-16LE, not ASCII/UTF-8:

```bash
# Replace the sample with the actual base64 argument from the event
printf '%s' 'VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAEgAaQAnAA==' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

Never *run* an unknown decoded command; decode to inspect text only.

## 13. Windows XML parsing on Linux

The pack contains a standard-library script:

```bash
python3 scripts/parse_windows_xml.py practice/case_03_windows_events.xml
python3 scripts/parse_windows_xml.py practice/case_05_windows.xml
```

It emits normalized TSV: timestamp, provider, ID, user, IP, process, command. The simplified example below shows why namespace-aware parsing matters:

```python
import xml.etree.ElementTree as ET
root = ET.parse('practice/case_03_windows_events.xml').getroot()
ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
for event in root.findall('e:Event', ns):
    event_id = event.findtext('e:System/e:EventID', namespaces=ns)
    time = event.find('e:System/e:TimeCreated', ns).get('SystemTime')
    data = {item.get('Name'): item.text for item in event.findall('e:EventData/e:Data', ns)}
    print(time, event_id, data.get('TargetUserName'), data.get('IpAddress'))
```

`xml.etree` works on the **synthetic XML exports** in practice. Real EVTX must first be parsed/converted, and malformed XML snippets may require correction.

## 14. Timestamp normalization (never skip)

| Source | Typical time representation | Convert or interpret as |
|---|---|---|
| Linux syslog | `Nov 19 15:05:07` | No year or timezone: infer from context |
| Apache combined | `[19/Nov/2026:15:05:07 +0100]` | Full date and numeric offset |
| systemd journal JSON | `__REALTIME_TIMESTAMP=...` | Microseconds since Unix epoch, UTC |
| Windows Event XML | `SystemTime="...Z"` | UTC ISO-8601 |
| Windows FILETIME (other artifacts) | 100-ns intervals since 1601-01-01 UTC | `(value/10_000_000)-11644473600` Unix seconds |
| Unix epoch | Seconds since 1970-01-01 UTC | `datetime.fromtimestamp(..., timezone.utc)` |

**Never assume the current system's timezone equals an evidence host's timezone.** Always write normalized UTC in your timeline, and keep original timestamp and source as separate fields.

```bash
# Convert Apache timestamp to UTC
python3 - <<'PY'
from datetime import datetime,timezone
x = datetime.strptime('19/Nov/2026:15:05:07 +0100','%d/%b/%Y:%H:%M:%S %z')
print(x.astimezone(timezone.utc).isoformat())   # 2026-11-19T14:05:07+00:00
PY

# Convert Windows FILETIME
python3 - <<'PY'
from datetime import datetime,timezone
filetime = 133000000000000000
print(datetime.fromtimestamp(filetime/10_000_000-11644473600, timezone.utc).isoformat())
PY

# Convert PowerShell Get-WinEvent TimeCreated on Windows:
# $evt.TimeCreated.ToUniversalTime().ToString('o')
```

When a syslog message says `Nov 19` alone, the year must come from a trustworthy source (log rotation context, image metadata, task prompt), not the current date. Timestamp precision may be only whole seconds. Clock skew is possible even after timezone conversion.

## 15. Timeline reconstruction

Make a simple table and do not mix timezone-aware and naive values:

| UTC timestamp | Source/host | Observation | Confidence |
|---|---|---|---|
| 2026-11-19 14:01:00Z | Web server | Repeated 404 probes from source IP | High for request, not intent |
| 2026-11-19 14:03:02Z | Web server | POST upload yielded 201 | High for response, not execution |
| 2026-11-19 14:03:07Z | Web server | GET uploaded `.php` returned 200 | Medium evidence of possible execution |
| 2026-11-19 14:05:00Z | Windows | RDP logon success (Type 10) | High for logon |

1. Collect data without modifying originals.
2. Normalize timestamps to UTC; record original timezone/assumptions.
3. Sort by full timestamp, not just string form if formats differ.
4. Connect events by strong keys (ProcessGuid, Logon ID, IP+port, session ID).
5. Mark missing evidence and unknowns; don't conflate attacks with successful compromises.
6. Answer requested questions and provide the supporting log lines.

Use `sort` only **after** all records have a comparable prefix, preferably ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`.

## 16. Worked CTF example: SSH compromise

Given `case_01_ssh_auth.log`, first find failures and successes:

```bash
grep -nE 'Failed password|Accepted password|sudo:' practice/case_01_ssh_auth.log
# Rank IPs using a pattern that extracts the IP after `from`
sed -nE 's/.*Failed password.* from ([0-9.]+) port .*/\1/p' \
  practice/case_01_ssh_auth.log | sort | uniq -c | sort -nr
```

**Procedure:** (1) rank failed attempts; (2) search `Accepted` from top IP; (3) identify username and time; (4) correlate same user with `sudo`/PAM records; (5) report only what the records actually show. The separate solution file gives answers for this synthetic case.

## 17. Worked CTF example: web intrusion

```bash
awk '{print $1}' practice/case_02_web_access.log | sort | uniq -c | sort -nr
awk '$9 ~ /^(200|201|403|404)$/ {print $1,$4,$6,$7,$9}' \
  practice/case_02_web_access.log
python3 scripts/parse_web_access.py practice/case_02_web_access.log
```

Look for scan → request with higher-confidence success status → follow-on request involving the uploaded path. **Do not claim the response body was leaked unless captured elsewhere.** Decode `%2f`, `%20`, etc. with `urllib.parse.unquote`.

## 18. Worked CTF example: Windows and Sysmon

```bash
python3 scripts/parse_windows_xml.py practice/case_03_windows_events.xml
# Find the base64 argument first, then decode UTF-16LE:
python3 - <<'PY'
import base64
b64 = 'VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAEgAaQAnAA=='
print(base64.b64decode(b64).decode('utf-16le'))
PY
```

Correlate: Security 4625 failures → 4624 successful RDP → Security 4688 (process created) → Sysmon 1 matching command → Sysmon 22 DNS → Sysmon 3 network → Sysmon 11 file created. Pay attention to whether event `ProcessGuid` is present; it often links Sysmon records better than PID.

## 19. Offline practice challenges

Read `practice/README.md` before opening `solutions/Part_9_Solutions.md`. The kit includes:

1. `case_01_ssh_auth.log` — reconstruct SSH brute-force → success → sudo.
2. `case_02_web_access.log` + `case_02_web_error.log` — scanning, encoded traversal, uploaded script, follow-on execution indicators.
3. `case_03_windows_events.xml` — Windows/Sysmon correlation, RDP logon, encoded PowerShell and DNS/file events.
4. `case_04_journal.jsonl` — export-format journal analysis and suspicious service.
5. `case_05_linux_auth.log` + `case_05_web.log` + `case_05_windows.xml` — timezone-aware cross-host timeline.
6. `case_06_auth.log.2.gz` — compressed rotated log, count attempts, locate later successful account.

**Practice files are entirely synthetic.** `.xml` is an Event XML export, **not a native EVTX**; `.jsonl` is an exported journal, **not a native `.journal`**. Every challenge is possible with standard Linux tools and Python 3.

## 20. Troubleshooting / common errors

| Symptom | Cause | Fix |
|---|---|---|
| `journalctl --file=journal.jsonl` fails | JSONL isn't a binary journal | `jq` / Python line-by-line JSON parse |
| `grep` shows garbage for `.evtx` | Binary EVTX container | `Get-WinEvent`, `wevtutil`, EVTX parser |
| Parser finds no XML events | Namespace not handled / XML fragments | Namespace-aware parser; wrap fragments if needed |
| `awk '$7'` reports nonsense | Non-standard access log or fields shift | Parse actual log format or use Python script |
| Dates are off 1 hour | Local +0100 vs UTC | Normalize all sources to UTC |
| Syslog timestamp no year | Syslog classic format | Use case evidence to infer year |
| No Windows 4688 command line | Audit policy not enabled | See Sysmon 1; don't invent arguments |
| No Sysmon 3 events | Sysmon/network logging missing/filtered | Absence not proof of no traffic |
| `lastb` permission error | Binary btmp protected | Use sudo on authorized host or copied file with rights |
| No `auth.log` on modern Linux | journald-only logging | Inspect native journal or supplied export |
| Failed login does not mean breach | Authentication denied | Search for success and subsequent activity |
| 200 response for path traversal | Could be generic error page | Corroborate outcome; response body not logged |

## 21. Pocket investigation sequence

```bash
# 1. Identify and hash
file *
sha256sum *.log *.xml 2>/dev/null

# 2. Search in text / gzip
grep -nEi 'failed|accepted|error|sudo|cmd=|\.env|\.\.(/|%2f)' *.log
zgrep -nEi 'failed|accepted|sudo' *.gz

# 3. Count/analyze auth events
grep 'Failed password' auth.log | sed -nE 's/.* from ([0-9.]+) port .*/\1/p' | sort | uniq -c | sort -nr

# 4. Analyze web requests
awk '{print $1}' access.log | sort | uniq -c | sort -nr
awk '{print $9}' access.log | sort | uniq -c | sort -nr

# 5. Native journal (if available)
journalctl --file=system.journal --utc -o short-iso-precise --no-pager

# 6. Exported journal JSONL
jq -r '[.__REALTIME_TIMESTAMP,._SYSTEMD_UNIT,.MESSAGE] | @tsv' journal.jsonl

# 7. Exported Windows XML
python3 scripts/parse_windows_xml.py windows_events.xml

# 8. Check and normalize dates, link identities, build chronological table
```

## 22. Offline tool checklist and trusted references

```bash
for tool in grep sed awk sort uniq cut jq journalctl python3 gzip zgrep file sha256sum; do
  command -v "$tool" >/dev/null && echo "[OK] $tool" || echo "[MISSING] $tool"
done
```

Optional: `evtx_dump.py` (python-evtx), Chainsaw, Hayabusa, `ausearch`, `aureport`, `lastb`; Windows-specific `Get-WinEvent`, `wevtutil`. Download/install tools *before* going offline if your competition allows them.

Official references (URLs included for later study, but **this guide is self-contained offline**):

- systemd journalctl manual: https://www.freedesktop.org/software/systemd/man/latest/journalctl
- Apache HTTP server logging: https://httpd.apache.org/docs/current/logs.html
- Microsoft Sysmon Event IDs: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
- Windows Get-WinEvent: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent
- Windows wevtutil: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- Windows Security logon event: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624
- python-evtx project: https://github.com/williballenthin/python-evtx

**Continue with Part 10:** Documents, Email, Office/PDF Forensics & Git Artifacts (OLE/OOXML ZIP, macros, embedded files, metadata, PDF objects, MIME/EML, attachments, and Git history). This is the next logical CTF category after log investigations.
