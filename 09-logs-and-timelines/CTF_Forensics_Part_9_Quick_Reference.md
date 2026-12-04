# CTF Part 9 — Logs, Timelines & Event Forensics: Quick Reference

**Offline pocket cheat sheet — Linux, Windows EVTX/Sysmon, web logs and UTC timelines**

## Triage

```bash
file evidence/*
find evidence -type f -printf '%s %p\n' | sort -nr | head
sha256sum evidence/*
head -n 10 auth.log; tail -n 10 auth.log
wc -l auth.log
```

## Linux SSH / sudo / PAM

```bash
grep -nEi 'Failed password|Accepted password|Accepted publickey|Invalid user|session opened|sudo:' auth.log
# IPs with most 'Failed password' entries
sed -nE 's/.*Failed password.* from ([0-9.]+) port .*/\1/p' auth.log | sort | uniq -c | sort -nr
# Trace candidate IP and user
grep -F '203.0.113.77' auth.log
grep -E 'for deploy|deploy :' auth.log
# Compressed rotated logs
zgrep -nH 'Accepted' auth.log.2.gz
```

## Linux systemd journal

```bash
journalctl --utc --no-pager -n 100
journalctl --utc -u ssh.service --since '2026-11-19 00:00:00'
journalctl --utc -p warning -b -1 --no-pager
journalctl --list-boots
journalctl --utc -o short-iso-precise --no-pager
journalctl --file=system.journal --utc --no-pager        # REAL native .journal
journalctl --directory=/mnt/journal --utc --no-pager
journalctl --utc -o json --no-pager > journal.jsonl
jq -r '[.__REALTIME_TIMESTAMP,._SYSTEMD_UNIT,.MESSAGE]|@tsv' journal.jsonl  # JSON export
```

`journalctl --file` **does not open** a `.jsonl` export. `__REALTIME_TIMESTAMP` in JSON is Unix **microseconds**. With syslog `Nov 19 ...`, **year and timezone are missing**.

## Audit / binary login accounting

```bash
last -f /var/log/wtmp
sudo lastb -f /var/log/btmp
sudo ausearch -m USER_LOGIN -i
grep 'type=EXECVE' audit.log
```

## Apache/Nginx combined access logs

```bash
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head    # IPs
awk '{print $9}' access.log | sort | uniq -c | sort -nr          # HTTP codes
awk '{print $7}' access.log | sort | uniq -c | sort -nr | head    # requests
awk '$9 ~ /^[45][0-9][0-9]$/ {print}' access.log              # 4xx / 5xx
grep -nEi '(\.\./|%2e%2e|%2f|union|cmd=|\.env|/admin|upload)' access.log
python3 scripts/parse_web_access.py practice/case_02_web_access.log
```

Only `$7`/`$9` for **standard combined format**! Real web logs are configurable. 200 does **not prove** exploit success or show response body. URL-decode carefully:

```bash
python3 -c 'from urllib.parse import unquote; print(unquote("..%2f..%2fetc%2fpasswd"))'
```

## Windows native EVTX (Windows)

```powershell
Get-WinEvent -Path 'C:\Evidence\Security.evtx' -MaxEvents 30 | Select TimeCreated,Id,Message
Get-WinEvent -Path 'C:\Evidence\Security.evtx' | Where-Object Id -in 4624,4625,4688
```

```bat
wevtutil qe "C:\Evidence\Security.evtx" /lf:true /f:xml /c:30
```

## Windows EVTX on Linux (with installed parser)

```bash
evtx_dump.py Security.evtx > Security.xml
python3 scripts/parse_windows_xml.py practice/case_03_windows_events.xml
```

The practice XML **is not binary EVTX**. EVTX parser output may be XML fragments; normalize or wrap before XML parsing.

## Security Event ID shorthand

| ID | Meaning | ID | Meaning |
|---|---|---|---|
| `4624` | Logon success | `4625` | Logon failed |
| `4672` | Special privileges assigned | `4688` | Process creation |
| `4648` | Explicit credentials | `4634` | Logoff |
| `4720` | User created | `4732` | Added to local group |
| `4740` | Account lockout | `1102` | Security log cleared |
| `4697` | Security: service installed | `7045` | **System**: service installed |

Logon types: `2` interactive, `3` network, `5` service, `7` unlock, `9` new credentials, `10` RDP, `11` cached interactive. Event IDs must be considered with their **provider/channel**.

## Sysmon Event IDs

| ID | Activity | ID | Activity |
|---|---|---|---|
| `1` | Process creation | `3` | Network connection |
| `7` | Image load | `8` | CreateRemoteThread |
| `10` | Process access | `11` | File create |
| `12` | Registry key/object | `13` | Registry value set |
| `15` | Alternate data stream | `22` | DNS query |
| `23/26` | File delete | `25` | Process tampering |

Join Sysmon by **ProcessGuid**, Windows Security by **Logon ID** when available. Events only exist when logging is enabled. PowerShell 4104 (if enabled), Service Control Manager 7045, Defender 1116, Task Scheduler 106.

## Decode PowerShell encoded command (DO NOT EXECUTE)

```bash
printf %s 'VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAEgAaQAnAA==' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

## Timestamps and timeline

| Artifact | Representation |
|---|---|
| Windows XML `SystemTime` | ISO UTC ending `Z` |
| Apache `[19/Nov/2026:15:05:07 +0100]` | local with explicit offset |
| syslog `Nov 19 15:05:07` | **missing year and zone** |
| journald `__REALTIME_TIMESTAMP` | Unix microseconds |
| Windows FILETIME | 100-ns ticks since 1601 UTC |

```bash
python3 - <<'PY'
from datetime import datetime,timezone
web = datetime.strptime('19/Nov/2026:15:05:07 +0100','%d/%b/%Y:%H:%M:%S %z')
print(web.astimezone(timezone.utc).isoformat())
us = 1795075200000000
print(datetime.fromtimestamp(us/1_000_000, timezone.utc).isoformat())
PY
```

**Workflow:** identify → count → isolate source/account → correlate events → normalize UTC → reconstruct sequence → distinguish *observations* from *inferences*. In challenge logs, use the original event lines as evidence.

## Offline verification

```bash
for cmd in grep sed awk sort uniq jq journalctl python3 gzip zgrep; do
  command -v "$cmd" || echo "MISSING $cmd"
done
```

**Next:** Part 10 — Document, PDF, Office, Email & Git Forensics.
