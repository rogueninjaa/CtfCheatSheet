# CTF Privilege Escalation — Quick Reference

**Authorized CTF/lab targets only · Enumerate first, validate a specific path, minimize changes.**

## Linux snapshot

```bash
id; whoami; hostname; uname -a; cat /etc/os-release 2>/dev/null
pwd; env | sort
ps auxww
command -v sudo find getcap python3 perl gcc
```

## Linux checks

```bash
sudo -n -l                                      # allowed sudo commands
find / -type f -perm -4000 -ls 2>/dev/null      # SUID files
find / -type f -perm -2000 -ls 2>/dev/null      # SGID files
getcap -r / 2>/dev/null                         # file capabilities
cat /etc/crontab 2>/dev/null
ls -la /etc/cron.* /var/spool/cron 2>/dev/null
systemctl list-timers --all 2>/dev/null
systemctl list-units --type=service --state=running 2>/dev/null
find / -type d -writable 2>/dev/null
find / -type f -writable 2>/dev/null
find /home /opt /var/www -type f -readable 2>/dev/null | head -300
grep -RInE 'password|passwd|token|secret' /home /opt /var/www 2>/dev/null
findmnt 2>/dev/null
cat /proc/1/cgroup 2>/dev/null
```

Inspect a candidate and every parent directory:

```bash
ls -ld /path /path/to /path/to/file
file /path/to/file
sed -n '1,200p' /path/to/script
getfacl /path/to/file 2>/dev/null
```

## Windows snapshot (PowerShell)

```powershell
whoami
whoami /all
$env:COMPUTERNAME; $env:USERPROFILE; $env:PATH
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,OSArchitecture
Get-CimInstance Win32_Service | Select-Object Name,StartName,State,PathName
Get-ScheduledTask | Select-Object TaskName,TaskPath,State
Get-ScheduledTask | ForEach-Object { $_.Actions }
cmdkey /list
```

## Windows service / task checks (cmd.exe)

```cmd
systeminfo
whoami /priv
whoami /groups
sc.exe query state= all
sc.exe qc ServiceName
sc.exe sdshow ServiceName
reg query HKLM\SOFTWARE /s
```

For each candidate, check the executable, script, config, and all parent directories for write access. A privileged service or scheduled task must actually consume the writable path.

## Triage notes

| Clue | Verify before acting |
| --- | --- |
| Sudo or service entry | Run-as identity, exact arguments, writable inputs and parents |
| SUID, capability, token privilege | Specific authorized operation, enabled state, unusual host context |
| Cron or scheduled task | Schedule, run-as identity, executable/config permissions |
| Credential or key | Owning identity and challenge scope; never brute-force |
| Version clue | Exact build, architecture, patch status, safe lab proof |

Full workflow and explanations: [CTF Privilege Escalation Methods](CTF_Privilege_Escalation_Methods.md).
