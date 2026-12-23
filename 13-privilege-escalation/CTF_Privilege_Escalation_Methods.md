# CTF Privilege Escalation Methods

**Offline field guide · Linux and Windows · For authorized CTF/lab targets**

Use this guide after obtaining a low-privilege shell in a challenge you are allowed to test. The goal is to find a specific local trust or configuration mistake, prove its impact with the smallest safe action, and collect the challenge flag. Keep notes of the initial user, host, working directory, and each clue. Do not apply these steps to systems outside the challenge scope.

## 1. A repeatable workflow

1. **Orient:** identify OS, version, architecture, current account, groups, hostname, network context, and available interpreters/tools.
2. **Enumerate by category:** privileges, files and credentials, scheduled work, services, software, mounts, and unusual permissions.
3. **Form a specific hypothesis:** for example, “this account can run this exact program as root,” or “this root-run script is writable by my group.”
4. **Check the whole execution chain:** executable, script, config, parent directory, interpreter, environment, and any input files. A writable file is useful only if a privileged process uses it.
5. **Validate with minimal impact:** prefer a challenge-provided proof file or read-only flag access. Avoid changing credentials, adding accounts, installing persistence, or disrupting services.
6. **Record and clean up:** note the finding and remove only temporary files you created, if the challenge environment expects cleanup.

Keep enumeration results in a local note file. Avoid copying secrets into public writeups; redact credentials that are not challenge flags.

## 2. Linux: establish context

```bash
id
whoami
hostname
uname -a
cat /etc/os-release 2>/dev/null
pwd
env | sort
ip addr 2>/dev/null || hostname -I
```

Check which common tools are available before relying on them:

```bash
command -v sudo find getcap python3 perl gcc curl wget
```

Environment variables, shell history, process arguments, and configuration files can contain challenge clues. Handle them as sensitive data and search narrowly:

```bash
history 2>/dev/null | tail -80
ps auxww
find /home -maxdepth 4 -type f \( -name '*.conf' -o -name '*.env' -o -name '*history*' \) -readable 2>/dev/null
```

## 3. Linux privilege paths

### 3.1 Sudo rules

```bash
sudo -n -l
```

Read the exact command, target user, arguments, and tags. `NOPASSWD` is useful only for the listed command and permitted arguments. Check whether that program can read a protected file, load a user-controlled config/plugin, invoke a shell, or execute another program. Consult the program's local manual and the challenge context; do not assume every listed binary is exploitable. If sudo asks for a password, do not brute-force it.

### 3.2 SUID and SGID programs

```bash
find / -type f -perm -4000 -ls 2>/dev/null
find / -type f -perm -2000 -ls 2>/dev/null
```

Compare results with normal system binaries for the distribution. Prioritize custom programs, unexpected owners, writable dependencies, and binaries with documented file or command execution features. Inspect type, owner, and linked libraries:

```bash
file /path/to/program
ls -l /path/to/program
ldd /path/to/program 2>/dev/null
```

Do not run unknown SUID programs blindly. Understand what they do first; challenge binaries may be intentionally vulnerable.

### 3.3 Linux capabilities

```bash
getcap -r / 2>/dev/null
```

Capabilities grant selected privileges without full root. Investigate unusual capabilities on interpreters, file tools, network tools, or custom binaries. Confirm the file owner and whether the capability applies to the executable you can run. Missing `getcap` is not evidence that no capabilities exist.

### 3.4 Scheduled tasks and services

```bash
cat /etc/crontab 2>/dev/null
ls -la /etc/cron.* /var/spool/cron 2>/dev/null
systemctl list-timers --all 2>/dev/null
systemctl list-units --type=service --state=running 2>/dev/null
```

For a suspicious job, inspect its referenced script, interpreter, config, and every parent directory:

```bash
ls -ld /path /path/to /path/to/script
ls -l /path/to/script
sed -n '1,200p' /path/to/script
```

Look for a privileged job that uses a file or directory writable by your user/group, relative paths, unsafe wildcards, or an environment/PATH assumption. A cron entry being visible is not itself a path to escalation.

### 3.5 Writable paths and PATH use

```bash
echo "$PATH"
find / -type d -writable 2>/dev/null
find / -type f -writable 2>/dev/null
```

Reduce the output to relevant application, service, or script paths. Verify effective permissions with `id` and `ls -ld`; ACLs can also matter (`getfacl path`, if available). A writable directory can allow replacement or shadowing only when a privileged process actually searches or executes from it. Never overwrite a system command on a real host.

### 3.6 Credentials, keys, and backups

```bash
find /home /opt /var/www -type f -readable 2>/dev/null | head -300
grep -RInE 'password|passwd|token|secret|BEGIN .*PRIVATE KEY' /home /opt /var/www 2>/dev/null
```

Inspect app configs, deployment files, backups, shell histories, SSH material, database connection strings, and environment files. Determine which account or service each credential belongs to, and use it only within the challenge. Check SSH permissions before testing a key; do not expose private keys in notes.

### 3.7 Containers, mounts, and namespaces

```bash
id
cat /proc/1/cgroup 2>/dev/null
findmnt 2>/dev/null
ls -l /var/run/docker.sock /run/podman/podman.sock 2>/dev/null
```

Membership in a container-management group or access to a privileged socket can be significant. First establish whether the target is a container and what the challenge treats as the boundary. A container-root result is not automatically host-root; inspect mounts and capabilities before making that claim. Do not alter host data.

### 3.8 Kernel and package versions

```bash
uname -r
cat /etc/os-release
```

Treat kernel exploits as a late hypothesis, not the first move. Match the exact kernel build, architecture, distribution patches, and challenge setup against a specific issue. Version strings alone do not prove vulnerability. Avoid running random exploit binaries or scripts.

## 4. Windows: establish context

Use whichever shell the challenge provides. In PowerShell:

```powershell
whoami
whoami /all
$env:COMPUTERNAME
$env:USERPROFILE
$env:PATH
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber
```

In `cmd.exe`, useful equivalents include `whoami /all`, `set`, `systeminfo`, `hostname`, and `ipconfig /all`. Record group memberships and enabled privileges, not just the username.

## 5. Windows privilege paths

### 5.1 Service configuration and file permissions

```powershell
Get-CimInstance Win32_Service | Select-Object Name,StartName,State,PathName
sc.exe query state= all
```

For a candidate service, inspect its configuration and security descriptor:

```cmd
sc.exe qc ServiceName
sc.exe sdshow ServiceName
```

Check permissions on the service executable, its containing directories, referenced config files, and any scripts or DLLs it loads. A service running as `LocalSystem` is only relevant if your account can influence its execution path or inputs. Do not stop, reconfigure, or replace a service unless the challenge explicitly provides a disposable lab for it.

### 5.2 Unquoted service paths

Review service `PathName` values that contain spaces and are not quoted. Then check each candidate path segment and parent directory for write access. An unquoted path is a clue, not proof: the required candidate location must be writable and the service must run in the challenge. Do not create replacement executables on non-lab systems.

### 5.3 Scheduled tasks

```powershell
Get-ScheduledTask | Select-Object TaskName,TaskPath,State
Get-ScheduledTask | ForEach-Object { $_.Actions }
```

Inspect task action paths, run-as identity, triggers, and permissions on the executable, script, config, and parent directory. Focus on privileged tasks whose inputs you can actually modify. Avoid triggering tasks that may disrupt the host.

### 5.4 User rights and token privileges

```cmd
whoami /priv
whoami /groups
```

A listed privilege matters only when enabled and usable in the current token and OS configuration. Record exact spelling and state, then research the relevant Windows behavior in the context of the lab. Membership in a group may also grant access to a service, backup, or application path.

### 5.5 Registry and stored credentials

```cmd
reg query HKLM\SOFTWARE /s
cmdkey /list
```

Search targeted application and service configuration for credentials, install paths, autologon settings, or writable startup locations. Avoid dumping the entire registry without a reason. Never test discovered credentials against unrelated machines or services.

### 5.6 Writable application paths and environment

Inspect the current directory and PATH entries for directories writable by your account, then relate them to a privileged service or task. Also check application folders for writable scripts, DLL search locations, or configs. A writable PATH directory alone does not elevate privileges; a privileged process must resolve a command or load a file from it.

## 6. Choose and validate a hypothesis

Use this quick matrix to prioritize a clue:

| Finding | Questions to answer |
| --- | --- |
| Sudo rule / Windows service | Which identity executes it? What exact command or path is permitted? Can my account affect input or execution? |
| SUID / capability / token privilege | Is it unusual for this host? What specific operation does it authorize? Can I demonstrate that operation safely? |
| Cron / scheduled task | What runs, as whom, and how often? Are the script, config, or parent directories writable? |
| Credential / key | Which identity does it represent? Is reuse explicitly in scope? Can I test locally without lockout or side effects? |
| Old software / kernel | Does the exact build match a known issue? Is there evidence of patch status and a safe lab proof? |

If the hypothesis cannot explain how the privileged identity reaches your controlled input, keep enumerating. Once verified, read the flag using the challenge's expected path and capture only the evidence needed to show completion.

## 7. Common false positives and mistakes

- Treating a version number, group name, SUID bit, writable file, or unquoted path as proof by itself.
- Running broad automated enumeration tools without reviewing what they execute or upload.
- Ignoring parent-directory permissions, ACLs, symlinks, mount flags, or the identity that runs a job.
- Overlooking a simpler route such as a permitted sudo command, reused local account, or application backup.
- Changing permissions, credentials, services, or startup items in a way that destroys challenge state.
- Claiming host root when only a container or restricted service identity was reached.

## 8. Quick decision order

1. Identity, groups, OS/build, environment, processes.
2. Explicit privilege assignments (`sudo -l`; Windows `whoami /all`).
3. Scheduled work and service configurations.
4. SUID/SGID, capabilities, writable paths, ACLs.
5. Application files, backups, credentials, keys.
6. Container boundary and mounts.
7. Exact-version software or kernel issues.

See [the quick reference](CTF_Privilege_Escalation_Quick_Reference.md) for copyable commands.
