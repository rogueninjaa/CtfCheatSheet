# CTF Forensics — Part 5: RAM & Memory Forensics (Volatility 3)

**Offline field manual | 20 November 2026 | Intended for authorized CTF challenge data**

> **Objective:** Given an unfamiliar RAM image, identify the OS, reconstruct processes and command lines, correlate network activity, find suspicious memory regions, recover files/process memory, and extract flags. All commands are designed for Linux (Ubuntu/Kali) investigators. Substitute your challenge file and observed PID/address. **Verify plugin options with `vol <plugin> -h` because Volatility 3 changes between releases.**

## Contents
1. First five minutes / universal workflow
2. What memory images contain and common formats
3. Install and invoke Volatility 3
4. Identify image OS and resolve symbol problems
5. Windows: process triage and parent–child trees
6. Windows: command history and attacker activity
7. Windows: sockets and network reconstruction
8. Windows: DLLs, handles, files, suspicious memory
9. Windows: dumping executables, files, and process memory
10. Windows: registry and user artifacts
11. Linux: processes, commands, networking, files
12. Linux: symbols and troubleshooting
13. Raw strings and independent searches
14. Worked Windows CTF investigation
15. Worked Linux CTF investigation
16. Question-to-plugin lookup
17. Common mistakes and quick troubleshooting
18. Preparation and offline preflight
19. Further references

---

## 1. First five minutes — universal workflow

Do not guess the OS from the extension. The goal is to turn an unfamiliar multi-GB dump into a handful of PIDs, file objects, sockets, and suspicious command lines.

```bash
mkdir -p case5/{notes,output,extracted}
sha256sum memory.raw | tee case5/notes/evidence.sha256
file memory.raw
ls -lh memory.raw
xxd -l 64 memory.raw
strings -a -n 10 memory.raw | grep -i -m 10 -E 'Linux version|Windows|Microsoft|Darwin'
```

**Windows branch** (works if the image and required symbols are supported):

```bash
vol -f memory.raw windows.info
vol -f memory.raw windows.pslist
vol -f memory.raw windows.pstree
vol -f memory.raw windows.psscan
vol -f memory.raw windows.cmdline
vol -f memory.raw windows.netscan
```

**Linux branch** (requires the matching kernel symbols for most Linux plugins):

```bash
vol -f memory.raw banners.Banners
vol -f memory.raw linux.pslist
vol -f memory.raw linux.pstree
vol -f memory.raw linux.psaux
vol -f memory.raw linux.bash
vol -f memory.raw linux.sockstat
```

**STOP if a plugin fails with `Unsatisfied requirement`**: determine whether the image type, symbols, Volatility version, or selected plugin is wrong. A failed plugin is not proof that an artifact is absent.

### Investigative hypothesis cycle

1. Find an outlier (odd process name, unexpected parent, external IP, unusual command).
2. Note **PID, PPID, creation time, process path, remote IP/port**.
3. Cross-check it with other artifacts (`cmdline`, `netscan`, `handles`, `dlllist`, `filescan`).
4. Recover the relevant file/object or process memory.
5. Analyze the extracted artifact (`file`, `strings`, `xxd`, `grep`, `sha256sum`).
6. Validate the CTF answer or flag, not just the suspiciousness of a process.

---

## 2. Memory images: what they actually contain

RAM is a **point-in-time** capture of in-use physical memory, sometimes with device/OS-dependent metadata. It may contain live and stale processes, fragments of commands, unencrypted text, network-related structures, files cached by the OS, credentials/tokens, and fragments of web pages. It is **not** a complete recording of everything that happened.

| Extension / form | Common interpretation | Caveat |
|---|---|---|
| `.raw`, `.mem`, `.bin`, `.img` | Often raw physical memory | Extension is not proof of format |
| `.dmp` | Often Windows crash dump or acquired memory | Minidumps may omit much of RAM; Volatility support varies |
| `.vmem` | VMware guest memory | May be paired with `.vmsn` / `.vmss` metadata |
| `.vmss`, `.vmsn` | VMware suspend/snapshot files | May require companion image or compatible layer support |
| `.lime` | Linux Memory Extractor capture | LiME adds segment headers; parser must support format |
| `.hiberfil.sys` | Windows hibernation file | Compressed/encoded structure; not always directly analyzable as raw memory |
| `.core` | Linux process/system core dump | A process core is **not** the same as full-system physical RAM |

**Key terms**
- **PID:** process identifier; **PPID:** parent process identifier.
- **Virtual memory:** a process's address space, mapped to physical memory and/or backing storage.
- **Physical memory:** underlying captured RAM pages.
- **VAD:** Windows Virtual Address Descriptor describing a process memory region.
- **PDB:** Microsoft debug symbol format; **ISF:** Volatility 3 intermediate symbol format.
- **Carving/scanning:** locating artifacts based on structures/signatures rather than ordinary OS lists.

---

## 3. Installing and invoking Volatility 3

Prepare the tool **before** an offline competition; installation and symbol downloads may require Internet access.

```bash
# One possible installation (run before the CTF, not on an isolated event machine):
python3 -m venv ~/venvs/vol3
source ~/venvs/vol3/bin/activate
python -m pip install volatility3
vol -h

# If running a source checkout instead:
python3 /path/to/volatility3/vol.py -h
```

Throughout the guide `vol` means the installed Volatility 3 entry point. Replace `vol` with `python3 /path/to/vol.py` if needed. **Volatility 2 syntax is different.**

### General command shape

```text
vol [GLOBAL_OPTIONS] -f IMAGE [PLUGIN] [PLUGIN_OPTIONS]
```

```bash
vol -h                                # list plugins and global options
vol windows.pslist -h                 # plugin-specific options
vol -f memory.raw windows.info
vol -q -f memory.raw windows.pslist   # quieter progress reporting
vol -r csv -f memory.raw windows.pslist > processes.csv
vol -r json -f memory.raw windows.netscan > network.json
mkdir -p extracted
vol -o extracted -f memory.raw windows.pslist --pid 4242 --dump
vol --offline -f memory.raw windows.info   # do not fetch symbols online
```

**Important:** `-o` is an **output directory for generated files**; `> file.txt` saves **printed text output**. They are not interchangeable. Place `-o` and `-r` before the plugin. A plugin's `--pid`, `--dump`, and other options follow the plugin.

| Global switch | Purpose |
|---|---|
| `-f IMAGE` | read the specified memory image |
| `-o OUTPUTDIR` | write extracted/dumped files here |
| `-r csv` / `-r json` | structured renderer (choose one) |
| `-q` | suppress progress feedback |
| `-s SYMDIR` | add a symbols search directory |
| `--offline` | do not download symbols over network |
| `-v`, `-vv` | show more debug information |
| `--clear-cache` | clear cache when debugging symbol issues |

### Naming differences

You may see plugins written as `windows.pslist`, `windows.pslist.PsList`, or `windows.malware.malfind`. The short alias often works, but **check the installed plugin list**. Volatility 3's current documentation lists several reorganized namespaces alongside legacy aliases. If `windows.malfind` isn't listed, look for `windows.malware.malfind`.

```bash
vol -h 2>&1 | grep -Ei 'windows\.(pslist|malfind|cmdline|netscan)|linux\.(bash|psaux|sockstat)'
```

---

## 4. Identify the OS and solve symbol issues

**Do not assume `.raw` = Windows.**

```bash
file memory.raw
vol -f memory.raw banners.Banners
vol -f memory.raw windows.info
strings -a -n 12 memory.raw | grep -i -m 8 'Linux version'
```

- **`windows.info` succeeds:** strong indication this is a compatible Windows full-memory image and symbols could be resolved.
- **Linux kernel banner found:** points toward Linux, but the `linux.*` plugins still need matching Linux symbols.
- **Both fail:** test acquisition format, corruption, image completeness, and layer support; do not force a Windows conclusion.

### Windows symbols

Volatility 3 often locates Microsoft kernel PDB information and generates ISF symbols automatically. **That process can require Internet access the first time**. For an offline CTF, warm the symbol cache in advance using an appropriate Windows test image and store available symbol packs locally. A cached symbol for one Windows build does **not** guarantee every challenge's build will work.

```bash
vol --offline -f memory.raw windows.info
vol -vv --offline -f memory.raw windows.pslist 2>vol_debug.log
```

### Linux symbols (the most common obstacle)

Linux plugins generally require an ISF symbol table matching the **exact kernel build** and architecture. A same-distro or same-major-version file is often insufficient. Start by searching for a prebuilt symbol JSON.xz for that banner; if unavailable, generate one ahead of time with `dwarf2json` using the matching **debug `vmlinux`** and, as appropriate, `System.map`:

```bash
# Conceptual example — paths are for the TARGET kernel build:
dwarf2json linux \
  --elf /path/to/uncompressed/debug/vmlinux \
  --system-map /path/to/System.map > target-kernel.json
xz -z -k target-kernel.json

# Put resulting JSON/JSON.xz under your configured symbols/linux directory;
# inspect the installed release's symbols layout requirements.
vol -s /path/to/symbols --offline -f linux.lime linux.pslist
```

**Do not use your investigator laptop's `uname -r` as the target kernel version.** `vmlinuz` (compressed boot image) is not the same as DWARF-enabled debug `vmlinux`. Check official documentation for distro debug-package instructions.

---

## 5. Windows process triage: `pslist`, `pstree`, `psscan`

```bash
vol -f memory.raw windows.pslist > pslist.txt
vol -f memory.raw windows.pstree > pstree.txt
vol -f memory.raw windows.psscan > psscan.txt
```

| Plugin | What it does | What to look for |
|---|---|---|
| `windows.pslist` | walks normal active-process linked lists | running PIDs, names, PPIDs, start/end times |
| `windows.pstree` | organizes active processes by parent | unexpected spawning chains |
| `windows.psscan` | scans pool memory for process structures | process records not in normal lists, possible exited/unlinked processes |

**Suspicious ≠ malicious.** Normal system activity varies by Windows version and software installed. A single process name isn't evidence.

### How to interpret a parent–child chain

Synthetic example:

```text
explorer.exe           PID 1400    PPID 900
  chrome.exe           PID 2100    PPID 1400
    cmd.exe            PID 4220    PPID 2100
      powershell.exe   PID 4276    PPID 4220
```

**Reasoning:** why did a browser spawn `cmd.exe`, which spawned PowerShell? Investigate PID `4276` via `windows.cmdline`, check the binary path and any network sockets with `windows.netscan`, then look for relevant artifacts. Browser-driven child processes can have benign explanations, so corroborate.

**Other anomalies**: unexpected PPID; executable launched from user Temp or Downloads; imitated system names (e.g. `svch0st.exe` with zero); duplicate system processes with implausible locations; process creation time near an incident; a process found by `psscan` but not `pslist`. A `psscan` hit may be ordinary residual data from an exited process, not necessarily hidden malware.

```bash
vol -f memory.raw windows.pslist --pid 4276
vol -f memory.raw windows.cmdline --pid 4276
vol -f memory.raw windows.dlllist --pid 4276
vol -f memory.raw windows.handles --pid 4276
```

**Some plugins may not accept a `--pid` argument in older releases:** use `vol windows.<plugin> -h` first or run all processes and search the text output.

---

## 6. Windows commands and user activity

```bash
vol -f memory.raw windows.cmdline
vol -f memory.raw windows.cmdscan
vol -f memory.raw windows.consoles
vol -f memory.raw windows.envars
```

- `cmdline`: process **launch command line**, not complete interactive shell history.
- `cmdscan` / `consoles`: may recover console command/history structures **when those structures are present and supported**; often partial or empty on modern images.
- `envars`: process environment (paths, usernames, temporary directories, program configuration; may reveal clues).

PowerShell launch flags to notice: `-EncodedCommand`, `-enc`, `-NoProfile`, `-WindowStyle Hidden`, unusual command sequences, and downloaded scripts. These are **clues, not proof of malicious activity**.

Example encoded UTF-16LE PowerShell command (decode only the Base64 argument):

```bash
printf '%s' 'SQBFAFgA' | base64 -d | iconv -f UTF-16LE -t UTF-8
# Output: IEX
```

To find a flag that may survive in memory:

```bash
strings -a -n 6 memory.raw | grep -i -m 30 -E 'flag\{|ctf\{|token|password'
strings -a -e l memory.raw | grep -i -m 30 -E 'flag\{|ctf\{|token|password'
```

`strings -e l` searches 16-bit little-endian text, common in Windows memory; `strings` alone misses many Unicode strings. String matches can be stale, duplicated, or out of context.

---

## 7. Windows network activity

```bash
vol -f memory.raw windows.netscan
vol -f memory.raw windows.netstat
```

The output can contain local/foreign IPs, ports, transport state, owning PID, owner name and creation time. `netscan` searches relevant pool structures and may find **recent/stale** network objects; `netstat` approaches the problem differently. Results depend on memory coverage, OS compatibility, and plugin implementation.

Synthetic output excerpt:

```text
Proto  LocalAddr       LocalPort  ForeignAddr      ForeignPort  State       PID  Owner
TCPv4  192.168.56.101  51322      203.0.113.77     4444         ESTABLISHED 4276 powershell.exe
TCPv4  0.0.0.0         3389       0.0.0.0          0            LISTENING   1120 svchost.exe
```

First row: PID `4276` has a socket involving external IP `203.0.113.77` and port `4444`. **This alone doesn't prove a reverse shell.** Correlate with process tree, command line, timestamps, associated executables and evidence of network payload.

```bash
vol -f memory.raw windows.pstree | grep -E '4276|4220'
vol -f memory.raw windows.cmdline | grep -i 'powershell'
vol -f memory.raw windows.netscan | grep '203.0.113.77'
```

A RAM dump is **not a PCAP**: normally it cannot reconstruct the full traffic conversation, even if socket metadata survives. If a PCAP is supplied, use your Part 3 Wireshark/TShark workflow to inspect content.

---

## 8. Windows files, DLLs, handles, injected memory

### Check file associations

```bash
vol -f memory.raw windows.handles --pid 4276
vol -f memory.raw windows.filescan
vol -f memory.raw windows.dlllist --pid 4276
vol -f memory.raw windows.vadinfo --pid 4276
```

- **Handles:** open kernel object references owned by processes (files, mutexes, registry keys, etc.).
- **Filescan:** find cached `_FILE_OBJECT` structures; yields offsets to use when attempting recovery.
- **DLLlist:** loaded modules and suspicious paths.
- **VADinfo:** inspect mapped memory regions, protections and backing files.

### Suspicious executable/injected regions

```bash
vol -f memory.raw windows.malfind
vol -f memory.raw windows.malfind --pid 4276
```

If this alias is missing in your version, inspect `vol -h` for `windows.malware.malfind`. `malfind` uses heuristics to surface process memory regions worth investigating: potentially executable, injected/unbacked, or otherwise anomalous. **False positives exist** (JIT engines, legitimate security software); and it won't find all malicious code. Correlate the addresses with `windows.vadinfo` and inspect any recovered content.

```bash
# If your plugin version supports dumping candidate regions:
vol windows.malfind -h
mkdir -p case5/extracted/malfind
vol -o case5/extracted/malfind -f memory.raw windows.malfind --pid 4276 --dump
```

**Don't assume `--dump` is supported** on every plugin/version; check help. Never execute a recovered suspicious binary on your real machine.

---

## 9. Dump executables, cached files, and process memory — not the same!

There are **three distinct recovery goals**. Mixing them up is a very common CTF mistake.

### A. Reconstruct a process executable image (`pslist --dump`)

```bash
mkdir -p extracted/process_pe
vol -o extracted/process_pe -f memory.raw windows.pslist --pid 4276 --dump
file extracted/process_pe/*
```

Reconstruction attempts to recover the executable's PE image based on process memory and metadata. It may be incomplete or different from the exact on-disk binary.

### B. Dump a process's **virtual memory** (`memmap --dump`)

```bash
mkdir -p extracted/process_memory
vol -o extracted/process_memory -f memory.raw windows.memmap --pid 4276 --dump
find extracted/process_memory -type f -print
strings -a extracted/process_memory/* | grep -i -E 'flag\{|http|password|secret'
strings -a -e l extracted/process_memory/* | grep -i -E 'flag\{|password'
```

This recovers available mapped process pages; it is **not** a clean `.exe`, nor is it guaranteed to be every historical or swapped-out page.

### C. Recover **cached file content** (`dumpfiles`)

First find likely file objects:

```bash
vol -f memory.raw windows.filescan | grep -i -E '\.(txt|pdf|zip|db|sqlite|ps1|exe)'
```

Suppose the `filescan` row for your target shows **physical offset** `0x12345678` (synthetic address):

```bash
mkdir -p extracted/files
vol -o extracted/files -f memory.raw windows.dumpfiles --physaddr 0x12345678
```

For a **virtual** `_FILE_OBJECT` address use `--virtaddr 0x...` instead. `filescan` typically reports a physical offset; don't blindly use the virtual-address switch. You can also inspect options:

```bash
vol windows.dumpfiles -h
```

Not every file is in the cache, and recovery can yield partial output or nothing. Check each resulting file with `file`, `xxd`, `strings`, `unzip -l`, `sqlite3`, etc., not by filename alone.

**Useful analogy:** `pslist --dump` → reconstructed program; `memmap --dump` → process memory; `dumpfiles` → cached file bytes.

---

## 10. Windows registry and secondary artifacts

These may answer CTF questions such as: username, computer name, program installed, startup persistence, or user activity.

```bash
vol -f memory.raw windows.registry.hivelist
vol -f memory.raw windows.registry.hivescan
vol -f memory.raw windows.registry.printkey -h
vol -f memory.raw windows.getsids
vol -f memory.raw windows.sessions
vol -f memory.raw windows.mftscan
```

Example: first list available hives, then inspect a **specific** registry key using the options supported by your installed version (`windows.registry.printkey -h`). Registry hive offsets can be supplied when supported; avoid mixing virtual/physical offsets. This guide does not provide a one-size-fits-all `printkey` command because syntax and available keys depend on Volatility version and captured hives.

Other challenge clues: `windows.envars` for user home directories, `windows.handles` for open browser/SQLite databases, `windows.filescan` for cached documents, and `windows.mftscan` for NTFS metadata remnants in RAM. If actual browser profile files are provided, Part 6 uses SQLite directly.

---

## 11. Linux RAM forensics

**Prerequisite:** Linux symbols matching the target kernel. If `linux.pslist` fails on symbol validation, solve that first (section 4/12).

```bash
vol -f linux.lime banners.Banners
vol -f linux.lime linux.pslist
vol -f linux.lime linux.pstree
vol -f linux.lime linux.psaux
vol -f linux.lime linux.bash
vol -f linux.lime linux.lsof
vol -f linux.lime linux.sockstat
vol -f linux.lime linux.kmsg
```

| Linux plugin | Investigative use |
|---|---|
| `banners.Banners` | Find a kernel version/build string; helpful before symbols |
| `linux.pslist` | Processes, PIDs/PPIDs, users and times |
| `linux.pstree` | Parent-child hierarchy |
| `linux.psaux` | Full command lines from process arguments |
| `linux.bash` | Recover some **in-memory** Bash history entries |
| `linux.lsof` | Process file descriptors and opened paths |
| `linux.sockstat` | Socket information and process associations |
| `linux.kmsg` | Kernel message buffer, if present |
| `linux.ip.Addr` | IP/interface configuration on supported versions |
| `linux.elfs` | Mapped ELF objects on supported versions |

### Linux process reasoning

Example (synthetic):

```text
PID   PPID   COMMAND
1     0      systemd
835   1      sshd
1620  835    sshd
1650  1620   bash
1722  1650   python3
```

Query command arguments:

```bash
vol -f linux.lime linux.psaux | grep -i -E 'python|curl|wget|nc|bash'
vol -f linux.lime linux.bash | grep -i -E 'curl|wget|chmod|ssh|flag|password'
vol -f linux.lime linux.lsof | grep -E '1722|\.sh|\.py|/tmp/'
vol -f linux.lime linux.sockstat | grep '1722'
```

If Bash history is absent, don't conclude the shell was idle: it may be zsh/fish, old shell structures may have been reused, or the history buffer may not have been present at capture time. `linux.psaux` shows process argv, not the entire terminal session.

**Linux network caution:** plugin output differs across versions. `linux.sockstat` provides socket statistics/associations where available; if missing, check `vol -h` for `linux.netstat` or other supported networking plugins rather than trusting an outdated cheatsheet.

---

## 12. Troubleshooting Linux memory symbols

Typical errors:

```text
Unsatisfied requirement plugins.PsList.kernel.layer_name
Unsatisfied requirement plugins.PsList.kernel.symbol_table_name
```

Possible explanations: unrecognized/corrupt memory format, wrong or missing exact-kernel symbols, invalid symbol location, unsupported kernel structure, or wrong architecture.

Checklist:

1. `vol -f linux.lime banners.Banners` → record full kernel banner.
2. Check existing symbols directory for the **exact** kernel/architecture.
3. Check the current release's format (`.json`, `.json.xz`, or symbol packs).
4. Ensure `-s /path/to/symbols` points to the correct **parent** path and expected `linux/` layout.
5. Run `vol -vv --offline -s /path/to/symbols -f linux.lime linux.pslist` and inspect error details.
6. If generation required, obtain matching **DWARF debug `vmlinux` and `System.map`** for the target kernel—not the analyst's own kernel.
7. If a plugin fails even with matching symbols, test a different relevant plugin and inspect compatibility notes; modern distro changes can break some plugins.

Keep a symbol pack **ahead of the event**; you cannot reliably fetch new exact symbols on an isolated machine.

---

## 13. Raw search and extraction when Volatility fails

You can always try non-Volatility methods, though they lose process context.

```bash
# Read format and beginning of file
file memory.raw
xxd -l 128 memory.raw

# ASCII strings with offsets (hex)
strings -a -n 6 -t x memory.raw > ascii_offsets.txt

# UTF-16LE strings with offsets
strings -a -e l -t x memory.raw > utf16le_offsets.txt

# Search for common clues
grep -iE 'flag\{|ctf\{|https?://|password|secret|token' ascii_offsets.txt | head -n 40
grep -iE 'flag\{|ctf\{|password|secret' utf16le_offsets.txt | head -n 40

# Identify adjacent bytes at a *physical file offset* returned by strings
# Example offset 0x1a2b3c (replace with yours):
xxd -s 0x1a2b3c -l 256 memory.raw

# Hash results for repeatability
sha256sum extracted/* 2>/dev/null
```

`strings -t x` gives **file offsets** into the memory image for ordinary raw/string-compatible formats. These are not equivalent to a process's virtual memory addresses or Volatility's object offsets. A transformed/compressed memory acquisition can complicate this mapping.

### Encodings

```bash
printf '%s' 'ZmxhZ3ttZW1vcnl9' | base64 -d
printf '%s' '666c61677b6d656d6f72797d' | xxd -r -p
```

Both examples decode to `flag{memory}`.

### Safety

Treat recovered files, scripts, and binaries as **untrusted evidence**. Do not execute extracted `.exe`, `.dll`, scripts, or macros on your normal Ubuntu session. Examine statically first.

---

## 14. Worked Windows CTF (fully synthetic example)

**Scenario:** A challenge asks: *Which executable launched a suspicious PowerShell process, which IP did it connect to, and what flag was held in its memory?* You receive `workstation.raw`. All PIDs/IPs below are made-up teaching data.

### Step 1 — establish OS and timeline

```bash
vol -f workstation.raw windows.info
vol -f workstation.raw windows.pstree > pstree.txt
vol -f workstation.raw windows.pslist > pslist.txt
```

Suppose the tree shows:

```text
explorer.exe (1400)
  chrome.exe (2100)
    cmd.exe (4220)
      powershell.exe (4276)
```

**Answer candidate 1:** `cmd.exe` is the direct parent; `chrome.exe` is its grandparent. Write down both so you do not confuse the question wording.

### Step 2 — recover launch command

```bash
vol -f workstation.raw windows.cmdline --pid 4276
```

Synthetic output:

```text
4276 powershell.exe -NoProfile -EncodedCommand SQBFAFgA
```

Decode the UTF-16LE payload:

```bash
printf '%s' 'SQBFAFgA' | base64 -d | iconv -f UTF-16LE -t UTF-8
# IEX
```

That is only a small clue; don't pretend it reveals a full script.

### Step 3 — network correlation

```bash
vol -f workstation.raw windows.netscan | grep '4276'
```

Synthetic entry:

```text
TCPv4 192.168.56.101:51322 203.0.113.77:4444 ESTABLISHED 4276 powershell.exe
```

**Answer candidate 2:** remote IP `203.0.113.77`. Port 4444 is not automatically evidence of a reverse shell; note why the combination is suspicious.

### Step 4 — dump process memory and search

```bash
mkdir -p extracted/4276
vol -o extracted/4276 -f workstation.raw windows.memmap --pid 4276 --dump
strings -a extracted/4276/* | grep -iE 'flag\{|ctf\{'
strings -a -e l extracted/4276/* | grep -iE 'flag\{|ctf\{'
```

Synthetic example hit: `flag{powershell_memory_clue}`. Verify the flag format against the CTF prompt and preserve the original output for your notes.

### Step 5 — decide if more evidence is needed

If no flag appears, search `filescan` for relevant files, `handles` for open artifacts, and `vadinfo`/`malfind` for interesting regions. Search the full image with ASCII and UTF-16LE strings as a fallback. Don't assume a missing grep result proves the secret never existed.

---

## 15. Worked Linux CTF (fully synthetic example)

**Scenario:** You receive `server.lime`. The flag is associated with a shell command executed by a suspicious process.

### Step 1 — discover kernel and symbols

```bash
vol -f server.lime banners.Banners
# Ensure matching symbols exist before continuing.
vol --offline -f server.lime linux.pslist
```

### Step 2 — correlate process parenthood and command line

```bash
vol -f server.lime linux.pstree > linux_tree.txt
vol -f server.lime linux.psaux > linux_args.txt
vol -f server.lime linux.bash > bash_history.txt
```

Synthetic output:

```text
PID 1650 bash
PID 1722 python3 /tmp/.cache/worker.py
```

Look at the shell history:

```bash
grep -nE 'worker|curl|chmod|flag|ssh' bash_history.txt
```

Synthetic hit:

```text
cat /home/ctf/notes/flag.txt
```

That's an evidence **path**, not necessarily the file content. You may need a disk image, a cached file object, or additional memory strings to recover the flag.

### Step 3 — inspect sockets and open files

```bash
vol -f server.lime linux.sockstat | grep 1722
vol -f server.lime linux.lsof | grep -E '1722|flag.txt|worker.py'
strings -a server.lime | grep -i 'flag{'
```

**Lesson:** in Linux memory challenges, process argv, Bash history, open file descriptors, and raw strings provide different pieces of the story. Combine them rather than treating one plugin as definitive.

---

## 16. CTF question-to-plugin lookup

| Asked for... | First Windows plugin | First Linux plugin / alternative |
|---|---|---|
| OS, build, kernel | `windows.info` | `banners.Banners` |
| All running processes | `windows.pslist` | `linux.pslist` |
| Parent/child process | `windows.pstree` | `linux.pstree` |
| Hidden/exited process remnants | `windows.psscan` | `linux.pslist` plus other scan/compare plugins if supported |
| Command used to launch program | `windows.cmdline` | `linux.psaux` |
| Shell command history | `windows.cmdscan`, `windows.consoles` | `linux.bash` |
| Remote IP/port | `windows.netscan` | `linux.sockstat` |
| Open files | `windows.handles`, `windows.filescan` | `linux.lsof` |
| Loaded libraries | `windows.dlllist` | `linux.elfs`, `linux.lsof` |
| Memory regions / injection | `windows.vadinfo`, `windows.malfind` | `linux.proc.Maps` / `linux.malfind` if installed |
| Recover process executable | `windows.pslist --pid N --dump` | plugin-dependent; look for ELF mappings |
| Recover full available process memory | `windows.memmap --pid N --dump` | plugin-dependent / memory mapping extraction |
| Recover cached file | `windows.dumpfiles --physaddr 0x...` | filesystem/FD/plugin-dependent |
| Registry / persistence | `windows.registry.hivelist`, `printkey` | distro/service artifacts outside memory where available |
| Flag/string fallback | `strings` ASCII/UTF-16LE + `grep` | `strings` + `grep` |

---

## 17. Top mistakes and fixes

1. **Using Volatility 2 `--profile=...` with Volatility 3:** remove it; Vol3 uses symbols.
2. **Assuming a file extension identifies the OS:** verify with Volatility and banners.
3. **Forgetting `--offline`:** without it, Volatility may try downloading missing Windows symbols; avoid this when offline rules matter.
4. **Using local Linux kernel symbols:** symbols must correspond to the memory image's kernel.
5. **Mixing PID with PPID:** a tree answers who spawned whom; `pslist` is a flatter list.
6. **Treating `cmdline` as interactive shell history:** use `consoles`/`cmdscan` or `linux.bash` where applicable.
7. **Treating socket results as captured network payload:** RAM holds structures, not necessarily a recoverable packet transcript.
8. **Assuming a `psscan` result is proof of hidden malware:** exited process artifacts can remain in memory.
9. **Using `--virtaddr` for a physical `filescan` offset:** read the output's offset type.
10. **Confusing `pslist --dump`, `memmap --dump`, and `dumpfiles`:** each recovers a different artifact.
11. **Dumping without `-o DIR`:** extracted files may appear in an unexpected working directory.
12. **Ignoring UTF-16LE:** use `strings -a -e l` for Windows memory.
13. **Searching a multi-GB dump repeatedly:** save one indexed strings file with offsets if time and disk permit.
14. **Assuming empty output proves absence:** symbols, acquisition gaps, paging, corruption, and plugin limits all matter.
15. **Executing recovered malware:** never execute forensic evidence directly.

---

## 18. Offline preflight

```bash
# See whether the CLI works
command -v vol || command -v vol.py
vol -h | head -n 10

# Check core plugins are available in this build
vol -h 2>&1 | grep -E 'windows\.(info|pslist|pstree|psscan|cmdline|netscan|filescan|dumpfiles|memmap)|linux\.(pslist|pstree|psaux|bash|sockstat)'

# Verify you can read a known test image WITHOUT network access
vol --offline -f known_good_windows.raw windows.info
vol --offline -f known_good_windows.raw windows.pslist

# Keep headroom: process dumps and extracted data can be large
df -h .
```

**Bring:** Volatility 3 already installed; required Python dependencies; locally available symbol cache/packs; `file`, `strings`, `grep`, `xxd`, `iconv`, `jq`; enough disk space; quick reference file; and your own permitted notes. If no known-good image is available, plugin listing verifies installation but **not** actual image processing or symbol readiness.

### Short solve order

1. **Identify** → `file`, `banners.Banners`, `windows.info`.
2. **Processes** → `pslist`, `pstree`, `psscan` (Windows).
3. **Commands** → `cmdline`, `cmdscan`, `consoles` (Windows) / `psaux`, `bash` (Linux).
4. **Networking** → `netscan` (Windows) / `sockstat` (Linux).
5. **Pivot** → handles, DLLs, files, suspicious regions.
6. **Extract** → `pslist --dump`, `memmap --dump`, `dumpfiles` as appropriate.
7. **Search/confirm** → `strings`, `grep`, hashes; verify the flag against challenge wording.

---

## 19. Authoritative references (read beforehand; URLs are reference only)

- Volatility 3 project: https://github.com/volatilityfoundation/volatility3
- Volatility CLI documentation: https://volatility3.readthedocs.io/en/stable/vol-cli.html
- Windows tutorial: https://volatility3.readthedocs.io/en/stable/getting-started-windows-tutorial.html
- Linux tutorial and exact-kernel symbols: https://volatility3.readthedocs.io/en/stable/getting-started-linux-tutorial.html
- Plugin API/reference: https://volatility3.readthedocs.io/en/stable/volatility3.plugins.html
- Release-specific plugin help: `vol -h` and `vol PLUGIN -h` (best source for your installed version)

**Next:** Part 6 — Databases & Browser Forensics: SQLite; Firefox `places.sqlite`, `cookies.sqlite`, Chrome History/Cookies/Login Data; deleted records, WAL files, timestamps and practical queries.
