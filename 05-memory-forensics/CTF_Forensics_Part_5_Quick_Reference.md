# CTF Forensics — Part 5: RAM / Memory QUICK REFERENCE

**Offline Volatility 3 syntax.** Replace filenames, PIDs, and offsets. `vol` = Volatility 3 CLI (`python3 vol.py` also works). Check plugin-specific options: `vol PLUGIN -h`.

## Initial triage

```bash
sha256sum memory.raw
file memory.raw
vol -f memory.raw banners.Banners
vol --offline -f memory.raw windows.info
vol -h 2>&1 | grep -Ei 'windows\.pslist|linux\.pslist'
```

## Windows: six most important commands

```bash
vol -f memory.raw windows.pslist         # running processes
vol -f memory.raw windows.pstree         # parent/child tree
vol -f memory.raw windows.psscan         # scan for process remnants
vol -f memory.raw windows.cmdline        # process launch args
vol -f memory.raw windows.netscan        # sockets and PID
vol -f memory.raw windows.malfind        # suspicious memory regions
```

## Windows: deeper pivots

```bash
vol -f memory.raw windows.cmdscan        # console-history remnants
vol -f memory.raw windows.consoles       # console contents (if present)
vol -f memory.raw windows.envars
vol -f memory.raw windows.handles --pid 1234
vol -f memory.raw windows.dlllist --pid 1234
vol -f memory.raw windows.vadinfo --pid 1234
vol -f memory.raw windows.filescan
vol -f memory.raw windows.registry.hivelist
vol -f memory.raw windows.registry.printkey -h
```

## Windows: recover three different artifacts

```bash
mkdir -p extracted/{exe,mem,files}

# Reconstructed executable PE from a process
vol -o extracted/exe -f memory.raw windows.pslist --pid 1234 --dump

# Available process virtual-memory pages (NOT the clean .exe)
vol -o extracted/mem -f memory.raw windows.memmap --pid 1234 --dump

# Cached file bytes: address from filescan's physical OFFSET (P)
vol -f memory.raw windows.filescan | grep -i 'secret.txt'
vol -o extracted/files -f memory.raw windows.dumpfiles --physaddr 0x12345678

# For a virtual FILE_OBJECT address use --virtaddr instead.
```

## Linux: kernel symbols required

```bash
vol -f linux.lime banners.Banners
vol --offline -s /path/to/symbols -f linux.lime linux.pslist
vol -f linux.lime linux.pstree
vol -f linux.lime linux.psaux            # process argv
vol -f linux.lime linux.bash             # in-memory bash history
vol -f linux.lime linux.lsof             # open file descriptors
vol -f linux.lime linux.sockstat         # sockets
vol -f linux.lime linux.kmsg             # kernel log buffer
vol -f linux.lime linux.ip.Addr          # network interfaces
```

**Linux symbols:** match target kernel banner exactly; compressed `vmlinuz` ≠ debug `vmlinux`. For missing symbols, use official Volatility docs plus `dwarf2json` with matching kernel debug symbols (ideally before the CTF).

## Raw string search (works even without Volatility)

```bash
strings -a -n 6 memory.raw | grep -iE 'flag\{|ctf\{|password|secret'
strings -a -e l memory.raw | grep -iE 'flag\{|ctf\{|password'
strings -a -t x memory.raw > ascii_offsets.txt
strings -a -e l -t x memory.raw > utf16_offsets.txt
xxd -s 0x1a2b3c -l 256 memory.raw  # hex is FILE offset
```

## Decode Windows encoded PowerShell (UTF-16LE)

```bash
printf '%s' 'SQBFAFgA' | base64 -d | iconv -f UTF-16LE -t UTF-8
# IEX
```

## Output / errors

```bash
vol -r csv -f memory.raw windows.pslist > processes.csv
vol -q -f memory.raw windows.cmdline > cmdline.txt
vol -vv --offline -f memory.raw windows.info 2>debug.log
vol windows.dumpfiles -h
```

## CTF quick logic

- **Who started X?** `pstree` → verify `PID` and `PPID`.
- **What command ran?** Windows `cmdline`/`consoles`; Linux `psaux`/`bash`.
- **Which IP/port?** Windows `netscan`; Linux `sockstat`.
- **Is code injected?** Windows `malfind`, then `vadinfo`; results may be benign.
- **Recover an exe?** `windows.pslist --pid N --dump`.
- **Recover process RAM?** `windows.memmap --pid N --dump`.
- **Recover cached file?** `windows.filescan` → `windows.dumpfiles --physaddr`.
- **Missing symbols?** Windows PDB cache or Linux exact kernel ISF; `--offline` prevents downloads.
- **Empty output?** Not necessarily no evidence: plugin/symbol/acquisition limits.

**Safety:** don't run extracted binaries/scripts on your computer. Treat everything as untrusted.

**Next:** Part 6 — Databases & Browser Forensics.
