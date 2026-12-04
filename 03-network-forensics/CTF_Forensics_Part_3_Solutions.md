# Part 3 Network Forensics Practice — SOLUTIONS (SPOILERS)

Open this file **after** attempting the challenges in `CTF_Forensics_Part_3_Practice.pcap`.

The capture is entirely synthetic. It contains **32 Ethernet/IPv4 packets** covering UDP/DNS, TCP/HTTP, TCP/FTP and ICMP.

## Mission 0 — Orient yourself

- Main client: `10.10.0.12`.
- Resolver: `10.10.0.53` (UDP 53).
- HTTP server: `203.0.113.10` (TCP 80).
- FTP server: `192.0.2.40` (control TCP 21, passive data TCP 50000).
- ICMP destination: `198.51.100.20`.
- TCP streams carrying data: 3 (`tcp.stream` indices 0, 1 and 2 on normal Wireshark dissection).

```bash
P=CTF_Forensics_Part_3_Practice.pcap
capinfos "$P"
tshark -r "$P" -q -z io,phs
tshark -r "$P" -q -z conv,tcp
```

## Mission 1 — HTTP POST

**Flag: `ctf{http_form_body}`**

```bash
tshark -r "$P" -Y 'http.request' -T fields \
 -e http.request.method -e http.request.uri -e tcp.stream

tshark -r "$P" -q -z 'follow,tcp,ascii,0'
```

Find `POST /api/submit` and the form body:

```text
answer=ctf%7Bhttp_form_body%7D
```

`%7B` and `%7D` are URL-encoded `{` and `}`:

```bash
python3 - <<'PY'
from urllib.parse import unquote_plus
print(unquote_plus('answer=ctf%7Bhttp_form_body%7D'))
PY
```

## Mission 2 — DNS label

**Flag: `ctf{dns_query_exfil}`**

```bash
tshark -r "$P" -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
```

Look for a long label at the start of the `.telemetry.lab.invalid` query:

```text
mn2gm63enzzv64lvmvzhsx3fpbtgs3d5
```

It is unpadded Base32:

```bash
python3 - <<'PY'
import base64
label = 'mn2gm63enzzv64lvmvzhsx3fpbtgs3d5'
print(base64.b32decode(label.upper()+'='*((-len(label))%8)).decode())
PY
```

The resolver returns NXDOMAIN; the query itself contains the evidence.

## Mission 3 — FTP

**Flag: `ctf{ftp_data_recovered}`**

FTP login (control stream, normally `tcp.stream == 1`):

```bash
tshark -r "$P" -q -z 'follow,tcp,ascii,1'
```

You should see:

```text
USER guest
PASS training123
PASV
227 Entering Passive Mode (192,0,2,40,195,80)
RETR report.txt
```

`195*256+80 = 50000`. The file moves over **separate TCP port 50000** (normally stream index 2):

```bash
tshark -r "$P" -Y 'tcp.port == 50000' -T fields -e tcp.stream
tshark -r "$P" -q -z 'follow,tcp,ascii,2'
```

Recovered file contents:

```text
Filename: report.txt
Evidence: ctf{ftp_data_recovered}
```

## Mission 4 — ICMP

**Flag: `ctf{icmp_echo_payload}`**

```bash
tshark -r "$P" -Y 'icmp' -x
```

Look at the ASCII right-hand column of echo request/reply packet bytes. Both contain the flag as payload bytes.

## What this teaches

1. HTTP form values are frequently URL encoded.
2. DNS **queries** (not just answers) may carry exfiltrated data.
3. FTP authentication and FTP data do not necessarily share the same TCP stream.
4. ICMP echo payloads can contain arbitrary bytes.
5. TCP stream indices begin at zero, are capture-specific, and distinguish concurrent conversations.

**Suggested next topic:** Part 4 — Disk & Filesystem Forensics.
