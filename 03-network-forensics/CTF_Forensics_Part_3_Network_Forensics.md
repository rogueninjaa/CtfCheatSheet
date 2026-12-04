# CTF FORENSICS — PART 3: NETWORK FORENSICS (Wireshark + TShark)

**Offline study guide and field reference.** Prepared for practice on authorized CTF captures. Commands assume Ubuntu/Linux, Bash, and Wireshark/TShark 4.x. Field availability can vary by version/protocol. No AI or Internet is needed to use this guide.

**Practice companion:** `CTF_Forensics_Part_3_Practice.pcap`. Exercises in Section 16, spoilers in a separate `CTF_Forensics_Part_3_Solutions.md`.

---

## 0. The emergency 90-second PCAP workflow

```bash
P=challenge.pcap
file "$P" && capinfos "$P"                      # identify format, frames, duration
mkdir -p network_work/http_exports
tshark -r "$P" -q -z io,phs                    # protocol hierarchy
tshark -r "$P" -q -z endpoints,ip             # IP endpoints
tshark -r "$P" -q -z conv,tcp                 # TCP conversations
tshark -r "$P" -q -z conv,udp                 # UDP conversations
tshark -r "$P" -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
tshark -r "$P" -Y 'http.request' -T fields -e ip.src -e http.request.method -e http.host -e http.request.uri
tshark -r "$P" -Y 'tcp.len > 0' -T fields -e tcp.stream | sort -nu
strings -a "$P" | grep -iE 'flag|ctf\{|pass|secret|token|key'
```

**Do not stop at `strings`:** text can be split across TCP segments, compressed, encoded, or encrypted. Follow streams and export objects.

---

## 1. Conceptual model: packets → streams → application evidence

A packet capture (PCAP/PCAPNG) is a recording of network frames as seen at a particular observation point. It is *not* automatically a complete history: packets might be missing, truncated, duplicated, or encrypted.

Typical web packet layers:

```text
Ethernet: source/destination MAC (local-network delivery)
  IPv4 or IPv6: source/destination IP (network hosts)
    TCP or UDP: source/destination port (conversation endpoints)
      HTTP, DNS, FTP, TLS, etc.: application protocol and data
```

Example: `10.10.0.12:51514 → 203.0.113.10:80`

- `10.10.0.12`: client address; `51514`: ephemeral (temporary) client port.
- `203.0.113.10`: server address; `80`: commonly HTTP.
- Addresses in `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24` are reserved for documentation; the practice PCAP uses them deliberately.

### TCP vs UDP

| TCP | UDP |
|---|---|
| Connection-oriented; sequence numbers, ACKs, retransmission | Connectionless datagrams; no built-in retransmission |
| HTTP/1.x, FTP control, SSH, SMTP often TCP | DNS queries often UDP; DHCP, some media and QUIC use UDP |
| Follow TCP Stream reassembles ordered bytes | Follow UDP Stream groups datagrams; no universal ordered byte stream |

**TCP handshake:** client SYN → server SYN,ACK → client ACK. The first SYN filter:

```wireshark
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

A *stream* is the application bytes exchanged over a TCP connection. `tcp.stream` is an index assigned by Wireshark, **starting from 0** for each capture. It is not a port or packet number.

**Important limitation:** an IP is not inherently “attacker” or “victim”; infer roles from requests and responses, not from the address alone.

---

## 2. Wireshark GUI essentials

1. `File → Open` the PCAP. **Do not start a live capture** if the provided file is all you need.
2. Packet list (top): one row per packet: number, time, source, destination, protocol, length, info.
3. Packet details (middle): expand Ethernet, IP, TCP/UDP, HTTP/DNS/etc.
4. Packet bytes (bottom): raw hex bytes and ASCII.
5. Display filter bar: hides packets that do not match; **does not delete them**.

### First clicks for an unfamiliar PCAP

- `Statistics → Protocol Hierarchy`: which protocols and approximate traffic amounts?
- `Statistics → Endpoints`: which individual IPs/MACs appear?
- `Statistics → Conversations`: who talked to whom, on which ports, and how many bytes?
- `Statistics → I/O Graphs`: bursts, repeated polling, beaconing?
- `Analyze → Expert Information`: warnings (retransmissions, malformed data, etc.); warnings are clues, not proof.
- Click interesting HTTP/FTP packet → right click → `Follow → TCP Stream`.
- `File → Export Objects → HTTP` (or FTP-DATA / SMB / TFTP where available) to recover transferred files.
- `Analyze → Decode As…` to decode application traffic running on unusual ports.

### Following TCP streams

1. Click a TCP/HTTP packet.
2. Right-click → `Follow → TCP Stream` (or `Analyze → Follow → TCP Stream`).
3. Read both directions; switch display to `ASCII`, `UTF-8`, `Hex Dump`, or `Raw` depending on the content.
4. Look for requests, replies, credentials, files, encodings, commands, suspicious paths.
5. Use `Save as...` to preserve stream content. Treat exported bytes as untrusted.
6. On returning to packets, filter may become `tcp.stream eq N`.

**TCP retransmissions:** use Follow Stream / Export Objects rather than blindly concatenating per-packet `tcp.payload`, which can repeat bytes or present them out of order.

---

## 3. Display filters vs capture filters (critical)

| Filter | GUI placement / TShark | Syntax | Purpose |
|---|---|---|---|
| Display | Wireshark display bar / `tshark -Y` | Wireshark display-filter language | Show selected packets from an existing PCAP |
| Capture | Live-capture settings / `tshark -f` | BPF/libpcap syntax | Decide which packets to record *while capturing* |

Examples (do **not** confuse syntax):

```bash
tshark -r challenge.pcap -Y 'ip.addr == 10.10.0.12'   # display filter on file
sudo tshark -i eth0 -f 'tcp port 80' -w live.pcap    # capture filter on live interface
```

```wireshark
http                                             # protocol recognized as HTTP
ip.addr == 10.10.0.12                           # IPv4 appears as source OR destination
ip.src == 10.10.0.12                           # only from IP
ip.dst == 203.0.113.10                          # only to IP
ipv6.addr == 2001:db8::1                        # IPv6 address
eth.addr == aa:bb:cc:dd:ee:ff                  # MAC
ip.addr == 10.10.0.12 && tcp.port == 80          # combine AND
udp || tcp                                      # OR
!(arp || icmp)                                  # NOT
frame.len > 1000                                # large frames
frame contains "ctf{"                          # literal bytes anywhere in captured frame
tcp contains "password"                        # literal bytes in this protocol's captured bytes
```

`contains` = substring/byte sequence; `matches` = regular expression on appropriate fields. Display fields use lowercase names. Use `tshark -G fields | grep ...` to discover supported fields.

---

## 4. TShark command grammar

```bash
tshark -r FILE.pcap                             # read, brief summary of all frames
tshark -r FILE.pcap -n                          # no name resolution; faster/clearer
tshark -r FILE.pcap -Y 'dns'                     # show DNS packets
tshark -r FILE.pcap -V -Y 'http'                 # verbose dissections
tshark -r FILE.pcap -x -Y 'icmp'                 # hex + ASCII dump
tshark -r FILE.pcap -c 20                       # process up to 20 packets
tshark -r FILE.pcap -Y 'tcp' -w tcp_only.pcap   # write matching packets to new PCAP
```

### Extract selected fields (one row per packet)

```bash
tshark -r FILE.pcap -T fields \
  -e frame.number -e frame.time_relative \
  -e ip.src -e ip.dst -e _ws.col.Protocol \
  -e tcp.srcport -e tcp.dstport

# CSV export with quoting
tshark -r FILE.pcap -Y 'http.request' -T fields \
  -e frame.number -e ip.src -e http.request.method \
  -e http.host -e http.request.uri \
  -E header=y -E separator=, -E quote=d > http_requests.csv
```

`-T fields` requires one or more `-e field`; `-E` customizes separators/headers/quoting. `-n` disables name resolution; `-q` suppresses routine per-packet output for statistics.

### Search field names (version-specific)

```bash
tshark -G fields | grep -i 'dns.qry.name'
tshark -G fields | grep -iE 'http.request|ftp.request|icmp.data'
tshark -G protocols | grep -i dns
```

### Statistics

```bash
capinfos FILE.pcap                          # file format, duration, timestamps, count
tshark -r FILE.pcap -q -z io,phs            # protocol hierarchy
tshark -r FILE.pcap -q -z endpoints,ip      # IP endpoints
tshark -r FILE.pcap -q -z conv,ip          # IP conversations
tshark -r FILE.pcap -q -z conv,tcp         # TCP streams, bytes each direction
tshark -r FILE.pcap -q -z conv,udp         # UDP conversations
```

### Follow streams in terminal

```bash
# Stream indices start at zero
tshark -r FILE.pcap -q -z 'follow,tcp,ascii,0'
tshark -r FILE.pcap -q -z 'follow,tcp,hex,0'
tshark -r FILE.pcap -q -z 'follow,tcp,raw,0'
tshark -r FILE.pcap -q -z 'follow,udp,ascii,0'

# List TCP stream numbers carrying data
tshark -r FILE.pcap -Y 'tcp.len > 0' -T fields -e tcp.stream | sort -nu
```

`ascii` contains a text wrapper and length markers, **not** necessarily a raw file. For clean transferred files prefer HTTP Export Objects or GUI Follow Stream → Save As → Raw, then identify the saved output with `file` and `xxd`.

### Decode nonstandard ports

```bash
# If the server speaks plain HTTP on 8088:
tshark -r FILE.pcap -d tcp.port==8088,http -Y 'http'
```

GUI equivalent: `Analyze → Decode As...` (select appropriate TCP/UDP port).

---

## 5. Useful display filter library

### General

```wireshark
ip
ipv6
tcp
udp
icmp
arp
dns
http
tls
ftp
smtp
smb2
ip.src == 10.10.0.12
ip.dst == 203.0.113.10
ip.addr == 10.10.0.12
ip.addr == 10.10.0.12 && tcp
ip.addr == 10.10.0.12 && ip.addr == 203.0.113.10
tcp.port == 443
udp.port == 53
tcp.len > 0
tcp.stream == 0
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.reset == 1
tcp.analysis.retransmission
tcp.analysis.lost_segment
frame contains "ctf{"
```

### DNS

```wireshark
dns
dns.flags.response == 0                # query
dns.flags.response == 1                # response
dns.qry.name contains "lab.invalid"
dns.qry.type == 16                     # TXT requests
dns.flags.rcode == 3                   # NXDOMAIN
```

### HTTP

```wireshark
http.request
http.response
http.request.method == "GET"
http.request.method == "POST"
http.request.uri contains "login"
http.host contains "example"
http.response.code == 200
http.response.code >= 400
http.user_agent contains "curl"
```

### TLS / HTTPS

```wireshark
tls
tls.handshake.type == 1               # ClientHello
tls.handshake.extensions_server_name    # SNI, when present in visible handshake
```

**Caution:** modern Encrypted ClientHello (ECH) can conceal the real SNI; TLS 1.3 may also hide more handshake details after the initial messages. A TLS packet does not mean decrypted HTTP is visible.

---

## 6. HTTP analysis from scratch

HTTP requests and responses in plaintext HTTP/1.x are text; TLS-encrypted HTTPS is not.

```http
POST /api/submit HTTP/1.1
Host: portal.lab.invalid
Content-Type: application/x-www-form-urlencoded
Content-Length: 25

answer=ctf%7Bexample%7D
```

- **Request method:** GET usually fetches, POST commonly submits data.
- **URI:** requested endpoint; query parameters `?token=...` can leak secrets.
- **Host:** virtual hostname; multiple sites may share one server IP.
- **Body:** may be form data, JSON, multipart upload, or binary.
- **Response code:** 200 success, 301/302 redirect, 401 authentication required, 403 forbidden, 404 not found, 500 server error.

### Quick TShark investigation

```bash
# Requests: source, method, host, URI
tshark -r FILE.pcap -Y 'http.request' -T fields \
  -e frame.number -e ip.src -e http.request.method \
  -e http.host -e http.request.uri -e tcp.stream

# Responses: status codes and server
tshark -r FILE.pcap -Y 'http.response' -T fields \
  -e frame.number -e ip.src -e http.response.code -e tcp.stream

# Look for POST requests
tshark -r FILE.pcap -Y 'http.request.method == "POST"' -V

# Follow stream containing a suspicious request
tshark -r FILE.pcap -q -z 'follow,tcp,ascii,0'

# Save HTTP-extracted files into a directory
mkdir -p http_objects
tshark -r FILE.pcap --export-objects http,http_objects
file http_objects/*
```

### When HTTP isn't recognized

A request starts `GET /... HTTP/1.1`, but traffic is on unusual port `8088`. First find TCP conversations / follow stream, then use `-d tcp.port==8088,http` to force HTTP decoding. Some challenge services mimic HTTP loosely and may not parse as standard HTTP.

### Recover data from a stream

GUI `File → Export Objects → HTTP` usually reconstructs a file more reliably than manually dumping `tcp.payload`. If no object is available, Follow Stream and select `Raw`, pick a direction if necessary, then save and analyze with:

```bash
file recovered.bin
xxd -l 64 recovered.bin
binwalk recovered.bin
strings -a recovered.bin | head
```

An HTTP body may be gzip compressed, URL encoded, Base64 encoded, JSON escaped, or multipart encoded. Inspect headers (`Content-Encoding`, `Content-Type`) before choosing a decoder.

---

## 7. DNS analysis (and DNS exfiltration)

DNS translates domain names to resource records. Typical question `A` = IPv4; `AAAA` = IPv6; `TXT` = arbitrary text; `MX` = mail exchange; `CNAME` = alias.

```bash
# All requested names (queries only)
tshark -r FILE.pcap -Y 'dns.flags.response == 0' -T fields \
  -e frame.number -e ip.src -e dns.qry.name

# Frequency of queried names
tshark -r FILE.pcap -Y 'dns.flags.response == 0' -T fields \
  -e dns.qry.name | sort | uniq -c | sort -nr | head -30

# TXT-type questions
tshark -r FILE.pcap -Y 'dns.qry.type == 16 && dns.flags.response == 0' \
  -T fields -e dns.qry.name

# DNS answers that carry A records
tshark -r FILE.pcap -Y 'dns.flags.response == 1' -T fields \
  -e dns.qry.name -e dns.a
```

### CTF clue: data encoded in domain labels

An unusually long query such as `MNRXEZL....telemetry.lab.invalid` could be Base32, hex or another encoding. The encoded data often lives in **individual labels** before the base domain.

```bash
# Example: isolate FIRST label from each queried name (check manually)
tshark -r FILE.pcap -Y 'dns.flags.response == 0' \
  -T fields -e dns.qry.name | cut -d. -f1

# Decode a Base32 string with missing padding
python3 - <<'PY'
import base64
s = 'MFRGGZDFMY'  # replace with extracted suspicious label
print(base64.b32decode(s.upper() + '=' * ((-len(s)) % 8)))
PY
```

**Checks:** count subdomain labels, repeated lookups, high-entropy labels, NXDOMAIN bursts, unusually large TXT answers, odd query types. **Do not assume every long domain is exfiltration** (CDNs, trackers, and legitimate validation systems can use long names).

---

## 8. FTP and other cleartext credentials

FTP control commands and credentials can be plaintext on TCP 21. An FTP data transfer typically uses a **separate TCP connection**. Authentication/control stream and transferred file may have **different `tcp.stream` indices**.

```bash
tshark -r FILE.pcap -Y 'ftp'       # show FTP protocol control messages
tshark -r FILE.pcap -Y 'tcp.port == 21' -T fields \
  -e frame.number -e tcp.stream -e _ws.col.Info

# Follow control stream (replace N)
tshark -r FILE.pcap -q -z 'follow,tcp,ascii,N'

# Export FTP data objects, if supported by dissector/version
mkdir -p ftp_objects
tshark -r FILE.pcap --export-objects ftp-data,ftp_objects
```

Typical FTP transcript:

```text
220 Service ready
USER analyst
331 Password required
PASS somepassword
230 User logged in
PASV
227 Entering Passive Mode (192,0,2,40,195,80)
RETR report.txt
150 Opening data connection
226 Transfer complete
```

Passive FTP response `227` gives data port `p1*256 + p2`. Above: `195*256 + 80 = 50000`. Locate data connection to server TCP port 50000, then Follow Stream.

Other cleartext protocols: Telnet (commands), POP3/IMAP (email access), SMTP (mail), HTTP Basic Auth (Base64, **not encryption**). Search plaintext with `frame contains "PASS"`, or inspect specific streams.

---

## 9. ICMP, ping and unusual payloads

ICMP is commonly diagnostic (echo requests/replies), but payloads can contain hidden text.

```wireshark
icmp
icmp.type == 8              # echo request (IPv4)
icmp.type == 0              # echo reply (IPv4)
frame contains "ctf{"      # captured bytes anywhere in frame
```

```bash
tshark -r FILE.pcap -Y 'icmp' -x
strings -a FILE.pcap | grep -i 'ctf{'
```

Watch for unusual payload sizes, multiple echo requests with differing data, or sequence numbers that encode letters. The mere presence of ping traffic isn't suspicious.

---

## 10. TLS / HTTPS: what is and isn't visible

You can often see: client/server IPs, connection timing, volumes, certificate details (depending on protocol), sometimes plaintext SNI in ClientHello, DNS queries, and traffic patterns.

You usually **cannot** see: HTTPS request paths, form bodies, authentication tokens, downloaded content **without usable decryption secrets**.

```bash
tshark -r FILE.pcap -Y 'tls.handshake.type == 1' -V
```

If the challenge **provides an NSS SSL key log file**, Wireshark can use it to decrypt supported TLS sessions:

- GUI: `Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename` → select supplied key log.
- CLI example: `tshark -r FILE.pcap -o 'tls.keylog_file:keys.log' -Y 'http'` (depending on TLS/HTTP version and dissection).

A server's private key alone will not decrypt modern forward-secret TLS sessions. If decryption fails, that does not mean the traffic lacks useful metadata.

---

## 11. SMB, file shares, mail, and extra protocols

| Protocol | CTF clues | First steps |
|---|---|---|
| SMB/SMB2 | Filename, share, read/write operations | `smb2`, Statistics → Conversations, Export Objects → SMB |
| TFTP | Transfered file, RRQ/WRQ | `tftp`, Export Objects → TFTP |
| SMTP | Mail commands, sender/recipient, attachment | `smtp`, Follow TCP Stream; decode MIME payload |
| POP3/IMAP | Login, mail retrieval | `pop` / `imap`, Follow TCP Stream (if plaintext) |
| DHCP | Hostnames, leased IP addresses | `dhcp` or `bootp` (depends on version) |
| ARP | Mapping MAC ↔ IPv4, anomalous replies | `arp` |
| SSH | Connections and metadata, not encrypted session contents | `ssh` |
| QUIC | UDP-based encrypted web traffic | `quic`, TLS key log if provided |

Email attachments may be MIME Base64 rather than directly readable; save and decode only once you've located the body. Exported files may be untrusted executables or macros; never run unknown extracted programs on your primary system.

---

## 12. Time and correlation

```bash
# Frame number, absolute timestamp, source, destination, protocol
tshark -r FILE.pcap -T fields \
  -e frame.number -e frame.time -e ip.src -e ip.dst -e _ws.col.Protocol

# Relative time since first packet
tshark -r FILE.pcap -T fields \
  -e frame.time_relative -e ip.src -e ip.dst
```

Correlate a DNS query for a hostname → TCP connection to returned IP → HTTP request → suspicious POST/upload → server response. This is often the whole challenge storyline.

Beware of timezone offsets and missing packets. Timestamp order is capture order, not always causal order across different hosts.

---

## 13. Encodings found in packet payloads

```bash
# Base64
printf '%s' 'Y3Rme2V4YW1wbGV9' | base64 -d; echo

# Hex
printf '%s' '6374667b6578616d706c657d' | xxd -r -p; echo

# URL encoding
python3 - <<'PY'
from urllib.parse import unquote_plus
print(unquote_plus('answer=ctf%7Bexample%7D'))
PY

# ROT13
printf 'pgs{rknzcyr}' | tr 'A-Za-z' 'N-ZA-Mn-za-m'; echo
```

Base64 text is only *encoding*, not encryption. `Authorization: Basic ...` encodes `username:password` using Base64. If a packet body looks like compressed or binary data, avoid `strings`-only conclusions.

---

## 14. CTF investigations by objective

### A. "Find the leaked password"

1. Protocol Hierarchy → identify FTP/Telnet/HTTP/POP/SMTP.
2. Search `frame contains "PASS"` or `frame contains "password"`.
3. Follow relevant TCP stream; examine both directions.
4. Check HTTP Basic Authorization if present (Base64 decode).
5. Verify which account and action the credential belongs to.

### B. "What file was stolen?"

1. Conversations → prioritize unusually large upload/download traffic.
2. HTTP: requests, POST/PUT, URI, body and `Export Objects`.
3. FTP: `RETR` (server → client), `STOR` (client → server), separate data connection.
4. SMB/TFTP: requests and exported objects.
5. Hash recovered file with `sha256sum`; identify with `file`.

### C. "Who communicated with the suspicious server?"

1. Find suspicious IP/domain via DNS and connection frequencies.
2. Filter `ip.addr == suspicious_ip`.
3. Inspect corresponding `tcp.stream`/`udp.stream` indexes.
4. Build direction and timestamp narrative (don't label attacker by IP alone).

### D. "Find the flag in DNS"

1. `dns.flags.response == 0`, extract `dns.qry.name`.
2. Look at first labels and unusual query types, repeated patterns.
3. Try Base32/hex/Base64url, then order chunks using timestamps or labels.
4. Confirm decoded result instead of assuming a guess.

### E. "Something is hidden in ping traffic"

1. Filter `icmp`.
2. Inspect payload as bytes / ASCII; compare request vs reply.
3. Pay attention to identifiers, sequence numbers, unusual sizes.

---

## 15. Mistakes and debugging

1. **Using `-f 'http'` on a saved capture.** `-f` is a capture filter (BPF), `-Y 'http'` is a display filter.
2. **Assuming port 443 means HTTP can be read.** It's normally encrypted HTTPS; key log required for application content.
3. **Looking only at `http` and missing nonstandard ports.** Follow TCP streams and `Decode As` / `-d tcp.port==8088,http`.
4. **Treating `tcp.stream == 1` as "packet 1".** Stream indices identify connections, not frames.
5. **Concatenating all `tcp.payload` blindly.** TCP retransmission, reordering, bidirectional data corrupt the result.
6. **Only inspecting FTP port 21.** File content moves on the FTP *data* connection.
7. **Assuming `strings challenge.pcap` is sufficient.** UDP/TCP encodings, compression, fragmentation, and encryption evade that.
8. **Assuming every DNS string is Base64.** Domain labels are case-insensitive and limited in allowed characters; Base32 and hex are common.
9. **Forgetting URL decoding.** `%7B` and `%7D` are `{` and `}`.
10. **Exporting an object then executing it.** Never run a recovered binary or macro without isolation.
11. **Overlooking truncation.** `capinfos`, frame length/captured length and packet drops reveal missing data.
12. **Guessing that endpoints indicate malicious roles.** Roles require evidence from behavior.
13. **Assuming all traffic is in IPv4.** Inspect IPv6, ARP, and layer-2 protocols too.
14. **Running massive verbose output.** Use `-Y`, `-T fields`, `-q -z` to narrow the problem.

---

## 16. PRACTICE LAB: `CTF_Forensics_Part_3_Practice.pcap`

This lab is a deliberately artificial capture containing four separate beginner-level CTF clues: HTTP, DNS, FTP and ICMP. It is safe, synthetic, and does not require Internet access. Do **not** open the answer key until you've tried it yourself.

### Mission 0 — Get oriented

```bash
file CTF_Forensics_Part_3_Practice.pcap
capinfos CTF_Forensics_Part_3_Practice.pcap
tshark -r CTF_Forensics_Part_3_Practice.pcap -q -z io,phs
tshark -r CTF_Forensics_Part_3_Practice.pcap -q -z conv,tcp
```

Questions: How many protocols can you identify? Which host is acting as a DNS server? How many TCP conversations carry data?

### Mission 1 — HTTP

Find a submitted form in an HTTP POST. Follow the stream and URL-decode the value. What `ctf{...}` string was submitted?

```bash
tshark -r CTF_Forensics_Part_3_Practice.pcap -Y 'http.request' \
  -T fields -e http.request.method -e http.request.uri -e tcp.stream
```

### Mission 2 — DNS

Find a suspicious DNS query containing a long first label. Decode it. What hidden string is being transmitted?

```bash
tshark -r CTF_Forensics_Part_3_Practice.pcap -Y 'dns.flags.response == 0' \
  -T fields -e dns.qry.name
```

### Mission 3 — FTP

Find the plaintext FTP login. Follow the *separate FTP data connection* and recover the contents of `report.txt`. What's the flag in the transferred file?

```bash
tshark -r CTF_Forensics_Part_3_Practice.pcap -Y 'ftp' \
  -T fields -e tcp.stream -e _ws.col.Info
tshark -r CTF_Forensics_Part_3_Practice.pcap -q -z conv,tcp
```

### Mission 4 — ICMP

Someone hid text in an echo request's payload. Recover the flag.

```bash
tshark -r CTF_Forensics_Part_3_Practice.pcap -Y 'icmp' -x
```

When finished, compare your method with `CTF_Forensics_Part_3_Solutions.md`.

---

## 17. Before the competition: offline tool check

```bash
for t in wireshark tshark capinfos editcap mergecap tcpdump \
  strings xxd base64 python3 binwalk file; do
  command -v "$t" >/dev/null && echo "[OK] $t" || echo "[MISSING] $t"
done

# Ubuntu/Debian; installing packages requires Internet or configured offline package source
# sudo apt install wireshark tshark
```

Helpful offline manuals if installed: `man tshark`, `tshark --help`, `tshark -G fields`, `man tcpdump`.

### Official documentation consulted (for reference only; guide remains usable offline)

- TShark man page: https://www.wireshark.org/docs/man-pages/tshark.html
- Display filter guide: https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html
- Following streams: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html
- Exporting objects: https://www.wireshark.org/docs/wsug_html_chunked/ChUseFileMenuSection.html
- Reassembly: https://www.wireshark.org/docs/wsug_html_chunked/ChAdvReassemblySection.html

**Next part:** Part 4 — Disk images, partitions, file systems, deletion recovery, and carving (RAW/E01, `fdisk`, `mmls`, `fls`, `icat`, `tsk_recover`, ext4/NTFS).
