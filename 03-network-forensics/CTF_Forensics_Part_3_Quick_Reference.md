# CTF NETWORK FORENSICS — POCKET CHEATSHEET

Assume `P=challenge.pcap`. Wireshark display filters belong in GUI filter bar; TShark uses `-Y` for the same syntax.

## START HERE
```bash
P=challenge.pcap
file "$P"; capinfos "$P"
tshark -r "$P" -q -z io,phs
tshark -r "$P" -q -z endpoints,ip
tshark -r "$P" -q -z conv,tcp
tshark -r "$P" -q -z conv,udp
strings -a "$P" | grep -iE 'ctf\{|flag|password|secret'
```

## ESSENTIAL TSHARK SYNTAX
```bash
tshark -r "$P"                           # show packets
tshark -r "$P" -Y 'http'                 # display filter
tshark -r "$P" -Y 'dns' -V              # verbose
tshark -r "$P" -Y 'icmp' -x              # hex + ASCII
tshark -r "$P" -Y 'tcp' -w tcp_only.pcap # filtered PCAP
tshark -r "$P" -q -z 'follow,tcp,ascii,0' # follow stream #0
tshark -r "$P" -q -z 'follow,tcp,hex,0'
tshark -r "$P" -Y 'tcp.len > 0' -T fields -e tcp.stream | sort -nu
```

## DISPLAY FILTERS
```wireshark
ip.addr == 10.10.0.12
ip.src == 10.10.0.12
ip.dst == 203.0.113.10
tcp.port == 80
udp.port == 53
tcp.stream == 0
tcp.len > 0
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.analysis.retransmission
http.request
http.request.method == "POST"
http.request.uri contains "login"
http.response.code >= 400
dns.flags.response == 0
dns.qry.type == 16
dns.flags.rcode == 3
icmp.type == 8
tls.handshake.type == 1
frame contains "ctf{"
```

## EXTRACT FIELDS
```bash
tshark -r "$P" -Y 'http.request' -T fields \
 -e ip.src -e http.request.method -e http.host -e http.request.uri -e tcp.stream

tshark -r "$P" -Y 'dns.flags.response == 0' -T fields \
 -e frame.number -e ip.src -e dns.qry.name

tshark -r "$P" -Y 'http.response' -T fields \
 -e http.response.code -e tcp.stream
```

## FILES, FTP, AND NONSTANDARD PORTS
```bash
mkdir -p objects
tshark -r "$P" --export-objects http,objects
# FTP control may be on port 21; FILE data moves on separate TCP connection
tshark -r "$P" -Y 'ftp'
tshark -r "$P" -d tcp.port==8088,http -Y 'http'
```

Wireshark GUI: `Statistics → Protocol Hierarchy / Endpoints / Conversations`; packet right-click → `Follow → TCP Stream`; `File → Export Objects → HTTP`.

## DECODE
```bash
printf 'Y3Rme2V4YW1wbGV9' | base64 -d; echo
printf '6374667b6578616d706c657d' | xxd -r -p; echo
python3 -c 'from urllib.parse import unquote_plus;print(unquote_plus("ctf%7Bexample%7D"))'
# Base32 with missing padding:
python3 -c 'import base64;s="MFRGGZDFMY";print(base64.b32decode(s.upper()+"="*((-len(s))%8)))'
```

## MISTAKES
- `-Y` display filter != `-f` capture filter.
- `tcp.stream` is a **connection index** starting at zero, not a packet number.
- Prefer Follow Stream/Export Objects over concatenating `tcp.payload` (retransmits).
- FTP control port 21 != data transfer port.
- HTTPS bodies require TLS secrets (when possible); port 443 alone is not readable HTTP.
- `http` misses nonstandard-port traffic unless recognized or Decode As is set.
- Don't execute unknown exported objects.

Next: Part 4 — Disk & Filesystem Forensics.
