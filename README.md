# CTF Forensics Cheat Sheet

Twelve forensics field guides plus a privilege escalation guide for authorized CTF labs. If you have an unfamiliar artifact, start with the [forensics decision tree](12-mixed-forensics/CTF_Forensics_All_12_Parts_Decision_Tree.md).

| Part | Field guide | Command reference | Companion material |
| ---: | --- | --- | --- |
| 1 | [Images and steganography](01-image-forensics/CTF_Forensics_Part_1_Images.md) | [Quick reference](01-image-forensics/CTF_Forensics_Part_1_Images.md#9-image-triage-quick-reference) | — |
| 2 | [Linux triage commands](02-linux-triage/CTF_Forensics_Part_2_Linux_Commands.md) | [Quick reference](02-linux-triage/CTF_Forensics_Part_2_Quick_Reference.md) | — |
| 3 | [Network traffic](03-network-forensics/CTF_Forensics_Part_3_Network_Forensics.md) | [Quick reference](03-network-forensics/CTF_Forensics_Part_3_Quick_Reference.md) | [Practice capture](03-network-forensics/CTF_Forensics_Part_3_Practice.pcap) · [Solutions](03-network-forensics/CTF_Forensics_Part_3_Solutions.md) |
| 4 | [Disks and filesystems](04-disk-and-filesystems/CTF_Forensics_Part_4_Disk_Filesystem_Forensics.md) | [Quick reference](04-disk-and-filesystems/CTF_Forensics_Part_4_Quick_Reference.md) | [Companion guide](04-disk-and-filesystems/CTF_Forensics_Part_4_Disk_and_Filesystem_Forensics.md) · [Offline ZIP](04-disk-and-filesystems/CTF_Forensics_Part_4_Offline_Pack.zip) |
| 5 | [RAM and Volatility](05-memory-forensics/CTF_Forensics_Part_5_RAM_Memory_Forensics.md) | [Quick reference](05-memory-forensics/CTF_Forensics_Part_5_Quick_Reference.md) | — |
| 6 | [SQLite and browser artifacts](06-databases-and-browsers/CTF_Forensics_Part_6_Databases_Browser_Forensics.md) | [Quick reference](06-databases-and-browsers/CTF_Forensics_Part_6_Quick_Reference.md) | [Offline ZIP](06-databases-and-browsers/CTF_Forensics_Part_6_Offline_Pack.zip) |
| 7 | [Archives and nested containers](07-archives-and-containers/CTF_Forensics_Part_7_Archives_Passwords_Nested_Containers.md) | [Quick reference](07-archives-and-containers/CTF_Forensics_Part_7_Quick_Reference.md) | [Offline ZIP](07-archives-and-containers/CTF_Forensics_Part_7_Offline_Pack.zip) |
| 8 | [Audio and video](08-audio-and-video/CTF_Forensics_Part_8_Audio_Video_Forensics.md) | [Quick reference](08-audio-and-video/CTF_Forensics_Part_8_Quick_Reference.md) | [Offline ZIP](08-audio-and-video/CTF_Forensics_Part_8_Offline_Pack.zip) |
| 9 | [Logs and timelines](09-logs-and-timelines/CTF_Forensics_Part_9_Logs_Timelines_Event_Forensics.md) | [Quick reference](09-logs-and-timelines/CTF_Forensics_Part_9_Quick_Reference.md) | [Offline ZIP](09-logs-and-timelines/CTF_Forensics_Part_9_Offline_Pack.zip) |
| 10 | [Documents, email and Git](10-documents-email-and-git/Guide.md) | [Quick reference](10-documents-email-and-git/Quick_Reference.md) | [Offline ZIP](10-documents-email-and-git/CTF_Forensics_Part_10_Offline_Pack.zip) |
| 11 | [Encoding and cryptography](11-encoding-and-cryptography/CTF_Forensics_Part_11_Encoding_Cryptography_Obfuscation.md) | [Quick reference](11-encoding-and-cryptography/CTF_Forensics_Part_11_Quick_Reference.md) | [Offline ZIP](11-encoding-and-cryptography/CTF_Forensics_Part_11_Offline_Pack.zip) |
| 12 | [Mixed cases, firmware and Android](12-mixed-forensics/CTF_Forensics_Part_12_Advanced_Mixed_Forensics.md) | [Quick reference](12-mixed-forensics/CTF_Forensics_Part_12_Quick_Reference.md) | [Offline ZIP](12-mixed-forensics/CTF_Forensics_Part_12_Offline_Pack.zip) |
| 13 | [CTF privilege escalation methods](13-privilege-escalation/CTF_Privilege_Escalation_Methods.md) | [Quick reference](13-privilege-escalation/CTF_Privilege_Escalation_Quick_Reference.md) | — |

## Working through the exercises

For a first lab, download the Part 3 capture and work through section 16 of the network guide. The solutions use the capture’s original filename.

For Parts 6–12, extract the topic’s offline ZIP into a fresh directory. Start in the extracted folder containing the field guide. When an example uses a bare filename such as `case_01_layers.zip` or `case_01_morse.wav`, run it from the practice directory containing that file. Each ZIP includes the exercise evidence and solutions. Extract the entire Part 10 pack so the Git exercise has its hidden history.

Parts 1, 2, 4 and 5 provide reference material and worked commands. Supply your own evidence when an example calls for an image or memory dump. The Part 4 ZIP contains the companion guide and quick reference.
