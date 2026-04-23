# 🔍 Digital Forensics

> **Goal:** Recover hidden data from files, network captures, disk/memory images, or deleted artifacts.

---

## Table of Contents
1. [File Analysis & Magic Bytes](#1-file-analysis--magic-bytes)
2. [Metadata Extraction](#2-metadata-extraction)
3. [PCAP / Network Analysis](#3-pcap--network-analysis)
4. [File Carving](#4-file-carving)
5. [Disk Image Analysis](#5-disk-image-analysis)
6. [Memory Forensics](#6-memory-forensics)
7. [Archive & Compressed Files](#7-archive--compressed-files)
8. [Document Forensics](#8-document-forensics)

---

## 1. File Analysis & Magic Bytes

### First Steps for Any Unknown File
```bash
# 1. Check real file type (ignore extension)
file suspicious_file

# 2. Check magic bytes (hex header)
xxd suspicious_file | head -20
hexdump -C suspicious_file | head -20

# 3. Check for embedded files
binwalk suspicious_file

# 4. Extract embedded files
binwalk -e suspicious_file
binwalk --dd='.*' suspicious_file   # extract everything

# 5. Strings
strings suspicious_file
strings -n 8 suspicious_file       # min length 8
strings suspicious_file | grep -i flag
strings suspicious_file | grep -i "CTF\|key\|secret\|pass"
```

### Common Magic Bytes

| File Type | Magic Bytes (hex) | ASCII |
|-----------|-------------------|-------|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `‰PNG....` |
| JPEG | `FF D8 FF` | `ÿØÿ` |
| GIF | `47 49 46 38` | `GIF8` |
| PDF | `25 50 44 46` | `%PDF` |
| ZIP | `50 4B 03 04` | `PK..` |
| 7z | `37 7A BC AF 27 1C` | `7z¼¯'.` |
| ELF | `7F 45 4C 46` | `.ELF` |
| PE (exe) | `4D 5A` | `MZ` |
| RAR | `52 61 72 21` | `Rar!` |
| gzip | `1F 8B` | `..` |
| BMP | `42 4D` | `BM` |
| MP3 | `FF FB` or `49 44 33` | `ID3` |

### Fix Corrupted File Headers
```bash
# If a PNG has wrong magic bytes:
printf '\x89\x50\x4e\x47\x0d\x0a\x1a\x0a' | dd of=broken.png bs=1 conv=notrunc

# Use hexedit or ghex to manually fix bytes
hexedit broken_file
```

---

## 2. Metadata Extraction

```bash
# Image metadata (EXIF)
exiftool image.jpg
exiftool -a -u -g1 image.jpg    # all fields

# Key fields to look for:
# GPS coordinates, comments, author, software, creation date, thumbnail

# Remove metadata (for comparison)
exiftool -all= image.jpg

# Strings in images
strings image.jpg | grep -i flag

# Photo GPS to location
# Take GPS from exiftool → paste into Google Maps
```

### Interesting Metadata Fields
- `Comment` — often hides flags directly
- `Description`
- `Artist` / `Author`
- `Software` — reveals editing tools used
- `GPS` — coordinates to look up
- `Thumbnail` — separate embedded image, may differ from main

---

## 3. PCAP / Network Analysis

### Wireshark — First Steps
```bash
# Open pcap
wireshark capture.pcap

# CLI alternative
tshark -r capture.pcap

# List protocols
tshark -r capture.pcap -q -z io,phs

# Follow TCP stream: right-click packet → Follow → TCP Stream
# Look for: credentials, flags, base64 data, file transfers
```

### tshark — Useful Filters & Extractions
```bash
# HTTP requests
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri

# Show all HTTP traffic content
tshark -r capture.pcap -Y "http" -T fields -e http.file_data

# DNS queries (often used for exfiltration)
tshark -r capture.pcap -Y "dns" -T fields -e dns.qry.name

# Extract credentials from HTTP Basic Auth
tshark -r capture.pcap -Y "http.authorization" -T fields -e http.authorization

# FTP credentials
tshark -r capture.pcap -Y "ftp" -T fields -e ftp.request.command -e ftp.request.arg

# Extract all HTTP objects (files)
tshark -r capture.pcap --export-objects http,./output_dir/

# Extract files from SMB
tshark -r capture.pcap --export-objects smb,./output_dir/
```

### Wireshark Display Filters Cheatsheet
```
http                          # all HTTP
http.request.method == "POST" # POST requests
tcp.port == 4444              # specific port
ip.addr == 192.168.1.1        # specific IP
dns                           # DNS only
ssl || tls                    # encrypted traffic
frame contains "flag"         # search all frames for string
tcp.stream eq 5               # follow stream 5
ftp-data                      # FTP data transfers
smtp                          # email
```

### Automated PCAP Analysis
```bash
# NetworkMiner (GUI) — extracts files, credentials, sessions
# https://www.netresec.com/?page=NetworkMiner

# Zeek (formerly Bro) — protocol analysis
zeek -r capture.pcap

# Suricata — alerts on suspicious patterns
suricata -r capture.pcap -l ./output
```

### DNS Exfiltration
```bash
# Data encoded in DNS queries: flag.ctf.attacker.com
tshark -r capture.pcap -Y "dns" -T fields -e dns.qry.name | sort -u
# Look for subdomains containing hex/base64 data
# Reconstruct: join subdomains in order, decode hex/base64
```

### 🔗 References
- https://www.wireshark.org/docs/wsug_html_chunked/
- https://github.com/lgandx/PCredz (credential extraction)
- https://unit42.paloaltonetworks.com/using-wireshark-display-filter-expressions/

---

## 4. File Carving

```bash
# binwalk — find and extract embedded files
binwalk -e file.bin
binwalk --dd='png:png' file.bin    # extract only PNGs

# foremost — carve by file signatures
foremost -i disk.img -o output/
foremost -t png,jpg,pdf -i file.bin -o output/

# scalpel — similar to foremost, config-driven
scalpel disk.img -o output/

# photorec — GUI carver, very effective
photorec disk.img

# bulk_extractor — finds emails, URLs, base64, etc.
bulk_extractor -o output/ file.img
```

### Manual Carving
```bash
# Find offset of embedded file
binwalk file.bin   # note offset

# Extract using dd
dd if=file.bin of=extracted.png bs=1 skip=OFFSET count=SIZE

# Or use Python
python3 -c "
data = open('file.bin','rb').read()
start = data.index(b'\x89PNG\r\n\x1a\n')
end = data.index(b'IEND') + 8
open('out.png','wb').write(data[start:end])
"
```

---

## 5. Disk Image Analysis

```bash
# Mount image
sudo mount -o loop disk.img /mnt/disk
# or
sudo losetup /dev/loop0 disk.img
sudo mount /dev/loop0 /mnt/disk

# List partitions
fdisk -l disk.img
mmls disk.img           # autopsy tools

# Mount specific partition (offset in sectors × 512)
sudo mount -o loop,offset=$((START_SECTOR * 512)) disk.img /mnt/disk

# Autopsy (GUI) — full forensic suite
autopsy

# Sleuth Kit CLI
fls -r disk.img         # list all files (including deleted)
icat disk.img INODE     # extract file by inode

# Find deleted files
fls -rd disk.img | grep -i "flag\|ctf"
```

### Filesystem Analysis
```bash
# Check filesystem type
file disk.img
fsstat disk.img

# NTFS specific
ntfsls disk.img
ntfscat disk.img /path/to/file

# Look for hidden streams (NTFS ADS)
# In Windows: dir /r
# Linux:
python3 -c "import subprocess; subprocess.run(['ntfs-3g', 'disk.img', '/mnt'])"
getfattr -n system.ntfs_attrib /mnt/file.txt
```

---

## 6. Memory Forensics

### Volatility 2 (most CTFs still use v2)
```bash
# Identify profile
volatility -f memory.dmp imageinfo
volatility -f memory.dmp kdbgscan

# Process list
volatility -f memory.dmp --profile=Win7SP1x64 pslist
volatility -f memory.dmp --profile=Win7SP1x64 pstree

# Network connections
volatility -f memory.dmp --profile=Win7SP1x64 netscan

# Command history
volatility -f memory.dmp --profile=Win7SP1x64 cmdscan
volatility -f memory.dmp --profile=Win7SP1x64 consoles

# Dump process memory
volatility -f memory.dmp --profile=Win7SP1x64 memdump -p PID -D ./output/

# Extract files
volatility -f memory.dmp --profile=Win7SP1x64 filescan | grep -i flag
volatility -f memory.dmp --profile=Win7SP1x64 dumpfiles -Q 0xADDRESS -D ./output/

# Registry hives
volatility -f memory.dmp --profile=Win7SP1x64 hivelist
volatility -f memory.dmp --profile=Win7SP1x64 printkey -K "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"

# Password hashes
volatility -f memory.dmp --profile=Win7SP1x64 hashdump

# Clipboard
volatility -f memory.dmp --profile=Win7SP1x64 clipboard

# Screenshot
volatility -f memory.dmp --profile=Win7SP1x64 screenshot -D ./output/
```

### Volatility 3 (newer)
```bash
python3 vol.py -f memory.dmp windows.info
python3 vol.py -f memory.dmp windows.pslist
python3 vol.py -f memory.dmp windows.cmdline
python3 vol.py -f memory.dmp windows.netscan
python3 vol.py -f memory.dmp windows.dumpfiles --pid PID
```

### Strings Search in Memory
```bash
strings memory.dmp | grep -i "flag{"
strings memory.dmp | grep -i "CTF{"
strings -el memory.dmp | grep -i flag    # Unicode strings
```

### 🔗 References
- https://github.com/volatilityfoundation/volatility/wiki/Command-Reference
- https://book.hacktricks.xyz/forensics/basic-forensic-methodology/memory-dump-analysis/volatility-examples

---

## 7. Archive & Compressed Files

```bash
# ZIP
unzip file.zip
unzip -l file.zip            # list contents
unzip -P password file.zip   # with password

# Crack ZIP password
zip2john file.zip > zip.hash
john --wordlist=rockyou.txt zip.hash
hashcat -m 17200 zip.hash rockyou.txt   # PKZIP

# 7z
7z x file.7z
7z x -pPASSWORD file.7z
7z l file.7z    # list

# RAR
unrar x file.rar
rar2john file.rar > rar.hash
john --wordlist=rockyou.txt rar.hash

# tar
tar xf file.tar
tar xzf file.tar.gz
tar xjf file.tar.bz2

# Nested/chained extraction
# Sometimes files are compressed many times — keep extracting until you find the flag
# Script to auto-extract:
while true; do
  file_type=$(file current_file | awk '{print $2}')
  case $file_type in
    Zip) unzip current_file; break;;
    gzip) gunzip current_file; break;;
    # etc.
  esac
done
```

### ZIP Tricks
```bash
# ZIP with comment (flag might be here)
unzip -z file.zip

# Stored vs deflated — check if unencrypted stored files can be extracted anyway
zipinfo file.zip

# ZIP plaintext attack (known plaintext in zip)
# Use pkcrack: https://github.com/keyunluo/pkcrack
```

---

## 8. Document Forensics

### PDF
```bash
# Extract text
pdftotext document.pdf
pdf-parser.py document.pdf    # peepdf

# Look for embedded files, JS, hidden objects
peepdf document.pdf -i        # interactive mode
pdf-parser.py --search /EmbeddedFile document.pdf

# Extract all embedded files
pdfdetach -saveall document.pdf

# Strings and hidden data
strings document.pdf | grep -i flag
```

### Office Documents (DOCX/XLSX/PPTX)
```bash
# Office files are ZIP archives
unzip document.docx -d docx_extracted/
# Look in: word/document.xml, docProps/core.xml

# Look for tracked changes, comments, hidden text
grep -ri "flag\|CTF\|key\|secret" docx_extracted/

# LibreOffice macros
# Open in LibreOffice → Tools → Macros
```

### Images Hidden in Documents
```bash
# Extract all images from docx
unzip document.docx -d extracted/
ls extracted/word/media/
```

### 🔗 References
- https://github.com/volatilityfoundation/volatility
- https://www.wireshark.org/
- https://github.com/DidierStevens/DidierStevensSuite (PDF tools)
- https://www.autopsy.com/
