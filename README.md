# 🚩 CTF Reference Notes

A comprehensive reference for all major CTF categories. Each folder contains a deep-dive `.md` for that category — attack patterns, step-by-step tutorials, tools, and links.

## 📂 Categories

| Folder | Category | Key Topics |
|--------|----------|------------|
| [web/](./web/) | Web Exploitation | SQLi, XSS, SSRF, XXE, SSTI, LFI/RFI, IDOR, Auth bypass |
| [crypto/](./crypto/) | Cryptography | RSA, AES, XOR, hash cracking, padding oracle |
| [forensics/](./forensics/) | Digital Forensics | PCAP, disk images, memory dumps, file carving |
| [reverse-engineering/](./reverse-engineering/) | Reverse Engineering | ELF/PE analysis, decompilation, anti-debug, patching |
| [pwn/](./pwn/) | Binary Exploitation | Buffer overflow, ROP, ret2libc, heap, format strings |
| [osint/](./osint/) | OSINT | Username recon, geolocation, metadata, social media |
| [steganography/](./steganography/) | Steganography | Image/audio/file stego, LSB, tool cheatsheet |
| [misc/](./misc/) | Miscellaneous | Jail escapes, encoding chains, esoteric langs, scripting |

## 🛠️ Universal Tools

```bash
# Always install on your CTF box
sudo apt install binwalk foremost exiftool steghide john hashcat nmap ffuf gobuster sqlmap
pip install pwntools requests flask
```

## 🔗 Online Platforms
- [CTFtime.org](https://ctftime.org) — upcoming CTFs
- [HackTheBox](https://hackthebox.com) — practice
- [PicoCTF](https://picoctf.org) — beginner-friendly
- [CyberChef](https://gchq.github.io/CyberChef/) — encoding/decoding Swiss Army knife
- [DCode](https://www.dcode.fr/en) — cipher identifier + solver

---
*Generated for offline CTF reference. No AI allowed — but research is fair game!*
