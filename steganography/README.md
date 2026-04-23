# 🖼️ Steganography

> **Goal:** Find data hidden inside media files (images, audio, video, text) using various concealment techniques.

---

## Table of Contents
1. [First Steps — Always Do These](#1-first-steps--always-do-these)
2. [Image Steganography](#2-image-steganography)
3. [Audio Steganography](#3-audio-steganography)
4. [Text Steganography](#4-text-steganography)
5. [File Format Tricks](#5-file-format-tricks)
6. [Tool Quick Reference](#6-tool-quick-reference)

---

## 1. First Steps — Always Do These

```bash
# 1. Check file type
file mystery_file

# 2. Strings
strings mystery_file | grep -i "flag\|CTF\|key"
strings mystery_file

# 3. Check metadata
exiftool mystery_file

# 4. Binwalk — look for embedded files
binwalk mystery_file
binwalk -e mystery_file   # extract everything found

# 5. Hex dump — look at raw bytes
xxd mystery_file | head -50
xxd mystery_file | tail -50   # check end of file too!

# 6. Check file size vs expected (suspiciously large?)
ls -lh mystery_file

# 7. zsteg (PNG/BMP) — tries common LSB and other stego
zsteg mystery_file

# 8. stegseek (fast steghide bruteforce)
stegseek mystery_file /usr/share/wordlists/rockyou.txt
```

---

## 2. Image Steganography

### LSB (Least Significant Bit)

**What it is:** The least significant bit of each pixel's R/G/B channel is replaced with a bit from the secret message. Invisible to the human eye.

**Detection:**
```bash
# zsteg — best automatic LSB detector (PNG, BMP)
zsteg image.png
zsteg image.png -a           # try all combinations
zsteg image.png -e "b1,rgb,lsb,xy"  # specific extraction

# stegsolve (GUI Java tool)
java -jar stegsolve.jar
# → Image → ... → Data Extract → tick LSB checkboxes → Extract
```

**Manual LSB extraction (Python):**
```python
from PIL import Image

img = Image.open('image.png').convert('RGB')
pixels = list(img.getdata())

bits = ''
for pixel in pixels:
    for channel in pixel:
        bits += str(channel & 1)  # get LSB

# Convert bits to text
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
text = ''.join(chr(int(c, 2)) for c in chars if int(c, 2) != 0)
print(text[:200])
```

### steghide (JPEG/BMP/WAV)
```bash
# Extract without password
steghide extract -sf image.jpg -p ""

# Extract with password
steghide extract -sf image.jpg -p "password"

# Info about embedded data
steghide info image.jpg

# Brute force password
stegseek image.jpg /usr/share/wordlists/rockyou.txt
# or:
for pass in $(cat rockyou.txt); do
    steghide extract -sf image.jpg -p "$pass" -f 2>/dev/null && echo "Found: $pass" && break
done
```

### outguess
```bash
outguess -r image.jpg output.txt
outguess -k "password" -r image.jpg output.txt
```

### OpenStego
```bash
# GUI tool for LSB steganography
# Download: https://www.openstego.com/
openstego extract -sf image.png -op ./output -p password
```

### Image Analysis Tools

**stegsolve (must-have GUI)**
```bash
# Download: https://github.com/zardus/ctf-tools/tree/master/stegsolve
java -jar stegsolve.jar
# Use arrows to cycle through bit planes
# Analyse → Data Extract for LSB
# Analyse → Frame Browser for animated GIF
# Analyse → Stereogram Solver
```

**Bit plane analysis:**
```python
from PIL import Image
import numpy as np

img = np.array(Image.open('image.png').convert('RGB'))

# Extract specific bit plane (e.g., red channel bit 0)
bit_plane = (img[:,:,0] >> 0) & 1  # Red LSB
bit_img = Image.fromarray((bit_plane * 255).astype(np.uint8))
bit_img.save('red_lsb.png')
```

**Online tools:**
```
https://stylesuxx.github.io/steganography/   (LSB decode)
https://stegonline.georgeom.net/             (multiple techniques)
https://www.aperisolve.com/                  (auto-runs many tools!)
```

### PNG Chunk Analysis
```bash
# PNG files have chunks: IHDR, IDAT, IEND, and potentially custom ones
pngcheck -v image.png

# Extract all chunks
python3 -c "
import struct, zlib

data = open('image.png', 'rb').read()
i = 8  # skip PNG signature
while i < len(data):
    length = struct.unpack('>I', data[i:i+4])[0]
    chunk_type = data[i+4:i+8]
    chunk_data = data[i+8:i+8+length]
    print(f'{chunk_type} ({length} bytes): {chunk_data[:50]}')
    i += 12 + length
"

# Custom chunk after IEND? → flag might be appended there
# Check with: xxd image.png | grep -A3 "IEND"
```

### Color & Channel Tricks
```bash
# Split RGB channels
convert image.png -channel R -separate red.png
convert image.png -channel G -separate green.png
convert image.png -channel B -separate blue.png

# Enhance specific channel
convert image.png -channel R -equalize result.png

# View alpha channel
convert image.png -channel A -separate alpha.png
```

---

## 3. Audio Steganography

### Spectrogram Analysis
**Always do this first for audio files!**
```bash
# View spectrogram — flags often hidden as visible text/image
sox audio.wav -n spectrogram -o spec.png

# Or in Audacity (GUI):
# View → Spectrogram
# Change to "Spectrogram" in track dropdown
# Increase frequency range

# Online: https://www.dcode.fr/spectral-analysis
# Upload audio and view spectrogram
```

### DTMF Tones (Phone keypad tones)
```bash
# Detect DTMF tones in audio
multimon-ng -t wav -a DTMF audio.wav

# Or: Audacity → Analyze → Plot Spectrum
# Then decode the tones manually
```

### Morse Code in Audio
```bash
# Listen or visualize waveform
# Use: https://morsecode.world/international/decoder/audio-text-decoder.html
# Or: fldigi (amateur radio app)
```

### MP3 / WAV LSB
```bash
# mp3stego
mp3stego-decode -X audio.mp3 output.txt

# wav stego
python3 -c "
import wave
w = wave.open('audio.wav', 'rb')
frames = w.readframes(w.getnframes())
bits = ''.join(str(b & 1) for b in frames)
chars = [chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8)]
print(''.join(c for c in chars if 32 <= ord(c) < 127)[:200])
"
```

### DeepSound
```bash
# Windows GUI tool — common in CTFs
# https://jpinsoft.net/deepsound/
# Try with no password, then common passwords
```

### Sonic Visualizer
```bash
# Advanced spectrogram and waveform tool
# https://www.sonicvisualiser.org/
# Layer → Add Spectrogram
# Useful for finding hidden images in spectrogram
```

---

## 4. Text Steganography

### Whitespace Steganography
```bash
# SNOW — hides in trailing whitespace of text
snow -C file.txt
snow -C -p password file.txt

# Check for invisible characters
cat -A file.txt | head -20    # shows ^ and $ for special chars
xxd file.txt | grep -v "2020\|0a0a"   # look for non-space whitespace

# Unicode zero-width characters
python3 -c "
text = open('file.txt', encoding='utf-8').read()
hidden = [c for c in text if ord(c) in [0x200b, 0x200c, 0x200d, 0xfeff, 0x2060]]
print('Hidden chars:', len(hidden))
# Decode: 0x200b=0, 0x200c=1 (binary) → convert to ASCII
"
```

### Zero-Width Character Decode
```python
text = open('file.txt', 'r', encoding='utf-8').read()

# Map zero-width chars to bits
mapping = {'\u200b': '0', '\u200c': '1', '\u200d': '0', '\ufeff': '1'}
bits = ''
for c in text:
    if c in mapping:
        bits += mapping[c]

# Convert bits to text
chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
result = ''.join(chr(int(c, 2)) for c in chars if len(c) == 8)
print(result)
```

### Acrostic / First Letters
```python
# First letter of each line/word
lines = open('file.txt').readlines()
print(''.join(line[0] for line in lines))   # first char of each line
print(''.join(line.split()[0][0] for line in lines if line.strip()))  # first word first char
```

---

## 5. File Format Tricks

### Polyglot Files
```bash
# A file that is valid as two different formats
# e.g., valid ZIP and valid JPEG
# Check with: file, binwalk, xxd

# Common: JPEG + ZIP (Pixelknot uses this)
unzip suspicious.jpg
```

### Data Appended After File End
```bash
# Content after IEND in PNG, after EOI in JPEG, after EOF in ZIP
# Check hex dump of file end
xxd image.png | tail -20
xxd image.jpg | grep -A5 "ff d9"   # JPEG EOF marker

# Extract appended data
python3 -c "
data = open('image.png', 'rb').read()
iend = data.rfind(b'IEND') + 8    # IEND chunk end
if iend < len(data):
    print('Appended data:', data[iend:iend+100])
    open('appended.bin', 'wb').write(data[iend:])
"
```

### Alternate Data Streams (Windows NTFS)
```
# In Windows:
dir /r file.jpg
more < file.jpg:hidden.txt
# Extract: cp file.jpg:hidden.txt extracted.txt
```

---

## 6. Tool Quick Reference

| Tool | Use | Command |
|------|-----|---------|
| **zsteg** | PNG/BMP LSB auto-detect | `zsteg image.png -a` |
| **steghide** | JPEG/BMP hidden data | `steghide extract -sf image.jpg` |
| **stegseek** | steghide bruteforce | `stegseek image.jpg rockyou.txt` |
| **binwalk** | Embedded files | `binwalk -e file` |
| **exiftool** | Metadata | `exiftool file` |
| **stegsolve** | Bit planes, LSB GUI | `java -jar stegsolve.jar` |
| **outguess** | JPEG stego | `outguess -r image.jpg out.txt` |
| **sox** | Audio spectrogram | `sox audio.wav -n spectrogram -o spec.png` |
| **pngcheck** | PNG chunk analysis | `pngcheck -v image.png` |
| **snow** | Whitespace stego | `snow -C file.txt` |
| **multimon-ng** | DTMF/signal decode | `multimon-ng -t wav -a DTMF audio.wav` |
| **foremost** | File carving | `foremost -i file -o out/` |

### Online Tools
- https://www.aperisolve.com/ — auto-runs everything
- https://stegonline.georgeom.net/ — web stego toolkit
- https://stylesuxx.github.io/steganography/ — LSB decoder
- https://www.dcode.fr/spectral-analysis — audio spectrogram
- https://futureboy.us/stegano/ — basic stego

### 🔗 References
- https://github.com/zardus/ctf-tools
- https://book.hacktricks.xyz/stego/stego-tricks
- https://0xrick.github.io/lists/stego/ (massive stego tool list)
