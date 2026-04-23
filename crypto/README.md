# 🔐 Cryptography

> **Goal:** Break or bypass encryption/encoding to recover plaintext flags. Identify the cipher, find the weakness, exploit it.

---

## Table of Contents
1. [Encoding (Not Encryption)](#1-encoding-not-encryption)
2. [Classical Ciphers](#2-classical-ciphers)
3. [XOR](#3-xor)
4. [RSA](#4-rsa)
5. [AES](#5-aes)
6. [Hash Cracking](#6-hash-cracking)
7. [Padding Oracle Attack](#7-padding-oracle-attack)
8. [Misc Crypto Patterns](#8-misc-crypto-patterns)

---

## 1. Encoding (Not Encryption)

These are **reversible without a key** — always try these first.

### Base64
```bash
echo "SGVsbG8gV29ybGQ=" | base64 -d
echo "Hello World" | base64
# In Python
import base64
base64.b64decode("SGVsbG8gV29ybGQ=")
```
Recognizable by: `=` padding, alphanumeric + `+/`, length multiple of 4.

### Base32
```bash
echo "JBSWY3DPEBLW64TMMQ======" | base32 -d
python3 -c "import base64; print(base64.b32decode('JBSWY3DPEBLW64TMMQ======'
))"
```
Recognizable by: uppercase A-Z and 2-7 only, `=` padding.

### Base58 / Base85
```python
import base64
# Base85
base64.b85decode(b"Xk~0{Zv")
# Base58 — use coinbase58 or pybase58
import base58
base58.b58decode("HelloBase58")
```

### Hex
```bash
echo "48656c6c6f" | xxd -r -p
python3 -c "print(bytes.fromhex('48656c6c6f'))"
```

### URL Encoding
```python
from urllib.parse import unquote
unquote("%48%65%6c%6c%6f")
```

### Binary / Morse
```
01001000 01100101 01101100 01101100 01101111
# Convert: int('01001000', 2) = 72 = 'H'

Morse: .... . .-.. .-.. ---
# Use: https://morsecode.world/international/decoder/audio-text-decoder.html
```

### CyberChef Magic
**Always try CyberChef "Magic" operation first:**  
https://gchq.github.io/CyberChef/#recipe=Magic(3,false,false,'')

---

## 2. Classical Ciphers

### Caesar / ROT
```bash
# ROT13
echo "Uryyb" | tr 'A-Za-z' 'N-ZA-Mn-za-m'

# Try all 25 rotations
python3 -c "
s = 'Uryyb'
for i in range(26):
    print(i, ''.join(chr((ord(c)-65+i)%26+65) if c.isupper() else chr((ord(c)-97+i)%26+97) if c.islower() else c for c in s))
"
```
Recognizable by: letter frequency analysis (E most common in English).

### Vigenère
```bash
# Identify by: letter frequency looks flat (key repeated XOR effect on freq)
# Key length: use Kasiski test or Index of Coincidence
# Crack online: https://www.dcode.fr/vigenere-cipher
# Or: https://www.guballa.de/vigenere-solver (auto crack)
```
Step-by-step:
1. Find key length using repeating sequences (Kasiski)
2. Split ciphertext into groups by key length
3. Each group is a Caesar cipher — crack each with freq analysis
4. Assemble the key

### Substitution Cipher
```
# Each letter maps to another letter consistently
# Use frequency analysis: E(12.7%) T(9%) A(8%) O(7.5%) I(7%)
# Crack: https://www.quipqiup.com/ (automatic)
```

### Atbash
```
A↔Z, B↔Y, C↔X ...
python3 -c "s='ZGGZXP'; print(''.join(chr(90-ord(c)+65) for c in s))"
```

### Rail Fence (Zigzag)
```
# https://www.dcode.fr/rail-fence-cipher
# Key = number of rails
```

### Identify Unknown Cipher
Use: https://www.dcode.fr/cipher-identifier

---

## 3. XOR

### Single-byte XOR
```python
ciphertext = bytes.fromhex("1a0b1e0a1f")
for key in range(256):
    result = bytes([b ^ key for b in ciphertext])
    if all(32 <= c < 127 for c in result):  # printable ASCII check
        print(f"Key {key}: {result}")
```

### Multi-byte XOR (known key)
```python
key = b"secret"
ct = bytes.fromhex("...")
pt = bytes([ct[i] ^ key[i % len(key)] for i in range(len(ct))])
print(pt)
```

### XOR key recovery (known plaintext)
```python
# If you know part of the plaintext (e.g., "flag{")
ct = bytes.fromhex("...")
known = b"flag{"
key = bytes([ct[i] ^ known[i] for i in range(len(known))])
print(key)
```

### Repeating key XOR — key length detection
```python
# Hamming distance method
def hamming(b1, b2):
    return sum(bin(a^b).count('1') for a,b in zip(b1,b2))

data = bytes.fromhex("...")
for keylen in range(2, 40):
    blocks = [data[i:i+keylen] for i in range(0, min(len(data), keylen*4), keylen)]
    dist = sum(hamming(blocks[i], blocks[i+1]) for i in range(len(blocks)-1)) / ((len(blocks)-1) * keylen)
    print(f"keylen={keylen} normalized_dist={dist:.3f}")
# Lowest distance = most likely key length
```

### 🔗 References
- https://cryptopals.com/ (XOR challenges 1-6 are classic)
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Crypto

---

## 4. RSA

### Basics
```
n = p * q        (public, product of two primes)
e = public exp   (usually 65537)
d = private exp  (computed from p, q, e)
ct = pt^e mod n
pt = ct^d mod n
```

### Step-by-Step: Common RSA Attacks

**Attack 1 — Small e, small plaintext (no padding)**
```python
import gmpy2
ct = ...
e = 3
n = ...
# If m^e < n, just take integer e-th root
m, exact = gmpy2.iroot(ct, e)
if exact:
    print(bytes.fromhex(hex(m)[2:]))
```

**Attack 2 — Factor n (small or weak primes)**
```bash
# Use factordb.com — paste n there
# Or:
python3 -c "from sympy import factorint; print(factorint(n))"
# Or yafu:
yafu "factor(n)"
```

**Attack 3 — Common factor (two keys share a prime)**
```python
import math
# If you have n1 and n2
p = math.gcd(n1, n2)
q1 = n1 // p
q2 = n2 // p
```

**Attack 4 — Given p, q, e: recover d and decrypt**
```python
from Crypto.Util.number import inverse, long_to_bytes

p = ...
q = ...
e = ...
ct = ...
n = p * q
phi = (p-1)*(q-1)
d = inverse(e, phi)
pt = pow(ct, d, n)
print(long_to_bytes(pt))
```

**Attack 5 — Wiener's attack (large d, small d)**
```bash
pip install owiener
python3 -c "
import owiener
e = ...
n = ...
d = owiener.attack(e, n)
print(d)
"
```

**Attack 6 — Hastad's broadcast (same m, same e, different n)**
```python
# Collect (n1,ct1), (n2,ct2), (n3,ct3) with e=3
from sympy.ntheory.modular import crt
import gmpy2

ns = [n1, n2, n3]
cs = [ct1, ct2, ct3]
m_e, _ = crt(ns, cs)
m, _ = gmpy2.iroot(m_e, 3)
print(bytes.fromhex(hex(int(m))[2:]))
```

**Attack 7 — RSA-CTF-Tool (automated)**
```bash
git clone https://github.com/RsaCtfTool/RsaCtfTool
cd RsaCtfTool
python3 RsaCtfTool.py --publickey key.pub --uncipherfile cipher.txt
python3 RsaCtfTool.py -n N -e E --uncipher CT
```

### 🔗 References
- https://github.com/RsaCtfTool/RsaCtfTool
- https://ctf-wiki.org/crypto/asymmetric/rsa/rsa_theory/
- https://book.hacktricks.xyz/crypto-and-stego/rsa-attacks

---

## 5. AES

### Modes to Know

| Mode | IV/Nonce | Weakness |
|------|----------|----------|
| ECB | None | Identical blocks → identical ciphertext (penguin attack) |
| CBC | IV | Bit-flipping, padding oracle |
| CTR | Nonce | Nonce reuse → XOR keystreams |
| GCM | Nonce | Nonce reuse → auth bypass |

### ECB Detection & Attack
```python
# If any 16-byte blocks repeat → ECB mode
ct = bytes.fromhex("...")
blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
if len(blocks) != len(set(blocks)):
    print("ECB mode detected!")

# ECB byte-at-a-time attack (when you can append to plaintext)
# Send: A*15, A*14, ..., A*1 — observe 1st block for each possible byte
```

### CBC Bit-Flipping
```
# Flipping bit in ciphertext block N corrupts block N and flips same bit in block N+1 plaintext
# Use to change specific bytes in plaintext

ct = bytearray(ct_bytes)
# To change byte at position P in plaintext block B:
# Flip byte at position P in ciphertext block B-1
ct[P - 16] ^= (original_byte ^ desired_byte)
```

### AES-CTR Nonce Reuse
```python
# If two ciphertexts use same key+nonce:
# ct1 XOR ct2 = pt1 XOR pt2
# If you know pt1, you can recover pt2
ct1 = bytes.fromhex("...")
ct2 = bytes.fromhex("...")
pt1 = b"known plaintext..."
keystream = bytes([a ^ b for a,b in zip(ct1, pt1)])
pt2 = bytes([a ^ b for a,b in zip(ct2, keystream)])
print(pt2)
```

### 🔗 References
- https://cryptopals.com/ (sets 1-3 cover ECB/CBC/CTR)
- https://github.com/AonCyberLabs/PadBuster (padding oracle tool)

---

## 6. Hash Cracking

### Identify the Hash
```bash
hash-identifier "5f4dcc3b5aa765d61d8327deb882cf99"
hashid "5f4dcc3b5aa765d61d8327deb882cf99"
# Or: https://hashes.com/en/tools/hash_identifier
```

### Common Hash Modes for hashcat

| Hash | Mode |
|------|------|
| MD5 | 0 |
| SHA1 | 100 |
| SHA256 | 1400 |
| SHA512 | 1700 |
| bcrypt | 3200 |
| NTLM | 1000 |
| MySQL4.1+ | 300 |

### hashcat
```bash
# Dictionary attack
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt

# Rules (mangling)
hashcat -m 0 -a 0 hash.txt rockyou.txt -r /usr/share/hashcat/rules/best64.rule

# Brute force (mask)
hashcat -m 0 -a 3 hash.txt ?a?a?a?a?a?a    # 6 chars, any

# Combination
hashcat -m 0 -a 1 hash.txt wordlist1.txt wordlist2.txt
```

### john
```bash
john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
john --format=raw-md5 --wordlist=rockyou.txt hash.txt
john --show hash.txt
```

### Online Lookup (instant)
- https://crackstation.net/
- https://hashes.com/en/decrypt/hash
- https://md5decrypt.net/

### Length Extension Attack (MD5/SHA1/SHA256)
```bash
pip install hlextend
python3 -c "
import hlextend
sha = hlextend.new('sha256')
new_sig = sha.extend(b'append_data', b'known_message', key_length, 'known_sig_hex')
print(sha.hexdigest())
print(sha.padding(key_length).hex())
"
# Tool: https://github.com/iagox86/hash_extender
```

### 🔗 References
- https://hashcat.net/wiki/
- https://crackstation.net/
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Crypto

---

## 7. Padding Oracle Attack

### What It Is
When a server tells you if CBC decryption has valid PKCS#7 padding, you can decrypt ciphertext byte by byte without the key.

### Step-by-Step
```python
# Use padbuster or pycryptodome manual implementation

# Tool:
padbuster http://target.com/page ENCRYPTED_VALUE 16 --encoding 0

# Python library:
pip install python-paddingoracle
```

### Manual concept
```
For each byte position from right to left:
1. Modify the preceding IV byte
2. Send to oracle
3. When oracle says "valid padding" → you found the decrypted byte
4. XOR with target padding value to get plaintext byte
```

### 🔗 References
- https://robertheaton.com/2013/07/29/padding-oracle-attack/
- https://github.com/GDSSecurity/PadBuster

---

## 8. Misc Crypto Patterns

### One-Time Pad Reuse
```python
# If OTP is reused: ct1 XOR ct2 = pt1 XOR pt2
# Use crib dragging to recover text
# Tool: https://samwho.dev/cryptopals/ or
# https://github.com/SpiderLabs/cribdrag
```

### ECB Penguin (block pattern)
- Encrypt same data in ECB → identical blocks for identical input
- Visual: encrypt bitmap image → patterns visible

### Diffie-Hellman Small Subgroup
```python
# If p is weak (not safe prime), use pohlig-hellman
# sage:
from sage.all import *
p = ...
g = ...
A = ...  # g^a mod p
# factor p-1, use pohlig-hellman to recover a
```

### Elliptic Curve — Invalid Curve Attack
- Point not on curve → small subgroup orders → recover private key via CRT

### Quick Python Crypto Toolkit
```python
from Crypto.Util.number import *
from Crypto.Cipher import AES
import gmpy2, hashlib, itertools

# Number tools
long_to_bytes(n)
bytes_to_long(b)
getPrime(1024)
inverse(e, phi)

# AES decrypt
cipher = AES.new(key, AES.MODE_CBC, iv)
pt = cipher.decrypt(ct)
```

### 🔗 References
- https://cryptopals.com/
- https://ctf-wiki.org/crypto/
- https://book.hacktricks.xyz/crypto-and-stego
- https://www.dcode.fr/en (cipher identifier and solver)
