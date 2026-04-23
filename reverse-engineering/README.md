# ⚙️ Reverse Engineering

> **Goal:** Understand what a binary does without source code — find how it validates input, what the flag is, or how to bypass checks.

---

## Table of Contents
1. [Initial Triage](#1-initial-triage)
2. [Static Analysis](#2-static-analysis)
3. [Dynamic Analysis / Debugging](#3-dynamic-analysis--debugging)
4. [Common RE Patterns](#4-common-re-patterns)
5. [Anti-Reversing Techniques](#5-anti-reversing-techniques)
6. [.NET / Java / Python Reversing](#6-net--java--python-reversing)
7. [Tools Quick Reference](#7-tools-quick-reference)

---

## 1. Initial Triage

```bash
# File type
file binary

# Architecture, linking, stripped?
file binary
# → ELF 64-bit LSB executable, x86-64, dynamically linked, not stripped

# Shared libraries
ldd binary

# Security features
checksec binary
# → look for: NX, PIE, RELRO, canary, ASLR

# Strings (quick wins — flag might be in plaintext!)
strings binary
strings binary | grep -i "flag\|CTF\|key\|pass\|secret"
strings binary | grep -E "[A-Za-z0-9+/]{20,}="   # base64

# Symbol table (if not stripped)
nm binary
nm binary | grep -i "main\|check\|valid\|flag"

# Section headers
readelf -S binary
objdump -h binary

# Imports — what library calls does it make?
objdump -d --plt binary
readelf -d binary | grep NEEDED
```

---

## 2. Static Analysis

### Ghidra (Free, powerful)
```
1. Open Ghidra → New Project → Import binary
2. Double-click binary → Analyze (accept defaults)
3. Go to: Symbol Tree → Functions → main
4. Decompiler window shows C-like pseudocode
5. Key shortcuts:
   L        → rename variable/function
   ;        → add comment
   Ctrl+L   → retype variable
   G        → go to address
   Ctrl+F   → search
   Ctrl+E   → edit function signature
```

**Ghidra Workflow:**
1. Start in `main()` — find where input is read
2. Trace the input variable through functions
3. Find the comparison/validation function
4. If flag is constructed, trace the construction

### IDA Free / IDA Pro
```
F5          → decompile to pseudocode (Hex-Rays)
N           → rename
:           → comment
X           → cross-references (who calls this?)
Ctrl+F      → search text
Space       → toggle graph/linear view
Alt+T       → search text in assembly
```

### Binary Ninja / Cutter (Radare2 GUI)
```bash
# Radare2 CLI
r2 binary
aaa          # analyze all
afl          # list functions
pdf @ main   # disassemble main
pdf @ sym.check_flag
s main       # seek to main
VV           # visual graph mode
```

### objdump
```bash
# Disassemble all
objdump -d binary

# Disassemble specific function
objdump -d binary | grep -A 50 "<main>"

# Intel syntax (easier to read)
objdump -d -M intel binary
```

---

## 3. Dynamic Analysis / Debugging

### GDB + pwndbg / peda / gef
```bash
# Install pwndbg (best for CTF)
git clone https://github.com/pwndbg/pwndbg && cd pwndbg && ./setup.sh

# Run
gdb ./binary
gdb --args ./binary arg1 arg2

# Basic commands
run                    # start
run < input.txt        # with input
break main             # breakpoint at main
break *0x401234        # breakpoint at address
break check_flag       # breakpoint at function
continue               # continue after break
next / ni              # step over
step / si              # step into
finish                 # run until return

# Inspect
info registers         # all registers
print $rax             # single register
x/20x $rsp             # examine 20 hex words at rsp
x/s $rdi               # examine as string
x/20i $rip             # examine 20 instructions at rip
disas main             # disassemble function
disas $rip,+50         # disassemble from current +50 bytes

# Modify
set $rax = 0           # change register
set *0x601234 = 0x1    # change memory

# Stack
info frame
backtrace (bt)

# pwndbg specific
context                # show full context
stack 20               # show stack
retaddr                # find return address
```

### ltrace / strace
```bash
# Trace library calls (strcmp, printf, etc.)
ltrace ./binary

# Trace system calls
strace ./binary

# Often reveals the comparison directly:
# strcmp("flag{...}", "wrong_input") → you see the correct value!
ltrace ./binary <<< "AAAA"
```

### Dynamic Patching
```bash
# Patch a jump to always succeed
# Find the conditional jump address in GDB/Ghidra
# In GDB:
set {unsigned char}0x401234 = 0x90   # NOP one byte
# Or change je (0x74) to jmp (0xeb)
set {unsigned char}0x401234 = 0xeb

# Permanent patch with Python
python3 -c "
data = bytearray(open('binary','rb').read())
data[0x1234] = 0x90  # NOP at offset
open('patched','wb').write(data)
"
chmod +x patched
```

---

## 4. Common RE Patterns

### Pattern 1 — strcmp / memcmp Flag Check
```c
// Decompiled:
if (strcmp(user_input, "flag{secret}") == 0) { win(); }

// Fix: just run ltrace ./binary and look for strcmp output
// Or set breakpoint at strcmp, inspect rsi register (second arg = correct string)
```

**GDB approach:**
```bash
gdb ./binary
break strcmp
run
# When hit: x/s $rsi  → shows the comparison string
```

### Pattern 2 — Custom Character-by-Character Check
```c
// Decompiled:
for (i = 0; i < 32; i++) {
    if (input[i] ^ 0x42 != expected[i]) { fail(); }
}
```
```python
# Reverse it:
expected = [0x26, 0x27, 0x28, ...]  # from Ghidra/IDA
flag = bytes([e ^ 0x42 for e in expected])
print(flag)
```

### Pattern 3 — Hash Comparison
```c
if (md5(input) == "5f4dcc3b5aa765d61d8327deb882cf99") { win(); }
```
→ Crack the hash: https://crackstation.net/

### Pattern 4 — Serial Number / Key Validation
```
1. Identify what transformation is applied to input
2. Reverse the math to find valid input
3. Often: checksum digits, modulo operations, character constraints
```

### Pattern 5 — Obfuscated Flag in Data Section
```bash
# Find .data or .rodata section
readelf -x .rodata binary
objdump -s -j .rodata binary

# Or in Ghidra: look at defined strings, look at initialized data
```

### Pattern 6 — VM / Bytecode Interpreter
```
1. Find the interpreter loop (usually a big switch/case on opcode)
2. Identify each opcode's operation
3. Extract the bytecode from the binary
4. Write a disassembler or manually trace execution
```

### Pattern 7 — Self-Modifying / Packed Code
```bash
# Signs: UPX header, small binary, lots of entropy, few strings
upx -d binary   # try UPX unpacker first

# Other packers: use detect-it-easy (die) or PEiD
die binary

# Dynamic unpacking: run in GDB, wait for OEP, dump memory
# Or use qiling framework for emulation
```

---

## 5. Anti-Reversing Techniques

### Anti-Debug Detection & Bypass
```bash
# ptrace check (common Linux anti-debug)
# Binary calls ptrace(PTRACE_TRACEME) — if already being debugged, returns -1 and exits

# Bypass in GDB:
catch syscall ptrace
commands
  set $rax = 0    # make ptrace return 0 (success)
  continue
end

# Or LD_PRELOAD hook:
# Compile a fake ptrace that always returns 0
```

### Timing Checks
```c
// rdtsc or gettimeofday difference — if too slow (debugger), exit
// Bypass: NOP the exit/check, or use hardware breakpoints (don't pause timing)
```

### String Obfuscation
```python
# Strings XOR'd at runtime — find the decode routine in Ghidra
# Set breakpoint AFTER decode call, inspect the string in memory
# Or: emulate the decode function in Python
```

### Checksums / Self-Integrity
```c
// Binary checksums its own .text section — patching breaks it
// Find the checksum function, NOP or bypass it
```

---

## 6. .NET / Java / Python Reversing

### .NET (C#)
```bash
# Decompile with dnSpy or ILSpy
dnspy.exe Assembly.exe

# CLI: ilspycmd
ilspycmd Assembly.dll > output.cs

# Strings
strings Assembly.exe
```

### Java
```bash
# Decompile .class files
javap -c Main.class    # bytecode
# Full decompiler:
# JD-GUI (GUI): https://java-decompiler.github.io/
# Fernflower: java -jar fernflower.jar input.jar output/
# Procyon: java -jar procyon.jar input.jar -o output/

# JAR — it's a ZIP
unzip app.jar -d jar_extracted/
```

### Python (.pyc)
```bash
# Decompile .pyc
pip install decompile3
decompyle3 file.pyc

# Or uncompyle6
pip install uncompyle6
uncompyle6 file.pyc

# Python bytecode disassembly
python3 -c "import dis, marshal; dis.dis(marshal.loads(open('file.pyc','rb').read()[16:]))"
```

### JavaScript / Node
```bash
# Beautify minified JS
js-beautify ugly.js -o pretty.js
# Or online: https://beautifier.io/

# Node bytecode (.jsc)
# Use: https://github.com/nicowillis/v8-compiler
```

---

## 7. Tools Quick Reference

| Tool | Use Case | Install |
|------|----------|---------|
| Ghidra | Decompiler, static analysis | `sudo apt install ghidra` |
| IDA Free | Disassembler/decompiler | Download from hex-rays.com |
| GDB + pwndbg | Debugger | `pip install pwndbg` |
| radare2 | CLI analysis | `sudo apt install radare2` |
| ltrace | Library call trace | `sudo apt install ltrace` |
| strace | Syscall trace | `sudo apt install strace` |
| strings | Quick strings | Built-in |
| binwalk | Find embedded data | `sudo apt install binwalk` |
| upx | Unpack UPX | `sudo apt install upx` |
| checksec | Binary security flags | `pip install checksec` |
| pwntools | CTF scripting | `pip install pwntools` |
| angr | Symbolic execution | `pip install angr` |

### angr — Symbolic Execution (Auto-solve crackmes)
```python
import angr, claripy

proj = angr.Project('./binary', auto_load_libs=False)

# Create symbolic input
flag = claripy.BVS('flag', 8*32)  # 32-byte symbolic input
state = proj.factory.entry_state(stdin=angr.SimFile('/dev/stdin', content=flag))

# Add constraints (printable ASCII)
for byte in flag.chop(8):
    state.add_constraints(byte >= 0x20, byte <= 0x7e)

# Find path to success, avoid path to failure
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=0x401567)  # win/fail addresses from disasm

if simgr.found:
    sol = simgr.found[0]
    print(sol.solver.eval(flag, cast_to=bytes))
```

### 🔗 References
- https://github.com/NationalSecurityAgency/ghidra
- https://github.com/pwndbg/pwndbg
- https://angr.io/
- https://book.hacktricks.xyz/reversing
- https://dogbolt.org/ (online multi-decompiler)
