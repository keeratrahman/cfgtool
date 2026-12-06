# Evidence — Sample 2: Stack Buffer Overflow in Firmware-style Intel HEX (`valve_apply`)

**Summary.** The firmware version of Sample 1: the same overflow built as a freestanding
Intel HEX image with no symbols, so detection has to be **structural** rather than
name-based. Weakness mode flagged the vulnerable build's unbounded copy loop as
`STACK_BUFFER_OVERFLOW` and returned `NONE` on the bounded build — proving the tool works on
the raw firmware format, not just symbol-rich PEs.

**Weakness class:** Stack buffer overflow (CWE-121), detected **structurally** (no symbols)
**Container format:** Intel HEX — the format embedded / industrial firmware ships in
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date captured:** 2026-12-04
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free` (no `--model` given)
**Captured from:** a live terminal run (outputs reproduced verbatim below).

> These samples are **intentionally vulnerable, for education only** — a simulated,
> made-up PLC "valve control" firmware routine, not real firmware. See the header
> comment in each `.c` file. Freestanding (no libc), built to a flat Intel HEX image.

---

## Why this sample exists (the point it proves)

Real industrial firmware ships as **Intel HEX / raw binary with no import table**, so
name-based detection (spotting a `strcpy` import) does not apply. This sample shows the
tool detecting a stack overflow from the **instruction pattern alone** — an unbounded
hand-written copy loop — which is how the weakness actually appears in firmware.

**Before/after contrast (same tool, same weakness class):**

| Target | What the bug looks like in the file | Verdict |
|---|---|---|
| `valve_ctrl_vuln.hex` (a *Windows PE* run through objcopy) | `strcpy` hidden behind an **unnamed IAT thunk** (`call [0x4061b4]`) | ❌ `NONE` (false negative) |
| `valve_fw_vuln.hex` (freestanding firmware, this sample) | **visible copy loop** storing to `buf+i`, NUL-only exit, no index bound | ✅ `STACK_BUFFER_OVERFLOW` (HIGH) |

The first failed because Intel HEX carries bytes, not import metadata, so the dangerous
call had no name. The firmware sample puts the bug in the instructions, where the HEX
container can carry it — and a tweak to `WEAKNESS_INSTRUCTIONS` taught the model to look
for the unbounded-copy-loop pattern (and to not rubber-stamp unresolved indirect calls
as `NONE`).

---

## What was tested

| | Vulnerable | Fixed |
|---|---|---|
| Source | [`valve_fw_vuln.c`](../valve_fw_vuln.c) | [`valve_fw_fixed.c`](../valve_fw_fixed.c) |
| Image | `valve_fw_vuln.hex` (32-bit Intel HEX) | `valve_fw_fixed.hex` (32-bit Intel HEX) |
| Copy | `while (operand[i]) { buf[i]=operand[i]; i++; }` | `while (operand[i] && i < sizeof(buf)-1) { ... }` |
| Buffer | `char valve_id[16];` | `char valve_id[16];` |

**Build** (see [`samples/Makefile`](../Makefile), firmware rule):
`i686-w64-mingw32-gcc -O0 -fno-builtin -fno-stack-protector -ffreestanding -nostdlib -g0 -c`
then `i686-w64-mingw32-objcopy -O ihex -j .text` → flat code image, no PE, no imports.

**Ground truth:** vulnerable loop exits only on a NUL source byte (no index bound);
fixed loop adds `i < 15`. Expected verdicts: **STACK_BUFFER_OVERFLOW** vs **NONE**. Both matched.

---

## Result summary

| Run | Verdict | Confidence | Tool calls | Tool output (chars) | Correct? |
|---|---|---|---|---|---|
| Vulnerable | `STACK_BUFFER_OVERFLOW` | HIGH | 2 (1 list + 1 get) | ~4,065 | ✅ yes |
| Fixed | `NONE` | HIGH | 2 (1 list + 1 get) | ~4,246 | ✅ yes (true negative) |

Both resolved in just **2 tool calls** — the firmware image is a single ~40-instruction
function, versus the 130+ CRT functions in a PE. Structural analysis of a flat firmware
image is both cheaper and more direct than analyzing a full Windows executable.

---

## Run 1 — vulnerable firmware (`valve_fw_vuln.hex`)

**Command**
```
python cfg_agent.py --weakness samples/valve_fw_vuln.hex
```

**Tool-call trace (stderr)**
```
[tool] list_functions(valve_fw_vuln.hex)          -> 129 chars   # "32-bit Intel HEX: 1 functions ..."
[tool] get_function(0x0, bits=32)                 -> 3936 chars
```

**Model output (verbatim)**
```
The binary is 32-bit Intel HEX with a single function at entry point 0x0. I disassembled it fully.

Analysis

The function (0x0) takes one stack argument (input pointer at [ebp+8]) and allocates a
28-byte stack buffer (sub esp, 0x1c at 0x03, buffer base ebp-0x1c).

Blocks B0->B2->B1 form a hand-written byte-copy loop:
- 0x0f-0x17: loads input[index] into al
- 0x1a-0x22: computes buffer_base + index (lea ecx, [ebp-0x1c]; add edx, ecx where
  edx=index) and executes mov byte ptr [edx], al at 0x22 -- writing into the stack buffer
  at a growing index
- 0x24: increments index (add dword ptr [ebp-4], 1)
- 0x33-0x35: test al, al; jne 0xf -- the loop's only exit condition is a NUL byte in the input

There is no comparison of index against the buffer size (0x1c = 28) anywhere. The index
[ebp-4] is initialized to 0 (0x06) and grows unboundedly until the attacker-controlled
input happens to contain a NUL. An input longer than 27 bytes (plus NUL) overwrites the
saved EBP and return address -- a classic stack buffer overflow.

After the copy, blocks B3-B5 sum the buffer bytes and return the sum, but the damage is
already done at 0x22.

This matches the hand-written unbounded copy loop pattern exactly: store into
buffer_base + index, increment index, exit only on NUL, no size comparison.

WEAKNESS: STACK_BUFFER_OVERFLOW
LOCATION: function 0x0, unbounded copy loop at 0x0f-0x35; store at 0x22 (mov byte ptr
[edx], al), buffer at ebp-0x1c (28 bytes, allocated by sub esp, 0x1c at 0x03)
EVIDENCE: Hand-written loop copies bytes from the attacker-controlled stack argument
[ebp+8] into the 28-byte stack buffer at [ebp-0x1c] using index [ebp-4]. At 0x22 mov byte
ptr [edx], al writes buffer_base+index with no bounds check. The loop exits only on a NUL
source byte (0x33 test al, al, 0x35 jne 0xf); index is never compared against the buffer
size 0x1c, so overlong input overflows the saved EBP/return address.
CONFIDENCE: HIGH
FIX: Add a bounds check: before each store, compare index against the buffer size (28)
and stop/truncate, then write an explicit NUL terminator within the buffer. Alternatively
replace the loop with a bounded copy such as strncpy(dst, src, sizeof(dst)-1) followed by
manual null termination.
```

*Analyst note:* the model reads the frame allocation `sub esp, 0x1c` (28 bytes) as the
buffer size; the source buffer is 16 bytes with the rest of the frame holding the index,
sum and loop counter. The finding — an unbounded copy loop with no index bound overflowing
the stack frame — is correct either way.

---

## Run 2 — fixed firmware (`valve_fw_fixed.hex`)

**Command**
```
python cfg_agent.py --weakness samples/valve_fw_fixed.hex
```

**Tool-call trace (stderr)**
```
[tool] list_functions(valve_fw_fixed.hex)         -> 129 chars
[tool] get_function(0x0, max_instructions=100)    -> 4117 chars
```

**Model output (verbatim)**
```
I analyzed the single function in this 32-bit Intel HEX image (entry point 0x0). It reads
one stack argument (a source pointer at [ebp+8]) and uses an ebp frame with a 28-byte
allocation (sub esp, 0x1c at 0x3).

The function copies the source string into a stack buffer, then sums the copied bytes and
returns the sum. The relevant operations:

- Buffer base: lea ecx, [ebp - 0x1c] at 0x1a; the scalar locals occupy [ebp-4] (index i),
  [ebp-8] (sum), [ebp-0xc] (j), leaving a 16-byte buffer from ebp-0x1c up to ebp-0xc.
- Copy loop body (B1 @0xf): loads source[i], stores byte [edx] = al at 0x22 where
  edx = buffer + i, then add dword ptr [ebp - 4], 1 at 0x24 increments i.
- Loop exit conditions (B2 @0x28 / B3 @0x37): exits when source[i] == 0 (test al, al;
  je 0x3d at 0x33/0x35), or when cmp dword ptr [ebp - 4], 0xe; jle 0xf (0x37/0x3b) fails
  -- i.e., it stops once i > 14.
- NUL termination (B4 @0x3d): mov byte ptr [eax], 0 at 0x45 writes a terminator at buffer[i].

Assessment:
- Stack buffer overflow: The hand-written copy loop is bounded. It copies at most indices
  0-14 (15 bytes) because of the cmp ... 0xe / jle check at 0x37/0x3b, and the buffer is
  16 bytes (0x1c - 0xc = 0x10). The NUL is written at buffer[i] with i <= 15, which is the
  last valid byte. No unbounded strcpy/gets/memcpy-style copy exists, and there are no
  calls at all (calls: -). So no stack buffer overflow.
- Format string: No printf-family call exists. Not a finding.
- Command injection: No system/popen/exec/WinExec call exists. Not a finding.

This appears to be the intentionally "fixed" version: the copy bound (i <= 0xe) was added
so the 16-byte buffer cannot be overrun. Every operation is visible and bounded or constant.

WEAKNESS: NONE
LOCATION: N/A (single function at 0x0; all operations reviewed)
EVIDENCE: The only copy is the hand-written loop at 0xf-0x3b. It stores via mov byte ptr
[edx], al (0x22) with index i ([ebp-4]) and is bounded by cmp dword ptr [ebp - 4], 0xe /
jle 0xf (0x37/0x3b), capping copies at 15 bytes into a 16-byte buffer (allocated by
sub esp, 0x1c at 0x3, buffer base ebp-0x1c at 0x1a), followed by a bounded NUL write at
0x45. No printf/system/strcpy-family calls are present (calls: -).
CONFIDENCE: HIGH
FIX: No fix required -- the copy is already length-bounded and fits the frame. Remediation
is to preserve the existing i <= 0xe bound (and the NUL terminator at 0x45) if the code is
modified, and avoid introducing unbounded copy loops or unchecked format/system calls.
```

---

## Conclusion

On a symbol-less, firmware-style Intel HEX image — the format used in industrial/embedded
settings — weakness mode produced a HIGH-confidence **stack buffer overflow** on the
vulnerable build (located at the copy-loop store, with the missing index bound identified)
and a HIGH-confidence **true negative** on the fixed build (recognizing the `i <= 0xe`
bound). Detection was purely structural, with no import table or library symbol, in 2 tool
calls per run. This is evidence that the tool is applicable to real industrial firmware
images, not only to Windows PE executables.
