# Evidence — Sample 1: Stack Buffer Overflow (`valve_ctrl`)

**Summary.** Weakness mode run on a PE pair whose valve-control command parser copies a
packet operand into a fixed stack buffer. The vulnerable build (`strcpy`) was flagged
`STACK_BUFFER_OVERFLOW` at HIGH confidence; the fixed build (bounded `snprintf`) returned
`NONE`. Detection is name-based — the dangerous call is visible by name through the PE
import table.

**Weakness class:** Stack buffer overflow (CWE-121)
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date captured:** 2026-12-04
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free` (no `--model` given)
**Captured from:** a live terminal run (outputs reproduced verbatim below).

> These samples are **intentionally vulnerable, for education only** — a simulated,
> made-up "valve control" command parser, not real control software. See the header
> comment in each `.c` file.

---

## What was tested

| | Vulnerable | Fixed |
|---|---|---|
| Source | [`valve_ctrl_vuln.c`](../valve_ctrl_vuln.c) | [`valve_ctrl_fixed.c`](../valve_ctrl_fixed.c) |
| Binary | `valve_ctrl_vuln.exe` (32-bit PE) | `valve_ctrl_fixed.exe` (32-bit PE) |
| Key line | `strcpy(valve_id, command);` | `snprintf(valve_id, sizeof valve_id, "%s", command);` |
| Buffer | `char valve_id[16];` | `char valve_id[16];` |
| Input | `argv[1]` (attacker-controlled) | `argv[1]` (attacker-controlled) |

**Build** (see [`samples/Makefile`](../Makefile)):
`i686-w64-mingw32-gcc -O0 -fno-builtin -fno-stack-protector -g0`
(`-fno-builtin` keeps a real `call strcpy` instead of inlining it, so the import resolves by name.)

**Ground truth:** the vulnerable build has an unbounded `strcpy` into a 16-byte stack
buffer from `argv[1]`; the fixed build replaces it with a size-bounded `snprintf`.
Expected verdicts: **STACK_BUFFER_OVERFLOW** vs **NONE**. Both matched.

---

## Result summary

| Run | Verdict | Confidence | Location | Correct? |
|---|---|---|---|---|
| Vulnerable | `STACK_BUFFER_OVERFLOW` | HIGH | `0x4014c3` (in func `0x4014b0`) | ✅ yes |
| Fixed | `NONE` | HIGH | N/A | ✅ yes (true negative) |

### Tool-call metrics

| Run | Tool calls | `list_functions` | `get_function` | Tool output (chars) |
|---|---|---|---|---|
| Vulnerable | 7 | 1 | 6 | ~16,848 |
| Fixed | 14 | 1 | 13 | ~72,744 |

The vulnerable case resolved quickly: the model listed functions, saw the named
`strcpy` call in `valve_ctrl` (`0x4014b0`), inspected it and the caller, confirmed the
`argv[1]` taint, and stopped. The fixed case took roughly twice as many calls and output
because, finding no dangerous *named* call, the model had to inspect far more functions
(including the mingw `__stdio_common_vsprintf` wrapper that `snprintf` lowers to) before
confidently concluding the copies and format strings were all bounded/constant.

---

## Run 1 — vulnerable build

**Command**
```
python cfg_agent.py --weakness samples/valve_ctrl_vuln.exe
```

**Tool-call trace (stderr)**
```
[tool] list_functions(valve_ctrl_vuln.exe)                  -> 4083 chars
[tool] get_function(0x4014b0)   # valve_ctrl                 -> 2004 chars
[tool] get_function(0x402780)                               -> 2798 chars
[tool] get_function(0x402740)                               -> 2284 chars
[tool] get_function(0x4027d0)                               -> 2446 chars
[tool] get_function(0x402810)                               -> 914 chars
[tool] get_function(0x4014de)   # main (loads argv[1])      -> 2319 chars
```

**Model output (verbatim)**
```
## Analysis Summary

The binary is a 32-bit PE. Reviewing all functions and their calls:

Dangerous calls found:
1. strcpy at 0x4014c3 (inside function 0x4014b0) — copies into a stack buffer
   ebp-0x10 (24 bytes) with no length bound. The source is argv[1] (traced through
   0x4014de: at 0x401505-0x401508 it loads argv[1], then calls 0x4014b0). This is
   attacker-controlled and unbounded → stack buffer overflow.
2. Several __stdio_common_vfprintf (printf-family) calls inside helpers 0x402780,
   0x402740, 0x4027d0. However, the format/stream pointers all trace back to 0x402810,
   which simply loads the constant address 0x403018 (then dereferences it). The format
   string is a constant, not attacker-controlled → NOT a format-string bug.
3. No calls to system, popen, exec*, WinExec, CreateProcess, or ShellExecute → no
   command injection.

The only weakness is the unbounded strcpy into a fixed stack buffer from command-line input.

WEAKNESS: STACK_BUFFER_OVERFLOW
LOCATION: 0x4014c3 (inside function 0x4014b0)
EVIDENCE: At 0x4014b6–0x4014c3, function 0x4014b0 copies its sole stack argument (the
command-line string argv[1], traced through caller 0x4014de which loads argv[1] at
0x401505–0x401508 and passes it at 0x40150a–0x40150d) into a fixed-size stack buffer at
ebp-0x10 (allocated by `sub esp, 0x18` at 0x4014b3) via `call strcpy` at 0x4014c3.
strcpy performs an unbounded copy with no length limit, so an overly long argv[1]
overwrites the saved EBP and return address on the stack. Confidence HIGH because the
source is attacker-controlled (argv) and the copy size is unbounded.
CONFIDENCE: HIGH
FIX: Replace the unbounded strcpy with a bounded copy such as strncpy_s / strncpy using
the buffer's actual size (0x18 bytes), and explicitly null-terminate the destination;
alternatively validate the input length before copying and reject oversized arguments.
This prevents the stack buffer from being overwritten and the return address from being
hijacked.
```

*Analyst note:* the source buffer is 16 bytes (`char valve_id[16]`); the `0x18`-byte
figure the model cites is the compiler's total frame allocation (`sub esp, 0x18`). The
finding — unbounded `strcpy` from `argv[1]` into a fixed stack buffer — is correct.

---

## Run 2 — fixed build

**Command**
```
python cfg_agent.py --weakness samples/valve_ctrl_fixed.exe
```

**Tool-call trace (stderr)** — 1× `list_functions` + 13× `get_function`
(`0x402420, 0x401930, 0x402750, 0x402790, 0x402870, 0x4027e0, 0x402830, 0x402720,
0x4024c0, 0x401930 (max_instructions=300), 0x4014b0, 0x4014f2, 0x4017d0`).

**Model output (verbatim)**
```
## Analysis Summary

### Stack Buffer Overflow
The only unbounded copy candidate is __stdio_common_vsprintf (called at 0x4027d0 inside
function 0x402790). However:
- It's called via wrapper 0x402790 from 0x4014b0 (at 0x4014d3)
- The caller passes a stack buffer (lea eax, [ebp-0x10] at 0x4014cd) and a size argument
  of 0x10 (16 bytes at 0x4014c5)
- The memcpy calls (at 0x401a31, 0x401a95, 0x401b6d, 0x401bbf inside 0x401930) all use
  constant sizes (1, 4, 4, 2 respectively) that fit their stack buffers — all bounded
- No strcpy, strcat, gets, scanf, or unbounded read/recv calls exist

### Format String
All printf-family calls receive their format string from a constant address:
- 0x402870 returns 0x403018 (constant)
- The format string pointer is loaded from [eax]/[eax+4] where eax = 0x403018 — a
  constant in the .data section
- DD chains confirm the format argument never traces to a function argument or input
  buffer — it's always constant → printf("%s", user) pattern, not printf(user)

### Command Injection
No calls to system, popen, exec*, WinExec, CreateProcess, or ShellExecute exist anywhere.

Since every dangerous call uses only constant or correctly bounded arguments, no weakness
was found.

WEAKNESS: NONE
LOCATION: N/A
EVIDENCE: All printf-family calls (__stdio_common_vfprintf at 0x402784, 0x402820,
0x402865; __stdio_common_vsprintf at 0x4027d0) use format strings from constant address
0x403018/0x40301c (returned by 0x402870), not from arguments or input. All memcpy calls
(0x401a31, 0x401a95, 0x401b6d, 0x401bbf) use constant sizes (1, 4, 4, 2) that fit their
stack frames. The vsprintf call at 0x4027d0 receives a bounded size of 0x10 (from
0x4014c5) for its stack buffer. No system/popen/exec/WinExec/CreateProcess/ShellExecute
calls exist.
CONFIDENCE: HIGH
FIX: No fix needed — no weaknesses of the three specified classes were found. The code
already uses bounded copies and constant format strings.
```

Note: in the fixed build the model correctly recognized that the source's `snprintf`
lowers to a mingw `__stdio_common_vsprintf` call carrying an explicit **size of 0x10
(16)** — i.e. a bounded copy — which is exactly why it is not a finding.

---

## Conclusion

Weakness mode produced the correct verdict on both builds of the same code: a HIGH-
confidence **stack buffer overflow** on the vulnerable build (correctly located at the
`strcpy` call, with the `argv[1]` taint traced to its source) and a HIGH-confidence
**true negative** on the fixed build (recognizing the bounded `snprintf`). This is
evidence that the `--weakness` mode detects CWE-121 and distinguishes it from a
correctly bounded copy.
