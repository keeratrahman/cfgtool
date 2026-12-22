# Evidence — Sample 3: Format String (`log_telemetry`)

**Summary.** A PE pair demonstrating a format-string bug: a telemetry message is passed as
the *format* argument to `wnsprintfA`. The vulnerable build was flagged `FORMAT_STRING`
(HIGH) and the fixed build (constant `"%s"` format) returned `NONE`. Using the bounded,
named `wnsprintfA` isolates CWE-134 cleanly — the count is identical in both builds, so the
only difference is a tainted-vs-constant format string.

**Weakness class:** Format string (CWE-134)
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date captured:** 2026-12-04 (vulnerable), 2026-12-05 (fixed)
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free` (no `--model` given)
**Status:** **complete** — both runs captured. Vulnerable → `FORMAT_STRING` (HIGH),
fixed → `NONE` (HIGH). Both verdicts match ground truth.

> These samples are **intentionally vulnerable, for education only** — a simulated,
> made-up mission-control "telemetry logger", not real software. See the header
> comment in each `.c` file.

---

## What was tested

| | Vulnerable | Fixed |
|---|---|---|
| Source | [`log_telemetry_vuln.c`](../log_telemetry_vuln.c) | [`log_telemetry_fixed.c`](../log_telemetry_fixed.c) |
| Binary | `log_telemetry_vuln.exe` (32-bit PE) | `log_telemetry_fixed.exe` (32-bit PE) |
| Key line | `wnsprintfA(line, sizeof line, msg);` | `wnsprintfA(line, sizeof line, "%s", msg);` |
| Format arg | `msg` (from `argv[1]`, attacker-controlled) | constant `"%s"` |
| Input | `argv[1]` | `argv[1]` |

**Build** (see [`samples/Makefile`](../Makefile)):
`i686-w64-mingw32-gcc -O0 -fno-builtin -fno-stack-protector -g0 … -lshlwapi`

**Why `wnsprintfA` instead of `printf`.** Under mingw, C `printf` is wrapped in several
unnamed internal layers, so it gives the model no named lead to the buggy function. The
Windows API `wnsprintfA` (shlwapi) imports **by name** directly in the caller, is
**bounded** (it takes a count), and format-string bugs through it are realistic in Windows
control/HMI software. That makes the dangerous call discoverable *and* isolates CWE-134
from any buffer-overflow concern — the count (`0x100`) is identical in both builds, so the
*only* difference is constant-vs-input format.

**Ground truth:** vulnerable passes `msg` as the format argument; fixed passes constant
`"%s"`. Expected verdicts: **FORMAT_STRING** vs **NONE**.

---

## Result summary

| Run | Verdict | Confidence | Tool calls | Tool output (chars) | Correct? |
|---|---|---|---|---|---|
| Vulnerable | `FORMAT_STRING` | HIGH | 8 (1 list + 7 get) | ~19,886 | ✅ yes |
| Fixed | `NONE` | HIGH | 10 (1 list + 9 get) | ~35,906 | ✅ yes |

---

## Run 1 — vulnerable build (complete)

**Command**
```
python cfg_agent.py --weakness samples/log_telemetry_vuln.exe
```

**Tool-call trace (stderr)** — 1× `list_functions` + 7× `get_function`
(`0x4014b0` log_telemetry, then `0x402740, 0x402780, 0x401770, 0x4014ee` (caller/main),
`0x4015c0, 0x4027c0`).

**Model output (verbatim)**
```
Finding: Format String Vulnerability

I analyzed the binary's functions, focusing on the three weakness classes. Here's what I found:

- Function 0x4014b0 calls shlwapi!wnsprintfA at 0x4014d6. The wnsprintfA signature is
  (dest, count, format, ...). At 0x4014b9-0x4014bc the format argument (3rd parameter,
  stored at [esp+8]) is loaded from [ebp+8], i.e. the function's first stack argument --
  not a constant string. The buffer size and count are both 0x100 (256), so the copy
  itself is bounded and not a stack overflow.
- The caller is 0x4014ee (a main-like function processing argc/argv). At 0x401506-0x40150c
  it loads argv[1] and passes it to 0x4014b0 at 0x401511. So the format string originates
  from a command-line argument, which is attacker-controlled.
- Functions 0x402740 and 0x402780 call __stdio_common_vfprintf but their format argument
  comes from a constant data address (0x403018 via 0x4027c0), so they are safe.
- No system, popen, WinExec, CreateProcess, or ShellExecute calls with tainted command
  arguments were found; no unbounded copy loops exist.

This is a classic format-string bug: attacker-supplied input is passed directly as the
format argument to wnsprintfA, allowing %n-style writes or information leakage.

WEAKNESS: FORMAT_STRING
LOCATION: 0x4014b0 (call at 0x4014d6)
EVIDENCE: shlwapi!wnsprintfA is called with dest=[ebp-0x100], count=0x100, and
format=[ebp+8] (the function's first argument). The format is not a constant string; it
traces back to argv[1] via caller 0x4014ee (0x40150c loads argv[1], 0x401511 calls
0x4014b0). wnsprintfA treats this input as format directives, enabling format-string
exploitation.
CONFIDENCE: HIGH
FIX: Pass a constant format string to wnsprintfA and treat the user input as an argument,
e.g. wnsprintfA(buffer, 0x100, "%s", user_input), so the input is never interpreted as
format specifiers.
```

---

## Run 2 — fixed build (complete)

**Command**
```
python cfg_agent.py --weakness samples/log_telemetry_fixed.exe
```

**Tool-call trace (stderr)** — 1× `list_functions` + 9× `get_function`
(`0x4014b0` log_telemetry, then the CRT printf wrappers `0x402750, 0x4027d0, 0x402790,
0x401780, 0x402720`, the entry `0x401930` and `0x4014f6`, and `0x4024c0`). The model
explored more functions than the vulnerable run — the usual pattern when there is no
dangerous-named finding to home in on, so it sweeps the CRT to rule each one out.

**Model output (verbatim)**
```
Based on my analysis of all 45 functions in this 32-bit PE binary, I examined every
potentially dangerous operation:

**Stack buffer overflow check:**
- `0x4014b0` calls `wnsprintfA` at `0x4014de` with a stack buffer `ebp-0x100` (256 bytes).
  The count argument is set to `0x100` at `0x4014c8`, and the format string is the constant
  at `0x404000`. This is bounded — `wnsprintfA` will not write more than 255 chars + NUL
  into the 256-byte buffer. **Safe.**
- `0x401930` uses `memcpy` at `0x401a31`, `0x401a95`, `0x401b6d`, `0x401bbf` with explicit
  constant sizes (1, 2, 4 bytes). All bounded. **Safe.**
- No `strcpy`, `strcat`, `gets`, `scanf`, or unbounded hand-written copy loops found.

**Format string check:**
- `wnsprintfA` at `0x4014de` uses format from constant address `0x404000` — not
  user-controlled. **Safe.**
- `__stdio_common_vfprintf` calls in `0x402750`/`0x402790`/`0x401780` use a format string
  from global `0x403018` (loaded by `0x4027d0`) — a constant, not user input. **Safe.**

**Command injection check:**
- No calls to `system`, `popen`, `exec*`, `WinExec`, `CreateProcess`, or `ShellExecute`
  found anywhere in the binary. The only process-affecting calls are `VirtualProtect` and
  `abort`. **Safe.**

WEAKNESS: NONE
LOCATION: N/A
EVIDENCE: All potentially dangerous calls are bounded or use constant format strings:
wnsprintfA at 0x4014de uses count 0x100 into a 0x100-byte stack buffer with format from
constant 0x404000; memcpy calls at 0x401a31/0x401a95/0x401b6d/0x401bbf use fixed sizes
1/4/2 bytes; __stdio_common_vfprintf calls use format from global 0x403018 (constant); no
system/popen/exec/WinExec/CreateProcess/ShellExecute calls exist.
CONFIDENCE: HIGH
FIX: No fix needed — no weaknesses of the three requested classes were found.
```

The model found the same `wnsprintfA` call at `0x4014de` but, unlike the vulnerable build,
read its format argument as the **constant** `0x404000` (the `"%s"` literal), with the user
input demoted to an ordinary trailing argument. Same bounded count (`0x100`), no tainted
format string → `NONE`.

---

## Conclusion

On the vulnerable build, weakness mode produced a HIGH-confidence **format string** finding,
correctly identifying `wnsprintfA`'s format argument as attacker-controlled and tracing it
to `argv[1]` through the caller, while noting the call is bounded (not an overflow). On the
fixed build — the *same* bounded `wnsprintfA` call, differing only in that the format is the
constant `"%s"` — it returned a HIGH-confidence `NONE`. The pair cleanly isolates CWE-134:
the only variable between the two verdicts is constant-vs-tainted format.
