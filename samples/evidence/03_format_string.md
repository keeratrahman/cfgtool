# Evidence — Sample 3: Format String (`log_telemetry`)

**Weakness class:** Format string (CWE-134)
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date captured:** 2026-12-04
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free` (no `--model` given)
**Status:** vulnerable run **complete and correct**; fixed run **pending re-run** (daily
free-model quota was exhausted mid-run — see below), but the fixed build is **structurally
confirmed `NONE`** by static inspection.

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
| Fixed | *(pending re-run)* | — | — | — | ⏳ quota hit; structurally confirmed `NONE` |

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

## Run 2 — fixed build (pending re-run)

**Command**
```
python cfg_agent.py --weakness samples/log_telemetry_fixed.exe
```

The run reached the OpenRouter **daily free-model limit** before producing a verdict:

```
[retry] RateLimitError: Error code: 429 - Rate limit exceeded: free-models-per-day ...
ERROR: your OpenRouter account hit its daily limit for free models. It resets daily.
```

This is an account quota (50 requests/day, shared across all free models, resets midnight
UTC), not a tool error — the fixed build simply explored many CRT functions (the usual
pattern when there is no dangerous-named finding to home in on) and ran out of budget.
**Re-run after the quota resets to capture the verdict.**

**Structural confirmation that the fixed build is `NONE`.** The argument setup for the
`wnsprintfA` call in `log_telemetry` (`0x4014b0`), read statically:

```
0x4014c0  mov dword ptr [esp + 8], 0x404000   ; format arg = constant "%s" in .rdata
0x4014bc  mov dword ptr [esp + 0xc], eax       ; eax = [ebp+8] = msg, passed as a plain arg
0x4014c8  mov dword ptr [esp + 4], 0x100       ; count (bounded)
```

The format argument (`[esp+8]`) is the **constant** `0x404000`, with the user input moved
to `[esp+0xc]` as an ordinary argument. There is no tainted format string and no overflow,
so the expected verdict is `NONE`.

---

## Conclusion

On the vulnerable build, weakness mode produced a HIGH-confidence **format string** finding,
correctly identifying `wnsprintfA`'s format argument as attacker-controlled and tracing it
to `argv[1]` through the caller, while noting the call is bounded (not an overflow). The
fixed build is structurally confirmed to pass a constant format string and awaits one model
run (quota permitting) to record the `NONE` verdict.
