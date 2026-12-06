# Evidence — Sample 4: OS Command Injection, network-facing (`handle_telemetry_packet`)

**Summary.** A network-facing PE pair: a command packet arrives over a UDP socket (`recv`)
and flows into `system`. The vulnerable build was flagged `COMMAND_INJECTION` (HIGH) by
taint-tracing `recv → wnsprintfA → system`; the fixed build (validated code → constant
command) returned `NONE`. Both builds hit the *same* `system` sink — only the vulnerable one
lets attacker bytes reach its argument, which is exactly what the model distinguished.

**Weakness class:** OS command injection (CWE-78)
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date built:** 2026-12-04 · **Date captured:** 2026-12-05
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free`
**Status:** **complete** — both runs captured. Vulnerable → `COMMAND_INJECTION` (HIGH),
fixed → `NONE` (HIGH). Both verdicts match ground truth and the structural confirmation
below.

> These samples are **intentionally vulnerable, for education only** — a simulated,
> made-up mission-control command handler over a made-up protocol, not real software.
> See the header comment in each `.c` file.

---

## What was tested

| | Vulnerable | Fixed |
|---|---|---|
| Source | [`handle_telemetry_packet_vuln.c`](../handle_telemetry_packet_vuln.c) | [`handle_telemetry_packet_fixed.c`](../handle_telemetry_packet_fixed.c) |
| Binary | `handle_telemetry_packet_vuln.exe` (32-bit PE) | `handle_telemetry_packet_fixed.exe` (32-bit PE) |
| Command built from | packet bytes (`report_%s.bat` + operand) | a validated code → **constant** literal |
| Sink | `system(cmd)` | `system(cmd)` |

**Network-facing:** in both builds `main` opens a UDP socket and `recv()`s the packet
(`ws2_32!recv`), then calls `handle_telemetry_packet`. The input is remote and
attacker-controlled, and the taint source is a named `recv`.

**Build** (see [`samples/Makefile`](../Makefile)):
`i686-w64-mingw32-gcc -O0 -fno-builtin -fno-stack-protector -g0 … -lshlwapi -lws2_32`

**Ground truth / expected verdicts:** vulnerable **COMMAND_INJECTION**, fixed **NONE**.

---

## Structural confirmation (static, no model)

Both `handle_telemetry_packet` functions are at `0x4014b0`.

**Vulnerable** — the `system` argument is built from the packet:
```
0x4014b9  mov eax, [ebp+8]            ; eax = packet
0x4014bc  add eax, 4                  ; name = packet + 4   (operand after "CMD ")
0x4014c5  mov [esp+0xc], eax          ; name -> wnsprintfA arg
0x4014c9  mov [esp+8], 0x404000       ; format "report_%s.bat"
0x4014df  lea eax, [ebp-0x104] ; [esp]=cmd buffer
0x4014e7  call wnsprintfA             ; cmd = "report_" + name + ".bat"
0x4014ef  mov [esp], eax (=cmd) ; 0x4014f2 call system   ; <-- system(cmd), cmd derived from packet
```
`system`'s argument traces back through `wnsprintfA` to the recv'd packet → injection.

**Fixed** — the `system` argument is always a constant literal:
```
0x4014b6  mov eax, [ebp+8]; 0x4014b9 add eax,4; 0x4014bc movzx eax,[eax]  ; code char
0x4014c2  sub eax, 0x30               ; code = digit
0x4014c8  cmp [ebp-8], 1 ; je -> cmd = 0x404000  ("report_valve.bat")
0x4014d7  cmp [ebp-8], 2 ; je -> cmd = 0x404011  ("report_pump.bat")
          else return                 ; unknown code rejected
0x4014ea  call system                 ; system(cmd), cmd is a constant .rdata literal
```
No attacker bytes reach `system` → safe.

---

## Result summary

| Run | Verdict | Confidence | Tool calls | Correct? |
|---|---|---|---|---|
| Vulnerable | `COMMAND_INJECTION` | HIGH | 3 (1 list + 2 get) | ✅ yes |
| Fixed | `NONE` | HIGH | 13 (1 list + 12 get) | ✅ yes |

The vulnerable run needed only 2 `get_function` calls — the named `system` sink plus one
hop to the `recv` source was enough. The fixed run swept 12 functions: with no tainted path
to `system`, the model ruled out every CRT/copy/printf call before concluding `NONE`.

---

## Run 1 — vulnerable build (complete)

**Command**
```
python cfg_agent.py --weakness samples/handle_telemetry_packet_vuln.exe
```

**Tool-call trace (stderr)** — 1× `list_functions` + 2× `get_function`
(`0x4014b0` handle_telemetry_packet, then `0x4014fa` the socket/`recv` entry).

**Model output (verbatim)**
```
## Analysis

The program is a 32-bit PE network telemetry handler. The entry-point flow sets up a socket
(`recv` at **0x4015c7** in function `0x4014fa`), receives up to `0x1ff` bytes from the
network into a stack buffer, null-terminates it, then calls `0x4014b0` passing a pointer to
the received data.

Function `0x4014b0` is where the weakness lives:

- **0x4014b9–0x4014c2**: takes its first argument (the network-received buffer) and adds 4
  to the pointer — skipping the first 4 attacker-controlled bytes.
- **0x4014e2–0x4014e7**: calls `shlwapi!wnsprintfA` with:
  - destination = stack buffer `[ebp-0x104]`
  - count = `0x100` (256) — bounded, fits the frame, so **no stack overflow** here
  - format = constant address `0x404000` — **not** a format-string bug
  - the argument after the format = the attacker-controlled `buffer+4` pointer
- **0x4014ef–0x4014f2**: calls `api-ms-win-crt-runtime-l1-1-0!system` (at `0x402a20`) with
  `[esp] = [ebp-0x104]` — i.e., the formatted string produced by `wnsprintfA`.

So attacker-controlled network data flows: `recv` (0x4015c7) → `0x4014b0` argument →
`wnsprintfA` argument → `system()` (0x4014f2). The formatted string is then executed as a
shell command. Because the user-controlled input is interpolated into the command string
that `system()` runs, an attacker can inject arbitrary shell commands via the telemetry
packet. This is a **command injection** weakness.

WEAKNESS: COMMAND_INJECTION
LOCATION: function 0x4014b0, instruction 0x4014f2 (call to system), with data originating
at recv 0x4015c7 in function 0x4014fa
EVIDENCE: At 0x4014e7 wnsprintfA formats a constant format string (0x404000) but with an
attacker-controlled argument (the received packet buffer + 4 bytes, set up at
0x4014b9–0x4014c2) into stack buffer [ebp-0x104]. Then at 0x4014f2 system() is called with
that same buffer ([esp] = [ebp-0x104]) as the command. The received data comes from
ws2_32!recv at 0x4015c7 into [ebp-0x3a8], null-terminated at 0x4015e0, and passed to
0x4014b0 at 0x4015e9–0x4015ec. Thus network input flows directly into the command executed
by system().
CONFIDENCE: HIGH
FIX: Never pass attacker-controlled data to system(). Remove the system() call entirely, or
replace it with a fixed, hard-coded command executed via a safe API (e.g., CreateProcess
with explicit argument vectors, not a shell command string). If dynamic behavior is
required, validate the input against a strict allow-list of permitted commands/arguments
before any execution, and never concatenate raw input into a command string.
```

The model correctly separated the three classes: it explicitly ruled out stack overflow
(`wnsprintfA` count `0x100`, `recv` length `0x1ff` both bounded) and format string
(`wnsprintfA` format is the constant `0x404000`), isolating the single real defect — the
tainted `recv → wnsprintfA → system` path.

---

## Run 2 — fixed build (complete)

**Command**
```
python cfg_agent.py --weakness samples/handle_telemetry_packet_fixed.exe
```

**Tool-call trace (stderr)** — 1× `list_functions` + 12× `get_function`
(`0x4014b0` handle_telemetry_packet and `0x4014f4` the socket/`recv` entry, then a sweep of
the CRT: `0x402830, 0x402870, 0x401a10, 0x402800, 0x4028b0, 0x4025a0, 0x4028d0, 0x4028c0,
0x401460`).

**Model output (verbatim)**
```
## Analysis Summary

### Command Injection — Function 0x4014b0
This function calls `system()` at **0x4014ea**. However, the command argument is always one
of two **constant strings** stored in the binary's data section:
- If the input byte == 1: command = `0x404000` (constant)
- If the input byte == 2: command = `0x404011` (constant)
- Otherwise: no command is executed

The command is never built from or concatenated with attacker-controlled input. **Not a
finding.**

### Stack Buffer Overflow — Function 0x4014f4
This function calls `recv()` at **0x4015c1** into a stack buffer at `[ebp - 0x3a8]` with a
fixed size of **0x1ff (511 bytes)** — a constant that fits the frame. The received byte
count is bounds-checked (`jle 0x4015eb`), and the null terminator is written at
`buffer + bytes_received`, which is always within bounds since `bytes_received <= 511`.
**Not a finding.**

### Stack Buffer Overflow — Function 0x401a10
This function contains four `memcpy` calls (at 0x401b11, 0x401b75, 0x401c4d, 0x401c9f), but
all use **constant copy sizes** (1, 4, 4, and 2 bytes respectively). There are no unbounded
copy loops. **Not a finding.**

### Format String — Functions 0x402830 / 0x402870
These are internal CRT wrappers around `__stdio_common_vfprintf`. They read the format
string from global state (via pointer `0x403018`), not from user-controlled input. The only
external caller (0x4028d0) passes a **constant format string** (`0x4042c0`). **Not a
finding.**

WEAKNESS: NONE
LOCATION: N/A
EVIDENCE: All potentially dangerous calls (system at 0x4014ea, recv at 0x4015c1, memcpy at
0x401b11/0x401b75/0x401c4d/0x401c9f, vfprintf wrappers at 0x402830/0x402870) use constant
arguments, constant sizes, or constant format strings. No attacker-controlled data reaches
any dangerous function parameter.
CONFIDENCE: HIGH
FIX: N/A — no weaknesses found.
```

Crucially, the model reached `system()` (the *same* named sink as the vulnerable build) but
traced its argument to one of two **constant** `.rdata` strings chosen by a validated code
byte — not to the packet — and returned `NONE`. The only difference between the two builds
is whether packet bytes reach `system`'s argument.

---

## Conclusion

Weakness mode produced a HIGH-confidence **command injection** on the vulnerable build —
tracing the remote `recv` packet through `wnsprintfA` into `system()` — and a
HIGH-confidence **NONE** on the fixed build, where the same `system()` sink only ever
receives a constant command selected by a validated code. Both verdicts match the
structural confirmation above. This is the network-facing sample: the taint source is a real
`ws2_32!recv`, so the finding is a genuine remote-input-to-shell path, not a local one.
