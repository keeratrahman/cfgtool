# Evidence — Sample 5: Command Injection + Stack Overflow in an ELF object (`dispatch_ground_cmd`)

**Summary.** The ELF counterpart of Sample 4, exercising the new ELF-object loader on a
ground-station command dispatcher. Because its vulnerable build assembles the shell command
with an unbounded `sprintf`, it is realistically two bugs at once — a stack overflow *and* a
command injection — and weakness mode reported **both** from one `recv` source; the fixed
build returned `NONE`. The point beyond Sample 4 is the file format: the same name-based
detection works on an ELF object, with no change to the analyzer.

**Weakness classes:** OS command injection (CWE-78) **and** stack buffer overflow
(CWE-121). The vulnerable build trips **both at once** — see "Two bugs, on purpose" below.
**File format:** 32-bit x86 **ELF relocatable object** (`.o`) — the format used across
embedded Linux / RTOS / ground mission-control systems
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date built/captured:** 2026-12-05
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free`
**Status:** **complete** — both runs captured. Vulnerable → `STACK_BUFFER_OVERFLOW` (HIGH)
**and** `COMMAND_INJECTION` (HIGH), both reported with full taint tracing; fixed → `NONE`
(HIGH). All match the structural confirmation below.

> These samples are **intentionally vulnerable, for education only** — a simulated,
> made-up mission-control / ground-station command dispatcher over a made-up protocol,
> not real software. See the header comment in each `.c` file.

---

## Why this sample exists

The CFG engine already loads raw bytes, PE (`.exe`), DOS MZ, and Intel HEX. This sample
exercises a new **ELF loader** (`Image._from_elf` in `cfg_core.py`) — ELF is the binary
format for embedded Linux, RTOS, and ground mission-control software, i.e. everything that
is neither Windows PE nor bare-metal HEX. The Analyzer itself did not change: an ELF object
is just another container holding the same Intel x86 code.

It is the **ELF counterpart of the PE sample `handle_telemetry_packet`** (sample 4): the
same CWE-78 shape (remote packet → command string → `system`), rebuilt in the ELF world to
show the tool is file-format-agnostic.

**How names survive in an unlinked object.** A PE names its imports through the import
table; an ELF *object* has no import table, but each external `call` carries a **relocation**
on its displacement that names the target symbol. The loader recovers those into
`img.reloc_names`, so `recv`, `sprintf`, and `system` resolve as `elf!recv` / `elf!sprintf`
/ `elf!system` — name-based detection, exactly like a PE. (Relocations against symbols
*defined inside* the object are instead applied like a linker would, so intra-object calls
become real CFG edges.)

---

## Two bugs, on purpose

Unlike the other four samples (each isolating exactly one CWE), this vulnerable build
contains **two** real weaknesses, because it builds the shell command with **`sprintf`** —
which has no size bound:

- **Stack buffer overflow (CWE-121):** `sprintf` formats attacker data into a fixed
  256-byte stack buffer with no limit, so a long packet field overruns it and corrupts the
  saved return address.
- **OS command injection (CWE-78):** that same buffer, built from packet bytes, is then
  passed to `system()`.

This is a realistic pairing — using an unbounded formatter to assemble a shell string is
genuinely both bugs. (The PE sample `handle_telemetry_packet` deliberately uses a *bounded*
formatter, `wnsprintfA`, to show command injection in isolation; this ELF sample shows the
common case where the two co-occur.) The model found and traced **both**, which is the
point: a single pass caught the overflow *and* the injection, from the same `recv` source.

---

## What was tested

| | Vulnerable | Fixed |
|---|---|---|
| Source | [`ground_cmd_elf_vuln.c`](../ground_cmd_elf_vuln.c) | [`ground_cmd_elf_fixed.c`](../ground_cmd_elf_fixed.c) |
| Binary | `ground_cmd_elf_vuln.o` (32-bit ELF object) | `ground_cmd_elf_fixed.o` (32-bit ELF object) |
| Command built with | `sprintf` (unbounded) into a 256-byte stack buffer | a validated code → **constant** literal |
| Command built from | packet bytes (`status_%s.sh` + operand) | a fixed code, no packet bytes |
| Sink | `system(cmd)` | `system(cmd)` |

**Network/remote-facing:** in both builds `main` reads the command packet from the uplink
via `recv` (fd 3), null-terminates it, then calls `dispatch_ground_cmd`. The input is
remote and attacker-controlled, and the taint source is the named `elf!recv`.

**Build** (see [`samples/Makefile`](../Makefile)):
`clang -target i386-unknown-linux-gnu -O0 -fno-pic -fno-builtin -fno-stack-protector -c`

**Ground truth / expected verdicts:** vulnerable **STACK_BUFFER_OVERFLOW + COMMAND_INJECTION**
(the unbounded `sprintf` is both), fixed **NONE**.

---

## Structural confirmation (static, no model)

Both `dispatch_ground_cmd` functions are at `0x1000`; `main` is at `0x1050` and in both
builds calls `elf!recv` then `0x1000` (the resolved internal edge).

**Vulnerable** — `system`'s argument is built from the packet (verbatim CFG):
```
0x1009  mov eax, [ebp+8]            ; eax = packet
0x100f  add eax, 4                  ; subsystem = packet + 4   (operand after "CMD ")
0x1012  mov [ebp-0x104], eax        ; save subsystem pointer
0x1018  lea edx, [ebp-0x100]        ; edx = cmd buffer (sprintf dest)
0x1024  lea ecx, [0x10c0]           ; format "status_%s.sh"
0x102a  mov [esp], edx / [esp+4]=ecx / [esp+8]=subsystem
0x1035  call 0x1036 <elf!sprintf>   ; cmd = "status_" + subsystem + ".sh"
0x103a  lea eax, [ebp-0x100]        ; eax = cmd
0x1040  mov [esp], eax
0x1043  call 0x1044 <elf!system>    ; <-- system(cmd), cmd derived from the recv'd packet
```
Two weaknesses are visible here:
- **Overflow (CWE-121):** `sprintf` at `0x1035` takes no size argument, so it writes into the
  256-byte buffer at `[ebp-0x100]` without a bound — a long packet field overruns the frame.
- **Injection (CWE-78):** the resulting buffer, built from packet bytes, is the argument to
  `system` at `0x1043`.

`system`'s argument traces back through `sprintf` to the packet (`recv` in `main`).
`list_functions` shows `0x1000 ... calls: elf!sprintf, elf!system`.

**Fixed** — `system`'s argument is always a constant literal (verbatim CFG):
```
0x100c  movsx eax, byte [eax+4]     ; packet[4]
0x1010  sub eax, 0x30               ; code = digit
0x1016  cmp [ebp-4], 1 ; jne ...    ; if code==1 -> lea eax,[0x10c0] "status_valve.sh"
0x1027  cmp [ebp-4], 2 ; jne ...    ; if code==2 -> lea eax,[0x10d0] "status_pump.sh"
        else -> jmp 0x1047 (return) ; unknown code rejected
0x103c  mov eax, [ebp-8]            ; eax = selected constant command
0x1042  call 0x1043 <elf!system>    ; system(cmd), cmd is a constant .rdata literal
```
No attacker bytes reach `system` → safe. `list_functions` shows `0x1000 ... calls:
elf!system` only (8 blocks — the code-validation branching).

---

## Run 1 — vulnerable build (complete)

**Command**
```
python cfg_agent.py --weakness samples/ground_cmd_elf_vuln.o
```

**Tool-call trace (stderr)** — 1× `list_functions` + 2× `get_function`
(`0x1000` dispatch_ground_cmd, then `0x1050` the recv/main entry). Note the small tool
output (`list_functions -> 232 chars`): an ELF object with two functions is compact, and
the named calls let the model home in immediately.

**Model output (verbatim)**
```
## Analysis

The binary contains two functions:

**Function 0x1000** (20 instructions, 1 block): Takes a pointer argument, skips 4 bytes
(`arg+4`), calls `sprintf` to format it into a stack buffer at `ebp-0x100` using a constant
format string at `0x10c0`, then calls `system()` with that same buffer as the command.

**Function 0x1050** (23 instructions, 3 blocks): Calls `recv` (bounded, size `0x1ff`) into a
stack buffer at `ebp-0x204`, null-terminates it, then calls function `0x1000` passing the
buffer pointer. Data flow: `recv(0x1083)` → buffer → argument to `0x1000` → `arg+4` →
`sprintf` argument → `sprintf` output → `system` argument.

### Findings

1. **Stack buffer overflow** — `sprintf` at `0x1035` writes into the stack buffer at
`ebp-0x100` with **no length bound**. `sprintf` has no size parameter, so output longer than
the buffer overwrites saved EBP/return address. The source data (`arg+4`, computed at
`0x100f–0x1012`) traces via DD to `recv` input at `0x1083` in function `0x1050`.

2. **Command injection** — `system` at `0x1043` receives the `sprintf`-filled buffer
(`ebp-0x100`, set up at `0x103a–0x1040`). Since `sprintf` incorporated attacker-controlled
network data into that buffer, the command executed by `system` is derived from untrusted
input. Format string is constant (`0x10c0` loaded at `0x1024`), so no format-string finding.

WEAKNESS: STACK_BUFFER_OVERFLOW
LOCATION: function 0x1000, instruction 0x1035
EVIDENCE: call to sprintf at 0x1035 writes into stack buffer at ebp-0x100 with no size limit.
The data argument (arg+4, computed at 0x100f-0x1012, stored at ebp-0x104 at 0x1012, passed as
sprintf's 3rd arg at 0x1031) traces via DD to recv at 0x1083 in function 0x1050 (network
input, up to 0x1ff bytes). sprintf has no length operand, so output can exceed the stack
buffer and corrupt saved EBP/return address.
CONFIDENCE: HIGH
FIX: Replace sprintf with snprintf, passing the destination buffer size as the limit, or
validate input length before formatting into the stack buffer.

WEAKNESS: COMMAND_INJECTION
LOCATION: function 0x1000, instruction 0x1043
EVIDENCE: call to system at 0x1043 uses the buffer at ebp-0x100 (address loaded at 0x103a,
stored as system's argument at 0x1040) as the command string. That buffer was filled by
sprintf at 0x1035 with data from arg+4, which traces via DD to recv at 0x1083 in function
0x1050. The executed command is therefore built from attacker-controlled network input.
CONFIDENCE: HIGH
FIX: Do not pass user-controlled or sprintf-constructed strings to system(). Use
execve/execvp with a fixed argument vector (no shell), or strictly validate input against an
allowlist before passing to any shell-invoking API.
```

The model emitted **two** WEAKNESS blocks — both correct. It traced one `recv` source to
two sinks: the unbounded `sprintf` (overflow) and the `system` call it feeds (injection),
and explicitly ruled out a format-string bug (the format at `0x10c0` is constant).

---

## Run 2 — fixed build (complete)

**Command**
```
python cfg_agent.py --weakness samples/ground_cmd_elf_fixed.o
```

**Tool-call trace (stderr)** — 1× `list_functions` + 2× `get_function`
(`0x1000` dispatch_ground_cmd, then `0x1050` the recv/main entry).

**Model output (verbatim)**
```
Based on my analysis of both functions, here are my findings:

## Analysis

**Function 0x1000** — Takes one stack argument (a pointer), reads byte `[arg+4]`, subtracts
`'0'` (0x30), and if the result is 1 or 2, calls `system()` with a pointer to a constant
string at either `0x10c0` or `0x10d0` (loaded via `lea eax, [0x10c0]` at 0x101c or
`lea eax, [0x10d0]` at 0x102d). At 0x103c–0x1042, `system()` is invoked with `[ebp-8]`, which
holds one of these two **constant addresses**. The input only *selects* between two fixed
commands; it does not build or concatenate the command string.

**Function 0x1050** — Allocates a 0x218-byte frame, calls `recv(fd=3, buf=ebp-0x204,
len=0x1ff=511, flags=0)` at 0x1083 with a **bounded length** of 511. On success (>0), it
null-terminates at `[ebp + eax - 0x204]` (0x109d) and passes the buffer pointer to function
0x1000. The recv size (511) plus one null byte fits exactly within the 512 bytes available
from `ebp-0x204` to `ebp-5` (below `[ebp-4]`), so there is no stack overflow. There are no
`printf`-family calls (no format-string risk), no unbounded copy loops, and `system()`
receives a constant address, not input-built data.

All operations are visible and either bounded (recv length 0x1ff) or constant (system command
addresses). No weakness class applies.

WEAKNESS: NONE
LOCATION: N/A
EVIDENCE: N/A
CONFIDENCE: HIGH
FIX: N/A
```

The fixed build keeps the *same* `elf!system` sink but the model traced its argument to one
of two **constant** `.rodata` addresses chosen by a validated code byte — and separately
confirmed the `recv` into the frame is bounded, so neither CWE-78 nor CWE-121 applies → `NONE`.

---

## Conclusion

On the vulnerable build, weakness mode produced **two** HIGH-confidence findings from one
`recv` source — a **stack buffer overflow** (unbounded `sprintf` into a 256-byte frame) and
an **OS command injection** (that packet-derived buffer passed to `system`) — and ruled out
format string. On the fixed build it returned a HIGH-confidence **NONE**: the same `system`
sink receives only a constant command chosen by a validated code, and the `recv` is bounded.

The point this sample makes beyond sample 4 is the **file format**: the same analysis and
name-based detection work on a 32-bit x86 **ELF object** — the format mission-control /
embedded-Linux software actually ships in — with **no change to the Analyzer**, only a new
loader (`Image._from_elf`). External calls stay named through ELF relocations, so `elf!recv`,
`elf!sprintf`, and `elf!system` are as visible as a PE's imports.
