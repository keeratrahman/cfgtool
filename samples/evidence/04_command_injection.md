# Evidence — Sample 4: OS Command Injection, network-facing (`handle_telemetry_packet`)

**Weakness class:** OS command injection (CWE-78)
**Tool mode:** `cfg_agent.py --weakness` (defensive weakness audit)
**Date built:** 2026-12-04
**Model:** default model 1 — `nvidia/nemotron-3.5-super-vl:free`
**Status:** **PENDING model run** — built and **structurally confirmed**; both verdicts
await a model run (the daily free-model quota was exhausted on sample 3). The verbatim
output sections below are placeholders to fill after the quota resets.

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

## Run 1 — vulnerable build (TO FILL AFTER QUOTA RESET)

**Command**
```
python cfg_agent.py --weakness samples/handle_telemetry_packet_vuln.exe
```

```
(paste tool-call trace + model output here; expected WEAKNESS: COMMAND_INJECTION, HIGH,
system at 0x4014f2 with argument built via wnsprintfA from the recv'd packet)
```

---

## Run 2 — fixed build (TO FILL AFTER QUOTA RESET)

**Command**
```
python cfg_agent.py --weakness samples/handle_telemetry_packet_fixed.exe
```

```
(paste tool-call trace + model output here; expected WEAKNESS: NONE — system argument is a
constant literal selected by a validated command code)
```

---

## Conclusion (to confirm after the runs)

Expected: a HIGH-confidence **command injection** on the vulnerable build (remote packet
flows through `wnsprintfA` into `system`) and **NONE** on the fixed build (constant command
chosen by a validated code). Structural inspection already supports both; the model runs
remain to record them.
