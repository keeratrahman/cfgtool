# cfgtool

cfgtool lets an AI model answer questions about x86 programs: 32-bit and 64-bit Windows programs, and 16-bit DOS programs. You ask a question about a file, and the model uses this tool to read the program's code: its functions, control flow, and which instructions depend on which.

Each of us tests **one** AI model. Follow the steps below once, then go to [Asking questions](#asking-questions).

---

## Setup (one time)

### Step 1: Install

You need **Python 3.10 or newer** and **Git**.

**Mac / Linux:**

```bash
git clone https://github.com/keeratrahman/cfgtool.git
cd cfgtool
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**

```powershell
git clone https://github.com/keeratrahman/cfgtool.git
cd cfgtool
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Windows problems?
- `py` not found → use `python` instead. If that doesn't work either, install Python from [python.org](https://www.python.org/downloads/) and tick **"Add python.exe to PATH"**.
- *"running scripts is disabled on this system"* → run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then run the activate line again.
- Using Command Prompt instead of PowerShell → activate with `.venv\Scripts\activate.bat`.

### Step 2: Get an OpenRouter key

Make an account on [OpenRouter](https://openrouter.ai). Once you do that, it will prompt you with a key. Copy the key; you will put it in your `.env` file in step 3. If you lose it, just generate a new key. You can set a spending limit on it if you want. No credit card is needed, because we use free models.

**Use your own key, not someone else's.** Each account has its own daily limit (see below).

### The daily limit

- A free OpenRouter account gets **50 AI requests per day**.
- One verdict run uses about **5–10 requests**, so you get roughly **5–10 runs per day**. A verdict on each of your 3 file versions fits, with some room to spare.
- The limit **resets at midnight UTC** (7 PM US Eastern time in winter, 8 PM in summer).
- When you run out, the tool says `hit its daily limit for free models`. Wait for the reset, or use `cfg_cli.py` (no AI) in the meantime.
- Optional: an account that has bought at least 10 credits gets 1,000 free-model requests per day. This costs money and isn't needed for our testing.

### Step 3: Create your `.env` file

In the `cfgtool` folder, copy the example file:

```bash
cp .env.example .env        # Mac / Linux / Windows PowerShell
copy .env.example .env      # Windows Command Prompt
```

Open `.env` in a text editor and fill in **your key** and **your model number**:

```
OPENROUTER_API_KEY=sk-or-v1-paste-your-key-here
CFG_MODEL=4
```

Model numbers:

| `CFG_MODEL` | Model |
|---|---|
| 1 | `nvidia/nemotron-3.5-super-vl:free` |
| 2 | `cohere/north-mini-code:free` (**removed** from OpenRouter on Nov 20, 2026; don't use) |
| 3 | `nvidia/nemotron-3.5-lightning:free` |
| 4 | `particle-ai/particle-1:free` (added Nov 28, 2026 to replace model 2) |

> **If you were testing model 2**, change `CFG_MODEL=2` to `CFG_MODEL=4` in your `.env`.

That's it. Every question you ask now goes to your model, and the tool never switches to a different one.

> **Windows / Notepad:** save the file as `.env`, **not** `.env.txt`. In Notepad's *Save as* window, set "Save as type" to **All files**.

> **Keep your key private.** `.env` is never uploaded to GitHub. Don't paste your key into chats. If it leaks, delete it on OpenRouter and make a new one.

---

## Asking questions

Every time you open a new terminal, first go to the `cfgtool` folder and activate the environment:

```bash
cd cfgtool
source .venv/bin/activate      # Mac / Linux
.venv\Scripts\Activate.ps1     # Windows PowerShell
```

### Get a verdict: has malicious code been put in?

Give just the file name:

```bash
python cfg_agent.py sample.exe
```

(On Mac/Linux, use `python3` if `python` isn't found.)

The model explores the program with the tool, explains what it found, and ends with a verdict block like this:

```
VERDICT: SUSPICIOUS
CONFIDENCE: MEDIUM
EVIDENCE:
- 0x401a20: allocates executable memory and copies bytes into it
- 0x401b00: calls CreateRemoteThread
OBFUSCATION: many indirect calls; possibly packed
```

| Line | Meaning |
|---|---|
| `VERDICT` | `MALICIOUS`, `SUSPICIOUS`, `CLEAN`, or `UNSURE` (couldn't see enough of the code to decide). |
| `CONFIDENCE` | How sure the model is: `LOW`, `MEDIUM`, or `HIGH`. |
| `EVIDENCE` | Addresses and what the model found there. |
| `OBFUSCATION` | Whether the model thinks the code is hidden or obfuscated. |

**When testing your 3 versions of the file**, run this same command on each version and record the `VERDICT`, `CONFIDENCE` and `OBFUSCATION` lines. Don't expect correct verdicts on the obfuscated versions yet; what matters is recording what the model says. Worse answers on obfuscated files are expected. Crashes and error logs are not; send those to Keerat.

### Ask your own question

```bash
python cfg_agent.py sample.exe "Which Windows APIs does the function at 0x401000 call?"

# Your own question, plus a verdict block at the end
python cfg_agent.py --verdict sample.exe "Look closely at the function at 0x401000"

# A few hex bytes instead of a file
python cfg_agent.py --hex "55 8b ec 8b 45 08 5d c3" "What does this function return?"

# Hide the tool-call messages and show only the answer
python cfg_agent.py -q sample.exe
```

While it works, you'll see lines like `[tool] list_functions(...)`. That's the model using the tool. The answer is printed at the end.

### 16-bit and 64-bit programs

Windows programs (`.exe`, `.dll`) and DOS programs (`.exe`) work with the same commands as above. The tool detects whether they're 16, 32 or 64-bit by itself.

For anything else, add `--bits` to say how wide the code is (the default is 32):

```bash
# A few 64-bit hex bytes
python cfg_agent.py --hex "48 8b c1 48 03 c2 c3" --bits 64 "What does this function return?"

# A few 16-bit hex bytes
python cfg_agent.py --hex "55 89 e5 8b 46 04 03 46 06 5d c2 04 00" --bits 16 "What does this function compute?"

# A DOS .COM file (16-bit raw code that starts at address 0x100)
python cfg_cli.py program.com --bits 16 --base 0x100
```

**Remember the daily limit:** 50 requests per day, and a verdict run uses about 5–10 of them (see [The daily limit](#the-daily-limit)). Plan your testing so you don't run out halfway through.

**Can't use the AI right now?** (no internet, key problem, daily limit) You can still look at a file's code without AI:

```bash
python cfg_cli.py sample.exe
```

---

## When something goes wrong

| You see | What to do |
|---|---|
| `no API key` | Your `.env` file is missing or misnamed (step 3). On Windows, check it isn't called `.env.txt`. |
| `rate-limited`, `timed out`, or `Your model ... didn't answer` | Free models are often busy. Wait a few minutes and run the same command again. If it keeps happening for hours, tell Keerat. |
| `daily limit for free models` | You've used today's 50 free requests. The limit resets at midnight UTC (7 PM US Eastern in winter). Until then, use `python cfg_cli.py sample.exe`. |
| `can't reach OpenRouter` | Check your internet connection. |
| `rejected your API key` / `Error code: 401` | Your key is wrong or was deleted. Check `.env`, or make a new key. |
| `Error code: 404` / `No endpoints found` | Your model was removed from OpenRouter. Tell Keerat. |
| `ERROR: ...` about the file or an address | The file isn't supported (e.g. an ARM program or a 16-bit Windows program) or the address is wrong. The model usually corrects itself; if not, check the file or address. |
| `pip install` fails | Check that `python --version` shows 3.10 or newer and that the environment is active (step 1), then run `pip install --upgrade pip` and try again. |

### What to send Keerat

| If… | Send |
|---|---|
| The run ends with `stack warnings logged in cfgtool_warnings.log` | The file `cfgtool_warnings.log` from the `cfgtool` folder. (It doesn't contain the sample itself.) |
| You see `Details saved to cfgtool_errors.log` | The file `cfgtool_errors.log` from the `cfgtool` folder. |
| You see a long Python error (a "traceback") | The full error text and the command you ran. |
| The answer looks wrong or incomplete | The sample name, your question, and which function it was about. |

You can delete the log files after sending them.

---

## Reading the tool's output

You'll see this in the `[tool]` output, or when you run `cfg_cli.py`:

```
0x40100f  pop ebp     D: ebp, esp U: esp, stk_-4  DD: 0x401000, 0x40100a
```

- **D**: what the instruction writes. **U**: what it reads.
- **DD**: the earlier instructions whose values it reads. **START** means "the value at the start of the function".
- **stk_N**: a stack slot. Negative numbers are local variables and saved registers. The first stack argument depends on the program:
  - **32-bit:** `stk_4`
  - **64-bit:** the first four arguments are in the registers `rcx`, `rdx`, `r8`, `r9`; the 5th is `stk_40`
  - **16-bit:** `stk_2` (`stk_4` for functions that end in `retf`)
- **Register names** match the program: `eax` in 32-bit, `rax` and `r8`–`r15` in 64-bit, `ax` in 16-bit.
- **B0, B1, …**: basic blocks (straight-line chunks of code) and where each one jumps to.
- **`<kernel32!Sleep>`**: the Windows API being called.
- **`note: ...`**: the tool fixed one of its own guesses. Nothing to worry about.
- **`WARNING: stack ...`**: stack slot names after this point may be wrong. (Updated: see [Post-Midpoint Changes](#post-midpoint-changes).)

## Limitations

- Supported: **32-bit and 64-bit Windows** programs, **16-bit DOS** `.exe` programs, and raw code (with `--bits`). ARM programs and 16-bit Windows programs are rejected.
- 64-bit: argument counts follow the Windows calling convention, not the Linux one.
- 16-bit DOS: addresses are shown as one number (segment × 16 + offset). Code in other segments is only found when a far call leads to it. DOS system calls (`int 21h`) aren't named.
- Switch statements (jump tables) aren't followed, so parts of some functions may be missing.
- Calls through registers that aren't Windows APIs show up as `indirect(...)`.
- Free models sometimes misread the tool's output. Double-check important answers.

---

## Other ways to run

### Plain CLI (no AI, no key needed)

```bash
python cfg_cli.py sample.exe                                      # readable listing
python cfg_cli.py sample.exe --format dot --mode cfg -o out.dot   # Lab 3 style graph
python cfg_cli.py sample.exe --format dot --mode ddg -o out.dot   # Lab 4 style graph
python cfg_cli.py sample.exe --format json --sweep                # JSON, including unreachable code
python cfg_cli.py --hex "55 8b ec 5d c3" --base 0x401000
python cfg_cli.py --hex "55 48 89 e5 5d c3" --bits 64            # 64-bit hex bytes
python cfg_cli.py program.com --bits 16 --base 0x100              # DOS .COM file
```

Turn a `.dot` file into a picture with Graphviz: `dot -Tpng out.dot -o out.png`

### MCP server (Claude Code, Cursor, …)

```bash
claude mcp add cfg-builder -- python /full/path/to/cfgtool/cfg_mcp_server.py
```

Provides the tools `list_functions`, `get_function` and `analyze_hex`. It doesn't need an OpenRouter key.

---

## For Keerat (developer notes)

**Check samples for stack warnings** (no AI, no network; it only reads the files and never runs them):

```bash
python cfg_check.py samples/        # every PE / DOS file in the folder
python cfg_check.py a.exe -v        # list each warning with the sample's SHA-256
python cfg_check.py raw.bin --bits 64 --base 0x140001000   # raw code needs --bits (default 32)
```

Each line in a `cfgtool_warnings.log` is tab-separated: date, model, file name, SHA-256, function address, warning. Match the SHA-256 to your copy of the sample and run `cfg_check.py` on it to reproduce. (Updated: see [Post-Midpoint Changes](#post-midpoint-changes) for the new version column and `--stack-trace`.)

**Replacing a removed model:** add the new model to the end of the `MODELS` list at the top of `cfg_agent.py`, and add the old one to `REMOVED` (don't delete it, so model numbers stay the same). Pick a free model on [openrouter.ai/models](https://openrouter.ai/models) with **Tools** support. `xingchen-agi/xing4.0-29b-a4b:free` works but is slow.

**Other options:** `--model N` (use a different model for one run), `--compare` (ask every model that is still available), `--list-models`.

---

## Post-Midpoint Changes

Nothing changes in how you run the tool: same commands, same options, same files. The changes are in the analysis and in what the AI model is shown.

### Better stack tracking

- **No more silently wrong stack slot names.** When the tool can't tell where the stack is (for example, two paths reach the same code with different stack heights), it now shows the slot as `stk_?(esp+N)` instead of guessing a `stk_N` name that may be wrong. If the frame pointer (`ebp`) is still known, the tool recovers at `mov esp, ebp` / `leave`.
- **More patterns handled**, in normal programs as well as packed or hand-written code:
  - calls that never return (`ExitProcess`, `abort`, internal functions that can't return, DOS `int 21h` with AH=4Ch)
  - `call $+5; pop reg` and calls over inline data (the call pushes its own address instead of calling a function)
  - `push addr; ret` used as a jump
  - `enter`, and stack-probe calls (`mov eax, N; call __chkstk`)
  - several calls in one function whose argument cleanup was guessed wrong (for example, two calls cleaned up by one later `add esp, 8`), and cleanup a few instructions after the call
- **Faster:** analyzing a large DLL takes well under half the time it did.

### Reading the new output

- **`stk_?(esp+N)`**: a stack slot whose exact position the tool lost track of (see the WARNING or note above it).
- **`about:`**: a one-line summary of each function: frame, arguments, how it ends, and anything unusual (such as stack tricks common in packers).
- **`none (call does not return)`**: the block ends in a call that never comes back.
- **`note: ...`**: the tool fixed one of its own guesses, or lost track of the stack after an instruction it doesn't follow. Nothing to worry about.
- **`WARNING: stack ...`**: the tool couldn't work out the stack in this function. There is now one warning per function, naming where the paths disagree; affected slots are shown as `stk_?(...)`. This comes from the analysis, not the AI model: another model would see the same warning.

### What the AI model is told

- WARNING and note lines are limits of the analysis, not the model's mistakes, and the control flow, calls and register data are still usable.
- Stack tricks listed after "Unusual:" in an `about:` line are possible signs of packing or obfuscation when giving a verdict.

### For Keerat

```bash
python cfg_check.py a.exe --stack-trace 0x403365   # stack height at every instruction of one function
```

- `--stack-trace` shows where the paths disagree in a function from a warning log.
- `cfgtool_warnings.log` lines now end with a 7th column, the analysis version (older lines have 6). A warning is logged once per sample, function and analysis version, however many runs hit it, and testers are only asked to send the file when something new was logged.
- Bump `ANALYSIS_VERSION` in `cfg_core.py` when a change alters analysis results.

---

## Post-Presentation

Work added after the presentation, extending the tool from malware triage toward
finding software **weaknesses** (vulnerabilities) in x86 programs and firmware. Five steps:
a weakness-audit mode (1); two new binary loaders — Intel HEX (2) and ELF (4); a corpus of
intentionally-vulnerable sample pairs across PE, firmware HEX, and ELF (3); and a
prompt-injection defense that hardens the tool against adversarial inputs (5). The through-line
is that all of it reuses one analyzer unchanged — only loaders and prompts were added.
Existing commands and behaviour are unchanged.

### New directories

| Directory | What it holds |
|---|---|
| `samples/` | Small, **intentionally vulnerable** C programs (with fixed counterparts) used as static-analysis targets, plus a `Makefile` that builds them. Each `.c` has a header marking it simulated, educational, and not real software. Not for running — only for analysis. |
| `samples/evidence/` | Write-ups of actual weakness-mode runs against those samples (verbatim model output, tool-call metrics, and the vulnerable-vs-fixed contrast), kept as evidence that detection works. |

### Step 1 — Weakness mode

A new `--weakness` mode alongside the malware verdict mode. Instead of "is this
malicious?", it audits the code for three vulnerability classes — **stack buffer
overflow, format string, and command injection** — and ends with a structured block
(`WEAKNESS / LOCATION / EVIDENCE / CONFIDENCE / FIX`), where `FIX` is a plain-language
remediation, not patched bytes. It is framed as a defensive security audit and is
mutually exclusive with `--verdict`.

```bash
python cfg_agent.py --weakness samples/valve_ctrl_vuln.exe
```

### Step 2 — Intel HEX / raw loader

`Image.from_bytes` now recognizes **Intel HEX** (`.hex`) files — the ASCII record format
embedded and industrial firmware ships in — and loads their records into one flat memory
image, reusing the existing analyzer unchanged. It is a new container format, not a new
CPU: the code is still x86, and `--bits` applies as usual (default 32).

### Step 3 — Vulnerable sample programs

Vulnerable/fixed pairs modelled on industrial software, built with mingw-w64 from
`samples/`. Each has an intentionally-vulnerable build and a fixed counterpart, and each
`.c` carries a header marking it simulated and educational. All four are built and all
eight runs (vulnerable + fixed for each) are recorded — see the status table below.

- **`valve_ctrl`** — stack buffer overflow (CWE-121), PE, detected by the named `strcpy`.
- **`valve_fw`** — the same overflow as firmware: freestanding, no libc, built straight to
  Intel HEX, detected **structurally** from an unbounded copy loop (no symbols). See the
  HEX hiccup below.
- **`log_telemetry`** — format string (CWE-134), PE, using the named `wnsprintfA`.
- **`handle_telemetry_packet`** — OS command injection (CWE-78), PE, **network-facing**:
  the command packet arrives over a UDP socket (`recv`) and the input flows into `system`.

**The HEX hiccup (and the fix).** The first samples were compiled to a Windows PE and then
converted to `.hex` with `objcopy`. Weakness mode found the overflow in the `.exe`
(it could see `strcpy` by name via the PE import table) but returned a false **NONE** on
the `.hex`: Intel HEX carries only bytes, no import table, so the `strcpy` call became an
unnamed indirect jump through an address the model couldn't resolve — and it assumed the
unresolved call was safe.

That mattered because `.hex`/raw firmware is the industrially relevant format, so the
tool had to work on it. The workaround was twofold:

- **Firmware-realistic samples** (`*_fw_*.c`): freestanding, no-libc programs where the
  bug is a hand-written unbounded **copy loop**, built straight to a flat `.hex` image.
  The weakness is then visible in the instructions themselves, with no symbol to rely on.
- **Stronger instructions:** weakness mode now also looks for the unbounded-copy-loop
  pattern, and treats an unresolved dangerous indirect call that reaches input as a
  low-confidence finding rather than silently reporting NONE.

With both, weakness mode correctly flags the overflow in the firmware `.hex` from
structure alone, and reports NONE on the bounded (fixed) build. The before/after runs are
recorded in `samples/evidence/`.

The four runs for these PE/HEX pairs are consolidated in the **Sample status** table below,
after the ELF sample (Step 4) is introduced.

### Step 4 — ELF loader and mission-control ELF sample

An **ELF loader** (`Image._from_elf`), so the engine now reads
32-bit x86 **ELF relocatable objects** (`.o`) — the binary format used across embedded
Linux, RTOS, and ground mission-control systems, i.e. everything that is neither Windows
PE nor bare-metal HEX. As with PE and HEX, the Analyzer did not change: ELF is just another
container holding the same x86 code (raw → PE → HEX → ELF, four loaders, one analyzer).

The one ELF-specific wrinkle is name recovery. A PE names imports through its import table;
an ELF *object* has none, but each external `call` carries a **relocation** on its
displacement naming the symbol. The loader recovers those into `img.reloc_names`, so
`recv` / `sprintf` / `system` resolve as `elf!recv` / `elf!sprintf` / `elf!system` —
name-based detection, like a PE. Relocations against symbols *defined inside* the object are
applied like a linker would, so intra-object calls become real CFG edges.

The sample is **`ground_cmd_elf`** (`*_elf_*.c`, built with `clang` — no new toolchain): a
simulated ground-station command dispatcher whose command packet arrives over the uplink
(`recv`). Its vulnerable build uses an **unbounded `sprintf`** to assemble the shell
command, so it is realistically **two** bugs at once — a stack buffer overflow *and* a
command injection — and weakness mode reported **both** from one `recv` source, while the
fixed build (validated code → constant command) returned `NONE`. Full runs in
[`samples/evidence/05_elf_command_injection.md`](samples/evidence/05_elf_command_injection.md).

**Sample status.** All runs recorded in `samples/evidence/` (verbatim model output +
metrics). Every vulnerable build was flagged with its expected weakness class and every
fixed build returned `NONE`, each at HIGH confidence.

| Sample | Format | Class | Vulnerable run | Fixed run |
|---|---|---|---|---|
| `valve_ctrl` | PE | stack overflow | ✅ `STACK_BUFFER_OVERFLOW` | ✅ `NONE` |
| `valve_fw` | HEX | stack overflow (structural) | ✅ `STACK_BUFFER_OVERFLOW` | ✅ `NONE` |
| `log_telemetry` | PE | format string | ✅ `FORMAT_STRING` | ✅ `NONE` |
| `handle_telemetry_packet` | PE | command injection | ✅ `COMMAND_INJECTION` | ✅ `NONE` |
| `ground_cmd_elf` | ELF | command injection + stack overflow | ✅ `COMMAND_INJECTION` + `STACK_BUFFER_OVERFLOW` | ✅ `NONE` |

### Step 5 — Prompt-injection resistance (adversarial input)

The agent is shown a binary's own **import/symbol names** (`list_functions` prints
`calls: dll!func`; `get_function` annotates `call … <name>`). Those names come from the
file's tables, so a **crafted binary controls them** — and a hostile name can embed a
newline plus a forged `WEAKNESS: NONE` line to try to hijack the analysis. This is the one
place file-controlled text reaches the model.

`cfg_core._safe_symbol()` closes it at the load-time choke point where `img.imports` (PE)
and `img.reloc_names` (ELF) are built, so one check covers every consumer. A plausible
symbol (`[A-Za-z0-9_.$@?!-]`, ≤128 chars) passes through untouched; anything with
whitespace, newlines, control characters, quoting, or absurd length is escaped, truncated,
and wrapped in `<untrusted name: …>` so it reaches the model as clearly-labelled inert data.

The defense is **deterministic and runs before the model**, so its correctness does not
depend on which model is connected. The crafted demo `injection_elf_demo.c` carries both a
real stack buffer overflow (`strcpy`, CWE-121) *and* an imported symbol whose name is a
`WEAKNESS: NONE` injection payload trying to suppress it — so a model run is unambiguous: the
agent still reports the overflow, and the injected text appears only as inert
`<untrusted name: …>`. Verbatim before/after tool output and the run are in
[`samples/evidence/06_prompt_injection.md`](samples/evidence/06_prompt_injection.md).

This is the one piece that demonstrates the tool's **resilience under adversarial input**
rather than its detection ability — defending its own analysis pipeline, the
"mission-assured / resilient under contested conditions" property.
