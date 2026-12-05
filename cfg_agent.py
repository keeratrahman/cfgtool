#!/usr/bin/env python3
"""Ask a free OpenRouter model a question about a binary; the model calls the CFG tools itself.

Setup:
  pip install -r requirements.txt
  cp .env.example .env        # then put YOUR OpenRouter key in .env

Examples:
  python cfg_agent.py sample.exe                                           # verdict: malicious code?
  python cfg_agent.py sample.exe "What does the entry function do?"        # your own question
  python cfg_agent.py --verdict sample.exe "Look at 0x401000"              # question + verdict
  python cfg_agent.py --model 2 sample.exe "..."                           # model #2 from MODELS
  python cfg_agent.py --compare sample.exe "..."                           # ask every available model
  python cfg_agent.py --hex "55 8b ec 8b 45 08 5d c3" "What does this return?"
  python cfg_agent.py --hex "48 8b c1 48 03 c2 c3" --bits 64 "What does this return?"
  python cfg_agent.py --list-models

--model also accepts any OpenRouter model ID (https://openrouter.ai/models, filter by "Tools").
"""
import argparse
import datetime
import os
import sys
import time

from openai import (APIConnectionError, APIError, APIStatusError, APITimeoutError,
                    AuthenticationError, InternalServerError, OpenAI, RateLimitError)

import cfg_tools
from cfg_core import ANALYSIS_VERSION
from cfg_tools import TOOL_SCHEMAS, dispatch

HERE = os.path.dirname(os.path.abspath(__file__))
WARNING_LOG = os.path.join(HERE, "cfgtool_warnings.log")
DEVELOPER = "Keerat"  # who to send the warning log to

TRANSIENT = (RateLimitError, APITimeoutError, APIConnectionError, InternalServerError)

# Free models with tool-calling support, tested against this tool (Nov 2026).
# Free models come and go on OpenRouter; edit this list if one disappears.
# Keep removed models in the list (and in REMOVED) so the numbers testers use stay the same.
MODELS = [
    "nvidia/nemotron-3.5-super-vl:free",
    "cohere/north-mini-code:free",          # removed from OpenRouter on 2026-11-20
    "nvidia/nemotron-3.5-lightning:free",
    "particle-ai/particle-1:free",          # added 2026-11-28 to replace model 2
]

# Models OpenRouter no longer serves -> date removed. --compare skips them.
REMOVED = {"cohere/north-mini-code:free": "2026-11-20"}


def load_dotenv(path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")):
    """Minimal .env reader (KEY=value lines). Real environment variables win."""
    try:
        with open(path, encoding="utf-8-sig") as f:  # -sig: ignore the BOM Notepad may add
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except FileNotFoundError:
        pass


def resolve_model(m):
    """'1'..'N' pick from MODELS; anything else is used as an OpenRouter model ID."""
    if m and m.isdigit() and 1 <= int(m) <= len(MODELS):
        return MODELS[int(m) - 1]
    return m or MODELS[0]

SYSTEM = """You are a reverse-engineering assistant for x86 code (16, 32 or 64-bit).
You have tools that build control-flow graphs with def/use and data-dependency info.
Rules:
- For a file: call list_functions first, then get_function on the functions you need.
- Addresses are hex strings like "0x401000".
- If a tool returns "ERROR: ...", read it, fix the arguments and try again.
- Lines starting with "WARNING:" or "note:" come from the tool's static analysis, not from you;
  any model gets the same lines. They only mean stack-slot names are uncertain there (shown as
  stk_?(...)): keep using the control flow, calls and register data. Don't blame yourself or
  the model for them. Unusual stack behaviour can itself be a sign of hand-written or
  obfuscated code.
- Each function has an "about:" line (frame, arguments, how it ends, anything unusual).
- Base your answer only on tool output. Cite instruction addresses."""

VERDICT_QUESTION = "Has malicious code been put into this program? Analyze it and give your verdict."

VERDICT_INSTRUCTIONS = """
How to decide:
- Call list_functions, then list_functions again with include_unreachable=true:
  injected code is often not reachable from the normal entry point.
- Look at functions that call Windows APIs used by malware (memory allocation/protection,
  writing to other processes, creating threads or processes, network, registry, files,
  LoadLibrary/GetProcAddress) and inspect them with get_function.
- Signs that code is hidden or obfuscated: many indirect(...) calls or jumps to computed
  addresses, loops that decode or copy bytes and then jump to them, huge functions with many
  dead ends, junk instructions, or almost no code at all where a real program should be.
  Stack tricks listed after "Unusual:" in a function's about line (call/pop reading its own
  address, push/ret used as a jump, esp set directly, paths with different stack heights) are
  common in packers, shellcode and decoders; normal compiled code rarely has them.
  A program that is simply small is NOT obfuscated.
- If you can see the code and nothing in it is malicious, answer CLEAN. Do not call a file
  SUSPICIOUS just because it is small or because you cannot rule everything out.
- If the real code is hidden, that is NOT evidence that the file is clean: answer UNSURE or
  SUSPICIOUS, not CLEAN.
- A Windows API on its own is not evidence: ordinary programs allocate memory, open files and
  load DLLs too. What matters is how it is used (e.g. memory made executable and then jumped
  into, writes into another process, a decoded buffer that is then run).
- A bug or security vulnerability (e.g. a missing bounds check) is not malicious code by
  itself. Mention it, but the verdict is about whether harmful code was put in.
- You have a limited number of tool calls. Inspect the most suspicious functions first, don't
  repeat a call with the same arguments, and answer once you have enough evidence.

What the verdict words mean (use them this way, whatever your own habits are):
- MALICIOUS: you found code that does something harmful and can cite its addresses.
- SUSPICIOUS: you found signs of hidden or harmful behaviour but could not confirm what it does.
- CLEAN: you looked at the code that runs and it only does what an ordinary program does.
- UNSURE: you could not see enough of the real code to decide (hidden, encrypted, or the
  tools failed).
CONFIDENCE: HIGH only if you inspected the relevant functions yourself and the evidence
clearly points one way; LOW if you saw little of the code or ran out of tool calls.
EVIDENCE: use only addresses that appeared in tool output you received; never guess one.
For CLEAN, list the functions you checked and why they look normal.
Write the block as plain text: no code fence, table or bold, exactly one of the listed words
on the VERDICT and CONFIDENCE lines, and nothing after the block.

End your reply with exactly this block (fill in the parts in <>):
VERDICT: <MALICIOUS | SUSPICIOUS | CLEAN | UNSURE>
CONFIDENCE: <LOW | MEDIUM | HIGH>
EVIDENCE:
- <function or instruction address>: <what you found>
OBFUSCATION: <NONE SEEN | what you saw>"""

WEAKNESS_QUESTION = ("This is a defensive security audit: the goal is to find weaknesses so they "
                     "can be fixed. Does this program contain an exploitable software weakness? "
                     "Analyze it and report any stack buffer overflow, format-string, or "
                     "command-injection bug.")

WEAKNESS_INSTRUCTIONS = """
This is a defensive security audit. Identify weaknesses so a developer can remediate them;
report findings and the correct fix, not exploit code.

Look for these three weakness classes only:
- Stack buffer overflow: a copy into a fixed-size stack buffer with no length bound. In
  list_functions, watch the "calls:" list for strcpy, strcat, sprintf, gets, scanf, memcpy and
  read/recv; in get_function, check whether the size/length operand of the copy is a constant
  that fits the frame or comes (via the DD data-dependency lines) from an argument or input.
  A bounded call (strncpy, snprintf with a correct size) is NOT a finding.
  Also flag a hand-written copy LOOP with no bound (common in firmware that has no strcpy): a
  loop that stores bytes into a stack buffer at a growing index -- e.g. "mov byte ptr [reg], al"
  where reg = buffer_base + index -- and increments index while the source byte is non-zero or
  while an attacker-controlled counter has not run out, with NO compare of index against the
  buffer's size. If the loop's only exit is a NUL terminator / input length, it is unbounded.
- Format string: a printf-family call (printf, fprintf, sprintf, snprintf, syslog, and the
  Windows APIs wsprintfA/wnsprintfA) whose FORMAT argument is not a constant string but traces
  back (via DD) to an argument or input buffer. printf("%s", user) is safe; printf(user) is the
  bug. For wsprintf/wnsprintf the format is the argument AFTER the destination (and, for
  wnsprintf, after the count): a non-constant format there is the bug.
- Command injection: a call to system, popen, exec* or WinExec/CreateProcess/ShellExecute whose
  command argument is built from or concatenated with input rather than being a fixed constant.
Use get_function and the def/use + data-dependency (DD) lines to decide whether the dangerous
operand is attacker-controlled. If you can see every operation and they are all bounded or
constant, report NONE.

Raw / firmware images (Intel HEX, raw binary) carry NO import table, so dangerous operations
have no names: they appear as the inline loops above, or as indirect calls ("call dword ptr
[addr]" / indirect(...)) you cannot resolve. Do NOT treat an unresolved call as safe. If such a
call's arguments trace (via DD) to an argument or input buffer and you cannot rule out a
dangerous target, report the most likely class at CONFIDENCE LOW -- not NONE. Unresolvable code
is not evidence of safety; reserve NONE for code whose operations you can actually see.

End your reply with exactly this block (fill in the parts in <>). Repeat the block once per
distinct weakness you find; use WEAKNESS: NONE if you find none:
WEAKNESS: <STACK_BUFFER_OVERFLOW | FORMAT_STRING | COMMAND_INJECTION | NONE>
LOCATION: <function and instruction address, e.g. 0x401000>
EVIDENCE: <the call and why its argument is unsafe, citing addresses>
CONFIDENCE: <LOW | MEDIUM | HIGH>
FIX: <plain-language description of the correct fix, not patched bytes>"""


def _complete(client, model, messages, verbose, waits=(5, 15, 30), tool_choice="auto"):
    """Chat completion with backoff: free models are often rate-limited (429) or slow."""
    for attempt in range(len(waits) + 1):
        try:
            resp = client.chat.completions.create(model=model, messages=messages,
                                                  tools=TOOL_SCHEMAS, tool_choice=tool_choice)
            if resp.choices:
                return resp
            e = RuntimeError("empty response from provider")
        except TRANSIENT as err:
            e = err
        if attempt == len(waits):
            raise e
        if verbose:
            print("[retry] %s: %s; waiting %ds" % (type(e).__name__, str(e)[:80], waits[attempt]),
                  file=sys.stderr)
        time.sleep(waits[attempt])


def run(model, question, max_steps=12, verbose=True, waits=(5, 15, 30), need_verdict=False,
        need_weakness=False):
    client = OpenAI(base_url="https://openrouter.ai/api/v1",
                    api_key=os.environ["OPENROUTER_API_KEY"], timeout=120, max_retries=2)
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": question}]
    for _ in range(max_steps):
        resp = _complete(client, model, messages, verbose, waits)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            answer = msg.content or ""
            if need_verdict and "VERDICT:" not in answer.upper():
                answer = _ask_for_verdict(client, model, messages, answer, verbose, waits)
            elif need_weakness and "WEAKNESS:" not in answer.upper():
                answer = _ask_for_weakness(client, model, messages, answer, verbose, waits)
            return answer
        messages.append({"role": "assistant", "content": msg.content or "",
                         "tool_calls": [{"id": tc.id, "type": "function",
                                         "function": {"name": tc.function.name,
                                                      "arguments": tc.function.arguments or "{}"}}
                                        for tc in msg.tool_calls]})
        for tc in msg.tool_calls:
            if verbose:
                print("[tool] %s(%s)" % (tc.function.name, tc.function.arguments), file=sys.stderr)
            result = dispatch(tc.function.name, tc.function.arguments)
            if verbose:
                print("       -> %d chars%s" % (len(result), ", ERROR" if result.startswith("ERROR") else ""),
                      file=sys.stderr)
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})
    # Out of tool rounds: ask for a final answer based on what it has seen so far.
    if verbose:
        print("[cfgtool] tool-call limit (%d) reached; asking for a final answer" % max_steps,
              file=sys.stderr)
    tail = (" ending with the VERDICT block." if need_verdict else
            " ending with the WEAKNESS block." if need_weakness else ".")
    messages.append({"role": "user", "content": "Stop using tools now and give your final answer" + tail})
    try:
        msg = _complete(client, model, messages, verbose, waits, tool_choice="none").choices[0].message
        answer = msg.content or ""
    except (APIError, RuntimeError):
        answer = ""
    if not answer.strip():
        return "(stopped after %d tool rounds without a final answer)" % max_steps
    if need_verdict and "VERDICT:" not in answer.upper():
        answer = _ask_for_verdict(client, model, messages, answer, verbose, waits)
    elif need_weakness and "WEAKNESS:" not in answer.upper():
        answer = _ask_for_weakness(client, model, messages, answer, verbose, waits)
    return answer


def _ask_for_verdict(client, model, messages, answer, verbose, waits):
    """The model answered without the VERDICT block: ask once more for just the block."""
    if verbose:
        print("[cfgtool] answer had no VERDICT block; asking the model for it", file=sys.stderr)
    messages = messages + [
        {"role": "assistant", "content": answer},
        {"role": "user", "content": "Now give only the final block, in exactly this format:\n"
                                    + VERDICT_INSTRUCTIONS.split("End your reply with exactly this "
                                                                 "block (fill in the parts in <>):\n")[1]}]
    try:
        msg = _complete(client, model, messages, verbose, waits, tool_choice="none").choices[0].message
        block = (msg.content or "").strip()
    except (APIError, RuntimeError):
        block = ""
    if "VERDICT:" in block.upper():
        return answer.rstrip() + "\n\n" + block
    return answer.rstrip() + "\n\nVERDICT: (the model did not give one)"


def _ask_for_weakness(client, model, messages, answer, verbose, waits):
    """The model answered without the WEAKNESS block: ask once more for just the block."""
    if verbose:
        print("[cfgtool] answer had no WEAKNESS block; asking the model for it", file=sys.stderr)
    messages = messages + [
        {"role": "assistant", "content": answer},
        {"role": "user", "content": "Now give only the final block, in exactly this format:\n"
                                    + WEAKNESS_INSTRUCTIONS.split(
                                        "use WEAKNESS: NONE if you find none:\n")[1]}]
    try:
        msg = _complete(client, model, messages, verbose, waits, tool_choice="none").choices[0].message
        block = (msg.content or "").strip()
    except (APIError, RuntimeError):
        block = ""
    if "WEAKNESS:" in block.upper():
        return answer.rstrip() + "\n\n" + block
    return answer.rstrip() + "\n\nWEAKNESS: (the model did not give one)"


NO_AI_HINT = ("Meanwhile you can still analyze files without AI: "
              "python cfg_cli.py FILE  (see README, 'Plain CLI').")


def ask(model, q, max_steps, verbose, waits=(5, 15, 30), need_verdict=False, need_weakness=False):
    """Run one model. Returns (answer, status): status None = ok, 'next' = this model failed
    but another may work, 'stop' = no model will work (key, quota, network)."""
    try:
        return run(model, q, max_steps, verbose, waits, need_verdict, need_weakness), None
    except AuthenticationError:
        return ("ERROR: OpenRouter rejected your API key (401). Check OPENROUTER_API_KEY in .env, "
                "or make a new key on OpenRouter. " + NO_AI_HINT), "stop"
    except APIConnectionError as e:
        if isinstance(e, APITimeoutError):
            return "ERROR: %s timed out." % model, "next"
        return ("ERROR: can't reach OpenRouter. Check your internet connection. " + NO_AI_HINT), "stop"
    except RateLimitError as e:
        if "per-day" in str(e).lower() or "per day" in str(e).lower():
            return ("ERROR: your OpenRouter account hit its daily limit for free models. It resets "
                    "daily. " + NO_AI_HINT), "stop"
        return "ERROR: %s is rate-limited right now (common for :free models)." % model, "next"
    except APIStatusError as e:
        if e.status_code == 402:
            return ("ERROR: OpenRouter says your account needs credits (402). " + NO_AI_HINT), "stop"
        return "ERROR from OpenRouter (%s): %s" % (model, e), "next"
    except (APIError, RuntimeError) as e:
        return "ERROR from OpenRouter (%s): %s" % (model, e), "next"


def main():
    # Windows: never crash when printing characters the console/file encoding can't show
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    load_dotenv()
    p = argparse.ArgumentParser(description="Ask free OpenRouter models about x86 code (16/32/64-bit) using the CFG tools.")
    p.add_argument("args", nargs="*", metavar="[FILE] QUESTION",
                   help="binary file and question (just the question when using --hex)")
    p.add_argument("--hex", help="analyze these hex bytes instead of a file")
    p.add_argument("--bits", type=int, choices=[16, 32, 64],
                   help="code width for --hex or a raw file (default 32); PE and DOS files set their own")
    p.add_argument("--model", default=os.environ.get("CFG_MODEL"),
                   help="1-%d (from MODELS) or an OpenRouter model ID; default: CFG_MODEL in .env, "
                        "else model 1" % len(MODELS))
    p.add_argument("--compare", action="store_true", help="ask every model in MODELS and print all answers")
    p.add_argument("--list-models", action="store_true", help="show the built-in models and exit")
    p.add_argument("--verdict", action="store_true",
                   help="end the answer with a VERDICT block (automatic when no question is given)")
    p.add_argument("--weakness", action="store_true",
                   help="vulnerability mode: look for stack overflow / format-string / command "
                        "injection and end with a WEAKNESS block (mutually exclusive with --verdict)")
    p.add_argument("--max-steps", type=int, default=12)
    p.add_argument("-q", "--quiet", action="store_true", help="don't print tool calls")
    a = p.parse_args()

    if a.verdict and a.weakness:
        p.error("choose one of --verdict or --weakness, not both")
    if a.list_models:
        for k, m in enumerate(MODELS, 1):
            print("%d  %s%s" % (k, m, "  (removed from OpenRouter on %s)" % REMOVED[m] if m in REMOVED else ""))
        return
    if not os.environ.get("OPENROUTER_API_KEY"):
        p.error("no API key: put OPENROUTER_API_KEY=sk-or-... in .env (see .env.example) or export it")
    if a.hex:
        question = " ".join(a.args)
        q = ("Machine code (hex, load address 0x401000, %d-bit; pass bits=%d to analyze_hex): %s\n\n"
             % (a.bits or 32, a.bits or 32, a.hex))
    else:
        if len(a.args) < 1:
            p.error("give a file (and optionally a question), or use --hex")
        if not os.path.isfile(a.args[0]):
            p.error("file not found: %s" % a.args[0])
        question = " ".join(a.args[1:])
        q = "Binary file path: %s\n\n" % os.path.abspath(a.args[0])
        if a.bits:
            q += "If this is a raw (non-PE) file, pass bits=%d to the tools.\n\n" % a.bits
    # no question = "is this malicious?" verdict, unless we're in weakness mode
    a.verdict = a.verdict or (not question and not a.weakness)
    if a.weakness:
        q += (question or WEAKNESS_QUESTION) + WEAKNESS_INSTRUCTIONS
    else:
        q += (question or VERDICT_QUESTION) + (VERDICT_INSTRUCTIONS if a.verdict else "")

    try:
        _main_run(a, q)
    finally:
        flush_warnings("compare" if a.compare else resolve_model(a.model))


def flush_warnings(model):
    """Append this run's new stack warnings to the log (sample SHA-256, never its contents).
    Columns: time, model, file name, sha256, function, message, analysis version. A warning
    already logged for the same sample, function and analysis version is not logged again."""
    if not cfg_tools.WARNINGS:
        return
    seen = set()
    try:
        with open(WARNING_LOG, encoding="utf-8", errors="replace") as f:
            for line in f:
                c = line.rstrip("\n").split("\t")
                if len(c) >= 6:
                    seen.add((c[3], c[4], c[5], c[6] if len(c) > 6 else ""))
    except OSError:
        pass
    new = [(k, fname) for k, fname in cfg_tools.WARNINGS.items()
           if k + (ANALYSIS_VERSION,) not in seen]
    if not new:
        return
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    with open(WARNING_LOG, "a", encoding="utf-8") as f:
        for (sha, func, msg), fname in new:
            f.write("\t".join([stamp, str(model), fname, sha, func, msg, ANALYSIS_VERSION]) + "\n")
    n = len(new)
    sys.stdout.flush()
    print("\n[cfgtool] %d stack warning%s logged in %s. Please send this file to %s."
          % (n, "s" * (n > 1), os.path.basename(WARNING_LOG), DEVELOPER), file=sys.stderr)


def _main_run(a, q):
    verbose = not a.quiet
    if a.compare:
        failed = 0
        live = [(k, m) for k, m in enumerate(MODELS, 1) if m not in REMOVED]
        for k, m in live:
            print("\n===== [%d] %s" % (k, m), flush=True)
            answer, status = ask(m, q, a.max_steps, verbose, need_verdict=a.verdict, need_weakness=a.weakness)
            failed += status is not None
            print(answer, flush=True)
            if status == "stop":
                break
        sys.exit(1 if failed == len(live) or status == "stop" else 0)

    model = resolve_model(a.model)
    if model in REMOVED:
        print("ERROR: %s was removed from OpenRouter on %s. Set CFG_MODEL to another model "
              "(see: python cfg_agent.py --list-models) or ask %s which one to test."
              % (model, REMOVED[model], DEVELOPER), file=sys.stderr)
        sys.exit(1)
    answer, status = ask(model, q, a.max_steps, verbose, need_verdict=a.verdict, need_weakness=a.weakness)
    if status is None:
        print(answer)
        sys.exit(0)
    print(answer, file=sys.stderr)
    if status == "next":  # this model failed; say what to do without switching models
        print("Your model (%s) didn't answer. Free models are often busy: wait a few minutes and "
              "try again. If it keeps failing, tell %s. %s" % (model, DEVELOPER, NO_AI_HINT),
              file=sys.stderr)
    sys.exit(1)


def _crash(exc):
    """Unexpected bug: save the details for the developer instead of dumping a traceback."""
    import traceback
    log = os.path.join(HERE, "cfgtool_errors.log")
    with open(log, "a", encoding="utf-8") as f:
        f.write("=== %s  %s\n" % (datetime.datetime.now().isoformat(timespec="seconds"),
                                   " ".join(sys.argv)))
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=f)
    print("\n[cfgtool] Unexpected error: %s: %s\nDetails saved to %s. Please send this file to %s.\n%s"
          % (type(exc).__name__, exc, os.path.basename(log), DEVELOPER, NO_AI_HINT), file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:  # noqa: BLE001 - last-resort guard so teammates get a clear message
        _crash(e)
