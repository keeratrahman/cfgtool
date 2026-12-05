/*
 * log_telemetry_vuln.c  --  INTENTIONALLY VULNERABLE.  FOR EDUCATION ONLY.
 *
 * Simulated mission-control "telemetry logger". The message format and the
 * behaviour are MADE UP for a static-analysis demo. This is NOT real software
 * and must never be used in an actual control or logging system.
 *
 * Weakness demonstrated: format string (CWE-134).
 *   log_telemetry() passes an attacker-controlled string as the FORMAT argument
 *   of wnsprintfA(). Format specifiers in the input (%x, %s, %n, ...) are then
 *   interpreted -- an attacker can read process memory off the stack, and some
 *   runtimes allow %n to write memory.
 *
 * wnsprintfA (shlwapi) is a bounded, printf-family Windows API, so the ONLY
 * weakness here is the format string -- the fixed-size destination cannot be
 * overflowed. This isolates CWE-134 from any buffer-overflow concern.
 *
 * Fixed counterpart: log_telemetry_fixed.c
 * Build: see samples/Makefile (links -lshlwapi)
 */
#include <windows.h>
#include <shlwapi.h>

/* Format a telemetry line and emit it. The message is used directly as the
 * format string -- this is the bug. */
void log_telemetry(const char *msg)
{
    char line[256];
    wnsprintfA(line, sizeof line, msg);   /* VULN: attacker-controlled format string */
    OutputDebugStringA(line);
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 1;
    log_telemetry(argv[1]);
    return 0;
}
