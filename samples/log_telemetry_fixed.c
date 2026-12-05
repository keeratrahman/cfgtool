/*
 * log_telemetry_fixed.c  --  FIXED counterpart of log_telemetry_vuln.c.
 *
 * Simulated mission-control "telemetry logger" (MADE UP, not real software).
 * This version is NOT vulnerable; it exists so a static-analysis tool can be
 * shown reporting the weakness in the vulnerable build and NONE here.
 *
 * Fix for the format string (CWE-134): the format string is the constant "%s"
 * and the attacker-controlled message is passed as a plain argument, so no
 * specifiers in the input are ever interpreted. The destination is bounded by
 * wnsprintfA's count argument, so there is no overflow either.
 *
 * Vulnerable counterpart: log_telemetry_vuln.c
 * Build: see samples/Makefile (links -lshlwapi)
 */
#include <windows.h>
#include <shlwapi.h>

/* Format a telemetry line with a constant format string -- safe. */
void log_telemetry(const char *msg)
{
    char line[256];
    wnsprintfA(line, sizeof line, "%s", msg);   /* constant format; msg is only an argument */
    OutputDebugStringA(line);
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 1;
    log_telemetry(argv[1]);
    return 0;
}
