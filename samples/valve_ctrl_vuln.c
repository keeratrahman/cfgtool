/*
 * valve_ctrl_vuln.c  --  INTENTIONALLY VULNERABLE.  FOR EDUCATION ONLY.
 *
 * Simulated industrial "valve control" command parser. The device, the
 * command format, and the behaviour are all MADE UP for a static-analysis
 * demo. This is NOT real control software and must never be used to operate
 * any physical equipment.
 *
 * Weakness demonstrated: stack buffer overflow (CWE-121).
 *   valve_ctrl() copies an attacker-controlled command operand into a fixed
 *   16-byte stack buffer using strcpy(), which performs no length check. A
 *   command longer than 15 bytes overflows the buffer and corrupts the stack.
 *
 * Fixed counterpart: valve_ctrl_fixed.c
 * Build: see samples/Makefile
 */
#include <stdio.h>
#include <string.h>

/* Apply a valve command such as "valve_42". The operand is copied into a
 * small fixed buffer with no bounds check -- this is the bug. */
void valve_ctrl(const char *command)
{
    char valve_id[16];
    strcpy(valve_id, command);               /* VULN: unbounded copy into 16-byte stack buffer */
    printf("actuating valve [%s]\n", valve_id);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: valve_ctrl <command>\n");
        return 1;
    }
    valve_ctrl(argv[1]);
    return 0;
}
