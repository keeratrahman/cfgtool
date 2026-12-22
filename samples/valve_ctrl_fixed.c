/*
 * valve_ctrl_fixed.c  --  FIXED counterpart of valve_ctrl_vuln.c.
 *
 * Simulated industrial "valve control" command parser (MADE UP, not real
 * control software). This version is NOT vulnerable: it is here so a
 * static-analysis tool can be shown reporting the weakness in the vulnerable
 * build and NONE here.
 *
 * Fix for the stack buffer overflow (CWE-121): the operand is copied with a
 * bounded snprintf() that can never write past the buffer and always leaves
 * it NUL-terminated.
 *
 * Vulnerable counterpart: valve_ctrl_vuln.c
 * Build: see samples/Makefile
 */
#include <stdio.h>

/* Apply a valve command such as "valve_42". The operand is copied into a
 * fixed buffer with an explicit size bound -- safe. */
void valve_ctrl(const char *command)
{
    char valve_id[16];
    snprintf(valve_id, sizeof valve_id, "%s", command);   /* bounded copy */
    valve_id[sizeof valve_id - 1] = '\0';                 /* belt-and-braces NUL */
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
