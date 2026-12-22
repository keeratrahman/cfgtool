/*
 * valve_fw_fixed.c  --  FIXED counterpart of valve_fw_vuln.c.
 *
 * Simulated PLC "valve control" FIRMWARE routine, freestanding (no libc),
 * built to a flat code image (Intel HEX / raw binary) like real embedded
 * firmware. MADE UP, not real firmware. This version is NOT vulnerable; it
 * exists so a static-analysis tool can be shown reporting the weakness in the
 * vulnerable build and NONE here.
 *
 * Fix for the stack buffer overflow (CWE-121): the copy loop is bounded by the
 * destination size, so it can never write past the 16-byte field, and the
 * result is always NUL-terminated.
 *
 * Vulnerable counterpart: valve_fw_vuln.c
 * Build: see samples/Makefile (firmware rule: -ffreestanding -nostdlib -> .hex)
 */

/* Apply a valve command: copy the operand into a fixed field with an explicit
 * bound, then return a checksum of it. Safe. */
int valve_apply(const char *operand)
{
    char valve_id[16];
    int i = 0;
    while (operand[i] != 0 && i < (int)sizeof(valve_id) - 1) {  /* bounded copy */
        valve_id[i] = operand[i];
        i++;
    }
    valve_id[i] = 0;

    int sum = 0;
    for (int j = 0; j < i; j++)
        sum += (unsigned char)valve_id[j];
    return sum;
}
