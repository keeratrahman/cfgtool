/*
 * valve_fw_vuln.c  --  INTENTIONALLY VULNERABLE.  FOR EDUCATION ONLY.
 *
 * Simulated PLC "valve control" FIRMWARE routine, written freestanding (no
 * libc) so it builds to a flat code image the way embedded / industrial
 * firmware actually ships -- Intel HEX / raw binary, NOT a Windows PE. The
 * device, the command format, and the behaviour are all MADE UP for a
 * static-analysis demo. This is NOT real firmware and must never run on any
 * physical equipment.
 *
 * Weakness demonstrated: stack buffer overflow (CWE-121), visible
 * STRUCTURALLY. The copy is a hand-written loop with no length bound, so a
 * static-analysis tool can flag it from the instructions alone -- there is no
 * library symbol (strcpy, etc.) to rely on, which is the realistic situation
 * for firmware images that carry no import table.
 *
 * Fixed counterpart: valve_fw_fixed.c
 * Build: see samples/Makefile (firmware rule: -ffreestanding -nostdlib -> .hex)
 */

/* Apply a valve command: copy the NUL-terminated operand into a fixed field,
 * then return a checksum of it (the checksum keeps the copy from being
 * optimized away). The copy loop has no bound -- this is the bug. */
int valve_apply(const char *operand)
{
    char valve_id[16];
    int i = 0;
    while (operand[i] != 0) {        /* VULN: no bound against sizeof(valve_id) == 16 */
        valve_id[i] = operand[i];
        i++;
    }
    valve_id[i] = 0;

    int sum = 0;
    for (int j = 0; j < i; j++)
        sum += (unsigned char)valve_id[j];
    return sum;
}
