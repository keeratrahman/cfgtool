/*
 * ground_cmd_elf_fixed.c  --  FIXED counterpart of ground_cmd_elf_vuln.c.
 *
 * Simulated mission-control / ground-station command dispatcher for an embedded
 * Linux node (MADE UP, not real software; the protocol is not real). A command
 * packet is uplinked over a link (recv) and dispatched. This version is NOT
 * vulnerable; it exists so a static-analysis tool can be shown reporting the
 * weakness in the vulnerable build and NONE here.
 *
 * FILE FORMAT: 32-bit x86 **ELF object** (.o), built with clang -- the binary
 * format used across embedded Linux / RTOS / ground systems. ELF counterpart of
 * the PE sample handle_telemetry_packet_fixed.c.
 *
 * Fix for the OS command injection (CWE-78): the packet selects a command by a
 * fixed numeric CODE, validated against an allow-list. Each allowed code maps to
 * a CONSTANT command string, so no attacker-controlled bytes ever reach
 * system(). Unknown codes are rejected. The uplink is still remote (recv).
 *
 * Vulnerable counterpart: ground_cmd_elf_vuln.c
 * Build: see samples/Makefile (clang -target i386-unknown-linux-gnu -c)
 */

/* Resolved by the target's libc at link time; undefined symbols in the .o. */
int  system(const char *command);
long recv(int fd, void *buf, unsigned long len, int flags);

/* Handle one uplinked command packet of the form "CMD <code>", where <code> is a
 * single digit selecting a fixed action. The command passed to system() is always
 * a constant literal chosen by the validated code -- safe. */
void dispatch_ground_cmd(const char *packet)
{
    int code = packet[4] - '0';          /* operand after "CMD " */
    const char *cmd;

    if (code == 1)
        cmd = "status_valve.sh";         /* constant */
    else if (code == 2)
        cmd = "status_pump.sh";          /* constant */
    else
        return;                          /* unknown code: do nothing */

    system(cmd);                         /* argument is always a constant literal */
}

int main(void)
{
    char packet[512];
    long n = recv(3, packet, sizeof packet - 1, 0);   /* fd 3 = command uplink (remote) */
    if (n > 0) {
        packet[n] = 0;
        dispatch_ground_cmd(packet);
    }
    return 0;
}
