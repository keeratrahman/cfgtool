/*
 * ground_cmd_elf_vuln.c  --  INTENTIONALLY VULNERABLE.  FOR EDUCATION ONLY.
 *
 * Simulated mission-control / ground-station command dispatcher for an embedded
 * Linux node. A command packet is uplinked over a link (recv) and dispatched.
 * The protocol, the packet format, and the behaviour are all MADE UP for a
 * static-analysis demo. This is NOT real mission-control software, the protocol
 * is not a real one, and it must never be used to operate any equipment.
 *
 * FILE FORMAT: this sample is built to a 32-bit x86 **ELF object** (.o) with
 * clang -- the binary format used across embedded Linux / RTOS / ground systems.
 * It is the ELF counterpart of the PE sample handle_telemetry_packet_vuln.c:
 * the dangerous calls (recv, sprintf, system) stay named via ELF relocations, so
 * detection is name-based, exactly as for a PE import table.
 *
 * Weaknesses demonstrated (this build trips TWO real bugs at once):
 *   1. OS command injection (CWE-78): dispatch_ground_cmd() builds a shell
 *      command by interpolating an attacker-controlled field from the uplinked
 *      packet, then passes it to system(). "CMD valve; rm -rf /" runs anything.
 *   2. Stack buffer overflow (CWE-121): the command is built with sprintf (no
 *      size bound) into a fixed 256-byte stack buffer, so a long packet field
 *      overruns it and corrupts the saved return address. Using an *unbounded*
 *      formatter to build a shell string is realistically both bugs at once.
 *      (The PE sample handle_telemetry_packet uses a bounded formatter to show
 *      command injection in isolation; this one shows the common pair.)
 *
 * Fixed counterpart: ground_cmd_elf_fixed.c
 * Build: see samples/Makefile (clang -target i386-unknown-linux-gnu -c)
 */

/* Resolved by the target's libc at link time. In the unlinked .o analyzed here
 * they remain undefined symbols, so each call stays named (elf!system, ...). */
int  system(const char *command);
int  sprintf(char *str, const char *format, ...);
long recv(int fd, void *buf, unsigned long len, int flags);

/* Handle one uplinked command packet of the form "CMD <subsystem>". Runs a local
 * status script for the named subsystem -- by building the command line from the
 * packet's own bytes. This is the bug. */
void dispatch_ground_cmd(const char *packet)
{
    char cmd[256];
    const char *subsystem = packet + 4;               /* operand after "CMD " */
    sprintf(cmd, "status_%s.sh", subsystem);          /* VULN: unbounded (CWE-121) + packet data into command */
    system(cmd);                                      /* VULN: command injection sink (CWE-78) */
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
