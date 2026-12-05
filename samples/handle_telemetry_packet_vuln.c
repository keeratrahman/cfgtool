/*
 * handle_telemetry_packet_vuln.c  --  INTENTIONALLY VULNERABLE.  FOR EDUCATION ONLY.
 *
 * Simulated mission-control command handler. A "telemetry/command packet" is
 * received over a UDP socket and dispatched. The protocol, the packet format,
 * and the behaviour are all MADE UP for a static-analysis demo. This is NOT
 * real control software, the protocol is not a real one, and it must never be
 * used to operate any equipment.
 *
 * NETWORK-FACING: the packet comes from recv() on a socket (ws2_32!recv), so
 * the input is remote and attacker-controlled.
 *
 * Weakness demonstrated: OS command injection (CWE-78).
 *   handle_telemetry_packet() builds a shell command by concatenating an
 *   attacker-controlled field from the packet, then passes it to system(). A
 *   packet such as "CMD valve & <any command>" runs arbitrary commands.
 *
 * Fixed counterpart: handle_telemetry_packet_fixed.c
 * Build: see samples/Makefile (links -lshlwapi -lws2_32)
 */
#include <winsock2.h>
#include <windows.h>
#include <shlwapi.h>
#include <stdlib.h>

/* Handle one received command packet of the form "CMD <name>". Runs a local
 * status script for the named subsystem -- by building the command line from
 * the packet's own bytes. This is the bug. */
void handle_telemetry_packet(const char *packet)
{
    char cmd[256];
    const char *name = packet + 4;                       /* operand after "CMD " */
    wnsprintfA(cmd, sizeof cmd, "report_%s.bat", name);  /* VULN: input concatenated into command */
    system(cmd);                                         /* command injection sink */
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 1;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9000);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(s, (struct sockaddr *)&addr, sizeof addr);

    char packet[512];
    int n = recv(s, packet, sizeof(packet) - 1, 0);      /* remote, attacker-controlled input */
    if (n > 0) {
        packet[n] = 0;
        handle_telemetry_packet(packet);
    }

    closesocket(s);
    WSACleanup();
    return 0;
}
