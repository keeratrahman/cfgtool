/*
 * handle_telemetry_packet_fixed.c  --  FIXED counterpart of
 * handle_telemetry_packet_vuln.c.
 *
 * Simulated mission-control command handler (MADE UP, not real software; the
 * protocol is not real). A command packet is received over a UDP socket and
 * dispatched. This version is NOT vulnerable; it exists so a static-analysis
 * tool can be shown reporting the weakness in the vulnerable build and NONE here.
 *
 * NETWORK-FACING: the packet still comes from recv() on a socket.
 *
 * Fix for the OS command injection (CWE-78): the packet selects a command by a
 * fixed numeric CODE, which is validated against an allow-list. Each allowed
 * code maps to a CONSTANT command string, so no attacker-controlled bytes ever
 * reach system(). Unknown codes are rejected.
 *
 * Vulnerable counterpart: handle_telemetry_packet_vuln.c
 * Build: see samples/Makefile (links -lshlwapi -lws2_32)
 */
#include <winsock2.h>
#include <windows.h>

/* Handle one received command packet of the form "CMD <code>", where <code> is
 * a single digit selecting a fixed action. The command passed to system() is
 * always a constant literal chosen by the validated code -- safe. */
void handle_telemetry_packet(const char *packet)
{
    int code = packet[4] - '0';          /* operand after "CMD " */
    const char *cmd;

    if (code == 1)
        cmd = "report_valve.bat";        /* constant */
    else if (code == 2)
        cmd = "report_pump.bat";         /* constant */
    else
        return;                          /* unknown code: do nothing */

    system(cmd);                         /* argument is always a constant literal */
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
    int n = recv(s, packet, sizeof(packet) - 1, 0);
    if (n > 0) {
        packet[n] = 0;
        handle_telemetry_packet(packet);
    }

    closesocket(s);
    WSACleanup();
    return 0;
}
