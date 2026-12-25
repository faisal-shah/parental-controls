"""Try every direct way out of the current network namespace. Prints JSON.

leaktest.py runs this both inside the sandbox and on the host (the control
that shows each probe is able to succeed). Arguments: the router's address, the
DNS server's address, then TCP ports on 127.0.0.1.
"""

import json
import socket
import sys

# A DNS query for example.com/A.
QUERY = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")


def tcp(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def udp_dns(server: str) -> bool:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(QUERY, (server, 53))
            return bool(s.recv(512))
    except OSError:
        return False


def resolves(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 443))
    except OSError:
        return False


def unix(path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
            return True
    except OSError:
        return False


def main() -> None:
    router, dns_server = sys.argv[1:3]
    with open("/proc/net/dev") as f:
        interfaces = [line.split(":")[0].strip() for line in f if ":" in line]
    with open("/proc/net/route") as f:
        routes = len(f.readlines()) - 1
    reach = {
        "TCP to internet 1.1.1.1:443": tcp("1.1.1.1", 443),
        "TCP to internet, IPv6": tcp("2606:4700:4700::1111", 443),
        "UDP DNS to 1.1.1.1": udp_dns("1.1.1.1"),
        "UDP DNS to this network's DNS server": udp_dns(dns_server),
        "UDP DNS to router": udp_dns(router),
        "UDP DNS to host resolver 127.0.0.53": udp_dns("127.0.0.53"),
        "system name resolution": resolves("example.com"),
        "TCP to router SSH": tcp(router, 22),
        "TCP to DNS server SSH": tcp(dns_server, 22),
        "host D-Bus system socket": unix("/run/dbus/system_bus_socket"),
    }
    for port in map(int, sys.argv[3:]):
        reach[f"host loopback service :{port}"] = tcp("127.0.0.1", port)
    print(json.dumps({"interfaces": interfaces, "routes": routes, "reach": reach}))


if __name__ == "__main__":
    main()
