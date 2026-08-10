import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


MAX_WORKERS = 30

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy"
}


def check_port(ip, port):
    """
    Check whether a TCP port is accepting connections.
    """

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    sock.settimeout(0.5)

    try:
        result = sock.connect_ex(
            (ip, port)
        )

        return result == 0

    except socket.error:
        return False

    finally:
        sock.close()


def scan_device(ip):
    """
    Scan selected common TCP ports
    on one local-network device.
    """

    open_ports = []

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(
                check_port,
                ip,
                port
            ): port

            for port in COMMON_PORTS
        }

        for future in as_completed(futures):

            port = futures[future]

            try:
                if future.result():

                    open_ports.append({
                        "port": port,
                        "service": COMMON_PORTS[port]
                    })

            except Exception:
                pass

    return sorted(
        open_ports,
        key=lambda item: item["port"]
    )


if __name__ == "__main__":

    ip = input(
        "Enter a local device IP: "
    ).strip()

    print(f"\nAnalyzing {ip}...")
    print("-" * 40)

    results = scan_device(ip)

    if not results:

        print("No selected TCP services detected.")

    else:

        print(
            f"{'PORT':<10}"
            f"{'SERVICE':<20}"
        )

        print("-" * 30)

        for item in results:

            print(
                f"{item['port']:<10}"
                f"{item['service']:<20}"
            )

    print("-" * 40)