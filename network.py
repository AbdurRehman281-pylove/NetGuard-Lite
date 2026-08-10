import socket
import ipaddress
import platform
import subprocess
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed


MAX_WORKERS = 40


def get_local_ip():
    try:
        hostname = socket.gethostname()
        return socket.gethostbyname(hostname)
    except socket.error:
        return None


def get_network_range(local_ip):
    if not local_ip:
        return None

    try:
        network = ipaddress.ip_network(
            f"{local_ip}/24",
            strict=False
        )
        return str(network)

    except ValueError:
        return None


def ping(ip):
    """
    Check whether a host responds to ping.
    """

    system = platform.system().lower()

    if system == "windows":

        command = [
            "ping",
            "-n", "1",
            "-w", "300",
            str(ip)
        ]

    else:

        command = [
            "ping",
            "-c", "1",
            "-W", "1",
            str(ip)
        ]

    try:

        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        return result.returncode == 0

    except Exception:
        return False


def resolve_hostname(ip):

    try:
        return socket.gethostbyaddr(ip)[0]

    except socket.herror:
        return "Unknown"

    except socket.gaierror:
        return "Unknown"


def get_arp_table():

    arp_data = {}

    if platform.system().lower() != "windows":
        return arp_data

    try:

        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True
        )

        pattern = re.compile(
            r"(\d+\.\d+\.\d+\.\d+)\s+"
            r"([0-9a-fA-F-]{17})"
        )

        for line in result.stdout.splitlines():

            match = pattern.search(line)

            if match:

                ip = match.group(1)
                mac = match.group(2).upper()

                arp_data[ip] = mac

    except Exception:
        pass

    return arp_data


def scan_host(ip):

    """
    Scan one host.
    This function is executed in parallel.
    """

    if ping(ip):
        return ip

    return None


def discover_devices(network):

    devices = []

    net = ipaddress.ip_network(
        network,
        strict=False
    )

    hosts = [str(ip) for ip in net.hosts()]

    print(f"Scanning {len(hosts)} addresses...")
    print(f"Parallel workers: {MAX_WORKERS}")

    active_hosts = []

    # Parallel network discovery
    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(scan_host, ip): ip
            for ip in hosts
        }

        completed = 0

        for future in as_completed(futures):

            completed += 1

            result = future.result()

            if result:
                active_hosts.append(result)

            print(
                f"\rProgress: {completed}/{len(hosts)}",
                end="",
                flush=True
            )

    print()

    # Get MAC addresses after discovery
    arp_table = get_arp_table()

    # Build device information
    for ip in sorted(
        active_hosts,
        key=lambda x: ipaddress.ip_address(x)
    ):

        device = {

            "ip": ip,

            "hostname": resolve_hostname(ip),

            "mac": arp_table.get(
                ip,
                "Unknown"
            ),

            "status": "Online",

            "scanned_at":
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
        }

        devices.append(device)

    return devices