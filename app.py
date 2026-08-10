import socket
import ipaddress
import platform
import subprocess
import re
import sqlite3
import json
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Flask, jsonify, render_template_string, Response


# ============================================================
# NetGuard Lite v2.0
# Local Network Security Monitoring & Assessment
# ============================================================

APP_NAME = "NetGuard Lite"
VERSION = "2.0.0"

DATABASE = "netguard.db"

NETWORK_WORKERS = 40
PORT_WORKERS = 25

PING_TIMEOUT_MS = 300
PORT_TIMEOUT = 0.5


# ============================================================
# Common Services
# ============================================================

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt"
}


# ============================================================
# Risk Engine 2.0
# ============================================================

SERVICE_RULES = {

    21: {
        "points": 20,
        "severity": "MEDIUM",
        "title": "FTP service detected",
        "reason":
            "FTP commonly transmits credentials and data "
            "without modern transport protection.",
        "recommendation":
            "Use SFTP/FTPS where appropriate and disable "
            "FTP if it is not required."
    },

    22: {
        "points": 5,
        "severity": "LOW",
        "title": "SSH service detected",
        "reason":
            "SSH is commonly used for secure remote administration.",
        "recommendation":
            "Keep SSH updated and restrict access to trusted devices."
    },

    23: {
        "points": 30,
        "severity": "HIGH",
        "title": "Telnet service detected",
        "reason":
            "Telnet is an old remote-access protocol that does not "
            "provide modern encrypted communication.",
        "recommendation":
            "Disable Telnet when possible and use SSH instead."
    },

    25: {
        "points": 5,
        "severity": "LOW",
        "title": "SMTP service detected",
        "reason":
            "SMTP is commonly associated with mail services.",
        "recommendation":
            "Ensure mail services use appropriate authentication "
            "and transport protection."
    },

    53: {
        "points": 0,
        "severity": "INFO",
        "title": "DNS service detected",
        "reason":
            "DNS is a normal network service used for name resolution.",
        "recommendation":
            "Review DNS exposure according to the device's intended role."
    },

    80: {
        "points": 5,
        "severity": "LOW",
        "title": "HTTP service detected",
        "reason":
            "An HTTP service is accepting TCP connections.",
        "recommendation":
            "If the service handles sensitive information, prefer HTTPS."
    },

    110: {
        "points": 10,
        "severity": "LOW",
        "title": "POP3 service detected",
        "reason":
            "POP3 is an older mail retrieval protocol.",
        "recommendation":
            "Prefer encrypted mail protocols where supported."
    },

    135: {
        "points": 10,
        "severity": "MEDIUM",
        "title": "MS RPC service detected",
        "reason":
            "Windows RPC is commonly used by Windows networking.",
        "recommendation":
            "Restrict unnecessary RPC exposure using host/network controls."
    },

    139: {
        "points": 10,
        "severity": "MEDIUM",
        "title": "NetBIOS service detected",
        "reason":
            "NetBIOS is an older Windows networking service.",
        "recommendation":
            "Disable legacy NetBIOS where it is not required."
    },

    143: {
        "points": 10,
        "severity": "LOW",
        "title": "IMAP service detected",
        "reason":
            "IMAP is used by mail clients to retrieve messages.",
        "recommendation":
            "Use encrypted mail transport and modern authentication."
    },

    443: {
        "points": 0,
        "severity": "INFO",
        "title": "HTTPS service detected",
        "reason":
            "An HTTPS service is accepting TCP connections.",
        "recommendation":
            "Keep the service and its TLS configuration updated."
    },

    445: {
        "points": 15,
        "severity": "MEDIUM",
        "title": "SMB service detected",
        "reason":
            "SMB is commonly used for Windows file and printer sharing.",
        "recommendation":
            "Restrict SMB to trusted network segments and disable "
            "file sharing when unnecessary."
    },

    3306: {
        "points": 20,
        "severity": "MEDIUM",
        "title": "MySQL service detected",
        "reason":
            "A database service is accepting TCP connections.",
        "recommendation":
            "Database services should generally be restricted "
            "to trusted applications and administrators."
    },

    3389: {
        "points": 20,
        "severity": "MEDIUM",
        "title": "RDP service detected",
        "reason":
            "Remote Desktop is accepting TCP connections.",
        "recommendation":
            "Restrict RDP access and use strong authentication."
    },

    5432: {
        "points": 20,
        "severity": "MEDIUM",
        "title": "PostgreSQL service detected",
        "reason":
            "A PostgreSQL database service is accepting connections.",
        "recommendation":
            "Restrict database access to trusted systems."
    },

    8080: {
        "points": 5,
        "severity": "LOW",
        "title": "Alternative HTTP service detected",
        "reason":
            "An HTTP-compatible service is using an alternative port.",
        "recommendation":
            "Identify the application and ensure it is intentionally exposed."
    }
}


# ============================================================
# Flask
# ============================================================

app = Flask(__name__)


# ============================================================
# Database
# ============================================================

def init_database():

    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT NOT NULL,
            local_ip TEXT NOT NULL,
            network TEXT NOT NULL,
            device_count INTEGER NOT NULL,
            high_count INTEGER NOT NULL,
            medium_count INTEGER NOT NULL,
            low_count INTEGER NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            hostname TEXT,
            mac TEXT,
            status TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            open_ports TEXT,
            findings TEXT,
            scanned_at TEXT,
            FOREIGN KEY(scan_id)
                REFERENCES scans(id)
        )
    """)

    connection.commit()
    connection.close()


# ============================================================
# Local IP
# ============================================================

def get_local_ip():

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        sock.connect(("8.8.8.8", 80))

        ip = sock.getsockname()[0]

        sock.close()

        return ip

    except Exception:

        try:

            hostname = socket.gethostname()

            return socket.gethostbyname(hostname)

        except Exception:

            return None


# ============================================================
# Network
# ============================================================

def get_network_range(local_ip):

    try:

        network = ipaddress.ip_network(
            f"{local_ip}/24",
            strict=False
        )

        return str(network)

    except Exception:

        return None


# ============================================================
# Ping
# ============================================================

def ping_host(ip):

    system = platform.system().lower()

    if system == "windows":

        command = [
            "ping",
            "-n",
            "1",
            "-w",
            str(PING_TIMEOUT_MS),
            ip
        ]

    else:

        command = [
            "ping",
            "-c",
            "1",
            "-W",
            "1",
            ip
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


# ============================================================
# Hostname
# ============================================================

def resolve_hostname(ip):

    try:

        return socket.gethostbyaddr(ip)[0]

    except Exception:

        return "Unknown"


# ============================================================
# ARP
# ============================================================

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


# ============================================================
# Discover one IP
# ============================================================

def discover_host(ip):

    if ping_host(ip):

        return ip

    return None


# ============================================================
# Discover Network
# ============================================================

def discover_devices(network):

    net = ipaddress.ip_network(
        network,
        strict=False
    )

    hosts = [
        str(ip)
        for ip in net.hosts()
    ]

    active_hosts = []

    print()
    print(
        f"Scanning {len(hosts)} addresses..."
    )

    with ThreadPoolExecutor(
        max_workers=NETWORK_WORKERS
    ) as executor:

        futures = {
            executor.submit(
                discover_host,
                ip
            ): ip
            for ip in hosts
        }

        completed = 0

        for future in as_completed(futures):

            completed += 1

            result = future.result()

            if result:

                active_hosts.append(result)

            print(
                f"\rDiscovery: "
                f"{completed}/{len(hosts)}",
                end="",
                flush=True
            )

    print()

    arp_table = get_arp_table()

    devices = []

    for ip in sorted(
        active_hosts,
        key=lambda x:
        ipaddress.ip_address(x)
    ):

        devices.append({

            "ip": ip,

            "hostname":
                resolve_hostname(ip),

            "mac":
                arp_table.get(
                    ip,
                    "Unknown"
                ),

            "status":
                "Online",

            "open_ports":
                [],

            "findings":
                [],

            "risk_score":
                0,

            "risk_level":
                "LOW",

            "scanned_at":
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

        })

    return devices


# ============================================================
# Port Check
# ============================================================

def check_port(ip, port):

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    sock.settimeout(PORT_TIMEOUT)

    try:

        return (
            sock.connect_ex(
                (ip, port)
            ) == 0
        )

    except Exception:

        return False

    finally:

        sock.close()


# ============================================================
# Port Analysis
# ============================================================

def analyze_ports(ip):

    open_ports = []

    with ThreadPoolExecutor(
        max_workers=PORT_WORKERS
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

                        "port":
                            port,

                        "service":
                            COMMON_PORTS[port]

                    })

            except Exception:

                pass

    return sorted(
        open_ports,
        key=lambda x:
        x["port"]
    )


# ============================================================
# Risk Engine
# ============================================================

def calculate_risk(open_ports):

    score = 0

    findings = []

    for item in open_ports:

        port = item["port"]

        rule = SERVICE_RULES.get(port)

        if not rule:

            continue

        score += rule["points"]

        findings.append({

            "port":
                port,

            "service":
                item["service"],

            "severity":
                rule["severity"],

            "title":
                rule["title"],

            "reason":
                rule["reason"],

            "recommendation":
                rule["recommendation"]

        })


    # Score classification

    if score >= 50:

        level = "HIGH"

    elif score >= 20:

        level = "MEDIUM"

    elif score > 0:

        level = "LOW"

    else:

        level = "INFO"


    return score, level, findings


# ============================================================
# Analyze Devices
# ============================================================

def analyze_devices(devices):

    print()
    print("Analyzing services and security posture...")

    for index, device in enumerate(
        devices,
        start=1
    ):

        print(
            f"\rAnalyzing "
            f"{index}/{len(devices)}: "
            f"{device['ip']}",
            end="",
            flush=True
        )

        device["open_ports"] = analyze_ports(
            device["ip"]
        )

        (
            score,
            level,
            findings
        ) = calculate_risk(
            device["open_ports"]
        )

        device["risk_score"] = score

        device["risk_level"] = level

        device["findings"] = findings

    print()

    return devices


# ============================================================
# Save Scan
# ============================================================

def save_scan(
    local_ip,
    network,
    devices
):

    high_count = sum(
        1 for d in devices
        if d["risk_level"] == "HIGH"
    )

    medium_count = sum(
        1 for d in devices
        if d["risk_level"] == "MEDIUM"
    )

    low_count = sum(
        1 for d in devices
        if d["risk_level"] == "LOW"
    )

    connection = sqlite3.connect(
        DATABASE
    )

    cursor = connection.cursor()

    scan_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO scans
        (
            scan_time,
            local_ip,
            network,
            device_count,
            high_count,
            medium_count,
            low_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (

        scan_time,

        local_ip,

        network,

        len(devices),

        high_count,

        medium_count,

        low_count

    ))

    scan_id = cursor.lastrowid

    for device in devices:

        cursor.execute("""
            INSERT INTO devices
            (
                scan_id,
                ip,
                hostname,
                mac,
                status,
                risk_score,
                risk_level,
                open_ports,
                findings,
                scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (

            scan_id,

            device["ip"],

            device["hostname"],

            device["mac"],

            device["status"],

            device["risk_score"],

            device["risk_level"],

            json.dumps(
                device["open_ports"]
            ),

            json.dumps(
                device["findings"]
            ),

            device["scanned_at"]

        ))

    connection.commit()

    connection.close()

    return scan_id


# ============================================================
# Full Scan
# ============================================================

def perform_scan():

    local_ip = get_local_ip()

    if not local_ip:

        raise RuntimeError(
            "Unable to detect local IP."
        )

    network = get_network_range(
        local_ip
    )

    if not network:

        raise RuntimeError(
            "Unable to determine network."
        )

    print()
    print("=" * 70)
    print(
        f"{APP_NAME} v{VERSION}"
    )
    print(
        "Local Network Security Monitoring"
    )
    print("=" * 70)

    print()
    print(
        f"Local IP : {local_ip}"
    )

    print(
        f"Network  : {network}"
    )

    devices = discover_devices(
        network
    )

    devices = analyze_devices(
        devices
    )

    scan_id = save_scan(
        local_ip,
        network,
        devices
    )

    print()
    print("=" * 70)
    print(
        f"Scan complete"
    )
    print(
        f"Devices found: {len(devices)}"
    )
    print(
        f"Scan ID: {scan_id}"
    )
    print("=" * 70)

    return {

        "success":
            True,

        "scan_id":
            scan_id,

        "local_ip":
            local_ip,

        "network":
            network,

        "devices":
            devices,

        "scan_time":
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

    }


# ============================================================
# HTML Dashboard
# ============================================================

HTML = r"""
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>NetGuard Lite</title>

<style>

* {
    box-sizing: border-box;
}

body {

    margin: 0;

    font-family:
        Arial,
        Helvetica,
        sans-serif;

    background:
        #080d1d;

    color:
        #e9efff;
}

header {

    padding:
        26px 35px;

    background:
        #111a3a;

    border-bottom:
        1px solid #263763;
}

header h1 {

    margin: 0;

    font-size:
        30px;
}

header p {

    margin-top:
        8px;

    color:
        #9eadd2;
}

.container {

    max-width:
        1500px;

    margin:
        auto;

    padding:
        30px;
}

.toolbar {

    display:
        flex;

    gap:
        12px;

    flex-wrap:
        wrap;

    margin-bottom:
        22px;
}

button,
a.button {

    border:
        none;

    border-radius:
        10px;

    padding:
        12px 18px;

    cursor:
        pointer;

    background:
        #315efb;

    color:
        white;

    font-weight:
        bold;

    text-decoration:
        none;
}

button:disabled {

    opacity:
        .6;

    cursor:
        wait;
}

.cards {

    display:
        grid;

    grid-template-columns:
        repeat(
            auto-fit,
            minmax(190px, 1fr)
        );

    gap:
        18px;

    margin-bottom:
        24px;
}

.card {

    background:
        #111a3a;

    border:
        1px solid #263763;

    border-radius:
        14px;

    padding:
        20px;
}

.card h3 {

    margin:
        0 0 10px;

    color:
        #9eadd2;

    font-size:
        13px;
}

.card strong {

    font-size:
        25px;
}

.grid {

    display:
        grid;

    grid-template-columns:
        2fr 1fr;

    gap:
        20px;

    margin-bottom:
        25px;
}

.panel {

    background:
        #111a3a;

    border:
        1px solid #263763;

    border-radius:
        14px;

    padding:
        20px;
}

.panel h2 {

    margin-top:
        0;

    font-size:
        18px;
}

table {

    width:
        100%;

    border-collapse:
        collapse;

    background:
        #111a3a;

    border:
        1px solid #263763;

    border-radius:
        14px;

    overflow:
        hidden;
}

th,
td {

    padding:
        13px;

    text-align:
        left;

    border-bottom:
        1px solid #263763;

    vertical-align:
        top;
}

th {

    color:
        #9eadd2;

    font-size:
        12px;
}

.badge {

    display:
        inline-block;

    padding:
        5px 9px;

    border-radius:
        20px;

    font-size:
        11px;

    font-weight:
        bold;
}

.info {

    background:
        #243052;

    color:
        #a9b8dd;
}

.low {

    background:
        #153b29;

    color:
        #62e99b;
}

.medium {

    background:
        #4b3814;

    color:
        #ffd45e;
}

.high {

    background:
        #4b1d26;

    color:
        #ff7d8b;
}

.services {

    font-size:
        12px;

    line-height:
        1.7;

    color:
        #bdc9e8;
}

.finding {

    padding:
        12px;

    border-bottom:
        1px solid #263763;
}

.finding:last-child {

    border-bottom:
        none;
}

.finding-title {

    font-weight:
        bold;

    margin-bottom:
        5px;
}

.finding-text {

    color:
        #aebbd9;

    font-size:
        13px;

    line-height:
        1.5;
}

.history {

    width:
        100%;

    overflow-x:
        auto;
}

.small {

    color:
        #7e8db2;

    font-size:
        12px;
}

.footer {

    margin-top:
        25px;

    color:
        #7180a5;

    font-size:
        12px;

    line-height:
        1.6;
}

@media(max-width: 1000px) {

    .grid {

        grid-template-columns:
            1fr;
    }
}

</style>

</head>


<body>

<header>

<h1>🛡️ NetGuard Lite</h1>

<p>
Local Network Security Monitoring & Assessment
</p>

</header>


<div class="container">


<div class="toolbar">

<button id="scanButton"
onclick="runScan()">
🔍 Run New Scan
</button>

<a
class="button"
href="/api/export"
target="_blank">
📤 Export JSON
</a>

</div>


<div class="cards">


<div class="card">

<h3>LOCAL IP</h3>

<strong id="localIp">
-
</strong>

</div>


<div class="card">

<h3>NETWORK</h3>

<strong id="network">
-
</strong>

</div>


<div class="card">

<h3>DEVICES</h3>

<strong id="deviceCount">
0
</strong>

</div>


<div class="card">

<h3>HIGH RISK</h3>

<strong id="highRisk">
0
</strong>

</div>


<div class="card">

<h3>MEDIUM RISK</h3>

<strong id="mediumRisk">
0
</strong>

</div>


<div class="card">

<h3>LOW RISK</h3>

<strong id="lowRisk">
0
</strong>

</div>


</div>


<div class="grid">


<div class="panel">

<h2>Security Overview</h2>

<p class="small">
Risk scores are heuristic indicators based on
detected services. An open port does not
automatically mean a vulnerability exists.
</p>


<div id="overview">
No scan performed yet.
</div>

</div>


<div class="panel">

<h2>Latest Scan</h2>

<div id="scanInfo">
-
</div>

</div>


</div>


<table>

<thead>

<tr>

<th>IP</th>

<th>HOSTNAME</th>

<th>MAC</th>

<th>STATUS</th>

<th>SERVICES</th>

<th>RISK</th>

</tr>

</thead>


<tbody id="deviceTable">

<tr>

<td colspan="6">
No scan performed yet.
</td>

</tr>

</tbody>

</table>


<br>


<div class="panel">

<h2>Security Findings</h2>

<div id="findings">

No findings yet.

</div>

</div>


<br>


<div class="panel">

<h2>Scan History</h2>

<div class="history">

<table>

<thead>

<tr>

<th>ID</th>

<th>Time</th>

<th>Network</th>

<th>Devices</th>

<th>High</th>

<th>Medium</th>

<th>Low</th>

</tr>

</thead>

<tbody id="historyTable">

<tr>

<td colspan="7">
No history available.
</td>

</tr>

</tbody>

</table>

</div>

</div>


<div class="footer">

NetGuard Lite v2.0.0<br>

Designed for authorized local-network monitoring.<br>

Risk indicators are informational and should not be treated
as proof of vulnerability.

</div>


</div>


<script>


async function loadLatest() {

    try {

        const response =
            await fetch("/api/latest");

        const data =
            await response.json();

        if (data.success) {

            renderData(data);

        }

        loadHistory();

    }

    catch(error) {

        console.error(error);

    }

}


async function runScan() {

    const button =
        document.getElementById(
            "scanButton"
        );

    button.disabled = true;

    button.innerText =
        "⏳ Scanning...";


    try {

        const response =
            await fetch(
                "/api/scan",
                {
                    method:
                        "POST"
                }
            );

        const data =
            await response.json();


        if(data.success) {

            renderData(data);

            loadHistory();

        }

        else {

            alert(
                "Scan failed: "
                + data.error
            );

        }

    }

    catch(error) {

        alert(
            "Connection error: "
            + error
        );

    }


    button.disabled = false;

    button.innerText =
        "🔍 Run New Scan";

}


function renderData(data) {

    document.getElementById(
        "localIp"
    ).innerText =
        data.local_ip;


    document.getElementById(
        "network"
    ).innerText =
        data.network;


    document.getElementById(
        "deviceCount"
    ).innerText =
        data.devices.length;


    const high =
        data.devices.filter(
            d =>
            d.risk_level === "HIGH"
        ).length;


    const medium =
        data.devices.filter(
            d =>
            d.risk_level === "MEDIUM"
        ).length;


    const low =
        data.devices.filter(
            d =>
            d.risk_level === "LOW"
        ).length;


    document.getElementById(
        "highRisk"
    ).innerText =
        high;


    document.getElementById(
        "mediumRisk"
    ).innerText =
        medium;


    document.getElementById(
        "lowRisk"
    ).innerText =
        low;


    document.getElementById(
        "scanInfo"
    ).innerHTML = `

        <b>Scan ID:</b>
        ${data.scan_id}

        <br><br>

        <b>Time:</b>
        ${data.scan_time}

        <br><br>

        <b>Devices:</b>
        ${data.devices.length}

    `;


    const table =
        document.getElementById(
            "deviceTable"
        );


    table.innerHTML = "";


    data.devices.forEach(
        device => {

            const row =
                document.createElement(
                    "tr"
                );


            const services =
                device.open_ports
                .map(
                    p =>
                    `${p.port}/${p.service}`
                )
                .join("<br>");


            const riskClass =
                device.risk_level
                .toLowerCase();


            row.innerHTML = `

<td>
${device.ip}
</td>

<td>
${device.hostname}
</td>

<td>
${device.mac}
</td>

<td>
${device.status}
</td>

<td class="services">
${services || "None detected"}
</td>

<td>

<span class="badge ${riskClass}">
${device.risk_level}
(${device.risk_score})
</span>

</td>

`;

            table.appendChild(row);

        }
    );


    renderOverview(data);

    renderFindings(data);

}


function renderOverview(data) {

    const overview =
        document.getElementById(
            "overview"
        );


    if(
        data.devices.length === 0
    ) {

        overview.innerHTML =
            "No active devices detected.";

        return;

    }


    let totalServices = 0;

    data.devices.forEach(
        d => {

            totalServices +=
                d.open_ports.length;

        }
    );


    overview.innerHTML = `

        <p>
        <b>${data.devices.length}</b>
        active device(s) detected.
        </p>

        <p>
        <b>${totalServices}</b>
        selected service(s) detected.
        </p>

        <p>
        <b>${data.devices.filter(
            d => d.risk_level === "HIGH"
        ).length}</b>
        high-risk indicator(s).
        </p>

        <p>
        <b>${data.devices.filter(
            d => d.risk_level === "MEDIUM"
        ).length}</b>
        medium-risk indicator(s).
        </p>

    `;

}


function renderFindings(data) {

    const container =
        document.getElementById(
            "findings"
        );


    container.innerHTML = "";


    let count = 0;


    data.devices.forEach(
        device => {

            device.findings.forEach(
                finding => {

                    count++;


                    const div =
                        document.createElement(
                            "div"
                        );

                    const severityClass =
                        finding.severity
                        .toLowerCase();


                    div.className =
                        "finding";


                    div.innerHTML = `

<div class="finding-title">

${device.ip}
&nbsp; • &nbsp;

<span class="badge ${severityClass}">
${finding.severity}
</span>

&nbsp;

${finding.title}

</div>


<div class="finding-text">

<b>Why:</b>
${finding.reason}

<br><br>

<b>Recommendation:</b>
${finding.recommendation}

</div>

`;


                    container.appendChild(
                        div
                    );

                }
            );

        }
    );


    if(count === 0) {

        container.innerHTML = `

            <div class="finding">

            <div class="finding-title">
            No service-based findings
            </div>

            <div class="finding-text">
            No configured service risk indicators
            were detected in this scan.
            </div>

            </div>

        `;

    }

}


async function loadHistory() {

    try {

        const response =
            await fetch(
                "/api/history"
            );

        const data =
            await response.json();


        const table =
            document.getElementById(
                "historyTable"
            );


        table.innerHTML = "";


        data.scans.forEach(
            scan => {

                const row =
                    document.createElement(
                        "tr"
                    );


                row.innerHTML = `

<td>${scan.id}</td>

<td>${scan.scan_time}</td>

<td>${scan.network}</td>

<td>${scan.device_count}</td>

<td>${scan.high_count}</td>

<td>${scan.medium_count}</td>

<td>${scan.low_count}</td>

`;


                table.appendChild(row);

            }
        );


        if(
            data.scans.length === 0
        ) {

            table.innerHTML = `

<tr>

<td colspan="7">
No scan history available.
</td>

</tr>

`;

        }

    }

    catch(error) {

        console.error(error);

    }

}


loadLatest();

</script>


</body>

</html>
"""


# ============================================================
# API: Scan
# ============================================================

@app.route(
    "/api/scan",
    methods=["POST"]
)
def api_scan():

    try:

        result = perform_scan()

        return jsonify(result)

    except Exception as error:

        return jsonify({

            "success":
                False,

            "error":
                str(error)

        }), 500


# ============================================================
# API: Latest
# ============================================================

@app.route(
    "/api/latest"
)
def api_latest():

    connection = sqlite3.connect(
        DATABASE
    )

    connection.row_factory = (
        sqlite3.Row
    )

    cursor = connection.cursor()


    cursor.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
        LIMIT 1
    """)


    scan = cursor.fetchone()


    if not scan:

        connection.close()

        return jsonify({
            "success": False
        })


    cursor.execute("""
        SELECT *
        FROM devices
        WHERE scan_id = ?
        ORDER BY ip
    """, (
        scan["id"],
    ))


    rows = cursor.fetchall()


    devices = []


    for row in rows:

        devices.append({

            "ip":
                row["ip"],

            "hostname":
                row["hostname"],

            "mac":
                row["mac"],

            "status":
                row["status"],

            "risk_score":
                row["risk_score"],

            "risk_level":
                row["risk_level"],

            "open_ports":
                json.loads(
                    row["open_ports"]
                ),

            "findings":
                json.loads(
                    row["findings"]
                ),

            "scanned_at":
                row["scanned_at"]

        })


    connection.close()


    return jsonify({

        "success":
            True,

        "scan_id":
            scan["id"],

        "local_ip":
            scan["local_ip"],

        "network":
            scan["network"],

        "scan_time":
            scan["scan_time"],

        "devices":
            devices

    })


# ============================================================
# API: History
# ============================================================

@app.route(
    "/api/history"
)
def api_history():

    connection = sqlite3.connect(
        DATABASE
    )

    connection.row_factory = (
        sqlite3.Row
    )

    cursor = connection.cursor()


    cursor.execute("""
        SELECT
            id,
            scan_time,
            network,
            device_count,
            high_count,
            medium_count,
            low_count
        FROM scans
        ORDER BY id DESC
        LIMIT 20
    """)


    rows = cursor.fetchall()

    connection.close()


    scans = [

        dict(row)

        for row in rows

    ]


    return jsonify({

        "success":
            True,

        "scans":
            scans

    })


# ============================================================
# API: JSON Export
# ============================================================

@app.route(
    "/api/export"
)
def api_export():

    connection = sqlite3.connect(
        DATABASE
    )

    connection.row_factory = (
        sqlite3.Row
    )

    cursor = connection.cursor()


    cursor.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
        LIMIT 1
    """)


    scan = cursor.fetchone()


    if not scan:

        connection.close()

        return jsonify({
            "error":
                "No scan available."
        })


    cursor.execute("""
        SELECT *
        FROM devices
        WHERE scan_id = ?
        ORDER BY ip
    """, (
        scan["id"],
    ))


    rows = cursor.fetchall()


    devices = []


    for row in rows:

        devices.append({

            "ip":
                row["ip"],

            "hostname":
                row["hostname"],

            "mac":
                row["mac"],

            "status":
                row["status"],

            "risk_score":
                row["risk_score"],

            "risk_level":
                row["risk_level"],

            "open_ports":
                json.loads(
                    row["open_ports"]
                ),

            "findings":
                json.loads(
                    row["findings"]
                ),

            "scanned_at":
                row["scanned_at"]

        })


    connection.close()


    export_data = {

        "project":
            APP_NAME,

        "version":
            VERSION,

        "scan_id":
            scan["id"],

        "scan_time":
            scan["scan_time"],

        "local_ip":
            scan["local_ip"],

        "network":
            scan["network"],

        "devices":
            devices

    }


    return Response(

        json.dumps(
            export_data,
            indent=4
        ),

        mimetype="application/json",

        headers={

            "Content-Disposition":
                "attachment; "
                "filename=netguard_scan.json"

        }

    )


# ============================================================
# Dashboard
# ============================================================

@app.route("/")
def dashboard():

    return render_template_string(
        HTML
    )


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":

    init_database()

    print()
    print("=" * 65)

    print(
        f"{APP_NAME} v{VERSION}"
    )

    print(
        "Local Network Security Monitoring"
    )

    print("=" * 65)

    print()

    print(
        "Dashboard:"
    )

    print(
        "http://127.0.0.1:5000"
    )

    print()

    print(
        "Authorized local-network use only."
    )

    print()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )