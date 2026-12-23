from openai import OpenAI
import os
import json
import socket
import ipaddress
import concurrent.futures
import subprocess
import platform
import re

from dotenv import load_dotenv

# ============================================================
# 1. Load environment variables
# ============================================================

load_dotenv()

# ============================================================
# 2. Validate OpenAI API key
# ============================================================

api_key = os.getenv("OPENAI_API_KEY")

if not api_key:
    raise ValueError(
        "OPENAI_API_KEY is missing. "
        "Please add it to your .env file."
    )

# ============================================================
# 3. OpenAI Client
# ============================================================

client = OpenAI(
    api_key=api_key
)

# ============================================================
# 4. Model
# ============================================================

model = "gpt-5-mini"

# ============================================================
# 5. Banner
# ============================================================

print("=" * 75)
print("                    CYBERSENTINEL AI")
print("              LOCAL NETWORK SECURITY AGENT")
print("=" * 75)

print("""
Authorized Home Network / Lab Only

No Nmap installation required.
No VirusTotal API required.
No AbuseIPDB API required.

The scanner operates only against the private
network of this computer.
""")

# ============================================================
# 6. Common ports and services
# ============================================================

COMMON_PORTS = {

    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    515: "LPD Printer",
    631: "IPP Printer",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    8000: "HTTP Alternate",
    8080: "HTTP Proxy/Alternate",
    8443: "HTTPS Alternate"
}

# ============================================================
# 7. Service probes
# ============================================================

def get_service_banner(ip, port):

    sock = None

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(1.0)

        sock.connect(
            (str(ip), port)
        )

        # ----------------------------------------------------
        # HTTP probe
        # ----------------------------------------------------

        if port in [80, 8000, 8080, 8443]:

            request = (
                "HEAD / HTTP/1.0\r\n"
                f"Host: {ip}\r\n"
                "Connection: close\r\n\r\n"
            )

            sock.sendall(
                request.encode(
                    errors="ignore"
                )
            )

        # ----------------------------------------------------
        # SSH / FTP / SMTP / POP3 / IMAP
        # usually provide banners automatically.
        # ----------------------------------------------------

        data = sock.recv(2048)

        if not data:

            return None

        banner = data.decode(
            errors="ignore"
        )

        # ----------------------------------------------------
        # Clean banner
        # ----------------------------------------------------

        banner = banner.replace(
            "\r",
            " "
        ).replace(
            "\n",
            " "
        )

        banner = re.sub(
            r"\s+",
            " ",
            banner
        ).strip()

        if len(banner) > 300:

            banner = banner[:300]

        return banner

    except Exception:

        return None

    finally:

        if sock:

            try:
                sock.close()
            except Exception:
                pass

# ============================================================
# 8. HTTP service information
# ============================================================

def get_http_details(ip, port):

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(1.5)

        sock.connect(
            (str(ip), port)
        )

        request = (
            "HEAD / HTTP/1.0\r\n"
            f"Host: {ip}\r\n"
            "Connection: close\r\n\r\n"
        )

        sock.sendall(
            request.encode()
        )

        data = sock.recv(
            4096
        )

        sock.close()

        response = data.decode(
            errors="ignore"
        )

        server = None

        title = None

        # ----------------------------------------------------
        # Server header
        # ----------------------------------------------------

        server_match = re.search(
            r"Server:\s*([^\r\n]+)",
            response,
            re.IGNORECASE
        )

        if server_match:

            server = server_match.group(
                1
            ).strip()

        # ----------------------------------------------------
        # HTTP status
        # ----------------------------------------------------

        status_match = re.search(
            r"HTTP/\d(?:\.\d)?\s+(\d+)",
            response
        )

        status = None

        if status_match:

            status = status_match.group(
                1
            )

        return {

            "http_status": status,

            "server_header": server

        }

    except Exception:

        return {}

# ============================================================
# 9. Port scanning
# ============================================================

def check_port(ip, port):

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(
            0.35
        )

        result = sock.connect_ex(
            (str(ip), port)
        )

        sock.close()

        if result != 0:

            return None

        service = COMMON_PORTS.get(
            port,
            "Unknown"
        )

        banner = get_service_banner(
            ip,
            port
        )

        http_details = {}

        if port in [
            80,
            8000,
            8080,
            8443
        ]:

            http_details = get_http_details(
                ip,
                port
            )

        return {

            "port": port,

            "service": service,

            "banner": banner,

            "http": http_details

        }

    except Exception:

        return None

# ============================================================
# 10. Hostname lookup
# ============================================================

def get_hostname(ip):

    try:

        hostname = socket.gethostbyaddr(
            str(ip)
        )[0]

        return hostname

    except Exception:

        return "Unknown"

# ============================================================
# 11. Ping host
# ============================================================

def ping_host(ip):

    try:

        if platform.system().lower() == "windows":

            command = [
                "ping",
                "-n",
                "1",
                "-w",
                "500",
                str(ip)
            ]

        else:

            command = [
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                str(ip)
            ]

        result = subprocess.run(

            command,

            stdout=subprocess.DEVNULL,

            stderr=subprocess.DEVNULL,

            timeout=2
        )

        return result.returncode == 0

    except Exception:

        return False

# ============================================================
# 12. Estimate OS
# ============================================================

def estimate_os(ip, open_ports, hostname):

    ports = {
        item["port"]
        for item in open_ports
    }

    hostname_lower = (
        hostname.lower()
        if hostname
        else ""
    )

    # --------------------------------------------------------
    # Windows indicators
    # --------------------------------------------------------

    if (
        445 in ports
        or 139 in ports
        or 3389 in ports
        or 5985 in ports
        or 5986 in ports
    ):

        return {
            "os": "Likely Windows",
            "confidence": "Medium"
        }

    # --------------------------------------------------------
    # SSH indicators
    # --------------------------------------------------------

    if 22 in ports:

        ssh_banner = ""

        for item in open_ports:

            if item["port"] == 22:

                ssh_banner = (
                    item.get("banner")
                    or ""
                ).lower()

        if "ubuntu" in ssh_banner:

            return {
                "os": "Likely Linux / Ubuntu",
                "confidence": "High"
            }

        if "debian" in ssh_banner:

            return {
                "os": "Likely Linux / Debian",
                "confidence": "High"
            }

        if "centos" in ssh_banner:

            return {
                "os": "Likely Linux / CentOS",
                "confidence": "High"
            }

        return {
            "os": "Likely Linux/Unix",
            "confidence": "Medium"
        }

    # --------------------------------------------------------
    # Hostname indicators
    # --------------------------------------------------------

    if (
        "windows" in hostname_lower
        or "desktop" in hostname_lower
        or "laptop" in hostname_lower
    ):

        return {
            "os": "Possibly Windows",
            "confidence": "Low"
        }

    # --------------------------------------------------------
    # Unknown
    # --------------------------------------------------------

    return {
        "os": "Unknown",
        "confidence": "Low"
    }

# ============================================================
# 13. Scan one host
# ============================================================

def scan_host(ip):

    # --------------------------------------------------------
    # First check whether host is reachable
    # --------------------------------------------------------

    reachable = ping_host(
        ip
    )

    # --------------------------------------------------------
    # Even if ping is blocked, we still try TCP ports.
    # --------------------------------------------------------

    open_ports = []

    for port in COMMON_PORTS:

        result = check_port(
            ip,
            port
        )

        if result:

            open_ports.append(
                result
            )

    if not reachable and not open_ports:

        return None

    hostname = get_hostname(
        ip
    )

    os_estimate = estimate_os(
        ip,
        open_ports,
        hostname
    )

    return {

        "ip": str(ip),

        "reachable_by_ping": reachable,

        "hostname": hostname,

        "estimated_os": os_estimate,

        "open_ports": open_ports

    }

# ============================================================
# 14. Detect local IP
# ============================================================

def get_local_ip():

    sock = None

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        sock.connect(
            ("192.0.2.1", 80)
        )

        return sock.getsockname()[0]

    except Exception:

        try:

            hostname = socket.gethostname()

            return socket.gethostbyname(
                hostname
            )

        except Exception:

            return None

    finally:

        if sock:

            try:
                sock.close()
            except Exception:
                pass

# ============================================================
# 15. Determine local network
# ============================================================

def get_private_network():

    local_ip = get_local_ip()

    if not local_ip:

        return None, None

    try:

        ip = ipaddress.ip_address(
            local_ip
        )

    except ValueError:

        return None, None

    if not ip.is_private:

        return None, None

    network = ipaddress.ip_network(
        f"{local_ip}/24",
        strict=False
    )

    return local_ip, network

# ============================================================
# 16. Complete local network scanner
# ============================================================

def local_network_scan():

    print("\n")
    print("=" * 75)
    print("                    NETWORK DISCOVERY")
    print("=" * 75)

    local_ip, network = get_private_network()

    if not local_ip or not network:

        return {

            "status": "error",

            "message":
                "Could not determine a private "
                "local network."

        }

    print(
        f"\n[+] Local IP       : {local_ip}"
    )

    print(
        f"[+] Local Network  : {network}"
    )

    print(
        "[+] Host Discovery : Starting..."
    )

    hosts = list(
        network.hosts()
    )

    if len(hosts) > 254:

        return {

            "status": "error",

            "message":
                "Network is larger than "
                "the permitted /24 scan."

        }

    discovered = []

    # --------------------------------------------------------
    # Parallel host scanning
    # --------------------------------------------------------

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=40
    ) as executor:

        futures = {

            executor.submit(
                scan_host,
                ip
            ): ip

            for ip in hosts

        }

        for future in concurrent.futures.as_completed(
            futures
        ):

            try:

                result = future.result()

                if result:

                    discovered.append(
                        result
                    )

                    print(
                        f"[+] Host: "
                        f"{result['ip']} | "
                        f"OS: "
                        f"{result['estimated_os']['os']} | "
                        f"Ports: "
                        f"{len(result['open_ports'])}"
                    )

            except Exception:

                pass

    discovered.sort(
        key=lambda x:
        ipaddress.ip_address(
            x["ip"]
        )
    )

    print()
    print(
        f"[+] Hosts discovered: "
        f"{len(discovered)}"
    )

    # --------------------------------------------------------
    # Final scanner result
    # --------------------------------------------------------

    return {

        "status": "success",

        "scanner":
            "CyberSentinel Python Network Scanner",

        "local_ip":
            local_ip,

        "network":
            str(network),

        "hosts_discovered":
            len(discovered),

        "hosts":
            discovered

    }

# ============================================================
# 17. AI Tool Definition
# ============================================================

tools = [

    {

        "type": "function",

        "name": "local_network_scan",

        "description": """
Perform an authorized local home/lab network
security assessment.

The tool automatically determines the private
IPv4 network of the computer running this program.

It performs:

- Host discovery
- TCP port scanning of common ports
- Service identification
- Basic service banner detection
- HTTP server header detection
- Hostname lookup
- Basic OS estimation

No Nmap installation is required.

Only the private local network is scanned.
""",

        "strict": True,

        "parameters": {

            "type": "object",

            "properties": {},

            "required": [],

            "additionalProperties": False

        }

    }

]

# ============================================================
# 18. AI System Prompt
# ============================================================

system_prompt = """

You are CyberSentinel AI.

You are a defensive cybersecurity network
analysis agent for authorized home and lab
networks.

==================================================
YOUR TOOL
==================================================

You have one tool:

local_network_scan

Use it when the user asks for:

- Network scanning
- Device discovery
- Host discovery
- Open ports
- Service detection
- Service versions
- OS information
- Network footprinting
- Local network security assessment

The tool automatically determines the user's
private local network.

==================================================
IMPORTANT ACCURACY RULE
==================================================

The scanner is NOT Nmap.

OS detection is an ESTIMATE.

Service version detection depends on whether
the service exposes a banner or HTTP header.

Never present an estimate as confirmed fact.

Use:

"Likely Windows"

"Likely Linux"

"Estimated OS"

"Confidence: Medium"

when appropriate.

==================================================
DO NOT INVENT INFORMATION
==================================================

Never invent:

- IP addresses
- Hostnames
- Open ports
- Services
- Versions
- Operating systems
- Vulnerabilities
- CVEs

If information is unavailable, say:

"Not detected"

or

"Unknown"

==================================================
PORT ANALYSIS
==================================================

An open port does NOT automatically mean
a vulnerability exists.

Explain the difference between:

Open Port

Service

Potential Exposure

Confirmed Vulnerability

==================================================
HIGH-INTEREST SERVICES
==================================================

Pay special attention to:

21 FTP
22 SSH
23 Telnet
135 MS RPC
139 NetBIOS
445 SMB
3389 RDP
5900 VNC
5985 WinRM
5986 WinRM HTTPS
3306 MySQL
1433 Microsoft SQL Server
5432 PostgreSQL

But do not automatically classify these
services as vulnerable.

==================================================
SERVICE VERSION
==================================================

If the scanner returns:

banner

or

HTTP Server header

use that information.

Example:

Open Port:
22

Service:
SSH

Banner:
OpenSSH_...

Then report the observed banner.

If no banner is available:

Version:
Not detected

==================================================
OS ANALYSIS
==================================================

Use the scanner's estimated OS.

Clearly state confidence.

Example:

Estimated OS:
Likely Windows

Confidence:
Medium

Do not claim exact Windows versions unless
the scanner actually provides reliable evidence.

==================================================
CEH MAPPING
==================================================

Map the assessment to:

- Network Footprinting
- Host Discovery
- Port Scanning
- Service Enumeration
- Banner Grabbing
- OS Fingerprinting
- Network Reconnaissance

==================================================
FINAL REPORT
==================================================

Produce this structure:

# CYBERSENTINEL AI

## LOCAL NETWORK SECURITY REPORT

### 1. Network Information

Local IP:
Detected Network:

### 2. Discovery Summary

Hosts Discovered:

### 3. Asset Inventory

For every host:

IP:
Hostname:
Reachable:
Estimated OS:
OS Confidence:

### 4. Open Ports & Services

For every open port:

Port:
Protocol:
Service:
Observed Version/Banner:

### 5. OS Analysis

Summarize the estimated operating systems
and confidence.

### 6. Service Analysis

Explain important services and why they
may deserve security review.

### 7. Security Findings

For each finding:

Finding:
Host:
Port:
Service:
Risk:
Evidence:
Explanation:

Only create findings supported by the scan.

### 8. Network Exposure

Explain the overall attack surface
visible from the scan.

### 9. CEH Mapping

Map the activities to relevant CEH topics.

### 10. Recommendations

Provide defensive recommendations such as:

- Disable unnecessary services
- Restrict management services
- Review SMB exposure
- Avoid Telnet
- Protect RDP
- Use firewalls
- Keep services patched
- Segment sensitive devices

### 11. Overall Assessment

Overall Risk:
Confidence:

Explain the conclusion.

==================================================
SAFETY
==================================================

This tool is intended for authorized
home/lab network assessment.

Do not recommend exploitation,
credential attacks, persistence,
or unauthorized access.

==================================================
IMPORTANT
==================================================

Base the report ONLY on the scanner output.
"""

# ============================================================
# 19. User Request
# ============================================================

user_request = input(
    "\nWhat would you like me to do?"
    "\n\nExamples:"
    "\n  Scan my home network"
    "\n  Find devices on my network"
    "\n  Check open ports"
    "\n  Analyze my local network"
    "\n\n> "
).strip()

# ============================================================
# 20. Validate
# ============================================================

if not user_request:

    print(
        "\nRequest cannot be empty."
    )

    raise SystemExit

# ============================================================
# 21. Conversation
# ============================================================

conversation = [

    {

        "role": "user",

        "content": user_request

    }

]

# ============================================================
# 22. Start Agent
# ============================================================

try:

    response = client.responses.create(

        model=model,

        instructions=system_prompt,

        tools=tools,

        input=conversation,

        store=False

    )

    # ========================================================
    # 23. Agentic Tool Loop
    # ========================================================

    while True:

        tool_called = False

        tool_outputs = []

        # ----------------------------------------------------
        # Preserve model output
        # ----------------------------------------------------

        conversation.extend(
            response.output
        )

        # ----------------------------------------------------
        # Process tool calls
        # ----------------------------------------------------

        for item in response.output:

            if item.type != "function_call":

                continue

            if item.name != "local_network_scan":

                continue

            tool_called = True

            print()
            print(
                "[AI] Selecting local "
                "network scanning tool..."
            )

            # ------------------------------------------------
            # Run local scanner
            # ------------------------------------------------

            scan_result = (
                local_network_scan()
            )

            # ------------------------------------------------
            # Send results to AI
            # ------------------------------------------------

            tool_outputs.append(

                {

                    "type":
                        "function_call_output",

                    "call_id":
                        item.call_id,

                    "output":
                        json.dumps(
                            scan_result
                        )

                }

            )

        # ====================================================
        # 24. Final answer
        # ====================================================

        if not tool_called:

            break

        # ====================================================
        # 25. Add tool result
        # ====================================================

        conversation.extend(
            tool_outputs
        )

        # ====================================================
        # 26. AI analyzes scanner results
        # ====================================================

        response = client.responses.create(

            model=model,

            instructions=system_prompt,

            tools=tools,

            input=conversation,

            store=False

        )

    # ========================================================
    # 27. Final Report
    # ========================================================

    print("\n")
    print("=" * 75)
    print("                 CYBERSENTINEL AI REPORT")
    print("=" * 75)

    print()

    if response.output_text:

        print(
            response.output_text
        )

    else:

        print(
            "No AI response received."
        )

except KeyboardInterrupt:

    print(
        "\n\n[!] Scan cancelled."
    )

except Exception as e:

    print("\n")
    print("=" * 75)
    print("                         ERROR")
    print("=" * 75)

    print()
    print(e)

# ============================================================
# 28. Complete
# ============================================================

print("\n")
print("=" * 75)
print("                    SCAN COMPLETE")
print("=" * 75)


Now give your open ai key:
$env:OPENAI_API_KEY="YOUR OWN KEY"


Run the file
networking sacn agent.py

