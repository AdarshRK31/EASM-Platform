import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from typing import Dict, List


def check_nmap_installed() -> str:
    """
    Check whether Nmap is installed and return its executable path.
    """

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        raise RuntimeError(
            "Nmap is not installed or unavailable in PATH"
        )

    return nmap_path


def run_nmap_scan(target: str, port: int) -> str:
    """
    Run an Nmap service scan against our authorized local lab.
    Return the generated XML output.
    """

    # Restrict this initial implementation to our local lab
    if target != "127.0.0.1":
        raise ValueError("Only the local lab target is allowed")

    if port != 8080:
        raise ValueError("Only port 8080 is allowed in this test")

    # Locate Nmap
    nmap_path = check_nmap_installed()

    # Create a temporary directory for XML output
    with tempfile.TemporaryDirectory() as temp_dir:

        xml_path = f"{temp_dir}/nmap_output.xml"

        # Build the Nmap command
        command = [
            nmap_path,
            "-sV",
            "-p", str(port),
            "-oX", xml_path,
            target
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=60,
                check=False
            )

            if result.returncode != 0:
                raise RuntimeError(
                    "Nmap scan failed: " + result.stderr.strip()
                )

            # Read the generated XML file
            with open(xml_path, "r", encoding="utf-8") as file:
                xml_output = file.read()

            return xml_output

        except subprocess.TimeoutExpired:
            raise RuntimeError("Nmap scan timed out")

        except FileNotFoundError:
            raise RuntimeError("Nmap executable could not be started")



def parse_nmap_xml(xml_output: str) -> List[Dict[str, object]]:
    """
    Parse Nmap XML output and extract host and port information.
    """

    try:
        root = ET.fromstring(xml_output)

    except ET.ParseError as error:
        raise ValueError(f"Invalid Nmap XML output: {error}")

    hosts = []

    # Find every scanned host
    for host in root.findall("host"):

        # Extract IP address
        address_element = host.find("address")

        if address_element is None:
            continue

        ip_address = address_element.get("addr")

        # Extract hostname
        hostname_element = host.find(
            "hostnames/hostname"
        )

        hostname = (
            hostname_element.get("name")
            if hostname_element is not None
            else None
        )

        ports = []

        # Extract port information
        for port_element in host.findall("ports/port"):

            state_element = port_element.find("state")
            service_element = port_element.find("service")

            ports.append({
                "port": int(port_element.get("portid")),
                "protocol": port_element.get("protocol"),
                "state": (
                    state_element.get("state")
                    if state_element is not None
                    else "unknown"
                ),
                "service": (
                    service_element.get("name")
                    if service_element is not None
                    else None
                ),
                "product": (
                    service_element.get("product")
                    if service_element is not None
                    else None
                ),
                "version": (
                    service_element.get("version")
                    if service_element is not None
                    else None
                )
            })

        hosts.append({
            "ip_address": ip_address,
            "hostname": hostname,
            "ports": ports
        })

    return hosts


def scan_network_target(
    target: str,
    port: int
) -> Dict[str, object]:
    """
    Perform a complete network scan and return structured results.
    """

    # Execute Nmap
    xml_output = run_nmap_scan(target, port)

    # Parse the XML output
    hosts = parse_nmap_xml(xml_output)

    # Count discovered ports
    total_ports = sum(
        len(host["ports"])
        for host in hosts
    )

    return {
        "target": target,
        "total_hosts": len(hosts),
        "total_ports": total_ports,
        "hosts": hosts
    }

    