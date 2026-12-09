
import os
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

    # Validate port input
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("Port must be an integer")

    if port < 1 or port > 65535:
        raise ValueError("Port must be between 1 and 65535")

    if port != 8080:
        raise ValueError("Only port 8080 is allowed in this test")

    # Locate Nmap
    nmap_path = check_nmap_installed()

    # Create a temporary directory for XML output
    with tempfile.TemporaryDirectory() as temp_dir:

        xml_path = os.path.join(temp_dir, "nmap_output.xml")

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

            # Check Nmap execution status
            if result.returncode != 0:
                raise RuntimeError(
                    f"Nmap failed with exit code {result.returncode}: "
                    f"{result.stderr.strip()}"
                )

            # Check whether XML output exists
            if not os.path.exists(xml_path):
                raise RuntimeError(
                    "Nmap did not generate an XML output file"
                )

            # Read the generated XML file
            with open(xml_path, "r", encoding="utf-8") as file:
                xml_output = file.read()

            # Reject empty XML output
            if not xml_output.strip():
                raise RuntimeError(
                    "Nmap generated an empty XML output"
                )

            # Validate XML structure
            try:
                root = ET.fromstring(xml_output)

            except ET.ParseError as error:
                raise RuntimeError(
                    f"Nmap generated invalid XML: {error}"
                )

            if root.tag != "nmaprun":
                raise RuntimeError(
                    "Invalid Nmap XML document"
                )

            # Check whether Nmap completed successfully
            finished = root.find("runstats/finished")

            if finished is None:
                raise RuntimeError(
                    "Nmap scan did not finish successfully"
                )

            if finished.get("exit") != "success":
                raise RuntimeError(
                    "Nmap scan was not successful"
                )

            return xml_output

        except subprocess.TimeoutExpired:
            raise RuntimeError(
                "Nmap scan timed out after 60 seconds"
            )

        except FileNotFoundError:
            raise RuntimeError(
                "Nmap executable could not be started"
            )

        except OSError as error:
            raise RuntimeError(
                f"Could not access Nmap output: {error}"
            )


def parse_nmap_xml(xml_output: str) -> List[Dict[str, object]]:
    """
    Parse Nmap XML output and extract host and port information.
    Includes host availability status.
    """

    try:
        root = ET.fromstring(xml_output)

    except ET.ParseError as error:
        raise ValueError(
            f"Invalid Nmap XML output: {error}"
        )

    if root.tag != "nmaprun":
        raise ValueError("Invalid Nmap XML document")

    hosts = []

    # Find every scanned host
    for host in root.findall("host"):

        # Extract all host addresses
        address_elements = host.findall("address")

        # Prefer IPv4, otherwise use the first available address
        ip_address = None

        for address in address_elements:
            if address.get("addrtype") == "ipv4":
                ip_address = address.get("addr")
                break

        if ip_address is None and address_elements:
            ip_address = address_elements[0].get("addr")

        if not ip_address:
            continue

        # Extract host availability
        host_status_element = host.find("status")

        host_status = (
            host_status_element.get("state")
            if host_status_element is not None
            else "unknown"
        )

        # Extract all hostnames
        hostname_elements = host.findall(
            "hostnames/hostname"
        )

        hostnames = [
            hostname.get("name")
            for hostname in hostname_elements
            if hostname.get("name")
        ]

        # Use the first hostname as the primary hostname
        hostname = hostnames[0] if hostnames else None

        ports = []

        # Extract port information
        for port_element in host.findall("ports/port"):

            state_element = port_element.find("state")
            service_element = port_element.find("service")

            # Extract service details safely
            service_name = None
            product = None
            version = None
            method = None
            confidence = None
            cpe = []

            if service_element is not None:

                service_name = service_element.get("name")
                product = service_element.get("product")
                version = service_element.get("version")
                method = service_element.get("method")
                confidence = service_element.get("conf")

                cpe = [
                    element.text
                    for element in service_element.findall("cpe")
                    if element.text
                ]

            ports.append({
                "port": int(port_element.get("portid")),
                "protocol": port_element.get("protocol"),
                "state": (
                    state_element.get("state")
                    if state_element is not None
                    else "unknown"
                ),
                "service": service_name,
                "product": product,
                "version": version,
                "method": method,
                "confidence": confidence,
                "cpe": cpe
            })

        hosts.append({
            "ip_address": ip_address,
            "hostname": hostname,
            "hostnames": hostnames,
            "host_status": host_status,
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
