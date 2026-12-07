
import subprocess
import re
from typing import Dict, List


def validate_domain(domain: str) -> bool:
    """
    Validate a domain name before performing DNS discovery.
    """

    domain = domain.strip().lower()

    pattern = r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"

    return bool(re.fullmatch(pattern, domain))


def run_dnsx(domain: str) -> str:
    """
    Execute dnsx and collect DNS records for a domain.
    """

    command = [
        "dnsx",
        "-a",
        "-aaaa",
        "-mx",
        "-ns",
        "-resp",
        "-silent"
    ]

    try:
        result = subprocess.run(
            command,
            input=domain + "\n",
            capture_output=True,
            text=True,
            timeout=30,
            check=False
        )

        if result.returncode != 0:
            raise RuntimeError(
                "DNS lookup failed: " + result.stderr.strip()
            )

        return result.stdout

    except subprocess.TimeoutExpired:
        raise RuntimeError("DNS lookup timed out")

    except FileNotFoundError:
        raise RuntimeError(
            "dnsx is not installed or unavailable in PATH"
        )


def parse_dns_results(raw_output: str) -> List[Dict[str, str]]:
    """
    Convert raw dnsx output into structured Python dictionaries.
    """

    records = []
    raw_output = re.sub(r"\x1b\[[0-9;]*m", "", raw_output)

    for line in raw_output.splitlines():
        

        match = re.match(
            r"^(\S+)\s+\[(A|AAAA|MX|NS)\]\s+\[(.*?)\]\s*$",
            line.strip()
        )

        if not match:
            continue

        domain, record_type, value = match.groups()

        if not value:
            continue

        records.append({
            "domain": domain,
            "record_type": record_type,
            "value": value
        })

    return records


def discover_dns(domain: str) -> Dict[str, object]:
    """
    Perform complete DNS discovery for a domain.
    """

    if not validate_domain(domain):
        raise ValueError("Invalid domain name")

    raw_results = run_dnsx(domain)

    records = parse_dns_results(raw_results)

    return {
        "domain": domain.strip().lower(),
        "total_records": len(records),
        "records": records
    }

    
