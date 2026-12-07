
import subprocess
import re
from typing import Dict, List


def validate_domain(domain: str) -> bool:
    """
    Validate a domain before subdomain discovery.
    """

    domain = domain.strip().lower()

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}$"
    )

    return bool(re.fullmatch(pattern, domain))


def run_subfinder(domain: str) -> List[str]:
    """
    Execute Subfinder and collect discovered subdomains.
    """

    command = [
        "subfinder",
        "-d", domain,
        "-silent",
        "-timeout", "30"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            check=False
        )

        if result.returncode != 0:
            raise RuntimeError(
                "Subfinder failed: " + result.stderr.strip()
            )

        subdomains = {
            line.strip().lower()
            for line in result.stdout.splitlines()
            if line.strip()
        }

        return sorted(subdomains)

    except subprocess.TimeoutExpired:
        raise RuntimeError("Subfinder execution timed out")

    except FileNotFoundError:
        raise RuntimeError(
            "Subfinder is not installed or unavailable in PATH"
        )


def discover_subdomains(domain: str) -> Dict[str, object]:
    """
    Discover subdomains and return structured results.
    """

    domain = domain.strip().lower()

    if not validate_domain(domain):
        raise ValueError("Invalid domain name")

    subdomains = run_subfinder(domain)

    return {
        "domain": domain,
        "total_subdomains": len(subdomains),
        "subdomains": subdomains
    }



