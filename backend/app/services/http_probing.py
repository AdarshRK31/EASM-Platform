
import json
import shutil
import subprocess
from typing import Dict, List


def run_httpx(url: str) -> List[Dict[str, object]]:
    """
    Execute ProjectDiscovery HTTPX and collect web service details.
    """

    # Check whether ProjectDiscovery HTTPX is installed
    httpx_path = shutil.which("httpx")

    if not httpx_path:
        raise RuntimeError(
            "ProjectDiscovery HTTPX is not installed or unavailable in PATH"
        )

    # Build the HTTPX command
    command = [
        httpx_path,
        "-u", url,
        "-json",
        "-title",
        "-status-code",
        "-tech-detect",
        "-server",
        "-silent"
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
                "HTTP probing failed: " + result.stderr.strip()
            )

        # Convert JSON output into Python dictionaries
        results = []

        for line in result.stdout.splitlines():
            if line.strip():
                results.append(json.loads(line))

        return results

    except subprocess.TimeoutExpired:
        raise RuntimeError("HTTP probing timed out")

    except FileNotFoundError:
        raise RuntimeError("HTTPX executable could not be started")

    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Could not parse HTTPX JSON output: {error}"
        )



def normalize_httpx_results(
    results: List[Dict[str, object]]
) -> List[Dict[str, object]]:
    """
    Extract important HTTPX fields into a clean structure.
    """

    normalized_results = []

    for result in results:

        normalized_results.append({
            "url": result.get("url"),
            "host": result.get("host"),
            "ip": result.get("host_ip"),
            "port": result.get("port"),
            "scheme": result.get("scheme"),
            "status_code": result.get("status_code"),
            "title": result.get("title"),
            "webserver": result.get("webserver"),
            "technologies": result.get("tech", []),
            "content_type": result.get("content_type"),
            "content_length": result.get("content_length"),
            "response_time": result.get("time"),
            "discovered_at": result.get("timestamp")
        })

    return normalized_results


