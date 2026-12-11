
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = 20

DEFAULT_PAGE_SIZE = 200
MAX_RESULTS = 1000


def _nvd_request(params: dict) -> dict:
    """Send a request to the official NVD CVE API."""

    url = f"{NVD_API_URL}?{urlencode(params)}"

    headers = {
        "User-Agent": "EASM-Platform/1.0"
    }

    api_key = os.getenv("NVD_API_KEY")

    if api_key:
        headers["apiKey"] = api_key

    request = Request(url, headers=headers)

    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8"))

    except HTTPError as error:
        if error.code == 404:
            raise LookupError(
                "The requested NVD record was not found."
            ) from error

        if error.code == 429:
            raise RuntimeError(
                "NVD API rate limit reached. Try again later."
            ) from error

        raise RuntimeError(
            f"NVD API returned HTTP {error.code}."
        ) from error

    except URLError as error:
        raise RuntimeError(
            f"Could not connect to NVD API: {error.reason}"
        ) from error

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "NVD returned invalid JSON."
        ) from error


def _normalize_cve(cve: dict) -> dict:
    """Convert an NVD CVE record into the platform's data format."""

    descriptions = cve.get("descriptions", [])

    description = next(
        (
            item["value"]
            for item in descriptions
            if item.get("lang") == "en"
        ),
        "No English description available."
    )

    metrics = cve.get("metrics", {})
    cvss = None

    for metric_name in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):
        entries = metrics.get(metric_name, [])

        if entries:
            cvss = entries[0].get("cvssData", {})
            break

    weaknesses = []

    for item in cve.get("weaknesses", []):
        for weakness_description in item.get("description", []):
            if weakness_description.get("lang") == "en":
                weaknesses.append(
                    weakness_description["value"]
                )

    references = [
        item.get("url")
        for item in cve.get("references", [])
        if item.get("url")
    ]

    return {
        "cve_id": cve.get("id"),
        "description": description,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vulnerability_status": cve.get("vulnStatus"),
        "cvss_version": cvss.get("version") if cvss else None,
        "cvss_score": cvss.get("baseScore") if cvss else None,
        "cvss_severity": cvss.get("baseSeverity") if cvss else None,
        "cvss_vector": cvss.get("vectorString") if cvss else None,
        "weaknesses": weaknesses,
        "references": references,
        "configurations": cve.get("configurations", []),
    }


def fetch_cve(cve_id: str) -> dict:
    """
    Retrieve one CVE record using its CVE ID.
    """

    if not isinstance(cve_id, str):
        raise ValueError("CVE ID must be a string.")

    cve_id = cve_id.strip().upper()

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Invalid CVE ID format.")

    data = _nvd_request({
        "cveId": cve_id
    })

    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        raise LookupError(f"CVE {cve_id} was not found in NVD.")

    return _normalize_cve(
        vulnerabilities[0].get("cve", {})
    )


def validate_cpe_for_nvd(cpe_name: str) -> None:
    """
    Validate a version-specific CPE 2.3 identifier.

    CPE 2.2 identifiers and wildcard versions are deliberately
    rejected. Product identity must be validated before lookup.
    """

    if not isinstance(cpe_name, str) or not cpe_name:
        raise ValueError("CPE must be a non-empty string.")

    if "\\" in cpe_name:
        raise ValueError("Escaped CPE components are not supported.")

    parts = cpe_name.split(":")

    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        raise ValueError("A valid CPE 2.3 identifier is required.")

    part, vendor, product, version = parts[2:6]

    if not all([part, vendor, product, version]):
        raise ValueError("CPE identity and version are required.")

    if version in ("*", "-"):
        raise ValueError(
            "A specific CPE version is required for NVD lookup."
        )


def fetch_cves_by_cpe(
    cpe_name: str,
    page_size: int = DEFAULT_PAGE_SIZE,
    max_results: int = MAX_RESULTS
) -> list[dict]:
    """
    Retrieve CVEs associated with a version-specific CPE.

    Uses NVD pagination and returns normalized CVE records.

    The result is limited by max_results to avoid unexpectedly
    large API requests.
    """

    validate_cpe_for_nvd(cpe_name)

    if not isinstance(page_size, int) or not 1 <= page_size <= 2000:
        raise ValueError("Page size must be between 1 and 2000.")

    if not isinstance(max_results, int) or max_results < 1:
        raise ValueError("max_results must be a positive integer.")

    results = []
    start_index = 0

    while len(results) < max_results:

        current_page_size = min(
            page_size,
            max_results - len(results)
        )

        params = {
            "cpeName": cpe_name,
            "startIndex": start_index,
            "resultsPerPage": current_page_size
        }

        data = _nvd_request(params)

        vulnerabilities = data.get("vulnerabilities", [])

        for item in vulnerabilities:
            cve = item.get("cve", {})

            results.append(
                _normalize_cve(cve)
            )

        total_results = data.get("totalResults", 0)

        if not vulnerabilities:
            break

        start_index += len(vulnerabilities)

        if start_index >= total_results:
            break

    return results
