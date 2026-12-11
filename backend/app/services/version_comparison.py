
import re
from itertools import zip_longest


def parse_version(version: str) -> tuple[int, ...]:
    """
    Convert a numeric software version into comparable integers.

    Example:
        1.20.1 -> (1, 20, 1)
    """

    version = version.strip()

    if not re.fullmatch(r"\d+(?:\.\d+)*", version):
        raise ValueError(f"Unsupported version format: {version}")

    return tuple(int(part) for part in version.split("."))


def compare_versions(version_a: str, version_b: str) -> int:
    """
    Compare two numeric software versions.

    Returns:
        -1 if version_a < version_b
         0 if version_a == version_b
         1 if version_a > version_b
    """

    parts_a = parse_version(version_a)
    parts_b = parse_version(version_b)

    for a, b in zip_longest(parts_a, parts_b, fillvalue=0):
        if a < b:
            return -1

        if a > b:
            return 1

    return 0


def is_version_affected(
    installed_version: str,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None
) -> bool:
    """
    Check whether an installed version falls inside
    the affected version range.
    """

    installed = parse_version(installed_version)

    if version_start_including is not None:
        if installed < parse_version(version_start_including):
            return False

    if version_start_excluding is not None:
        if installed <= parse_version(version_start_excluding):
            return False

    if version_end_including is not None:
        if installed > parse_version(version_end_including):
            return False

    if version_end_excluding is not None:
        if installed >= parse_version(version_end_excluding):
            return False

    return True
