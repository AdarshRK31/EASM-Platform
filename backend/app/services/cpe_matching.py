
from app.services.version_comparison import is_version_affected


def parse_cpe_details(cpe_name: str) -> tuple[str, str, str, str]:
    """
    Extract part, vendor, product and version from CPE 2.2 or 2.3.
    """

    if not isinstance(cpe_name, str) or not cpe_name:
        raise ValueError("CPE must be a non-empty string.")

    if "\\" in cpe_name:
        raise ValueError("Escaped CPE components are not supported.")

    if cpe_name.startswith("cpe:2.3:"):
        parts = cpe_name.split(":")

        if len(parts) != 13:
            raise ValueError("Invalid CPE 2.3 format.")

        part, vendor, product, version = parts[2:6]

    elif cpe_name.startswith("cpe:/"):
        parts = cpe_name[5:].split(":")

        if len(parts) < 3:
            raise ValueError("Invalid CPE 2.2 format.")

        part, vendor, product = parts[:3]
        version = parts[3] if len(parts) > 3 else "*"

    else:
        raise ValueError("Unsupported CPE format.")

    if not all([part, vendor, product]):
        raise ValueError("CPE identity components cannot be empty.")

    return (
        part.lower(),
        vendor.lower(),
        product.lower(),
        version
    )


def parse_cpe(cpe_name: str) -> tuple[str, str, str]:
    """
    Preserve the existing three-field parser interface.
    """

    part, vendor, product, _ = parse_cpe_details(cpe_name)

    return part, vendor, product


def match_cpe(
    asset_cpe: str,
    nvd_cpe_match: dict,
    installed_version: str | None = None
) -> dict:
    """
    Check whether an asset potentially matches an NVD CPE entry.

    Supports simple CPE matching and version constraints.
    Does not evaluate nested AND/OR configuration logic.
    """

    try:
        (
            asset_part,
            asset_vendor,
            asset_product,
            asset_cpe_version
        ) = parse_cpe_details(asset_cpe)

        (
            nvd_part,
            nvd_vendor,
            nvd_product,
            nvd_cpe_version
        ) = parse_cpe_details(
            nvd_cpe_match.get("criteria", "")
        )

    except (ValueError, AttributeError):
        return {
            "matched": False,
            "reason": "Unsupported or invalid CPE format."
        }

    if not nvd_cpe_match.get("vulnerable", False):
        return {
            "matched": False,
            "reason": "NVD CPE entry is not marked as vulnerable."
        }

    if asset_part != nvd_part:
        return {
            "matched": False,
            "reason": "CPE part does not match."
        }

    if asset_vendor != nvd_vendor:
        return {
            "matched": False,
            "reason": "CPE vendor does not match."
        }

    if asset_product != nvd_product:
        return {
            "matched": False,
            "reason": "CPE product does not match."
        }

    # Only use an explicitly detected installed version.
    # Do not assume the CPE version is independently verified.
    if installed_version is None:
        return {
            "matched": True,
            "confidence": "low",
            "reason": (
                "CPE identity matches, but installed version is unknown."
            )
        }

    installed_version = installed_version.strip()

    if not installed_version:
        return {
            "matched": False,
            "reason": "Installed version is empty."
        }

    # If the asset CPE contains a concrete version,
    # it must agree with the detected installed version.
    if asset_cpe_version != "*":
        if asset_cpe_version != installed_version:
            return {
                "matched": False,
                "reason": (
                    "Asset CPE version differs from installed version."
                )
            }

    # An exact NVD CPE version must match exactly.
    if nvd_cpe_version != "*":
        if installed_version != nvd_cpe_version:
            return {
                "matched": False,
                "reason": (
                    "Installed version does not match exact NVD CPE version."
                )
            }

    version_fields = {
        "version_start_including": nvd_cpe_match.get(
            "versionStartIncluding"
        ),
        "version_start_excluding": nvd_cpe_match.get(
            "versionStartExcluding"
        ),
        "version_end_including": nvd_cpe_match.get(
            "versionEndIncluding"
        ),
        "version_end_excluding": nvd_cpe_match.get(
            "versionEndExcluding"
        )
    }

    try:
        affected = is_version_affected(
            installed_version=installed_version,
            **version_fields
        )

    except ValueError:
        return {
            "matched": False,
            "reason": (
                "Version format is unsupported; manual review required."
            )
        }

    if not affected:
        return {
            "matched": False,
            "reason": (
                "Installed version is outside the NVD affected range."
            )
        }

    return {
        "matched": True,
        "confidence": "medium",
        "reason": (
            "CPE identity and installed version match the NVD criteria."
        )
    }
