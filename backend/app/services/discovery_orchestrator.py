
from typing import Dict
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.services.subdomain_discovery import discover_subdomains
from app.services.dns_discovery import discover_dns
from app.services.http_probing import (
    run_httpx,
    normalize_httpx_results
)
from app.services.asset_storage import save_asset


SUPPORTED_TARGET_TYPES = {
    "root_domain",
    "subdomain",
    "ip_address"
}


def is_in_authorized_scope(hostname: str, root_domain: str) -> bool:
    """
    Check whether a hostname belongs to the registered root domain.
    """

    if not isinstance(hostname, str) or not isinstance(root_domain, str):
        return False

    hostname = hostname.strip().lower().rstrip(".")
    root_domain = root_domain.strip().lower().rstrip(".")

    if not hostname or not root_domain:
        return False

    return (
        hostname == root_domain
        or hostname.endswith("." + root_domain)
    )


def is_in_target_scope(
    hostname: str,
    target_value: str,
    target_type: str
) -> bool:
    """
    Validate a hostname against the registered target scope.

    Root domain:
        Allows the root domain and its subdomains.

    Subdomain:
        Allows only the exact registered subdomain.
    """

    if not isinstance(hostname, str):
        return False

    if not isinstance(target_value, str):
        return False

    hostname = hostname.strip().lower().rstrip(".")
    target_value = target_value.strip().lower().rstrip(".")

    if not hostname or not target_value:
        return False

    if target_type == "root_domain":
        return is_in_authorized_scope(hostname, target_value)

    if target_type == "subdomain":
        return hostname == target_value

    return False


def run_discovery(
    db: Session,
    target_id: int,
    root_domain: str,
    target_type: str = "root_domain"
) -> Dict[str, object]:
    """
    Coordinate discovery for a registered target.

    Root domain:
        Subfinder -> DNS -> HTTP probing.

    Subdomain:
        DNS -> HTTP probing.
        Only the exact registered subdomain is assessed.

    IPv4/IPv6:
        Dedicated discovery workflow not yet implemented.

    Database changes are committed as one transaction.
    """

    # -------------------------------------------------
    # 1. TARGET VALIDATION
    # -------------------------------------------------

    if target_type not in SUPPORTED_TARGET_TYPES:
        raise ValueError(
            f"Unsupported target type: {target_type}"
        )

    if not isinstance(root_domain, str) or not root_domain.strip():
        raise ValueError("Target value cannot be empty")

    root_domain = root_domain.strip().lower().rstrip(".")

    if target_type == "ip_address":
        raise ValueError(
            "Discovery workflow for 'ip_address' "
            "has not been implemented yet"
        )

    # -------------------------------------------------
    # 2. INITIALIZE RESULTS
    # -------------------------------------------------

    subdomain_results = {
        "status": "not_started",
        "total_subdomains": 0,
        "subdomains": []
    }

    dns_results = {
        "status": "not_started",
        "total_records": 0,
        "records": []
    }

    http_results = {
        "status": "not_started",
        "total_services": 0,
        "services": []
    }

    errors = []
    saved_assets = []

    try:

        # -------------------------------------------------
        # 3. TARGET-AWARE SUBDOMAIN DISCOVERY
        # -------------------------------------------------

        subdomains = []

        if target_type == "root_domain":

            try:
                discovered = discover_subdomains(root_domain)

                subdomains = sorted({
                    item.strip().lower().rstrip(".")
                    for item in discovered.get("subdomains", [])
                    if isinstance(item, str)
                    and is_in_target_scope(
                        item,
                        root_domain,
                        "root_domain"
                    )
                    and item.strip().lower().rstrip(".") != root_domain
                })

                subdomain_results = {
                    "status": "completed",
                    "total_subdomains": len(subdomains),
                    "subdomains": subdomains
                }

                for subdomain in subdomains:

                    asset = save_asset(
                        db=db,
                        target_id=target_id,
                        asset_type="subdomain",
                        value=subdomain
                    )

                    saved_assets.append({
                        "asset_type": "subdomain",
                        "asset_id": asset.id,
                        "value": subdomain,
                        "_asset": asset
                    })

            except (ValueError, RuntimeError) as error:

                subdomain_results["status"] = "failed"

                errors.append({
                    "module": "subdomain_discovery",
                    "error": str(error)
                })

                subdomains = []

        elif target_type == "subdomain":

            # Do not enumerate the parent domain or sibling hosts.
            subdomain_results = {
                "status": "skipped",
                "total_subdomains": 0,
                "subdomains": []
            }

        # Root domain: root + discovered subdomains.
        # Subdomain: exact registered hostname only.
        if target_type == "root_domain":
            dns_candidates = [root_domain] + subdomains
        else:
            dns_candidates = [root_domain]

        # -------------------------------------------------
        # 4. DNS DISCOVERY
        # -------------------------------------------------

        dns_records = []

        for hostname in dns_candidates:

            if not is_in_target_scope(
                hostname,
                root_domain,
                target_type
            ):
                continue

            try:
                result = discover_dns(hostname)

                for record in result.get("records", []):

                    record_hostname = record.get("domain")

                    if is_in_target_scope(
                        record_hostname,
                        root_domain,
                        target_type
                    ):
                        dns_records.append(record)

            except (ValueError, RuntimeError) as error:

                errors.append({
                    "module": "dns_discovery",
                    "hostname": hostname,
                    "error": str(error)
                })

        dns_errors = [
            item for item in errors
            if item["module"] == "dns_discovery"
        ]

        if not dns_errors:
            dns_status = "completed"
        elif dns_records:
            dns_status = "partial"
        else:
            dns_status = "failed"

        dns_results = {
            "status": dns_status,
            "total_records": len(dns_records),
            "records": dns_records
        }

        # Save only DNS records inside the registered scope.
        for record in dns_records:

            hostname = record.get("domain")
            record_type = record["record_type"].lower()

            asset = save_asset(
                db=db,
                target_id=target_id,
                asset_type=f"dns_{record_type}",
                value=record["value"]
            )

            saved_assets.append({
                "asset_type": f"dns_{record_type}",
                "asset_id": asset.id,
                "domain": hostname,
                "value": record["value"],
                "_asset": asset
            })

        # -------------------------------------------------
        # 5. HTTP PROBING
        # -------------------------------------------------

        http_services = []

        for hostname in dns_candidates:

            if not is_in_target_scope(
                hostname,
                root_domain,
                target_type
            ):
                continue

            for scheme in ("http", "https"):

                url = f"{scheme}://{hostname}"

                try:
                    raw_results = run_httpx(url)

                    normalized = normalize_httpx_results(
                        raw_results
                    )

                    for service in normalized:

                        service_url = service.get("url")

                        if not isinstance(service_url, str):
                            continue

                        try:
                            parsed_url = urlsplit(service_url)
                            service_host = parsed_url.hostname
                        except ValueError:
                            continue

                        if not service_host:
                            continue

                        if parsed_url.scheme not in ("http", "https"):
                            continue

                        if not is_in_target_scope(
                            service_host,
                            root_domain,
                            target_type
                        ):
                            continue

                        http_services.append(service)

                except RuntimeError as error:

                    errors.append({
                        "module": "http_probing",
                        "url": url,
                        "error": str(error)
                    })

        http_errors = [
            item for item in errors
            if item["module"] == "http_probing"
        ]

        if not http_errors:
            http_status = "completed"
        elif http_services:
            http_status = "partial"
        else:
            http_status = "failed"

        http_results = {
            "status": http_status,
            "total_services": len(http_services),
            "services": http_services
        }

        # -------------------------------------------------
        # 6. SAVE HTTP SERVICES
        # -------------------------------------------------

        for service in http_services:

            port_value = service.get("port")

            asset = save_asset(
                db=db,
                target_id=target_id,
                asset_type="web_service",
                value=service["url"],
                ip_address=service.get("ip"),
                port=int(port_value) if port_value else None,
                protocol=service.get("scheme")
            )

            saved_assets.append({
                "asset_type": "web_service",
                "asset_id": asset.id,
                "value": service["url"],
                "url": service["url"],
                "ip_address": service.get("ip"),
                "port": port_value,
                "protocol": service.get("scheme"),
                "_asset": asset
            })

        # -------------------------------------------------
        # 7. DATABASE TRANSACTION
        # -------------------------------------------------

        db.flush()

        for item in saved_assets:

            asset = item.pop("_asset")
            item["asset_id"] = asset.id

            if item["asset_id"] is None:
                raise RuntimeError(
                    "Asset ID was not generated during database flush"
                )

        db.commit()

    except Exception:
        db.rollback()
        raise

    # -------------------------------------------------
    # 8. FINAL RESPONSE
    # -------------------------------------------------

    return {
        "message": "Discovery workflow completed",
        "target_id": target_id,
        "root_domain": root_domain,
        "target_type": target_type,
        "modules": {
            "subdomain_discovery": subdomain_results,
            "dns_discovery": dns_results,
            "http_probing": http_results
        },
        "total_assets_saved": len(saved_assets),
        "saved_assets": saved_assets,
        "errors": errors
    }
