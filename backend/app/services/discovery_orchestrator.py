
from typing import Dict
from sqlalchemy.orm import Session

from app.services.subdomain_discovery import discover_subdomains
from app.services.dns_discovery import discover_dns
from app.services.http_probing import (
    run_httpx,
    normalize_httpx_results
)
from app.services.asset_storage import save_asset


def is_in_authorized_scope(hostname: str, root_domain: str) -> bool:
    """
    Confirm that a hostname belongs to the registered root domain.
    Reject malformed or unrelated hostnames.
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


def run_discovery(
    db: Session,
    target_id: int,
    root_domain: str
) -> Dict[str, object]:
    """
    Coordinate subdomain discovery, DNS discovery,
    HTTP probing, and asset storage.

    Database changes are committed as one transaction.
    """

    root_domain = root_domain.strip().lower().rstrip(".")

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
        # 1. SUBDOMAIN DISCOVERY
        # -------------------------------------------------

        try:
            discovered = discover_subdomains(root_domain)

            subdomains = sorted({
                item.strip().lower().rstrip(".")
                for item in discovered["subdomains"]
                if isinstance(item, str)
                and is_in_authorized_scope(item, root_domain)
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

        # -------------------------------------------------
        # 2. DNS DISCOVERY
        # -------------------------------------------------

        dns_records = []

        dns_candidates = [root_domain] + subdomains

        for hostname in dns_candidates:

            try:

                if not is_in_authorized_scope(hostname, root_domain):
                    continue

                result = discover_dns(hostname)

                dns_records.extend(result["records"])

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

        for record in dns_records:

            hostname = record.get("domain")

            if not is_in_authorized_scope(hostname, root_domain):
                continue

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
        # 3. HTTP PROBING
        # -------------------------------------------------

        http_services = []

        for hostname in dns_candidates:

            if not is_in_authorized_scope(hostname, root_domain):
                continue

            for scheme in ("http", "https"):

                url = f"{scheme}://{hostname}"

                try:

                    raw_results = run_httpx(url)

                    normalized = normalize_httpx_results(
                        raw_results
                    )

                    for service in normalized:

                        service_host = service.get("host") or hostname

                        if not is_in_authorized_scope(
                            service_host,
                            root_domain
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
                "url": service["url"],
                "ip_address": service.get("ip"),
                "port": port_value,
                "protocol": service.get("scheme"),
                "_asset": asset
            })

        # -------------------------------------------------
        # 4. DATABASE TRANSACTION
        # -------------------------------------------------

        db.flush()

        # Assign generated database IDs after flush.
        # Remove internal SQLAlchemy objects from the response.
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

    # -----------------------------------------------------
    # 5. FINAL RESPONSE
    # -----------------------------------------------------

    return {
        "message": "Discovery workflow completed",
        "target_id": target_id,
        "root_domain": root_domain,
        "modules": {
            "subdomain_discovery": subdomain_results,
            "dns_discovery": dns_results,
            "http_probing": http_results
        },
        "total_assets_saved": len(saved_assets),
        "saved_assets": saved_assets,
        "errors": errors
    }
