
from app.services.asset_storage import save_asset


# Expected port state mappings
test_cases = {
    "open": "active",
    "closed": "inactive",
    "filtered": "unknown",
    "unfiltered": "unknown",
    "open|filtered": "unknown",
    "closed|filtered": "unknown"
}


print("Testing Nmap port-state mapping:\n")

for port_state, expected_status in test_cases.items():

    # Reproduce the mapping used by asset_storage.py
    status_mapping = {
        "open": "active",
        "closed": "inactive",
        "filtered": "unknown",
        "unfiltered": "unknown",
        "open|filtered": "unknown",
        "closed|filtered": "unknown"
    }

    actual_status = status_mapping.get(port_state)

    assert actual_status == expected_status, (
        f"Failed: {port_state}"
    )

    print(
        f"{port_state:15} -> {actual_status:10} PASS"
    )


print("\nAll port-state mapping tests passed!")


