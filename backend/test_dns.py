from pprint import pprint

from app.services.dns_discovery import discover_dns


domain = "example.com"

try:
    results = discover_dns(domain)

    print("\nDNS Discovery Completed!")
    pprint(results)

except (ValueError, RuntimeError) as error:
    print("DNS Discovery Error:", error)