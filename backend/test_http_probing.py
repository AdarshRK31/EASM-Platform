
from pprint import pprint

from app.services.http_probing import (
    run_httpx,
    normalize_httpx_results
)


url = "http://127.0.0.1:8080"

try:
    raw_results = run_httpx(url)

    normalized_results = normalize_httpx_results(raw_results)

    print("\nHTTP Probing Completed!")
    print("Total live services:", len(normalized_results))

    print("\nNormalized Asset Information:")
    pprint(normalized_results)

except RuntimeError as error:
    print("HTTP Probing Error:", error)
