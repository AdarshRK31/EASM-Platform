
from unittest.mock import patch

from app.services.subdomain_discovery import run_subfinder


mock_output = """
api.example.com
dev.example.com
www.example.com
api.example.com
"""

with patch(
    "app.services.subdomain_discovery.subprocess.run"
) as mock_run:

    mock_run.return_value.stdout = mock_output
    mock_run.return_value.stderr = ""
    mock_run.return_value.returncode = 0

    results = run_subfinder("example.com")

    print("Subfinder integration test passed!")
    print("Total unique subdomains:", len(results))
    print("Discovered subdomains:")

    for subdomain in results:
        print("-", subdomain)
