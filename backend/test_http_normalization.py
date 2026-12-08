
from app.services.http_probing import normalize_httpx_results


mock_results = [
    {
        "url": "http://127.0.0.1:8080",
        "host": "127.0.0.1",
        "host_ip": "127.0.0.1",
        "port": "8080",
        "scheme": "http",
        "status_code": 200,
        "title": "Welcome to nginx!",
        "webserver": "nginx/1.31.10",
        "tech": ["Nginx:1.31.10"],
        "content_type": "text/html",
        "content_length": 896,
        "time": "1.5ms",
        "timestamp": "2026-12-08T09:51:12+05:30"
    },
    {
        "url": "https://example.local",
        "host": "example.local",
        "host_ip": "192.0.2.10",
        "port": "443",
        "scheme": "https",
        "status_code": 200,
        "title": "Example Application",
        "webserver": "Apache",
        "tech": ["Apache"],
        "content_type": "text/html",
        "content_length": 1200,
        "time": "2.0ms",
        "timestamp": "2026-12-08T09:51:12+05:30"
    }
]


results = normalize_httpx_results(mock_results)

print("Total normalized assets:", len(results))

for asset in results:
    print("\nURL:", asset["url"])
    print("Status:", asset["status_code"])
    print("Technology:", asset["technologies"])

assert len(results) == 2

print("\nNormalization test passed!")
