# DNS Fundamentals – EASM Platform

## 1. What is DNS?
DNS (Domain Name System) translates domain names into IP addresses and provides other infrastructure information through DNS records.

## 2. DNS Record Types

| Record | Purpose |
|---|---|
| A | Maps a hostname to an IPv4 address |
| AAAA | Maps a hostname to an IPv6 address |
| CNAME | Maps an alias to another hostname |
| MX | Identifies mail servers |
| NS | Identifies authoritative name servers |
| TXT | Stores text information, verification data and email policies |
| SOA | Contains administrative information about a DNS zone |

## 3. Tools Practised

- getent: Checks system hostname resolution.
- dig: Queries DNS records and displays detailed responses.
- dnsx: Performs DNS record queries and resolution.
- Subfinder: Discovers subdomains using passive sources.
- httpx: Probes HTTP services and identifies web technologies.

## 4. Commands Practised

### System resolution
getent hosts localhost

### DNS queries using dig
dig cloudflare.com A
dig cloudflare.com AAAA
dig cloudflare.com MX
dig cloudflare.com NS
dig cloudflare.com TXT
dig cloudflare.com SOA

### DNS queries using dnsx
echo "example.com" | dnsx -a -resp -silent
echo "example.com" | dnsx -aaaa -resp -silent
echo "cloudflare.com" | dnsx -mx -resp -silent
echo "cloudflare.com" | dnsx -ns -resp -silent
echo "cloudflare.com" | dnsx -txt -resp -silent

### Multiple record types
echo "cloudflare.com" | dnsx -a -aaaa -mx -ns -txt -resp -silent

## 5. Why DNS Matters in EASM

DNS intelligence helps an EASM platform:

- Identify IP addresses associated with domains.
- Collect mail and name server information.
- Discover external infrastructure dependencies.
- Understand email security configurations.
- Build an inventory of external assets.

## 6. Important Security Considerations

- DNS resolution does not prove ownership or authorization.
- Shared CDN and hosting IPs must not automatically become scan targets.
- Validate assessment scope before active scanning.
- Treat DNS findings as intelligence, not proof of vulnerabilities.
- Protect collected TXT records and other operational information.

## 7. Practical Learning Notes

- A and AAAA records provide IPv4 and IPv6 addresses.
- A hostname may resolve to multiple IP addresses.
- A successful DNS response can contain zero answers for a requested record type.
- DNS TTL indicates how long a response may be cached.
- SOA contains the DNS zone serial number and timing parameters.
