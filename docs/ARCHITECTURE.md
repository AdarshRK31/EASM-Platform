# EASM Platform - System Architecture

## 1. Overview

The EASM platform follows a modular architecture consisting of a frontend, backend API, scanning engine, database, and background task processing system.

## 2. Main Components

### Frontend
- React
- Vite
- Tailwind CSS
- Security dashboard and assessment management

### Backend
- Python
- FastAPI
- Authentication and authorization
- Target management
- Assessment orchestration
- Risk calculation

### Scanning Engine
- Subfinder
- dnsx
- httpx
- Nmap
- Nuclei
- WhatWeb
- testssl.sh

### Database
- PostgreSQL
- Stores targets, assets, assessments, findings, and reports

### Background Processing
- Redis
- Celery
- Scheduled assessments and continuous monitoring

## 3. Assessment Workflow

1. User registers an authorized target.
2. Backend validates the target and its permitted scope.
3. Asset discovery identifies associated external assets.
4. Safe assessment modules inspect approved assets.
5. Findings are normalized and stored.
6. CVE intelligence enriches relevant findings.
7. Risk prioritization calculates contextual risk.
8. Dashboard displays assessment results.
9. PDF reports and notifications are generated.

## 4. Security Principles

- Assess only explicitly authorized targets.
- Enforce scope restrictions before scanning.
- Use non-destructive assessment techniques.
- Do not automatically scan shared infrastructure outside the approved scope.
- Protect credentials and sensitive assessment data.
- Record assessment activity for auditing.



## 5. Network Scanning Module

The EASM platform uses Nmap for network service discovery and service/version identification.


### 5.1 Scanning Workflow

1. The network scanning API receives a registered target ID.
2. The backend checks whether the target exists in the PostgreSQL database.
3. The scanning service validates the scan destination and port.
4. The current implementation restricts scanning to the local lab environment (`127.0.0.1:8080`).
5. Nmap performs TCP service and version detection using the `-sV` option.
6. Nmap generates XML output containing host, address, hostname, port, and service information.
7. The XML parser extracts and normalizes the discovered host and network service details.
8. Service identification information, including product, version, detection method, confidence, and CPE identifiers, is collected.
9. Discovered network services are stored in PostgreSQL through the asset storage service.
10. Existing assets are updated with the latest observation instead of creating duplicate records.
11. The API returns the scan summary and discovered network service information.

**Current Implementation Note:**

The API currently checks the registered target ID but does not use its registered domain as the Nmap destination. Scanning is restricted to the local Nginx Docker lab at `127.0.0.1:8080`. External target scanning will be introduced later after implementing proper authorization and target-scope enforcement.

### 5.2 Nmap Integration

The network scanning module uses:

- Nmap service detection (`-sV`)
- TCP port identification
- XML output (`-oX`)
- Service and version identification
- Common Platform Enumeration (CPE) extraction

### 5.3 Extracted Information

The parser extracts the following information:

| Field | Description |
|---|---|
| IP address | Detected host IP address |
| Hostname | Primary hostname |
| Hostnames | All discovered hostnames |
| Port | Detected port number |
| Protocol | Network protocol |
| State | Port state |
| Service | Identified service |
| Product | Software or service product |
| Version | Detected software version |
| Method | Service detection method |
| Confidence | Nmap service identification confidence |
| CPE | Common Platform Enumeration identifier |

### 5.4 Error Handling and Validation

The scanning module includes:

- Nmap installation verification
- Target validation
- Port input validation
- Execution timeout handling
- Nmap execution error handling
- Missing XML output detection
- Empty XML output detection
- XML parsing and scan completion validation

### 5.5 Current Safety Restrictions

The current Nmap implementation is restricted to:

- Target: `127.0.0.1`
- Port: `8080`
- Environment: Local Docker-based Nginx lab

External targets are rejected by the scanning service.

These restrictions are intentional during development. Authorized target-scope enforcement and configurable scanning will be implemented before enabling external assessments.

## 6. Network Scanning Testing

The Nmap parser and validation module includes automated tests covering:

- Multiple host parsing
- IPv4 address preference
- Multiple hostname extraction
- Multiple port parsing
- Service and version extraction
- CPE extraction
- Nmap confidence extraction
- Invalid XML handling
- Invalid XML root handling
- Invalid port rejection
- Zero port rejection
- Non-integer port rejection
- External target rejection

The current automated test suite contains 13 test cases, all of which have passed.

Testing also includes an actual Nmap service scan against the local Nginx Docker environment.
