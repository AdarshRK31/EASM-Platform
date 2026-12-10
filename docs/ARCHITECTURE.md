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
8. Host availability information (`up`, `down`, or `unknown`) is extracted from Nmap XML.
9. Service identification information, including product, version, detection method, confidence, and CPE identifiers, is collected.
10. Discovered network services are stored in PostgreSQL through the asset storage service.
11. Existing assets are updated with the latest observation instead of creating duplicate records.
12. The API returns the scan summary, discovered services, asset status, and skipped-host information.

**Current Implementation Note:**

The API currently checks the registered target ID but does not use its registered domain as the Nmap destination. Scanning is restricted to the local Nginx Docker lab at `127.0.0.1:8080`. External target scanning will be introduced later after implementing proper authorization and target-scope enforcement.

### 5.2 Nmap Integration

The network scanning module uses:

- Nmap service detection (`-sV`)
- TCP port identification
- XML output (`-oX`)
- Service and version identification
- Common Platform Enumeration (CPE) extraction
- Host availability detection

### 5.3 Extracted Information

The parser extracts the following information:

| Field | Description |
|---|---|
| IP address | Detected host IP address |
| Hostname | Primary hostname |
| Hostnames | All discovered hostnames |
| Host status | Host availability reported by Nmap |
| Port | Detected port number |
| Protocol | Network protocol |
| State | Port state |
| Service | Identified service |
| Product | Software or service product |
| Version | Detected software version |
| Method | Service detection method |
| Confidence | Nmap service identification confidence |
| CPE | Common Platform Enumeration identifier |

### 5.4 Port-State and Asset-Status Management

The asset storage service maps Nmap port states to application-level asset statuses.

| Nmap port state | Asset status |
|---|---|
| open | active |
| closed | inactive |
| filtered | unknown |
| unfiltered | unknown |
| open\|filtered | unknown |
| closed\|filtered | unknown |

This mapping prevents uncertain port states from being incorrectly classified as active or inactive.

The asset model stores additional network service information:

- Port state
- Service name
- Product
- Version
- Detection method
- Detection confidence
- CPE identifiers

The asset storage service updates an existing asset when a matching record is found. Otherwise, it creates a new asset.

### 5.5 Host Availability Handling

The Nmap XML parser extracts host availability information.

The network scanning router processes port information only when the host status is confirmed as `up`.

Hosts reported as `down` or `unknown` are skipped.

The router does not automatically mark previously discovered assets inactive when a host is missing or not confirmed up in the scan results.

This prevents incomplete or uncertain scan results from incorrectly changing existing asset statuses.

### 5.6 Database Transaction Management

Database transaction handling is implemented through the network scanning router and asset storage service.

The asset storage service:

- Checks whether an asset already exists.
- Updates an existing asset or creates a new one.
- Adds changes to the current SQLAlchemy database session.
- Does not independently commit database transactions.

The network scanning router controls the transaction:

1. Processes all discovered scan results.
2. Calls `db.flush()` to send pending changes to PostgreSQL and obtain generated asset IDs.
3. Prepares the API response.
4. Calls `db.commit()` once to commit the transaction.
5. Calls `db.rollback()` if an exception occurs before the transaction is committed.

This allows all uncommitted asset changes from a scan to be handled as one transaction.

### 5.7 Error Handling and Validation

The scanning module includes:

- Nmap installation verification
- Target validation
- Port input validation
- Execution timeout handling
- Nmap execution error handling
- Missing XML output detection
- Empty XML output detection
- XML parsing and scan completion validation
- Host availability handling
- Database transaction error handling

### 5.8 Current Safety Restrictions

The current Nmap implementation is restricted to:

- Target: `127.0.0.1`
- Port: `8080`
- Environment: Local Docker-based Nginx lab

External targets are rejected by the scanning service.

These restrictions are intentional during development. Authorized target-scope enforcement and configurable scanning will be implemented before enabling external assessments.

## 6. Network Scanning Testing

### 6.1 Nmap Parser and Validation Tests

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

**Result:** 13 tests passed.

### 6.2 Port-State Mapping Tests

The port-state mapping checks cover all six supported Nmap port states:

- Open
- Closed
- Filtered
- Unfiltered
- Open|filtered
- Closed|filtered

**Result:** 6 checks passed.

### 6.3 PostgreSQL Storage Tests

Database tests verify that the six supported port states are stored with their expected asset statuses.

Synthetic test records are removed after successful testing.

**Result:** 6 database checks passed.

### 6.4 API and Integration Testing

The network scanning API was tested through FastAPI Swagger documentation.

The local Nginx lab returned:

| Field | Observed result |
|---|---|
| HTTP response | 200 OK |
| Host | 127.0.0.1 |
| Host status | up |
| Port | 8080 |
| Protocol | TCP |
| Port state | open |
| Service | HTTP |
| Product | Nginx |
| Version | 1.31.10 |
| Detection confidence | 10 |
| Asset ID | 8 |
| Asset status | active |

PostgreSQL verification confirmed that the discovered service information was stored successfully.

Repeated scanning updated the existing asset record rather than creating a duplicate.

### 6.5 Overall Testing Results

| Test category | Tests/checks | Result |
|---|---:|---|
| Nmap parser and validation | 13 | Passed |
| Port-state mapping | 6 | Passed |
| PostgreSQL storage | 6 | Passed |
| **Total** | **25** | **Passed** |

The current implementation has been verified against the local Docker-based Nginx lab. External target scanning and broader assessment capabilities remain part of future development.



## 7. Unified External Asset Discovery

### 7.1 Overview

The unified discovery module coordinates the existing subdomain discovery, DNS discovery, HTTP probing, and asset storage services through a single workflow.

The objective is to provide one API endpoint that executes multiple discovery modules and returns a consolidated assessment response.

### 7.2 Discovery Workflow

The unified discovery workflow consists of the following stages:

1. Subdomain Discovery
   - Uses Subfinder to discover subdomains.
   - Filters discovered hostnames against the registered root domain.
   - Stores valid subdomains in the asset inventory.

2. DNS Discovery
   - Performs DNS record discovery for the root domain and discovered subdomains.
   - Collects supported DNS records.
   - Stores DNS information in the asset inventory.

3. HTTP Probing
   - Attempts HTTP and HTTPS probing for the root domain and discovered subdomains.
   - Normalizes HTTP probing results.
   - Filters returned hostnames against the registered domain scope.
   - Stores identified web services.

4. Database Transaction
   - Flushes pending asset changes.
   - Retrieves generated asset IDs.
   - Commits successful changes in one database transaction.
   - Rolls back the transaction if an unexpected error occurs.

### 7.3 Authorized Scope Validation

The discovery orchestrator includes an authorized-scope validation function.

The function accepts:
- The registered root domain.
- Hostnames belonging to that root domain.

It rejects unrelated hostnames, including deceptive suffix matches such as `evil-example.com` and hostnames such as `example.com.attacker.org`.

The unified API also checks whether the target exists and whether authorization has been confirmed before starting the workflow.

**Important:** Authorization confirmation is an application-level check. It does not independently establish legal ownership or permission to scan a target.

### 7.4 Unified API Endpoint

The discovery workflow is exposed through the following endpoint:

| Property | Value |
|---|---|
| HTTP method | POST |
| Endpoint | `/discovery/run` |
| Parameter | `target_id` |
| Parameter type | Integer |
| Successful response | 200 OK |
| Missing target | 404 Not Found |
| Authorization not confirmed | 403 Forbidden |

Example request:

`POST /discovery/run?target_id=1`

The response contains:
- Target ID and root domain.
- Subdomain discovery results.
- DNS discovery results.
- HTTP probing results.
- Total assets saved.
- Saved asset details.
- Module execution errors.

### 7.5 Error Handling

The unified discovery workflow supports partial module failures.

A failure in an individual discovery module is recorded in the response, allowing the remaining modules to continue where possible.

Unexpected errors outside the individual module handlers trigger database rollback.

The API returns appropriate HTTP errors for missing targets, unconfirmed authorization, and unexpected execution failures.

### 7.6 Automated Testing

The unified discovery implementation was tested using Python `unittest` and mocked dependencies.

#### 7.6.1 Discovery Orchestrator Tests

Three tests were executed:

- Authorized scope validation.
- Complete discovery workflow.
- Database rollback on unexpected failure.

**Result:** 3 tests passed.

#### 7.6.2 Unified Discovery API Tests

Three API integration tests were executed:

- Successful discovery request.
- Unauthorized target rejection.
- Target not found handling.

**Result:** 3 tests passed.

#### 7.6.3 Combined Test Results

| Test category | Tests | Result |
|---|---:|---|
| Discovery orchestrator | 3 | Passed |
| Unified discovery API | 3 | Passed |
| **Total** | **6** | **Passed** |

All six tests passed successfully.

The tests use mocked discovery functions and a mocked database session. They verify application logic and API behavior without performing real external discovery or modifying PostgreSQL records.

### 7.7 Current Implementation Limitations

- External discovery has not yet been validated against an explicitly authorized production target.
- The Nmap network scanning module remains restricted to the local Docker lab.
- The unified workflow currently coordinates subdomain, DNS, and HTTP discovery; Nmap scanning is not yet part of this orchestrator.
- Authorization confirmation is currently an application-level flag and requires stronger scope enforcement before production use.
- Continuous monitoring, scheduled discovery, CVE correlation, and automated alerting remain future development tasks.



# 8. Asset Inventory Enhancement

## 8.1 Overview

The Asset Inventory module manages discovered assets and provides filtering, sorting, pagination, and asset change tracking.

## 8.2 Asset Change History

An asset_history database table records changes to existing assets.

Recorded information includes:
- Asset ID
- Target ID
- Change type
- Field name
- Previous value
- New value
- Observation timestamp

New assets do not generate history records. History is created when an existing asset's tracked field changes.

## 8.3 Asset History API

Endpoint:

GET /assets/{asset_id}/history

Features:
- Retrieves asset change history.
- Supports pagination using skip and limit.
- Returns 404 when the asset does not exist.
- Sorts history records by observation timestamp, newest first.

## 8.4 Asset Inventory Filtering

Endpoint:

GET /assets/

Supported filters:
- target_id
- asset_type
- status
- port_state

Multiple filters can be combined.

## 8.5 Sorting

Supported sorting fields:
- id
- discovered_at
- last_seen

Supported sorting orders:
- asc
- desc

Invalid sorting fields and orders return HTTP 400.

## 8.6 Pagination

The inventory API supports:
- skip: number of records to skip.
- limit: number of records to return.

The maximum limit is 100.

The response includes total matching assets and the number of returned records.

## 8.7 Automated Testing

Asset-related tests cover:
- Asset creation and updates.
- Asset deduplication.
- Port-state status mapping.
- Asset history creation.
- PostgreSQL history persistence.
- History API retrieval and pagination validation.
- Inventory filtering and sorting.
- Invalid parameters.

Combined test result: 23 tests passed.
