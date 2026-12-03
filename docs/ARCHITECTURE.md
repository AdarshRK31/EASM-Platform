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
