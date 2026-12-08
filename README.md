# Docker Container Security Assessment

A professional web application for assessing Docker container security,
detecting misconfigurations, and visualizing vulnerability findings.

---

## Current Progress

**Phase 1 Complete — Demo Dashboard**

The application runs fully in demo mode. No real Docker connection is required yet.

---

## Features Implemented

- Professional cybersecurity dashboard UI
- Summary cards (total containers, secure, vulnerable, findings by severity)
- Container table with security scores and risk levels
- Per-container security findings table (7 checks)
- Risk engine with configurable scoring
- REST API endpoints (`/api/dashboard/summary`, `/api/containers`)
- Fully demo-data driven — safe to run on Windows without Docker

---

## Technology Stack

| Layer      | Technology              |
|------------|-------------------------|
| Backend    | Python 3, Flask         |
| Frontend   | HTML5, CSS3, JavaScript |
| Scanning   | Docker SDK, Trivy (future) |
| Platform   | Windows (dev), Kali Linux (lab) |

---

## Project Structure

```
docker-security-assessment/
├── app.py                    # Flask application entry point
├── requirements.txt
├── README.md
├── .gitignore
├── scanner/
│   ├── __init__.py
│   ├── docker_scanner.py     # Demo data + future Docker API calls
│   ├── security_checks.py    # 7 defensive security check functions
│   └── risk_engine.py        # Score calculation and risk classification
├── templates/
│   ├── base.html             # Shared layout and navigation
│   ├── dashboard.html        # Main dashboard page
│   └── containers.html       # Container detail and findings page
└── static/
    ├── css/style.css
    └── js/dashboard.js
```

---

## Installation

```bash
# 1. Clone or download the project
cd docker-security-assessment

# 2. Activate virtual environment (Windows)
venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

---

## How to Run

```bash
python app.py
```

Open your browser at: **http://127.0.0.1:5000**

---

## Current Demo Mode

The application currently uses **demo data** to simulate three Docker containers:

| Container                  | Image                   | Risk Level  | Score |
|----------------------------|-------------------------|-------------|-------|
| security-test-nginx        | nginx:latest            | MEDIUM RISK | 72    |
| test-ubuntu                | ubuntu:latest           | LOW RISK    | 85    |
| vulnerable-test-container  | vulnerable-image:latest | CRITICAL RISK | 15  |

This is intentional. The Windows development environment cannot directly
access the Kali Linux Docker daemon at this stage.

---

## Future Integration (Kali Linux + Docker + Trivy)

Planned for the next phase:

- Connect Flask to the remote Kali Linux Docker daemon via TCP or SSH tunnel
- Replace demo data in `scanner/docker_scanner.py` with real `docker.from_env()` calls
- Integrate Trivy vulnerability scanning via subprocess
- Add report generation (PDF/HTML export)
- Add real-time scan progress

---

## Ethical Use Disclaimer

This tool is developed strictly for **authorized, defensive cybersecurity purposes**
as part of an academic college project.

- Only scan containers and images you own or have explicit written permission to assess.
- Do not use this tool against unauthorized systems.
- This tool contains no exploitation, attack, or malicious features.
- The author is not responsible for any misuse of this software.
