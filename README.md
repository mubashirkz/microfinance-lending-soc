# SOC Detection & Response Capability for a Microfinance Lending Platform

**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Project Type:** Blue Team / Security Operations Center (SOC)  
**Status:** Task 1, Task 2, and Task 3 Completed; Task 4 – Detection Tuning and False-Positive Measurement awaiting for approval.
## 1. Project Overview

This project focuses on designing and demonstrating a small Security Operations Center (SOC) capability for a fictional microfinance lending platform.

The platform serves approximately 40,000 fictional borrowers through a web application and Android mobile application.

The project uses a personal security lab and entirely synthetic data. No real borrower information, production systems, or third-party infrastructure is accessed or tested.

## 2. Project Objectives

- Identify important platform assets and security risks.
- Define system components and trust boundaries.
- Generate realistic synthetic security logs.
- Develop and test Sigma detection rules.
- Demonstrate security monitoring and incident handling.

## 3. Task 1 – Scope and Threat Modelling

### Scope and Authorisation

The project scope and authorisation statement defines the permitted lab environment, authorised activities, and safety limitations.

[View Scope and Authorisation](docs/scope-and-authorisation.md)

### Threat Model

The threat model identifies the platform's important assets, trust boundaries, attacker goals, and relevant MITRE ATT&CK techniques.

[View Threat Model](docs/threat-model.md)

### Threat Model Diagram

![Microfinance Lending Platform Threat Model](docs/microfinance-threat-model.png)

## 4. Synthetic Log Generation

The project includes a Python script that generates synthetic security events for SOC detection and response exercises.

### Run the Generator

Make sure Python 3 is installed, then run this command from the project root:

```bash
python scripts/generate_logs.py
```

### Generated Log Files

The generator creates three JSON Lines files inside the `logs/` directory:

- `authentication.jsonl` – normal login activity, failed-login bursts, and credential-stuffing attempts.
- `web-access.jsonl` – normal web requests, simulated injection attempts, and unusual admin-panel access.
- `api.jsonl` – mobile API activity, an IDOR-style access sequence, and an API SQL injection attempt.

A total of 82 synthetic events are generated.

For more information, see [Logs Documentation](logs/README.md).

## 5. Task 2 – Detection Engineering

Five Sigma detection rules were developed to identify important attack scenarios affecting the fictional lending platform.

### Detection Rules

| Rule file | Detection purpose |
|---|---|
| `failed_login_brute_force.yml` | Repeated failed login attempts |
| `idor_borrower_record_access.yml` | Unexpected borrower record access |
| `api_sql_injection.yml` | SQL injection attempts against the API |
| `credential_stuffing.yml` | Failed logins across multiple borrower accounts |
| `unusual_admin_access.yml` | Access to the admin panel from an unusual source |

All five rules include descriptions, MITRE ATT&CK tags, false-positive notes, and severity levels.

The rules are stored in the `rules/` directory.

## 6. Automated Detection Testing

A Python testing harness was created to evaluate the detection logic against the synthetic logs.

### Requirements

Install the required Python packages:

```bash
python -m pip install -r requirements.txt
```

### Run the Tests

From the project root, execute:

```bash
python -m pytest tests/test_detection_rules.py -v
```

### Test Results

The initial validation completed successfully:

- Failed-login brute force: PASSED
- IDOR-style access: PASSED
- API SQL injection: PASSED
- Credential stuffing: PASSED
- Unusual admin access: PASSED

**Result: 5 passed, 0 failed.**

The Python harness evaluates the selection logic in the Sigma rules and performs additional event-correlation checks for brute force and credential stuffing. It is a lightweight demonstration harness, not a full Sigma backend or production SIEM engine.

## 7. Task 3 – Alert Triage Pipeline and Dashboard

A Python-based alert triage pipeline was developed to process synthetic security logs, evaluate detection rules, enrich matching events, and store alerts in a local SQLite database.

### Alert Processing

The pipeline:
- Reads authentication, web access, and mobile API logs.
- Validates log entries before processing.
- Skips malformed entries and records warnings in a pipeline error log.
- Evaluates five detection rules.
- Enriches alerts with asset names, illustrative asset owners, MITRE ATT&CK techniques, and severity levels.
- Stores alerts in SQLite.
- Prevents duplicate alerts when the pipeline is run again.

### Run the Pipeline

From the project root:

```bash
python app/pipeline.py
```

### Alert Database

Alerts are stored in `alerts.db`, which is generated locally and excluded from Git.

Each alert includes an ID, rule, asset, owner, MITRE technique, severity, status, analyst decision, timestamps, and event details.

### Input Validation

The pipeline validates JSON log entries and required fields. Invalid entries are skipped and recorded in `logs/pipeline_errors.log` without stopping the pipeline.

### Streamlit Dashboard

The dashboard displays alert information, severity, status, and analyst triage controls.

Run it with:

```bash
python -m streamlit run app/dashboard.py
```

Analysts can classify open alerts as:
- True Positive
- False Positive

The dashboard records the decision, closes the alert, and stores the decision timestamp in UTC.

### Dashboard Evidence

**Alert Overview**

![SOC Dashboard Overview](docs/dashboard-screenshot.PNG)

**Analyst Triage Controls**

![SOC Analyst Triage](docs/dashboard-triage-screenshot.PNG)

### Testing Evidence

Both analyst decision types were tested and verified in SQLite. Invalid JSON input was also tested: the pipeline continued running and recorded the validation warning.

The pipeline uses a lightweight Python evaluator for the supported Sigma rule logic and correlation checks. It is a demonstration implementation, not a full Sigma backend or production SIEM.

## 8. Task 4 – Detection Tuning and False-Positive Measurement

### Synthetic Dataset Expansion

The synthetic dataset was expanded to 253 events across authentication, web-access, and API logs. It includes normal activity, genuine attack scenarios, and benign noisy patterns.

### Detection Tuning

Two detection rules were tuned:

- **Failed Login Brute Force:** Increased the threshold from 5 to 6 events to reduce false alerts caused by legitimate failed logins.
- **Credential Stuffing:** Added a lab allowlist for `198.51.100.88` to exclude synthetic legitimate shared-IP activity.

### Before-and-After Results

| Measurement | Before Tuning | After Tuning |
|---|---:|---:|
| Total alerts | 7 | 5 |
| True-positive alerts | 5 | 5 |
| False-positive alerts | 2 | 0 |
| False-positive alert share | 28.57% | 0% |

The false-positive alert share is calculated as false-positive alerts divided by total alerts. These results apply to the synthetic test dataset.

### Tuning Report

Detailed results and explanations are available in [Detection Tuning Report](docs/tuning-report.md).

### Reproduction Instructions

Run these commands from the project root:

```bash
python scripts/generate_logs.py
python scripts/measure_detection.py
python -m pytest -v
python app/pipeline.py
```

The measurement script evaluates the generated logs independently of the SQLite database. The pipeline uses duplicate suppression, so previously stored alerts may result in zero new alerts on subsequent runs.

All 8 automated tests passed after tuning.

## 9. Project Structure

```text
microfinance-lending-soc/
├── app/
│   ├── dashboard.py
│   ├── database.py
│   ├── enrichment.py
│   ├── pipeline.py
│   └── validation.py
├── docs/
│   ├── dashboard-screenshot.PNG
│   ├── dashboard-triage-screenshot.PNG
│   ├── microfinance-threat-model.drawio
│   ├── microfinance-threat-model.png
│   ├── scope-and-authorisation.md
│   └── threat-model.md
│   ├── tuning-report.md
├── logs/
│   ├── api.jsonl
│   ├── authentication.jsonl
│   ├── web-access.jsonl
│   └── README.md
├── rules/
│   ├── api_sql_injection.yml
│   ├── credential_stuffing.yml
│   ├── failed_login_brute_force.yml
│   ├── idor_borrower_record_access.yml
│   └── unusual_admin_access.yml
├── scripts/
│   └── generate_logs.py
│   └── measure_detection.py
├── tests/
│   ├── test_detection_rules.py
│   └── test_validation.py
├── .gitignore
├── requirements.txt
└── README.md
```

Generated files such as `alerts.db`, `pipeline_errors.log`, Python cache folders, and temporary testing helpers are excluded from the documented project structure.

## 10. Safety and Limitations

All security events and borrower records used in this project are fictional and synthetically generated.

The detection rules and tests demonstrate basic SOC detection concepts in a controlled lab environment. They are not a production-ready monitoring solution.
