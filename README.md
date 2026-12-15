# SOC Detection & Response Capability for a Microfinance Lending Platform

**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Project Type:** Blue Team / Security Operations Center (SOC)  
**Status:** Task 2 – Detection Engineering and Testing Completed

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
python -m pip install pyyaml pytest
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

## 7. Project Structure

```text
microfinance-lending-soc/
├── docs/
├── logs/
├── rules/
│   ├── api_sql_injection.yml
│   ├── credential_stuffing.yml
│   ├── failed_login_brute_force.yml
│   ├── idor_borrower_record_access.yml
│   └── unusual_admin_access.yml
├── scripts/
│   └── generate_logs.py
├── tests/
│   └── test_detection_rules.py
├── .gitignore
└── README.md
```

## 8. Safety and Limitations

All security events and borrower records used in this project are fictional and synthetically generated.

The detection rules and tests demonstrate basic SOC detection concepts in a controlled lab environment. They are not a production-ready monitoring solution.
