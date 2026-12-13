# SOC Detection & Response Capability for a Microfinance Lending Platform

**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Project Type:** Blue Team / Security Operations Center (SOC)  
**Status:** Task 1 – Scope and Threat Modelling

## 1. Project Overview

This project focuses on designing and demonstrating a small Security Operations Center (SOC) capability for a fictional microfinance lending platform.

The platform serves approximately 40,000 fictional borrowers through a web application and Android mobile application.

The project uses a personal security lab and entirely synthetic data. No real borrower information, production systems, or third-party infrastructure is accessed or tested.

## 2. Project Objectives

- Identify important platform assets and security risks.
- Define system components and trust boundaries.
- Generate realistic synthetic security logs.
- Develop detection rules and incident response procedures.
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

    python scripts/generate_logs.py

### Generated Log Files

The generator creates three JSON Lines files inside the `logs/` directory:

- `authentication.jsonl` – authentication events and failed-login bursts.
- `web-access.jsonl` – web requests and simulated injection attempts.
- `api.jsonl` – mobile API activity and an IDOR-style access sequence.

A total of 74 synthetic events are generated.

For more information, see [Logs Documentation](logs/README.md).