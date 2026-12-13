# Threat Model – Microfinance Lending Platform

**Project:** SOC Detection & Response Capability  
**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Environment:** Fictional Microfinance Lending Platform  
**Data Classification:** Synthetic Data Only

## 1. Overview

This threat model identifies the important assets, system components, trust boundaries and potential attacker goals associated with a fictional microfinance lending platform.

The platform serves borrowers through a web application and Android application API. It also includes an administrative panel and a database.

All components and data are simulated within a personal security lab.

## 2. System Components

- Web Application
- Android Application API
- Administrative Panel
- Database

## 3. Assets

The following assets are important to the fictional microfinance lending platform:

| ID | Asset | Description | Security Importance |
|---|---|---|---|
| A-01 | National ID Numbers | Synthetic borrower identification records. | Prevent identity theft and unauthorised disclosure. |
| A-02 | Bank Details | Synthetic bank account and payment information. | Protect financial information and prevent fraud. |
| A-03 | Repayment History | Borrower repayment records and loan payment status. | Maintain confidentiality and data integrity. |
| A-04 | Borrower Account Credentials | Simulated usernames and password records. | Prevent account compromise and unauthorised access. |
| A-05 | Loan Application Records | Synthetic loan applications, amounts and approval status. | Prevent unauthorised modification and disclosure. |
| A-06 | Authentication Tokens | Simulated web sessions and Android API access tokens. | Prevent session hijacking and account impersonation. |
| A-07 | Administrative Accounts | Accounts used by platform administrators and staff. | Protect privileged access to platform functions. |
| A-08 | Security Logs | Authentication, web access and API activity records. | Support threat detection, investigation and incident response. |

All borrower and financial information is synthetic and created exclusively for this project.

## 4. Trust Boundaries

Trust boundaries separate system components with different access levels. Data crossing these boundaries must be protected and monitored.

| ID | Trust Boundary | Description | Security Risk |
|---|---|---|---|
| TB-01 | Borrower to Web Application | Boundary between borrowers using browsers and the web application. | Unauthorised access, credential attacks and injection attempts. |
| TB-02 | Android Application to Mobile API | Boundary between the Android application and backend API. | API abuse, token theft and IDOR attacks. |
| TB-03 | Web Application to Database | Boundary between the web application backend and borrower database. | SQL injection and unauthorised data access. |
| TB-04 | Admin Panel to Database | Boundary between privileged administrative functions and stored records. | Privilege abuse and unauthorised record modification. |
| TB-05 | External Users to Admin Panel | Boundary protecting administrative access from ordinary users and external attackers. | Administrative account compromise and privilege escalation. |

All trust boundaries are simulated within the project's fictional architecture.

## 5. Attacker Goals

The following attacker goals represent realistic threats against the fictional lending platform:

| ID | Attacker Goal | Description |
|---|---|---|
| G-01 | Compromise Borrower Accounts | Attempt repeated password guesses to gain access to borrower accounts. |
| G-02 | Exploit Web Application Vulnerabilities | Attempt SQL injection or other application vulnerabilities to access backend resources. |
| G-03 | Access Other Borrowers' Records | Exploit broken access controls (IDOR) to view another borrower's loan or repayment information. |
| G-04 | Steal Authentication Tokens | Obtain session or API tokens to impersonate legitimate users. |
| G-05 | Compromise Administrative Accounts | Use stolen or abused valid credentials to gain privileged access to the administrative panel. |
| G-06 | Steal Sensitive Financial Data | Attempt to collect and transfer borrower identification, bank details and repayment records. |

## 6. MITRE ATT&CK Mapping

Each attacker goal is mapped to a relevant MITRE ATT&CK Enterprise technique.

| Goal ID | MITRE ATT&CK Technique | Technique ID | Relevance |
|---|---|---|---|
| G-01 | Brute Force: Password Guessing | T1110.001 | Repeated password guessing against borrower accounts. |
| G-02 | Exploit Public-Facing Application | T1190 | Exploiting vulnerabilities in the web application, including injection attempts. |
| G-03 | Exploit Public-Facing Application | T1190 | A broad mapping for exploitation of an application weakness. IDOR is a broken access-control vulnerability and does not have a dedicated one-to-one ATT&CK technique mapping. |
| G-04 | Steal Application Access Token | T1528 | Obtaining application access tokens to impersonate legitimate users. |
| G-05 | Valid Accounts | T1078 | Using compromised legitimate credentials to access administrative functions. |
| G-06 | Exfiltration Over Web Service | T1567 | Attempting to transfer collected sensitive data through a web service. |

These mappings provide a starting point for detection engineering in Task 2. They describe attacker behaviours and do not imply that an actual compromise has occurred.

**Mapping note:** MITRE ATT&CK does not provide a dedicated technique specifically for IDOR. T1190 is used as a related, broad mapping for exploitation of a public-facing application weakness. The mapping should not be interpreted as an exact classification of every IDOR scenario.

## 7. Threat Model Diagram

![Microfinance Lending Platform Threat Model](microfinance-threat-model.png)

## 8. Security Assumptions and Limitations

All testing uses synthetic data and is restricted to the authorised personal lab environment.