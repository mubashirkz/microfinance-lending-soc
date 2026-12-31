
# Incident Response Runbook
## Project 6 – Microfinance Lending Platform SOC

**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Environment:** Synthetic microfinance lending platform lab  
**Scope:** Brute force, IDOR, and SQL injection

---

## 1. Purpose

This runbook explains how the development team should detect, investigate, respond to, and document three common security incidents affecting the microfinance lending platform.

All procedures are designed for the project's local lab and use generated sample logs only. No real borrower accounts, customer records, or production systems are accessed.

## 2. Incident Response Process

Each incident follows four main stages:

1. **Detection:** Identify suspicious activity through detection rules, generated logs, and the SOC dashboard.
2. **Triage:** Review the alert, investigate related events, and decide whether it is a True Positive or False Positive.
3. **Containment:** Document and simulate the appropriate action to stop further suspicious activity.
4. **Evidence:** Preserve relevant log entries, alert details, timestamps, and analyst decisions.

---

## 3. Scenario One – Brute-Force Login Attack

### Description

An attacker repeatedly attempts to log in to a borrower account using different passwords.

This activity may indicate an attempt to gain unauthorized access to borrower accounts.

### Detection

- Review authentication logs in `logs/authentication.jsonl`.
- Look for repeated failed login events.
- Check the username and source IP address.
- Review the detection rule in rules/failed_login_brute_force.yml.
- Investigate repeated failures associated with the same username and source IP.

**Detection logic:** The Python correlation logic identifies at least six failed login attempts for the same username and source IP.

**MITRE ATT&CK:** T1110.001 – Password Guessing.

### Triage

1. Open the Streamlit SOC dashboard.
2. Locate the brute-force alert.
3. Review the affected username and source IP.
4. Check the related authentication log entries.
5. Determine whether the activity is suspicious or potentially legitimate.
6. Record the analyst decision as True Positive or False Positive.

### Containment

For a confirmed incident:

1. Recommend temporarily disabling or restricting the affected account.
2. Recommend blocking the suspicious source IP through the appropriate security controls.
3. Recommend resetting the affected account's password.
4. Review related login activity for possible unauthorized access.

These actions are documented as response procedures and are not automatically enforced by the lab.

### Evidence Collection

Preserve:

- Relevant authentication log entries.
- Affected username.
- Source IP address.
- Alert severity and timestamp.
- Analyst decision.
- Containment actions recommended.

---

## 4. Scenario Two – IDOR (Insecure Direct Object Reference)

### Description

An attacker attempts to access another borrower's private information by changing a borrower ID in an API request.

This could expose sensitive information such as repayment history.

### Detection

- Review API events in `logs/api.jsonl`.
- Look for unexpected borrower record access.
- Investigate repeated access-denied responses followed by unexpected successful access.
- Review the detection rule in rules/idor_borrower_record_access.yml.

**Detection condition:** The API event must contain `source: mobile_api` and `result: unexpected_access`. Both fields must match for the rule to trigger.

**MITRE ATT&CK:** Provisional mapping – validate the technique against the specific IDOR activity.

### Triage

1. Open the SOC dashboard.
2. Locate the unexpected borrower record access alert.
3. Identify the affected borrower ID.
4. Review the source IP, API endpoint, and HTTP status codes.
5. Examine earlier denied requests from the same source.
6. Determine whether the access was authorized or suspicious.
7. Record the analyst decision.

### Containment

For a confirmed incident:

1. Recommend restricting the suspicious API session or access token.
2. Recommend correcting the API authorization checks.
3. Ensure borrowers can access only their own records.
4. Recommend reviewing access to other borrower records.
5. Escalate potential exposure of sensitive borrower information.

### Evidence Collection

Preserve:

- Relevant API log entries.
- Borrower ID involved.
- Requested API endpoint.
- Source IP address.
- HTTP status codes.
- Alert timestamp and analyst decision.
- Recommended containment actions.

---

## 5. Scenario Three – SQL Injection

### Description

An attacker attempts to manipulate application or API input fields using SQL injection patterns to access or manipulate database information.

This may expose borrower information or affect application data integrity.

### Detection

- Review suspicious requests in `logs/web-access.jsonl`.
- Review API events in `logs/api.jsonl`.
- Look for suspicious SQL-related input patterns.
- Review the detection rule in rules/api_sql_injection.yml.
- Investigate unusual HTTP responses associated with suspicious requests.

**Detection condition:** The API event must contain `source: mobile_api`, and its endpoint must contain the URL-encoded pattern `%20OR%20`. Both conditions must match for the current rule to trigger.

**Example indicators:**

- `/login?username=admin%27--`
- `/products?id=1%20OR%201=1`
- `/api/v1/borrowers/search?id=1%20OR%201=1`

**MITRE ATT&CK:** T1190 – Exploit Public-Facing Application.

### Triage

1. Open the SOC dashboard.
2. Locate the SQL injection alert.
3. Identify the affected application endpoint.
4. Review the source IP and request details in the generated logs.
5. Check the HTTP response status.
6. Determine whether the request represents a genuine attack attempt or a false positive.
7. Record the analyst decision.

### Containment

For a confirmed incident:

1. Recommend blocking or restricting the suspicious request source.
2. Recommend temporarily disabling the affected vulnerable endpoint if necessary.
3. Review the application code for unsafe SQL query handling.
4. Recommend parameterized SQL queries and proper input validation.
5. Review database activity for possible unauthorized access or modification.

### Evidence Collection

Preserve:

- Relevant web-access and API log entries.
- Suspicious request path.
- Source IP address.
- HTTP response status.
- Alert details and timestamp.
- Analyst decision.
- Recommended remediation actions.

---

## 6. Escalation and Communication

Escalate an incident to the responsible development team when:

- Unauthorized borrower information may have been accessed.
- Account compromise is suspected.
- A vulnerable API or web endpoint is identified.
- Suspicious activity continues after containment recommendations.

The relevant development teams should investigate the issue, apply fixes, and document the outcome.

## 7. Incident Closure

Before closing an incident:

1. Confirm that the suspicious activity has been investigated.
2. Record the True Positive or False Positive decision.
3. Document containment and remediation recommendations.
4. Preserve relevant evidence.
5. Record the incident outcome and lessons learned.

## 8. Lab Limitations

- All data is synthetic and generated for testing.
- The SOC pipeline detects and enriches alerts but does not automatically block attackers.
- Containment actions are documented response procedures rather than automated enforcement.
- The dashboard supports analyst True Positive and False Positive decisions.
- Rehearsal timings will be recorded separately in `docs/rehearsal-log.md`.

### TTD and TTR Measurement Boundaries

To ensure consistent measurements across all three tabletop exercises, the following boundaries will be used:

**Time to Detect (TTD)**
- Start: Timestamp of the injected attack event in the generated log.
- End: Time when the analyst first observes the corresponding alert in the Streamlit SOC dashboard.
- Calculation: Dashboard observation timestamp minus injected event timestamp.
- Measurement note: If the exact alert appearance time is not captured, record the observation time and report TTD as an upper-bound measurement.

**Time to Respond (TTR)**
- Start: Dashboard observation timestamp recorded when the analyst first confirms the alert is visible.
- End: Timestamp when the analyst completes the simulated containment action.
- Calculation: Containment completion timestamp minus dashboard observation timestamp.

Containment is simulated and documented in this lab. It does not represent automatic enforcement on a production system.

---

## 9. Review and Improvement

The runbook was reviewed and updated after completing three tabletop exercises using synthetic data.

The following improvements were identified:

1. **Brute-force detection:** Confirmed the detection threshold is six failed login attempts for the same username and source IP.
2. **IDOR detection:** Documented the exact API detection conditions (`source: mobile_api` and `result: unexpected_access`).
3. **SQL injection detection:** Documented the exact endpoint pattern (`%20OR%20`) and the required API source.
4. **Measurement accuracy:** Clarified that manually recorded dashboard observation times produce upper-bound TTD measurements.
5. **Containment procedures:** Reinforced that containment actions must be documented and verified during the tabletop exercise, while actual enforcement remains outside the lab's scope.

All three scenarios generated new alerts and were classified as True Positive. Analyst decisions were verified in the SQLite database.

Rehearsal timings, evidence, observations, and improvement opportunities are recorded in `docs/rehearsal-log.md`.

**Related document:** `docs/rehearsal-log.md`
