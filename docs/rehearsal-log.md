# SOC Tabletop Rehearsal Log

**Project:** SOC Detection & Response Capability for a Microfinance Lending Platform  
**Client:** Ezitech  
**Prepared by:** Mubashir Ahmad  
**Environment:** Local lab using synthetic data only

## Measurement Method

All timestamps are recorded in UTC.

- **Time to Detect (TTD):** Dashboard observation timestamp minus injected event timestamp.
- **Time to Respond (TTR):** Containment completion timestamp minus dashboard observation timestamp.
- Dashboard observation time was recorded after confirming that the alert was visible. Therefore, TTD is an upper-bound measurement, not an exact alert-generation time.
- Containment actions were simulated and documented. No production systems or real borrower accounts were affected.

---

## Scenario 1 – Brute-Force Login Attack

### Exercise Details

- **Scenario:** Repeated failed login attempts against one borrower account.
- **Synthetic username:** `BRW-TEST-5001`
- **Synthetic source IP:** `203.0.113.50`
- **Injected events:** 6 failed login events.
- **Detection rule:** `rules/failed_login_brute_force.yml`
- **Log source:** `logs/authentication.jsonl`
- **Detection threshold:** 6 failures for the same username and source IP.
- **Pipeline result:** 34 matching events, 1 new alert.
- **Credential-stuffing result:** 34 matching events, 0 new alerts.

### Recorded Timestamps

| Measurement | UTC timestamp |
|---|---|
| Injected event | 2026-12-31T17:20:35.411Z |
| Dashboard observation | 2026-12-31T17:27:43.366Z |
| Containment completed | 2026-12-31T17:29:32.898Z |
| True Positive decision saved | 2026-12-31T17:32:10.022203+00:00 |

### Timing Results

- **TTD:** 7 minutes, 7.955 seconds (upper bound).
- **TTR:** 1 minute, 49.532 seconds.

### Triage and Containment

- Analyst reviewed the alert in the Streamlit dashboard.
- Alert was classified as **True Positive**.
- The following containment actions were simulated and documented:
  1. Temporarily disable or restrict the affected account.
  2. Block the suspicious source IP.
  3. Reset the affected account password.
- The analyst decision was verified in the SQLite database.

### What Went Well

- The detection rule identified the six failed login attempts.
- The pipeline created one new alert.
- The credential-stuffing rule did not create an unrelated alert.
- The analyst successfully recorded a True Positive decision.
- The runbook provided clear containment recommendations.

### What Needs Improvement

- Dashboard observation time was recorded manually after the alert became visible, so TTD is an upper-bound measurement.
- Future rehearsals should capture the exact alert appearance time more precisely.
- Containment was simulated rather than technically enforced.

### Evidence

- Synthetic events: `logs/authentication.jsonl`, lines 46–51.
- Detection rule: `rules/failed_login_brute_force.yml`.
- Pipeline: `app/pipeline.py`.
- Analyst decision: SQLite `alerts` table.
- Runbook: `docs/incident-response-runbook.md`.

---

## Scenario 2 – Insecure Direct Object Reference (IDOR)

### Exercise Details

- **Scenario:** Unexpected access to another borrower's repayment-history endpoint.
- **Synthetic borrower ID:** `BRW-TEST-6001`
- **Synthetic source IP:** `203.0.113.88`
- **Injected events:** 1 unexpected API access event.
- **Detection rule:** `rules/idor_borrower_record_access.yml`
- **Log source:** `logs/api.jsonl`
- **Detection condition:** `source: mobile_api` and `result: unexpected_access`.
- **Pipeline result:** 2 matching events, 1 new alert (one existing baseline event and one new tabletop event).

### Recorded Timestamps

| Measurement | UTC timestamp |
|---|---|
| Injected event | 2026-12-31T17:41:36.841Z |
| Dashboard observation | 2026-12-31T17:44:20.076Z |
| Containment completed | 2026-12-31T17:45:20.649Z |
| True Positive decision saved | 2026-12-31T17:45:00.716277+00:00 |

### Timing Results

- **TTD:** 2 minutes, 43.235 seconds (upper bound).
- **TTR:** 1 minute, 0.573 seconds.

### Triage and Containment

- Analyst reviewed the new IDOR alert (`38d23d11`) in the Streamlit dashboard.
- Alert was classified as **True Positive**.
- The following containment actions were simulated and documented:
  1. Restrict the suspicious API session or access token.
  2. Correct the API authorization weakness so borrowers can access only their own records.
  3. Review whether other borrower records were accessed.
  4. Escalate any potential exposure of borrower information.
- The analyst decision was verified in the SQLite database.
- No real accounts, borrower records, or production services were affected.

### What Went Well

- The detection rule matched the new synthetic IDOR event.
- The pipeline created one new alert without duplicating the existing baseline alert.
- The dashboard displayed the new alert.
- The analyst successfully recorded a True Positive decision.
- The runbook provided relevant containment and investigation steps.

### What Needs Improvement

- Dashboard observation time was recorded manually after the alert became visible, so TTD is an upper-bound measurement.
- Future exercises should capture alert appearance time more precisely.
- API authorization correction and session restriction were simulated rather than technically enforced.

### Evidence

- Synthetic event: `logs/api.jsonl`, scenario `idor_tabletop`.
- Detection rule: `rules/idor_borrower_record_access.yml`.
- Pipeline: `app/pipeline.py`.
- Alert ID: `38d23d11`.
- Analyst decision: SQLite `alerts` table.
- Runbook: `docs/incident-response-runbook.md`.

---

## Scenario 3 – SQL Injection Against Lending API

### Exercise Details

- **Scenario:** Synthetic API request containing a SQL injection pattern.
- **Synthetic borrower ID:** `BRW-TEST-7001`
- **Synthetic source IP:** `203.0.113.99`
- **Injected events:** 1 suspicious API request.
- **Detection rule:** `rules/api_sql_injection.yml`
- **Log source:** `logs/api.jsonl`
- **Detection condition:** `source: mobile_api` and endpoint contains `%20OR%20`.
- **Pipeline result:** 2 matching events, 1 new alert (one existing baseline event and one new tabletop event).

### Recorded Timestamps

| Measurement | UTC timestamp |
|---|---|
| Injected event | 2026-12-31T17:48:40.070Z |
| Dashboard observation | 2026-12-31T17:51:02.609Z |
| Containment completed | 2026-12-31T17:52:09.831Z |
| True Positive decision saved | 2026-12-31T17:51:35.553053+00:00 |

### Timing Results

- **TTD:** 2 minutes, 22.539 seconds (upper bound).
- **TTR:** 1 minute, 7.222 seconds.

### Triage and Containment

- Analyst reviewed the SQL injection alert (`da878eb1`) in the Streamlit dashboard.
- Alert was classified as **True Positive** and closed.
- The following containment actions were simulated and documented:
  1. Temporarily restrict access to the affected API endpoint.
  2. Correct the vulnerable query using parameterised SQL queries.
  3. Review API logs for other suspicious requests.
  4. Check whether borrower records may have been accessed or modified.
  5. Escalate any suspected data exposure.
- The analyst decision was verified in the SQLite database.
- No real API service or database was affected.

### What Went Well

- The SQL injection detection rule matched the synthetic request.
- The pipeline created one new alert.
- The dashboard displayed the alert with High severity.
- The analyst successfully classified the alert as True Positive and closed it.
- The runbook provided useful containment and investigation guidance.

### What Needs Improvement

- Dashboard observation time was recorded manually after the alert became visible, so TTD is an upper-bound measurement.
- Future rehearsals should capture alert appearance time more precisely.
- API endpoint restriction and query correction were simulated rather than technically enforced.

### Evidence

- Synthetic event: `logs/api.jsonl`, scenario `sql_injection_tabletop`.
- Detection rule: `rules/api_sql_injection.yml`.
- Pipeline: `app/pipeline.py`.
- Alert ID: `da878eb1`.
- Analyst decision: SQLite `alerts` table.
- Runbook: `docs/incident-response-runbook.md`.

---

## Runbook Changes After Rehearsal

The incident response runbook was reviewed and updated after completing all three tabletop exercises.

The following improvements were made:

1. **Brute-force detection:** Corrected the documented detection threshold to six failed login events to match the implemented detection logic.
2. **IDOR detection:** Clarified that the detection rule requires `source: mobile_api` and `result: unexpected_access`.
3. **SQL injection detection:** Documented the exact rule conditions: `source: mobile_api` and an endpoint containing the URL-encoded pattern `%20OR%20`.
4. **TTD measurement:** Clarified that TTD ends when the analyst first observes the alert in the dashboard. Manual observation produces an upper-bound measurement.
5. **TTR measurement:** Clarified that TTR starts at dashboard observation and ends when the simulated containment action is completed.
6. **Containment limitations:** Clarified that containment actions were simulated and documented in the lab, not technically enforced against production systems.

All three tabletop exercises generated new alerts, which were classified as True Positives and verified in the SQLite database.

The recorded timings, evidence, observations, and improvement points are documented in this rehearsal log.