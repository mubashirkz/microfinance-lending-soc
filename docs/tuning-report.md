# Detection Tuning and False-Positive Measurement Report

## 1. Overview

This report documents the tuning and evaluation of five detection rules for the fictional microfinance lending platform SOC.

The evaluation used 253 synthetic log events across authentication, web-access, and API logs. The dataset includes normal activity, genuine attack scenarios, and benign noisy activity.

No real customer data or production systems were used.

## 2. Measurement Method

The detection measurement script is:

`scripts/measure_detection.py`

The false-positive alert rate is calculated as:

**False-positive alert rate = (False-positive alerts / Total alerts) × 100**

This is an alert-based false-positive share, not a conventional event-level false-positive rate.

## 3. Before-and-After Results

| Detection Rule | Before Alerts | Before FP Rate | After Alerts | After FP Rate |
|---|---:|---:|---:|---:|
| Failed Login Brute Force | 2 | 50% | 1 | 0% |
| Credential Stuffing | 2 | 50% | 1 | 0% |
| API SQL Injection | 1 | 0% | 1 | 0% |
| IDOR Borrower Record Access | 1 | 0% | 1 | 0% |
| Unusual Admin Access | 1 | 0% | 1 | 0% |
| **Total** | **7** | **28.57%** | **5** | **0%** |

Before tuning, there were 5 true-positive alerts and 2 false-positive alerts.

After tuning, there were 5 true-positive alerts and 0 false-positive alerts.

## 4. Tuning Changes

### Failed Login Brute Force

- Previous threshold: 5 events.
- New threshold: 6 events.
- Reason: A benign pattern of five failed logins triggered a false alert.
- Result: The benign alert was removed while the genuine eight-event attack remained detectable.

### Credential Stuffing

- Previous condition: At least four accounts and five failures from one IP.
- Tuning change: Added an allowlist for `198.51.100.88`.
- Reason: The synthetic dataset uses this address to represent legitimate shared public-IP activity.
- Result: The benign alert was removed while the genuine credential-stuffing scenario remained detectable.

The allowlist is for this synthetic lab only. Real deployments require investigation and approval before allowlisting an IP address.

### Other Detection Rules

SQL injection, IDOR, and unusual admin access rules were not changed because the baseline dataset produced no false-positive alerts for these rules.

## 5. Validation

The following checks were completed:

- Synthetic dataset expanded to 253 events.
- Five detection rules evaluated.
- Five genuine alerts retained after tuning.
- Zero false-positive alerts in the post-tuning dataset.
- All 8 automated tests passed.
- Actual SOC alert pipeline executed successfully.
- SQLite database contained one stored alert for each detection rule.

## 6. Reproduction Instructions

From the project root, run:

```bash
python scripts/generate_logs.py
python scripts/measure_detection.py
python -m pytest -v
python app/pipeline.py
```

The measurement script evaluates the generated logs independently of the SQLite alert database, avoiding duplicate-suppression effects from previous pipeline runs.

## 7. Conclusion

The tuning process reduced the measured false-positive alert share from 28.57% to 0% while retaining all five genuine detection scenarios in the synthetic dataset.

The results demonstrate how threshold tuning and carefully controlled allowlisting can reduce unnecessary alerts without losing the tested attack detections.

These results are specific to the synthetic test dataset and do not guarantee the same performance in a production environment.
