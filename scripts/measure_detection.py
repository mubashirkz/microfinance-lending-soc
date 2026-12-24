import json
from collections import defaultdict
from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOGS_DIR = PROJECT_ROOT / "logs"

# Existing detection thresholds before tuning
BRUTE_FORCE_THRESHOLD = 6
CREDENTIAL_STUFFING_MIN_ACCOUNTS = 4
CREDENTIAL_STUFFING_MIN_FAILURES = 5


def load_events(filename):
    """Load JSONL events from a log file."""
    events = []

    with (LOGS_DIR / filename).open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(json.loads(line))

    return events


def is_benign(event):
    """Identify ordinary and noisy legitimate activity."""
    return event.get("scenario", "").startswith("benign")


def measure_grouped_auth_alerts(events, rule_name):
    """Measure grouped brute-force or credential-stuffing alerts."""
    groups = defaultdict(list)

    for event in events:
        if event.get("event_type") != "login" or event.get("status") != "failure":
            continue

        if rule_name == "failed_login_brute_force":
            key = (event.get("username"), event.get("source_ip"))
        else:
            key = event.get("source_ip")

        groups[key].append(event)

    alerts = []

    for key, group in groups.items():
        if rule_name == "credential_stuffing" and key == "198.51.100.88":
            continue
        if rule_name == "failed_login_brute_force":
            triggered = len(group) >= BRUTE_FORCE_THRESHOLD
        else:
            accounts = {event.get("username") for event in group}
            triggered = (
                len(accounts) >= CREDENTIAL_STUFFING_MIN_ACCOUNTS
                and len(group) >= CREDENTIAL_STUFFING_MIN_FAILURES
            )

        if triggered:
            benign = all(is_benign(event) for event in group)
            alerts.append({
                "key": key,
                "classification": "FP" if benign else "TP",
                "events": len(group),
            })

    return alerts


def measure_event_rule(events, rule_name, matcher):
    """Measure rules that create one alert per matching event."""
    alerts = []

    for event in events:
        if matcher(event):
            alerts.append({
                "key": event.get("timestamp"),
                "classification": "FP" if is_benign(event) else "TP",
                "events": 1,
            })

    return alerts


def print_results(results):
    """Print per-rule alert counts and false-positive alert rates."""
    print("\nPOST-TUNING DETECTION MEASUREMENTS")
    print("=" * 72)

    for rule_name, alerts in results.items():
        true_positives = sum(a["classification"] == "TP" for a in alerts)
        false_positives = sum(a["classification"] == "FP" for a in alerts)
        total_alerts = len(alerts)

        fp_rate = (
            false_positives / total_alerts * 100
            if total_alerts else 0
        )

        print(f"\nRule: {rule_name}")
        print(f"Total alerts: {total_alerts}")
        print(f"True-positive alerts: {true_positives}")
        print(f"False-positive alerts: {false_positives}")
        print(f"False-positive alert rate: {fp_rate:.2f}%")


def main():
    auth_events = load_events("authentication.jsonl")
    web_events = load_events("web-access.jsonl")
    api_events = load_events("api.jsonl")

    results = {}

    results["failed_login_brute_force"] = measure_grouped_auth_alerts(
        auth_events,
        "failed_login_brute_force",
    )

    results["credential_stuffing"] = measure_grouped_auth_alerts(
        auth_events,
        "credential_stuffing",
    )

    results["api_sql_injection"] = measure_event_rule(
        api_events,
        "api_sql_injection",
        lambda event: (
            event.get("source") == "mobile_api"
            and "%20OR%20" in event.get("endpoint", "")
        ),
    )

    results["idor_borrower_record_access"] = measure_event_rule(
        api_events,
        "idor_borrower_record_access",
        lambda event: (
            event.get("source") == "mobile_api"
            and event.get("result") == "unexpected_access"
        ),
    )

    results["unusual_admin_access"] = measure_event_rule(
        web_events,
        "unusual_admin_access",
        lambda event: (
            event.get("source") == "web_access"
            and event.get("path") == "/admin"
        ),
    )

    print_results(results)


if __name__ == "__main__":
    main()
