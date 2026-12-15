
import json
from collections import Counter, defaultdict
from pathlib import Path

import yaml


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = PROJECT_ROOT / "rules"
LOGS_DIR = PROJECT_ROOT / "logs"


def load_rule(filename):
    """Load a Sigma YAML rule."""
    rule_path = RULES_DIR / filename

    with rule_path.open("r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def load_events(filename):
    """Load events from a JSONL log file."""
    log_path = LOGS_DIR / filename
    events = []

    with log_path.open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(json.loads(line))

    return events


def matches_selection(event, rule):
    """Evaluate the simple selection fields used by our Sigma rules."""
    selection = rule["detection"]["selection"]

    for field, expected in selection.items():
        if "|" in field:
            field_name, modifier = field.split("|", 1)
        else:
            field_name, modifier = field, None

        actual = event.get(field_name)

        if modifier == "contains":
            if expected.lower() not in str(actual).lower():
                return False
        elif actual != expected:
            return False

    return True


def matching_events(events, rule):
    """Return events matching a rule's selection."""
    return [
        event for event in events
        if matches_selection(event, rule)
    ]


def brute_force_alerts(events, threshold=5):
    """Group failed logins by username and source IP."""
    counts = Counter(
        (event["username"], event["source_ip"])
        for event in events
    )

    return [
        key for key, count in counts.items()
        if count >= threshold
    ]


def credential_stuffing_alerts(events, min_accounts=4, min_failures=5):
    """Detect failures against multiple accounts from one IP."""
    accounts_by_ip = defaultdict(set)
    failures_by_ip = Counter()

    for event in events:
        accounts_by_ip[event["source_ip"]].add(event["username"])
        failures_by_ip[event["source_ip"]] += 1

    return [
        ip for ip, accounts in accounts_by_ip.items()
        if len(accounts) >= min_accounts
        and failures_by_ip[ip] >= min_failures
    ]


def normal_events(events):
    """Return ordinary events without planted scenario markers."""
    return [
        event for event in events
        if "scenario" not in event
    ]


def test_failed_login_brute_force():
    rule = load_rule("failed_login_brute_force.yml")
    events = load_events("authentication.jsonl")

    selected = matching_events(events, rule)
    normal = normal_events(events)

    # Check that the planted brute-force pattern is detected
    planted_alerts = brute_force_alerts(selected)
    target = ("BRW-1001", "203.0.113.99")
    assert target in planted_alerts

    matched_event = next(
        event for event in selected
        if (event["username"], event["source_ip"]) == target
    )

    print(f"\nRule fired: {rule['title']}")
    print("Matched log event:")
    print(json.dumps(matched_event, indent=2))
    print("PASS: Planted brute-force pattern detected.")

    # Check that normal traffic does not trigger an alert
    normal_alerts = brute_force_alerts(
        matching_events(normal, rule)
    )
    assert normal_alerts == []
    print("PASS: Normal traffic generated no brute-force alerts.")


def test_idor_borrower_record_access():
    rule = load_rule("idor_borrower_record_access.yml")
    events = load_events("api.jsonl")

    assert matching_events(events, rule)
    assert matching_events(normal_events(events), rule) == []


def test_api_sql_injection():
    rule = load_rule("api_sql_injection.yml")
    events = load_events("api.jsonl")

    assert matching_events(events, rule)
    assert matching_events(normal_events(events), rule) == []


def test_credential_stuffing():
    rule = load_rule("credential_stuffing.yml")
    events = load_events("authentication.jsonl")

    selected = matching_events(events, rule)
    normal = normal_events(events)

    assert "203.0.113.88" in credential_stuffing_alerts(selected)
    assert credential_stuffing_alerts(
        matching_events(normal, rule)
    ) == []


def test_unusual_admin_access():
    rule = load_rule("unusual_admin_access.yml")
    events = load_events("web-access.jsonl")

    assert matching_events(events, rule)
    assert matching_events(normal_events(events), rule) == []
