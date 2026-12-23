import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from database import get_connection, initialize_database
from enrichment import enrich_alert
from validation import validate_log_line


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = PROJECT_ROOT / "rules"
LOGS_DIR = PROJECT_ROOT / "logs"

# Connect each detection rule to its log source.
RULE_SOURCES = {
    "api_sql_injection.yml": "api.jsonl",
    "credential_stuffing.yml": "authentication.jsonl",
    "failed_login_brute_force.yml": "authentication.jsonl",
    "idor_borrower_record_access.yml": "api.jsonl",
    "unusual_admin_access.yml": "web-access.jsonl"
}


def load_rule(filename):
    """Load a Sigma rule from YAML."""
    with (RULES_DIR / filename).open("r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def load_valid_events(filename):
    """Read and validate events from a JSONL file."""

    source_mapping = {
        "authentication.jsonl": "authentication",
        "api.jsonl": "mobile_api",
        "web-access.jsonl": "web_access"
    }

    source = source_mapping[filename]
    events = []

    with (LOGS_DIR / filename).open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            event = validate_log_line(line, source)

            if event is not None:
                events.append(event)

    return events


def matches_selection(event, rule):
    """Evaluate the selection fields used by our Sigma rules."""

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


def create_alert(rule_filename, rule, events, alert_key):
    """Enrich and save one alert in SQLite."""

    if not events:
        return False

    event = events[0]

    enrichment = enrich_alert(rule_filename, event)

    # Generate a repeatable ID to prevent duplicate alerts.
    unique_value = f"{rule_filename}:{alert_key}"

    alert_id = hashlib.sha256(
        unique_value.encode("utf-8")
    ).hexdigest()[:20]

    alert_details = {
        "matched_events": events
    }

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO alerts (
                id, rule, asset, owner, technique,
                severity, status, timestamp,
                decision, decision_timestamp, event_details
            )
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, NULL, NULL, ?)
        """, (
            alert_id,
            rule["title"],
            enrichment["asset"],
            enrichment["owner"],
            enrichment["technique"],
            enrichment["severity"],
            event["timestamp"],
            json.dumps(alert_details)
        ))

        return cursor.rowcount > 0


def process_brute_force(events, rule, filename):
    """Detect repeated failures against one account from one IP."""

    groups = defaultdict(list)

    for event in events:
        key = (event["username"], event["source_ip"])
        groups[key].append(event)

    created = 0

    for (username, source_ip), matches in groups.items():

        if len(matches) >= 6:
            alert_key = f"{username}:{source_ip}"

            if create_alert(filename, rule, matches, alert_key):
                created += 1

    return created


def process_credential_stuffing(events, rule, filename):
    """Detect failures across multiple accounts from one IP."""

    accounts_by_ip = defaultdict(set)
    events_by_ip = defaultdict(list)
    failures_by_ip = Counter()

    for event in events:
        source_ip = event["source_ip"]

        accounts_by_ip[source_ip].add(event["username"])
        events_by_ip[source_ip].append(event)
        failures_by_ip[source_ip] += 1

    allowed_source_ips = {"198.51.100.88"}

    created = 0

    for source_ip, accounts in accounts_by_ip.items():

        if source_ip in allowed_source_ips:
            continue

        if len(accounts) >= 4 and failures_by_ip[source_ip] >= 5:
            if create_alert(
                filename,
                rule,
                events_by_ip[source_ip],
                source_ip
            ):
                created += 1

    return created


def run_pipeline():
    """Process logs, apply detection rules and save alerts."""

    initialize_database()

    total_created = 0

    print("Starting SOC alert triage pipeline...")

    for filename, log_file in RULE_SOURCES.items():

        rule = load_rule(filename)
        events = load_valid_events(log_file)

        selected = [
            event for event in events
            if matches_selection(event, rule)
        ]

        if filename == "failed_login_brute_force.yml":

            created = process_brute_force(
                selected, rule, filename
            )

        elif filename == "credential_stuffing.yml":

            created = process_credential_stuffing(
                selected, rule, filename
            )

        else:
            created = 0

            for event in selected:
                alert_key = json.dumps(
                    event, sort_keys=True
                )

                if create_alert(
                    filename, rule, [event], alert_key
                ):
                    created += 1

        total_created += created

        print(
            f"{rule['title']}: "
            f"{len(selected)} matching events, "
            f"{created} new alerts"
        )

    print("--------------------------------")
    print(f"Pipeline completed. New alerts: {total_created}")


if __name__ == "__main__":
    run_pipeline()
