
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Reproducible synthetic data
random.seed(42)

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "logs"

# Create the logs directory if it does not exist
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Synthetic sample identities and IP addresses
BORROWER_IDS = ["BRW-1001", "BRW-1002", "BRW-1003", "BRW-1004"]
SOURCE_IPS = [
    "192.0.2.10",
    "192.0.2.11",
    "198.51.100.20",
    "203.0.113.15",
]

BASE_TIME = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)

def generate_auth_logs():
    """Generate synthetic authentication events."""
    events = []

    # Normal login activity
    for i in range(20):
        timestamp = BASE_TIME + timedelta(minutes=i * 3)
        events.append({
            "timestamp": timestamp.isoformat(),
            "event_type": "login",
            "username": random.choice(BORROWER_IDS),
            "source_ip": random.choice(SOURCE_IPS),
            "status": random.choice(["success", "success", "success", "failure"]),
            "source": "authentication",
            "scenario": "benign",
        })

    # Planted pattern: repeated failed login attempts
    for i in range(8):
        timestamp = BASE_TIME + timedelta(minutes=90 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "event_type": "login",
            "username": "BRW-1001",
            "source_ip": "203.0.113.99",
            "status": "failure",
            "source": "authentication",
            "scenario": "failed_login_burst"
        })
    # Planted pattern: credential stuffing across multiple accounts
    for i, username in enumerate([
        "BRW-1001",
        "BRW-1002",
        "BRW-1003",
        "BRW-1004",
        "BRW-1001",
        "BRW-1002"
    ]):
        timestamp = BASE_TIME + timedelta(minutes=110 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "event_type": "login",
            "username": username,
            "source_ip": "203.0.113.88",
            "status": "failure",
            "source": "authentication",
            "scenario": "credential_stuffing"
        })

    # Benign noise: legitimate borrower repeatedly entering a wrong password
    for i in range(5):
        timestamp = BASE_TIME + timedelta(minutes=200 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "event_type": "login",
            "username": "BRW-1003",
            "source_ip": "198.51.100.77",
            "status": "failure",
            "source": "authentication",
            "scenario": "benign_noise_brute_force"
        })
    # Benign noise: several borrowers sharing one public IP
    for i, username in enumerate([
        "BRW-1001",
        "BRW-1002",
        "BRW-1003",
        "BRW-1004",
        "BRW-1001",
        "BRW-1002"
    ]):
        timestamp = BASE_TIME + timedelta(minutes=220 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "event_type": "login",
            "username": username,
            "source_ip": "198.51.100.88",
            "status": "failure",
            "source": "authentication",
            "scenario": "benign_noise_credential_stuffing"
        })

    events.sort(key=lambda event: event["timestamp"])
    return events

def generate_web_logs():
    """Generate synthetic web application access logs."""
    events = []

    # Normal web traffic
    normal_paths = [
        "/",
        "/login",
        "/dashboard",
        "/loans",
        "/repayment-history",
        "/profile"
    ]

    for i in range(100):
        timestamp = BASE_TIME + timedelta(minutes=i * 4)
        events.append({
            "timestamp": timestamp.isoformat(),
            "source_ip": random.choice(SOURCE_IPS),
            "method": random.choice(["GET", "POST"]),
            "path": random.choice(normal_paths),
            "status_code": random.choice([200, 200, 200, 302]),
            "source": "web_access",
            "scenario": "benign",
        })

    # Planted pattern: simulated injection attempts
    injection_paths = [
        "/login?username=admin%27--",
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/products?id=1%20OR%201=1"
    ]

    for i, path in enumerate(injection_paths):
        timestamp = BASE_TIME + timedelta(minutes=100 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "source_ip": "198.51.100.99",
            "method": "GET",
            "path": path,
            "status_code": 403,
            "source": "web_access",
            "scenario": "injection_attempt"
        })

    # Planted pattern: unusual external access to admin panel
    events.append({
        "timestamp": (BASE_TIME + timedelta(minutes=115)).isoformat(),
        "source_ip": "203.0.113.66",
        "method": "GET",
        "path": "/admin",
        "status_code": 200,
        "source": "web_access",
        "scenario": "unusual_admin_access"
    })

    events.sort(key=lambda event: event["timestamp"])
    return events

def generate_api_logs():
    """Generate synthetic mobile API activity logs."""
    events = []

    # Normal API activity
    for i in range(100):
        timestamp = BASE_TIME + timedelta(minutes=i * 5)
        borrower_id = random.choice(BORROWER_IDS)

        events.append({
            "timestamp": timestamp.isoformat(),
            "source_ip": random.choice(SOURCE_IPS),
            "method": "GET",
            "endpoint": f"/api/v1/borrowers/{borrower_id}/profile",
            "borrower_id": borrower_id,
            "status_code": 200,
            "source": "mobile_api",
            "scenario": "benign",
        })

    # Planted pattern: IDOR-style access attempts
    idor_attempts = [
        (403, "access_denied"),
        (403, "access_denied"),
        (200, "unexpected_access")
    ]

    for i, (status, result) in enumerate(idor_attempts):
        timestamp = BASE_TIME + timedelta(minutes=120 + i)
        events.append({
            "timestamp": timestamp.isoformat(),
            "source_ip": "203.0.113.77",
            "method": "GET",
            "endpoint": "/api/v1/borrowers/BRW-1002/repayment-history",
            "borrower_id": "BRW-1002",
            "status_code": status,
            "result": result,
            "source": "mobile_api",
            "scenario": "idor_style_access_sequence"
        })
        
    # Planted pattern: SQL injection attempt against the API
    events.append({
        "timestamp": (BASE_TIME + timedelta(minutes=125)).isoformat(),
        "source_ip": "198.51.100.88",
        "method": "GET",
        "endpoint": "/api/v1/borrowers/search?id=1%20OR%201=1",
        "borrower_id": None,
        "status_code": 400,
        "source": "mobile_api",
        "scenario": "sql_injection_attempt"
    })

    events.sort(key=lambda event: event["timestamp"])
    return events

def save_logs(filename, events):
    """Save generated events as JSON Lines."""
    output_file = LOG_DIR / filename

    with output_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    print(f"Generated {len(events)} events: {output_file}")


def main():
    """Generate and save all synthetic log sources."""
    save_logs("authentication.jsonl", generate_auth_logs())
    save_logs("web-access.jsonl", generate_web_logs())
    save_logs("api.jsonl", generate_api_logs())

    print("\nSynthetic log generation completed.")


if __name__ == "__main__":
    main()
