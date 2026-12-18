import json
import logging
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Save validation errors in a separate log file
ERROR_LOG = PROJECT_ROOT / "logs" / "pipeline_errors.log"

logging.basicConfig(
    filename=ERROR_LOG,
    level=logging.WARNING,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

REQUIRED_FIELDS = {
    "authentication": [
        "timestamp", "event_type", "username",
        "source_ip", "status", "source"
    ],
    "mobile_api": [
        "timestamp", "source_ip", "method",
        "endpoint", "borrower_id", "status_code", "source"
    ],
    "web_access": [
        "timestamp", "source_ip", "method",
        "path", "status_code", "source"
    ]
}


def validate_log_line(line, log_source):
    """Parse and validate one JSONL event."""

    try:
        event = json.loads(line)

        if not isinstance(event, dict):
            raise ValueError("Log entry must be a JSON object")

        if log_source not in REQUIRED_FIELDS:
            raise ValueError(f"Unknown log source: {log_source}")

        missing = [
            field for field in REQUIRED_FIELDS[log_source]
            if field not in event
        ]

        if missing:
            raise ValueError(f"Missing required fields: {missing}")

        if not isinstance(event["timestamp"], str):
            raise ValueError("Timestamp must be a string")

        return event

    except (json.JSONDecodeError, ValueError) as error:
        logging.warning(
            "Skipped invalid %s log line: %s | Error: %s",
            log_source,
            line.strip(),
            error
        )
        return None
