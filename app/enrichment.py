# Asset enrichment information
ASSET_DETAILS = {
    "authentication": {
        "asset": "Authentication Service",
        "owner": "Identity and Access Team"
    },
    "mobile_api": {
        "asset": "Mobile API Service",
        "owner": "API Development Team"
    },
    "web_access": {
        "asset": "Web Application",
        "owner": "Web Development Team"
    }
}

# Detection rule enrichment information
RULE_DETAILS = {
    "api_sql_injection.yml": {
        "technique": "T1190",
        "severity": "High"
    },
    "credential_stuffing.yml": {
        "technique": "T1110.004",
        "severity": "High"
    },
    "failed_login_brute_force.yml": {
        "technique": "T1110.001",
        "severity": "Medium"
    },
    "idor_borrower_record_access.yml": {
        "technique": "T1190",
        "severity": "High"
    },
    "unusual_admin_access.yml": {
        "technique": "T1078",
        "severity": "High"
    }
}


def enrich_alert(rule_filename, event):
    """Add asset owner, MITRE technique and severity."""

    source = event.get("source", "unknown")

    asset_details = ASSET_DETAILS.get(source, {
        "asset": "Unknown Asset",
        "owner": "Unassigned"
    })

    rule_details = RULE_DETAILS[rule_filename]

    return {
        "asset": asset_details["asset"],
        "owner": asset_details["owner"],
        "technique": rule_details["technique"],
        "severity": rule_details["severity"]
    }
