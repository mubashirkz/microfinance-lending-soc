from app.validation import validate_log_line

def test_valid_authentication_log():
    valid = (
        '{"timestamp":"2026-12-18T10:00:00+00:00",'
        '"event_type":"login",'
        '"username":"BRW-1001",'
        '"source_ip":"192.0.2.10",'
        '"status":"failure",'
        '"source":"authentication"}'
    )

    result = validate_log_line(valid, "authentication")

    assert result is not None
    assert result["username"] == "BRW-1001"


def test_invalid_authentication_log():
    invalid = '{"username":"BRW-1001"}'

    result = validate_log_line(invalid, "authentication")

    assert result is None


def test_malformed_json_log():
    invalid = '{"timestamp":'

    result = validate_log_line(invalid, "authentication")

    assert result is None