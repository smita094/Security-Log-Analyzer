

import re
import ipaddress
from pathlib import Path
from datetime import datetime


# Pattern for reading security log entries
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<event_type>FAILED_LOGIN|SUCCESS_LOGIN) "
    r"user=(?P<username>[A-Za-z0-9_.@-]+) "
    r"ip=(?P<source_ip>\S+)$"
)


def parse_log_line(line):
    """Extract and validate one log entry."""

    line = line.strip()

    if not line:
        return None, None

    match = LOG_PATTERN.match(line)

    if not match:
        return None, "Incorrect log format"

    data = match.groupdict()

    # Validate date and time
    try:
        parsed_time = datetime.strptime(
            data["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None, "Invalid date or time"

    # Validate IP address
    try:
        ipaddress.ip_address(data["source_ip"])
    except ValueError:
        return None, "Invalid IP address"

    data["timestamp"] = parsed_time.strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    return data, None


def parse_log_file(file_path):
    """Read and parse a complete log file."""

    path = Path(file_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Log file not found: {path}"
        )

    valid_records = []
    skipped_records = []

    with path.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            record, error = parse_log_line(line)

            if record is not None:

                record["source_file"] = str(path)
                record["line_number"] = line_number
                record["raw_line"] = line.strip()

                valid_records.append(record)

            elif error:

                skipped_records.append({
                    "line_number": line_number,
                    "reason": error
                })

    return valid_records, skipped_records
