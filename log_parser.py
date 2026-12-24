

import re
import ipaddress
from pathlib import Path
from datetime import datetime, timedelta


# Pattern for reading security log entries
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<event_type>FAILED_LOGIN|SUCCESS_LOGIN) "
    r"user=(?P<username>[A-Za-z0-9_.@-]+) "
    r"ip=(?P<source_ip>\S+)$"
)


# Linux SSH logs, for example:
# Dec 23 09:00:00 server sshd[812]: Failed password for alice from 203.0.113.10 port 5022 ssh2
SSH_HEADER = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) "
    r"\S+ (?P<process>[^\s:\[]+)(?:\[\d+\])?: (?P<message>.*)$"
)

SSH_LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<username>.*) from (?P<source_ip>\S+) "
    r"port \d+ ssh2(?::.*)?$"
)


def parse_ssh_time(value):
    """Read either timestamp style used in Linux logs."""

    if "T" in value:
        return datetime.fromisoformat(value).replace(tzinfo=None)

    # The older style has no year, so use the most recent matching one
    now = datetime.now()
    parsed = datetime.strptime(f"{now.year} {value}", "%Y %b %d %H:%M:%S")

    if parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=now.year - 1)

    return parsed


def parse_ssh_line(header):
    """Extract a login event from an SSH log line."""

    login = None

    if header["process"] in ("sshd", "sshd-session"):
        login = SSH_LOGIN.match(header["message"])

    # Real logs contain many other messages; ignore them quietly
    if not login:
        return None, None

    try:
        parsed_time = parse_ssh_time(header["timestamp"])
    except ValueError:
        return None, "Invalid date or time"

    try:
        ipaddress.ip_address(login["source_ip"])
    except ValueError:
        return None, "Invalid IP address"

    return {
        "timestamp": parsed_time.strftime("%Y-%m-%d %H:%M:%S"),
        "event_type": ("FAILED_LOGIN" if login["result"] == "Failed"
                       else "SUCCESS_LOGIN"),
        "username": login["username"],
        "source_ip": login["source_ip"]
    }, None


def parse_log_line(line):
    """Extract and validate one log entry."""

    line = line.strip()

    if not line:
        return None, None

    header = SSH_HEADER.match(line)

    if header:
        return parse_ssh_line(header)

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
