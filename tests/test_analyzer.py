
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database

from log_parser import parse_log_line
from analyzer import generate_alerts


class TestLogParser(unittest.TestCase):

    def test_valid_log_line(self):

        line = (
            "2026-12-23 09:00:00 "
            "FAILED_LOGIN user=alice ip=203.0.113.10"
        )

        record, error = parse_log_line(line)

        self.assertIsNone(error)
        self.assertEqual(record["username"], "alice")
        self.assertEqual(record["event_type"], "FAILED_LOGIN")

    def test_invalid_ip(self):

        line = (
            "2026-12-23 09:00:00 "
            "FAILED_LOGIN user=alice ip=999.999.999.999"
        )

        record, error = parse_log_line(line)

        self.assertIsNone(record)
        self.assertEqual(error, "Invalid IP address")

    def test_invalid_log_format(self):

        line = "This is not a valid security log."

        record, error = parse_log_line(line)

        self.assertIsNone(record)
        self.assertEqual(error, "Incorrect log format")


class TestSecurityAnalyzer(unittest.TestCase):

    def create_event(self, minute, event_type):

        return {
            "timestamp": f"2026-12-23 09:{minute:02d}:00",
            "event_type": event_type,
            "username": "alice",
            "source_ip": "203.0.113.10"
        }

    def test_five_failed_attempts_generate_alert(self):

        events = [
            self.create_event(i, "FAILED_LOGIN")
            for i in range(5)
        ]

        alerts = generate_alerts(events)

        self.assertTrue(
            any(
                alert["rule_name"]
                == "Repeated Failed Login Attempts"
                for alert in alerts
            )
        )

    def test_three_failures_followed_by_success(self):

        events = [
            self.create_event(i, "FAILED_LOGIN")
            for i in range(3)
        ]

        events.append(
            self.create_event(5, "SUCCESS_LOGIN")
        )

        alerts = generate_alerts(events)

        self.assertTrue(
            any(
                alert["severity"] == "HIGH"
                for alert in alerts
            )
        )

    def test_four_failed_attempts_do_not_trigger_rule(self):

        events = [
            self.create_event(i, "FAILED_LOGIN")
            for i in range(4)
        ]

        alerts = generate_alerts(events)

        self.assertEqual(alerts, [])

    def test_password_spraying_generates_alert(self):

        events = []

        for minute, user in enumerate(["a", "b", "c", "d"]):
            event = self.create_event(minute, "FAILED_LOGIN")
            event["username"] = user
            events.append(event)

        alerts = generate_alerts(events)

        self.assertEqual(
            [alert["rule_name"] for alert in alerts],
            ["Password Spraying"]
        )


class TestSshLogs(unittest.TestCase):

    def test_failed_ssh_login(self):

        record, error = parse_log_line(
            "Dec 23 09:00:00 server sshd[812]: Failed password for "
            "invalid user bob from 203.0.113.10 port 5022 ssh2"
        )

        self.assertIsNone(error)
        self.assertEqual(record["event_type"], "FAILED_LOGIN")
        self.assertEqual(record["username"], "bob")

    def test_accepted_ssh_key(self):

        record, _ = parse_log_line(
            "2026-12-23T09:00:00.123456+05:30 server sshd-session[9]: "
            "Accepted publickey for alice from 203.0.113.10 port 5022 "
            "ssh2: ED25519 SHA256:abc"
        )

        self.assertEqual(record["event_type"], "SUCCESS_LOGIN")

    def test_other_log_lines_are_ignored(self):

        result = parse_log_line(
            "Dec 23 09:00:00 server CRON[5]: session opened for user root"
        )

        self.assertEqual(result, (None, None))


class TestDuplicateDetection(unittest.TestCase):

    def test_only_new_lines_are_imported(self):

        with tempfile.TemporaryDirectory() as folder:
            with patch.object(database, "DB_PATH", Path(folder) / "t.db"):
                database.create_tables()

                record = {
                    "timestamp": "2026-12-23 09:00:00",
                    "event_type": "FAILED_LOGIN",
                    "username": "alice",
                    "source_ip": "203.0.113.10",
                    "source_file": "auth.log",
                    "line_number": 1,
                    "raw_line": "first"
                }
                edited = dict(record, raw_line="edited")

                self.assertEqual(database.import_events([record]), 1)
                self.assertEqual(database.import_events([record]), 0)
                self.assertEqual(database.import_events([edited]), 1)


if __name__ == "__main__":
    unittest.main()
