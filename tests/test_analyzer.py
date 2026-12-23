
import unittest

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


if __name__ == "__main__":
    unittest.main()
