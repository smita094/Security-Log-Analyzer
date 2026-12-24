
from collections import defaultdict
from datetime import datetime, timedelta


def get_datetime(value):
    """Convert a stored timestamp into a datetime object."""

    return datetime.fromisoformat(value)


def generate_alerts(
    events,
    failure_threshold=5,
    success_threshold=3,
    window_minutes=10,
    spray_threshold=4
):
    """Analyse events and generate suspicious activity alerts."""

    alerts = []

    failed_by_ip = defaultdict(list)
    successful_events = []

    # Separate failed and successful login events
    for event in events:

        if event["event_type"] == "FAILED_LOGIN":

            failed_by_ip[event["source_ip"]].append(event)

        elif event["event_type"] == "SUCCESS_LOGIN":

            successful_events.append(event)

    time_window = timedelta(minutes=window_minutes)

    # RULE A: Detect repeated failed login attempts
    for source_ip, failed_events in failed_by_ip.items():

        failed_events.sort(
            key=lambda item: get_datetime(item["timestamp"])
        )

        left = 0
        best_window = None
        best_count = 0

        for right, current_event in enumerate(failed_events):

            current_time = get_datetime(
                current_event["timestamp"]
            )

            # Remove failures outside the time window
            while (
                current_time -
                get_datetime(failed_events[left]["timestamp"])
                > time_window
            ):
                left += 1

            count = right - left + 1

            if count >= failure_threshold and count > best_count:

                best_count = count
                best_window = (left, right)

        if best_window:

            first_index, last_index = best_window

            first_event = failed_events[first_index]
            last_event = failed_events[last_index]

            users = {
                event["username"]
                for event in failed_events[first_index:last_index + 1]
            }

            username = (
                next(iter(users))
                if len(users) == 1
                else "multiple"
            )

            alerts.append({
                "rule_name": "Repeated Failed Login Attempts",
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "username": username,
                "first_seen": first_event["timestamp"],
                "last_seen": last_event["timestamp"],
                "event_count": best_count,
                "description": (
                    f"{best_count} failed login attempts "
                    f"from {source_ip} within "
                    f"{window_minutes} minutes."
                )
            })

    # RULE C: Detect one IP trying many different usernames
    for source_ip, failed_events in failed_by_ip.items():

        best_window = []
        best_users = set()
        left = 0

        # failed_events was already sorted by time in Rule A
        for right, current_event in enumerate(failed_events):

            while (
                get_datetime(current_event["timestamp"]) -
                get_datetime(failed_events[left]["timestamp"])
                > time_window
            ):
                left += 1

            window = failed_events[left:right + 1]
            users = {event["username"] for event in window}

            if len(users) > len(best_users):
                best_window, best_users = window, users

        if len(best_users) >= spray_threshold:

            alerts.append({
                "rule_name": "Password Spraying",
                "severity": "HIGH",
                "source_ip": source_ip,
                "username": "multiple",
                "first_seen": best_window[0]["timestamp"],
                "last_seen": best_window[-1]["timestamp"],
                "event_count": len(best_window),
                "description": (
                    f"{source_ip} failed to log in to "
                    f"{len(best_users)} different usernames within "
                    f"{window_minutes} minutes."
                )
            })

    # RULE B: Detect successful login after repeated failures
    successful_events.sort(
        key=lambda item: get_datetime(item["timestamp"])
    )

    for success in successful_events:

        source_ip = success["source_ip"]

        success_time = get_datetime(success["timestamp"])

        related_failures = []

        for failure in failed_by_ip.get(source_ip, []):

            failure_time = get_datetime(failure["timestamp"])

            if (
                timedelta(0)
                <= success_time - failure_time
                <= time_window
            ):
                related_failures.append(failure)

        if len(related_failures) >= success_threshold:

            first_failure = related_failures[0]

            alerts.append({
                "rule_name": "Successful Login After Repeated Failures",
                "severity": "HIGH",
                "source_ip": source_ip,
                "username": success["username"],
                "first_seen": first_failure["timestamp"],
                "last_seen": success["timestamp"],
                "event_count": len(related_failures),
                "description": (
                    f"Successful login for {success['username']} "
                    f"followed at least {success_threshold} "
                    f"failed attempts from {source_ip}."
                )
            })

    return alerts


if __name__ == "__main__":
    print("Security analysis module is ready.")
