
import csv
from pathlib import Path

import database
from log_parser import parse_log_file
from analyzer import generate_alerts


PROJECT_DIR = Path(__file__).resolve().parent

DEFAULT_LOG = PROJECT_DIR / "sample_logs" / "auth.log"

REPORT_DIR = PROJECT_DIR / "reports"


def import_logs():

    print("\n--- IMPORT SECURITY LOGS ---")

    file_input = input(
        "Enter log file path (press Enter for sample log): "
    ).strip()

    file_path = file_input if file_input else DEFAULT_LOG

    try:

        records, skipped = parse_log_file(file_path)

        inserted = database.import_events(records)

        print("\nLog import completed!")
        print("Valid records:", len(records))
        print("New records imported:", inserted)
        print("Already imported:", len(records) - inserted)
        print("Invalid lines skipped:", len(skipped))

        if skipped:

            print("\nSkipped line details:")

            for item in skipped:
                print(
                    f"Line {item['line_number']}: "
                    f"{item['reason']}"
                )

    except FileNotFoundError as error:

        print("File error:", error)

    except (OSError, UnicodeError) as error:

        print("Unable to read log file:", error)


def view_events():

    print("\n--- IMPORTED SECURITY EVENTS ---")

    events = database.get_all_events()

    if not events:
        print("No events found. Import a log file first.")
        return

    print("-" * 95)

    for event in events:

        print(
            f"ID: {event['id']} | "
            f"Time: {event['timestamp']} | "
            f"Event: {event['event_type']} | "
            f"User: {event['username']} | "
            f"IP: {event['source_ip']}"
        )

    print("-" * 95)

    print("Total events:", len(events))


def analyse_events():

    print("\n--- SECURITY ANALYSIS ---")

    events = database.get_all_events()

    if not events:
        print("No events found. Import logs first.")
        return

    alerts = generate_alerts(events)

    database.replace_alerts(alerts)

    print("Analysis completed!")
    print("Total events analysed:", len(events))
    print("Alerts generated:", len(alerts))

    if not alerts:
        print("No suspicious activity detected by the configured rules.")

    for alert in alerts:

        print("\nSeverity:", alert["severity"])
        print("Rule:", alert["rule_name"])
        print("IP Address:", alert["source_ip"])
        print("Username:", alert["username"])
        print("Event count:", alert["event_count"])
        print("Description:", alert["description"])


def view_alerts():

    print("\n--- SECURITY ALERTS ---")

    alerts = database.get_all_alerts()

    if not alerts:
        print("No alerts found. Run security analysis first.")
        return

    for alert in alerts:

        print("\n" + "=" * 55)

        print("Alert ID:", alert["id"])
        print("Rule:", alert["rule_name"])
        print("Severity:", alert["severity"])
        print("IP Address:", alert["source_ip"])
        print("Username:", alert["username"])
        print("First Seen:", alert["first_seen"])
        print("Last Seen:", alert["last_seen"])
        print("Event Count:", alert["event_count"])
        print("Details:", alert["description"])

    print("\nTotal alerts:", len(alerts))


def export_alerts():

    print("\n--- EXPORT SECURITY REPORT ---")

    alerts = database.get_all_alerts()

    if not alerts:
        print("No alerts available. Run analysis first.")
        return

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "security_alerts.csv"

    columns = [
        "id",
        "rule_name",
        "severity",
        "source_ip",
        "username",
        "first_seen",
        "last_seen",
        "event_count",
        "description"
    ]

    try:

        with report_path.open(
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=columns
            )

            writer.writeheader()

            for alert in alerts:
                # Stop spreadsheets from running a username as a formula
                writer.writerow({
                    key: "'" + value
                    if str(value).startswith(("=", "+", "-", "@"))
                    else value
                    for key, value in dict(alert).items()
                })

        print("Report exported successfully!")
        print("Saved at:", report_path)

    except OSError as error:

        print("Unable to export report:", error)


def main():

    database.create_tables()

    print("\n========================================")
    print("       SECURITY LOG ANALYZER")
    print("========================================")

    while True:

        print("\n1. Import Security Logs")
        print("2. View Imported Events")
        print("3. Analyse Security Events")
        print("4. View Security Alerts")
        print("5. Export Alerts to CSV")
        print("6. Exit")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":

            import_logs()

        elif choice == "2":

            view_events()

        elif choice == "3":

            analyse_events()

        elif choice == "4":

            view_alerts()

        elif choice == "5":

            export_alerts()

        elif choice == "6":

            print("Thank you for using Security Log Analyzer!")
            break

        else:

            print("Invalid choice. Please select 1 to 6.")


if __name__ == "__main__":
    main()
