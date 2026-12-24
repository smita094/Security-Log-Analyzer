
# Security Log Analyzer

A Python-based defensive security log analyzer
that identifies suspicious authentication patterns
using Python and SQLite.

## Project Overview

This application imports authentication logs,
validates event records, identifies suspicious
login patterns and generates security alerts.

It is designed as a beginner-friendly project
for learning security monitoring and log analysis.

## Features

- Import authentication log files
- Parse timestamps and IP addresses
- Validate log records
- Detect repeated failed login attempts
- Detect successful login following repeated failures
- Store events in SQLite
- Generate HIGH and MEDIUM severity alerts
- View imported security events
- Export alerts to CSV
- Prevent duplicate imports of the same file lines
- Automated unit tests

## Technologies Used

- Python
- SQLite
- SQL
- Regular Expressions
- Python unittest
- Git
- GitHub

## Project Structure

Security_Log_Analyzer/
    main.py
    database.py
    log_parser.py
    analyzer.py
    sample_logs/
        auth.log
    tests/
        test_analyzer.py
    reports/
    README.md
    .gitignore

## Requirements

- Python 3
- SQLite support

No external Python packages are required.

## Installation

1. Clone the repository.
2. Open the project folder in VS Code.
3. Open the terminal.
4. Run:

py main.py

## How to Use

1. Select Import Security Logs.
2. Press Enter to import the sample log.
3. View imported events.
4. Select Analyse Security Events.
5. View generated alerts.
6. Export alerts to CSV.

## Detection Rules

### Rule 1: Repeated Failed Login Attempts

Five or more failed logins from the same IP
within ten minutes generate a MEDIUM alert.

### Rule 2: Successful Login After Repeated Failures

Three or more failed logins followed by a
successful login from the same IP within
ten minutes generate a HIGH alert.

These are heuristic indicators, not proof of
a successful attack or account compromise.

## Run Automated Tests

py -m unittest discover -s tests -v

## Output

The generated CSV report is stored at:

reports/security_alerts.csv

## Learning Outcomes

- Python file handling
- Regular expressions
- IP address validation
- SQL database operations
- Authentication log analysis
- Rule-based threat detection
- Security alert generation
- Automated testing

## Limitations

- Uses a specific sample log format.
- Uses two basic detection rules.
- Does not perform real-time monitoring.
- Does not establish whether an account was compromised.
- Real security logs may require additional privacy protection.

## Security and Privacy

The included log file contains synthetic test data.
Do not upload real organisational logs or logs
containing private information to a public repository.


## Web Dashboard

A Flask dashboard for importing logs, viewing alerts and events, and exporting alerts to CSV.

    py -m pip install -r requirements.txt
    py app.py

Then open http://127.0.0.1:5000. It is for local use only and has no login.

The command-line version (`py main.py`) needs no external packages.


## Screenshot

![Security Log Analyzer dashboard](screenshots/dashboard.png)


## Additional Features

- Password spraying detection: one IP failing on 4 or more usernames within 10 minutes (HIGH)
- Imports Linux SSH logs (sshd failed and accepted logins)
- Re-importing a log adds only new or changed lines

## Author

SMITA KUKADE
