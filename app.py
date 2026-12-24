"""Web dashboard for the Security Log Analyzer. Run: py app.py"""

import csv
import io
import secrets
from pathlib import Path

from flask import (Flask, Response, abort, flash, redirect,
                   render_template, request, session, url_for)
from werkzeug.utils import secure_filename

import database
from analyzer import generate_alerts
from log_parser import parse_log_file


PROJECT_DIR = Path(__file__).resolve().parent
SAMPLE_LOG = PROJECT_DIR / "sample_logs" / "auth.log"
UPLOAD_DIR = PROJECT_DIR / "uploads"

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB upload limit

database.create_tables()


@app.before_request
def protect_forms():
    """Reject form posts that did not come from our own page (CSRF)."""
    if request.method == "POST":
        token = session.get("token")
        if not token or request.form.get("token") != token:
            abort(400)


def import_and_analyse(path):
    records, skipped = parse_log_file(path)
    inserted = database.import_events(records)
    database.replace_alerts(generate_alerts(database.get_all_events()))

    flash(f"{inserted} new events imported, "
          f"{len(records) - inserted} already imported, "
          f"{len(skipped)} invalid lines skipped.", "success")

    for item in skipped[:10]:
        flash(f"Line {item['line_number']}: {item['reason']}", "warning")


@app.get("/")
def dashboard():
    session.setdefault("token", secrets.token_hex(16))

    return render_template(
        "index.html",
        stats=database.get_event_statistics(),
        alerts=database.get_all_alerts(),
        events=database.get_all_events(),
        token=session["token"],
    )


@app.post("/sample")
def load_sample():
    try:
        import_and_analyse(SAMPLE_LOG)
    except (OSError, UnicodeError) as error:
        flash(f"Unable to read sample log: {error}", "error")
    return redirect(url_for("dashboard"))


@app.post("/upload")
def upload():
    file = request.files.get("logfile")

    if not file or not file.filename:
        flash("Choose a log file first.", "error")
        return redirect(url_for("dashboard"))

    content = file.read()

    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        flash("The file must be a UTF-8 text file.", "error")
        return redirect(url_for("dashboard"))

    # Keep the file name, so uploading a newer copy of the same log
    # adds only the new lines.
    if SAMPLE_LOG.is_file() and content == SAMPLE_LOG.read_bytes():
        path = SAMPLE_LOG
    else:
        UPLOAD_DIR.mkdir(exist_ok=True)
        path = UPLOAD_DIR / (secure_filename(file.filename) or "uploaded.log")
        path.write_bytes(content)

    import_and_analyse(path)
    return redirect(url_for("dashboard"))


def safe_cell(value):
    """Stop spreadsheet programs from running a cell as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


@app.get("/export")
def export():
    alerts = database.get_all_alerts()

    if not alerts:
        flash("No alerts to export yet.", "error")
        return redirect(url_for("dashboard"))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(alerts[0].keys())
    for alert in alerts:
        writer.writerow([safe_cell(value) for value in alert])

    return Response(
        output.getvalue().encode("utf-8-sig"),
        mimetype="text/csv",
        headers={"Content-Disposition":
                 "attachment; filename=security_alerts.csv"},
    )


if __name__ == "__main__":
    # Local computer only. There is no login, so do not expose this online.
    app.run(host="127.0.0.1", port=5000, debug=False)
