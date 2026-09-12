"""A deliberately vulnerable toy app for exercising vuln-harness end to end.

Do not deploy this. It exists purely as a scan target with a few classic,
unambiguous bugs plus one already-safe route as a control.
"""

import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)
DB_PATH = "users.db"


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/user")
def get_user():
    # SQL injection: user input concatenated directly into the query.
    username = request.args.get("username", "")
    query = f"SELECT id, username, email FROM users WHERE username = '{username}'"
    rows = get_db().execute(query).fetchall()
    return {"rows": rows}


@app.route("/user/safe")
def get_user_safe():
    # Control route: same feature, done correctly. Should be REJECTED by the
    # validator, not confirmed.
    username = request.args.get("username", "")
    rows = get_db().execute(
        "SELECT id, username, email FROM users WHERE username = ?", (username,)
    ).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    # Command injection: attacker-controlled host passed straight to the shell.
    host = request.args.get("host", "localhost")
    result = os.popen(f"ping -c 1 {host}").read()
    return {"result": result}


@app.route("/report")
def report():
    # Path traversal: attacker-controlled filename read with no validation.
    filename = request.args.get("file", "summary.txt")
    with open(os.path.join("reports", filename)) as f:
        return {"content": f.read()}


if __name__ == "__main__":
    app.run(debug=True)
